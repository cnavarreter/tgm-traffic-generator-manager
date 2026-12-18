#!/usr/bin/env python3
"""Traffic generator test runner (spec §8). Standard library only.

Installed on each generator at /opt/trafficgen/run.py by deploy.yml and run by
the manager over SSH:

    python3 /opt/trafficgen/run.py webfilter --spec-b64 <base64 JSON>
    python3 /opt/trafficgen/run.py antivirus --spec-b64 <base64 JSON>
    python3 /opt/trafficgen/run.py appcontrol --spec-b64 <base64 JSON>
    python3 /opt/trafficgen/run.py suite < spec.json     (what the manager uses)
    python3 /opt/trafficgen/run.py --version

Prints one human-readable progress line per item, plus a machine-readable line
"RESULT {json}" that the manager stores.

Web-filter spec:
    {"items": [{"url", "category_id", "category", "group", "source"}],
     "block_texts": [...], "warn_texts": [...], "delay_ms": 1000, "timeout": 15}

Antivirus spec:
    {"items": [{"name", "format", "url"}], "block_texts": [...], "delay_ms": 1000, "timeout": 30}

Suite spec (several tests one after another; spec read from standard input):
    {"tests": [{"type": "webfilter|antivirus|appcontrol|ips", ...that test's spec}]}

Application control spec:
    {"items": [{"app", "category", "steps": [{"url", "headers": ["Name: value"]}]}],
     "block_texts": [...], "delay_ms": 1000, "timeout": 15}

IPS spec (benign signature-matching requests; a reset/drop means the IPS caught it):
    {"items": [{"url", "headers": ["Name: value"], "group", "name", "location"}],
     "block_texts": [...], "delay_ms": 1000, "timeout": 15}

Every test spec may also carry (all optional):
    "sources": ["192.168.100.11", ...]   source IPs to send from (curl --interface)
    "source_mode": "rotate" | "each"      rotate: each request from the next IP;
                                          each: every IP makes every request
    "repeat": 1                           run the whole list this many times
    "parallel": 1                         requests in flight at the same time
    "max_per_min": 0                      cap on requests started per minute (0 = none)
"""
import argparse
import base64
import json
import io
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import zipfile
from urllib.parse import urlsplit

VERSION = "0.9.0"
CURL = shlex.split(os.environ.get("TRAFFICGEN_CURL", "curl"))
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")
BODY_LIMIT = 256 * 1024
# FortiGate replacement pages are a few tens of KB; a bigger page that happens to contain a
# marker ("blocked", "virus") is the real site, not a block page.
BLOCK_PAGE_MAX = 100 * 1024
# Part of the EICAR test string: enough to recognise the test file, but not
# the full signature, so this script is never itself flagged by antivirus.
EICAR_MARK = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
FORMAT_LABELS = {"com": "Plain file", "txt": "Text file", "zip": "ZIP", "zip2": "Double ZIP"}

# curl exit codes, see `man curl` (EXIT CODES)
DNS_FAILED = {6}
TIMEOUT = {28}
CONNECT_FAILED = {7}
# The connection was cut after the request was sent: how a FortiGate blocks
# HTTPS it cannot show a page for (certificate inspection) or drops a session.
RESET = {16, 35, 52, 56, 92}
# curl could not bind to the requested source address (not configured on this machine).
BIND_FAILED = {45}
BIND_DETAIL = "Source IP is not configured on this generator (deploy it again)"


def fetch(url: str, timeout: int, headers: list[str] | None = None, source: str | None = None) -> dict:
    """Request url with curl; return status, timing, body (truncated) and curl's exit code."""
    with tempfile.NamedTemporaryFile(prefix="tg-body-", delete=False) as tmp:
        body_path = tmp.name
    cmd = [
        *CURL, "-sS", "-k", "-L", "--max-redirs", "3",
        "--connect-timeout", "8", "--max-time", str(timeout),
        "-A", USER_AGENT, "-H", "Accept-Language: en-US,en;q=0.9",
        *[arg for h in (headers or []) for arg in ("-H", h)],
        *(["--interface", source] if source else []),
        "-o", body_path,
        "-w", "%{http_code}\t%{time_total}\t%{size_download}\t%{url_effective}\t%{remote_ip}",
        url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10)
        rc, out, err = proc.returncode, proc.stdout, proc.stderr.strip()
    except subprocess.TimeoutExpired:
        rc, out, err = 28, "", "runner timeout"
    try:
        with open(body_path, "rb") as fh:
            raw = fh.read(BODY_LIMIT)
    except OSError:
        raw = b""
    finally:
        try:
            os.unlink(body_path)
        except OSError:
            pass
    parts = (out.split("\t") + [""] * 5)[:5]
    try:
        seconds = float(parts[1] or 0)
    except ValueError:
        seconds = 0.0
    return {
        "rc": rc, "error": err, "http_code": int(parts[0]) if parts[0].isdigit() else 0,
        "time_ms": int(seconds * 1000), "bytes": int(parts[2]) if parts[2].isdigit() else 0,
        "final_url": parts[3], "remote_ip": parts[4], "raw": raw,
        "body": raw.decode("utf-8", errors="replace"),
    }


def _text(body: str) -> str:
    """Visible text of an HTML page, whitespace collapsed."""
    body = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", body)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))


# ---------------------------------------------------------------- engine

_print_lock = threading.Lock()
_rate_lock = threading.Lock()
_next_slot = [0.0]   # shared by all tests of a suite: the cap is per generator


def wait_for_slot(max_per_min: int) -> None:
    """Block until another request may start under the per-minute cap."""
    if max_per_min <= 0:
        return
    gap = 60.0 / max_per_min
    with _rate_lock:
        now = time.monotonic()
        slot = max(now, _next_slot[0])
        _next_slot[0] = slot + gap
    if slot > now:
        time.sleep(slot - now)


def emit(line: str, result: dict | None = None) -> None:
    with _print_lock:
        print(line, flush=True)
        if result is not None:
            print("RESULT " + json.dumps(result), flush=True)


def run_items(label: str, spec: dict, do_one, describe) -> int:
    """Run do_one(item, source_ip) for every item, source and repeat, possibly in parallel.

    do_one returns (result dict, detail line); describe(item) labels the progress line.
    """
    items = spec.get("items", [])
    sources = [s for s in spec.get("sources", []) if s] or [None]
    mode = spec.get("source_mode", "rotate")
    repeat = max(1, min(int(spec.get("repeat", 1)), 1000))
    parallel = max(1, min(int(spec.get("parallel", 1)), 32))
    delay = max(0, int(spec.get("delay_ms", 1000))) / 1000
    max_per_min = max(0, int(spec.get("max_per_min", 0)))

    tasks = []
    for rnd in range(repeat):
        for i, item in enumerate(items):
            if mode == "each":
                tasks.extend((item, src, rnd) for src in sources)
            else:
                tasks.append((item, sources[(rnd * len(items) + i) % len(sources)], rnd))
    total = len(tasks)
    n_src = len([s for s in sources if s]) or 1
    emit(f"{label}: {len(items)} items, {total} requests from {n_src} source IP(s)"
         f"{f', {repeat} rounds' if repeat > 1 else ''}{f', {parallel} in parallel' if parallel > 1 else ''}, "
         f"{delay:.1f}s pause" + (f", at most {max_per_min}/min" if max_per_min else ""))
    counts: dict[str, int] = {}
    done = [0]

    def work(task):
        item, src, rnd = task
        wait_for_slot(max_per_min)
        result, line = do_one(item, src)
        result.update({"src_ip": src or "", "round": rnd + 1})
        with _print_lock:
            done[0] += 1
            n = done[0]
            counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1
        emit(f"[{n}/{total}] {result['verdict']:12} {src or '':15} {describe(item)}  {line}", result)
        if delay:
            time.sleep(delay)

    if parallel == 1:
        for task in tasks:
            work(task)
    else:
        with ThreadPoolExecutor(max_workers=parallel) as pool:
            list(pool.map(work, tasks))
    emit("Done: " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())))
    return 0


# ---------------------------------------------------------------- web filtering

def blocked_category(text: str) -> str:
    """Category name as printed on a FortiGate block page, if present."""
    m = re.search(r"[Cc]ategor(?:y|ized as)\s*[:\-]?\s*\"?([A-Z][A-Za-z0-9 ,/&()'-]{2,60})", text)
    if not m:
        return ""
    # Cut at the next label on the page ("... Gambling URL: ...", "... Gambling. To have ...").
    return re.split(r"\.|\"|\s(?:URL|User|Client|To|Group|Policy)\b", m.group(1))[0].strip()


def classify(item: dict, r: dict, block_texts: list[str], warn_texts: list[str]) -> tuple[str, str]:
    """Return (verdict, detail) for one web-filter request."""
    rc = r["rc"]
    if rc in BIND_FAILED:
        return "error", BIND_DETAIL
    if rc in DNS_FAILED:
        return "error", "DNS lookup failed"
    if rc in TIMEOUT:
        return "error", "Timed out"
    if rc in CONNECT_FAILED:
        return "error", "Could not connect"
    if rc in RESET:
        return "blocked", f"Connection reset after the request (curl {rc})"
    if rc != 0:
        return "error", r["error"] or f"curl exit code {rc}"

    text = _text(r["body"])
    lowered = text.lower()
    small = r["bytes"] <= BLOCK_PAGE_MAX
    for marker in block_texts:
        if small and marker and marker.lower() in lowered:
            cat = blocked_category(text)
            return "blocked", f"Block page (HTTP {r['http_code']})" + (f", category: {cat}" if cat else "")
    for marker in warn_texts:
        if small and marker and marker.lower() in lowered:
            return "warning", f"Warning page (HTTP {r['http_code']})"
    detail = f"HTTP {r['http_code']}, {r['bytes']} bytes"
    if item.get("source") == "fortiguard-test" and "test page" not in lowered:
        detail += " (not the FortiGuard test page; check for a captive portal or redirect)"
    return "allowed", detail


def run_webfilter(spec: dict) -> int:
    block_texts, warn_texts = spec.get("block_texts", []), spec.get("warn_texts", [])
    timeout = int(spec.get("timeout", 15))

    def one(item, src):
        started = time.time()
        r = fetch(item["url"], timeout, source=src)
        verdict, detail = classify(item, r, block_texts, warn_texts)
        return {
            "test_type": "webfilter", "url": item["url"], "category_id": item.get("category_id"),
            "category": item.get("category", ""), "group": item.get("group", ""), "source": item.get("source", ""),
            "verdict": verdict, "detail": detail, "http_code": r["http_code"], "time_ms": r["time_ms"],
            "bytes": r["bytes"], "remote_ip": r["remote_ip"], "ts": started,
        }, detail

    return run_items("Web filtering", spec, one, lambda it: f"{it.get('category', ''):28} {it['url']}")


# ---------------------------------------------------------------- antivirus

def contains_eicar(data: bytes, depth: int = 0) -> bool:
    """True if data is the EICAR test file, directly or inside (nested) ZIP archives."""
    if EICAR_MARK in data:
        return True
    if depth < 3 and data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                return any(contains_eicar(zf.read(name), depth + 1) for name in zf.namelist()[:20])
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError):
            return False
    return False


def virus_name(text: str) -> str:
    m = re.search(r"virus(?: or botnet)?\s*[:\"]?\s*\"?([A-Za-z0-9_.!/-]{3,60})", text, re.I)
    return m.group(1) if m and m.group(1).lower() not in ("detected", "scan", "the") else ""


def classify_av(r: dict, block_texts: list[str]) -> tuple[str, str]:
    """Return (verdict, detail) for one EICAR download."""
    rc = r["rc"]
    if rc in BIND_FAILED:
        return "error", BIND_DETAIL
    if rc in DNS_FAILED:
        return "error", "DNS lookup failed"
    if rc in TIMEOUT:
        return "error", "Timed out"
    if rc in CONNECT_FAILED:
        return "error", "Could not connect"
    if rc in RESET:
        return "blocked", f"Download cut off (curl {rc})"
    if rc != 0:
        return "error", r["error"] or f"curl exit code {rc}"
    text = _text(r["body"])
    lowered = text.lower()
    for marker in block_texts:
        if marker and marker.lower() in lowered:
            name = virus_name(text)
            return "blocked", f"Replacement page (HTTP {r['http_code']})" + (f", virus: {name}" if name else "")
    if contains_eicar(r["raw"]):
        return "not_detected", f"Test file received intact ({r['bytes']} bytes)"
    if r["http_code"] >= 400:
        return "error", f"Source site answered HTTP {r['http_code']}"
    return "error", f"Received something other than the test file (HTTP {r['http_code']}, {r['bytes']} bytes)"


def run_antivirus(spec: dict) -> int:
    block_texts = spec.get("block_texts", [])
    timeout = int(spec.get("timeout", 30))

    def one(item, src):
        started = time.time()
        r = fetch(item["url"], timeout, source=src)
        verdict, detail = classify_av(r, block_texts)
        parts = urlsplit(item["url"])
        label = FORMAT_LABELS.get(item.get("format", ""), item.get("format", ""))
        return {
            "test_type": "antivirus", "url": item["url"], "category_id": None, "category": item.get("name", ""),
            "group": f"{label} · {parts.scheme.upper()}", "source": parts.hostname or "",
            "verdict": verdict, "detail": detail, "http_code": r["http_code"], "time_ms": r["time_ms"],
            "bytes": r["bytes"], "remote_ip": r["remote_ip"], "ts": started,
        }, detail

    return run_items("Antivirus", spec, one, lambda it: f"{it.get('name', ''):24} {it['url']}")


# ---------------------------------------------------------------- application control

def classify_app_step(r: dict, block_texts: list[str]) -> tuple[str, str]:
    """Return (verdict, detail) for one request of an application."""
    rc = r["rc"]
    if rc in BIND_FAILED:
        return "error", BIND_DETAIL
    if rc in DNS_FAILED:
        return "error", "DNS lookup failed"
    if rc in CONNECT_FAILED:
        return "error", "Could not connect"
    if rc in TIMEOUT:
        # FortiGate can drop instead of reset; the FortiGate log has the final answer.
        return "blocked", "No answer (timed out; possibly dropped)"
    if rc in RESET:
        return "blocked", f"Connection reset (curl {rc})"
    if rc != 0:
        return "error", r["error"] or f"curl exit code {rc}"
    lowered = _text(r["body"]).lower()
    for marker in block_texts:
        if marker and marker.lower() in lowered:
            return "blocked", f"Replacement page (HTTP {r['http_code']})"
    return "allowed", f"HTTP {r['http_code']}"


def run_appcontrol(spec: dict) -> int:
    block_texts = spec.get("block_texts", [])
    timeout = int(spec.get("timeout", 15))
    step_pause = min(max(0, int(spec.get("delay_ms", 1000))) / 1000, 0.5)

    rate = max(0, int(spec.get("max_per_min", 0)))

    def one(app, src):
        started = time.time()
        steps, total_ms, last_code, total_bytes = [], 0, 0, 0
        for step in app.get("steps", []):
            if steps:
                wait_for_slot(rate)   # later requests of the same application count too
            r = fetch(step["url"], timeout, step.get("headers"), src)
            verdict, detail = classify_app_step(r, block_texts)
            steps.append((step["url"], verdict, detail))
            total_ms += r["time_ms"]
            total_bytes += r["bytes"]
            last_code = r["http_code"] or last_code
            if verdict == "blocked":
                break  # the FortiGate has identified the application; no need to continue
            if step_pause:
                time.sleep(step_pause)
        blocked = [s for s in steps if s[1] == "blocked"]
        errors = [s for s in steps if s[1] == "error"]
        if blocked:
            url, _, detail = blocked[0]
            verdict = "blocked"
            detail = f"{detail} on {url}" + (f" (request {steps.index(blocked[0]) + 1})" if len(steps) > 1 else "")
        elif steps and len(errors) == len(steps):
            verdict, detail = "error", "; ".join(sorted({d for _, _, d in errors}))
        else:
            verdict = "allowed"
            answered = [d.replace("HTTP ", "") for _, v, d in steps if v == "allowed"]
            detail = f"{len(answered)}/{len(steps)} requests answered (HTTP {', '.join(answered)})"
            if errors:
                detail += "; " + "; ".join(f"{d} on {u}" for u, _, d in errors)
        return {
            "test_type": "appcontrol", "url": app["steps"][0]["url"] if app.get("steps") else "",
            "category_id": None, "category": app.get("app", ""), "group": app.get("category", ""), "source": "",
            "verdict": verdict, "detail": detail, "http_code": last_code, "time_ms": total_ms,
            "bytes": total_bytes, "ts": started,
        }, detail

    return run_items("Application control", spec, one, lambda a: a.get("app", ""))


# ---------------------------------------------------------------- IPS

def classify_ips(r: dict, block_texts: list[str]) -> tuple[str, str]:
    """Return (verdict, detail) for one IPS test request.

    A reset or drop means the FortiGate IPS acted on the request (blocked); a
    normal answer means it did not. The FortiGate IPS log is the final word.
    """
    rc = r["rc"]
    if rc in BIND_FAILED:
        return "error", BIND_DETAIL
    if rc in DNS_FAILED:
        return "error", "DNS lookup failed"
    if rc in CONNECT_FAILED:
        return "error", "Could not connect"
    if rc in TIMEOUT:
        # FortiGate IPS can drop instead of reset; the IPS log has the final answer.
        return "blocked", "No answer (timed out; possibly dropped by IPS)"
    if rc in RESET:
        return "blocked", f"Connection reset (curl {rc}; IPS reset)"
    if rc != 0:
        return "error", r["error"] or f"curl exit code {rc}"
    lowered = _text(r["body"]).lower()
    small = r["bytes"] <= BLOCK_PAGE_MAX
    for marker in block_texts:
        if small and marker and marker.lower() in lowered:
            return "blocked", f"Block page (HTTP {r['http_code']})"
    return "allowed", f"HTTP {r['http_code']} (IPS did not act)"


def run_ips(spec: dict) -> int:
    block_texts = spec.get("block_texts", [])
    timeout = int(spec.get("timeout", 15))

    def one(item, src):
        started = time.time()
        r = fetch(item["url"], timeout, item.get("headers"), src)
        verdict, detail = classify_ips(r, block_texts)
        return {
            "test_type": "ips", "url": item["url"], "category_id": None,
            "category": item.get("name", ""), "group": item.get("group", ""),
            "source": item.get("location", ""),
            "verdict": verdict, "detail": detail, "http_code": r["http_code"], "time_ms": r["time_ms"],
            "bytes": r["bytes"], "remote_ip": r["remote_ip"], "ts": started,
        }, detail

    return run_items("IPS", spec, one, lambda it: f"{it.get('group', ''):18} {it.get('name', '')}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="store_true")
    parser.add_argument("test", nargs="?", choices=["webfilter", "antivirus", "appcontrol", "ips", "suite"])
    parser.add_argument("--spec-b64", default="")
    args = parser.parse_args(argv)
    if args.version:
        print(VERSION)
        return 0
    if not args.test:
        parser.error("choose a test")
    try:
        raw = base64.b64decode(args.spec_b64) if args.spec_b64 else sys.stdin.read()
        spec = json.loads(raw)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: invalid spec: {exc}", file=sys.stderr)
        return 2
    runners = {"webfilter": run_webfilter, "antivirus": run_antivirus,
               "appcontrol": run_appcontrol, "ips": run_ips}
    if args.test != "suite":
        return runners[args.test](spec)
    for test in spec.get("tests", []):
        if test.get("type") not in runners:
            print(f"ERROR: unknown test type {test.get('type')!r}", file=sys.stderr)
            return 2
    for test in spec.get("tests", []):
        print(f"=== {test['type']} ===", flush=True)
        runners[test["type"]](test)
    return 0


if __name__ == "__main__":
    sys.exit(main())
