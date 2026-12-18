"""Test runs: start a test on generators over SSH, collect results (spec §8, §9)."""
import base64
import csv
import io
import json
import threading
import time
from datetime import datetime

from . import config, db, generators, jobs

TEST_TYPES = {"webfilter": "Web filtering", "antivirus": "Antivirus",
              "appcontrol": "Application control", "ips": "IPS"}
TEST_VERDICTS = {
    "webfilter": ["allowed", "blocked", "warning", "error"],
    "antivirus": ["blocked", "not_detected", "error"],
    "appcontrol": ["allowed", "blocked", "error"],
    "ips": ["blocked", "allowed", "error"],
}
ALL_VERDICTS = ["allowed", "blocked", "warning", "not_detected", "error"]
VERDICTS = TEST_VERDICTS["webfilter"]  # kept for callers that predate M4
_finish_lock = threading.Lock()


def _lines(settings: dict, key: str) -> list[str]:
    return [ln.strip() for ln in settings.get(key, "").splitlines() if ln.strip()]


TEST_ORDER = ["webfilter", "antivirus", "appcontrol", "ips"]
ITEM_NOUNS = {"webfilter": "URLs", "antivirus": "files", "appcontrol": "apps", "ips": "signatures"}


def ips_item(case: dict, target: str) -> dict:
    """Turn one IPS test case into a runner item: a target URL plus optional headers."""
    base = (target or "https://www.example.com/").strip()
    location, payload = case["location"], case["payload"]
    url, headers = base, []
    if location == "query":
        url = base + ("&" if "?" in base else "?") + payload
    elif location == "path":
        url = base.rstrip("/") + payload
    elif location == "header":
        headers = [payload]
    return {"url": url, "headers": headers,
            "group": case["group"], "name": case["name"], "location": location}


def build_spec(test_type: str, items: list[dict], settings: dict) -> dict:
    delay = int(settings.get("request_delay_ms") or 1000)
    if test_type == "webfilter":
        return {"type": "webfilter",
                "items": [{k: it[k] for k in ("url", "category_id", "category", "group", "source")} for it in items],
                "block_texts": _lines(settings, "block_page_text"),
                "warn_texts": _lines(settings, "warn_page_text"), "delay_ms": delay, "timeout": 15}
    if test_type == "antivirus":
        return {"type": "antivirus", "items": [{k: it[k] for k in ("name", "format", "url")} for it in items],
                "block_texts": _lines(settings, "av_block_page_text"), "delay_ms": delay, "timeout": 30}
    if test_type == "ips":
        target = settings.get("ips_target_url", "")
        return {"type": "ips", "items": [ips_item(c, target) for c in items],
                "block_texts": _lines(settings, "ips_block_page_text"), "delay_ms": delay, "timeout": 15}
    return {"type": "appcontrol",
            "items": [{"app": a["app"], "category": a["category"], "steps": a["steps"]} for a in items],
            "block_texts": _lines(settings, "app_block_page_text"), "delay_ms": delay, "timeout": 15}


SOURCE_MODES = {
    "rotate": "Rotate through all source IPs",
    "each": "Every source IP makes every request",
    "data": "Data IP only",
}
DEFAULT_VOLUME = {"source_mode": "rotate", "repeat": 1, "parallel": 1}


def gen_sources(gen, volume: dict) -> list[str]:
    return [gen["data_ip"]] if volume["source_mode"] == "data" else generators.source_ips(gen)


def multiplier(gen, volume: dict) -> int:
    """Results per list item for this generator: repeats, times source IPs when every IP does everything."""
    n = len(gen_sources(gen, volume)) if volume["source_mode"] == "each" else 1
    return volume["repeat"] * n


def start(gens: list, selections: list[tuple[str, list[dict], dict]], username: str,
          volume: dict | None = None, title_prefix: str = "", schedule_id: int | None = None) -> int:
    """Start one run with one or more tests. selections: [(test_type, items, options)] in any order.

    Each generator runs the tests one after another in a single job, so tests never
    compete for the same generator. volume: source_mode, repeat, parallel (see DEFAULT_VOLUME).
    """
    volume = {**DEFAULT_VOLUME, **(volume or {})}
    settings = db.get_settings()
    selections = sorted(selections, key=lambda s: TEST_ORDER.index(s[0]))
    types = [t for t, _, _ in selections]
    suite = {"tests": [build_spec(t, items, settings) for t, items, _ in selections]}
    title = title_prefix + " + ".join(TEST_TYPES[t] for t in types) + " · " + \
        ", ".join(f"{len(items)} {ITEM_NOUNS[t]}" for t, items, _ in selections) + f" · {len(gens)} generator(s)"
    options = {t: {**opts, "count": len(items)} for t, items, opts in selections}
    options["volume"] = volume
    item_count = sum(len(items) for _, items, _ in selections)
    with db.session() as conn:
        run_id = conn.execute(
            "INSERT INTO test_runs(test_type, title, options, item_count, username, state, created, schedule_id) "
            "VALUES (?, ?, ?, ?, ?, 'running', ?, ?)",
            (",".join(types), title, json.dumps(options), item_count, username, time.time(), schedule_id),
        ).lastrowid
        conn.executemany(
            "INSERT INTO test_run_generators(run_id, generator_id, gen_name, state, expected, sources) "
            "VALUES (?, ?, ?, 'queued', ?, ?)",
            [(run_id, g["id"], g["name"], item_count * multiplier(g, volume), len(gen_sources(g, volume)))
             for g in gens],
        )

    generators.ensure_ssh_key()
    try:
        rate_limit = max(0, int(settings.get("rate_limit_per_min") or 0))
    except ValueError:
        rate_limit = 0
    for g in gens:
        per_gen = {"tests": [{**t, "sources": gen_sources(g, volume), "source_mode": volume["source_mode"],
                              "repeat": volume["repeat"], "parallel": volume["parallel"],
                              "max_per_min": rate_limit} for t in suite["tests"]]}
        cmd = config.SSH_CMD + [
            "-i", str(config.SSH_KEY_PATH), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
            f"{settings['gen_username']}@{g['mgmt_ip']}",
            "python3", config.GENERATOR_RUNNER, "suite",
        ]
        try:
            job_id = jobs.start(
                f"test:{g['id']}", f"Tests on {g['name']} (run #{run_id})", cmd, username,
                on_finish=lambda job_id, state, g=g: _collect(run_id, g, job_id, state),
                stdin_data=json.dumps(per_gen),
            )
            # A very short job may already have finished; only move queued -> running.
            with db.session() as conn:
                conn.execute(
                    "UPDATE test_run_generators SET job_id=?, "
                    "state=CASE WHEN state='queued' THEN 'running' ELSE state END "
                    "WHERE run_id=? AND generator_id=?", (job_id, run_id, g["id"]))
        except jobs.JobBusy as busy:
            _set_gen(run_id, g["id"], state="failed", job_id=busy.job_id,
                     message="Another test is already running on this generator.")
    db.log_activity(username, f"Test run #{run_id} started", title)
    _maybe_finish(run_id)
    return run_id


def start_webfilter(gens, items, options, username):
    return start(gens, [("webfilter", items, options)], username)


def start_antivirus(gens, items, options, username):
    return start(gens, [("antivirus", items, options)], username)


def start_appcontrol(gens, items, options, username):
    return start(gens, [("appcontrol", items, options)], username)


def run_types(run) -> list[str]:
    return [t for t in run["test_type"].split(",") if t in TEST_TYPES]


def _set_gen(run_id: int, gen_id: int, **values) -> None:
    cols = ", ".join(f"{k}=?" for k in values)
    with db.session() as conn:
        conn.execute(f"UPDATE test_run_generators SET {cols} WHERE run_id=? AND generator_id=?",
                     (*values.values(), run_id, gen_id))


_ingest_lock = threading.Lock()


def _ingest(run_id: int, gen_id: int, gen_name: str, job_id: int) -> list[str]:
    """Store RESULT lines from the job log that are not stored yet. Returns the other log lines."""
    text, _ = jobs.read_log(job_id, 0)
    rows, other = [], []
    for line in text.splitlines():
        if line.startswith("RESULT "):
            try:
                rows.append(json.loads(line[7:]))
            except json.JSONDecodeError:
                pass
        elif line.strip():
            other.append(line.strip())
    with _ingest_lock, db.session() as conn:
        have = conn.execute("SELECT COUNT(*) FROM results WHERE run_id=? AND generator_id=?",
                            (run_id, gen_id)).fetchone()[0]
        conn.executemany(
            "INSERT INTO results(run_id, generator_id, gen_name, test_type, item, category_id, category, grp, "
            "source, verdict, detail, http_code, time_ms, bytes, ts, src_ip) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(run_id, gen_id, gen_name, r.get("test_type", ""), r.get("url", ""), r.get("category_id"),
              r.get("category", ""), r.get("group", ""), r.get("source", ""), r.get("verdict", "error"),
              r.get("detail", ""), r.get("http_code"), r.get("time_ms"), r.get("bytes"), r.get("ts") or time.time(),
              r.get("src_ip", ""))
             for r in rows[have:]],
        )
    return other


def refresh(run_id: int) -> None:
    """Pull new results from running jobs, so the Results page is live."""
    with db.session() as conn:
        running = conn.execute("SELECT * FROM test_run_generators WHERE run_id=? AND state='running' "
                               "AND job_id IS NOT NULL", (run_id,)).fetchall()
    for g in running:
        _ingest(run_id, g["generator_id"], g["gen_name"], g["job_id"])


def _collect(run_id: int, gen, job_id: int, state: str) -> None:
    """Job finished: store remaining results and the outcome."""
    other = _ingest(run_id, gen["id"], gen["name"], job_id)
    message = ""
    if state != "succeeded":
        last = other[-1] if other else "no output"
        if "run.py" in last and ("No such file" in last or "can't open" in last):
            message = "Test scripts are missing on the generator: deploy it again."
        elif "invalid choice" in last:
            message = "The generator has older test scripts: deploy it again."
        elif "Permission denied" in last or "Connection" in last or "timed out" in last:
            message = f"Could not connect over SSH: {last}. Check the generator, then deploy it again."
        else:
            message = last[:300]
    _set_gen(run_id, gen["id"], state=state, message=message)
    _maybe_finish(run_id)


def _maybe_finish(run_id: int) -> None:
    with _finish_lock, db.session() as conn:
        pending = conn.execute(
            "SELECT COUNT(*) FROM test_run_generators WHERE run_id=? AND state IN ('queued', 'running')", (run_id,)
        ).fetchone()[0]
        if pending == 0:
            conn.execute("UPDATE test_runs SET state='done', finished=? WHERE id=? AND state='running'",
                         (time.time(), run_id))


# ---------------------------------------------------------------- reading

def list_runs(limit: int = 50):
    with db.session() as conn:
        runs = conn.execute("SELECT * FROM test_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        counts = conn.execute(
            "SELECT run_id, test_type, verdict, COUNT(*) n FROM results WHERE run_id >= ? "
            "GROUP BY run_id, test_type, verdict",
            (runs[-1]["id"] if runs else 0,),
        ).fetchall()
    by_run: dict[int, dict] = {}
    by_type: dict[int, dict] = {}
    for c in counts:
        by_run.setdefault(c["run_id"], {})
        by_run[c["run_id"]][c["verdict"]] = by_run[c["run_id"]].get(c["verdict"], 0) + c["n"]
        by_type.setdefault(c["run_id"], {}).setdefault(c["test_type"], {})[c["verdict"]] = c["n"]
    return [{**dict(r), "counts": by_run.get(r["id"], {}), "type_counts": by_type.get(r["id"], {}),
             "types": run_types(r)} for r in runs]


def get_run(run_id: int):
    with db.session() as conn:
        run = conn.execute("SELECT * FROM test_runs WHERE id=?", (run_id,)).fetchone()
        if not run:
            return None, [], []
        gens = conn.execute("SELECT * FROM test_run_generators WHERE run_id=? ORDER BY gen_name", (run_id,)).fetchall()
        results = conn.execute("SELECT * FROM results WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
    return run, gens, results


def matrix(gens, results, verdict_filter: str = "", verdicts=None) -> tuple[list[dict], dict, dict]:
    """Rows = items, columns = generators. Returns (rows, totals by verdict, totals by generator)."""
    verdicts = verdicts or ALL_VERDICTS
    rows: dict[tuple, dict] = {}
    totals = {v: 0 for v in verdicts}
    per_gen = {g["gen_name"]: {v: 0 for v in verdicts} for g in gens}
    for r in results:
        key = (r["source"], r["category_id"], r["item"])
        row = rows.setdefault(key, {"source": r["source"], "group": r["grp"], "category": r["category"],
                                    "category_id": r["category_id"], "item": r["item"], "cells": {}})
        row["cells"].setdefault(r["gen_name"], []).append(r)
        totals[r["verdict"]] = totals.get(r["verdict"], 0) + 1
        per_gen.setdefault(r["gen_name"], {v: 0 for v in verdicts})
        per_gen[r["gen_name"]][r["verdict"]] = per_gen[r["gen_name"]].get(r["verdict"], 0) + 1
    out = list(rows.values())
    if verdict_filter:
        out = [row for row in out if any(c["verdict"] == verdict_filter for cell in row["cells"].values() for c in cell)]
    for row in out:
        row["summary"] = {}
        for name, cell in row["cells"].items():
            counts: dict[str, int] = {}
            for c in cell:
                counts[c["verdict"]] = counts.get(c["verdict"], 0) + 1
            srcs = sorted({c["src_ip"] for c in cell if c["src_ip"]})
            row["summary"][name] = {
                "counts": [(v, counts[v]) for v in verdicts if v in counts] +
                          [(v, n) for v, n in counts.items() if v not in verdicts],
                "detail": cell[-1]["detail"], "time_ms": cell[-1]["time_ms"], "n": len(cell),
                "sources": srcs,
            }
    return out, totals, per_gen


def run_volume(run) -> dict:
    return {**DEFAULT_VOLUME, **json.loads(run["options"] or "{}").get("volume", {})}


def run_options(run) -> dict:
    """Options per test type. Runs from before combined tests stored one flat dict."""
    options = json.loads(run["options"] or "{}")
    options.pop("volume", None)
    types = run_types(run)
    if not any(t in options for t in types):
        options = {types[0]: {**options, "count": run["item_count"]}} if types else {}
    return options


def sections(run, gens, results, verdict_filter: str = "") -> list[dict]:
    """One block per test type in the run: totals, per-generator counts and the item x generator matrix.

    verdict_filter is "type:verdict", e.g. "antivirus:not_detected".
    """
    f_type, _, f_verdict = verdict_filter.partition(":")
    options = run_options(run)
    out = []
    for t in run_types(run):
        mine = [r for r in results if r["test_type"] == t]
        verdicts = TEST_VERDICTS[t]
        active = f_verdict if f_type == t and f_verdict in verdicts else ""
        rows, totals, per_gen = matrix(gens, mine, active, verdicts)
        count = options.get(t, {}).get("count", run["item_count"])
        mult = sum((g["expected"] or run["item_count"]) / max(run["item_count"], 1) for g in gens)
        out.append({"type": t, "title": TEST_TYPES[t], "verdicts": verdicts, "rows": rows, "totals": totals,
                    "per_gen": per_gen, "filter": active, "options": options.get(t, {}),
                    "expected": int(round(count * mult)), "done": len(mine)})
    return out


def results_csv(results) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time", "generator", "src_ip", "test", "source", "group", "category_id", "category", "item",
                "verdict", "detail", "http_code", "time_ms", "bytes"])
    for r in results:
        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), r["gen_name"], r["src_ip"],
                    r["test_type"],
                    r["source"], r["grp"], r["category_id"], r["category"], r["item"], r["verdict"], r["detail"],
                    r["http_code"], r["time_ms"], r["bytes"]])
    return buf.getvalue()


def latest_summary():
    runs = list_runs(1)
    return runs[0] if runs else None


# ---------------------------------------------------------------- history (M6)

def _filter_sql(filters: dict) -> tuple[str, list]:
    """WHERE clause over results r (joined to generators g) for the Results filters."""
    where, args = ["1=1"], []
    if filters.get("test") in TEST_TYPES:
        where.append("r.test_type=?")
        args.append(filters["test"])
    if filters.get("fortigate"):
        where.append("COALESCE(g.fortigate, '')=?")
        args.append(filters["fortigate"])
    if filters.get("generator"):
        where.append("r.gen_name=?")
        args.append(filters["generator"])
    if filters.get("since"):
        where.append("r.ts>=?")
        args.append(filters["since"])
    if filters.get("until"):
        where.append("r.ts<?")
        args.append(filters["until"])
    return " AND ".join(where), args


def history(filters: dict, days: int = 7, now: float | None = None) -> dict:
    """Verdict counts per day (or per hour for 1 day) for the chart."""
    now = now or time.time()
    hourly = days <= 1
    step = 3600 if hourly else 86400
    end = datetime.fromtimestamp(now).replace(minute=0, second=0, microsecond=0)
    if not hourly:
        end = end.replace(hour=0)
    end_ts = end.timestamp() + step
    buckets = [end_ts - step * (i + 1) for i in reversed(range(24 if hourly else days))]
    where, args = _filter_sql({**filters, "since": buckets[0], "until": end_ts})
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT CAST((r.ts - ?) / ? AS INTEGER) AS b, r.verdict, COUNT(*) AS n FROM results r "
            f"LEFT JOIN generators g ON g.id = r.generator_id WHERE {where} GROUP BY b, r.verdict",
            [buckets[0], step, *args]).fetchall()
    series = {v: [0] * len(buckets) for v in ALL_VERDICTS}
    for row in rows:
        if 0 <= row["b"] < len(buckets):
            series.setdefault(row["verdict"], [0] * len(buckets))[row["b"]] += row["n"]
    fmt = "%H:00" if hourly else "%a %d"
    labels = [datetime.fromtimestamp(b).strftime(fmt) for b in buckets]
    rows_out = [{"verdict": v, "values": vals, "total": sum(vals), "max": max(vals) or 1}
                for v, vals in series.items() if sum(vals)]
    return {"labels": labels, "rows": rows_out, "total": sum(r["total"] for r in rows_out), "hourly": hourly}


def filtered_results(filters: dict, limit: int | None = None):
    where, args = _filter_sql(filters)
    sql = (f"SELECT r.* FROM results r LEFT JOIN generators g ON g.id = r.generator_id WHERE {where} "
           "ORDER BY r.ts" + (" LIMIT ?" if limit else ""))
    with db.session() as conn:
        return conn.execute(sql, args + ([limit] if limit else [])).fetchall()


def filtered_runs(filters: dict, limit: int = 100) -> list[dict]:
    """Runs that have at least one result (or, while running, a generator) matching the filters."""
    runs = list_runs(500)
    if not any(filters.get(k) for k in ("test", "fortigate", "generator", "since", "until")):
        return runs[:limit]
    where, args = _filter_sql(filters)
    with db.session() as conn:
        ids = {r["run_id"] for r in conn.execute(
            f"SELECT DISTINCT r.run_id FROM results r LEFT JOIN generators g ON g.id = r.generator_id WHERE {where}",
            args)}
    return [r for r in runs if r["id"] in ids][:limit]
