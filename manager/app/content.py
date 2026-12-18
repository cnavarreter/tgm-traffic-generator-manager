"""Test content (spec §8): web-filter URL list and antivirus test files.

Each list ships with the code (content/...) and can be edited in the portal;
edits are saved under DATA_DIR and win over the default until reset.
"""
import csv
import io
from urllib.parse import urlsplit

from . import config

WEBFILTER_COLUMNS = ["source", "group", "category_id", "category", "url"]
AV_COLUMNS = ["name", "format", "url"]
APP_COLUMNS = ["app", "category", "url", "headers"]
IPS_COLUMNS = ["group", "name", "location", "payload"]
SOURCES = {"fortiguard-test": "FortiGuard test pages", "common": "Common websites"}
AV_FORMATS = {"com": "Plain file", "txt": "Text file", "zip": "ZIP", "zip2": "Double ZIP"}
IPS_LOCATIONS = {"query": "Query string", "path": "URL path", "header": "Request header"}

LISTS = {
    "webfilter": {"title": "Web filtering URLs", "columns": WEBFILTER_COLUMNS,
                  "default": lambda: config.DEFAULT_WEBFILTER_URLS, "custom": lambda: config.WEBFILTER_URLS,
                  "download": "webfilter-urls.csv"},
    "antivirus": {"title": "Antivirus test files", "columns": AV_COLUMNS,
                  "default": lambda: config.DEFAULT_AV_FILES, "custom": lambda: config.AV_FILES,
                  "download": "antivirus-files.csv"},
    "appcontrol": {"title": "Application control list", "columns": APP_COLUMNS,
                   "default": lambda: config.DEFAULT_APP_LIST, "custom": lambda: config.APP_LIST,
                   "download": "appcontrol-apps.csv"},
    "ips": {"title": "IPS signature tests", "columns": IPS_COLUMNS,
            "default": lambda: config.DEFAULT_IPS_SIGNATURES, "custom": lambda: config.IPS_SIGNATURES,
            "download": "ips-signatures.csv"},
}


# ---------------------------------------------------------------- generic

def text(kind: str) -> str:
    custom = LISTS[kind]["custom"]()
    return (custom if custom.exists() else LISTS[kind]["default"]()).read_text()


def is_customized(kind: str = "webfilter") -> bool:
    return LISTS[kind]["custom"]().exists()


def save(kind: str, value: str) -> None:
    path = LISTS[kind]["custom"]()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.strip() + "\n")


def reset(kind: str = "webfilter") -> None:
    LISTS[kind]["custom"]().unlink(missing_ok=True)


def parse(kind: str, value: str) -> tuple[list[dict], list[str]]:
    return {"webfilter": parse_webfilter, "antivirus": parse_av,
            "appcontrol": parse_apps, "ips": parse_ips}[kind](value)


def items(kind: str) -> list[dict]:
    return parse(kind, text(kind))[0]


def _rows(value: str, columns: list[str]):
    reader = csv.DictReader(io.StringIO(value.strip()))
    if reader.fieldnames is None or [f.strip() for f in reader.fieldnames] != columns:
        return None
    out = []
    for line_no, raw in enumerate(reader, start=2):
        row = {k.strip(): (v or "").strip() for k, v in raw.items() if k}
        if any(row.values()):
            out.append((line_no, row))
    return out


def _url_ok(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme in ("http", "https") and bool(parts.hostname)


# ---------------------------------------------------------------- web filtering

def parse_webfilter(value: str) -> tuple[list[dict], list[str]]:
    """Parse and validate the URL CSV. Returns (rows, errors)."""
    lines = _rows(value, WEBFILTER_COLUMNS)
    if lines is None:
        return [], [f"The first line must be: {','.join(WEBFILTER_COLUMNS)}"]
    rows, errors, seen = [], [], set()
    for line_no, row in lines:
        problems = []
        if row["source"] not in SOURCES:
            problems.append(f"source must be one of {', '.join(SOURCES)}")
        if not row["category_id"].isdigit():
            problems.append("category_id must be a number")
        if not row["category"]:
            problems.append("category is empty")
        if not _url_ok(row["url"]):
            problems.append("url must start with http:// or https://")
        if (row["source"], row["url"]) in seen:
            problems.append("duplicate URL for this source")
        if problems:
            errors.append(f"Line {line_no}: " + "; ".join(problems))
            continue
        seen.add((row["source"], row["url"]))
        rows.append({**row, "category_id": int(row["category_id"])})
    if not rows and not errors:
        errors.append("No URLs found.")
    return rows, errors


def webfilter_text() -> str:
    return text("webfilter")


def webfilter_items() -> list[dict]:
    return items("webfilter")


def groups(rows: list[dict]) -> list[tuple[str, int]]:
    """Groups in file order with their category counts."""
    order: dict[str, set] = {}
    for it in rows:
        order.setdefault(it["group"], set()).add(it["category_id"])
    return [(g, len(c)) for g, c in order.items()]


def select_webfilter(rows: list[dict], sources: list[str], mode: str, chosen_groups: list[str]) -> list[dict]:
    """Pick the URLs for a run. Quick = first URL per category and source; Full = all."""
    picked, seen = [], set()
    for it in rows:
        if it["source"] not in sources or it["group"] not in chosen_groups:
            continue
        key = (it["source"], it["category_id"])
        if mode == "quick" and key in seen:
            continue
        seen.add(key)
        picked.append(it)
    return picked


# ---------------------------------------------------------------- antivirus

def parse_av(value: str) -> tuple[list[dict], list[str]]:
    lines = _rows(value, AV_COLUMNS)
    if lines is None:
        return [], [f"The first line must be: {','.join(AV_COLUMNS)}"]
    rows, errors, seen = [], [], set()
    for line_no, row in lines:
        problems = []
        if not row["name"]:
            problems.append("name is empty")
        if row["format"] not in AV_FORMATS:
            problems.append(f"format must be one of {', '.join(AV_FORMATS)}")
        if not _url_ok(row["url"]):
            problems.append("url must start with http:// or https://")
        if row["url"] in seen:
            problems.append("duplicate URL")
        if problems:
            errors.append(f"Line {line_no}: " + "; ".join(problems))
            continue
        seen.add(row["url"])
        parts = urlsplit(row["url"])
        rows.append({**row, "scheme": parts.scheme, "host": parts.hostname})
    if not rows and not errors:
        errors.append("No files found.")
    return rows, errors


def select_av(rows: list[dict], schemes: list[str], formats: list[str]) -> list[dict]:
    return [r for r in rows if r["scheme"] in schemes and r["format"] in formats]


# ---------------------------------------------------------------- application control

def parse_apps(value: str) -> tuple[list[dict], list[str]]:
    """Rows are requests; returns one entry per application with its steps in file order."""
    lines = _rows(value, APP_COLUMNS)
    if lines is None:
        return [], [f"The first line must be: {','.join(APP_COLUMNS)}"]
    apps: dict[str, dict] = {}
    errors = []
    for line_no, row in lines:
        problems = []
        if not row["app"]:
            problems.append("app is empty")
        if not _url_ok(row["url"]):
            problems.append("url must start with http:// or https://")
        headers = [h.strip() for h in row.get("headers", "").split("|") if h.strip()]
        if any(":" not in h or "\n" in h or "\r" in h for h in headers):
            problems.append("headers must look like 'Name: value', separated by |")
        if problems:
            errors.append(f"Line {line_no}: " + "; ".join(problems))
            continue
        app = apps.setdefault(row["app"], {"app": row["app"], "category": row["category"], "steps": []})
        if len(app["steps"]) >= 10:
            errors.append(f"Line {line_no}: at most 10 requests per application")
            continue
        app["steps"].append({"url": row["url"], "headers": headers})
    rows = list(apps.values())
    if not rows and not errors:
        errors.append("No applications found.")
    return rows, errors


# ---------------------------------------------------------------- IPS

def parse_ips(value: str) -> tuple[list[dict], list[str]]:
    """Parse and validate the IPS signature CSV. Returns (rows, errors)."""
    lines = _rows(value, IPS_COLUMNS)
    if lines is None:
        return [], [f"The first line must be: {','.join(IPS_COLUMNS)}"]
    rows, errors, seen = [], [], set()
    for line_no, row in lines:
        problems = []
        if not row["group"]:
            problems.append("group is empty")
        if not row["name"]:
            problems.append("name is empty")
        if row["location"] not in IPS_LOCATIONS:
            problems.append(f"location must be one of {', '.join(IPS_LOCATIONS)}")
        if not row["payload"]:
            problems.append("payload is empty")
        if row["location"] == "path" and row["payload"] and not row["payload"].startswith("/"):
            problems.append("a path payload must start with /")
        if row["location"] == "header" and ":" not in row["payload"]:
            problems.append("a header payload must look like 'Name: value'")
        if (row["group"], row["name"], row["payload"]) in seen:
            problems.append("duplicate case")
        if problems:
            errors.append(f"Line {line_no}: " + "; ".join(problems))
            continue
        seen.add((row["group"], row["name"], row["payload"]))
        rows.append(row)
    if not rows and not errors:
        errors.append("No IPS test cases found.")
    return rows, errors


def ips_families(rows: list[dict]) -> list[str]:
    """Attack families in file order."""
    out: list[str] = []
    for r in rows:
        if r["group"] not in out:
            out.append(r["group"])
    return out


def select_ips(rows: list[dict], families: list[str]) -> list[dict]:
    return [r for r in rows if r["group"] in families]
