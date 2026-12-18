"""Test selections (the Run tests form) and saved test profiles (spec §8.4, M6).

A selection is a plain dict, the same shape as the Run tests form without the
generators. Lists that hold ["*"] mean "everything in the current test content",
so a profile such as Full keeps covering URLs or applications added later.
"""
import json
import random
import time

from . import content, db, testruns

ALL = ["*"]
LIST_KEYS = ("groups", "formats", "apps", "families")
DEFAULT = {
    "tests": ["webfilter"], "sources": ["fortiguard-test"], "mode": "quick", "groups": ALL,
    "schemes": ["http", "https"], "formats": ALL, "apps": ALL, "families": ALL,
    "source_mode": "rotate", "repeat": "1", "parallel": "1", "sample": "0",
}
BUILTIN = {
    "Quick": {**DEFAULT, "tests": ["webfilter", "antivirus", "appcontrol"], "schemes": ["http"],
              "formats": ["com", "zip"], "apps": "first5"},
    "Full": {**DEFAULT, "tests": ["webfilter", "antivirus", "appcontrol", "ips"], "mode": "full",
             "sources": list(content.SOURCES)},
    "Background": {**DEFAULT, "tests": ["webfilter", "antivirus", "appcontrol", "ips"], "mode": "full",
                   "sources": list(content.SOURCES), "sample": "10"},
}
BUILTIN_NOTES = {
    "Quick": "One URL per category, the plain and ZIP EICAR files over HTTP, 5 applications. Checks a policy change.",
    "Full": "Every URL, every EICAR file, every application and every IPS signature.",
    "Background": "10 random picks from each list every run. Meant for schedules that keep logs and FortiView busy.",
}


def all_values(key: str) -> list[str]:
    if key == "groups":
        return [g for g, _ in content.groups(content.webfilter_items())]
    if key == "formats":
        return list(content.AV_FORMATS)
    if key == "families":
        return content.ips_families(content.items("ips"))
    return [a["app"] for a in content.items("appcontrol")]


def expand(sel: dict) -> dict:
    """Replace "*" markers with the current content (for the form and for running)."""
    out = {**DEFAULT, **sel}
    for key in LIST_KEYS:
        if out[key] == "first5":
            out[key] = all_values(key)[:5]
        elif list(out[key]) == ALL:
            out[key] = all_values(key)
    return out


def compress(sel: dict) -> dict:
    """Store "everything" as "*" so the profile follows future content changes."""
    out = {k: sel[k] for k in DEFAULT if k in sel}
    for key in LIST_KEYS:
        if key in out and set(out[key]) >= set(all_values(key)):
            out[key] = ALL
    return out


def from_form(raw) -> dict:
    """Selection from a submitted Run tests form (a multidict)."""
    tests = [t for t in raw.getlist("tests") if t in testruns.TEST_TYPES]
    if not tests and raw.get("test") in testruns.TEST_TYPES:      # older single-test form
        tests = [raw.get("test")]
    return {
        "tests": tests,
        "sources": [s for s in raw.getlist("sources") if s in content.SOURCES],
        "mode": raw.get("mode") if raw.get("mode") in ("quick", "full") else "quick",
        "groups": raw.getlist("groups"),
        "schemes": [s for s in raw.getlist("schemes") if s in ("http", "https")],
        "formats": [f for f in raw.getlist("formats") if f in content.AV_FORMATS],
        "apps": raw.getlist("apps"),
        "families": raw.getlist("families"),
        "source_mode": raw.get("source_mode") if raw.get("source_mode") in testruns.SOURCE_MODES else "rotate",
        "repeat": (raw.get("repeat") or "1").strip(),
        "parallel": (raw.get("parallel") or "1").strip(),
        "sample": (raw.get("sample") or "0").strip(),
    }


def _number(value, low, high) -> int | None:
    value = str(value).strip()
    return int(value) if value.isdigit() and low <= int(value) <= high else None


def build(sel: dict, rng: random.Random | None = None) -> tuple[list, dict, dict]:
    """Return (selections for testruns.start, volume, errors) for a selection."""
    sel = expand(sel)
    errors: dict[str, str] = {}
    repeat, parallel, sample = (_number(sel["repeat"], 1, 100), _number(sel["parallel"], 1, 20),
                                _number(sel["sample"], 0, 10000))
    if repeat is None:
        errors["repeat"] = "Repeat must be a whole number from 1 to 100."
    if parallel is None:
        errors["parallel"] = "Parallel requests must be a whole number from 1 to 20."
    if sample is None:
        errors["sample"] = "Random pick must be a whole number (0 = everything selected)."
    tests = sel["tests"]
    if not tests:
        errors["tests"] = "Select at least one test."

    rng = rng or random.Random()

    def pick(items):
        return sorted(rng.sample(items, sample), key=items.index) if sample and len(items) > sample else items

    selections = []
    if "webfilter" in tests:
        if not sel["sources"]:
            errors["sources"] = "Web filtering: select at least one URL source."
        if not sel["groups"]:
            errors["groups"] = "Web filtering: select at least one category group."
        items = content.select_webfilter(content.webfilter_items(), sel["sources"], sel["mode"], sel["groups"])
        if sel["sources"] and sel["groups"] and not items:
            errors["groups"] = "Web filtering: no URLs match this selection."
        selections.append(("webfilter", pick(items),
                           {"sources": sel["sources"], "mode": sel["mode"], "groups": sel["groups"]}))
    if "antivirus" in tests:
        if not sel["schemes"]:
            errors["schemes"] = "Antivirus: select HTTP, HTTPS or both."
        if not sel["formats"]:
            errors["formats"] = "Antivirus: select at least one file format."
        items = content.select_av(content.items("antivirus"), sel["schemes"], sel["formats"])
        if sel["schemes"] and sel["formats"] and not items:
            errors["formats"] = "Antivirus: no files match this selection."
        selections.append(("antivirus", pick(items), {"schemes": sel["schemes"], "formats": sel["formats"]}))
    if "appcontrol" in tests:
        items = [a for a in content.items("appcontrol") if a["app"] in sel["apps"]]
        if not items:
            errors["apps"] = "Application control: select at least one application."
        items = pick(items)
        selections.append(("appcontrol", items, {"apps": [a["app"] for a in items]}))
    if "ips" in tests:
        if not sel["families"]:
            errors["families"] = "IPS: select at least one attack family."
        items = content.select_ips(content.items("ips"), sel["families"])
        if sel["families"] and not items:
            errors["families"] = "IPS: no signatures match this selection."
        items = pick(items)
        selections.append(("ips", items, {"families": sorted({i["group"] for i in items})}))
    volume = {"source_mode": sel["source_mode"], "repeat": repeat or 1, "parallel": parallel or 1}
    if sample:
        volume["sample"] = sample
    return selections, volume, errors


def describe(sel: dict) -> str:
    sel = expand(sel)
    parts = [testruns.TEST_TYPES[t] for t in testruns.TEST_ORDER if t in sel["tests"]]
    extra = []
    if str(sel["sample"]) not in ("", "0"):
        extra.append(f"{sel['sample']} random picks per test")
    if str(sel["repeat"]) != "1":
        extra.append(f"{sel['repeat']} rounds")
    if sel["source_mode"] != "rotate":
        extra.append(testruns.SOURCE_MODES[sel["source_mode"]].lower())
    return " + ".join(parts) + (" · " + ", ".join(extra) if extra else "")


# ---------------------------------------------------------------- saved profiles

def seed() -> None:
    """Create the built-in profiles once (deleting one later is respected)."""
    if db.get_settings().get("profiles_seeded") == "1":
        return
    now = time.time()
    with db.session() as conn:
        for name, sel in BUILTIN.items():
            conn.execute("INSERT OR IGNORE INTO profiles(name, selection, note, builtin, created, updated) "
                         "VALUES (?, ?, ?, 1, ?, ?)", (name, json.dumps(sel), BUILTIN_NOTES[name], now, now))
    db.set_settings(profiles_seeded="1")


def all_profiles():
    with db.session() as conn:
        return conn.execute("SELECT * FROM profiles ORDER BY builtin DESC, name").fetchall()


def get(profile_id) -> dict | None:
    with db.session() as conn:
        row = conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
    return {**dict(row), "sel": json.loads(row["selection"])} if row else None


def save(name: str, sel: dict) -> int:
    """Create or overwrite the profile with this name; returns its id."""
    now = time.time()
    with db.session() as conn:
        conn.execute(
            "INSERT INTO profiles(name, selection, note, builtin, created, updated) VALUES (?, ?, '', 0, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET selection=excluded.selection, updated=excluded.updated",
            (name, json.dumps(compress(sel)), now, now))
        return conn.execute("SELECT id FROM profiles WHERE name=?", (name,)).fetchone()["id"]


def delete(profile_id: int) -> None:
    with db.session() as conn:
        conn.execute("DELETE FROM profiles WHERE id=?", (profile_id,))
