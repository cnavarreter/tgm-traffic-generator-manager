"""Scheduled test runs and data retention (M6).

A background thread in the portal process wakes up every few seconds, starts the
schedules that are due and, once an hour, deletes results and job logs older
than the retention period. tick() and cleanup() are plain functions so tests can
call them directly.
"""
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta

from . import db, generators, profiles, testruns

log = logging.getLogger("trafficgen.scheduler")
TICK_SECONDS = 15
EVERY_CHOICES = [5, 10, 15, 30, 60, 120, 240, 720, 1440]
_thread: threading.Thread | None = None
_stop = threading.Event()
_tick_lock = threading.Lock()


# ---------------------------------------------------------------- time window

def _minutes(hhmm: str) -> int:
    h, m = hhmm.split(":")
    return int(h) * 60 + int(m)


def valid_hhmm(value: str) -> bool:
    try:
        h, m = value.split(":")
        return len(m) == 2 and 0 <= int(h) <= 23 and 0 <= int(m) <= 59
    except ValueError:
        return False


def in_window(sch, when: float) -> bool:
    if not sch["window_start"] or not sch["window_end"]:
        return True
    t = datetime.fromtimestamp(when)
    now, start, end = t.hour * 60 + t.minute, _minutes(sch["window_start"]), _minutes(sch["window_end"])
    if start == end:
        return True
    return start <= now < end if start < end else (now >= start or now < end)   # e.g. 22:00-06:00


def next_time(sch, after: float) -> float:
    """First moment after `after` that is a whole multiple of the interval and inside the window."""
    step = sch["every_min"] * 60
    # Align to the interval (every 15 min -> :00, :15, ...) in local time, so runs are predictable.
    base = datetime.fromtimestamp(after).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    candidate = base + ((after - base) // step + 1) * step
    for _ in range(2 * 24 * 60 // max(sch["every_min"], 1) + 2):
        if in_window(sch, candidate):
            return candidate
        if sch["window_start"]:
            # Jump to the next window start instead of stepping through the night.
            day = datetime.fromtimestamp(candidate)
            start = day.replace(hour=_minutes(sch["window_start"]) // 60, minute=_minutes(sch["window_start"]) % 60,
                                second=0, microsecond=0)
            if start.timestamp() <= candidate:
                start += timedelta(days=1)
            return start.timestamp()
        candidate += step
    return candidate


# ---------------------------------------------------------------- storage

def all_schedules():
    with db.session() as conn:
        return conn.execute(
            "SELECT s.*, p.name AS profile_name, r.state AS last_state FROM schedules s "
            "LEFT JOIN profiles p ON p.id = s.profile_id LEFT JOIN test_runs r ON r.id = s.last_run_id "
            "ORDER BY s.name").fetchall()


def get(schedule_id: int):
    with db.session() as conn:
        return conn.execute("SELECT * FROM schedules WHERE id=?", (schedule_id,)).fetchone()


def validate(form: dict, schedule_id: int | None = None) -> tuple[dict, dict]:
    errors: dict[str, str] = {}
    name = form.get("name", "").strip()
    if not name:
        errors["name"] = "Give the schedule a name."
    else:
        with db.session() as conn:
            other = conn.execute("SELECT id FROM schedules WHERE name=?", (name,)).fetchone()
        if other and other["id"] != schedule_id:
            errors["name"] = "Another schedule has this name."
    profile = profiles.get(int(form["profile_id"])) if str(form.get("profile_id", "")).isdigit() else None
    if not profile:
        errors["profile_id"] = "Choose a test profile."
    every = str(form.get("every_min", "")).strip()
    if not every.isdigit() or not 5 <= int(every) <= 10080:
        errors["every_min"] = "Run every 5 minutes to 7 days (10080 minutes)."
    start, end = form.get("window_start", "").strip(), form.get("window_end", "").strip()
    if bool(start) != bool(end):
        errors["window"] = "Give both a start and an end time, or neither."
    elif start and not (valid_hhmm(start) and valid_hhmm(end)):
        errors["window"] = "Times are HH:MM, e.g. 08:00 and 18:00."
    gen_ids = form.get("generator_ids", [])
    if form.get("all_generators"):
        gen_ids = "all"
    elif not gen_ids:
        errors["generators"] = "Select at least one generator, or All ready generators."
    clean = {"name": name, "profile_id": profile["id"] if profile else None, "every_min": int(every) if every.isdigit() else 0,
             "window_start": start, "window_end": end, "enabled": 1 if form.get("enabled") else 0,
             "generator_ids": gen_ids if gen_ids == "all" else [int(i) for i in gen_ids if str(i).isdigit()]}
    return clean, errors


def save(clean: dict, username: str, schedule_id: int | None = None) -> int:
    nxt = next_time(clean, time.time()) if clean["enabled"] else None
    values = (clean["name"], clean["profile_id"], json.dumps(clean["generator_ids"]), clean["every_min"],
              clean["window_start"], clean["window_end"], clean["enabled"], nxt)
    with db.session() as conn:
        if schedule_id:
            conn.execute("UPDATE schedules SET name=?, profile_id=?, generator_ids=?, every_min=?, window_start=?, "
                         "window_end=?, enabled=?, next_run_at=? WHERE id=?", (*values, schedule_id))
            return schedule_id
        return conn.execute(
            "INSERT INTO schedules(name, profile_id, generator_ids, every_min, window_start, window_end, enabled, "
            "next_run_at, username, created) VALUES (?,?,?,?,?,?,?,?,?,?)", (*values, username, time.time())).lastrowid


def set_enabled(schedule_id: int, enabled: bool) -> None:
    sch = get(schedule_id)
    if sch:
        nxt = next_time(sch, time.time()) if enabled else None
        with db.session() as conn:
            conn.execute("UPDATE schedules SET enabled=?, next_run_at=? WHERE id=?", (int(enabled), nxt, schedule_id))


def delete(schedule_id: int) -> None:
    with db.session() as conn:
        conn.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))


def schedule_generators(sch) -> list:
    ids = json.loads(sch["generator_ids"])
    gens = generators.all_generators()
    return gens if ids == "all" else [g for g in gens if g["id"] in ids]


def _note(sch_id: int, message: str, **values) -> None:
    cols = "".join(f", {k}=?" for k in values)
    with db.session() as conn:
        conn.execute(f"UPDATE schedules SET last_message=?{cols} WHERE id=?", (message, *values.values(), sch_id))


# ---------------------------------------------------------------- running

def run_now(sch, now: float | None = None) -> int | None:
    """Start one run of a schedule. Returns the run id, or None when the turn is skipped."""
    now = now or time.time()
    if sch["last_run_id"]:
        last = testruns.get_run(sch["last_run_id"])[0]
        if last and last["state"] == "running":
            testruns.refresh(last["id"])
            last = testruns.get_run(sch["last_run_id"])[0]
        if last and last["state"] == "running":
            _note(sch["id"], f"Skipped at {datetime.fromtimestamp(now):%H:%M}: run #{last['id']} was still running.")
            return None
    profile = profiles.get(sch["profile_id"])
    if not profile:
        _note(sch["id"], "Skipped: its test profile was deleted. Edit the schedule.")
        return None
    gens = [g for g in schedule_generators(sch) if g["status"] == "ready"]
    if not gens:
        _note(sch["id"], f"Skipped at {datetime.fromtimestamp(now):%H:%M}: no ready generators.")
        return None
    selections, volume, errors = profiles.build(profile["sel"])
    if errors:
        _note(sch["id"], "Skipped: " + " ".join(errors.values()))
        return None
    run_id = testruns.start(gens, selections, f"schedule: {sch['name']}", volume,
                            title_prefix=f"{sch['name']} · ", schedule_id=sch["id"])
    _note(sch["id"], f"Started run #{run_id} on {len(gens)} generator(s).", last_run_id=run_id, last_run_at=now)
    return run_id


def tick(now: float | None = None) -> list[int]:
    """Start every enabled schedule that is due. Returns the started run ids."""
    now = now or time.time()
    started = []
    with _tick_lock:
        with db.session() as conn:
            due = conn.execute("SELECT * FROM schedules WHERE enabled=1 AND next_run_at IS NOT NULL "
                               "AND next_run_at <= ?", (now,)).fetchall()
        for sch in due:
            with db.session() as conn:
                conn.execute("UPDATE schedules SET next_run_at=? WHERE id=?", (next_time(sch, now), sch["id"]))
            try:
                run_id = run_now(sch, now)
            except Exception as exc:  # never let one schedule stop the others
                log.exception("schedule %s failed", sch["name"])
                _note(sch["id"], f"Error: {exc}")
                continue
            if run_id:
                started.append(run_id)
    return started


def cleanup(now: float | None = None) -> dict:
    """Delete results, finished runs and job logs older than retention_days."""
    now = now or time.time()
    try:
        days = int(db.get_settings().get("retention_days") or 90)
    except ValueError:
        days = 90
    if days <= 0:
        return {}
    cutoff = now - days * 86400
    with db.session() as conn:
        runs = [r["id"] for r in conn.execute(
            "SELECT id FROM test_runs WHERE state='done' AND COALESCE(finished, created) < ?", (cutoff,))]
        logs = conn.execute("SELECT id, log_path FROM jobs WHERE state NOT IN ('queued', 'running') "
                            "AND COALESCE(finished, created) < ?", (cutoff,)).fetchall()
        n_results = 0
        for i in range(0, len(runs), 500):
            chunk = runs[i:i + 500]
            marks = ",".join("?" * len(chunk))
            n_results += conn.execute(f"DELETE FROM results WHERE run_id IN ({marks})", chunk).rowcount
            conn.execute(f"DELETE FROM test_run_generators WHERE run_id IN ({marks})", chunk)
            conn.execute(f"DELETE FROM test_runs WHERE id IN ({marks})", chunk)
        conn.executemany("DELETE FROM jobs WHERE id=?", [(j["id"],) for j in logs])
        conn.execute("UPDATE generators SET last_job_id=NULL WHERE last_job_id NOT IN (SELECT id FROM jobs)")
    for j in logs:
        try:
            os.unlink(j["log_path"])
        except OSError:
            pass
    out = {"runs": len(runs), "results": n_results, "jobs": len(logs)}
    if any(out.values()):
        db.log_activity(None, "Old data removed",
                        f"{out['runs']} runs, {out['results']} results, {out['jobs']} job logs older than {days} days")
    return out


def _loop() -> None:
    last_cleanup = 0.0
    while not _stop.wait(TICK_SECONDS):
        try:
            tick()
            if time.time() - last_cleanup > 3600:
                cleanup()
                last_cleanup = time.time()
        except Exception:
            log.exception("scheduler tick failed")


def start_background() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    # Schedules that fell due while the portal was down run at their next slot, not all at once.
    with db.session() as conn:
        for sch in conn.execute("SELECT * FROM schedules WHERE enabled=1").fetchall():
            if not sch["next_run_at"] or sch["next_run_at"] < time.time():
                conn.execute("UPDATE schedules SET next_run_at=? WHERE id=?", (next_time(sch, time.time()), sch["id"]))
    _thread = threading.Thread(target=_loop, name="scheduler", daemon=True)
    _thread.start()


def stop_background() -> None:
    _stop.set()
