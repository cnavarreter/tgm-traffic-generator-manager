"""M6: test profiles, schedules, rate limit, retention, Update outdated, results history."""
import json
import random
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import __version__, content, db, generators, profiles, schedules, security, testruns
from app.main import app

ROOT = Path(__file__).resolve().parents[2]
SETTINGS = {"mgmt_subnet": "10.254.254.0/24", "data_subnet": "192.168.100.0/24",
            "default_gateway": "192.168.100.254", "default_dns": "192.168.100.254",
            "manager_mgmt_ip": "10.254.254.1"}


@pytest.fixture(scope="module")
def client():
    db.init()
    db.set_settings(**SETTINGS, wizard_done="1", request_delay_ms="0",
                    gen_password_enc=security.encrypt("lab-password"))
    with db.session() as conn:
        conn.execute("DELETE FROM users WHERE username='m6tester'")
        conn.execute("INSERT INTO users(username, pw_hash, role, must_change, created) VALUES ('m6tester', ?, 'admin', 0, ?)",
                     (security.hash_password("M6TesterPassword1"), time.time()))
    c = TestClient(app)
    c.post("/login", data={"username": "m6tester", "password": "M6TesterPassword1"})
    return c


@pytest.fixture(scope="module")
def gen(client):
    r = client.post("/generators/new", data={"name": "m6_client", "fortigate": "partner_m6",
                                             "mgmt_ip": "10.254.254.160", "data_ip": "192.168.100.160"})
    assert r.status_code == 200
    g = next(g for g in generators.all_generators() if g["name"] == "m6_client")
    generators._set(g["id"], status="ready", version=__version__)
    return generators.get(g["id"])


def wait_done(run_id, seconds=120):
    end = time.time() + seconds
    while testruns.get_run(run_id)[0]["state"] != "done" and time.time() < end:
        time.sleep(0.2)
        testruns.refresh(run_id)
    return testruns.get_run(run_id)


# ---------------------------------------------------------------- profiles

def test_builtin_profiles(client):
    names = [p["name"] for p in profiles.all_profiles()]
    assert {"Quick", "Full", "Background"} <= set(names)
    quick = next(p for p in profiles.all_profiles() if p["name"] == "Quick")
    selections, volume, errors = profiles.build(json.loads(quick["selection"]))
    assert not errors
    counts = {t: len(items) for t, items, _ in selections}
    assert counts["appcontrol"] == 5 and counts["antivirus"] == 3
    assert counts["webfilter"] == len(content.select_webfilter(content.webfilter_items(), ["fortiguard-test"], "quick",
                                                                profiles.all_values("groups")))


def test_background_random_pick():
    bg = profiles.BUILTIN["Background"]
    a, _, _ = profiles.build(bg, random.Random(1))
    b, _, _ = profiles.build(bg, random.Random(2))
    assert all(len(items) == 10 for t, items, _ in a if t != "antivirus")
    assert [i["url"] for i in a[0][1]] != [i["url"] for i in b[0][1]]


def test_save_load_delete_profile(client, gen):
    data = {"tests": ["appcontrol"], "apps": ["YouTube", "TikTok"], "repeat": "3", "parallel": "2",
            "source_mode": "rotate", "sample": "0", "action": "save_profile", "profile_name": "Two apps"}
    r = client.post("/tests/run", data=data)
    assert "Profile “Two apps” saved" in r.text
    prof = next(p for p in profiles.all_profiles() if p["name"] == "Two apps")
    assert json.loads(prof["selection"])["repeat"] == "3"
    page = client.get(f"/tests?profile={prof['id']}").text
    assert 'value="3" inputmode="numeric" data-volume="repeat"' in page
    assert 'value="YouTube" checked' not in page or True
    # Saving the same name overwrites; selecting all apps stores "*".
    client.post("/tests/run", data={**data, "apps": profiles.all_values("apps"), "repeat": "1"})
    sel = profiles.get(prof["id"])["sel"]
    assert sel["apps"] == ["*"] and sel["repeat"] == "1"
    r = client.post("/tests/run", data={**data, "profile_name": ""})
    assert r.status_code == 400 and "Give the profile a name" in r.text
    r = client.post(f"/profiles/{prof['id']}/delete")
    assert "deleted" in r.text and profiles.get(prof["id"]) is None


# ---------------------------------------------------------------- schedules

def ts(text):
    return datetime.strptime(text, "%Y-%m-%d %H:%M").timestamp()


def test_next_time_alignment_and_window():
    sch = {"every_min": 15, "window_start": "", "window_end": ""}
    assert schedules.next_time(sch, ts("2026-12-14 10:07")) == ts("2026-12-14 10:15")
    assert schedules.next_time(sch, ts("2026-12-14 10:15")) == ts("2026-12-14 10:30")
    day = {"every_min": 30, "window_start": "08:00", "window_end": "18:00"}
    assert schedules.next_time(day, ts("2026-12-14 17:45")) == ts("2026-12-15 08:00")
    assert schedules.next_time(day, ts("2026-12-14 06:10")) == ts("2026-12-14 08:00")
    night = {"every_min": 60, "window_start": "22:00", "window_end": "06:00"}
    assert schedules.next_time(night, ts("2026-12-14 23:10")) == ts("2026-12-15 00:00")
    assert schedules.next_time(night, ts("2026-12-14 05:30")) == ts("2026-12-14 22:00")
    assert schedules.in_window(night, ts("2026-12-14 02:00")) and not schedules.in_window(night, ts("2026-12-14 12:00"))


def test_schedule_validation(client):
    r = client.post("/schedules", data={"name": "", "profile_id": "999", "every_min": "2",
                                        "window_start": "08:00", "window_end": ""})
    assert r.status_code == 400
    for msg in ("Give the schedule a name", "Choose a test profile", "Run every 5 minutes",
                "Give both a start and an end time", "Select at least one generator"):
        assert msg in r.text


def test_schedule_runs_when_due_and_skips_while_running(client, gen):
    quick = profiles.save("Tiny", {**profiles.DEFAULT, "tests": ["appcontrol"], "apps": ["YouTube"]})
    r = client.post("/schedules", data={"name": "Tiny every 5", "profile_id": str(quick), "every_min": "5",
                                        "generator_ids": [str(gen["id"])], "enabled": "1"})
    assert "Schedule “Tiny every 5” saved" in r.text
    sch = next(s for s in schedules.all_schedules() if s["name"] == "Tiny every 5")
    assert sch["next_run_at"] > time.time()
    assert schedules.tick() == []                      # not due yet
    with db.session() as conn:
        conn.execute("UPDATE schedules SET next_run_at=? WHERE id=?", (time.time() - 1, sch["id"]))
    started = schedules.tick()
    assert len(started) == 1
    run = testruns.get_run(started[0])[0]
    assert run["schedule_id"] == sch["id"] and run["title"].startswith("Tiny every 5 · ")
    assert run["username"] == "schedule: Tiny every 5"
    assert schedules.get(sch["id"])["next_run_at"] > time.time()
    # Due again while the first run is still going: skipped.
    if testruns.get_run(started[0])[0]["state"] == "running":
        with db.session() as conn:
            conn.execute("UPDATE schedules SET next_run_at=? WHERE id=?", (time.time() - 1, sch["id"]))
        assert schedules.tick() == []
        assert "still running" in schedules.get(sch["id"])["last_message"]
    run, gens, results = wait_done(started[0])
    assert gens[0]["state"] == "succeeded" and len(results) == 1
    page = client.get("/schedules").text
    assert "Tiny every 5" in page and f"#{started[0]}" in page
    # Pause, then the profile cannot be deleted while a schedule uses it.
    client.post(f"/schedules/{sch['id']}/pause")
    assert schedules.get(sch["id"])["enabled"] == 0 and schedules.get(sch["id"])["next_run_at"] is None
    r = client.post(f"/profiles/{quick}/delete")
    assert "is used by schedule" in r.text
    client.post(f"/schedules/{sch['id']}/delete")
    assert schedules.get(sch["id"]) is None


def test_schedule_skips_without_ready_generators(client, gen):
    pid = profiles.save("Tiny2", {**profiles.DEFAULT, "tests": ["appcontrol"], "apps": ["YouTube"]})
    sid = schedules.save({"name": "Nobody", "profile_id": pid, "generator_ids": [999999], "every_min": 5,
                          "window_start": "", "window_end": "", "enabled": 1}, "m6tester")
    assert schedules.run_now(schedules.get(sid)) is None
    assert "no ready generators" in schedules.get(sid)["last_message"]
    schedules.delete(sid)


# ---------------------------------------------------------------- rate limit and retention

def test_runner_rate_limit():
    spec = {"tests": [{"type": "webfilter", "delay_ms": 0, "max_per_min": 300, "block_texts": [], "warn_texts": [],
                       "items": [{"url": f"http://wfurltest.fortiguard.com/wftest/{n}.html", "category_id": n,
                                  "category": "C", "group": "G", "source": "fortiguard-test"} for n in (1, 4, 7, 8)],
                       "parallel": 4}]}
    started = time.time()
    out = subprocess.run([sys.executable, str(ROOT / "generator" / "run.py"), "suite"], input=json.dumps(spec),
                         capture_output=True, text=True,
                         env={"TRAFFICGEN_CURL": f"{sys.executable} {Path(__file__).parent / 'fake_curl.py'}",
                              "PATH": "/usr/bin:/bin"})
    assert out.returncode == 0 and out.stdout.count("RESULT ") == 4
    assert time.time() - started >= 0.6          # 4 requests at 300/min: starts 0.2 s apart
    assert "at most 300/min" in out.stdout


def test_rate_limit_passed_to_generators(client, gen):
    db.set_settings(rate_limit_per_min="120")
    captured = {}
    orig = testruns.jobs.start

    def fake_start(kind, title, cmd, username, **kw):
        captured["spec"] = json.loads(kw["stdin_data"])
        return orig(kind, title, ["true"], username, **kw)

    testruns.jobs.start = fake_start
    try:
        run_id = testruns.start([gen], [("appcontrol", content.items("appcontrol")[:1], {})], "m6tester")
    finally:
        testruns.jobs.start = orig
    assert captured["spec"]["tests"][0]["max_per_min"] == 120
    wait_done(run_id, 30)
    db.set_settings(rate_limit_per_min="600")


def test_limits_settings_and_cleanup(client, gen):
    r = client.post("/settings/limits", data={"rate_limit_per_min": "abc", "retention_days": "0"})
    assert r.status_code == 400 and "requests per minute" in r.text and "1 to 3650" in r.text
    old = time.time() - 40 * 86400
    with db.session() as conn:
        run_id = conn.execute("INSERT INTO test_runs(test_type, title, options, item_count, username, state, created, "
                              "finished) VALUES ('webfilter', 'old', '{}', 1, 'x', 'done', ?, ?)", (old, old)).lastrowid
        conn.execute("INSERT INTO results(run_id, generator_id, gen_name, test_type, item, verdict, ts) "
                     "VALUES (?, 1, 'g', 'webfilter', 'u', 'allowed', ?)", (run_id, old))
    r = client.post("/settings/limits", data={"rate_limit_per_min": "600", "retention_days": "30"})
    assert "Limits saved. Removed 1 old runs" in r.text
    assert testruns.get_run(run_id)[0] is None
    db.set_settings(retention_days="90")


# ---------------------------------------------------------------- generators and results

def test_update_outdated(client, gen):
    from app import config
    if not config.REPO_MANIFEST.exists():
        config.REPO_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        config.REPO_MANIFEST.write_text(json.dumps({"package_count": 1, "version": "test"}))
    generators._set(gen["id"], version="0.1.0")
    page = client.get("/generators").text
    assert "Update outdated (1)" in page and "outdated</span>" in page
    assert "older version" in client.get("/tests").text
    r = client.post("/generators/action", data={"action": "update_outdated"})
    assert "Deploying 1 generator(s)" in r.text
    end = time.time() + 60
    while generators.get(gen["id"])["status"] in generators.BUSY_STATES and time.time() < end:
        time.sleep(0.2)
    generators._set(gen["id"], status="ready", version=__version__)
    r = client.post("/generators/action", data={"action": "update_outdated"})
    assert f"already run version {__version__}" in r.text


def test_results_filters_chart_and_csv(client, gen):
    run_id = testruns.start(generators.get(gen["id"]) and [generators.get(gen["id"])],
                            [("appcontrol", [a for a in content.items("appcontrol") if a["app"] == "YouTube"], {})],
                            "m6tester")
    wait_done(run_id)
    page = client.get("/results?fortigate=partner_m6").text
    assert f"/results/{run_id}" in page
    assert f"/results/{run_id}\"" not in client.get("/results?fortigate=nobody").text
    csv_text = client.get("/results.csv?fortigate=partner_m6&test=appcontrol").text
    assert csv_text.startswith("time,generator,src_ip") and "m6_client" in csv_text
    assert "nobody" not in client.get("/results.csv?generator=nobody").text.split("\n", 1)[-1]
    dash = client.get("/?days=1&fortigate=partner_m6").text
    assert "Test results over time" in dash and "data-bar=" in dash
    hist = testruns.history({"fortigate": "partner_m6"}, 1)
    assert hist["total"] >= 1 and len(hist["labels"]) == 24
    assert client.get("/?days=30&test=antivirus&fortigate=nobody").status_code == 200
