"""M5: application control runs. Uses fake_ssh.py + fake_curl.py."""
import base64
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config, content, db, generators, security, testruns
from app.main import app

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "generator" / "run.py"
FAKE_CURL = f"{sys.executable} {Path(__file__).parent / 'fake_curl.py'}"


@pytest.fixture(scope="module")
def client():
    db.init()
    db.set_settings(mgmt_subnet="10.254.254.0/24", data_subnet="192.168.100.0/24",
                    default_gateway="192.168.100.254", default_dns="192.168.100.254",
                    manager_mgmt_ip="10.254.254.1", wizard_done="1", request_delay_ms="0",
                    app_block_page_text=config.DEFAULT_SETTINGS["app_block_page_text"],
                    gen_password_enc=security.encrypt("lab-password"))
    with db.session() as conn:
        conn.execute("DELETE FROM users WHERE username='apptester'")
        conn.execute("INSERT INTO users(username, pw_hash, role, must_change, created) VALUES ('apptester', ?, 'admin', 0, ?)",
                     (security.hash_password("AppTesterPassword1"), time.time()))
    c = TestClient(app)
    c.post("/login", data={"username": "apptester", "password": "AppTesterPassword1"})
    return c


def make_ready(name, octet):
    for g in generators.all_generators():
        if g["name"] == name:
            return g["id"]
    gen_id = generators.create({"name": name, "hostname": generators.hostname_for(name), "fortigate": "fgt",
                                "mgmt_ip": f"10.254.254.{octet}", "data_ip": f"192.168.100.{octet}",
                                "gateway": "192.168.100.254", "dns": "192.168.100.254"})
    generators._set(gen_id, status="ready")
    return gen_id


def test_default_app_list():
    apps, errors = content.parse_apps(config.DEFAULT_APP_LIST.read_text())
    assert not errors and len(apps) == 17
    doh = next(a for a in apps if a["app"] == "DNS over HTTPS")
    assert doh["steps"][0]["headers"] == ["accept: application/dns-json"]


def test_parse_app_errors():
    _, errors = content.parse_apps("app,category,url,headers\n,x,ftp://a,\nA,x,https://a/,nocolon\n")
    assert "app is empty" in errors[0] and "url must start" in errors[0]
    assert "headers must look like" in errors[1]


def run_runner(apps):
    spec = {"items": apps, "block_texts": ["Application Blocked"], "delay_ms": 0}
    out = subprocess.run([sys.executable, str(RUNNER), "appcontrol", "--spec-b64",
                          base64.b64encode(json.dumps(spec).encode()).decode()],
                         capture_output=True, text=True, env={"TRAFFICGEN_CURL": FAKE_CURL, "PATH": "/usr/bin:/bin"})
    assert out.returncode == 0, out.stderr
    return [json.loads(l[7:]) for l in out.stdout.splitlines() if l.startswith("RESULT ")], out.stdout


def test_runner_app_verdicts():
    apps = [a for a in content.parse_apps(config.DEFAULT_APP_LIST.read_text())[0]
            if a["app"] in ("YouTube", "Facebook", "TikTok", "Zoom", "DNS over HTTPS")]
    res, log = run_runner(apps)
    v = {r["category"]: r for r in res}
    assert v["YouTube"]["verdict"] == "allowed" and "3/3 requests answered" in v["YouTube"]["detail"]
    assert v["Facebook"]["verdict"] == "blocked" and "Replacement page" in v["Facebook"]["detail"]
    assert "(request 2)" in v["Facebook"]["detail"]
    assert v["TikTok"]["verdict"] == "blocked" and "reset" in v["TikTok"]["detail"]
    assert "tiktok.com/robots.txt" not in log, "requests after a block are skipped"
    assert v["Zoom"]["verdict"] == "error" and v["Zoom"]["detail"] == "DNS lookup failed"
    assert v["DNS over HTTPS"]["verdict"] == "blocked" and "timed out" in v["DNS over HTTPS"]["detail"]
    assert v["YouTube"]["group"] == "Video/Audio"


def test_app_validation(client):
    gen_id = make_ready("partnerw_client", 60)
    r = client.post("/tests/run", data={"test": "appcontrol", "generator_ids": [str(gen_id)]})
    assert r.status_code == 400 and "Application control: select at least one application" in r.text


def test_app_run_end_to_end(client):
    gen_id = make_ready("partnerx_client", 61)
    chosen = ["YouTube", "Facebook", "TikTok", "Zoom", "Spotify"]
    r = client.post("/tests/run", data={"test": "appcontrol", "generator_ids": [str(gen_id)], "apps": chosen})
    run_id = int(r.url.path.rsplit("/", 1)[1])
    end = time.time() + 60
    while testruns.get_run(run_id)[0]["state"] != "done" and time.time() < end:
        time.sleep(0.1)
    run, gens, results = testruns.get_run(run_id)
    assert run["test_type"] == "appcontrol" and run["item_count"] == 5 and gens[0]["state"] == "succeeded"
    assert sorted(x["verdict"] for x in results) == ["allowed", "allowed", "blocked", "blocked", "error"]
    page = client.get(f"/results/{run_id}").text
    assert "<th>Application</th>" in page and "First URL" in page and "not detected" not in page
    assert "Application control · 5 apps" in client.get("/results").text


def test_app_content_edit(client):
    r = client.post("/content/appcontrol", data={"text": "app,category,url,headers\nA,B,https://a.example/,\n",
                                                 "action": "save"})
    assert "Application control list: saved 1 applications" in r.text
    assert len(content.items("appcontrol")) == 1
    client.post("/content/appcontrol", data={"action": "reset"})
    assert len(content.items("appcontrol")) == 17


def test_combined_run(client):
    """All three tests in one run: one job per generator, one section per test on the result page."""
    gen_id = make_ready("partnery_client", 62)
    groups = [content.groups(content.webfilter_items())[0][0]]
    r = client.post("/tests/run", data={
        "tests": ["appcontrol", "webfilter", "antivirus"], "generator_ids": [str(gen_id)],
        "sources": ["fortiguard-test"], "mode": "quick", "groups": groups,
        "schemes": ["http"], "formats": ["com"], "apps": ["YouTube", "TikTok"]})
    run_id = int(r.url.path.rsplit("/", 1)[1])
    end = time.time() + 90
    while testruns.get_run(run_id)[0]["state"] != "done" and time.time() < end:
        time.sleep(0.1)
    run, gens, results = testruns.get_run(run_id)
    assert run["test_type"] == "webfilter,antivirus,appcontrol"
    assert run["title"].startswith("Web filtering + Antivirus + Application control")
    assert gens[0]["state"] == "succeeded"
    by_type = {}
    for x in results:
        by_type.setdefault(x["test_type"], []).append(x["verdict"])
    n_wf = len(content.select_webfilter(content.webfilter_items(), ["fortiguard-test"], "quick", groups))
    assert len(by_type["webfilter"]) == n_wf
    assert sorted(by_type["antivirus"]) == ["blocked", "error"]          # eicar.org blocked, wicar unreachable
    assert sorted(by_type["appcontrol"]) == ["allowed", "blocked"]
    assert run["item_count"] == n_wf + 2 + 2
    page = client.get(f"/results/{run_id}").text
    for anchor in ('id="webfilter"', 'id="antivirus"', 'id="appcontrol"'):
        assert anchor in page
    listing = client.get("/results").text
    assert "Antivirus:</span>" in listing


def test_no_test_selected(client):
    gen_id = make_ready("partnerz_client", 63)
    r = client.post("/tests/run", data={"generator_ids": [str(gen_id)]})
    assert r.status_code == 400 and "Select at least one test" in r.text


def test_customize_panel_opens_on_error(client):
    gen_id = make_ready("partnerz_client", 63)
    r = client.post("/tests/run", data={"tests": ["antivirus"], "generator_ids": [str(gen_id)], "formats": ["com"]})
    assert r.status_code == 400
    assert '<details class="customize" open>' in r.text
