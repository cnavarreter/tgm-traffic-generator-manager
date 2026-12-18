"""M3: web filtering runs, results and test content. Uses fake_ssh.py + fake_curl.py."""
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
                    gen_password_enc=security.encrypt("lab-password"))
    with db.session() as conn:
        conn.execute("DELETE FROM users WHERE username='runner'")
        conn.execute("INSERT INTO users(username, pw_hash, role, must_change, created) VALUES ('runner', ?, 'admin', 0, ?)",
                     (security.hash_password("RunnerPassword1"), time.time()))
    c = TestClient(app)
    c.post("/login", data={"username": "runner", "password": "RunnerPassword1"})
    return c


def make_gen(name, octet, status="ready"):
    existing = [g for g in generators.all_generators() if g["name"] == name]
    if existing:
        return existing[0]["id"]
    gen_id = generators.create({"name": name, "hostname": generators.hostname_for(name), "fortigate": name.split("_")[0],
                                "mgmt_ip": f"10.254.254.{octet}", "data_ip": f"192.168.100.{octet}",
                                "gateway": "192.168.100.254", "dns": "192.168.100.254"})
    generators._set(gen_id, status=status)
    return gen_id


def wait_run(run_id, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        run, _, _ = testruns.get_run(run_id)
        if run["state"] == "done":
            return testruns.get_run(run_id)
        time.sleep(0.1)
    raise AssertionError("test run did not finish")


# ---------------------------------------------------------------- generator runner

def run_runner(items, **spec):
    spec = {"items": items, "block_texts": ["Web Page Blocked"], "warn_texts": ["Web Page Warning"],
            "delay_ms": 0, **spec}
    out = subprocess.run([sys.executable, str(RUNNER), "webfilter", "--spec-b64",
                          base64.b64encode(json.dumps(spec).encode()).decode()],
                         capture_output=True, text=True, env={"TRAFFICGEN_CURL": FAKE_CURL, "PATH": "/usr/bin:/bin"})
    assert out.returncode == 0, out.stderr
    return [json.loads(l[7:]) for l in out.stdout.splitlines() if l.startswith("RESULT ")]


def item(n=None, url=None, source="fortiguard-test"):
    return {"url": url or f"http://wfurltest.fortiguard.com/wftest/{n}.html", "category_id": n or 0,
            "category": f"Cat {n}", "group": "G", "source": source}


def test_runner_verdicts():
    res = run_runner([item(1), item(3), item(11), item(5), item(url="http://nxdomain.example/", source="common")])
    assert [r["verdict"] for r in res] == ["allowed", "blocked", "warning", "blocked", "error"]
    assert "category: Fake Category 3" in res[1]["detail"]
    assert "reset" in res[3]["detail"].lower()
    assert res[4]["detail"] == "DNS lookup failed"
    assert res[0]["time_ms"] == 123 and res[0]["http_code"] == 200


def test_runner_flags_wrong_page():
    res = run_runner([item(url="http://wfurltest.fortiguard.com/other", source="fortiguard-test")])
    assert res[0]["verdict"] == "allowed" and "not the FortiGuard test page" in res[0]["detail"]


def test_runner_version():
    out = subprocess.run([sys.executable, str(RUNNER), "--version"], capture_output=True, text=True)
    assert out.stdout.strip() == "0.9.0"


# ---------------------------------------------------------------- content

def test_default_list_is_valid():
    rows, errors = content.parse_webfilter(config.DEFAULT_WEBFILTER_URLS.read_text())
    assert not errors and len(rows) > 150
    quick = content.select_webfilter(rows, ["fortiguard-test"], "quick", [g for g, _ in content.groups(rows)])
    assert len(quick) == len({r["category_id"] for r in rows if r["source"] == "fortiguard-test"})


def test_parse_errors():
    _, errors = content.parse_webfilter("source,group,category_id,category,url\n"
                                        "bogus,G,x,,ftp://a\n"
                                        "common,G,1,A,http://a.example/\ncommon,G,1,A,http://a.example/\n")
    assert len(errors) == 2 and "Line 2" in errors[0] and "duplicate" in errors[1]
    _, errors = content.parse_webfilter("url\nhttp://a")
    assert "first line" in errors[0]


def test_content_edit_and_reset(client):
    text = "source,group,category_id,category,url\nfortiguard-test,Test,3,Three,http://wfurltest.fortiguard.com/wftest/3.html\n"
    r = client.post("/content/webfilter", data={"text": "garbage", "action": "save"})
    assert r.status_code == 400 and "Not saved" in r.text
    r = client.post("/content/webfilter", data={"text": text, "action": "save"})
    assert "saved 1 URLs" in r.text and "edited in the portal" in r.text
    assert len(content.webfilter_items()) == 1
    r = client.post("/content/webfilter", data={"action": "reset"})
    assert "reset to the default" in r.text and not content.is_customized()


def test_detection_settings(client):
    r = client.post("/content/detection", data={"block_page_text": "  \n", "warn_page_text": "", "request_delay_ms": "0"})
    assert "at least one line" in r.text
    r = client.post("/content/detection", data={"block_page_text": "Web Page Blocked\n\nCustom block\n",
                                                "warn_page_text": "Web Page Warning", "request_delay_ms": "0",
                                                "av_block_page_text": "High Security Alert",
                                                "app_block_page_text": "Application Blocked",
                                                "ips_target_url": "https://www.example.com/"})
    assert "Detection settings saved" in r.text
    assert db.get_settings()["block_page_text"] == "Web Page Blocked\nCustom block"
    # A bad IPS target is rejected.
    r = client.post("/content/detection", data={"block_page_text": "Web Page Blocked",
                                                "av_block_page_text": "x", "app_block_page_text": "y",
                                                "request_delay_ms": "0", "ips_target_url": "not-a-url"})
    assert "IPS target URL" in r.text


# ---------------------------------------------------------------- portal runs

def test_tests_page_requires_ready(client):
    new_id = make_gen("partnerq_client", 40, status="new")
    r = client.post("/tests/webfilter", data={"generator_ids": [str(new_id)], "sources": ["fortiguard-test"],
                                             "mode": "quick", "groups": ["General Interest - Personal"]})
    assert r.status_code == 400 and "Deploy these first: partnerq_client" in r.text
    r = client.post("/tests/webfilter", data={"sources": ["fortiguard-test"], "mode": "quick"})
    assert "Select at least one generator" in r.text and "Web filtering: select at least one category group" in r.text


def test_webfilter_run_end_to_end(client):
    ok_id = make_gen("partnerr_client", 41)
    bad_id = make_gen("partners_client", 199)
    page = client.get("/tests").text
    assert "partnerr_client" in page and "Adult / Mature Content" in page
    groups = [g for g, _ in content.groups(content.webfilter_items())]
    r = client.post("/tests/webfilter", data={"generator_ids": [str(ok_id), str(bad_id)],
                                             "sources": ["fortiguard-test"], "mode": "quick", "groups": groups})
    assert r.url.path.startswith("/results/")
    run_id = int(r.url.path.rsplit("/", 1)[1])
    run, gens, results = wait_run(run_id)
    states = {g["gen_name"]: g for g in gens}
    assert states["partnerr_client"]["state"] == "succeeded"
    assert states["partners_client"]["state"] == "failed"
    assert "Could not connect over SSH" in states["partners_client"]["message"]
    n_items = run["item_count"]
    assert len(results) == n_items and n_items == len({i["category_id"] for i in content.webfilter_items()
                                                       if i["source"] == "fortiguard-test"})
    verdicts = {r["verdict"] for r in results}
    assert {"allowed", "blocked", "warning"} <= verdicts

    page = client.get(f"/results/{run_id}").text
    assert "Could not connect over SSH" in page and "Download CSV" in page
    blocked_only = client.get(f"/results/{run_id}?verdict=webfilter:blocked").text
    assert "only “blocked”" in blocked_only and "wftest/3.html" in blocked_only
    assert "wftest/1.html" not in blocked_only
    csv_text = client.get(f"/results/{run_id}.csv").text
    assert csv_text.startswith("time,generator,src_ip,test") and csv_text.count("\n") == n_items + 1
    assert f"#{run_id}" in client.get("/results").text


def test_second_run_on_busy_generator(client):
    gen_id = make_gen("partnert_client", 42)
    groups = [content.groups(content.webfilter_items())[0][0]]
    db.set_settings(request_delay_ms="300")
    try:
        data = {"generator_ids": [str(gen_id)], "sources": ["fortiguard-test"], "mode": "quick", "groups": groups}
        first = int(client.post("/tests/webfilter", data=data).url.path.rsplit("/", 1)[1])
        second = int(client.post("/tests/webfilter", data=data).url.path.rsplit("/", 1)[1])
        _, gens, _ = wait_run(second)
        assert gens[0]["state"] == "failed" and "already running" in gens[0]["message"]
    finally:
        db.set_settings(request_delay_ms="0")
    end = time.time() + 30
    while testruns.get_run(first)[0]["state"] != "done" and time.time() < end:
        time.sleep(0.2)
    _, gens, results = testruns.get_run(first)
    assert gens[0]["state"] == "succeeded" and results


def test_large_page_mentioning_blocked_is_not_a_block_page():
    import importlib.util
    spec = importlib.util.spec_from_file_location("runner", Path(__file__).resolve().parents[2] / "generator" / "run.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    page = "<html>Web Page Blocked " + "x" * 200_000 + "</html>"
    r = {"rc": 0, "error": "", "http_code": 200, "bytes": len(page), "body": page}
    assert runner.classify({"source": "common"}, r, ["Web Page Blocked"], [])[0] == "allowed"
    small = {**r, "body": "<h1>Web Page Blocked</h1>", "bytes": 30_000}
    assert runner.classify({"source": "common"}, small, ["Web Page Blocked"], [])[0] == "blocked"
