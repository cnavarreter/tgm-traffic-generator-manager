"""M4: antivirus runs. Uses fake_ssh.py + fake_curl.py (EICAR fragment only, never the real file)."""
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
                    av_block_page_text=config.DEFAULT_SETTINGS["av_block_page_text"],
                    gen_password_enc=security.encrypt("lab-password"))
    with db.session() as conn:
        conn.execute("DELETE FROM users WHERE username='avtester'")
        conn.execute("INSERT INTO users(username, pw_hash, role, must_change, created) VALUES ('avtester', ?, 'admin', 0, ?)",
                     (security.hash_password("AvTesterPassword1"), time.time()))
    c = TestClient(app)
    c.post("/login", data={"username": "avtester", "password": "AvTesterPassword1"})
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


def test_default_av_list_valid():
    rows, errors = content.parse_av(config.DEFAULT_AV_FILES.read_text())
    assert not errors and len(rows) == 10
    assert {r["format"] for r in rows} == set(content.AV_FORMATS)
    assert len(content.select_av(rows, ["http"], list(content.AV_FORMATS))) == 5


def test_parse_av_errors():
    _, errors = content.parse_av("name,format,url\n,exe,ftp://x\nok,zip,http://a/b.zip\nok2,zip,http://a/b.zip\n")
    assert "Line 2" in errors[0] and "format must be one of" in errors[0] and "duplicate" in errors[1]


def test_runner_av_verdicts():
    items = [{"name": n, "format": f, "url": u} for n, f, u in [
        ("eicar.com", "com", "http://secure.eicar.org/eicar.com"),
        ("eicar_com2.zip", "zip2", "http://secure.eicar.org/eicar_com2.zip"),
        ("eicar_com.zip", "zip", "https://secure.eicar.org/eicar_com.zip"),
        ("wicar", "com", "http://malware.wicar.org/data/eicar.com"),
        ("ikarus", "zip", "https://www.ikarussecurity.com/wp-content/downloads/eicar_com.zip"),
    ]]
    spec = {"items": items, "block_texts": ["High Security Alert"], "delay_ms": 0}
    out = subprocess.run([sys.executable, str(RUNNER), "antivirus", "--spec-b64",
                          base64.b64encode(json.dumps(spec).encode()).decode()],
                         capture_output=True, text=True, env={"TRAFFICGEN_CURL": FAKE_CURL, "PATH": "/usr/bin:/bin"})
    assert out.returncode == 0, out.stderr
    res = [json.loads(l[7:]) for l in out.stdout.splitlines() if l.startswith("RESULT ")]
    assert [r["verdict"] for r in res] == ["blocked", "not_detected", "not_detected", "error", "error"]
    assert "virus: EICAR_TEST_FILE" in res[0]["detail"]
    assert res[0]["group"] == "Plain file · HTTP" and res[0]["source"] == "secure.eicar.org"
    assert "intact" in res[1]["detail"]
    assert res[3]["detail"] == "Could not connect"
    assert "HTTP 404" in res[4]["detail"]


def test_av_validation(client):
    gen_id = make_ready("partneru_client", 50)
    r = client.post("/tests/run", data={"test": "antivirus", "generator_ids": [str(gen_id)]})
    assert r.status_code == 400 and "Antivirus: select HTTP, HTTPS or both" in r.text and "Antivirus: select at least one file format" in r.text


def test_av_run_end_to_end(client):
    gen_id = make_ready("partnerv_client", 51)
    r = client.post("/tests/run", data={"test": "antivirus", "generator_ids": [str(gen_id)],
                                        "schemes": ["http", "https"], "formats": list(content.AV_FORMATS)})
    run_id = int(r.url.path.rsplit("/", 1)[1])
    end = time.time() + 60
    while testruns.get_run(run_id)[0]["state"] != "done" and time.time() < end:
        time.sleep(0.1)
    run, gens, results = testruns.get_run(run_id)
    assert run["test_type"] == "antivirus" and gens[0]["state"] == "succeeded"
    counts = {}
    for x in results:
        counts[x["verdict"]] = counts.get(x["verdict"], 0) + 1
    assert counts == {"blocked": 3, "not_detected": 5, "error": 2}
    page = client.get(f"/results/{run_id}").text
    assert "not detected" in page and "<th>File</th>" in page and "allowed" not in page
    assert "3 blocked" in client.get("/results").text
    assert "only “not detected”" in client.get(f"/results/{run_id}?verdict=antivirus:not_detected").text


def test_av_content_edit(client):
    r = client.post("/content/antivirus", data={"text": "name,format,url\nx,exe,http://a/", "action": "save"})
    assert r.status_code == 400 and "format must be one of" in r.text
    r = client.post("/content/antivirus", data={"text": "name,format,url\nx,com,http://secure.eicar.org/eicar.com\n",
                                                "action": "save"})
    assert "Antivirus test files: saved 1 files" in r.text
    assert client.get("/content/antivirus.csv").text.startswith("name,format,url")
    client.post("/content/antivirus", data={"action": "reset"})
    assert not content.is_customized("antivirus")
