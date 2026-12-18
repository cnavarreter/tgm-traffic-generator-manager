"""Several source IPs per generator, repeat and parallel requests."""
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import content, db, generators, security, testruns
from app.main import app

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "generator" / "run.py"
FAKE_CURL = f"{sys.executable} {Path(__file__).parent / 'fake_curl.py'}"
SETTINGS = {"mgmt_subnet": "10.254.254.0/24", "data_subnet": "192.168.100.0/24",
            "default_gateway": "192.168.100.254", "default_dns": "192.168.100.254",
            "manager_mgmt_ip": "10.254.254.1"}


@pytest.fixture(scope="module")
def client():
    db.init()
    db.set_settings(**SETTINGS, wizard_done="1", request_delay_ms="0",
                    gen_password_enc=security.encrypt("lab-password"))
    with db.session() as conn:
        conn.execute("DELETE FROM users WHERE username='srctester'")
        conn.execute("INSERT INTO users(username, pw_hash, role, must_change, created) VALUES ('srctester', ?, 'admin', 0, ?)",
                     (security.hash_password("SrcTesterPassword1"), time.time()))
    c = TestClient(app)
    c.post("/login", data={"username": "srctester", "password": "SrcTesterPassword1"})
    return c


# ---------------------------------------------------------------- parsing and validation

def test_parse_extra_ips():
    ips, err = generators.parse_extra_ips("192.168.100.111-113; 192.168.100.130 192.168.100.140-192.168.100.141")
    assert err is None and len(ips) == 6 and ips[0] == "192.168.100.111" and ips[-1] == "192.168.100.141"
    assert generators.parse_extra_ips("192.168.100.120-110")[1]
    assert generators.parse_extra_ips("nope")[1]
    assert "At most 64" in generators.parse_extra_ips("192.168.100.1-100")[1]
    assert generators.compact_ips(ips) == "192.168.100.111-113, 192.168.100.130, 192.168.100.140-141"


def test_validate_extra_ips(client):
    base = {"name": "src_a", "fortigate": "a", "mgmt_ip": "10.254.254.200", "data_ip": "192.168.100.200"}
    s = db.get_settings()
    clean, errors = generators.validate({**base, "extra_ips": "192.168.100.201-205"}, s)
    assert not errors and clean["extra_ips"].count(",") == 4
    _, errors = generators.validate({**base, "extra_ips": "10.0.0.5"}, s)
    assert "not a host address" in errors["extra_ips"]
    _, errors = generators.validate({**base, "extra_ips": "192.168.100.200"}, s)
    assert "already this generator" in errors["extra_ips"]
    _, errors = generators.validate({**base, "extra_ips": "192.168.100.254"}, s)
    assert "already this generator" in errors["extra_ips"]      # gateway


def test_extra_ips_unique_across_generators(client):
    r = client.post("/generators/new", data={"name": "src_b", "fortigate": "b", "mgmt_ip": "10.254.254.201",
                                             "data_ip": "192.168.100.210", "extra_ips": "192.168.100.211-215"})
    assert "src_b added" in r.text
    r = client.post("/generators/new", data={"name": "src_c", "fortigate": "c", "mgmt_ip": "10.254.254.202",
                                             "data_ip": "192.168.100.220", "extra_ips": "192.168.100.214-216"})
    assert r.status_code == 400 and "192.168.100.214-215 already used by src_b" in r.text
    r = client.post("/generators/new", data={"name": "src_c", "fortigate": "c", "mgmt_ip": "10.254.254.202",
                                             "data_ip": "192.168.100.212"})
    assert r.status_code == 400 and "Already used by src_b" in r.text
    page = client.get("/generators").text
    assert "+5 IPs" in page


def test_bulk_with_extra_ips(client):
    text = ("name,fortigate,mgmt_ip,data_ip,gateway,dns,extra_ips\n"
            "src_d,d,10.254.254.203,192.168.100.230,,,192.168.100.231-233;192.168.100.239\n")
    r = client.post("/generators/bulk", data={"text": text, "action": "preview"})
    assert "All 1 rows are valid" in r.text and "192.168.100.231-233, 192.168.100.239" in r.text


def test_check_reports_extra_ips(client):
    gen = next(g for g in generators.all_generators() if g["name"] == "src_b")
    facts = ("os=debian 13\naddrs=eth0=10.254.254.201/24 eth1=192.168.100.210/24 eth1=192.168.100.211/24\n"
             "default=default via 192.168.100.254 dev eth1\ndefaults=1\ninet=ok\nrepo=ok\ndns=1.2.3.4")
    items = generators.evaluate_check(gen, {**SETTINGS, "gen_username": "fortinet"},
                                      {"tcp22": True, "ssh": True, "sudo": True, "facts": facts})
    extra = next(i for i in items if i["name"] == "Extra source IPs configured")
    assert extra["level"] == "warn" and "192.168.100.212-215" in extra["detail"]


# ---------------------------------------------------------------- runner

def run_runner(spec, test="webfilter"):
    spec = {"block_texts": ["Web Page Blocked"], "warn_texts": [], "delay_ms": 0, **spec}
    out = subprocess.run([sys.executable, str(RUNNER), "suite"], input=json.dumps({"tests": [{"type": test, **spec}]}),
                         capture_output=True, text=True, env={"TRAFFICGEN_CURL": FAKE_CURL, "PATH": "/usr/bin:/bin"})
    assert out.returncode == 0, out.stderr
    return [json.loads(l[7:]) for l in out.stdout.splitlines() if l.startswith("RESULT ")]


def items(*ns):
    return [{"url": f"http://wfurltest.fortiguard.com/wftest/{n}.html", "category_id": n, "category": f"C{n}",
             "group": "G", "source": "fortiguard-test"} for n in ns]


def test_runner_rotate():
    res = run_runner({"items": items(1, 3, 4, 7), "sources": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                      "source_mode": "rotate", "repeat": 2})
    assert len(res) == 8
    assert [r["src_ip"] for r in res] == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.1",
                                          "10.0.0.2", "10.0.0.3", "10.0.0.1", "10.0.0.2"]
    assert [r["round"] for r in res] == [1, 1, 1, 1, 2, 2, 2, 2]


def test_runner_each_parallel():
    res = run_runner({"items": items(1, 3), "sources": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                      "source_mode": "each", "parallel": 4})
    assert len(res) == 6
    pairs = {(r["url"].rsplit("/", 1)[1], r["src_ip"]) for r in res}
    assert len(pairs) == 6
    assert {r["verdict"] for r in res if r["url"].endswith("/3.html")} == {"blocked"}


def test_runner_bind_failure():
    res = run_runner({"items": items(1), "sources": ["192.168.100.250"]})
    assert res[0]["verdict"] == "error" and "not configured on this generator" in res[0]["detail"]


def test_runner_appcontrol_sources():
    apps = [a for a in content.items("appcontrol") if a["app"] in ("YouTube", "TikTok")]
    res = run_runner({"items": apps, "sources": ["10.0.0.1", "10.0.0.2"], "source_mode": "each",
                      "block_texts": ["Application Blocked"]}, test="appcontrol")
    assert len(res) == 4 and {r["src_ip"] for r in res} == {"10.0.0.1", "10.0.0.2"}


# ---------------------------------------------------------------- portal runs

def test_run_from_all_sources(client):
    gen = next(g for g in generators.all_generators() if g["name"] == "src_b")   # data IP + 5 extra
    generators._set(gen["id"], status="ready")
    group = [content.groups(content.webfilter_items())[0][0]]
    n_items = len(content.select_webfilter(content.webfilter_items(), ["fortiguard-test"], "quick", group))
    r = client.post("/tests/run", data={"tests": ["webfilter", "antivirus"], "generator_ids": [str(gen["id"])],
                                        "sources": ["fortiguard-test"], "mode": "quick", "groups": group,
                                        "schemes": ["http"], "formats": ["com"],
                                        "source_mode": "each", "repeat": "2", "parallel": "4"})
    run_id = int(r.url.path.rsplit("/", 1)[1])
    end = time.time() + 120
    while testruns.get_run(run_id)[0]["state"] != "done" and time.time() < end:
        time.sleep(0.2)
    run, gens, results = testruns.get_run(run_id)
    assert gens[0]["state"] == "succeeded", gens[0]["message"]
    assert gens[0]["sources"] == 6
    expected = (n_items + 2) * 6 * 2
    assert gens[0]["expected"] == expected and len(results) == expected
    assert {x["src_ip"] for x in results} == set(generators.source_ips(gen))
    page = client.get(f"/results/{run_id}").text
    assert f"{expected} / {expected}" in page and "Every source IP makes every request" in page
    assert "×12" in page
    csv_text = client.get(f"/results/{run_id}.csv").text
    assert csv_text.splitlines()[0].startswith("time,generator,src_ip")


def test_volume_validation(client):
    gen = next(g for g in generators.all_generators() if g["name"] == "src_b")
    r = client.post("/tests/run", data={"tests": ["appcontrol"], "generator_ids": [str(gen["id"])],
                                        "apps": ["YouTube"], "repeat": "0", "parallel": "50"})
    assert r.status_code == 400
    assert "Repeat must be" in r.text and "Parallel requests must be" in r.text


def test_generator_in_another_data_subnet(client):
    s = db.get_settings()
    base = {"name": "other_net_client", "fortigate": "partnerx_hub", "mgmt_ip": "10.254.254.151",
            "data_ip": "192.168.50.1"}
    _, errors = generators.validate(base, s)
    assert "host address in 192.168.100.0/24" in errors["data_ip"]
    clean, errors = generators.validate({**base, "data_subnet": "192.168.50.0/24",
                                         "extra_ips": "192.168.50.11-12"}, s)
    assert not errors, errors
    assert clean["gateway"] == "192.168.50.254" and clean["data_subnet"] == "192.168.50.0/24"
    _, errors = generators.validate({**base, "data_subnet": "10.254.254.0/25"}, s)
    assert "overlap" in errors["data_subnet"]
    _, errors = generators.validate({**base, "data_subnet": "192.168.50.0/24", "extra_ips": "192.168.100.5"}, s)
    assert "192.168.50.0/24" in errors["extra_ips"]
    # The default subnet is not stored, so the generator follows Settings.
    clean, _ = generators.validate({**base, "data_ip": "192.168.100.151", "data_subnet": "192.168.100.0/24"}, s)
    assert clean["data_subnet"] == ""
    r = client.post("/generators/new", data={**base, "data_subnet": "192.168.50.0/24"})
    assert "other_net_client added" in r.text
    gen = next(g for g in generators.all_generators() if g["name"] == "other_net_client")
    assert generators.data_network(gen, s).prefixlen == 24 and gen["gateway"] == "192.168.50.254"
    page = client.get(f"/generators/{gen['id']}").text
    assert "in 192.168.50.0/24" in page and 'value="192.168.50.0/24"' in page
    rows = generators.parse_bulk("other2,x,10.254.254.152,192.168.60.1,,,,192.168.60.0/24", s)
    assert not rows[0]["errors"] and rows[0]["clean"]["gateway"] == "192.168.60.254"
