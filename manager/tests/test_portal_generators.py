"""M2: generators. Runs after test_portal.py, which completes the setup wizard."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from app import config, db, generators, jobs, security
from app.main import app

SETTINGS = {
    "mgmt_subnet": "10.254.254.0/24", "data_subnet": "192.168.100.0/24",
    "default_gateway": "192.168.100.254", "default_dns": "192.168.100.254",
    "manager_mgmt_ip": "10.254.254.1",
}


@pytest.fixture(scope="module")
def client():
    db.init()
    db.set_settings(**SETTINGS, wizard_done="1", gen_password_enc=security.encrypt("lab-password"))
    with db.session() as conn:
        conn.execute("DELETE FROM users WHERE username='tester'")
        conn.execute("INSERT INTO users(username, pw_hash, role, must_change, created) VALUES ('tester', ?, 'admin', 0, ?)",
                     (security.hash_password("TesterPassword1"), time.time()))
    c = TestClient(app)
    c.post("/login", data={"username": "tester", "password": "TesterPassword1"})
    return c


def wait_idle(gen_id, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        g = generators.get(gen_id)
        if g["status"] not in generators.BUSY_STATES:
            return g
        time.sleep(0.05)
    raise AssertionError("generator job did not finish")


def by_name(name):
    return next(g for g in generators.all_generators() if g["name"] == name)


# ---------------------------------------------------------------- unit

def test_hostname_for():
    assert generators.hostname_for("partnerX_hub_client") == "partnerx-hub-client"


@pytest.mark.parametrize("override,field", [
    ({"name": "bad name"}, "name"),
    ({"name": "_lead"}, "name"),
    ({"mgmt_ip": "10.1.1.5"}, "mgmt_ip"),
    ({"mgmt_ip": "10.254.254.1"}, "mgmt_ip"),         # manager's own IP
    ({"data_ip": "192.168.100.254"}, "data_ip"),      # same as gateway
    ({"data_ip": "192.168.100.0"}, "data_ip"),        # network address
    ({"gateway": "10.0.0.1"}, "gateway"),             # outside data subnet
    ({"dns": "nope"}, "dns"),
])
def test_validate_errors(client, override, field):
    form = {"name": "x_client", "fortigate": "x", "mgmt_ip": "10.254.254.50", "data_ip": "192.168.100.50"}
    _, errors = generators.validate({**form, **override}, db.get_settings())
    assert field in errors


def test_validate_defaults(client):
    clean, errors = generators.validate({"name": "y_client", "mgmt_ip": "10.254.254.51", "data_ip": "192.168.100.51"},
                                        db.get_settings())
    assert not errors
    assert clean["gateway"] == "192.168.100.254" and clean["dns"] == "192.168.100.254"


def test_bulk_parse(client):
    text = ("name,fortigate,mgmt_ip,data_ip,gateway,dns\n"
            "a_client,a,10.254.254.60,192.168.100.60,,\n"
            "\n"
            "A-client,b,10.254.254.61,192.168.100.61,,\n"     # same hostname as a_client
            "c_client,c,10.254.254.60,192.168.100.62,,\n"     # duplicate mgmt IP within batch
            "d_client,d,10.254.254.63,192.168.100.63,,,,,extra\n")
    rows = generators.parse_bulk(text, db.get_settings())
    assert [r["line"] for r in rows] == [2, 4, 5, 6]
    assert not rows[0]["errors"]
    assert "name" in rows[1]["errors"]
    assert "mgmt_ip" in rows[2]["errors"]
    assert "row" in rows[3]["errors"]


def test_evaluate_check_flags_mgmt_default_route():
    gen = {"mgmt_ip": "10.254.254.20", "data_ip": "192.168.100.20", "gateway": "192.168.100.254", "dns": "1.1.1.1"}
    facts = "\n".join([
        "os=debian 13", "addrs=eth0=10.254.254.20/24 eth1=192.168.100.20/24",
        "default=default via 10.254.254.1 dev eth0", "defaults=2",
        "route_out=1.1.1.1 via 10.254.254.1 dev eth0", "dns=1.2.3.4", "inet=ok", "repo=ok",
    ])
    items = generators.evaluate_check(gen, {**SETTINGS, "gen_username": "fortinet"},
                                      {"tcp22": True, "ssh": True, "sudo": True, "facts": facts})
    failed = {i["name"] for i in items if i["level"] == "fail"}
    assert {"Default gateway", "Only one default route", "Internet traffic uses the data interface"} <= failed


# ---------------------------------------------------------------- portal

def test_add_form_and_errors(client):
    r = client.post("/generators/new", data={"name": "bad name", "mgmt_ip": "1.1.1.1", "data_ip": "x"})
    assert r.status_code == 400 and "must be a host address" in r.text
    r = client.post("/generators/new", data={"name": "partnera_client", "fortigate": "partnera",
                                             "mgmt_ip": "10.254.254.21", "data_ip": "192.168.100.21"})
    assert r.url.path.startswith("/generators/") and "partnera-client" in r.text


def test_bulk_preview_then_save(client):
    text = ("partnerb_client,partnerb,10.254.254.22,192.168.100.22,,\n"
            "partnerc_client,partnerc,10.254.254.98,192.168.100.23,,\n"
            "partnerd_client,partnerd,10.254.254.99,192.168.100.24,,\n")
    r = client.post("/generators/bulk", data={"text": text, "action": "preview"})
    assert "All 3 rows are valid" in r.text and len(generators.all_generators()) == 1
    r = client.post("/generators/bulk", data={"text": text + "partnera_client,x,10.254.254.30,192.168.100.30,,",
                                              "action": "save"})
    assert r.status_code == 400 and "Nothing saved" in r.text
    r = client.post("/generators/bulk", data={"text": text, "action": "save"})
    assert "Added 3 generator(s)" in r.text
    assert len(generators.all_generators()) == 4


def test_bulk_csv_upload(client):
    csv_bytes = b"\xef\xbb\xbfname,fortigate,mgmt_ip,data_ip,gateway,dns\npartnere_client,partnere,10.254.254.25,192.168.100.25,,\n"
    r = client.post("/generators/bulk", data={"action": "preview"},
                    files={"csv_file": ("gens.csv", csv_bytes, "text/csv")})
    assert "All 1 rows are valid" in r.text


def test_check_passes(client):
    gen = by_name("partnera_client")
    r = client.post(f"/generators/{gen['id']}/check")
    assert r.url.path.startswith("/jobs/")
    g = wait_idle(gen["id"])
    items = json.loads(g["last_check"])
    assert items and all(i["level"] == "ok" for i in items), items
    assert g["status"] == "new"
    assert not any(config.RUN_DIR.iterdir()), "inventory with password must be deleted after the job"


def test_check_reports_failures(client):
    gen = by_name("partnerc_client")
    client.post(f"/generators/{gen['id']}/check")
    g = wait_idle(gen["id"])
    failed = {i["name"] for i in json.loads(g["last_check"]) if i["level"] == "fail"}
    assert {"Default gateway", "Internet through the FortiGate"} <= failed
    page = client.get(f"/generators/{gen['id']}").text
    assert "Expected 192.168.100.254" in page


def test_check_unreachable(client):
    gen = by_name("partnerd_client")
    client.post(f"/generators/{gen['id']}/check")
    g = wait_idle(gen["id"])
    assert g["status"] == "unreachable"


def test_deploy_ready_and_error(client):
    ok, bad = by_name("partnera_client"), by_name("partnerd_client")
    r = client.post("/generators/action", data={"action": "deploy", "ids": [str(ok["id"]), str(bad["id"])]})
    assert "Deploying 2 generator(s)" in r.text
    g_ok, g_bad = wait_idle(ok["id"]), wait_idle(bad["id"])
    assert g_ok["status"] == "ready" and g_ok["version"] == "0.9.0"
    assert json.loads(g_ok["last_deploy"])["virtualization"] == "lxc"
    assert g_bad["status"] == "error"
    assert "ready" in client.get("/generators").text


def test_deploy_needs_repository(client):
    gen = by_name("partnerb_client")
    manifest = config.REPO_MANIFEST
    saved = manifest.read_text() if manifest.exists() else None
    if manifest.exists():
        manifest.unlink()
    try:
        r = client.post(f"/generators/{gen['id']}/deploy")
        assert "Build the package repository first" in r.text
        assert generators.get(gen["id"])["status"] == "new"
    finally:
        if saved:
            manifest.write_text(saved)


def test_decommission_cleans_and_removes(client):
    # A self-contained throwaway so the shared ready/error counts other tests rely on are untouched.
    gid = generators.create({"name": "decom_client", "fortigate": "decom", "mgmt_ip": "10.254.254.60",
                             "data_ip": "192.168.100.60", "gateway": "192.168.100.254",
                             "dns": "192.168.100.254", "extra_ips": "", "data_subnet": ""})
    client.post(f"/generators/{gid}/deploy")
    assert wait_idle(gid)["status"] == "ready"
    r = client.post(f"/generators/{gid}/decommission")
    assert r.url.path.startswith("/jobs/")
    end = time.time() + 10
    while time.time() < end:
        g = generators.get(gid)
        if g is None or g["status"] not in generators.BUSY_STATES:
            break
        time.sleep(0.05)
    assert generators.get(gid) is None, "a successful decommission removes the generator"
    assert not any(config.RUN_DIR.iterdir()), "inventory with password must be deleted after the job"
    assert "Decommissioned decom_client" in client.get("/activity").text


def test_decommission_unreachable_keeps_generator(client):
    gen = by_name("partnerd_client")               # mgmt .99 -> unreachable in the fake runner
    r = client.post(f"/generators/{gen['id']}/decommission")
    assert r.url.path.startswith("/jobs/")
    g = wait_idle(gen["id"])
    assert g is not None and g["status"] == "error", "a failed clean-up keeps the generator for retry"
    assert "Remove from portal only" in client.get(f"/generators/{gen['id']}").text


def test_edit_and_delete(client):
    gen = by_name("partnerb_client")
    r = client.post(f"/generators/{gen['id']}", data={"name": "partnerb_client", "fortigate": "partnerb-fgt",
                                                      "mgmt_ip": "10.254.254.21", "data_ip": "192.168.100.22"})
    assert r.status_code == 400 and "Already used by partnera_client" in r.text
    r = client.post(f"/generators/{gen['id']}", data={"name": "partnerb_client", "fortigate": "partnerb-fgt",
                                                      "mgmt_ip": "10.254.254.22", "data_ip": "192.168.100.22"})
    assert "Saved." in r.text and generators.get(gen["id"])["fortigate"] == "partnerb-fgt"
    r = client.post(f"/generators/{gen['id']}/delete")
    assert "removed from the portal" in r.text and generators.get(gen["id"]) is None


def test_dashboard_counts(client):
    r = client.get("/")
    assert "1 ready" in r.text

