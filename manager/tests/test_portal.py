import re
import time

import pytest
from fastapi.testclient import TestClient

from app import cli, db, jobs, security, validation
from app.main import app


@pytest.fixture(scope="module")
def admin_password(capsys_module=None):
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cli.main(["cli", "init-admin"])
    return re.search(r"ADMIN_PASSWORD=(\S+)", buf.getvalue()).group(1)


@pytest.fixture(scope="module")
def client():
    return TestClient(app)


def wait_job(job_id, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if jobs.get(job_id)["state"] in ("succeeded", "failed"):
            return jobs.get(job_id)
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_password_hashing():
    h = security.hash_password("correct horse")
    assert security.verify_password("correct horse", h)
    assert not security.verify_password("wrong", h)
    assert not security.verify_password("x", "garbage")


def test_secret_roundtrip():
    token = security.encrypt("fortinet-secret")
    assert "fortinet-secret" not in token
    assert security.decrypt(token) == "fortinet-secret"
    assert security.decrypt("bogus") is None


@pytest.mark.parametrize("form,field", [
    ({"mgmt_subnet": "10.254.254.1/24"}, "mgmt_subnet"),           # host bits set
    ({"manager_mgmt_ip": "10.1.1.1"}, "manager_mgmt_ip"),           # outside mgmt subnet
    ({"default_gateway": "192.168.100.255"}, "default_gateway"),    # broadcast
    ({"data_subnet": "10.254.0.0/16"}, "data_subnet"),              # overlaps mgmt
    ({"default_dns": "not-an-ip"}, "default_dns"),
])
def test_network_validation_errors(form, field):
    good = {"mgmt_subnet": "10.254.254.0/24", "data_subnet": "192.168.100.0/24",
            "manager_mgmt_ip": "10.254.254.1", "default_gateway": "192.168.100.254",
            "default_dns": "192.168.100.254"}
    _, errors = validation.network_settings({**good, **form})
    assert field in errors


def test_requires_login(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_wrong_password(client, admin_password):
    r = client.post("/login", data={"username": "admin", "password": "nope"})
    assert r.status_code == 401


def test_full_wizard_flow(client, admin_password):
    r = client.post("/login", data={"username": "admin", "password": admin_password})
    assert r.url.path == "/wizard/1"

    # Same one-time password is refused; short password refused.
    assert client.post("/wizard/1", data={"password": "short", "confirm": "short"}).status_code == 400
    r = client.post("/wizard/1", data={"password": "NewPassword123", "confirm": "NewPassword123"})
    assert r.url.path == "/wizard/2"

    # Pages outside the wizard redirect back until setup is done.
    assert client.get("/packages").url.path == "/wizard/2"

    bad = client.post("/wizard/2", data={"mgmt_subnet": "10.254.254.0/24", "manager_mgmt_ip": "1.2.3.4",
                                         "data_subnet": "192.168.100.0/24", "default_gateway": "192.168.100.254",
                                         "default_dns": "192.168.100.254"})
    assert bad.status_code == 400 and "must be inside" in bad.text
    r = client.post("/wizard/2", data={"mgmt_subnet": "10.254.254.0/24", "manager_mgmt_ip": "10.254.254.1",
                                       "data_subnet": "192.168.100.0/24", "default_gateway": "192.168.100.254",
                                       "default_dns": "192.168.100.254"})
    assert r.url.path == "/wizard/3"
    apply_job = jobs.recent(1, "apply-network")[0]
    assert wait_job(apply_job["id"])["state"] == "succeeded"

    assert client.post("/wizard/3", data={"gen_username": "fortinet", "gen_password": ""}).status_code == 400
    r = client.post("/wizard/3", data={"gen_username": "fortinet", "gen_password": "lab-password"})
    assert r.url.path == "/wizard/4"
    stored = db.get_settings()["gen_password_enc"]
    assert stored and "lab-password" not in stored
    assert security.decrypt(stored) == "lab-password"

    # Finish is refused before the repository exists.
    r = client.post("/wizard/4/finish")
    assert r.url.path == "/wizard/4" and "Build the package repository" in r.text

    r = client.post("/wizard/4/build")
    job_id = int(r.url.path.rsplit("/", 1)[1])
    assert wait_job(job_id)["state"] == "succeeded"
    log = client.get(f"/jobs/{job_id}/log").json()
    assert "Repository ready" in log["text"] and log["state"] == "succeeded"

    r = client.post("/wizard/4/finish")
    assert r.url.path == "/" and "Setup complete" in r.text and "187 packages" in r.text


def test_pages_after_setup(client):
    for path in ("/", "/generators", "/tests", "/results", "/packages", "/settings", "/activity"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert "Sign out" in r.text


def test_settings_keep_password_when_blank(client):
    before = db.get_settings()["gen_password_enc"]
    r = client.post("/settings/generator-login", data={"gen_username": "fortinet", "gen_password": ""})
    assert "Generator login saved" in r.text
    assert db.get_settings()["gen_password_enc"] == before


def test_change_mgmt_subnet_runs_firewall_job(client):
    r = client.post("/settings/network", data={"mgmt_subnet": "10.254.0.0/16", "manager_mgmt_ip": "10.254.254.1",
                                               "data_subnet": "192.168.100.0/24", "default_gateway": "192.168.100.254",
                                               "default_dns": "192.168.100.254"})
    assert r.url.path.startswith("/jobs/")
    job_id = int(r.url.path.rsplit("/", 1)[1])
    assert "10.254.0.0/16" in jobs.get(job_id)["title"]
    assert wait_job(job_id)["state"] == "succeeded"


def test_job_back_link_rejects_offsite(client):
    job_id = jobs.recent(1)[0]["id"]
    r = client.get(f"/jobs/{job_id}?back=//evil.example")
    assert 'href="//evil.example"' not in r.text


def test_logout(client):
    client.post("/logout")
    assert client.get("/", follow_redirects=False).status_code == 303
