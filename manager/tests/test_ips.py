"""IPS signature tests (M7): content parsing, spec building, profiles, runner classifier.

Named test_ips.py so it sorts after the wizard/content tests but is otherwise standalone.
"""
import importlib.util
from pathlib import Path

from app import content, profiles, testruns

ROOT = Path(__file__).resolve().parents[2]


def _runner():
    spec = importlib.util.spec_from_file_location("runner_ips", ROOT / "generator" / "run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------- content

def test_parse_ips_valid_and_errors():
    good = ("group,name,location,payload\n"
            "SQL Injection,OR 1=1,query,id=1' OR '1'='1\n"
            "Path Traversal,passwd,path,/../../etc/passwd\n"
            "Shellshock,UA,header,User-Agent: () { :; }; echo\n")
    rows, errors = content.parse_ips(good)
    assert not errors and len(rows) == 3
    assert content.ips_families(rows) == ["SQL Injection", "Path Traversal", "Shellshock"]

    bad = ("group,name,location,payload\n"
           "X,bad location,elsewhere,foo\n"
           "X,path no slash,path,etc/passwd\n"
           "X,header no colon,header,JustAValue\n"
           "X,empty payload,query,\n")
    rows, errors = content.parse_ips(bad)
    assert rows == [] and len(errors) == 4
    assert "location must be one of" in errors[0]
    assert "must start with /" in errors[1]
    assert "Name: value" in errors[2]
    assert "payload is empty" in errors[3]


def test_parse_ips_wrong_header():
    rows, errors = content.parse_ips("group,name,payload\nX,y,z\n")
    assert rows == [] and "The first line must be" in errors[0]


def test_select_ips_by_family():
    rows = content.items("ips")
    fams = content.ips_families(rows)
    assert "SQL Injection" in fams and "XSS" in fams
    picked = content.select_ips(rows, ["SQL Injection"])
    assert picked and all(r["group"] == "SQL Injection" for r in picked)


# ---------------------------------------------------------------- spec building

def test_build_spec_composes_target_url():
    settings = {"request_delay_ms": "0", "ips_target_url": "https://target.test/app",
                "ips_block_page_text": "Attack Detected"}
    cases = [
        {"group": "SQL Injection", "name": "or", "location": "query", "payload": "id=1' OR '1'='1"},
        {"group": "Path Traversal", "name": "pw", "location": "path", "payload": "/../../etc/passwd"},
        {"group": "Shellshock", "name": "ua", "location": "header", "payload": "User-Agent: () { :; }; echo"},
    ]
    spec = testruns.build_spec("ips", cases, settings)
    assert spec["type"] == "ips" and spec["block_texts"] == ["Attack Detected"]
    q, p, h = spec["items"]
    assert q["url"] == "https://target.test/app?id=1' OR '1'='1" and q["headers"] == []
    assert p["url"] == "https://target.test/app/../../etc/passwd"
    assert h["url"] == "https://target.test/app" and h["headers"] == ["User-Agent: () { :; }; echo"]


def test_build_spec_query_appends_with_ampersand():
    settings = {"request_delay_ms": "0", "ips_target_url": "https://t.test/?a=1", "ips_block_page_text": ""}
    spec = testruns.build_spec("ips", [{"group": "G", "name": "n", "location": "query", "payload": "x=2"}], settings)
    assert spec["items"][0]["url"] == "https://t.test/?a=1&x=2"


# ---------------------------------------------------------------- profiles

def test_profile_build_includes_ips():
    sel = {**profiles.DEFAULT, "tests": ["ips"], "families": profiles.ALL}
    selections, volume, errors = profiles.build(sel)
    assert not errors
    types = [t for t, _, _ in selections]
    assert types == ["ips"]
    _, items, opts = selections[0]
    assert items and "families" in opts


def test_profile_ips_requires_a_family():
    sel = {**profiles.DEFAULT, "tests": ["ips"], "families": []}
    _, _, errors = profiles.build(sel)
    assert "families" in errors


# ---------------------------------------------------------------- runner classifier

def test_classify_ips_verdicts():
    r = _runner()
    reset = {"rc": 56, "error": "", "http_code": 0, "bytes": 0, "body": ""}
    assert r.classify_ips(reset, [])[0] == "blocked"
    timed_out = {"rc": 28, "error": "", "http_code": 0, "bytes": 0, "body": ""}
    assert r.classify_ips(timed_out, [])[0] == "blocked"
    ok = {"rc": 0, "error": "", "http_code": 200, "bytes": 1200, "body": "<html>hello</html>"}
    assert r.classify_ips(ok, [])[0] == "allowed"
    no_conn = {"rc": 7, "error": "", "http_code": 0, "bytes": 0, "body": ""}
    assert r.classify_ips(no_conn, [])[0] == "error"
    block_page = {"rc": 0, "error": "", "http_code": 200, "bytes": 2000,
                  "body": "<h1>Attack Detected</h1>"}
    assert r.classify_ips(block_page, ["Attack Detected"])[0] == "blocked"


# ---------------------------------------------------------------- result detail page (regression)

def test_ips_result_detail_page_renders():
    """Run #13 on the real lab 500'd because result.html had no 'ips' column header."""
    import json
    import time
    from fastapi.testclient import TestClient
    from app import db, security
    from app.main import app

    db.init()
    # The suite shares one DB; save settings this test changes and restore them afterwards.
    before = db.get_settings()
    saved = {k: before[k] for k in ("wizard_done", "gen_password_enc")}
    db.set_settings(wizard_done="1", gen_password_enc=security.encrypt("lab-password"))
    rid = None
    try:
        with db.session() as conn:
            conn.execute("DELETE FROM users WHERE username='ipsviewer'")
            conn.execute("INSERT INTO users(username, pw_hash, role, must_change, created) "
                         "VALUES('ipsviewer', ?, 'admin', 0, ?)",
                         (security.hash_password("IpsViewer1"), time.time()))
            opts = {"ips": {"families": ["SQL Injection"], "count": 3}}
            rid = conn.execute(
                "INSERT INTO test_runs(test_type, title, options, item_count, username, state, created) "
                "VALUES('ips', 'IPS · 3 signatures · 1 generator(s)', ?, 3, 'ipsviewer', 'done', ?)",
                (json.dumps(opts), time.time())).lastrowid
            conn.execute("INSERT INTO test_run_generators(run_id, generator_id, gen_name, state, expected, sources) "
                         "VALUES(?, 1, 'partnerx_hub_client', 'done', 3, 1)", (rid,))
            for i, ca in enumerate(content.items("ips")[:3]):
                verdict = ("error", "blocked", "allowed")[i]
                conn.execute(
                    "INSERT INTO results(run_id, generator_id, gen_name, test_type, item, category_id, category, grp, "
                    "source, verdict, detail, http_code, time_ms, bytes, ts, src_ip) "
                    "VALUES(?, 1, 'partnerx_hub_client', 'ips', ?, NULL, ?, ?, ?, ?, 'd', 200, 5, 10, ?, '')",
                    (rid, "https://t/?x=%d" % i, ca["name"], ca["group"], ca["location"], verdict, time.time()))

        cl = TestClient(app)
        cl.post("/login", data={"username": "ipsviewer", "password": "IpsViewer1"})
        r = cl.get(f"/results/{rid}")
        assert r.status_code == 200
        assert "Signature" in r.text and "Request URL" in r.text
    finally:
        db.set_settings(**saved)
        with db.session() as conn:
            if rid is not None:
                conn.execute("DELETE FROM results WHERE run_id=?", (rid,))
                conn.execute("DELETE FROM test_run_generators WHERE run_id=?", (rid,))
                conn.execute("DELETE FROM test_runs WHERE id=?", (rid,))
            conn.execute("DELETE FROM users WHERE username='ipsviewer'")
