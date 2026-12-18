"""Traffic generator manager portal.

M1: login, first-login wizard, network and generator-login settings, offline
package repository, job logs, activity log.
M2: generators — add (form or bulk paste/CSV), edit, remove, Check, Deploy.
M3: web filtering tests, results, editable test content.
M4: antivirus (EICAR download) tests.
M5: application control tests.
M6: test profiles, schedules, rate limit, data retention, Update outdated, results history.
"""
import asyncio
import json
import os
import time
from datetime import datetime
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import __version__, config, content, db, generators, jobs, profiles, schedules, security, testruns, validation

TEMPLATE_DIR = config.APP_DIR / "manager" / "templates"
STATIC_DIR = config.APP_DIR / "manager" / "static"

db.init()
profiles.seed()
app = FastAPI(title="Traffic generator manager", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=security.session_key(),
    session_cookie="trafficgen_session",
    max_age=12 * 3600,
    same_site="strict",
    https_only=config.SECURE_COOKIES,
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATE_DIR)
templates.env.filters["ts"] = lambda v: datetime.fromtimestamp(v).strftime("%Y-%m-%d %H:%M:%S") if v else "—"
templates.env.filters["mb"] = lambda v: f"{(v or 0) / 1024 / 1024:.1f} MB"
templates.env.filters["fromjson"] = lambda v: json.loads(v) if v else []


def _ips_filter(value: str) -> str:
    """Comma-separated IP list -> compact ranges for display; anything else unchanged."""
    try:
        return generators.compact_ips([i for i in (value or "").split(",") if i]) if value else ""
    except ValueError:
        return value


templates.env.filters["ips"] = _ips_filter


@app.on_event("startup")
def _start_scheduler():
    if os.environ.get("TRAFFICGEN_SCHEDULER", "1") != "0":
        schedules.start_background()


@app.on_event("shutdown")
def _stop_scheduler():
    schedules.stop_background()

WIZARD_STEPS = ["Admin password", "Networks", "Generator login", "Package repository"]


# ---------------------------------------------------------------- auth helpers

class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


@app.exception_handler(Redirect)
async def _redirect(_request: Request, exc: Redirect):
    return RedirectResponse(exc.url, status_code=303)


def _load_user(request: Request):
    uid = request.session.get("uid")
    if not uid:
        return None
    with db.session() as conn:
        return conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def user_any(request: Request):
    """Logged-in user; the wizard itself is allowed."""
    user = _load_user(request)
    if not user:
        raise Redirect("/login")
    return user


def user_ready(request: Request, user=Depends(user_any)):
    """Logged-in user, and the first-login wizard is finished."""
    if user["must_change"] or db.get_settings()["wizard_done"] != "1":
        raise Redirect("/wizard")
    return user


def flash(request: Request, message: str, kind: str = "ok") -> None:
    request.session.setdefault("flash", []).append({"kind": kind, "text": message})


def render(request: Request, template: str, user=None, status_code: int = 200, **ctx):
    ctx.update(
        user=user,
        settings=db.get_settings(),
        flashes=request.session.pop("flash", []),
        version=__version__,
        path=request.url.path,
    )
    return templates.TemplateResponse(request, template, ctx, status_code=status_code)


def repo_manifest() -> dict | None:
    try:
        return json.loads(config.REPO_MANIFEST.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None


generator_packages = generators.generator_packages


def start_repo_build(username: str):
    return jobs.start(
        "repo-build", "Build generator package repository", config.BUILD_REPO_CMD, username,
        on_success=lambda: db.log_activity(username, "Repository built", json.dumps(repo_manifest() or {})),
    )


def start_apply_network(username: str, subnet: str):
    return jobs.start(
        "apply-network", f"Apply management subnet {subnet} to firewall and time server",
        config.APPLY_NETWORK_CMD + [subnet], username,
    )


# ---------------------------------------------------------------- login

@app.get("/healthz")
def healthz():
    return {"status": "ok", "version": __version__}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render(request, "login.html")


@app.post("/login")
async def login(request: Request, username: str = Form(""), password: str = Form("")):
    with db.session() as conn:
        user = conn.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
    if not user or not security.verify_password(password, user["pw_hash"]):
        await asyncio.sleep(1)  # slow down guessing
        db.log_activity(username.strip() or None, "Login failed")
        return render(request, "login.html", error="Wrong user name or password.", username=username,
                      status_code=401)
    request.session.clear()
    request.session["uid"] = user["id"]
    db.log_activity(user["username"], "Logged in")
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------------------------------------------------------------- wizard

def _wizard_step(user) -> int:
    if user["must_change"]:
        return 1
    return max(2, int(db.get_settings()["wizard_step"]))


@app.get("/wizard")
def wizard(user=Depends(user_any)):
    if not user["must_change"] and db.get_settings()["wizard_done"] == "1":
        return RedirectResponse("/", status_code=303)
    return RedirectResponse(f"/wizard/{_wizard_step(user)}", status_code=303)


@app.get("/wizard/{step}", response_class=HTMLResponse)
def wizard_page(request: Request, step: int, user=Depends(user_any)):
    current = _wizard_step(user)
    if step < 1 or step > len(WIZARD_STEPS) or step > current:
        return RedirectResponse(f"/wizard/{current}", status_code=303)
    if step == 1 and not user["must_change"]:
        return RedirectResponse("/wizard/2", status_code=303)
    s = db.get_settings()
    return render(
        request, "wizard.html", user=user, step=step, steps=WIZARD_STEPS, form=s, errors={},
        has_gen_password=bool(s["gen_password_enc"]), manifest=repo_manifest(),
        repo_jobs=jobs.recent(1, "repo-build"), packages=generator_packages(),
    )


@app.post("/wizard/1")
def wizard_password(request: Request, password: str = Form(""), confirm: str = Form(""),
                    user=Depends(user_any)):
    error = security.password_problem(password)
    if not error and password != confirm:
        error = "The two passwords do not match."
    if not error and security.verify_password(password, user["pw_hash"]):
        error = "Choose a password different from the one-time password."
    if error:
        return render(request, "wizard.html", user=user, step=1, steps=WIZARD_STEPS, form={},
                      errors={"password": error}, status_code=400)
    with db.session() as conn:
        conn.execute("UPDATE users SET pw_hash=?, must_change=0 WHERE id=?",
                     (security.hash_password(password), user["id"]))
    db.log_activity(user["username"], "Changed own password")
    if int(db.get_settings()["wizard_step"]) < 2:
        db.set_settings(wizard_step="2")
    return RedirectResponse("/wizard", status_code=303)


@app.post("/wizard/2")
async def wizard_network(request: Request, user=Depends(user_any)):
    form = dict(await request.form())
    clean, errors = validation.network_settings(form)
    if errors:
        return render(request, "wizard.html", user=user, step=2, steps=WIZARD_STEPS,
                      form=form, errors=errors, status_code=400)
    old_subnet = db.get_settings()["mgmt_subnet"]
    db.set_settings(**clean)
    db.log_activity(user["username"], "Network settings saved", json.dumps(clean))
    # Always apply on the wizard pass; afterwards only when the subnet changes.
    if db.get_settings()["wizard_done"] != "1" or clean["mgmt_subnet"] != old_subnet:
        try:
            start_apply_network(user["username"], clean["mgmt_subnet"])
        except jobs.JobBusy:
            flash(request, "Firewall update already running; it will use the previous value.", "warn")
    if int(db.get_settings()["wizard_step"]) < 3:
        db.set_settings(wizard_step="3")
    return RedirectResponse("/wizard/3", status_code=303)


@app.post("/wizard/3")
async def wizard_generator_login(request: Request, user=Depends(user_any)):
    form = dict(await request.form())
    s = db.get_settings()
    clean, errors = validation.generator_login(form, bool(s["gen_password_enc"]))
    if errors:
        return render(request, "wizard.html", user=user, step=3, steps=WIZARD_STEPS, form=form,
                      errors=errors, has_gen_password=bool(s["gen_password_enc"]), status_code=400)
    _save_generator_login(clean, user)
    if int(db.get_settings()["wizard_step"]) < 4:
        db.set_settings(wizard_step="4")
    return RedirectResponse("/wizard/4", status_code=303)


@app.post("/wizard/4/build")
def wizard_build(request: Request, user=Depends(user_any)):
    try:
        job_id = start_repo_build(user["username"])
        db.log_activity(user["username"], "Repository build started", f"job {job_id}")
    except jobs.JobBusy as busy:
        job_id = busy.job_id
    return RedirectResponse(f"/jobs/{job_id}?back=/wizard/4", status_code=303)


@app.post("/wizard/4/finish")
def wizard_finish(request: Request, user=Depends(user_any)):
    if _wizard_step(user) < 4 or not repo_manifest():
        flash(request, "Build the package repository before finishing.", "error")
        return RedirectResponse("/wizard/4", status_code=303)
    db.set_settings(wizard_done="1")
    db.log_activity(user["username"], "Setup wizard finished")
    flash(request, "Setup complete. Next: add generators (milestone M2).")
    return RedirectResponse("/", status_code=303)


def _save_generator_login(clean: dict, user) -> None:
    values = {"gen_username": clean["gen_username"]}
    if clean["gen_password"]:
        values["gen_password_enc"] = security.encrypt(clean["gen_password"])
    db.set_settings(**values)
    db.log_activity(user["username"], "Generator default login saved",
                    f"user {clean['gen_username']}" + (", password changed" if clean["gen_password"] else ""))


# ---------------------------------------------------------------- pages

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user=Depends(user_ready)):
    with db.session() as conn:
        activity = conn.execute("SELECT * FROM activity ORDER BY id DESC LIMIT 8").fetchall()
    counts = generators.status_counts()
    q = request.query_params
    days = int(q.get("days")) if q.get("days") in ("1", "7", "30") else 7
    flt = {"test": q.get("test", ""), "fortigate": q.get("fortigate", "")}
    gens = generators.all_generators()
    active = [s for s in schedules.all_schedules() if s["enabled"]]
    return render(request, "dashboard.html", user=user, manifest=repo_manifest(),
                  recent_jobs=jobs.recent(5), activity=activity, gen_counts=counts,
                  gen_total=sum(counts.values()), chart=testruns.history(flt, days), days=days, chart_filters=flt,
                  test_types=testruns.TEST_TYPES, fortigates=sorted({g["fortigate"] for g in gens if g["fortigate"]}),
                  outdated=[g for g in gens if generators.is_outdated(g)], active_schedules=active,
                  next_run=min((s["next_run_at"] for s in active if s["next_run_at"]), default=None))


# ---------------------------------------------------------------- generators

def _deploy_blocker(settings: dict) -> str | None:
    """Why generators cannot be deployed right now, or None."""
    if not settings["manager_mgmt_ip"]:
        return "Set the manager's management IP in Settings first."
    if not repo_manifest():
        return "Build the package repository first (Packages page)."
    return None


def _start_generator_job(request: Request, gen, action: str, username: str) -> int | None:
    settings = db.get_settings()
    if gen["status"] in generators.BUSY_STATES:
        flash(request, f"{gen['name']} is already {gen['status']}.", "warn")
        return None
    if action != "undeploy" and not settings["manager_mgmt_ip"]:
        flash(request, "Set the manager's management IP in Settings first.", "error")
        return None
    if action == "deploy":
        blocker = _deploy_blocker(settings)
        if blocker:
            flash(request, blocker, "error")
            return None
        if gen["status"] != "ready" and not settings["gen_password_enc"]:
            flash(request, f"{gen['name']}: set the generators' default password in Settings first.", "error")
            return None
    starters = {"deploy": generators.start_deploy, "undeploy": generators.start_undeploy}
    starter = starters.get(action, generators.start_check)
    try:
        return starter(gen, settings, username)
    except jobs.JobBusy:
        flash(request, f"{gen['name']} already has a job running.", "warn")
        return None


@app.get("/generators", response_class=HTMLResponse)
def generators_page(request: Request, user=Depends(user_ready)):
    rows = generators.all_generators()
    busy = any(g["status"] in generators.BUSY_STATES for g in rows)
    return render(request, "generators.html", user=user, rows=rows, busy=busy,
                  blocker=_deploy_blocker(db.get_settings()),
                  outdated=[g for g in rows if generators.is_outdated(g)])


@app.post("/generators/action")
async def generators_action(request: Request, user=Depends(user_ready)):
    form = await request.form()
    action = form.get("action")
    ids = [int(i) for i in form.getlist("ids") if str(i).isdigit()]
    every = generators.all_generators()
    if action == "check_all":
        action, ids = "check", [g["id"] for g in every]
    elif action == "deploy_all":
        action, ids = "deploy", [g["id"] for g in every]
    elif action == "update_outdated":
        action, ids = "deploy", [g["id"] for g in every if generators.is_outdated(g)]
        if not ids:
            flash(request, f"All deployed generators already run version {__version__}.")
            return RedirectResponse("/generators", status_code=303)
    if action not in ("check", "deploy"):
        flash(request, "Unknown action.", "error")
    elif not ids:
        flash(request, "Select at least one generator.", "warn")
    else:
        started = 0
        for gen_id in ids:
            gen = generators.get(gen_id)
            if gen and _start_generator_job(request, gen, action, user["username"]):
                started += 1
        if started:
            verb = "Deploying" if action == "deploy" else "Checking"
            flash(request, f"{verb} {started} generator(s). Up to {config.MAX_PARALLEL_GENERATOR_JOBS} run at the same time.")
    return RedirectResponse("/generators", status_code=303)


@app.get("/generators/new", response_class=HTMLResponse)
def generator_new_page(request: Request, user=Depends(user_ready)):
    s = db.get_settings()
    return render(request, "generator_form.html", user=user, gen=None, errors={},
                  form={"gateway": s["default_gateway"], "dns": s["default_dns"]})


@app.post("/generators/new")
async def generator_create(request: Request, user=Depends(user_ready)):
    form = dict(await request.form())
    clean, errors = generators.validate(form, db.get_settings())
    if errors:
        return render(request, "generator_form.html", user=user, gen=None, form=form, errors=errors,
                      status_code=400)
    gen_id = generators.create(clean)
    db.log_activity(user["username"], f"Added generator {clean['name']}", json.dumps(clean))
    flash(request, f"{clean['name']} added. Next: Check, then Deploy.")
    return RedirectResponse(f"/generators/{gen_id}", status_code=303)


BULK_EXAMPLE = ("name,fortigate,mgmt_ip,data_ip,gateway,dns,extra_ips,data_subnet\n"
                "partnera_client,partnera,10.254.254.21,192.168.100.21,,,192.168.100.121-130,\n"
                "partnerb_client,partnerb,10.254.254.22,192.168.100.22,,,,\n"
                "partnerx_hub_client,partnerx_hub,10.254.254.51,192.168.50.1,,,,192.168.50.0/24")


@app.get("/generators/bulk", response_class=HTMLResponse)
def generator_bulk_page(request: Request, user=Depends(user_ready)):
    return render(request, "generator_bulk.html", user=user, text="", rows=None, example=BULK_EXAMPLE)


@app.post("/generators/bulk")
async def generator_bulk(request: Request, text: str = Form(""), action: str = Form("preview"),
                         csv_file: UploadFile | None = File(None), user=Depends(user_ready)):
    if csv_file is not None and csv_file.filename:
        raw = await csv_file.read(1024 * 1024)
        text = raw.decode("utf-8-sig", errors="replace")
    rows = generators.parse_bulk(text, db.get_settings())
    valid = rows and all(not r["errors"] for r in rows)
    if action == "save" and valid:
        for r in rows:
            generators.create(r["clean"])
        names = ", ".join(r["clean"]["name"] for r in rows)
        db.log_activity(user["username"], f"Added {len(rows)} generators", names)
        flash(request, f"Added {len(rows)} generator(s). Next: select them and click Check.")
        return RedirectResponse("/generators", status_code=303)
    if action == "save":
        flash(request, "Nothing saved: fix the rows marked in red first.", "error")
    return render(request, "generator_bulk.html", user=user, text=text, rows=rows, valid=valid,
                  example=BULK_EXAMPLE, status_code=200 if valid or not rows else 400)


def _gen_or_404(request: Request, gen_id: int):
    gen = generators.get(gen_id)
    if not gen:
        flash(request, "Generator not found.", "error")
        raise Redirect("/generators")
    return gen


@app.get("/generators/{gen_id}", response_class=HTMLResponse)
def generator_detail(request: Request, gen_id: int, user=Depends(user_ready)):
    gen = _gen_or_404(request, gen_id)
    form = {**dict(gen), "extra_ips": generators.compact_ips(generators.extra_ip_list(gen))}
    return render(request, "generator_detail.html", user=user, gen=gen, form=form, errors={},
                  check=json.loads(gen["last_check"] or "[]"), deploy=json.loads(gen["last_deploy"] or "{}"),
                  history=jobs.recent(10, f"generator:{gen_id}"), busy=gen["status"] in generators.BUSY_STATES)


@app.post("/generators/{gen_id}")
async def generator_save(request: Request, gen_id: int, user=Depends(user_ready)):
    gen = _gen_or_404(request, gen_id)
    if gen["status"] in generators.BUSY_STATES:
        flash(request, "Wait for the running job to finish before editing.", "warn")
        return RedirectResponse(f"/generators/{gen_id}", status_code=303)
    form = dict(await request.form())
    clean, errors = generators.validate(form, db.get_settings(), exclude_id=gen_id)
    if errors:
        return render(request, "generator_detail.html", user=user, gen=gen, form=form, errors=errors,
                      check=json.loads(gen["last_check"] or "[]"), deploy=json.loads(gen["last_deploy"] or "{}"),
                      history=jobs.recent(10, f"generator:{gen_id}"), busy=False, status_code=400)
    generators.update(gen_id, clean)
    db.log_activity(user["username"], f"Edited generator {clean['name']}", json.dumps(clean))
    msg = "Saved."
    if gen["status"] == "ready":
        msg += " Deploy again to apply the changes on the generator."
    flash(request, msg)
    return RedirectResponse(f"/generators/{gen_id}", status_code=303)


@app.post("/generators/{gen_id}/check")
def generator_check(request: Request, gen_id: int, user=Depends(user_ready)):
    gen = _gen_or_404(request, gen_id)
    job_id = _start_generator_job(request, gen, "check", user["username"])
    if job_id:
        return RedirectResponse(f"/jobs/{job_id}?back=/generators/{gen_id}", status_code=303)
    return RedirectResponse(f"/generators/{gen_id}", status_code=303)


@app.post("/generators/{gen_id}/deploy")
def generator_deploy(request: Request, gen_id: int, user=Depends(user_ready)):
    gen = _gen_or_404(request, gen_id)
    job_id = _start_generator_job(request, gen, "deploy", user["username"])
    if job_id:
        db.log_activity(user["username"], f"Deploy started: {gen['name']}", f"job {job_id}")
        return RedirectResponse(f"/jobs/{job_id}?back=/generators/{gen_id}", status_code=303)
    return RedirectResponse(f"/generators/{gen_id}", status_code=303)


@app.post("/generators/{gen_id}/decommission")
def generator_decommission(request: Request, gen_id: int, user=Depends(user_ready)):
    gen = _gen_or_404(request, gen_id)
    job_id = _start_generator_job(request, gen, "undeploy", user["username"])
    if job_id:
        db.log_activity(user["username"], f"Decommission started: {gen['name']}", f"job {job_id}")
        return RedirectResponse(f"/jobs/{job_id}?back=/generators", status_code=303)
    return RedirectResponse(f"/generators/{gen_id}", status_code=303)


@app.post("/generators/{gen_id}/delete")
def generator_delete(request: Request, gen_id: int, user=Depends(user_ready)):
    gen = _gen_or_404(request, gen_id)
    if gen["status"] in generators.BUSY_STATES:
        flash(request, "Wait for the running job to finish before removing.", "warn")
        return RedirectResponse(f"/generators/{gen_id}", status_code=303)
    generators.delete(gen_id)
    db.log_activity(user["username"], f"Removed generator {gen['name']}")
    flash(request, f"{gen['name']} removed from the portal. The VM itself was not changed.")
    return RedirectResponse("/generators", status_code=303)


# ---------------------------------------------------------------- tests (M3, M4)

def _tests_context(form: dict | None = None, errors: dict | None = None, profile_id: int | None = None):
    wf_items = content.webfilter_items()
    av_items = content.items("antivirus")
    apps = content.items("appcontrol")
    ips_items = content.items("ips")
    gens = generators.all_generators()
    all_groups = content.groups(wf_items)
    ips_fams = content.ips_families(ips_items)
    sel = profiles.expand({**profiles.DEFAULT, **(form or {})})
    form = {"generator_ids": [str(g["id"]) for g in gens if g["status"] == "ready"], **sel,
            **({"generator_ids": form["generator_ids"]} if form and "generator_ids" in form else {})}
    errors = errors or {}
    counts = {}
    for src in content.SOURCES:
        for mode in ("quick", "full"):
            counts[(src, mode)] = len(content.select_webfilter(wf_items, [src], mode, [g for g, _ in all_groups]))
    # Which Customize panels start open: those with an error, or volume settings that differ from the default.
    open_panels = {
        "volume": any(k in errors for k in ("repeat", "parallel", "sample")) or form["source_mode"] != "rotate"
                  or str(form["repeat"]) != "1" or str(form["parallel"]) != "1" or str(form["sample"]) != "0",
        "webfilter": any(k in errors for k in ("sources", "groups")),
        "antivirus": any(k in errors for k in ("schemes", "formats")),
        "appcontrol": "apps" in errors,
        "ips": "families" in errors,
    }
    return dict(gens=gens, groups=all_groups, sources=content.SOURCES, form=form, counts=counts, errors=errors,
                av_formats=content.AV_FORMATS,
                av_counts={f: len([i for i in av_items if i["format"] == f]) for f in content.AV_FORMATS},
                scheme_counts={s: len([i for i in av_items if i["scheme"] == s]) for s in ("http", "https")},
                av_total=len(av_items), apps=apps, open_panels=open_panels, test_types=testruns.TEST_TYPES,
                ips_families=ips_fams,
                ips_counts={f: len([i for i in ips_items if i["group"] == f]) for f in ips_fams},
                source_modes=testruns.SOURCE_MODES,
                gen_sources={g["id"]: len(generators.source_ips(g)) for g in gens},
                outdated=[g for g in gens if generators.is_outdated(g)],
                profiles=profiles.all_profiles(), profile_id=profile_id,
                running=[r for r in testruns.list_runs(10) if r["state"] == "running"])


@app.get("/tests", response_class=HTMLResponse)
def tests_page(request: Request, profile: int = 0, user=Depends(user_ready)):
    form = None
    if profile:
        prof = profiles.get(profile)
        if prof:
            form = prof["sel"]
        else:
            flash(request, "Profile not found.", "error")
            return RedirectResponse("/tests", status_code=303)
    return render(request, "tests.html", user=user, **_tests_context(form, profile_id=profile or None))


@app.post("/tests/run")
@app.post("/tests/webfilter")
async def tests_start(request: Request, user=Depends(user_ready)):
    raw = await request.form()
    sel = profiles.from_form(raw)
    if not sel["tests"] and request.url.path.endswith("/webfilter"):
        sel["tests"] = ["webfilter"]
    action = raw.get("action", "start")
    form = {**sel, "generator_ids": raw.getlist("generator_ids")}
    selections, volume, errors = profiles.build(sel)

    if action == "save_profile":
        name = (raw.get("profile_name") or "").strip()
        if not name:
            errors["profile_name"] = "Give the profile a name."
        elif len(name) > 60:
            errors["profile_name"] = "Keep the name under 60 characters."
        errors.pop("generators", None)
        if errors:
            return render(request, "tests.html", user=user, status_code=400,
                          **_tests_context(form, errors, profile_id=None))
        profile_id = profiles.save(name, sel)
        db.log_activity(user["username"], f"Test profile saved: {name}", profiles.describe(sel))
        flash(request, f"Profile \u201c{name}\u201d saved.")
        return RedirectResponse(f"/tests?profile={profile_id}", status_code=303)

    gens = [g for g in (generators.get(int(i)) for i in form["generator_ids"] if str(i).isdigit()) if g]
    not_ready = [g["name"] for g in gens if g["status"] != "ready"]
    if not gens:
        errors["generators"] = "Select at least one generator."
    elif not_ready:
        errors["generators"] = f"Deploy these first: {', '.join(not_ready)}."
    if errors:
        return render(request, "tests.html", user=user, status_code=400, **_tests_context(form, errors))
    run_id = testruns.start(gens, selections, user["username"], volume)
    return RedirectResponse(f"/results/{run_id}", status_code=303)


@app.post("/profiles/{profile_id}/delete")
def profile_delete(request: Request, profile_id: int, user=Depends(user_ready)):
    prof = profiles.get(profile_id)
    if prof:
        users = [s["name"] for s in schedules.all_schedules() if s["profile_id"] == profile_id]
        if users:
            flash(request, f"\u201c{prof['name']}\u201d is used by schedule(s): {', '.join(users)}. "
                           "Change or delete those first.", "error")
            return RedirectResponse(f"/tests?profile={profile_id}", status_code=303)
        profiles.delete(profile_id)
        db.log_activity(user["username"], f"Test profile deleted: {prof['name']}")
        flash(request, f"Profile \u201c{prof['name']}\u201d deleted.")
    return RedirectResponse("/tests", status_code=303)


# ---------------------------------------------------------------- schedules (M6)

def _schedule_form(sch=None) -> dict:
    if not sch:
        bg = next((p for p in profiles.all_profiles() if p["name"] == "Background"), None)
        return {"name": "", "profile_id": str(bg["id"]) if bg else "", "every_min": "5", "window_start": "",
                "window_end": "", "enabled": 1, "all_generators": 1, "generator_ids": []}
    ids = json.loads(sch["generator_ids"])
    return {**dict(sch), "profile_id": str(sch["profile_id"]), "all_generators": 1 if ids == "all" else 0,
            "generator_ids": [] if ids == "all" else [str(i) for i in ids]}


def _schedules_page(request, user, form=None, errors=None, edit_id=None, status_code=200):
    rows = schedules.all_schedules()
    return render(request, "schedules.html", user=user, rows=rows, form=form or _schedule_form(),
                  errors=errors or {}, edit_id=edit_id, profiles=profiles.all_profiles(),
                  gens=generators.all_generators(), every_choices=schedules.EVERY_CHOICES,
                  gen_names={g["id"]: g["name"] for g in generators.all_generators()},
                  status_code=status_code)


@app.get("/schedules", response_class=HTMLResponse)
def schedules_page(request: Request, edit: int = 0, user=Depends(user_ready)):
    sch = schedules.get(edit) if edit else None
    return _schedules_page(request, user, form=_schedule_form(sch) if sch else None, edit_id=edit or None)


@app.post("/schedules")
@app.post("/schedules/{schedule_id}")
async def schedule_save(request: Request, schedule_id: int | None = None, user=Depends(user_ready)):
    raw = await request.form()
    form = {k: raw.get(k, "") for k in ("name", "profile_id", "every_min", "window_start", "window_end",
                                        "enabled", "all_generators")}
    form["generator_ids"] = raw.getlist("generator_ids")
    clean, errors = schedules.validate(form, schedule_id)
    if errors:
        return _schedules_page(request, user, form=form, errors=errors, edit_id=schedule_id, status_code=400)
    new_id = schedules.save(clean, user["username"], schedule_id)
    db.log_activity(user["username"], f"Schedule {'updated' if schedule_id else 'created'}: {clean['name']}")
    flash(request, f"Schedule \u201c{clean['name']}\u201d saved." +
          ("" if clean["enabled"] else " It is paused."))
    return RedirectResponse("/schedules", status_code=303)


@app.post("/schedules/{schedule_id}/{action}")
def schedule_action(request: Request, schedule_id: int, action: str, user=Depends(user_ready)):
    sch = schedules.get(schedule_id)
    if not sch:
        flash(request, "Schedule not found.", "error")
    elif action in ("pause", "resume"):
        schedules.set_enabled(schedule_id, action == "resume")
        db.log_activity(user["username"], f"Schedule {action}d: {sch['name']}")
        flash(request, f"\u201c{sch['name']}\u201d {'paused' if action == 'pause' else 'resumed'}.")
    elif action == "run":
        run_id = schedules.run_now(sch)
        if run_id:
            return RedirectResponse(f"/results/{run_id}", status_code=303)
        flash(request, schedules.get(schedule_id)["last_message"], "warn")
    elif action == "delete":
        schedules.delete(schedule_id)
        db.log_activity(user["username"], f"Schedule deleted: {sch['name']}")
        flash(request, f"Schedule \u201c{sch['name']}\u201d deleted. Its past results are kept.")
    return RedirectResponse("/schedules", status_code=303)


def _result_filters(request: Request) -> tuple[dict, dict]:
    """Filters from the query string: (raw values for the form, values for queries)."""
    q = request.query_params
    raw = {k: q.get(k, "") for k in ("test", "fortigate", "generator", "from", "to")}
    flt = {"test": raw["test"], "fortigate": raw["fortigate"], "generator": raw["generator"]}
    for key, target, extra in (("from", "since", 0), ("to", "until", 86400)):
        try:
            flt[target] = datetime.strptime(raw[key], "%Y-%m-%d").timestamp() + extra if raw[key] else None
        except ValueError:
            raw[key] = ""
    return raw, flt


@app.get("/results", response_class=HTMLResponse)
def results_page(request: Request, user=Depends(user_ready)):
    for r in testruns.list_runs(20):
        if r["state"] == "running":
            testruns.refresh(r["id"])
    raw, flt = _result_filters(request)
    runs = testruns.filtered_runs(flt)
    gens = generators.all_generators()
    return render(request, "results.html", user=user, runs=runs, test_types=testruns.TEST_TYPES,
                  busy=any(r["state"] == "running" for r in runs), filters=raw,
                  filtered=any(raw.values()), query=str(request.query_params),
                  fortigates=sorted({g["fortigate"] for g in gens if g["fortigate"]}),
                  gen_names=sorted(g["name"] for g in gens))


@app.get("/results.csv")
def results_filtered_csv(request: Request, user=Depends(user_ready)):
    _, flt = _result_filters(request)
    rows = testruns.filtered_results(flt, limit=500000)
    return Response(testruns.results_csv(rows), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="results.csv"'})


@app.get("/results/{run_id}.csv")
def result_csv(run_id: int, user=Depends(user_ready)):
    run, _, results = testruns.get_run(run_id)
    if not run:
        return Response("Not found", status_code=404)
    return Response(testruns.results_csv(results), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="run-{run_id}-{run["test_type"]}.csv"'})


@app.get("/results/{run_id}", response_class=HTMLResponse)
def result_page(request: Request, run_id: int, verdict: str = "", user=Depends(user_ready)):
    testruns.refresh(run_id)
    run, gens, results = testruns.get_run(run_id)
    if not run:
        flash(request, "Test run not found.", "error")
        return RedirectResponse("/results", status_code=303)
    return render(request, "result.html", user=user, run=run, gens=gens,
                  sections=testruns.sections(run, gens, results, verdict), volume=testruns.run_volume(run),
                  source_modes=testruns.SOURCE_MODES,
                  expected=sum(g["expected"] or run["item_count"] for g in gens), done=len(results))


# ---------------------------------------------------------------- test content (M3, M4)

DETECTION_KEYS = ("block_page_text", "warn_page_text", "av_block_page_text", "app_block_page_text",
                  "ips_block_page_text", "ips_target_url", "request_delay_ms")


def _content_page(request, user, edited: dict | None = None, status_code=200):
    """edited: {kind: (text, errors)} for a list that failed validation."""
    edited = edited or {}
    settings = db.get_settings()
    lists = {}
    for kind, meta in content.LISTS.items():
        text, errors = edited.get(kind, (content.text(kind), []))
        lists[kind] = {**meta, "kind": kind, "text": text, "errors": errors,
                       "customized": content.is_customized(kind), "items": content.items(kind)}
    wf = lists["webfilter"]["items"]
    av = lists["antivirus"]["items"]
    return render(request, "content.html", user=user, lists=lists, sources=content.SOURCES,
                  by_source={s: len([i for i in wf if i["source"] == s]) for s in content.SOURCES},
                  groups=content.groups(wf), av_formats=content.AV_FORMATS,
                  av_http=len([i for i in av if i["scheme"] == "http"]),
                  detection={k: settings[k] for k in DETECTION_KEYS}, status_code=status_code)


@app.get("/content", response_class=HTMLResponse)
def content_page(request: Request, user=Depends(user_ready)):
    return _content_page(request, user)


@app.post("/content/detection")
async def content_detection(request: Request, user=Depends(user_ready)):
    form = await request.form()
    values = {k: str(form.get(k, "")).strip() for k in DETECTION_KEYS}
    for key in ("block_page_text", "warn_page_text", "av_block_page_text", "app_block_page_text",
                "ips_block_page_text"):
        values[key] = "\n".join(ln.strip() for ln in values[key].splitlines() if ln.strip())
    target = urlsplit(values["ips_target_url"])
    problem = None
    if not all(values[k] for k in ("block_page_text", "av_block_page_text", "app_block_page_text")):
        problem = "Enter at least one line of block page text for web filtering, antivirus and application control."
    elif target.scheme not in ("http", "https") or not target.hostname:
        problem = "IPS target URL must start with http:// or https://."
    elif not values["request_delay_ms"].isdigit() or not 0 <= int(values["request_delay_ms"]) <= 60000:
        problem = "Delay must be a whole number of milliseconds between 0 and 60000."
    if problem:
        flash(request, problem, "error")
        return RedirectResponse("/content", status_code=303)
    db.set_settings(**values)
    db.log_activity(user["username"], "Block page detection saved", json.dumps(values))
    flash(request, "Detection settings saved. They apply to the next test run.")
    return RedirectResponse("/content", status_code=303)


@app.get("/content/{kind}.csv")
def content_download(kind: str, user=Depends(user_ready)):
    if kind not in content.LISTS:
        return Response("Not found", status_code=404)
    return Response(content.text(kind), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{content.LISTS[kind]["download"]}"'})


@app.post("/content/{kind}")
async def content_save(request: Request, kind: str, user=Depends(user_ready)):
    if kind not in content.LISTS:
        flash(request, "Unknown list.", "error")
        return RedirectResponse("/content", status_code=303)
    title = content.LISTS[kind]["title"]
    form = await request.form()
    if form.get("action") == "reset":
        content.reset(kind)
        db.log_activity(user["username"], f"{title} reset to the default")
        flash(request, f"{title}: reset to the default that ships with the manager.")
        return RedirectResponse(f"/content#{kind}", status_code=303)
    upload = form.get("csv_file")
    text = form.get("text", "")
    if upload is not None and getattr(upload, "filename", ""):
        text = (await upload.read()).decode("utf-8-sig", errors="replace")
    rows, errors = content.parse(kind, text)
    if errors:
        return _content_page(request, user, edited={kind: (text, errors[:30])}, status_code=400)
    content.save(kind, text)
    db.log_activity(user["username"], f"{title} saved", f"{len(rows)} rows")
    noun = {"webfilter": "URLs", "antivirus": "files", "appcontrol": "applications"}[kind]
    flash(request, f"{title}: saved {len(rows)} {noun}.")
    return RedirectResponse(f"/content#{kind}", status_code=303)


@app.get("/packages", response_class=HTMLResponse)
def packages(request: Request, user=Depends(user_ready)):
    return render(request, "packages.html", user=user, manifest=repo_manifest(),
                  packages=generator_packages(), builds=jobs.recent(10, "repo-build"))


@app.post("/packages/build")
def packages_build(request: Request, user=Depends(user_ready)):
    try:
        job_id = start_repo_build(user["username"])
        db.log_activity(user["username"], "Repository build started", f"job {job_id}")
    except jobs.JobBusy as busy:
        flash(request, "A repository build is already running.", "warn")
        job_id = busy.job_id
    return RedirectResponse(f"/jobs/{job_id}?back=/packages", status_code=303)


@app.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_page(request: Request, job_id: int, back: str = "/", user=Depends(user_any)):
    job = jobs.get(job_id)
    if not job:
        flash(request, f"Job {job_id} not found.", "error")
        return RedirectResponse("/", status_code=303)
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    return render(request, "job.html", user=user, job=job, back=back)


@app.get("/jobs/{job_id}/log")
def job_log(job_id: int, offset: int = 0, user=Depends(user_any)):
    job = jobs.get(job_id)
    if not job:
        return JSONResponse({"error": "not found"}, status_code=404)
    text, new_offset = jobs.read_log(job_id, max(0, offset))
    elapsed = (job["finished"] or time.time()) - (job["started"] or job["created"])
    return {"text": text, "offset": new_offset, "state": job["state"],
            "exit_code": job["exit_code"], "elapsed": round(elapsed)}


# ---------------------------------------------------------------- settings

@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, user=Depends(user_ready)):
    s = db.get_settings()
    return render(request, "settings.html", user=user, form=s, errors={},
                  has_gen_password=bool(s["gen_password_enc"]))


@app.post("/settings/limits")
async def settings_limits(request: Request, user=Depends(user_ready)):
    form = dict(await request.form())
    errors = {}
    rate = str(form.get("rate_limit_per_min", "")).strip()
    keep = str(form.get("retention_days", "")).strip()
    if not rate.isdigit() or int(rate) > 100000:
        errors["rate_limit_per_min"] = "A whole number of requests per minute (0 = no limit)."
    if not keep.isdigit() or not 1 <= int(keep) <= 3650:
        errors["retention_days"] = "Keep data from 1 to 3650 days."
    s = db.get_settings()
    if errors:
        return render(request, "settings.html", user=user, form={**s, **form}, errors=errors,
                      has_gen_password=bool(s["gen_password_enc"]), status_code=400)
    db.set_settings(rate_limit_per_min=str(int(rate)), retention_days=str(int(keep)))
    db.log_activity(user["username"], "Limits saved", f"{int(rate)} requests/min per generator, keep {int(keep)} days")
    removed = schedules.cleanup()
    flash(request, "Limits saved." + (f" Removed {removed['runs']} old runs and {removed['jobs']} old job logs."
                                     if removed.get("runs") or removed.get("jobs") else ""))
    return RedirectResponse("/settings#limits", status_code=303)


@app.post("/settings/network")
async def settings_network(request: Request, user=Depends(user_ready)):
    form = dict(await request.form())
    clean, errors = validation.network_settings(form)
    s = db.get_settings()
    if errors:
        return render(request, "settings.html", user=user, form={**s, **form}, errors=errors,
                      has_gen_password=bool(s["gen_password_enc"]), status_code=400)
    db.set_settings(**clean)
    db.log_activity(user["username"], "Network settings saved", json.dumps(clean))
    if clean["mgmt_subnet"] != s["mgmt_subnet"]:
        try:
            job_id = start_apply_network(user["username"], clean["mgmt_subnet"])
            return RedirectResponse(f"/jobs/{job_id}?back=/settings", status_code=303)
        except jobs.JobBusy:
            flash(request, "A firewall update is already running; save again when it finishes.", "warn")
    flash(request, "Network settings saved.")
    return RedirectResponse("/settings", status_code=303)


@app.post("/settings/generator-login")
async def settings_generator_login(request: Request, user=Depends(user_ready)):
    form = dict(await request.form())
    s = db.get_settings()
    clean, errors = validation.generator_login(form, bool(s["gen_password_enc"]))
    if errors:
        return render(request, "settings.html", user=user, form={**s, **form}, errors=errors,
                      has_gen_password=bool(s["gen_password_enc"]), status_code=400)
    _save_generator_login(clean, user)
    flash(request, "Generator login saved.")
    return RedirectResponse("/settings", status_code=303)


@app.post("/settings/password")
def settings_password(request: Request, current: str = Form(""), password: str = Form(""),
                      confirm: str = Form(""), user=Depends(user_ready)):
    error = None
    if not security.verify_password(current, user["pw_hash"]):
        error = "Current password is wrong."
    else:
        error = security.password_problem(password)
        if not error and password != confirm:
            error = "The two new passwords do not match."
    if error:
        flash(request, error, "error")
        return RedirectResponse("/settings#password", status_code=303)
    with db.session() as conn:
        conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (security.hash_password(password), user["id"]))
    db.log_activity(user["username"], "Changed own password")
    flash(request, "Password changed.")
    return RedirectResponse("/settings", status_code=303)


@app.get("/activity", response_class=HTMLResponse)
def activity_page(request: Request, user=Depends(user_ready)):
    with db.session() as conn:
        rows = conn.execute("SELECT * FROM activity ORDER BY id DESC LIMIT 200").fetchall()
        job_rows = conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 50").fetchall()
    return render(request, "activity.html", user=user, rows=rows, job_rows=job_rows)
