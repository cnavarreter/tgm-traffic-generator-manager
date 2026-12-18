"""Generators: inventory, validation, and the Check / Deploy jobs (spec §5.2, §5.3, §6)."""
import csv
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time

from . import __version__, config, db, jobs, security

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
FIELDS = ("name", "fortigate", "mgmt_ip", "data_ip", "gateway", "dns", "extra_ips", "data_subnet")
MAX_EXTRA_IPS = 64
BUSY_STATES = ("checking", "deploying", "decommissioning")


# ---------------------------------------------------------------- storage

def hostname_for(name: str) -> str:
    """Linux hostnames cannot contain underscores: partnera_client -> partnera-client."""
    return name.lower().replace("_", "-")


def extra_ip_list(gen) -> list[str]:
    value = gen["extra_ips"] if "extra_ips" in gen.keys() else ""
    return [ip for ip in (value or "").split(",") if ip]


def source_ips(gen) -> list[str]:
    """All addresses a generator sends test traffic from: its data IP first, then the extra ones."""
    return [gen["data_ip"]] + extra_ip_list(gen)


def compact_ips(ips: list[str]) -> str:
    """192.168.100.111,...,192.168.100.120,192.168.100.130 -> '192.168.100.111-120, 192.168.100.130'."""
    addrs = sorted(ipaddress.IPv4Address(i) for i in ips)
    parts, start, prev = [], None, None
    for a in addrs + [None]:
        if start is not None and (a is None or int(a) != int(prev) + 1 or a.packed[:3] != start.packed[:3]):
            parts.append(str(start) if start == prev else f"{start}-{str(prev).rsplit('.', 1)[1]}")
            start = None
        if a is not None and start is None:
            start = a
        prev = a
    return ", ".join(parts)


def parse_extra_ips(text: str) -> tuple[list[str], str | None]:
    """Parse '192.168.100.111-120, 192.168.100.130' (also ; or spaces). Returns (ips, error)."""
    ips: list[str] = []
    for token in re.split(r"[,;\s]+", (text or "").strip()):
        if not token:
            continue
        first, dash, last = token.partition("-")
        try:
            start = ipaddress.IPv4Address(first)
            if dash:
                end = ipaddress.IPv4Address(last) if "." in last else ipaddress.IPv4Address(
                    first.rsplit(".", 1)[0] + "." + last)
            else:
                end = start
        except ValueError:
            return [], f"'{token}' is not an IP address or range like 192.168.100.111-120."
        if int(end) < int(start):
            return [], f"'{token}': the range ends before it starts."
        if int(end) - int(start) >= MAX_EXTRA_IPS:
            return [], f"At most {MAX_EXTRA_IPS} extra IPs per generator."
        ips.extend(str(ipaddress.IPv4Address(n)) for n in range(int(start), int(end) + 1))
    if len(ips) > MAX_EXTRA_IPS:
        return [], f"At most {MAX_EXTRA_IPS} extra IPs per generator."
    if len(set(ips)) != len(ips):
        return [], "The same IP is listed twice."
    return ips, None


def all_generators():
    with db.session() as conn:
        return conn.execute("SELECT * FROM generators ORDER BY fortigate, name").fetchall()


def get(gen_id: int):
    with db.session() as conn:
        return conn.execute("SELECT * FROM generators WHERE id=?", (gen_id,)).fetchone()


def create(clean: dict) -> int:
    now = time.time()
    with db.session() as conn:
        cur = conn.execute(
            "INSERT INTO generators(name, hostname, fortigate, mgmt_ip, data_ip, gateway, dns, extra_ips, "
            "data_subnet, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (clean["name"], hostname_for(clean["name"]), clean["fortigate"], clean["mgmt_ip"],
             clean["data_ip"], clean["gateway"], clean["dns"], clean.get("extra_ips", ""),
             clean.get("data_subnet", ""), now, now),
        )
        return cur.lastrowid


def update(gen_id: int, clean: dict) -> None:
    with db.session() as conn:
        conn.execute(
            "UPDATE generators SET name=?, hostname=?, fortigate=?, mgmt_ip=?, data_ip=?, gateway=?, dns=?, "
            "extra_ips=?, data_subnet=?, updated=? WHERE id=?",
            (clean["name"], hostname_for(clean["name"]), clean["fortigate"], clean["mgmt_ip"],
             clean["data_ip"], clean["gateway"], clean["dns"], clean.get("extra_ips", ""),
             clean.get("data_subnet", ""), time.time(), gen_id),
        )


def delete(gen_id: int) -> None:
    with db.session() as conn:
        conn.execute("DELETE FROM generators WHERE id=?", (gen_id,))


def _set(gen_id: int, **values) -> None:
    cols = ", ".join(f"{k}=?" for k in values)
    with db.session() as conn:
        conn.execute(f"UPDATE generators SET {cols}, updated=? WHERE id=?", (*values.values(), time.time(), gen_id))


def status_counts() -> dict:
    with db.session() as conn:
        rows = conn.execute("SELECT status, COUNT(*) AS n FROM generators GROUP BY status").fetchall()
    return {r["status"]: r["n"] for r in rows}


# ---------------------------------------------------------------- validation

def validate(form: dict, settings: dict, exclude_id: int | None = None, batch: list[dict] | None = None):
    """Validate one generator row. Returns (clean, errors by field).

    Checks uniqueness against saved generators (except exclude_id) and against
    earlier rows of the same bulk batch.
    """
    errors: dict[str, str] = {}
    clean = {f: (form.get(f) or "").strip() for f in FIELDS}
    mgmt_net = ipaddress.IPv4Network(settings["mgmt_subnet"])
    default_net = ipaddress.IPv4Network(settings["data_subnet"])
    data_net = default_net
    if clean["data_subnet"]:
        try:
            data_net = ipaddress.IPv4Network(clean["data_subnet"], strict=False)
            if not 8 <= data_net.prefixlen <= 30:
                errors["data_subnet"] = "Use a prefix from /8 to /30, e.g. 192.168.50.0/24."
            elif data_net.overlaps(mgmt_net):
                errors["data_subnet"] = "Must not overlap the management subnet."
        except ValueError:
            errors["data_subnet"] = "Enter a network like 192.168.50.0/24."
        if "data_subnet" in errors:
            data_net = default_net
    # Stored only when it differs from Settings, so a generator on the default follows Settings.
    clean["data_subnet"] = "" if data_net == default_net else str(data_net)
    if not clean["gateway"]:
        # Default gateway: the Settings one, or the same host number in this generator's subnet.
        gw_default = ipaddress.IPv4Address(settings["default_gateway"])
        if data_net != default_net:
            offset = int(gw_default) - int(default_net.network_address)
            gw_default = (ipaddress.IPv4Address(int(data_net.network_address) + offset)
                          if offset < data_net.num_addresses - 1 else data_net.broadcast_address - 1)
        clean["gateway"] = str(gw_default)
    clean["dns"] = clean["dns"] or settings["default_dns"]

    if not NAME_RE.match(clean["name"]):
        errors["name"] = "Use letters, digits, _ and - (max 63, starting with a letter or digit)."
    if len(clean["fortigate"]) > 64:
        errors["fortigate"] = "At most 64 characters."

    def check_ip(field, label, net=None):
        try:
            ip = ipaddress.IPv4Address(clean[field])
        except ValueError:
            errors[field] = f"{label} must be an IPv4 address."
            return None
        if net is not None and (ip not in net or ip in (net.network_address, net.broadcast_address)):
            errors[field] = f"{label} must be a host address in {net}."
            return None
        clean[field] = str(ip)
        return ip

    mgmt = check_ip("mgmt_ip", "Management IP", mgmt_net)
    data = check_ip("data_ip", "Data IP", data_net)
    gw = check_ip("gateway", "Gateway", data_net)
    check_ip("dns", "DNS")
    if mgmt and settings.get("manager_mgmt_ip") == str(mgmt):
        errors["mgmt_ip"] = "This is the manager's own management IP."
    if data and gw and data == gw:
        errors["data_ip"] = "Data IP cannot be the gateway."

    extras, problem = parse_extra_ips(clean["extra_ips"])
    if problem:
        errors["extra_ips"] = problem
    else:
        for ip in extras:
            addr = ipaddress.IPv4Address(ip)
            if addr not in data_net or addr in (data_net.network_address, data_net.broadcast_address):
                errors["extra_ips"] = f"{ip} is not a host address in {data_net}."
            elif ip in (clean["data_ip"], clean["gateway"], clean["dns"]):
                errors["extra_ips"] = f"{ip} is already this generator's data IP, gateway or DNS."
            if "extra_ips" in errors:
                break
    clean["extra_ips"] = ",".join(extras) if "extra_ips" not in errors else clean["extra_ips"]

    others = [g for g in all_generators() if g["id"] != exclude_id] + list(batch or [])
    for g in others:
        if "name" not in errors and (g["name"].lower() == clean["name"].lower()
                                     or hostname_for(g["name"]) == hostname_for(clean["name"])):
            errors["name"] = f"Name already used by {g['name']}."
        if "mgmt_ip" not in errors and g["mgmt_ip"] == clean["mgmt_ip"]:
            errors["mgmt_ip"] = f"Already used by {g['name']}."
        theirs = set(source_ips(g))
        if "data_ip" not in errors and clean["data_ip"] in theirs:
            errors["data_ip"] = f"Already used by {g['name']}."
        if "extra_ips" not in errors:
            clash = sorted(theirs & set(extras), key=ipaddress.IPv4Address)
            if clash:
                errors["extra_ips"] = f"{compact_ips(clash)} already used by {g['name']}."
    return clean, errors


def parse_bulk(text: str, settings: dict) -> list[dict]:
    """Parse pasted CSV rows. Returns [{line, values, clean, errors}]; header row optional."""
    rows = []
    batch: list[dict] = []
    reader = csv.reader(io.StringIO(text.strip()))
    for line_no, cells in enumerate(reader, start=1):
        cells = [c.strip() for c in cells]
        if not any(cells) or cells[0].startswith("#"):
            continue
        if line_no == 1 and cells[0].lower() == "name":
            continue
        values = dict(zip(FIELDS, cells + [""] * (len(FIELDS) - len(cells))))
        errors = {}
        if len(cells) > len(FIELDS):
            errors["row"] = (f"Too many columns ({len(cells)}); expected {', '.join(FIELDS)}. "
                             "Separate several extra IPs with ; or spaces, not commas.")
        clean, field_errors = validate(values, settings, batch=batch)
        errors.update(field_errors)
        rows.append({"line": line_no, "values": values, "clean": clean, "errors": errors})
        if not errors:
            batch.append(clean)
    return rows


# ---------------------------------------------------------------- jobs

def ensure_ssh_key() -> str:
    """Create the manager's SSH key on first use; return the public key."""
    key = config.SSH_KEY_PATH
    if not key.exists():
        key.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "trafficgen-manager", "-f", str(key)],
                       check=True)
    return key.with_suffix(".pub").read_text().strip()


def generator_packages() -> list[str]:
    try:
        lines = config.GENERATOR_PACKAGES.read_text().splitlines()
    except FileNotFoundError:
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def _prepare_run(gen, settings: dict, tag: str) -> tuple:
    """Write a private inventory for one job. Returns (run_dir, result_file)."""
    pubkey = ensure_ssh_key()
    password = security.decrypt(settings["gen_password_enc"])
    run_dir = config.RUN_DIR / f"{tag}-{gen['id']}-{time.time_ns()}"
    run_dir.mkdir(mode=0o700, parents=True)
    result_file = config.RESULTS_DIR / f"{run_dir.name}.json"
    host = {
        "ansible_host": gen["mgmt_ip"],
        "ansible_user": settings["gen_username"],
        "ansible_ssh_private_key_file": str(config.SSH_KEY_PATH),
        "ansible_ssh_common_args": "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                                   "-o ConnectTimeout=10",
        "gen_name": gen["name"],
        "gen_hostname": gen["hostname"],
        "gen_fortigate": gen["fortigate"],
        "gen_mgmt_ip": gen["mgmt_ip"],
        "gen_data_ip": gen["data_ip"],
        "gen_gateway": gen["gateway"],
        "gen_dns": gen["dns"],
        "gen_extra_ips": extra_ip_list(gen),
        "gen_data_prefix": data_network(gen, settings).prefixlen,
        "manager_ip": settings["manager_mgmt_ip"],
        "repo_url": f"http://{settings['manager_mgmt_ip']}/debian",
        "manager_pubkey": pubkey,
        "generator_packages": generator_packages(),
        "trafficgen_version": __version__,
        "result_file": str(result_file),
    }
    if password:
        host["ansible_password"] = password
        host["ansible_become_password"] = password
    inventory = run_dir / "inventory.yml"
    with open(inventory, "w", opener=lambda p, f: os.open(p, f, 0o600)) as fh:
        json.dump({"all": {"hosts": {gen["hostname"]: host}}}, fh)
    return run_dir, result_file


def _ansible_env(run_dir) -> dict:
    return {
        "ANSIBLE_HOST_KEY_CHECKING": "False",
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_RETRY_FILES_ENABLED": "False",
        "ANSIBLE_PYTHON_INTERPRETER": "auto_silent",
        "ANSIBLE_LOCAL_TEMP": str(run_dir / "tmp"),
        "ANSIBLE_SSH_RETRIES": "1",
        "ANSIBLE_TIMEOUT": "15",
        "ANSIBLE_DISPLAY_SKIPPED_HOSTS": "False",
        "PYTHONUNBUFFERED": "1",  # stream the log live instead of in blocks
    }


def _read_result(result_file) -> dict | None:
    try:
        return json.loads(result_file.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def start_check(gen, settings: dict, username: str) -> int:
    run_dir, result_file = _prepare_run(gen, settings, "check")
    previous = gen["status"]

    def finished(job_id, state):
        result = _read_result(result_file) or {}
        items = evaluate_check(gen, settings, result)
        reachable = result.get("ssh", False)
        status = previous if reachable else "unreachable"
        if status in BUSY_STATES:
            status = "new"
        _set(gen["id"], status=status, last_check=json.dumps(items), last_check_at=time.time())
        failed = [i["name"] for i in items if i["level"] == "fail"]
        db.log_activity(username, f"Check {gen['name']}",
                        "all checks passed" if not failed else "failed: " + ", ".join(failed))
        shutil.rmtree(run_dir, ignore_errors=True)

    job_id = _start(gen, "check", f"Check {gen['name']}", run_dir, username, finished)
    _set(gen["id"], status="checking", last_job_id=job_id)
    return job_id


def start_deploy(gen, settings: dict, username: str) -> int:
    run_dir, result_file = _prepare_run(gen, settings, "deploy")

    def finished(job_id, state):
        result = _read_result(result_file)
        if state == "succeeded" and result:
            _set(gen["id"], status="ready", version=result.get("version", ""), last_deploy=json.dumps(result),
                 deployed_at=time.time())
            db.log_activity(username, f"Deployed {gen['name']}", f"version {result.get('version')}")
        else:
            _set(gen["id"], status="error")
            db.log_activity(username, f"Deploy failed: {gen['name']}", f"job {job_id}")
        shutil.rmtree(run_dir, ignore_errors=True)

    job_id = _start(gen, "deploy", f"Deploy {gen['name']}", run_dir, username, finished)
    _set(gen["id"], status="deploying", last_job_id=job_id)
    return job_id


def start_undeploy(gen, settings: dict, username: str) -> int:
    """Clean the generator VM over SSH, then remove it from the portal on success."""
    run_dir, result_file = _prepare_run(gen, settings, "undeploy")

    def finished(job_id, state):
        result = _read_result(result_file)
        if state == "succeeded" and result and result.get("decommissioned"):
            delete(gen["id"])
            db.log_activity(username, f"Decommissioned {gen['name']}",
                            "VM cleaned and removed from portal")
        else:
            _set(gen["id"], status="error")
            db.log_activity(username, f"Decommission failed: {gen['name']}",
                            f"job {job_id}; VM not fully cleaned, generator kept")
        shutil.rmtree(run_dir, ignore_errors=True)

    job_id = _start(gen, "undeploy", f"Decommission {gen['name']}", run_dir, username, finished)
    _set(gen["id"], status="decommissioning", last_job_id=job_id)
    return job_id


def _start(gen, playbook: str, title: str, run_dir, username, finished) -> int:
    cmd = config.ANSIBLE_PLAYBOOK_CMD + [
        "-i", str(run_dir / "inventory.yml"), str(config.ANSIBLE_DIR / f"{playbook}.yml"),
    ]
    try:
        return jobs.start(f"generator:{gen['id']}", title, cmd, username, on_finish=finished,
                          env=_ansible_env(run_dir), pooled=True)
    except jobs.JobBusy:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise


# ---------------------------------------------------------------- check evaluation

def _facts(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            out[key.strip()] = value.strip()
    return out


def evaluate_check(gen, settings: dict, result: dict) -> list[dict]:
    """Turn the raw check.yml output into a pass/warn/fail list with hints."""
    items = []

    def add(name, level, detail="", hint=""):
        items.append({"name": name, "level": level, "detail": detail, "hint": hint})

    if not result.get("tcp22"):
        add("Management network reaches SSH", "fail", f"No answer on {gen['mgmt_ip']}:22",
            "Check the generator's management IP, that it is powered on, and that SSH is installed and running.")
        return items
    add("Management network reaches SSH", "ok", f"{gen['mgmt_ip']}:22 open")

    if not result.get("ssh"):
        add("SSH login", "fail", result.get("ssh_error", "Login refused"),
            f"Check that user '{settings['gen_username']}' exists and the default password in Settings is right. "
            "After a deploy, only the manager's key is accepted.")
        return items
    add("SSH login", "ok", f"as {settings['gen_username']}")

    if result.get("sudo"):
        add("Administrator rights (sudo)", "ok")
    else:
        add("Administrator rights (sudo)", "fail", "sudo did not work",
            f"Install sudo and add '{settings['gen_username']}' to the sudo group.")

    f = _facts(result.get("facts", ""))
    os_name = f.get("os", "")
    if os_name.startswith("debian 13"):
        add("Operating system", "ok", "Debian 13")
    else:
        add("Operating system", "warn", os_name or "unknown", "Generators are built for Debian 13.")

    addrs = {}
    for pair in f.get("addrs", "").split():
        iface, _, cidr = pair.partition("=")
        if cidr:
            addrs[cidr.split("/")[0]] = (iface, cidr)
    mgmt_if = addrs.get(gen["mgmt_ip"], (None,))[0]
    data_if = addrs.get(gen["data_ip"], (None,))[0]
    found = ", ".join(f"{i} {c}" for i, c in addrs.values()) or "none"
    if mgmt_if:
        add("Management IP configured", "ok", f"{gen['mgmt_ip']} on {mgmt_if}")
    else:
        add("Management IP configured", "fail", f"Found: {found}", "Set the management IP in Fabric Studio.")
    if data_if:
        add("Data IP configured", "ok", f"{gen['data_ip']} on {data_if}")
    else:
        add("Data IP configured", "fail", f"Found: {found}",
            "Set the data IP in Fabric Studio, or correct it here.")

    extras = extra_ip_list(gen)
    if extras:
        missing = [ip for ip in extras if ip not in addrs]
        wrong_if = [ip for ip in extras if ip in addrs and data_if and addrs[ip][0] != data_if]
        if not missing and not wrong_if:
            add("Extra source IPs configured", "ok", f"{len(extras)} on {data_if}: {compact_ips(extras)}")
        elif wrong_if:
            add("Extra source IPs configured", "fail", f"{compact_ips(wrong_if)} not on the data interface",
                "Remove them from the other interface; Deploy adds them to the data interface.")
        elif len(missing) == len(extras):
            add("Extra source IPs configured", "warn", f"None of {len(extras)} configured yet",
                "Deploy adds them to the data interface.")
        else:
            add("Extra source IPs configured", "warn", f"Missing {compact_ips(missing)}",
                "Deploy again to add them.")

    default = f.get("default", "")
    m = re.search(r"via (\S+) dev (\S+)", default)
    n_default = int(f.get("defaults", "0") or 0)
    if not m:
        add("Default gateway", "fail", "No default route", f"Set the default gateway to {gen['gateway']} on the data interface.")
    elif m.group(1) != gen["gateway"]:
        add("Default gateway", "fail", f"via {m.group(1)} on {m.group(2)}", f"Expected {gen['gateway']}.")
    elif mgmt_if and m.group(2) == mgmt_if:
        add("Default gateway", "fail", f"via {m.group(1)} on the management interface",
            "The default route must use the data interface.")
    else:
        add("Default gateway", "ok", f"via {m.group(1)} on {m.group(2)}")
    if n_default > 1:
        add("Only one default route", "fail", f"{n_default} default routes",
            "Remove the gateway from the management interface; test traffic could bypass the FortiGate.")

    route = f.get("route_out", "")
    if mgmt_if and f" dev {mgmt_if}" in route:
        add("Internet traffic uses the data interface", "fail", route,
            "Internet traffic would leave through the management network.")
    elif route:
        add("Internet traffic uses the data interface", "ok", route)

    if f.get("dns"):
        add("DNS", "ok", f"wfurltest.fortiguard.com → {f['dns']} (servers: {f.get('resolv', '?')})")
    else:
        add("DNS", "warn", f"No answer (servers: {f.get('resolv') or 'none'})",
            f"Deploy sets DNS to {gen['dns']}. If it still fails, check the FortiGate DNS service.")

    if f.get("inet") == "ok":
        add("Internet through the FortiGate", "ok", "Reached wfurltest.fortiguard.com:443")
    elif f.get("inet_ip") == "ok":
        add("Internet through the FortiGate", "warn", "IP reachable, name not",
            "DNS problem; deploy sets DNS, then check again.")
    else:
        add("Internet through the FortiGate", "fail", "No connection",
            "Check the FortiGate policy and NAT for the data subnet.")

    if f.get("repo") == "ok":
        add("Package repository on the manager", "ok", f"{settings['manager_mgmt_ip']}:80")
    else:
        add("Package repository on the manager", "fail", f"No connection to {settings['manager_mgmt_ip']}:80",
            "Check the management IP of the manager in Settings and the management subnet.")
    return items


def data_network(gen, settings: dict) -> ipaddress.IPv4Network:
    """This generator's data subnet (its own, or the default from Settings)."""
    own = gen["data_subnet"] if "data_subnet" in gen.keys() else ""
    return ipaddress.IPv4Network(own or settings["data_subnet"])


def is_outdated(gen) -> bool:
    """Deployed with an older manager version (its test script may lack newer features)."""
    return bool(gen["version"]) and gen["version"] != __version__ and gen["status"] not in BUSY_STATES
