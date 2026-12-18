"""Paths and commands, overridable through environment variables.

Production values match the layout created by manager/install.sh. For local
development, point the directories somewhere writable and replace the
privileged commands with harmless stand-ins.
"""
import os
import shlex
from pathlib import Path

APP_DIR = Path(os.environ.get("TRAFFICGEN_APP_DIR", Path(__file__).resolve().parents[2]))
DATA_DIR = Path(os.environ.get("TRAFFICGEN_DATA_DIR", "/var/lib/trafficgen"))
ETC_DIR = Path(os.environ.get("TRAFFICGEN_ETC_DIR", "/etc/trafficgen"))
SRV_DIR = Path(os.environ.get("TRAFFICGEN_SRV_DIR", "/srv/trafficgen"))

DB_PATH = DATA_DIR / "trafficgen.db"
JOB_LOG_DIR = DATA_DIR / "jobs"
SECRET_KEY_PATH = ETC_DIR / "secret.key"
SESSION_KEY_PATH = ETC_DIR / "session.key"
REPO_MANIFEST = SRV_DIR / "debian" / "manifest.json"
GENERATOR_PACKAGES = APP_DIR / "packaging" / "generator-packages.txt"
ANSIBLE_DIR = APP_DIR / "ansible"
RUN_DIR = DATA_DIR / "run"          # per-job inventories (contain secrets, deleted after the job)
RESULTS_DIR = DATA_DIR / "results"  # per-job JSON written by the playbooks
SSH_KEY_PATH = DATA_DIR / "ssh" / "id_ed25519"

# Ansible runs as the portal's service user; no sudo needed on the manager.
ANSIBLE_PLAYBOOK_CMD = shlex.split(os.environ.get("TRAFFICGEN_ANSIBLE_CMD", "ansible-playbook"))
# At most this many generator jobs (check/deploy) run at the same time.
MAX_PARALLEL_GENERATOR_JOBS = int(os.environ.get("TRAFFICGEN_MAX_PARALLEL", "6"))

# Privileged helpers run through sudo rules installed by install.sh.
BUILD_REPO_CMD = shlex.split(
    os.environ.get("TRAFFICGEN_BUILD_REPO_CMD", f"sudo -n {APP_DIR}/packaging/build-repo.sh")
)
APPLY_NETWORK_CMD = shlex.split(
    os.environ.get("TRAFFICGEN_APPLY_NETWORK_CMD", f"sudo -n {APP_DIR}/manager/system/apply-network.sh")
)

# Session cookie is HTTPS-only in production (portal is behind nginx TLS).
SECURE_COOKIES = os.environ.get("TRAFFICGEN_DEV") != "1"

DEFAULT_SETTINGS = {
    "mgmt_subnet": "10.254.254.0/24",
    "data_subnet": "192.168.100.0/24",
    "default_gateway": "192.168.100.254",
    "default_dns": "192.168.100.254",
    "manager_mgmt_ip": "",
    "gen_username": "fortinet",
    "gen_password_enc": "",
    "wizard_step": "1",
    "wizard_done": "0",
    # Text that identifies FortiGate replacement pages (one per line; FortiOS versions differ).
    "block_page_text": "Web Page Blocked\nWeb Filter Violation",
    "warn_page_text": "Web Page Warning\nWeb Filter Warning",
    "request_delay_ms": "1000",
    "av_block_page_text": "High Security Alert\nis infected with the virus\nVirus Detected",
    "app_block_page_text": "Application Blocked\nblocked by application control\nApplication Control Violation",
    # IPS: where signature-matching payloads are sent (response is irrelevant; it must
    # traverse an IPS-enabled policy), and optional text of an IPS block/redirect page.
    "ips_target_url": "https://www.example.com/",
    "ips_block_page_text": "Intrusion Prevention\nAttack Detected\nIPS",
    # M6: requests per minute per generator (0 = no limit) and days results and job logs are kept.
    "rate_limit_per_min": "600",
    "retention_days": "90",
}

# Test content: defaults ship with the code; edits made in the portal are saved under DATA_DIR.
DEFAULT_WEBFILTER_URLS = APP_DIR / "content" / "webfilter" / "urls.csv"
WEBFILTER_URLS = DATA_DIR / "content" / "webfilter-urls.csv"
DEFAULT_AV_FILES = APP_DIR / "content" / "antivirus" / "files.csv"
AV_FILES = DATA_DIR / "content" / "antivirus-files.csv"
DEFAULT_APP_LIST = APP_DIR / "content" / "appcontrol" / "apps.csv"
APP_LIST = DATA_DIR / "content" / "appcontrol-apps.csv"
DEFAULT_IPS_SIGNATURES = APP_DIR / "content" / "ips" / "signatures.csv"
IPS_SIGNATURES = DATA_DIR / "content" / "ips-signatures.csv"

# How the manager reaches deployed generators to run tests (key login only).
SSH_CMD = shlex.split(os.environ.get("TRAFFICGEN_SSH_CMD", "ssh"))
GENERATOR_RUNNER = "/opt/trafficgen/run.py"
