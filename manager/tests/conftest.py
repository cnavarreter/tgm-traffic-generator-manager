import os
import sys
import tempfile
from pathlib import Path

# Configure a throwaway environment before the app is imported.
_tmp = Path(tempfile.mkdtemp(prefix="trafficgen-test-"))
_here = Path(__file__).resolve().parent
os.environ.update(
    TRAFFICGEN_DEV="1",
    TRAFFICGEN_DATA_DIR=str(_tmp / "data"),
    TRAFFICGEN_ETC_DIR=str(_tmp / "etc"),
    TRAFFICGEN_SRV_DIR=str(_tmp / "srv"),
    TRAFFICGEN_BUILD_REPO_CMD=f"bash {_here / 'fake_build_repo.sh'}",
    TRAFFICGEN_APPLY_NETWORK_CMD="echo applied",
    TRAFFICGEN_ANSIBLE_CMD=f"{sys.executable} {_here / 'fake_ansible.py'}",
    TRAFFICGEN_SSH_CMD=f"{sys.executable} {_here / 'fake_ssh.py'}",
    TRAFFICGEN_SCHEDULER="0",
)
sys.path.insert(0, str(_here.parent))
