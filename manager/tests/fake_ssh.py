"""Stand-in for ssh in local development and tests.

Runs the remote command locally with the repository's generator/run.py, and
fake_curl.py instead of curl. Management IP ending in .99 or .199 = unreachable.
"""
import os
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
args = sys.argv[1:]
target = next(a for a in args if "@" in a and not a.startswith("-"))
if target.rsplit(".", 1)[1] in ("99", "199"):
    print(f"ssh: connect to host {target.split('@')[1]} port 22: Connection timed out", file=sys.stderr)
    sys.exit(255)
remote = args[args.index(target) + 1:]
remote = [sys.executable if a == "python3" else a for a in remote]
remote = [str(here.parents[1] / "generator" / "run.py") if a == "/opt/trafficgen/run.py" else a for a in remote]
env = {**os.environ, "TRAFFICGEN_CURL": f"{sys.executable} {here / 'fake_curl.py'}"}
sys.exit(subprocess.call(remote, env=env))
