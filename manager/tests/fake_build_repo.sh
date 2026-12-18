#!/usr/bin/env bash
# Stand-in for packaging/build-repo.sh during local development and tests:
# prints progress and writes a manifest, without root or internet.
set -euo pipefail
srv="${TRAFFICGEN_SRV_DIR:?}"
echo "==> [1/4] Downloading packages (simulated)"
sleep "${FAKE_DELAY:-0}"
echo "==> [2/4] Collecting .deb files"
echo "==> [3/4] Writing repository index"
mkdir -p "$srv/debian"
cat > "$srv/debian/manifest.json" <<EOF
{"version": "20261214-000000", "suite": "trixie", "arch": "amd64", "package_count": 187, "size_bytes": 73400320, "requested": "simulated"}
EOF
echo "==> [4/4] Publishing release 20261214-000000"
echo "Repository ready: 187 packages, 70 MB, version 20261214-000000"
