#!/usr/bin/env bash
# Build the offline Debian repository served to traffic generators (spec §7.1).
#
# Creates a minimal Debian root with mmdebstrap, keeps every .deb it downloaded
# (the base system plus the generator packages and all dependencies), and
# publishes them as a flat apt repository:
#
#   /srv/trafficgen/debian -> /srv/trafficgen/releases/<timestamp>
#
# Generators use it with:  deb [trusted=yes] http://<manager>/debian ./
#
# Runs as root (called by the portal through a sudo rule).
set -euo pipefail

SUITE="${SUITE:-trixie}"
ARCH="${ARCH:-amd64}"
MIRROR="${MIRROR:-http://deb.debian.org/debian}"
SECURITY_MIRROR="${SECURITY_MIRROR:-http://security.debian.org/debian-security}"
SRV_DIR="${SRV_DIR:-/srv/trafficgen}"
PKG_FILE="${PKG_FILE:-$(dirname "$(readlink -f "$0")")/generator-packages.txt}"
KEEP_RELEASES="${KEEP_RELEASES:-3}"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: must run as root" >&2
    exit 1
fi

packages=$(grep -vE '^\s*(#|$)' "$PKG_FILE" | tr -s ' \n' ',' | sed 's/,$//')
if [[ -z "$packages" ]]; then
    echo "ERROR: no packages listed in $PKG_FILE" >&2
    exit 1
fi

stamp=$(date -u +%Y%m%d-%H%M%S)
work=$(mktemp -d /var/tmp/trafficgen-repo.XXXXXX)
release_dir="$SRV_DIR/releases/$stamp"
trap 'rm -rf "$work"' EXIT

echo "==> Suite:    $SUITE ($ARCH)"
echo "==> Mirror:   $MIRROR"
echo "==> Packages: ${packages//,/ }"
echo

echo "==> [1/4] Downloading packages with mmdebstrap (minimal root + generator packages)"
mmdebstrap \
    --variant=minbase \
    --architectures="$ARCH" \
    --include="$packages" \
    --skip=download/empty \
    --skip=cleanup/apt/cache \
    "$SUITE" "$work/root" \
    "deb $MIRROR $SUITE main" \
    "deb $MIRROR $SUITE-updates main" \
    "deb $SECURITY_MIRROR $SUITE-security main"

echo
echo "==> [2/4] Collecting .deb files"
mkdir -p "$release_dir"
find "$work/root/var/cache/apt/archives" -maxdepth 1 -name '*.deb' -exec cp {} "$release_dir/" \;
count=$(find "$release_dir" -maxdepth 1 -name '*.deb' | wc -l)
if [[ "$count" -eq 0 ]]; then
    echo "ERROR: no .deb files were collected" >&2
    rm -rf "$release_dir"
    exit 1
fi
echo "    $count packages"

echo
echo "==> [3/4] Writing repository index"
(
    cd "$release_dir"
    apt-ftparchive packages . > Packages
    gzip -9 -k Packages
    apt-ftparchive \
        -o APT::FTPArchive::Release::Origin=trafficgen \
        -o APT::FTPArchive::Release::Label=trafficgen \
        -o APT::FTPArchive::Release::Suite="$SUITE" \
        release . > Release
)

size_bytes=$(du -sb "$release_dir" | cut -f1)
cat > "$release_dir/manifest.json" <<EOF
{
  "version": "$stamp",
  "suite": "$SUITE",
  "arch": "$ARCH",
  "package_count": $count,
  "size_bytes": $size_bytes,
  "requested": "$packages"
}
EOF

echo
echo "==> [4/4] Publishing release $stamp"
ln -sfn "$release_dir" "$SRV_DIR/debian.new"
mv -T "$SRV_DIR/debian.new" "$SRV_DIR/debian"

# Keep only the newest releases.
find "$SRV_DIR/releases" -mindepth 1 -maxdepth 1 -type d | sort -r | tail -n +$((KEEP_RELEASES + 1)) | xargs -r rm -rf

echo
echo "Repository ready: $count packages, $((size_bytes / 1024 / 1024)) MB, version $stamp"
