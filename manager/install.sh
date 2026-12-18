#!/usr/bin/env bash
# One-time installer for the traffic generator manager (spec §4, option A).
#
# Run on a fresh Debian 13 VM with internet access, as root:
#   sudo ./manager/install.sh                       (from an unpacked project copy)
#   curl -fsSL <url>/install.sh | sudo TRAFFICGEN_SOURCE_URL=<url>/trafficgen.tar.gz bash
#
# Optional environment:
#   MGMT_SUBNET   management network (default 10.254.254.0/24)
#   BUILD_REPO    build the generator package repository now (default 1)
#   FIREWALL      1 = install the nftables firewall, 0 = leave the firewall alone
#                 (default: 1, but skipped when other services already listen
#                 here, because the firewall only allows SSH, 443, 80 and 123)
#
# Safe to run again: it upgrades the code and keeps settings, users and keys.
set -euo pipefail

MGMT_SUBNET="${MGMT_SUBNET:-10.254.254.0/24}"
BUILD_REPO="${BUILD_REPO:-1}"
APP_DIR=/opt/trafficgen-manager
DATA_DIR=/var/lib/trafficgen
ETC_DIR=/etc/trafficgen
SRV_DIR=/srv/trafficgen
SVC_USER=trafficgen

step() { echo; echo "==> $*"; }
die()  { echo "ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)"
. /etc/os-release
if [[ "${ID:-}" != "debian" || "${VERSION_ID:-}" != "13" ]]; then
    echo "WARNING: built for Debian 13; this system is ${PRETTY_NAME:-unknown}. Continuing."
fi

# ------------------------------------------------------------------ source
src_dir=""
script_path="${BASH_SOURCE[0]:-}"
if [[ -n "$script_path" && -f "$script_path" ]]; then
    candidate="$(cd "$(dirname "$script_path")/.." && pwd)"
    [[ -f "$candidate/manager/app/main.py" ]] && src_dir="$candidate"
fi
if [[ -z "$src_dir" ]]; then
    [[ -n "${TRAFFICGEN_SOURCE_URL:-}" ]] || die "run from the project folder, or set TRAFFICGEN_SOURCE_URL to the release tarball"
    step "Downloading release"
    tmp_src=$(mktemp -d)
    trap 'rm -rf "$tmp_src"' EXIT
    curl -fsSL "$TRAFFICGEN_SOURCE_URL" | tar -xz -C "$tmp_src" --strip-components=1
    src_dir="$tmp_src"
fi

# ------------------------------------------------------------------ packages
step "Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends \
    nginx python3 python3-venv ansible sshpass mmdebstrap apt-utils \
    chrony nftables openssl openssh-client curl ca-certificates sudo rsync jq

# ------------------------------------------------------------------ user and folders
step "Creating service user and folders"
id -u "$SVC_USER" >/dev/null 2>&1 || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SVC_USER"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$DATA_DIR"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0700 "$ETC_DIR"
install -d -o root -g root -m 0755 "$SRV_DIR" "$SRV_DIR/releases"

# ------------------------------------------------------------------ code
step "Installing application to $APP_DIR"
install -d -o root -g root -m 0755 "$APP_DIR"
# Code is root-owned so the service user cannot change the scripts it may run with sudo.
rsync -a --delete --exclude '.venv' --exclude '__pycache__' --exclude '.git' \
    "$src_dir/" "$APP_DIR/"
chown -R root:root "$APP_DIR"
chmod 0755 "$APP_DIR/packaging/build-repo.sh" "$APP_DIR/manager/system/apply-network.sh"

step "Installing Python dependencies"
[[ -d "$APP_DIR/.venv" ]] || python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install -q --upgrade pip
"$APP_DIR/.venv/bin/pip" install -q -r "$APP_DIR/manager/requirements.txt"

# ------------------------------------------------------------------ config
cat > "$ETC_DIR/manager.env" <<EOF
TRAFFICGEN_APP_DIR=$APP_DIR
TRAFFICGEN_DATA_DIR=$DATA_DIR
TRAFFICGEN_ETC_DIR=$ETC_DIR
TRAFFICGEN_SRV_DIR=$SRV_DIR
EOF
chown "$SVC_USER:$SVC_USER" "$ETC_DIR/manager.env"

if [[ ! -f "$ETC_DIR/tls/portal.crt" ]]; then
    step "Creating self-signed certificate for the portal"
    install -d -o root -g root -m 0700 "$ETC_DIR/tls"
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -subj "/CN=$(hostname)" \
        -keyout "$ETC_DIR/tls/portal.key" -out "$ETC_DIR/tls/portal.crt" 2>/dev/null
    chmod 0600 "$ETC_DIR/tls/portal.key"
fi

step "Allowing the portal to run its two privileged helpers"
cat > /etc/sudoers.d/trafficgen <<EOF
# Managed by trafficgen install.sh
$SVC_USER ALL=(root) NOPASSWD: $APP_DIR/packaging/build-repo.sh
$SVC_USER ALL=(root) NOPASSWD: $APP_DIR/manager/system/apply-network.sh *
EOF
chmod 0440 /etc/sudoers.d/trafficgen
visudo -cf /etc/sudoers.d/trafficgen >/dev/null

step "Disabling IP forwarding"
echo "net.ipv4.ip_forward = 0" > /etc/sysctl.d/90-trafficgen.conf
echo "net.ipv6.conf.all.forwarding = 0" >> /etc/sysctl.d/90-trafficgen.conf
# Only our own file; in a container (LXC) the kernel settings belong to the host.
if ! sysctl -q -p /etc/sysctl.d/90-trafficgen.conf 2>/dev/null; then
    echo "NOTE: cannot change kernel settings here (container?); the host controls IP forwarding."
fi

step "Configuring nginx (portal on 443, package repository on 80)"
cp "$APP_DIR/manager/system/nginx-trafficgen.conf" /etc/nginx/sites-available/trafficgen
ln -sfn /etc/nginx/sites-available/trafficgen /etc/nginx/sites-enabled/trafficgen
rm -f /etc/nginx/sites-enabled/default
nginx -t -q
systemctl enable --quiet nginx
systemctl reload-or-restart nginx

# Other services listening here (file sharing, DNS, LDAP...) would be cut off by our firewall.
others=$(ss -H -ltn 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un \
         | grep -vxE '22|80|443|8000|53' | tr '\n' ' ' || true)
if [[ -z "${FIREWALL:-}" ]]; then
    if [[ -n "${others// /}" ]]; then
        FIREWALL=0
        echo "NOTE: other services listen on TCP ports: $others"
        echo "      Skipping the firewall so they keep working. Run with FIREWALL=1 to install it anyway."
    else
        FIREWALL=1
    fi
fi
step "Configuring firewall and time server for $MGMT_SUBNET"
# Remembered for later subnet changes made from the portal.
echo "$FIREWALL" > "$ETC_DIR/firewall"
"$APP_DIR/manager/system/apply-network.sh" "$MGMT_SUBNET"

# ------------------------------------------------------------------ database and admin
run_cli() { (cd "$APP_DIR/manager" && runuser -u "$SVC_USER" -- env $(cat "$ETC_DIR/manager.env") "$APP_DIR/.venv/bin/python" -m app.cli "$@"); }

step "Preparing database"
admin_out=$(run_cli init-admin)
mgmt_ip=$(python3 - "$MGMT_SUBNET" <<'PY'
import ipaddress, subprocess, sys
net = ipaddress.ip_network(sys.argv[1])
out = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True).stdout
for line in out.splitlines():
    ip = ipaddress.ip_interface(line.split()[3]).ip
    if ip in net:
        print(ip); break
PY
)
run_cli set-setting mgmt_subnet "$MGMT_SUBNET"
if [[ -n "$mgmt_ip" ]]; then
    run_cli set-setting manager_mgmt_ip "$mgmt_ip"
    echo "Management IP detected: $mgmt_ip"
else
    echo "WARNING: no interface in $MGMT_SUBNET yet; set the management IP in the setup wizard."
fi

# ------------------------------------------------------------------ service
step "Starting portal service"
cp "$APP_DIR/manager/system/trafficgen-manager.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --quiet trafficgen-manager
systemctl restart trafficgen-manager

# ------------------------------------------------------------------ repository
if [[ "$BUILD_REPO" == "1" && ! -e "$SRV_DIR/debian/manifest.json" ]]; then
    step "Building generator package repository (a few minutes)"
    if ! "$APP_DIR/packaging/build-repo.sh"; then
        echo "WARNING: repository build failed; retry from the portal (setup wizard step 4)."
    fi
fi

# ------------------------------------------------------------------ done
portal_ip=$(ip -4 -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
echo
echo "================================================================"
echo " Traffic generator manager is installed."
echo
echo " Portal:     https://${portal_ip:-<this-vm>}/"
[[ -n "$mgmt_ip" ]] && echo "             https://$mgmt_ip/"
if [[ "$admin_out" == ADMIN_PASSWORD=* ]]; then
    echo " User:       admin"
    echo " Password:   ${admin_out#ADMIN_PASSWORD=}   (one-time, you will be asked to change it)"
else
    echo " Admin user already existed; use your current password."
fi
echo "================================================================"
