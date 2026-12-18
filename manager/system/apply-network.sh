#!/usr/bin/env bash
# Apply the management subnet to the manager's firewall and time server.
# Usage: apply-network.sh <mgmt-subnet-cidr>     e.g. 10.254.254.0/24
#
# Called by the installer and by the portal (Settings / wizard) through a sudo
# rule, so the subnet can be changed from the web UI without a shell.
set -euo pipefail

subnet="${1:-}"
# Strict IPv4 CIDR check: this value is written into config files.
if ! [[ "$subnet" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
    echo "ERROR: invalid subnet '$subnet' (expected e.g. 10.254.254.0/24)" >&2
    exit 1
fi
for i in 1 2 3 4; do
    (( BASH_REMATCH[i] <= 255 )) || { echo "ERROR: invalid subnet '$subnet'" >&2; exit 1; }
done
(( BASH_REMATCH[5] >= 8 && BASH_REMATCH[5] <= 30 )) || { echo "ERROR: prefix must be /8 to /30" >&2; exit 1; }

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: must run as root" >&2
    exit 1
fi

# install.sh records whether this machine gets our firewall (0 on hosts shared with other services).
if [[ "$(cat /etc/trafficgen/firewall 2>/dev/null || echo 1)" == "0" ]]; then
    echo "==> Firewall: left alone (installed with FIREWALL=0)"
else
echo "==> Firewall: management subnet $subnet"
cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
# Managed by trafficgen (manager/system/apply-network.sh). Do not edit by hand.
flush ruleset

table inet trafficgen {
    set mgmt_net {
        type ipv4_addr
        flags interval
        elements = { $subnet }
    }

    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        ct state invalid drop
        iif lo accept
        meta l4proto icmp accept
        meta l4proto ipv6-icmp accept
        tcp dport 22 accept                          comment "SSH"
        tcp dport 443 accept                         comment "Portal (HTTPS)"
        ip saddr @mgmt_net tcp dport 80 accept       comment "Generator package repository"
        ip saddr @mgmt_net udp dport 123 accept      comment "Time server for generators"
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF
if nft -c -f /etc/nftables.conf 2>/dev/null; then
    systemctl enable --quiet nftables
    systemctl restart nftables || echo "WARNING: firewall did not start (container without NET_ADMIN?)"
else
    echo "WARNING: cannot load firewall rules here (container without NET_ADMIN?); firewall not active."
fi
fi

echo "==> Time server: allow $subnet"
cat > /etc/chrony/conf.d/trafficgen.conf <<EOF
# Managed by trafficgen. Serve time to generators on the management network.
allow $subnet
local stratum 10
EOF
# In a container chrony cannot set the clock; serve time without touching it.
if ! systemctl restart chrony 2>/dev/null || ! systemctl is-active --quiet chrony; then
    echo "WARNING: chrony is not running (containers usually cannot run it). Generators will"
    echo "         keep their own clock; HTTPS tests still work while clocks are roughly right."
fi

echo "Done."
