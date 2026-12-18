#!/bin/sh
# Keep the generator's extra source IPs on its data interface (installed by Deploy).
# Reads /opt/trafficgen/extra-ips.conf: first line "data <data-ip>", then one "<ip>/<prefix>" per line.
# Addresses added earlier but no longer listed are removed.
set -eu
CONF=/opt/trafficgen/extra-ips.conf
STATE=/opt/trafficgen/extra-ips.applied
[ -f "$CONF" ] || exit 0

data_ip=$(awk '$1 == "data" {print $2}' "$CONF")
dev=$(ip -o -4 addr show | awk -v ip="$data_ip" '{split($4, a, "/"); if (a[1] == ip) print $2}' | head -1)
if [ -z "$dev" ]; then
    echo "data IP $data_ip not found on any interface" >&2
    exit 1
fi

wanted=$(grep -v '^data ' "$CONF" | grep -v '^$' || true)
if [ -f "$STATE" ]; then
    for cidr in $(cat "$STATE"); do
        if ! printf '%s\n' "$wanted" | grep -qx "$cidr"; then
            ip addr del "$cidr" dev "$dev" 2>/dev/null || true
        fi
    done
fi
for cidr in $wanted; do
    ip -o -4 addr show dev "$dev" | grep -q " ${cidr} " || ip addr add "$cidr" dev "$dev"
done
printf '%s\n' "$wanted" > "$STATE"
echo "extra IPs on $dev: $(printf '%s\n' "$wanted" | grep -c . || true)"
