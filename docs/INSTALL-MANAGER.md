# Installing `traffic_manager`

One-time setup. After this, everything is done in the web portal.

## 1. Create the VM in Fabric Studio

| | |
|---|---|
| OS | Debian 13 (trixie), amd64 — "SSH server" and "standard system utilities" only |
| Size | 2 vCPU, 4 GB RAM, 40 GB disk |
| Interface 1 | Internet (DHCP or static, with default gateway) |
| Interface 2 | Management network, e.g. `10.254.254.1/24`, **no gateway** |

## 2. Copy the project and run the installer

Copy the `fortigate-probe-lab` folder to the VM (for example to `/root/fortigate-probe-lab`), then in the VM console:

```bash
sudo /root/fortigate-probe-lab/manager/install.sh
```

If your management subnet is not `10.254.254.0/24`:

```bash
sudo MGMT_SUBNET=10.20.0.0/24 /root/fortigate-probe-lab/manager/install.sh
```

The installer takes 5–10 minutes (most of it is downloading the generators' Debian packages). At the end it prints:

```
 Portal:     https://<internet-ip>/
             https://10.254.254.1/
 User:       admin
 Password:   <one-time password>
```

### Containers (LXC) and shared machines

- In a container the installer cannot change kernel settings or, usually, run the time server; it prints a NOTE/WARNING and carries on.
- If other services already listen on this machine (file sharing, DNS, LDAP...), the installer does **not** install its firewall, because the firewall only allows SSH, 443, 80 and 123. Force it with `FIREWALL=1`.
- The portal needs port **443** and the generators' package repository needs port **80**; nothing else may use them.

## 3. Finish in the browser

Open the portal address, accept the self-signed certificate warning, sign in as `admin` with the one-time password, and complete the four-step setup wizard:

1. **Admin password** — choose your own.
2. **Networks** — management subnet, manager's management IP, data subnet, default gateway and DNS.
3. **Generator login** — `fortinet` and the generators' default password (stored encrypted).
4. **Package repository** — already built by the installer; click **Finish setup**. If the build failed, click **Build repository** and watch the log.

## What the installer sets up

| Item | Detail |
|---|---|
| Portal | `https://<manager>/` (nginx on 443 → portal service on 127.0.0.1:8000) |
| Generator package repository | `http://<manager-mgmt-ip>/debian` — reachable from the management subnet only |
| Time server | chrony, serving the management subnet |
| Firewall | inbound allowed: SSH 22, portal 443; from the management subnet only: repository 80, time 123/udp; no forwarding |
| Files | code `/opt/trafficgen-manager`, data `/var/lib/trafficgen`, keys and certificate `/etc/trafficgen`, repository `/srv/trafficgen` |
| Service | `trafficgen-manager` (systemd) |

## Recovery

Forgot the admin password? In the VM console:

```bash
cd /opt/trafficgen-manager/manager && sudo -u trafficgen env $(cat /etc/trafficgen/manager.env) ../.venv/bin/python -m app.cli reset-admin
```

It prints a new one-time password; the wizard asks you to change it at the next sign-in.

Running the installer again upgrades the code and keeps all settings, users and keys.
