# FortiGate SD-WAN Probe Lab — Build Specification

Version 0.1 (draft) · 2026-10-31 · Status: **design only, nothing built yet**

---

## 1. Scope

Build a set of lightweight Linux **probes** that sit behind FortiGate hubs and branches, plus one **manager** VM that deploys, controls and monitors them through a web portal.

**In scope**
- Probe VM image guidance, packages, services and agent.
- Manager VM: offline package repository, deployment automation, control API, web portal, metrics.
- Test catalog: performance, network impairment, web filtering, application control, IPS, antivirus.

**Out of scope** (handled by the user)
- Fabric Studio topology, VM creation and network wiring.
- FortiGate, FortiManager, FortiAnalyzer and VyOS configuration.

---

## 2. Topology and addressing

```
                    Internet
                        │  (manager only)
              ┌─────────┴──────────┐
              │ wan_simulator      │  NIC1: internet (DHCP)
              │ (manager)          │  NIC2: 10.255.255.1/24
              └─────────┬──────────┘
                        │
   ═════════ Isolated management network 10.255.255.0/24 (no internet, no gateway) ═════════
        │                    │                    │
  ┌─────┴──────┐       ┌─────┴──────┐       ┌─────┴──────┐
  │probe-site1-│       │probe-site1-│       │probe-site1-│   eth0 = management
  │H1   .11    │       │1   .15     │       │2   .16     │   eth1 = data
  └─────┬──────┘       └─────┬──────┘       └─────┬──────┘
        │ eth1               │ eth1               │ eth1      default gateway
   ┌────┴─────┐         ┌────┴─────┐         ┌────┴─────┐
   │ site1-H1 │         │ site1-1  │         │ site1-2  │     FortiGates
   └────┬─────┘         └────┬─────┘         └────┬─────┘
        └──────── SD-WAN overlay / underlay / internet ────────┘
```

### 2.1 Management IP plan (10.255.255.0/24)

Each site owns a block of ten addresses (site N → `.N0–.N9`). Hubs use `.N1–.N4`, branches `.N5–.N9`.

| IP | Hostname | Role | Data gateway (FortiGate) | Phase |
|---|---|---|---|---|
| .1 | `wan_simulator` | Manager | — (own internet NIC) | 1 |
| .11 | `probe-site1-H1` | Hub | site1-H1 | **1** |
| .12 | `probe-site1-H2` | Hub | site1-H2 | 2 |
| .15 | `probe-site1-1` | Branch | site1-1 | **1** |
| .16 | `probe-site1-2` | Branch | site1-2 | **1** |
| .21 | `probe-site2-H1` | Hub | site2-H1 | 2 |
| .25 | `probe-site2-1` | Branch | site2-1 | 2 |
| .30–.99 | spare | Future sites (site 3 = `.3x`, …) | — | — |
| .100–.199 | reserved | — | — | — |

Additional hosts behind the same FortiGate take the next free number in that site's role range and get a letter suffix (e.g. `probe-site1-1b` → `.17`).

### 2.2 Network rules (mandatory)

| # | Rule | Reason |
|---|---|---|
| N1 | Probe eth0 (mgmt): static `/24`, **no gateway, no DNS** | Prevents test traffic leaking out the management network and bypassing the FortiGate |
| N2 | Probe eth1 (data): default gateway and DNS = local FortiGate | All test traffic is inspected by the FortiGate |
| N3 | Manager: IP forwarding **disabled** | Keeps the management network isolated from the internet |
| N4 | Impairment (`tc`) applies **only to eth1** | Management connectivity is never affected by tests |
| N5 | Probes sync time from the manager (chrony) | Timestamps must line up with FortiGate logs |
| N6 | Agent API listens on the mgmt IP only | Control plane is unreachable from the data plane |

Data-plane IPs (eth1) are defined by the user per FortiGate LAN and recorded in the manager inventory.

---

## 3. Virtual machine specifications

| | Manager (`wan_simulator`) | Probe |
|---|---|---|
| OS | Debian 13 (trixie) amd64 | Debian 13 (trixie) amd64 |
| vCPU | 2 | 1 (2 if iperf3 > ~1 Gbps is needed) |
| RAM | 4 GB | 1 GB |
| Disk | 60 GB | 8 GB |
| NICs | 2: internet + management | 2: management (eth0) + data (eth1) |
| Base image | Debian netinst or cloud image (has internet) | Debian **DVD-1 ISO** or official **genericcloud qcow2** (must install with no internet; must include `openssh-server`) |
| Login | admin of your choice | user `fortinet`, default password from the user (stored only in the manager's secrets file) |

**Interface naming.** Debian may name NICs `ens3`/`ens4` instead of `eth0`/`eth1`. The automation identifies the management NIC as the one holding a `10.255.255.x` address and treats the other as the data NIC; the names are recorded per probe. This document uses `eth0`/`eth1` for readability.

---

## 4. Deployment guide

### 4.1 Manager — one time

1. Create the VM in Fabric Studio with the specs from §3.
2. Install Debian 13 with the **SSH server** and **standard system utilities** tasks only.
3. Configure networking:
   ```
   # /etc/network/interfaces (ifupdown example; adapt NIC names)
   auto ens3
   iface ens3 inet dhcp                # internet

   auto ens4
   iface ens4 inet static              # management
       address 10.255.255.1/24
   ```
4. Clone the project and run the installer:
   ```bash
   sudo apt install -y git
   git clone <project-repo-url> /opt/probe-lab
   sudo /opt/probe-lab/manager/install.sh
   ```
   The installer:
   - installs manager packages (§5.3) and Python dependencies;
   - builds the offline Debian repository and Python wheelhouse for probes (§5);
   - builds the probe bundle (§5.4);
   - configures nginx (repo + portal), chrony server, VictoriaMetrics, firewall (§10), `ip_forward=0`;
   - generates the manager's SSH key pair and asks once for the probes' default password (saved to `/etc/probe-lab/secrets.yml`, mode 0600).
5. Open the portal at `http://<manager-address>:8080` and log in with the admin credentials created by the installer.

### 4.2 Probe — per VM

1. Create the VM in Fabric Studio with the specs from §3; NIC1 → management network, NIC2 → FortiGate LAN.
2. Install Debian 13 offline, create user `fortinet` with the default password, enable SSH server.
3. Configure networking:
   ```
   # /etc/network/interfaces
   auto ens3
   iface ens3 inet static              # management — NO gateway
       address 10.255.255.15/24

   auto ens4
   iface ens4 inet static              # data
       address <data-ip>/<mask>
       gateway <fortigate-lan-ip>
       dns-nameservers <fortigate-lan-ip>
   ```
4. Set the hostname (`probe-site1-1`, …) and verify `ping 10.255.255.1` works.
5. In the portal: **Probes → Add probe** → name, role, site, mgmt IP, data IP, FortiGate gateway → **Deploy**.
6. The manager pushes everything (§7). After 3–5 minutes the probe shows **Online** with its version.

**Golden image (optional).** After the first probe is deployed, save it as a template in Fabric Studio. For each clone: change IPs and hostname (steps 3–4), then **Deploy** from the portal; the push resets identity (agent token, SSH host keys, machine-id).

**Fallback.** If SSH push is impossible, run on the probe:
```bash
curl -fsS http://10.255.255.1/bootstrap.sh | sudo bash -s -- --name probe-site1-1 --role branch
```

---

## 5. Offline package delivery

Probes never reach the internet for software. The manager builds and serves everything.

### 5.1 Layout served by the manager (nginx, mgmt interface only, port 80)

```
http://10.255.255.1/
├── debian/                  # flat apt repository for probes
│   ├── Packages.gz
│   ├── Release
│   └── *.deb
├── wheels/                  # Python wheelhouse (agent + dependencies)
├── bundles/
│   ├── probe-bundle-1.0.0.tar.gz
│   ├── probe-bundle-1.0.0.tar.gz.sha256
│   └── latest -> probe-bundle-1.0.0.tar.gz
└── bootstrap.sh             # pull-mode fallback
```

### 5.2 How the repository is built (`packaging/build-repo.sh`)

1. Create a clean, minimal Debian 13 root with `mmdebstrap` (matches a freshly installed probe).
2. Inside it, run `apt-get install --download-only` for every package in `packaging/packages-probe.txt`; this collects the full dependency closure.
3. Copy the `.deb` files to `/srv/probe-lab/debian/` and index them with `dpkg-scanpackages`.
4. Fail loudly and list any package that is not available in trixie.

Probes use the repository with:
```
# /etc/apt/sources.list.d/probe-lab.list   (all other sources disabled)
deb [trusted=yes] http://10.255.255.1/debian ./
```
Python wheels are fetched with `pip download` for the probe's Python (3.13) and installed with `pip install --no-index --find-links http://10.255.255.1/wheels/`.

### 5.3 Package lists

**Probe (`packaging/packages-probe.txt`)**

| Group | Packages |
|---|---|
| Base | `openssh-server` `sudo` `chrony` `ca-certificates` `jq` `less` `vim-tiny` |
| Python | `python3` `python3-venv` |
| Web and file services | `nginx` `ssl-cert` `vsftpd` |
| Performance | `iperf3` `fping` `iputils-ping` `mtr-tiny` `traceroute` `curl` `wget` `bind9-dnsutils` `netcat-openbsd` |
| Impairment | `iproute2` `ethtool` |
| Security testing | `nmap` `hping3` `tcpreplay` `tcpdump` `python3-scapy` |
| VoIP (optional) | `sipp` |
| Host metrics | `prometheus-node-exporter` |

**Manager (`packaging/packages-manager.txt`)**

`nginx` `python3` `python3-venv` `ansible` `sshpass` `mmdebstrap` `dpkg-dev` `chrony` `nftables` `git` `curl` `jq` — plus VictoriaMetrics (single binary from its GitHub release, version pinned in `packaging/versions.env`).

**Python (pinned in `requirements.lock` files)**

| Component | Libraries |
|---|---|
| Agent | `fastapi` `uvicorn` `pydantic` `httpx` `pyyaml` |
| Manager | `fastapi` `uvicorn` `sqlmodel` `jinja2` `httpx` `ansible-runner` `pyyaml` `passlib` |
| Portal front end | HTMX and Chart.js, vendored as static files (no Node.js build, works offline) |

### 5.4 Probe bundle (`probe-bundle-<version>.tar.gz`)

```
probe-bundle/
├── agent/                     # probe_agent Python package (wheel)
├── systemd/                   # probe-agent.service, probe-traffic@.service
├── nginx/                     # probe site config (HTTP 80, HTTPS 443)
├── www/                       # test website content
│   ├── index.html             # page showing probe name, site, role, client IP
│   ├── files/                 # 1M, 10M, 100M test files (generated on the probe)
│   └── av/                    # EICAR files (generated on the probe, see §8.6)
├── vsftpd/                    # anonymous read-only FTP of www/files and www/av
├── content/
│   ├── urls/                  # web-filter URL lists per category
│   ├── apps/                  # application-control traffic definitions
│   └── ips/                   # IPS trigger definitions
└── VERSION
```

---

## 6. Source repository layout

```
fortigate-probe-lab/
├── docs/SPEC.md
├── agent/
│   ├── probe_agent/
│   │   ├── api.py             # REST API (§9)
│   │   ├── impair.py          # tc netem / tbf / ifb
│   │   ├── jobs.py            # job runner, timers, auto-revert
│   │   ├── generators/        # web, app, ips, av, iperf, voip
│   │   ├── monitors/          # ping, http, dns probes
│   │   └── metrics.py         # push to VictoriaMetrics
│   └── pyproject.toml
├── manager/
│   ├── app/                   # FastAPI app: api/, models/, services/, scheduler
│   ├── templates/  static/    # portal (Jinja2 + HTMX + Chart.js)
│   ├── install.sh
│   └── pyproject.toml
├── ansible/
│   ├── bootstrap.yml          # first contact with password
│   ├── probe.yml              # full deploy / re-deploy
│   ├── upgrade.yml            # new bundle version
│   ├── reset.yml              # clear impairments, stop jobs, restart services
│   └── roles/ base, repo, network_check, services, agent, profile
├── packaging/
│   ├── packages-probe.txt  packages-manager.txt  versions.env
│   ├── build-repo.sh  build-wheels.sh  build-bundle.sh
├── content/                   # URL lists, app and IPS definitions (source of the bundle)
└── scenarios/                 # YAML scenario definitions (§8.8)
```

---

## 7. Deployment automation (Ansible, run by the manager)

The manager generates the Ansible inventory from its database on every run.

| Playbook | Trigger | What it does |
|---|---|---|
| `bootstrap.yml` | First **Deploy** | Connects as `fortinet` with the default password (`sshpass`); installs the manager's public key; grants `fortinet` passwordless sudo; verifies Debian 13 and mgmt connectivity |
| `probe.yml` | **Deploy** / **Re-deploy** | Points apt at the manager only; installs packages; checks network rules N1/N2 (fails if eth0 has a gateway); configures chrony client and `/etc/hosts` for all probes; installs agent and bundle; applies the profile; registers the probe |
| `upgrade.yml` | **Upgrade** (one or all probes) | Installs a newer bundle, restarts services, keeps probe identity |
| `reset.yml` | **Reset** | Clears all `tc` rules, stops jobs, restarts services |

**SSH hardening (applied by `probe.yml`):** key-only SSH login for `fortinet`; password login stays available on the Fabric Studio console as a fallback.

**Identity:** each probe gets a unique agent token (stored on the manager and in `/etc/probe-agent/agent.yml` on the probe). Re-deploying a cloned image regenerates SSH host keys, machine-id and token.

---

## 8. Probe capabilities and test catalog

### 8.1 Profiles

All probes have the same software; the profile changes what runs by default.

| Service | Hub profile | Branch profile |
|---|---|---|
| SSH | on | on |
| Website (HTTP/HTTPS) | on | on |
| FTP (read-only) | on | on |
| iperf3 server | on | on |
| Continuous monitors (ping/HTTP/DNS) | to all branches | to all hubs + internet targets |
| Scheduled traffic generators | off | on (web mix) |
| Primary role in security tests | target (server) | source (client) |

Profiles are YAML files and can be edited or cloned in the portal.

### 8.2 Network impairment (`impair.py`)

| Parameter | Range | Implementation |
|---|---|---|
| Delay | 0–2000 ms | `netem delay` |
| Jitter | 0–500 ms (normal distribution) | `netem delay <d> <j> distribution normal` |
| Loss | 0–100 % (optional correlation) | `netem loss` |
| Duplication, corruption, reordering | 0–100 % | `netem duplicate / corrupt / reorder` |
| Bandwidth limit | 64 kbps – 10 Gbps | `tbf` under netem |
| Direction | egress, ingress, both | egress on eth1; ingress through an `ifb0` mirror of eth1 |
| Scope | all traffic, or matching destination subnet/port | `tc filter` + `prio` qdisc |
| Duration | 10 s – 24 h, or until cleared | auto-revert timer; default 15 min |

Presets: *Good broadband*, *Congested DSL*, *Lossy LTE*, *Satellite*, *Brownout*, *Blackout (100 % loss)*.

### 8.3 Performance monitoring

| Test | Tool | Metrics |
|---|---|---|
| Latency / jitter / loss | `fping` (continuous, 1 s) | RTT min/avg/max, jitter, loss % |
| Path | `mtr` (on demand) | per-hop loss and latency |
| Throughput | `iperf3` TCP/UDP, to any probe | bps, retransmits, UDP jitter and loss |
| Web timing | `curl -w` | DNS, connect, TLS, TTFB, total, HTTP code |
| DNS | `dig` | resolution time, answer |
| Voice quality | derived from RTT/jitter/loss (simplified E-model) | MOS 1.0–4.5 |

### 8.4 Web filtering

- URL lists per FortiGuard category in `content/urls/<category>.txt` (user-editable in the portal).
- The generator fetches each URL over HTTP and HTTPS and classifies the result:

| Verdict | Detection |
|---|---|
| allowed | normal response from the destination |
| blocked | FortiGate block page detected (configurable signature) or TCP reset / TLS failure right after SNI |
| warning / authenticate | FortiGate override or warning page detected |
| error | DNS failure, timeout |

- **Note:** for HTTPS a block page is only shown with deep inspection; with certificate inspection a block shows as a reset. Both are counted as *blocked*.

### 8.5 Application control

Two modes per application:

| Mode | How | Needs internet via FortiGate |
|---|---|---|
| Real | Real sessions to the service (homepages, API calls, streaming manifests) | yes |
| Lab | Sessions sent to a hub probe while using the application's hostname as SNI/Host (`curl --resolve`) | no |

Initial application set: YouTube, Netflix, Facebook, Instagram, TikTok, Dropbox, Google Drive, Microsoft 365, Zoom, BitTorrent (handshake to a probe), SSH, FTP, DNS over HTTPS. Definitions in `content/apps/*.yaml`; new apps can be added without code changes.

Lab mode is useful for SD-WAN application steering tests where you need predictable, repeatable traffic.

### 8.6 Antivirus

- EICAR test file served by every probe over HTTP, HTTPS and FTP: plain, `.zip`, and nested `.zip`.
- The file is **generated on the probe at install time** from the standard EICAR string, so it never sits on the manager disk as a file.
- Verdicts: *delivered*, *blocked* (replacement message or reset), *error*.

### 8.7 IPS

All attacks are **safe signature triggers** aimed only at other lab probes (a hub probe by default), never at outside hosts.

| Trigger | Tool | Example |
|---|---|---|
| Port and service scans | `nmap` | SYN scan, version scan, OS detection |
| Web attacks | `curl` to probe nginx | SQL injection, path traversal, Log4Shell string in User-Agent, Shellshock header, XSS |
| Protocol anomalies | `hping3`, `scapy` | malformed TCP flags, fragmented packets |
| Floods (rate-limited) | `hping3` | SYN / UDP / ICMP floods for DoS policy tests; capped at 1000 pps by default |
| Packet replay | `tcpreplay` | replays user-supplied pcaps uploaded in the portal |

Verdicts: *passed* (target saw the request), *blocked* (reset / no response / FortiGate replacement), *error*.

### 8.8 Scenarios

Scenarios combine impairments and traffic across probes on a timeline:

```yaml
# scenarios/branch-brownout.yaml
name: Branch brownout during business traffic
steps:
  - at: 0s
    target: probe-site1-1
    action: traffic
    params: { profile: web-mix, duration: 600s }
  - at: 60s
    target: probe-site1-1
    action: impair
    params: { delay: 120ms, jitter: 30ms, loss: 3%, direction: both }
  - at: 360s
    target: probe-site1-1
    action: clear
```

---

## 9. Agent API (probe, `http://<mgmt-ip>:9000`, bearer token)

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/health` | liveness, version, uptime |
| GET | `/v1/info` | name, role, site, interfaces, IPs, gateway, services status |
| GET | `/v1/impair` | current impairment |
| PUT | `/v1/impair` | apply impairment (§8.2 parameters) |
| DELETE | `/v1/impair` | clear impairment |
| POST | `/v1/jobs` | start a job: `ping`, `iperf`, `http`, `dns`, `webfilter`, `appctl`, `ips`, `av`, `traffic` |
| GET | `/v1/jobs` / `/v1/jobs/{id}` | job status and results |
| DELETE | `/v1/jobs/{id}` | stop a job |
| POST | `/v1/services/{name}/{start\|stop\|restart}` | nginx, vsftpd, iperf3, monitors |
| POST | `/v1/profile` | switch profile |

Example:
```http
PUT /v1/impair
Authorization: Bearer <token>
Content-Type: application/json

{"delay_ms": 80, "jitter_ms": 20, "loss_pct": 2, "rate": "20mbit",
 "direction": "both", "duration_s": 900}
```

Plain HTTP + token is acceptable because the management network is isolated; TLS with a manager-issued CA is a later option.

**Heartbeat:** every 10 s the agent sends `POST http://10.255.255.1:8080/api/v1/heartbeat`. Missing 3 heartbeats → probe shown *Offline*.

---

## 10. Manager

### 10.1 Services

| Service | Port | Listens on |
|---|---|---|
| Portal + API (uvicorn behind nginx) | 8080 | management and internet NICs (see open item O1) |
| Package repository (nginx) | 80 | management only |
| VictoriaMetrics | 8428 | management only (localhost for the portal) |
| chrony server | 123/udp | management only |
| SSH | 22 | both |

Firewall (`nftables`): default drop inbound; allow only the table above; allow established traffic; no forwarding.

### 10.2 Data model (SQLite)

| Table | Key fields |
|---|---|
| `probe` | name, role, site, mgmt_ip, data_ip, gateway, nic names, profile, status, version, last_seen, token |
| `job` | id, probe, type, params, state, started, finished, result (JSON) |
| `impairment_log` | probe, params, applied_at, cleared_at, by_user |
| `scenario` / `scenario_run` | definition, schedule, state, per-step results |
| `release` | bundle version, checksum, created_at |
| `user` | username, password hash, role (admin / operator / viewer) |

### 10.3 Metrics

The agent pushes metrics to VictoriaMetrics every 5 s (Prometheus text format). Kept for 30 days.

| Metric | Labels |
|---|---|
| `probe_rtt_ms`, `probe_jitter_ms`, `probe_loss_pct` | probe, target |
| `probe_http_ms` (dns/connect/tls/ttfb/total) | probe, url |
| `probe_throughput_bps` | probe, peer, proto |
| `probe_mos` | probe, target |
| `probe_verdict_total` | probe, test (webfilter/appctl/ips/av), item, verdict |
| `probe_impair_active`, `probe_impair_delay_ms`, `probe_impair_loss_pct` | probe, direction |
| node-exporter host metrics | probe |

### 10.4 Portal pages

| Page | Contents |
|---|---|
| **Dashboard** | topology view (hubs/branches by site), probe status tiles, active impairments, latest verdict counts |
| **Probes** | list; add / deploy / re-deploy / upgrade / reset / remove; SSH command copy |
| **Probe detail** | live RTT/jitter/loss/MOS charts, impairment panel with presets and sliders, service toggles, job history, open web page of the probe |
| **Traffic** | start generators (web mix, apps, iperf) on one or many probes |
| **Security tests** | web filter / app control / IPS / AV runs with a results matrix (item × probe × verdict) |
| **Scenarios** | edit YAML, run, timeline view with results |
| **Content** | edit URL lists, app definitions, IPS triggers; upload pcaps |
| **Releases** | rebuild offline repository and bundle; show versions per probe |
| **Settings** | users, default durations, rate limits, block-page signatures |

---

## 11. Safety and security

- Attack traffic targets lab probes only; outside destinations are limited to the read-only HTTP/HTTPS requests used by web-filter and app "real" mode.
- Floods are rate-limited (default 1000 pps, hard maximum set in Settings).
- No real malware: EICAR only. Uploaded pcaps are the user's responsibility.
- Every impairment has an auto-revert timer unless explicitly set to *until cleared*.
- The default probe password is used only for `bootstrap.yml`, stored only in `/etc/probe-lab/secrets.yml` on the manager, never in Git.
- The portal requires login; all actions are written to an audit log.

---

## 12. Milestones and acceptance criteria

| # | Milestone | Done when |
|---|---|---|
| M1 | Manager install + offline repo + bundle | `install.sh` completes on a fresh Debian 13; repo lists all probe packages; bundle checksum published |
| M2 | Probe deploy | `probe-site1-H1`, `probe-site1-1`, `probe-site1-2` deployed from the portal with no internet; SSH key login works; website reachable across the SD-WAN |
| M3 | Agent + impairment + monitoring | impairment applied/cleared from the portal and visible in charts; auto-revert works; mgmt link unaffected under 100 % loss on eth1 |
| M4 | Portal | dashboard, probe detail and controls usable for all three probes |
| M5 | Security test catalog | web filter, app control, AV and IPS runs produce correct verdicts against a FortiGate policy that blocks a known set |
| M6 | Scenarios + phase 2 | scenario runner works; phase-2 probes (`.12`, `.21`, `.25`) added with only the per-probe steps in §4.2 |

---

## 13. Open items

| # | Question | Default if not answered |
|---|---|---|
| O1 | How will you reach the portal — through the manager's internet NIC, or from a jump host on the management network? | Portal listens on both NICs, login required |
| O2 | Data-plane subnets and FortiGate LAN IPs per site | Entered per probe in the portal |
| O3 | FortiGate SSL inspection mode (deep vs certificate) | Verdict logic handles both (§8.4) |
| O4 | Correlate probe verdicts with FortiGate/FortiAnalyzer logs later? | Not in phase 1 |
| O5 | WAN/underlay impairment on VyOS later? | Not in scope; agent design leaves room for it |
| O6 | Source of IPS pcaps | User uploads; none shipped |
