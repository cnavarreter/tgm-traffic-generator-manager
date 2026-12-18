# FortiGate Traffic Generator Lab — Specification v2

Version 2.0 (draft) · 2026-12-14 · Status: **design only, nothing built yet**
Supersedes [SPEC-v1-archived.md](SPEC-v1-archived.md).

---

## 1. Goal and scope

A web portal on a small manager VM (`traffic_manager`) that deploys and drives lightweight Debian **traffic generators**, each sitting behind its own FortiGate, to trigger FortiGate log entries for:

1. **Web filtering**
2. **Antivirus**
3. **Application control**
4. **IPS** (benign signature-matching requests)

**Principles**
- **Everything web-based.** After the manager is installed, the user never needs a command line.
- **Any number of generators.** The user enters generators and their IPs in the portal and deploys from there; the lab currently has 12.
- **Generators never need internet for software.** The manager downloads all packages and pushes them over the management network.
- **Lightweight generators.** No permanent agent; the manager connects over SSH only when it has something to do.

**Out of scope**
- Creating VMs/containers and setting their IPs (done by the user in Fabric Studio).
- FortiGate, FortiManager, FortiAnalyzer, switches, routers.
- Network impairment. SD-WAN events may be added later (§13). (IPS testing was added in M7.)

---

## 2. Topology

```
                         Internet
                            │
                  ┌─────────┴─────────┐
                  │  traffic_manager  │  NIC1: internet
                  │  (portal)         │  NIC2: management
                  └─────────┬─────────┘
                            │
 ════════════ Management network 10.254.254.0/24 (isolated, no internet) ════════════
       │                 │                 │                         │
 ┌─────┴─────┐     ┌─────┴─────┐     ┌─────┴─────┐             ┌─────┴─────┐
 │partnera_  │     │partnerb_  │     │partnerc_  │     …       │partnerx_  │
 │client     │     │client     │     │client     │             │hub_client │
 └─────┬─────┘     └─────┬─────┘     └─────┬─────┘             └─────┬─────┘
       │ eth1 192.168.100.x/24, gateway .254                         │
 ┌─────┴─────┐     ┌─────┴─────┐     ┌─────┴─────┐             ┌─────┴─────┐
 │ partnera  │     │ partnerb  │     │ partnerc  │     …       │partnerx_  │
 │ FortiGate │     │ FortiGate │     │ FortiGate │             │hub        │
 └─────┬─────┘     └─────┬─────┘     └─────┬─────┘             └─────┬─────┘
       └─────────────── Internet Access ───┴─────────────────────────┘
```

Current lab (from the Fabric Studio diagram): 12 FortiGates — `partnerx_hub`, `partnerx_branch`, `partnera` … `partnerj` — each with one client: `partnerx_hub_client`, `partnerx_branch_client`, `partnera_client` … `partnerj_client`.

### 2.1 Network rules

| # | Rule | Why |
|---|---|---|
| N1 | Generator management interface: IP in 10.254.254.0/24, **no gateway** | Test traffic must never leave through the management network |
| N2 | Generator data interface: IP in 192.168.100.0/24, **gateway 192.168.100.254** (its FortiGate) | All test traffic goes through the FortiGate |
| N3 | Generator DNS: through the FortiGate (default 192.168.100.254, editable per generator) | DNS lookups are needed for web filtering and are inspected too |
| N4 | Manager: IP forwarding disabled | Keeps the management network isolated |
| N5 | Generators sync time from the manager | Test timestamps line up with FortiGate logs |

The user assigns all IP addresses. Both subnets and the default gateway are editable in **Settings** in case the lab changes.

---

## 3. Machines

| | `traffic_manager` | Each generator |
|---|---|---|
| OS | Debian 13 (trixie), amd64 | Debian 13 (trixie), LXC container or VM |
| CPU / RAM / disk | 2 vCPU / 4 GB / 40 GB | 1 vCPU / 1 GB / 4 GB |
| Interfaces | internet + management | management + data |
| Runs permanently | portal, package repository, time server | SSH, small web server (nginx), time client |
| Idle memory (estimate) | ~400 MB | ~60–100 MB |

### 3.1 Generator prerequisites (done by the user in Fabric Studio)

1. Debian 13 container or VM with the **SSH server** installed and running.
2. User `fortinet` with the default password, allowed to use `sudo`.
3. Management and data IPs configured as in §2.1.

Everything else is done by the portal.

---

## 4. Installing the manager (one time)

**Option A — install command (default).** On a fresh Debian 13 VM with internet, paste once into the console:
```bash
curl -fsSL https://<project-release-url>/install.sh | sudo bash
```
The installer sets up the portal, builds the generator package repository, configures the firewall and time server, then prints the portal address and a one-time admin password.

**Option B — prebuilt image (no CLI at all).** If Fabric Studio can import a qcow2 disk image, the manager is also delivered as a ready image. Boot it, set its two IPs in Fabric Studio, open the portal. *(Open item O1.)*

From here on, everything is in the browser.

### 4.1 First login wizard

1. Change the admin password.
2. Confirm network settings: management subnet, data subnet, default gateway, default DNS.
3. Enter the generators' **default login** (`fortinet` and its password). Stored encrypted on the manager, used only for the first connection to each generator.
4. Click **Build package repository** (if not already done by the installer). Progress is shown live.

---

## 5. Portal

### 5.1 Pages

| Page | What you do there |
|---|---|
| **Dashboard** | See all generators with status (new, deploying, ready, error, unreachable), last test result counts, running jobs |
| **Generators** | Add, edit, remove generators; deploy, check, update; open a generator's web page |
| **Run tests** | Pick generators and a test profile, start now or schedule |
| **Results** | Results matrix and history; filter by generator, test type, verdict, time; export CSV |
| **Test content** | Edit the URL lists, antivirus sources and application list used by the tests |
| **Packages** | See repository version, rebuild it, see which version each generator has |
| **Settings** | Networks, default login, block-page detection text, schedules, rate limits, users |
| **Activity log** | Every action with who, when, and the full output |

### 5.2 Adding generators

**Form, one row per generator:**

| Field | Example | Rules |
|---|---|---|
| Name | `partnera_client` | Unique; letters, digits, `_`, `-` |
| Behind FortiGate | `partnera` | Free text, used for grouping and reports |
| Management IP | 10.254.254.21 | Unique, inside the management subnet |
| Data IP | 192.168.100.21 | Unique, inside the data subnet |
| Gateway | 192.168.100.254 | Pre-filled from Settings |
| DNS | 192.168.100.254 | Pre-filled from Settings |

**Bulk add:** paste rows into a text box (or upload a CSV) in this format, then review and save:
```
name,fortigate,mgmt_ip,data_ip,gateway,dns
partnera_client,partnera,10.254.254.21,192.168.100.21,192.168.100.254,192.168.100.254
partnerb_client,partnerb,10.254.254.22,192.168.100.22,,
```
Empty gateway/DNS use the defaults. Every row is validated before saving; errors are shown next to the row.

**Hostname:** Linux hostnames cannot contain underscores, so `partnera_client` gets the hostname `partnera-client`. The portal always shows the name as entered.

### 5.3 Generator actions

| Button | What happens |
|---|---|
| **Check** | Tests, without changing anything: management ping → SSH login → data IP and gateway as entered → no gateway on the management interface → DNS → internet through the FortiGate. Shows a pass/fail list with a hint for each failure |
| **Deploy** | Runs Check, then installs everything (§6). Live progress, then status **Ready** |
| **Update** | Pushes a newer test-script or package version |
| **Decommission & remove** | Cleans the generator VM over SSH (§6.1), then removes it from the portal. Past results are kept |
| **Remove from portal only** | Drops the generator from the portal without touching the VM — for a VM that is already gone or unreachable |
| **Deploy all / Check all** | Same, for all selected generators in parallel (default 6 at a time) |

---

## 6. Deployment (what Deploy does)

Runs from the manager over SSH on the management network. Implemented with Ansible playbooks run by the portal, so every step is safe to repeat.

1. Connect as `fortinet` with the default password (first time only).
2. Install the manager's SSH key; from then on use the key only and turn off SSH password login.
3. Set the hostname and `/etc/hosts`.
4. Point apt at the manager's repository (`http://<manager-mgmt-ip>/debian`) and disable all other sources.
5. Install the generator packages (§7.2).
6. Set DNS as entered; set time sync to the manager.
7. Install the test scripts in `/opt/trafficgen` and the generator's web page.
8. Run a self-test (one allowed URL, one EICAR download, one application) and report.
9. Mark the generator **Ready** with its package and script version.

Typical duration: 2–4 minutes per generator.

### 6.1 Decommission (what "Decommission & remove" does)

Reverses §6 over SSH (Ansible `undeploy.yml`) so the VM can be repurposed, then deletes
the generator from the portal. Each step is best-effort, so a partly-configured box still
finishes. The manager's own access is removed **last**, since removing it ends the session.

1. Stop and disable the extra-source-IP service, drop its unit, and remove those IPs from the data interface.
2. Remove `/opt/trafficgen` (test scripts, identity, extra-IP config) and the generator's web page.
3. Restore the VM's original apt sources; remove the manager apt repository.
4. Remove the manager time source and re-enable the public NTP pools.
5. Re-enable SSH password login (removes the manager-only restriction).
6. Remove passwordless sudo, then the manager's SSH key.

On success the generator is removed from the portal; **past test results are kept**. If the
VM is unreachable the clean-up fails, the generator is kept with status **error**, and
**Remove from portal only** can drop it without touching the VM.

---

## 7. Offline packages

### 7.1 Repository on the manager

The manager builds a small Debian repository containing exactly the generator packages and all their dependencies:
1. Create a minimal Debian 13 root (`mmdebstrap`), the same starting point as a fresh generator.
2. Download the generator packages and their full dependency set into it.
3. Publish them as a local apt repository, served on the management interface only.

The **Packages** page shows the build log, and rebuilding is one button.

### 7.2 Generator package list

| Purpose | Packages |
|---|---|
| Base | `openssh-server` `sudo` `ca-certificates` `chrony` `openssl` |
| Test runner | `python3` (standard library only, no extra Python packages) `curl` `bind9-dnsutils` `iputils-ping` `jq` |
| Web page | `nginx` |

Nothing else is installed. Estimated download size: about 60–80 MB.

### 7.3 Manager software

| Part | Choice |
|---|---|
| Portal and API | Python, FastAPI, SQLite |
| Web pages | Server-rendered pages with a small built-in script; results charts are plain HTML/CSS bars (no chart library, no front-end build, nothing loaded from the internet) |
| Deployment | Ansible (`ansible-playbook`, run by the portal as background jobs) |
| Scheduling | built-in scheduler in the portal service |
| Repository and time | nginx, `mmdebstrap`, `dpkg-dev`, chrony |

---

## 8. Tests

A test run = one or more generators × one test profile. The manager connects to each generator, runs `/opt/trafficgen/run.py` with the chosen items, and stores the JSON result per item.

### 8.1 Web filtering

- **Input:** [content/webfilter/urls.csv](../content/webfilter/urls.csv), edited on the **Test content** page. Two sources, selectable per run:
  - `fortiguard-test`: Fortinet's test page for each of the 91 FortiGuard categories (`https://wfurltest.fortiguard.com/wftest/<id>.html`), requested over HTTPS (the site stopped answering plain HTTP in December 2026).
  - `common`: well-known real sites taken from FortiGuard's own category examples (51 categories). Adult / Mature Content, Security Risk and Potentially Liable categories use FortiGuard test pages only. See [content/webfilter/README.md](../content/webfilter/README.md).
- **Each URL** is requested as listed (FortiGuard test pages over HTTP, common sites over HTTPS) with a normal browser User-Agent.
- **Verdict:**

| Verdict | How it is detected |
|---|---|
| Allowed | Normal page from the real site |
| Blocked | FortiGate block page (detected by configurable text, default "Web Page Blocked"), or connection reset / TLS failure right after the request |
| Warning | FortiGate warning/override page |
| Error | DNS failure or timeout |

- **Note:** with certificate inspection, HTTPS blocks show up as resets; with deep inspection, as the block page. Both count as **Blocked**.

### 8.2 Antivirus

- **Input:** list of public EICAR test-file URLs (plain file, `.txt`, `.zip`, double `.zip`), editable.
- **Each file** is downloaded and checked for the EICAR string (also inside nested ZIPs). Default sources: secure.eicar.org (HTTP and HTTPS), malware.wicar.org (HTTP), ikarussecurity.com (HTTPS ZIP).

| Verdict | How it is detected |
|---|---|
| Not detected | File received and contains the EICAR string |
| Blocked | FortiGate replacement page received instead of the file, or the download is reset |
| Error | DNS failure, timeout, source site unavailable or returned something else |

- **Note:** the FortiGate can only scan HTTPS downloads with deep inspection. With certificate inspection, HTTPS downloads will show **Not detected**; HTTP sources are included where available.

### 8.3 Application control

- **Input:** application list, editable. Each application is a short sequence of real requests that a client of that application makes (sign-in page, API host, media host), sent with matching headers.
- **Initial list:** YouTube, Facebook, Instagram, TikTok, X (Twitter), LinkedIn, Netflix, Spotify, WhatsApp Web, Telegram Web, Dropbox, Google Drive, OneDrive, Microsoft Teams, Zoom, ChatGPT, DNS over HTTPS.

| Verdict | How it is detected |
|---|---|
| Allowed | The application's servers answered (any HTTP status) |
| Blocked | Reset, FortiGate replacement page, or timeout on any request (later requests are skipped) |
| Error | Every request failed with DNS failure or no connection |

The FortiGate decides the application from its own signatures; the portal shows what the generator saw, and the FortiGate log is the final answer.

### 8.4 IPS (M7)

- **Input:** a signature-test list, editable (columns `group,name,location,payload`). Each case is a **benign, signature-matching** HTTP request — it matches a known FortiGate IPS signature but performs no real exploit. The payload rides in the query string, the URL path, or a request header.
- **Families:** SQL Injection, Path Traversal, XSS, Shellshock, Log4Shell, Command Injection, File Inclusion, Scanner Recon.
- **Target:** one configurable **IPS target URL** (Settings). The target's response is irrelevant; the request only has to traverse an IPS-enabled policy. **SSL deep inspection is required** for the payloads to be inspected.

| Verdict | How it is detected |
|---|---|
| Blocked | Connection reset or dropped (timeout), or the *IPS block page* — the IPS acted |
| Allowed | The target answered normally — the IPS did not act |
| Error | The request failed with DNS failure or no connection |

The payloads are inert against the target; this is standard IPS validation. The FortiGate IPS log is the final answer.

### 8.5 Test profiles

| Profile | Contents | Typical use |
|---|---|---|
| **Quick** | 1 URL per category, 2 EICAR files, 5 applications | Check a FortiGate policy change |
| **Full** | All URLs, all EICAR sources, all applications, all IPS signatures | Full validation |
| **Background** | Random picks from all lists, repeated every N minutes (default 5) | Keep logs and FortiView populated |
| **Custom** | Any selection | Specific test cases |

Profiles are created and edited in the portal. A rate limit (Settings) caps requests per generator per minute.

---

## 9. Results

- Stored per item: run id, generator, FortiGate, test type, item, verdict, HTTP code, response time, bytes, detail, timestamp.
- **Results matrix:** rows = items (URL / file / app), columns = generators, cells = verdict colour. Lets you compare FortiGate policies side by side.
- **History:** verdict counts over time per generator.
- **Export:** CSV of any filtered view.
- Kept 90 days by default (Settings).

---

## 10. Security

- Portal login required; roles: admin (everything), operator (run tests), viewer (read only).
- Portal served over HTTPS with a self-signed certificate (replaceable in Settings).
- Generator default password stored encrypted, used only for the first connection; generators are key-only afterwards.
- Manager firewall: management side allows only SSH from the manager outwards, repository and time service inwards.
- Tests only make normal client requests to public sites and EICAR downloads; no attack traffic, no real malware.

---

## 11. Source layout

```
fortigate-probe-lab/
├── docs/            SPEC.md, SPEC-v1-archived.md, user guide
├── manager/
│   ├── app/         FastAPI app: pages, API, models, jobs, scheduler
│   ├── templates/   portal pages
│   ├── static/      HTMX, Chart.js, CSS
│   └── install.sh   one-time installer
├── ansible/         check.yml, deploy.yml, undeploy.yml, templates/
├── generator/       run.py and test modules (web filter, AV, app control), web page
├── content/         default URL lists, EICAR sources, application definitions, profiles
└── packaging/       generator package list, repository build script, image build (option B)
```

---

## 12. Milestones

| # | Milestone | Done when |
|---|---|---|
| M1 | Manager install | Installer runs on fresh Debian 13; portal reachable; wizard completes; repository built |
| M2 | Add and deploy | Generators added by form and bulk paste; **Check** and **Deploy** work on one generator with no CLI |
| M3 | Web filtering | Quick and full web-filter runs give correct verdicts and matching FortiGate log entries |
| M4 | Antivirus | EICAR runs give correct verdicts and FortiGate AV log entries |
| M5 | Application control | App runs produce application-control log entries for the listed apps |
| M6 | Scale and schedule | **Check all / Deploy all / Update outdated**; saved test profiles (Quick, Full, Background); schedules with interval and time window; rate limit; 90-day retention; results history chart and filtered CSV. Done (portal); not yet run on the real lab |
| M7 | IPS | Benign signature-matching requests (SQLi, XSS, traversal, Shellshock, Log4Shell, …) to a configurable IPS target; blocked = IPS caught it. Needs SSL deep inspection on the policy. Done (portal) |

---

## 13. Open items

| # | Question | Default if not answered |
|---|---|---|
| O1 | Can Fabric Studio import a qcow2 image for the manager? | Option A (one install command) |
| O2 | How do you reach the portal — through `traffic_manager`'s internet interface or from another machine on the management network? | Portal listens on both, login required |
| O3 | FortiGate SSL inspection mode (deep or certificate)? | Verdict logic handles both (§8.1, §8.2) |
| O4 | Do the FortiGates answer DNS on 192.168.100.254? | Yes; DNS editable per generator |
| O5 | SD-WAN events (later) | Not in v2 |
| O6 | Generator containers: does the LXC template include `openssh-server` and `sudo`? | Yes (prerequisite §3.1) |
