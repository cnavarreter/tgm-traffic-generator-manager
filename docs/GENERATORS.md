# Adding traffic generators

## 1. Prepare each generator in Fabric Studio

| | |
|---|---|
| OS | Debian 13, LXC container or VM, 1 vCPU / 1 GB RAM / 4 GB disk |
| Software | `openssh-server` and `sudo` (included in the standard Debian install) |
| User | `fortinet` with the default password, member of the `sudo` group |
| Interface 1 | Management IP in 10.254.254.0/24, **no gateway** |
| Interface 2 | Data IP in 192.168.100.0/24, gateway 192.168.100.254 (its FortiGate) |

Nothing else: no internet access and no packages are needed beforehand.

## 2. Add them in the portal

**Generators → Add generator** for one, or **Bulk add** to paste several:

```
name,fortigate,mgmt_ip,data_ip,gateway,dns,extra_ips
partnerx_hub_client,partnerx_hub,10.254.254.11,192.168.100.11,,,192.168.100.111-120
partnera_client,partnera,10.254.254.21,192.168.100.21,,,
```

Empty gateway/DNS use the defaults from Settings. The optional `extra_ips` column adds more source addresses (see below); separate several ranges with `;`. Every row is checked (format, subnet, duplicates) before anything is saved.

## 3. Check

Select generators → **Check selected**. Nothing is changed on the generator. Each one gets a pass/fail list:

| Check | Fails when |
|---|---|
| Management network reaches SSH | wrong management IP, VM off, SSH not running |
| SSH login / sudo | wrong user or password, user not in `sudo` |
| Management IP / Data IP configured | the IPs in the portal don't match the VM |
| Default gateway | not the FortiGate, or on the management interface |
| Only one default route | the management interface also has a gateway |
| Internet traffic uses the data interface | traffic would bypass the FortiGate |
| DNS | name lookups fail (warning — Deploy sets DNS) |
| Internet through the FortiGate | FortiGate policy/NAT missing |
| Package repository on the manager | generator cannot reach the manager on port 80 |

## 4. Deploy

Select generators → **Deploy selected** (up to 6 run at a time; watch any of them live from its status link). Deploy:

1. points apt at the manager's repository (all other sources are disabled),
2. installs the generator packages,
3. sets hostname, DNS and time sync,
4. installs the manager's SSH key, allows passwordless sudo, confirms key login works, then **turns off SSH password login**,
5. puts the generator web page on `http://<data-ip>/`,
6. runs a self-test (local web page, a FortiGuard test page through the FortiGate).

Status becomes **ready** with the version. Deploy is safe to repeat (**Deploy again**) after changing settings or upgrading the manager.

After the first deploy, only the manager's key can log in over SSH; the password still works on the Fabric Studio console.

## Extra source IPs (more clients per generator)

Each generator can send test traffic from up to 64 extra addresses besides its data IP, so the FortiGate logs and FortiView show many clients instead of one.

1. **Generators → (generator) → Extra source IPs**: e.g. `192.168.100.111-120, 192.168.100.130`. They must be free host addresses in the data subnet, not used by any other generator. The portal checks for clashes.
2. **Deploy again**. Deploy adds them to the data interface as secondary addresses and installs a small service (`trafficgen-extra-ips`) that puts them back after a reboot. Removed addresses are taken off the interface on the next deploy.
3. **Check** shows *Extra source IPs configured* (all present, missing, or on the wrong interface).

Notes:
- They share the generator's MAC address, so the FortiGate's device list shows one device with many IPs; traffic logs and FortiView count each IP.
- The FortiGate policy and NAT for the data subnet cover them automatically. Policies that match single addresses need these added.

## Keeping generators up to date

Each Deploy records the manager version on the generator. When the manager is upgraded, the Generators page marks older generators **outdated**, and the Dashboard and Run tests page warn about them.

- **Update outdated (N)** deploys again only those generators.
- **Check all** and **Deploy all** act on every generator; up to 6 jobs run at the same time.

## FortiGates with a different data network

Settings holds the usual data subnet (e.g. 192.168.100.0/24). When one FortiGate uses another network, set **Data subnet** on that generator (e.g. `192.168.50.0/24`). The data IP, gateway and extra source IPs are then checked against that subnet, and an empty gateway becomes the same host number there (192.168.100.254 → 192.168.50.254). The management network stays the same for all generators. In bulk add it is the optional 8th column, `data_subnet`.
