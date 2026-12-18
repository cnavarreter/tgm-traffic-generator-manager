"""Stand-in for ansible-playbook in local development and tests.

Reads the per-job inventory, prints Ansible-like output and writes the same
result JSON the real playbooks write. The outcome is chosen by the generator's
management IP so tests can exercise each case:
  last octet 99  -> unreachable (check) / failure (deploy)
  last octet 98  -> reachable, but gateway and internet checks fail
  anything else  -> everything passes
"""
import json
import os
import sys
import time

inventory = sys.argv[sys.argv.index("-i") + 1]
playbook = os.path.basename(sys.argv[-1])
host_name, host = next(iter(json.load(open(inventory))["all"]["hosts"].items()))
octet = host["ansible_host"].rsplit(".", 1)[1]
delay = float(os.environ.get("FAKE_DELAY", "0"))

print(f"PLAY [{'Check' if playbook == 'check.yml' else 'Deploy'} generator] ****")
time.sleep(delay)

if playbook == "check.yml":
    result = {"tcp22": octet != "99", "ssh": octet != "99", "ssh_error": "", "sudo": octet != "99", "facts": ""}
    if octet != "99":
        gw = host["gen_gateway"] if octet != "98" else "192.168.100.1"
        result["facts"] = "\n".join([
            "os=debian 13",
            f"addrs=eth0={host['gen_mgmt_ip']}/24 eth1={host['gen_data_ip']}/24",
            f"default=default via {gw} dev eth1",
            "defaults=1",
            f"route_out=1.1.1.1 via {gw} dev eth1 src {host['gen_data_ip']}",
            f"resolv={host['gen_dns']}",
            "dns=" + ("" if octet == "98" else "208.91.112.55"),
            "inet=" + ("fail" if octet == "98" else "ok"),
            "inet_ip=fail",
            "repo=ok",
            "python=none",
            "virt=lxc",
        ])
        print(f"ok: [{host_name}] => facts collected")
    else:
        print(f"fatal: [{host_name}]: UNREACHABLE!")
    json.dump(result, open(host["result_file"], "w"))
    print(f"PLAY RECAP {host_name}: ok=4")
    sys.exit(0)

if playbook == "undeploy.yml":
    for step in ("Remove the extra source IPs", "Remove the generator folder",
                 "Restore the original apt sources", "Remove the manager's SSH key"):
        print(f"TASK [{step}] ****")
        time.sleep(delay / 5)
        if octet == "99":
            print(f"fatal: [{host_name}]: UNREACHABLE! => Failed to connect to the host via ssh")
            sys.exit(4)
        print(f"changed: [{host_name}]")
    json.dump({"decommissioned": True, "name": host["gen_name"]}, open(host["result_file"], "w"))
    print(f"PLAY RECAP {host_name}: ok=14 changed=9 failed=0")
    sys.exit(0)

# deploy.yml
for step in ("Point apt at the manager's repository", "Install generator packages",
             "Install the manager's SSH key", "Turn off SSH password login", "Self-test"):
    print(f"TASK [{step}] ****")
    time.sleep(delay / 5)
    if octet == "99":
        print(f"fatal: [{host_name}]: UNREACHABLE! => Failed to connect to the host via ssh")
        sys.exit(4)
    print(f"changed: [{host_name}]")
json.dump({"version": host["trafficgen_version"], "os": "Debian 13", "virtualization": "lxc",
           "selftest": "web_page=200\ninternet_http=200\nroute_out=1.1.1.1 via 192.168.100.254 dev eth1"},
          open(host["result_file"], "w"))
print(f"PLAY RECAP {host_name}: ok=28 changed=12 failed=0")
