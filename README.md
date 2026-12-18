# TGM — Traffic Generator Manager

A self-hosted web portal for driving lightweight Debian **traffic generators** behind
FortiGate firewalls, to validate FortiGate security profiles (Web Filtering, Antivirus,
Application Control, and IPS) with controlled, benign test traffic.

It is **agentless** — the manager configures and drives each generator over SSH (Ansible),
and generators need no internet access: the manager serves their packages from a local
offline repository.

> **Lab tool.** The IPS test payloads are *signature-matching but benign* — they match a
> FortiGate IPS signature to confirm it fires, but perform no real exploit. Intended for
> use only in your own lab against FortiGates you administer.

## What it does

- **Generators** — add by form or bulk paste; **Check** (non-destructive readiness tests),
  **Deploy** (installs the agent + packages over SSH), **Decommission** (cleans the VM and
  removes it), all from the browser with no CLI.
- **Tests** — Web Filtering, Antivirus (EICAR), Application Control, and IPS, run against
  one or many generators; saved profiles (Quick / Full / Background) and schedules.
- **Results** — per-run detail, a history chart, and filtered CSV export.
- **Offline packages** — the manager builds and serves a Debian repo so generators stay
  air-gapped from the public internet.

## Layout

```
manager/     FastAPI + Jinja2 + SQLite portal (app/, templates/, static/, tests/, install.sh)
generator/   run.py test runner and modules (web filter, AV, app control, IPS), web page
ansible/     check.yml, deploy.yml, undeploy.yml, templates/
content/     default URL lists, EICAR sources, app definitions, IPS signatures, profiles
packaging/   generator package list and offline-repository build
docs/        SPEC.md, INSTALL-MANAGER.md, GENERATORS.md, TESTS.md
```

## Install

See [docs/INSTALL-MANAGER.md](docs/INSTALL-MANAGER.md) for the manager install, and
[docs/SPEC.md](docs/SPEC.md) for the full design. Tests:

```bash
cd manager && python -m pytest
```

## License

[MIT](LICENSE)
