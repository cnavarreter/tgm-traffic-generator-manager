"""Command-line helpers used by install.sh (not by the portal user).

    python -m app.cli init-admin    create the admin user if none exists; prints a one-time password
    python -m app.cli reset-admin   set a new one-time password for 'admin' (recovery)
    python -m app.cli set-setting KEY VALUE   pre-fill a network setting (e.g. manager_mgmt_ip)
"""
import sys
import time

from . import config, db, security

# Settings the installer may pre-fill; secrets and wizard state are excluded.
_SETTABLE = {"mgmt_subnet", "data_subnet", "default_gateway", "default_dns", "manager_mgmt_ip"}


def _set_admin(create: bool) -> int:
    db.init()
    password = security.random_password()
    with db.session() as conn:
        exists = conn.execute("SELECT id FROM users WHERE username='admin'").fetchone()
        if create and conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            print("Admin user already exists; nothing changed.")
            return 0
        if exists:
            conn.execute("UPDATE users SET pw_hash=?, must_change=1 WHERE id=?",
                         (security.hash_password(password), exists["id"]))
        else:
            conn.execute(
                "INSERT INTO users(username, pw_hash, role, must_change, created) VALUES ('admin', ?, 'admin', 1, ?)",
                (security.hash_password(password), time.time()),
            )
    db.log_activity(None, "One-time admin password issued")
    print(f"ADMIN_PASSWORD={password}")
    return 0


def main(argv: list[str]) -> int:
    if argv[1:] == ["init-admin"]:
        return _set_admin(create=True)
    if argv[1:] == ["reset-admin"]:
        return _set_admin(create=False)
    if len(argv) == 4 and argv[1] == "set-setting":
        if argv[2] not in _SETTABLE or argv[2] not in config.DEFAULT_SETTINGS:
            print(f"Unknown or protected setting: {argv[2]}")
            return 2
        db.init()
        db.set_settings(**{argv[2]: argv[3]})
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
