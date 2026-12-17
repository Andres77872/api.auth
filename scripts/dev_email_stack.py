"""Manage the local capture environment without reading a developer's .env.

No command removes a volume or imports users. The trial, integration and working instances
have independent projects, credentials, private networks and loopback ports.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker-compose.email-dev.yml"
LOCAL = ROOT / ".dev/email-local"
DATABASE_HOST = "auth-mail-mysql"
BROWSER_API_PORT = 8094
# Exercise real step-up expiry in the private browser profile only.
BROWSER_REAUTH_SECONDS = 12
WORLDS_ORIGIN = "http://127.0.0.1:5177"
# Leave the operator’s ordinary Vite development port free.
DASHBOARD_ORIGIN = "http://127.0.0.1:15780"
WORLDS_API_ORIGIN = "http://127.0.0.1:8017"


def _destinations(port: int) -> dict[str, str]:
    origin = f"http://127.0.0.1:{port}"
    # Only this separate, disposable profile hands links to the product UI.
    browser = port == BROWSER_API_PORT
    return {
        "AUTH_EMAIL_PUBLIC_BASE_URL": WORLDS_ORIGIN if browser else origin,
        "PUBLIC_API_BASE_URL": origin,
        "ALLOWED_ORIGINS": ",".join((origin, DASHBOARD_ORIGIN, WORLDS_ORIGIN)) if browser else origin,
        "EMAIL_DEV_LANDING": "false" if browser else "true",
        **({"OAUTH_RECENT_REAUTH_SECONDS": str(BROWSER_REAUTH_SECONDS)} if browser else {}),
    }


def _write(path: Path, variables: dict[str, str]) -> None:
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        for name, value in variables.items():
            stream.write(f"{name}={value}\n")


def prepare(home: Path, api_port: int) -> None:
    if home.is_symlink() or LOCAL.is_symlink() or LOCAL.parent.is_symlink():
        raise SystemExit("The local configuration directory must be a real directory")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    if home.stat().st_mode & 0o077:
        raise SystemExit("The local configuration directory must have mode 0700")
    required = ("mysql.env", "redis.env", "setup.env", "app.env")
    if any(home.iterdir()):
        if not all((home / f).is_file() and not (home / f).is_symlink()
                   and not (home / f).stat().st_mode & 0o077 for f in required):
            raise SystemExit("Incomplete or unprotected development configuration. Refusing to replace it.")
        _check_profile(home, api_port)
        return
    root, database, redis = (secrets.token_hex(32) for _ in range(3))
    _write(home / "mysql.env", {
        "MYSQL_DATABASE": "magic_auth", "MYSQL_USER": "auth_dev", "MYSQL_PASSWORD": database,
        "MYSQL_ROOT_PASSWORD": root, "MYSQL_ROOT_HOST": "%",
    })
    _write(home / "redis.env", {"REDISCLI_AUTH": redis})
    base = {"DB_HOST": "mysql", "DB_PORT": "3306", "DB_NAME": "magic_auth", "APP_ENV": "development"}
    _write(home / "setup.env", {
        **base, "DB_USER": "root", "DB_MYSQL_PASSWORD": root,
        "BOOTSTRAP_ROOT_PASSWORD": secrets.token_urlsafe(32),
    })
    keys = ("JWT_SECRET_KEY", "EMAIL_TOKEN_PEPPER", "EMAIL_HASH_PEPPER", "EMAIL_IDEMPOTENCY_PEPPER",
            "API_KEY_PEPPER", "OAUTH_EMAIL_HASH_PEPPER", "PATREON_EMAIL_HASH_PEPPER", "PATREON_PROOF_TOKEN_PEPPER")
    _write(home / "app.env", {
        **base, "DB_USER": "auth_dev", "DB_MYSQL_PASSWORD": database, "REDIS_HOST": "redis",
        "DB_REDIS_PASSWORD": redis, "REDIS_DB": "0", "REDIS_PORT": "6379",
        "DEBUG_MODE": "false", "ENVIRONMENT": "development", "FORWARDED_ALLOW_IPS": "",
        **_destinations(api_port),
        "EMAIL_DELIVERY_ENABLED": "true", "EMAIL_PROVIDER": "mailpit",
        "EMAIL_ALLOW_REAL_SEND_IN_TESTS": "false", "EMAIL_FROM_ADDRESS": "Auth Dev <auth@example.test>",
        "EMAIL_WORKER_POLL_SECONDS": "2", "MAILPIT_SMTP_HOST": "mailpit", "MAILPIT_SMTP_PORT": "1025",
        "MAILPIT_API_BASE_URL": "http://mailpit:8025",
        "EMAIL_PAYLOAD_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "RESEND_WEBHOOK_SECRET": "whsec_"+base64.b64encode(secrets.token_bytes(32)).decode(),
        "OAUTH_ENABLED": "false", "PATREON_LINKING_ENABLED": "false", "MCP_INTERNAL_ENABLED": "false",
        "BILLING_ENABLED": "false", "STRIPE_ENABLED": "false",
        **{key: secrets.token_hex(32) for key in keys},
    })


def _check_profile(home: Path, port: int) -> None:
    """Do not accept a foreign or edited transport when restarting the stack."""
    expected = {
        "APP_ENV": "development", "DB_HOST": "mysql", "DB_NAME": "magic_auth",
        "REDIS_HOST": "redis", "EMAIL_PROVIDER": "mailpit", "MAILPIT_SMTP_HOST": "mailpit",
        "MAILPIT_SMTP_PORT": "1025", "EMAIL_DELIVERY_ENABLED": "true", **_destinations(port),
    }
    lines = (home / "app.env").read_text(encoding="utf-8").splitlines()
    values = dict(line.split("=", 1) for line in lines if "=" in line)
    stamp = home / "instance.json"
    if (len(lines) != len(values) or values.get("RESEND_API_KEY")
            or any(values.get(k) != v for k, v in expected.items())
            or stamp.is_symlink() or (stamp.exists() and not stamp.is_file())):
        raise SystemExit("Unexpected settings for the private capture stack")


def _check_catalog(cursor) -> None:
    # Run only inside the isolated setup container. No application .env is mounted.
    sys.path.insert(0, str(ROOT))
    from src.Util.email.templates import TEMPLATES, allowed_variables, template_digest

    cursor.execute("SELECT template_code,purpose,allowed_variables,required_variables,builtin_digest "
                   "FROM email_template_catalog WHERE is_builtin")
    controls = {code: (purpose, set(json.loads(allowed)), set(json.loads(required)), digest)
                for code, purpose, allowed, required, digest in cursor.fetchall()}
    for code, template in TEMPLATES.items():
        digest = None if code in {"patreon_link_proof", "email_credit_grant_notification"} else template_digest(template)
        if controls.get(code) != (template.purpose, set(allowed_variables(code)), set(template.required_variables), digest):
            raise SystemExit(f"Installed email catalog does not match application code: {code}")


def _inside(empty: bool) -> None:
    import pymysql

    if (os.getenv("APP_ENV"), os.getenv("DB_HOST"), os.getenv("DB_NAME")) != ("development", "mysql", "magic_auth"):
        raise SystemExit("Unexpected database target")
    config = dict(host="mysql", user=os.environ["DB_USER"], password=os.environ["DB_MYSQL_PASSWORD"],
                  database="magic_auth", init_command="SET SESSION time_zone='+00:00'")
    with pymysql.connect(**config) as con, con.cursor() as cursor:
        cursor.execute("SELECT @@hostname,@@server_uuid")
        host, server = cursor.fetchone()
        if host != DATABASE_HOST:
            raise SystemExit("Database is outside the local email stack")
    if empty:
        for args in (["create_database.py", "--fresh-dev"],
                     ["dev_env_setup.py", "--process-env", "--skip-google", "--apply"],
                     ["dev_env_setup.py", "--process-env", "--skip-google", "--apply"]):
            subprocess.run([sys.executable, "scripts/"+args[0], *args[1:]], check=True, stdout=sys.stderr)
    subprocess.run([sys.executable, "scripts/schema_sync.py", "--env-file", "/dev/null", "--verify"],
                   check=True, stdout=sys.stderr)
    with pymysql.connect(**config) as con, con.cursor() as cursor:
        _check_catalog(cursor)
        cursor.execute("SELECT p.project_hash,g.group_hash FROM projects p JOIN users u ON p.owner_id=u.id "
                       "JOIN user_groups g ON g.id=CONCAT('ug-default-user-',p.id) "
                       "WHERE u.user_type='root' AND u.is_active AND p.is_active AND p.project_name='MagicWorlds Dev'")
        owners = cursor.fetchall()
        if len(owners) != 1:
            raise SystemExit("The local project needs exactly one active development owner")
        project, group = owners[0]
        counts = {}
        for name in ("users", "user_emails", "user_email_link_tokens", "email_messages", "email_provider_events",
                     "email_delivery_attempts", "email_suppressions", "email_idempotency_keys", "email_internal_receipts", "email_recipient_controls",
                     "patreon_link_proofs", "email_template_catalog", "email_templates"):
            cursor.execute("SELECT COUNT(*) FROM "+name)
            counts[name] = cursor.fetchone()[0]
        if empty and any(n != {"users":1, "email_template_catalog":7, "email_templates":2}.get(k,0)
                         for k, n in counts.items()):
            raise SystemExit("Unexpected state in the new database")
        print(json.dumps(dict(server=hashlib.sha256(server.encode()).hexdigest(), project=project, group=group,
                              counts=counts)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "up", "check", "stop", "provision", "inventory"))
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--trial", action="store_true", help="Use the separate disposable acceptance instance")
    profiles.add_argument("--integration", action="store_true", help="Use isolated ports and browser destinations")
    args = parser.parse_args()
    if args.action in {"provision", "inventory"}:
        _inside(args.action == "provision")
        return

    os.umask(0o077)
    profile = "integration" if args.integration else ("trial" if args.trial else "active")
    home = LOCAL / profile
    api_port, ui_port = {"integration": (BROWSER_API_PORT, 8027), "trial": (8093, 8026), "active": (8091, 8025)}[profile]
    if args.action in {"prepare", "up"}:
        prepare(home, api_port)
    if args.action == "check":
        if not (home / "instance.json").is_file():
            raise SystemExit("Start the selected environment before checking it")
        prepare(home, api_port)
    env = {**os.environ, "MAIL_DEV_HOME": str(home), "MAIL_API_PORT": str(api_port), "MAIL_UI_PORT": str(ui_port)}
    project = "api-auth-email-" + ("dev" if profile == "active" else profile)
    # A trial build must never replace the image used by the working stack.
    env["MAIL_APP_IMAGE"] = project + ":local"
    env["MAIL_API_MODULE"] = "src.main" if args.integration else "scripts.dev_email_app"
    base = ["docker", "compose", "-p", project, "-f", str(COMPOSE), "--env-file", "/dev/null"]

    def compose(*arguments, capture=False):
        return subprocess.run([*base, *arguments], env=env, cwd=ROOT, text=True, check=True,
                              stdout=subprocess.PIPE if capture else None).stdout

    if args.action == "prepare":
        print(f"Private development configuration ready in {home}")
        return
    if args.action == "stop":
        compose("stop")
        return
    if args.action == "up":
        compose("build", "api")
        # No traffic or claim may cross a schema or server-identity check.
        compose("stop", "loopback", "worker", "api")
        compose("up", "-d", "--wait", "mysql", "redis", "mailpit")
    stamp = home / "instance.json"
    fresh = args.action == "up" and not stamp.exists()
    report = json.loads(compose("run", "--rm", "--no-deps", "setup", "python", "scripts/dev_email_stack.py",
                                "provision" if fresh else "inventory", capture=True))
    if fresh:
        with stamp.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
    else:
        saved = json.loads(stamp.read_text())
        if any(report[k] != saved.get(k) for k in ("server", "project", "group")):
            raise SystemExit("Development server or project identity has changed")
    if args.action == "up":
        compose("up", "-d", "--wait", "--no-build", "api")
        compose("up", "-d", "--wait", "--no-build", "worker", "loopback")
    print(json.dumps(report["counts"], sort_keys=True))
    print(f"API http://127.0.0.1:{api_port}   Mailpit http://127.0.0.1:{ui_port}")


if __name__ == "__main__":
    main()
