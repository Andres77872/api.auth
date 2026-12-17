"""Pause just the disposable trial worker and check a single activation across restart.

Run with the api.auth interpreter and -I -B. This exercise requires an idle,
healthy trial. It never operates on the working or browser installation.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from check_email_trial import HOME, ORIGIN, capture, request  # noqa: E402
from dev_email_stack import COMPOSE, LOCAL, _check_profile  # noqa: E402

# An aggregate read on the exact trial server. No message content or addresses leave MySQL.
COUNTS = """
import json, os
from src.Util.db_config import get_connection
assert os.environ["EMAIL_PROVIDER"] == "mailpit"
assert os.environ["AUTH_EMAIL_PUBLIC_BASE_URL"] == "http://127.0.0.1:8093"
with get_connection() as con, con.cursor() as cur:
    cur.execute("START TRANSACTION READ ONLY")
    cur.execute("SELECT COUNT(*), COALESCE(SUM(status='pending'),0), COALESCE(SUM(status='sent'),0), "
                "COALESCE(SUM(attempt_count),0), COALESCE(SUM(render_payload_ciphertext IS NOT NULL),0) "
                "FROM email_messages WHERE purpose='email_activation'")
    print(json.dumps([int(n) for n in cur.fetchone()]))
    con.rollback()
"""


def compose(*args: str) -> str:
    env = dict(os.environ, MAIL_DEV_HOME=str(HOME), MAIL_API_PORT="8093", MAIL_UI_PORT="8026",
               MAIL_APP_IMAGE="api-auth-email-trial:local", MAIL_API_MODULE="scripts.dev_email_app")
    return subprocess.run(
        ["docker", "compose", "-p", "api-auth-email-trial", "-f", str(COMPOSE), "--env-file", "/dev/null", *args],
        cwd=ROOT, env=env, text=True, check=True, timeout=70, stdout=subprocess.PIPE,
    ).stdout.strip()


def counts():
    return json.loads(compose("exec", "-T", "api", "python", "-B", "-c", COUNTS))


def main():
    if (not __debug__ or not sys.flags.isolated or sys.argv[1:] != ["--trial"]
            or HOME != LOCAL / "trial" or ORIGIN != "http://127.0.0.1:8093" or HOME.is_symlink()):
        raise SystemExit("Use python -I -B scripts/check_email_worker_pause.py --trial")
    _check_profile(HOME, 8093)
    meta = json.loads((HOME / "instance.json").read_text())
    subprocess.run([sys.executable, "-B", "scripts/dev_email_stack.py", "check", "--trial"],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL, timeout=90)
    worker = json.loads(compose("ps", "worker", "--format", "json"))
    assert worker["Project"] == "api-auth-email-trial" and worker["Health"] == "healthy"
    before = counts()
    assert before[1] == 0
    name = "recovery_" + secrets.token_hex(8)
    address = name + "@example.test"
    account = request("/auth/register", method="POST", form={
        "user_group_hash": meta["group"], "username": name, "password": secrets.token_urlsafe(24),
    }).json()
    try:
        compose("stop", "--timeout", "25", "worker")
        assert not compose("ps", "--status", "running", "-q", "worker")
        key = secrets.token_hex(16)
        for _ in range(2):
            request("/users/me/emails", method="POST", token=account["access_token"],
                    body={"email": address}, key=key, expected=202)
        # Let one nominal polling interval go by with no consumer.
        time.sleep(2.1)
        assert [a-b for a, b in zip(counts(), before)] == [1, 1, 0, 0, 1]
        print("PASS stopped worker, repeated request, one pending row and no transport attempts", flush=True)
    finally:
        compose("start", "--wait", "worker")
    capture(address, action="/auth/email/verify")
    assert [a-b for a, b in zip(counts(), before)] == [1, 0, 1, 1, 0]
    print("PASS compatible worker resumed once, Mailpit received the activation and the payload was cleared")


if __name__ == "__main__":
    main()
