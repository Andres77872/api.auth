"""Compare the neutral HTTP contract on synthetic pairs in the local trial only."""
from __future__ import annotations

import json
from pathlib import Path
import secrets
import statistics
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_email_trial import HOME, ORIGIN, capture, request  # noqa: E402
from dev_email_stack import _check_profile  # noqa: E402


def main():
    if not __debug__ or HOME.name != "trial" or ORIGIN != "http://127.0.0.1:8093":
        raise RuntimeError("Use only the standalone capture trial")
    _check_profile(HOME, 8093)
    meta = json.loads((HOME / "instance.json").read_text())
    timings = {}
    accepted = {"success": True, "message": "If the request can be processed, it has been accepted."}

    def post(path, body):
        started = time.perf_counter()
        reply = request(path, method="POST", body=body, expected=202)
        elapsed = 1000 * (time.perf_counter() - started)
        assert reply.json() == accepted
        assert "Set-Cookie" not in reply.headers and "Retry-After" not in reply.headers
        public = tuple((name, reply.headers.get(name)) for name in
                       ("Content-Type", "Content-Length", "Cache-Control", "Vary", "Retry-After", "Set-Cookie"))
        return (reply.status_code, reply.content, public), elapsed

    def pair(path, left, right, *, invert=False):
        first, second = (right, left) if invert else (left, right)
        a, ms_a = post(path, first)
        b, ms_b = post(path, second)
        assert a == b
        timings.setdefault(path, []).append((ms_b, ms_a) if invert else (ms_a, ms_b))

    for index in range(5):
        name = "pair_" + secrets.token_hex(7)
        email = name + "@example.test"
        session = request("/auth/register", method="POST", form={
            "username": name, "password": secrets.token_urlsafe(24), "user_group_hash": meta["group"],
        }).json()
        request("/users/me/emails", method="POST", token=session["access_token"],
                body={"email": email}, expected=202)
        proof = capture(email, action="/auth/email/verify")
        pair("/auth/email/verify", {"token": proof}, {"token": proof})
        # Alternate the order to avoid conflating connection warmup with the account pair.
        pair("/auth/password/forgot", {"email_or_username": email},
             {"email_or_username": "other_" + secrets.token_hex(7) + "@example.test"}, invert=index % 2)
        credential = capture(email, action="/auth/password/reset")
        body = {"token": credential, "new_password": secrets.token_urlsafe(24)}
        pair("/auth/password/reset", body, body)
    for path, pairs in timings.items():
        stats = [tuple(round(x, 1) for x in (min(times), statistics.median(times), max(times)))
                 for times in zip(*pairs)]
        print("PASS", path, len(pairs), "equal responses. ms min/median/max", stats, flush=True)


if __name__ == "__main__":
    main()
