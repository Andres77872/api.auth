"""Check revocation across two Worlds processes against the private Mailpit trial.

Run from api.auth after dev_email_stack.py up --trial. Only synthetic accounts
are created. Bearers cross anonymous pipes, never the command line or output.
"""
from __future__ import annotations

import asyncio
from contextlib import ExitStack
import json
import math
from pathlib import Path
import secrets
import subprocess
import sys
import time

HERE = Path(__file__).resolve()
PROJECTS = HERE.parents[2]
WORLDS = PROJECTS / "magic-worlds-api"
API = "http://127.0.0.1:8093"


async def peer():
    # Each process has a separate app, dependency cache and upstream pool.
    sys.path[:0] = [str(WORLDS), str(PROJECTS / "magic_auth_client" / "src")]
    import httpx
    from fastapi import Depends, FastAPI, HTTPException
    from magic_auth_client import MagicAuthClient, MagicAuthConfig
    from src.services.auth_adapter import AuthAdapter, build_provider_cookie_jar, get_authenticated_user

    app = FastAPI()
    checks = 0

    @app.get("/private")
    async def protected(first=Depends(get_authenticated_user), second=Depends(get_authenticated_user)):
        assert first is second
        return {"ok": True}

    async def count_check(request):
        nonlocal checks
        assert request.url.path in {"/auth/validate", "/auth/refresh"}
        assert request.url.host == "127.0.0.1" and request.url.port == 8093
        checks += 1

    async with httpx.AsyncClient(
        base_url=API, cookies=build_provider_cookie_jar(), trust_env=False,
        limits=httpx.Limits(max_connections=4, max_keepalive_connections=4),
        event_hooks={"request": [count_check]},
    ) as pool:
        config = MagicAuthConfig(base_url=API, timeout_seconds=3.0, user_agent="worlds-trial/1")
        app.state.auth_adapter = AuthAdapter(MagicAuthClient(config, http_client=pool))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://trial") as browser:
            for line in sys.stdin:
                access, count = json.loads(line)
                if count == "rotate":
                    try:
                        rotated = await app.state.auth_adapter.refresh_with_refresh_token_coalesced(access)
                        assert rotated and rotated.access_token
                        assert await app.state.auth_adapter.validate_token(rotated.access_token)
                        print(200, flush=True)
                    except HTTPException as error:
                        print(error.status_code, flush=True)
                    continue
                if count == "burst":
                    peak = active = 0
                    async def protected_read():
                        nonlocal active, peak
                        active += 1
                        peak = max(active, peak)
                        started = time.perf_counter()
                        try:
                            result = await browser.get("/private", headers={"Authorization": "Bearer " + access})
                            return result.status_code, (time.perf_counter() - started) * 1000
                        finally:
                            active -= 1
                    before = checks
                    outcomes = []
                    for _ in range(10):
                        outcomes.extend(await asyncio.gather(*(protected_read() for _ in range(4))))
                    print(json.dumps([peak, checks - before, outcomes]), flush=True)
                    continue
                timings = []
                statuses = []
                before = checks
                for _ in range(count):
                    started = time.perf_counter()
                    result = await browser.get("/private", headers={"Authorization": "Bearer " + access})
                    timings.append((time.perf_counter() - started) * 1000)
                    statuses.append(result.status_code)
                print(json.dumps([statuses, checks - before, timings]), flush=True)


def main():
    sys.path.insert(0, str(HERE.parent))
    from check_email_trial import HOME, ORIGIN, capture, request
    from dev_email_stack import _check_profile

    if HOME.name != "trial" or ORIGIN != API or not __debug__:
        raise RuntimeError("Requires the isolated trial and assertions")
    _check_profile(HOME, 8093)
    meta = json.loads((HOME / "instance.json").read_text())
    username = "worlds_" + secrets.token_hex(7)
    email = username + "@example.test"
    old, changed, reset = (secrets.token_urlsafe(30) for _ in range(3))

    def post(path, **kwargs):
        return request(path, method="POST", **kwargs).json()

    def login(password):
        return post("/auth/login", form={"username": username, "password": password, "project_hash": meta["project"]})

    with ExitStack() as stack:
        servers = [stack.enter_context(subprocess.Popen(
            [str(WORLDS / ".venv/bin/python"), "-I", "-B", str(HERE), "--peer"],
            cwd=WORLDS, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "OPENBLAS_NUM_THREADS": "1"},
        )) for _ in range(2)]

        def check(session, expected, count=1):
            for server in servers:
                server.stdin.write(json.dumps([session["access_token"], count]) + "\n")
                server.stdin.flush()
            sample = []
            for server in servers:
                statuses, calls, elapsed = json.loads(server.stdout.readline())
                assert calls == count and statuses == [expected] * count, (calls, statuses)
                sample.extend(elapsed)
            return sorted(sample)

        first = post("/auth/register", form={"username": username, "password": old, "user_group_hash": meta["group"]})
        post("/users/me/emails", token=first["access_token"], body={"email": email}, expected=202)
        proof = capture(email, action="/auth/email/verify")
        check(first, 200)
        post("/auth/email/verify", body={"token": proof}, expected=202)
        check(first, 401)
        current, other = login(old), login(old)
        check(current, 200)
        check(other, 200)
        post("/auth/password/change", token=current["access_token"],
             body={"current_password": old, "new_password": changed})
        check(current, 200)
        check(other, 401)
        # A neutral response for an already-used link does not revoke the new login.
        post("/auth/email/verify", body={"token": proof}, expected=202)
        check(current, 200)
        post("/auth/password/forgot", body={"email_or_username": email}, expected=202)
        credential = capture(email, action="/auth/password/reset")
        check(current, 200)
        post("/auth/password/reset", body={"token": credential, "new_password": reset}, expected=202)
        check(current, 401)
        after = login(reset)
        check(after, 200)
        values = check(after, 200, count=50)
        latency = {f"p{percent}": round(values[math.ceil(len(values)*percent/100)-1], 2)
                   for percent in (50, 95, 99)}
        print("PASS 2 processes, one check per protected request, 100 warm requests (ms)", latency)
        started = time.perf_counter()
        for server in servers:
            server.stdin.write(json.dumps([after["access_token"], "burst"]) + "\n")
            server.stdin.flush()
        results = [json.loads(server.stdout.readline()) for server in servers]
        elapsed = time.perf_counter() - started
        assert all(peak == 4 and calls == len(outcomes) == 40 for peak, calls, outcomes in results)
        values = sorted(ms for _, _, outcomes in results for status, ms in outcomes if status == 200)
        assert len(values) == 80
        latency = {f"p{percent}": round(values[math.ceil(len(values)*percent/100)-1], 2)
                   for percent in (50, 95, 99)}
        print("PASS 2 pools of 4, 80 decisions, 80 validations, 0 rejections, requests/s",
              round(80 / elapsed, 1), "latency (ms)", latency)
        competing = login(reset)
        for server in servers:
            server.stdin.write(json.dumps([competing["refresh_token"], "rotate"]) + "\n")
            server.stdin.flush()
        outcomes = sorted(int(server.stdout.readline()) for server in servers)
        assert outcomes == [200, 409], outcomes
        print("PASS concurrent rotation across processes", outcomes)
        post("/auth/logout", token=after["access_token"])
        check(after, 401)
        print("PASS activation, preserved login, neutral replay, reset, new session and logout")
        password = next(line.split("=", 1)[1] for line in (HOME / "setup.env").read_text().splitlines()
                        if line.startswith("BOOTSTRAP_ROOT_PASSWORD="))
        root = post("/auth/login", form={"username": "root", "password": password, "project_hash": meta["project"]})
        target = "/users/" + first["user"]["user_hash"]
        current = login(reset)
        check(current, 200)
        request(target + "/type", method="PATCH", token=root["access_token"], form={"user_type": "admin"})
        check(current, 401)
        request(target + "/type", method="PATCH", token=root["access_token"], form={"user_type": "consumer"})
        check(current, 401)
        current = login(reset)
        check(current, 200)
        request(target + "/status?is_active=false", method="PUT", token=root["access_token"])
        check(current, 401)
        post("/auth/logout", token=root["access_token"])
        print("PASS 2 processes denied the old role after role changes and the new login after deactivation")
        for server in servers:
            server.stdin.close()
            assert server.wait(timeout=10) == 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--peer"]:
        asyncio.run(peer())
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit("No arguments expected")
