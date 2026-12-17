"""Exercise the separate dev-email trial. Never accepts a target URL or real users."""

from __future__ import annotations

from html import unescape
import json
from pathlib import Path
import re
import secrets
import time

import requests


HOME = Path(__file__).resolve().parents[1] / ".dev/email-local/trial"
ORIGIN = "http://127.0.0.1:8093"
CAPTURE = "http://127.0.0.1:8026/api/v1"
SESSION = requests.Session()
SESSION.trust_env = False
SEEN = set()


def request(path, *, method="GET", token=None, key=None, body=None, form=None, expected=200, headers=None):
    params = dict(headers or {})
    if token:
        params["Authorization"] = "Bearer " + token
    if key:
        params["Idempotency-Key"] = key
    SESSION.cookies.clear()
    response = SESSION.request(method, ORIGIN+path, json=body, data=form, headers=params,
                               timeout=10, allow_redirects=False)
    if response.status_code != expected:
        try:
            code = response.json().get("error", {}).get("code")
        except (ValueError, AttributeError):
            code = "unknown"
        raise RuntimeError(f"{method} {path.split('?')[0].split('/users/')[0]} HTTP {response.status_code} {code}")
    return response


def capture(address, *, action=None, administrative=False):
    until = time.monotonic() + 15
    while time.monotonic() < until:
        listing = SESSION.get(CAPTURE+"/messages", timeout=5, allow_redirects=False).json()
        for row in listing["messages"]:
            if not any(item["Address"] == address for item in row["To"]) or row["ID"] in SEEN:
                continue
            message = SESSION.get(CAPTURE+"/message/"+row["ID"], timeout=5, allow_redirects=False).json()
            if action:
                pattern = re.escape(ORIGIN+action) + r"\?token=([\w-]+\.[\w-]+)"
                match = re.search(pattern, message["Text"])
                if not match:
                    continue
                credential = match[1]
                assert f'href="{match[0]}"' in unescape(message["HTML"])
                assert credential not in message["Subject"]
                if administrative:
                    assert all("An authorized administrator requested" in message[k] for k in ("HTML", "Text"))
                page = request(action+"?token="+credential)
                assert page.headers["Referrer-Policy"] == "no-referrer" and "no-store" in page.headers["Cache-Control"]
                assert credential not in page.text and "history.replaceState" in page.text
                SEEN.add(row["ID"])
                return credential
            if message["Subject"].startswith("[TEST]"):
                assert message["Text"] and message["HTML"]
                SEEN.add(row["ID"])
                return
        time.sleep(.35)
    raise RuntimeError("Expected capture did not arrive for "+str(action))


def main():
    if "AUTH_EMAIL_PUBLIC_BASE_URL="+ORIGIN not in (HOME/"app.env").read_text().splitlines():
        raise RuntimeError("Acceptance is restricted to the isolated trial")
    meta = json.loads((HOME/"instance.json").read_text())
    initial = next(line.split("=",1)[1] for line in (HOME/"setup.env").read_text().splitlines()
                   if line.startswith("BOOTSTRAP_ROOT_PASSWORD="))
    key = secrets.token_hex(6)
    user = "trial_"+key
    email = user+"@example.test"
    operator = "operator-"+key+"@example.test"
    old, changed, recovered, latest, admin_recovered = (secrets.token_urlsafe(24) for _ in range(5))
    activate, reset = "/auth/email/verify", "/auth/password/reset"

    def post(path, **kwargs):
        return request(path, method="POST", **kwargs).json()

    def login(identifier, password):
        return post("/auth/login", form={"username": identifier, "password": password, "project_hash": meta["project"]})

    def status(pair, expected):
        request("/auth/validate", token=pair["access_token"], expected=expected)

    def rejected(pair):
        status(pair, 401)
        request("/auth/refresh", method="POST", form={"refresh_token":pair["refresh_token"]}, expected=401)

    def redeem(path, proof, new_password=None):
        body = {"token": proof}
        if new_password:
            body["new_password"] = new_password
        identifier = secrets.token_hex(16)
        first = request(path, method="POST", key=identifier, body=body, expected=202)
        again = request(path, method="POST", key=identifier, body=body, expected=202)
        assert first.content == again.content and not first.cookies and not again.cookies

    request("/system/ping")
    for path in ("/documentation", "/documentation?format=md", "/documentation/_search.json"):
        assert "findings_" not in request(path).text
    for suffix in ("", "?format=md"):
        request("/documentation/findings_161226/plan/README.md"+suffix, expected=404)
    print("PASS public documentation and private reports", flush=True)
    root = login("root", initial)
    status(root, 200)
    registered = post("/auth/register", form={"username":user, "password":old, "user_group_hash":meta["group"]})
    status(registered, 200)
    token = registered["access_token"]
    post("/users/me/emails", token=token, body={"email":email}, key="add-"+key, expected=202)
    start = time.monotonic()
    first_proof = capture(email, action=activate)
    status(registered, 200)
    channel, = request("/users/me/emails", token=token).json()["emails"]
    assert channel["status"] == "pending"
    post("/users/me/emails", token=token, body={"email":email}, key="add-"+key, expected=202)
    print("PASS registration, recent sign-in, pending address, action contexts and GET without consumption", flush=True)

    post("/users/me/emails", token=root["access_token"], body={"email":operator}, expected=202)
    root_proof = capture(operator, action=activate)
    redeem(activate, root_proof)
    rejected(root)
    root = login("root", initial)
    root_token = root["access_token"]
    code = "/admin/email-templates/email_activation"
    draft = dict(subject_template="Link $activation_link", html_template="<p>Notice</p>", text_template="Notice")
    post(code+"/preview", token=root_token, body=draft, expected=400)
    request(code, method="PUT", token=root_token, body=draft, expected=400)
    post(code+"/send-test", token=root_token, body=draft, expected=400)
    post(code+"/send-test", token=root_token)
    capture(operator)
    print("PASS root activation, old tokens rejected, invalid draft refused and direct test captured", flush=True)

    # Wait for the actual SQL cooldown. The clock starts before delivery.
    while time.monotonic()-start < 62:
        time.sleep(1)
    post("/users/me/emails/"+channel["id"]+"/resend", token=token, key="resend-"+key, expected=202)
    proof = capture(email, action=activate)
    assert proof != first_proof
    redeem(activate, first_proof)
    status(registered, 200)
    redeem(activate, proof)
    rejected(registered)
    current = login(email, old)
    other = login(user, old)
    post("/auth/password/change", token=current["access_token"],
         body={"current_password":old, "new_password":changed})
    status(current, 200)
    rejected(other)
    print("PASS resend, supersession, activation, email login and authenticated password change", flush=True)

    for index, (identifier, password) in enumerate(((email, recovered),(user, latest))):
        before = current
        forgot = dict(email_or_username=identifier)
        response = post("/auth/password/forgot", body=forgot, key=f"forgot-{index}-{key}", expected=202)
        if not index:
            unknown = post("/auth/password/forgot", body=dict(email_or_username="missing-"+email),
                           key="unknown-"+key, expected=202)
            assert response == unknown
        proof = capture(email, action=reset)
        redeem(reset, proof, password)
        rejected(before)
        current = login(email, password)
        status(current, 200)
    print("PASS both recovery identifiers, neutral response and reset revocation", flush=True)
    reply = post("/users/"+registered["user"]["user_hash"]+"/reset-password", token=root_token)
    assert reply["reset_data"]["has_delivery_target"] and "token" not in str(reply)
    proof = capture(email, action=reset, administrative=True)
    redeem(reset, proof, admin_recovered)
    rejected(current)
    final = login(user, admin_recovered)
    status(final, 200)
    print("PASS operator reset, fresh credentials and no session on public redemption", flush=True)


if __name__ == "__main__":
    main()
