"""Exercise first-party OAuth and MCP without following the external redirect."""

import base64
import hashlib
import re
import secrets
from urllib.parse import parse_qs, urlsplit

from src.mcp_auth.config import INTERNAL_RESOURCE

CALLBACK = "https://claude.ai/api/mcp/auth_callback"


def _ticket(reply):
    reply.raise_for_status()
    return re.search(r'name="ticket"[^>]* value="([^"]+)"', reply.text)[1]


async def _mcp(client, token, name=None, *, arguments=None):
    method = "tools/call" if name else "tools/list"
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json, text/event-stream",
        "Mcp-Method": method,
        "MCP-Protocol-Version": "2026-07-28",
    }
    params = {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "e2e", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    }
    if name:
        params.update(name=name, arguments=arguments or {})
        headers["Mcp-Name"] = name
    return await client.post(
        "/mcp", headers=headers, json={"jsonrpc": "2.0", "method": method, "id": 1, "params": params}
    )


async def exercise_mcp(dashboard, browser, connector, credentials, project, project_name):
    issuer_url = str(dashboard.base_url).rstrip("/")
    resource_url = issuer_url + "/mcp"
    # A fresh issuer starts with its own resource off. Use the same HTTP API as
    # the dashboard, including a separate confidential client for Claude Web.
    (await dashboard.post("/auth/platform/login", data=credentials)).raise_for_status()
    overview = (await dashboard.get("/admin/mcp")).raise_for_status().json()
    resource = next(r for r in overview["resources"] if r["resource_id"] == INTERNAL_RESOURCE)
    assert resource["audience"] == resource_url
    access = await dashboard.put(
        "/admin/mcp/resources/" + INTERNAL_RESOURCE,
        json={
            "display_name": "api.auth",
            "project_hashes": None,
            "enabled": True,
            "revision": resource["revision"],
        },
    )
    access.raise_for_status()
    created = await dashboard.post(
        "/admin/mcp/clients",
        json={
            "display_name": "Claude web E2E",
            "enabled": True,
            "resource_ids": [INTERNAL_RESOURCE],
            "confidential": True,
            "redirect_uris": [CALLBACK],
        },
    )
    registration = created.raise_for_status().json()
    client_id = registration["id"]
    auth = (client_id, registration["secret"])
    settings = overview["internal"]
    assert client_id not in settings["client_ids"]
    settings["client_ids"].append(client_id)
    (await dashboard.put("/admin/mcp/internal/settings", json=settings)).raise_for_status()

    challenge = await connector.post("/mcp")
    assert challenge.status_code == 401
    metadata_url = issuer_url + "/.well-known/oauth-protected-resource/mcp"
    assert metadata_url in challenge.headers["www-authenticate"]
    resource = (await connector.get(metadata_url)).raise_for_status().json()
    assert resource["resource"] == resource_url and resource["authorization_servers"] == [issuer_url]
    issuer = (await connector.get("/.well-known/oauth-authorization-server")).raise_for_status().json()
    assert issuer["issuer"] == issuer_url and issuer["code_challenge_methods_supported"] == ["S256"]
    assert issuer["authorization_endpoint"] == issuer_url + "/oauth/authorize"
    assert issuer["token_endpoint"] == issuer_url + "/oauth/token"

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {
        "client_id": client_id,
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "scope": "auth.project.read auth.tools.read auth.tools.write offline_access",
        "state": secrets.token_urlsafe(16),
        "resource": resource_url,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    login = await browser.get("/oauth/authorize", params=params)
    choices = await browser.post("/oauth/login/projects", data={**credentials, "ticket": _ticket(login)})
    assert project in {p["id"] for p in choices.raise_for_status().json()["projects"]}
    (await browser.post("/auth/login", data={**credentials, "project_hash": project})).raise_for_status()
    consent = await browser.get("/oauth/authorize", params={**params, "login_project": project})
    assert 'name="allow_reads"' in consent.text and 'name="allow_changes"' not in consent.text
    accepted = await browser.post(
        "/oauth/consent", data={"ticket": _ticket(consent), "decision": "allow", "allow_reads": "yes"}
    )
    assert accepted.status_code == 302
    location = urlsplit(accepted.headers["location"])
    assert location._replace(query="").geturl() == CALLBACK
    query = parse_qs(location.query)
    assert query["state"] == [params["state"]] and query["iss"] == [issuer_url]

    exchange = {
        "grant_type": "authorization_code",
        "code": query["code"][0],
        "code_verifier": verifier,
        "resource": resource_url,
        "redirect_uri": CALLBACK,
    }
    pair = (await connector.post("/oauth/token", data=exchange, auth=auth)).raise_for_status().json()
    assert set(pair["scope"].split()) == {"auth.project.read", "auth.tools.read", "offline_access"}
    listing = (await _mcp(connector, pair["access_token"])).raise_for_status().json()["result"]
    names = {tool["name"] for tool in listing["tools"]}
    assert "projects__list_projects" in names and "projects__update_project_details" not in names
    # A shared disposable database can have more than one page of projects
    # created in the same second. Ask for the one this grant was issued for.
    result = await _mcp(connector, pair["access_token"], "projects__list_projects",
                        arguments={"query": {"search": project_name}})
    assert not result.raise_for_status().json()["result"].get("isError") and project in result.text
    refresh = {"grant_type": "refresh_token", "refresh_token": pair["refresh_token"], "resource": resource_url}
    new = (await connector.post("/oauth/token", auth=auth, data=refresh)).raise_for_status().json()
    assert new["refresh_token"] != pair["refresh_token"]
    current = await _mcp(connector, new["access_token"], "get_current_project")
    assert current.json()["result"]["structuredContent"]["project_hash"] == project
    (
        await connector.post("/oauth/revoke", auth=auth, data={"token": new["refresh_token"]})
    ).raise_for_status()
    assert (await _mcp(connector, new["access_token"])).status_code == 401
