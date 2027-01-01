"""Local administration only. No provider credentials, callbacks, sync or payments."""

from scripts.migrations import billing_provider_bootstrap
from tests.e2e.journeys import create_admin, create_project, register, unique


def test_billing_group_catalog_and_project_scope(root, project, member, browser):
    # The documented installation step seeds the local registry with all capabilities off.
    assert billing_provider_bootstrap.main(["--apply"]) == 0
    admin = create_admin(root, browser(), project).client
    other = create_project(root)
    endpoint = "/admin/billing"
    group_data = {"group_name": unique("billing")}
    assert member.client.post(endpoint, data=group_data).status_code == 403
    group = admin.post(endpoint, data=group_data).raise_for_status().json()["billing_group"]
    assert group["credential_status"] == "absent" and not group["provisioning_enabled"]
    path = endpoint + "/" + group["group_hash"]
    assert not admin.get(path + "/credentials").raise_for_status().json()["credentials"]["has_secret_key"]
    assert admin.put(path + "/capabilities", json={"checkout_enabled": True}).status_code == 400
    renamed = unique("subscriptions")
    admin.put(path, data={"group_name": renamed}).raise_for_status()
    groups = root.get(endpoint, params={"search": renamed}).raise_for_status().json()["billing_groups"]
    assert [item["group_hash"] for item in groups] == [group["group_hash"]]
    projects = path + "/projects"
    admin.post(projects, data={"project_hash": project.hash}).raise_for_status()
    assert admin.post(projects, data={"project_hash": other.hash}).status_code == 403
    item = admin.post(path + "/catalog", data={
        "item_type": "subscription_plan", "plan_code": unique("monthly"),
        "display_name": "Monthly", "recurring_interval": "month", "amount_cents": 1000,
    }).raise_for_status().json()["item"]
    assert item["provisioning_status"] == "pending" and not item["active"]
    details = root.get(path).raise_for_status().json()
    assert [row["item_hash"] for row in details["catalog"]] == [item["item_hash"]]
    assert [row["project_hash"] for row in details["projects"]] == [project.hash]
    catalog = path + "/catalog"
    item_path = catalog + "/" + item["item_hash"]
    root.put(item_path, data={"display_name": "Member plan"}).raise_for_status()
    entry, = admin.get(catalog).raise_for_status().json()["catalog"]
    assert entry["display_name"] == "Member plan" and not entry["active"]
    root.delete(item_path).raise_for_status()
    assert admin.get(catalog).raise_for_status().json()["catalog"] == []
    archived, = admin.get(catalog, params={"include_archived": True}).raise_for_status().json()["catalog"]
    assert archived["provisioning_status"] == "archived"
    root.post(projects, data={"project_hash": other.hash}).raise_for_status()
    assert admin.get(path).status_code == 403
    assert admin.get(endpoint + "/metrics").raise_for_status().json()["metrics"]["groups_total"] == 0
    root.delete(projects + "/" + other.hash).raise_for_status()
    remaining, = admin.get(projects).raise_for_status().json()["projects"]
    assert remaining["project_hash"] == project.hash
    assert admin.get(endpoint + "/metrics").raise_for_status().json()["metrics"]["groups_total"] == 1
    root.delete(path).raise_for_status()
    assert root.get(path).status_code == 404


def test_oauth_draft_binding_and_removal(root, browser, project, member):
    admin = create_admin(root, browser(), project).client
    endpoint = "/admin/oauth/connections"
    providers = root.get("/admin/oauth/providers").raise_for_status().json()["providers"]
    assert any(p["provider_type"] == "google" for p in providers)
    draft = {"provider_type": "google", "display_name": unique("sign_in"),
             "client_id": unique("local"), "owner_project_hash": project.hash}
    assert admin.post(endpoint, json=draft).status_code == 403
    connection = root.post(endpoint, json=draft).raise_for_status().json()["connection"]
    assert connection["status"] == "draft"
    path = endpoint + "/" + connection["connection_hash"]
    assert root.get(path + "/credentials").raise_for_status().json()["credentials"]["credential_status"] == "absent"
    assert root.post(path + "/activate").status_code == 400
    name = unique("sign_in")
    root.put(path, json={"display_name": name}).raise_for_status()
    stored, = admin.get(endpoint, params={"search": name}).raise_for_status().json()["connections"]
    assert stored["connection_hash"] == connection["connection_hash"]
    bindings = f"/admin/oauth/projects/{project.hash}/bindings"
    link = bindings + "/google"
    binding = admin.put(link, json={
        "connection_hash": connection["connection_hash"], "provisioning_mode": "auto_create",
        "default_user_group_hash": project.group,
    }).raise_for_status().json()["binding"]
    assert not binding["enabled"] and not binding["ready"]
    assert binding["project_hash"] == project.hash
    origin = {"kind": "return_origin", "url": "https://dashboard.example.test"}
    saved = admin.post(link + "/urls", json=origin).raise_for_status().json()["url"]
    binding, = root.get(bindings).raise_for_status().json()["bindings"]
    assert [u["url"] for u in binding["urls"]] == [origin["url"]]
    readiness = f"/admin/oauth/projects/{project.hash}/readiness"
    option, = admin.get(readiness).raise_for_status().json()["providers"]
    assert option["connection_key"] == "google" and not option["ready"]
    admin.delete(link + "/urls/" + saved["id"]).raise_for_status()
    linked, = root.get(path + "/bindings").raise_for_status().json()["bindings"]
    assert linked["urls"] == []
    user = member.client
    key = user.post("/users/api-keys", data={"project_hash": project.hash}).raise_for_status().json()["data"]
    options = browser().get("/auth/oauth/providers", headers={"X-API-Key": key["api_key"]}).raise_for_status()
    assert options.json()["providers"] == []
    assert user.get("/auth/oauth/links").raise_for_status().json()["links"] == []
    assert root.post(path + "/disable").raise_for_status().json()["connection"]["status"] == "disabled"
    assert root.delete(path).status_code == 409
    admin.delete(link).raise_for_status()
    assert root.delete(path).raise_for_status().json()["outcome"] == "deleted"
    assert root.get(path).status_code == 404


def test_template_edit_conflict_rollback_and_disable(root, member):
    templates = "/admin/email-templates"
    code = unique("account_notice")
    path = f"{templates}/{code}"
    draft = {"subject_template": "Account notice", "html_template": "<p>Account updated.</p>",
             "text_template": "Account updated."}
    create = {"template_code": code, "purpose": "security_notification", **draft}
    assert member.client.post(templates, json=create).status_code == 403
    preview = root.post(templates + "/preview-new", json=create).raise_for_status().json()
    assert preview["subject"] == draft["subject_template"]
    saved = root.post(templates, json=create).raise_for_status().json()
    assert saved["version"] == 1
    change = {**draft, "subject_template": "Updated notice", "expected_revision": saved["revision"]}
    updated = root.put(path, json=change).raise_for_status().json()
    assert updated["version"] == 2 and updated["revision"] > saved["revision"]
    assert root.put(path, json=change).status_code == 409
    preview = path + "/preview"
    assert root.post(preview).raise_for_status().json()["subject"] == change["subject_template"]
    root.post(path + "/rollback", json={"version": 1}).raise_for_status()
    assert root.post(preview).raise_for_status().json()["subject"] == draft["subject_template"]
    root.delete(path).raise_for_status()
    details = root.get(path).raise_for_status().json()
    assert not details["is_enabled"] and len(details["versions"]) == 2
    listing = root.get(templates).raise_for_status().json()["templates"]
    assert not next(t for t in listing if t["template_code"] == code)["is_enabled"]
    assert root.post(path + "/send-test").status_code == 400


def test_dashboard_counts_and_private_system_metrics(root, browser):
    endpoint = "/admin/dashboard/stats"
    before = root.get(endpoint).raise_for_status().json()["totals"]
    project = create_project(root)
    member = register(browser(), project.group).client
    after = root.get(endpoint).raise_for_status().json()["totals"]
    assert after["projects"] == before["projects"] + 1
    assert after["users"] == before["users"] + 1
    assert browser().get("/system/health").status_code == 401
    assert member.get("/system/health").raise_for_status().json()["status"] == "healthy"
    public_stats = member.get("/system/info").raise_for_status().json()["statistics"]
    assert "total_users" not in public_stats and "total_projects" not in public_stats
    for restricted in (endpoint, "/system/cache/stats", "/system/rate-limits"):
        assert member.get(restricted).status_code == 403
        assert root.get(restricted).status_code == 200
