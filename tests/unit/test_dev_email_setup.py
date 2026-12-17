from unittest.mock import MagicMock

import pytest

from scripts import create_database, dev_env_setup


@pytest.mark.parametrize("owners", [[], [{"id": "a"}, {"id": "b"}]])
def test_seed_refuses_ambiguous_owner(owners):
    cur = MagicMock()
    cur.fetchall.return_value = owners
    with pytest.raises(dev_env_setup.DevSetupError):
        dev_env_setup._seed_tenant(cur, "p", "hash", "demo", owner_id="a")
    assert cur.execute.call_count == 1


def test_seed_refuses_existing_project_of_another_owner():
    cur = MagicMock()
    cur.fetchall.side_effect = [[{"id": "real"}], [{"id": "p", "owner_id": "other", "project_hash": "hash"}]]
    with pytest.raises(dev_env_setup.DevSetupError, match="different owner"):
        dev_env_setup._seed_tenant(cur, "p", "hash", "demo", owner_id="real")
    assert all("INSERT" not in c.args[0] for c in cur.execute.call_args_list)


@pytest.mark.parametrize("profile,host,database", [
    ("production", "mysql", "magic_auth"), ("dev", "remote", "magic_auth"), ("dev", "mysql", "other"),
])
def test_fresh_bootstrap_refuses_wrong_target(monkeypatch, profile, host, database):
    monkeypatch.setenv("APP_ENV", profile)
    monkeypatch.setenv("DB_NAME", database)
    monkeypatch.setitem(create_database.DB_CONFIG, "host", host)
    con = MagicMock()
    with pytest.raises(RuntimeError, match="development"):
        create_database.require_empty_development_target(con)
    con.cursor.assert_not_called()


def test_private_mail_profile_is_stable_and_cannot_point_to_an_external_transport(tmp_path, monkeypatch):
    from scripts import dev_email_stack as stack

    monkeypatch.setattr(stack, "LOCAL", tmp_path / "email-local")
    home = stack.LOCAL / "trial"
    stack.prepare(home, 8093)
    original = {p.name: p.read_bytes() for p in home.iterdir()}
    assert all(p.stat().st_mode & 0o077 == 0 for p in home.iterdir())
    stack.prepare(home, 8093)
    assert {p.name: p.read_bytes() for p in home.iterdir()} == original
    with pytest.raises(SystemExit, match="Unexpected settings"):
        stack.prepare(home, 8091)
    path = home / "app.env"
    path.write_bytes(original["app.env"].replace(b"EMAIL_PROVIDER=mailpit", b"EMAIL_PROVIDER=resend"))
    with pytest.raises(SystemExit, match="Unexpected settings"):
        stack.prepare(home, 8093)
    path.write_bytes(original["app.env"] + b"EMAIL_PROVIDER=mailpit\n")
    with pytest.raises(SystemExit, match="Unexpected settings"):
        stack.prepare(home, 8093)


def test_browser_capture_profile_keeps_a_single_product_destination(tmp_path, monkeypatch):
    from scripts import dev_email_stack as stack

    monkeypatch.setattr(stack, "LOCAL", tmp_path / "email-local")
    home = stack.LOCAL / "integration"
    stack.prepare(home, stack.BROWSER_API_PORT)
    stack._check_profile(home, stack.BROWSER_API_PORT)
    path = home / "app.env"
    original = path.read_text()
    assert f"AUTH_EMAIL_PUBLIC_BASE_URL={stack.WORLDS_ORIGIN}\n" in original
    assert stack.DASHBOARD_ORIGIN in original and "EMAIL_DEV_LANDING=false" in original
    assert f"OAUTH_RECENT_REAUTH_SECONDS={stack.BROWSER_REAUTH_SECONDS}" in original
    assert "OAUTH_RECENT_REAUTH_SECONDS" not in stack._destinations(8093)
    assert "OAUTH_RECENT_REAUTH_SECONDS" not in stack._destinations(8091)
    for old, changed in [(stack.WORLDS_ORIGIN, stack.DASHBOARD_ORIGIN), (stack.DASHBOARD_ORIGIN, "*"),
                         ("EMAIL_DEV_LANDING=false", "EMAIL_DEV_LANDING=true")]:
        path.write_text(original.replace(old, changed))
        with pytest.raises(SystemExit, match="Unexpected settings"):
            stack.prepare(home, stack.BROWSER_API_PORT)


def test_private_mail_stack_does_not_replace_partial_or_linked_configuration(tmp_path, monkeypatch):
    from scripts import dev_email_stack as stack

    monkeypatch.setattr(stack, "LOCAL", tmp_path / "profiles")
    stack.LOCAL.mkdir()
    home = stack.LOCAL / "active"
    home.mkdir(mode=0o700)
    (home / "setup.env").write_text("partial")
    with pytest.raises(SystemExit, match="Incomplete"):
        stack.prepare(home, 8091)
    link = stack.LOCAL / "trial"
    link.symlink_to(home, target_is_directory=True)
    with pytest.raises(SystemExit, match="real directory"):
        stack.prepare(link, 8093)
    assert (home / "setup.env").read_text() == "partial"
