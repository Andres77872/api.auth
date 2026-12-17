"""users.last_login: the database write and the best-effort sign-in helper."""

import logging
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from src.Util.db import db_users
from src.Util.session_issue import record_sign_in
from tests.support import make_db_connection_mock


def test_update_last_login_calls_the_procedure_and_commits():
    connection = make_db_connection_mock()
    cursor = connection.cursor.return_value

    with patch.object(db_users, "get_connection", return_value=connection):
        db_users.update_last_login("usr-1")

    assert cursor.callproc.call_args_list == [call("sp_update_last_login", ["usr-1"])]
    connection.commit.assert_called_once_with()


def test_record_sign_in_uses_the_db_package_by_default():
    with patch("src.Util.db.update_last_login") as update:
        record_sign_in("usr-1")

    update.assert_called_once_with("usr-1")


def test_record_sign_in_uses_the_injected_data_layer():
    db = SimpleNamespace(update_last_login=Mock())

    with patch("src.Util.db.update_last_login") as default_update:
        record_sign_in("usr-1", db)

    db.update_last_login.assert_called_once_with("usr-1")
    default_update.assert_not_called()


def test_record_sign_in_never_raises_and_logs_the_failure(caplog):
    db = SimpleNamespace(update_last_login=Mock(side_effect=RuntimeError("database unavailable")))

    with caplog.at_level(logging.WARNING, logger="src.Util.session_issue"):
        record_sign_in("usr-1", db)

    assert "Could not record last_login" in caplog.text


def test_record_sign_in_skips_a_missing_user_id():
    db = SimpleNamespace(update_last_login=Mock())

    record_sign_in("", db)
    record_sign_in(None, db)

    db.update_last_login.assert_not_called()
