"""Synthetic catalog rows for render and worker tests."""

from src.Util.email.templates import TEMPLATES, allowed_variables


def catalog_row(code: str, **overrides):
    tpl = TEMPLATES[code]
    row = {
        "template_code": code,
        "purpose": tpl.purpose,
        "allowed_variables": sorted(allowed_variables(code)),
        "required_variables": list(tpl.required_variables),
        "is_builtin": True,
        "is_enabled": True,
        "revision": 3,
        "version": 7,
        "subject_template": tpl.subject_template,
        "html_template": tpl.html_template,
        "text_template": tpl.text_template,
        "is_active": 1,
    }
    row.update(overrides)
    return row


def exit_worker_at(boundary: str, message_id: str):
    """Child process only. Simulate losing a worker without running its cleanup."""
    import os

    from src.Util.db import db_email
    from src.Util.email.fake_provider import FakeEmailProvider
    from src.workers.email_worker import EmailWorker

    if (os.getenv("DB_HOST"), os.getenv("APP_ENV"), os.getenv("EMAIL_PROVIDER")) != ("mysql-test", "test", "fake"):
        raise RuntimeError("The interruption fixture requires the local Compose test database")

    class Transport(FakeEmailProvider):
        def send(self, request):
            if boundary == "authorized":
                os._exit(73)
            result = super().send(request)
            os.write(1, b"accepted-once\n")
            if boundary == "accepted":
                os._exit(73)
            return result

    worker = EmailWorker(worker_id="disposable", provider=Transport())
    job, = db_email.claim_email_messages(worker_id=worker.worker_id, provider="fake", limit=1, lease_seconds=60)
    if job["id"] != message_id:
        raise RuntimeError("Unexpected trial message")
    if boundary == "reserved":
        os._exit(73)
    if worker.process_message(job).status == "sent" and boundary == "committed":
        os._exit(73)
    raise RuntimeError("Worker did not reach requested boundary")
