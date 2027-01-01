"""Start the real HTTPS application in the isolated Compose runner."""

import os
import ssl
import threading
import time
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

import httpx
import pymysql
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.e2e.journeys import ORIGIN, create_project, register


def _local_certificate(directory):
    """Secure cookies need HTTPS. Trust only this run's loopback certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    pem = directory / "server.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = directory / "key.pem"
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    return pem, private


@pytest.fixture(scope="session")
def https_api(tmp_path_factory):
    from scripts.bootstrap_root_user import bootstrap_root_user
    from src.Util.db_config import CONNECTION_CONFIG, REDIS_CONFIG, redis_client

    if not (
        os.getenv("E2E_REQUIRE_REAL_INFRA") == "true"
        and os.getenv("APP_ENV") == "test"
        and CONNECTION_CONFIG["host"] == "mysql-test"
        and REDIS_CONFIG["host"] == "redis-test"
        and os.getenv("EMAIL_PROVIDER") == "mailpit"
        and os.getenv("MAILPIT_SMTP_HOST") == "mailpit-test"
        and os.getenv("MAILPIT_API_BASE_URL") == "http://mailpit-test:8025"
        and os.getenv("PUBLIC_API_BASE_URL") == ORIGIN
    ):
        pytest.fail("Run application journeys with bash scripts/run-e2e.sh", pytrace=False)

    # Use the installation bootstrap for the first operator. Other accounts use HTTPS.
    with pymysql.connect(**CONNECTION_CONFIG) as connection:
        bootstrap_root_user(connection, password=os.environ["E2E_ROOT_PASSWORD"])
    # Each serial file has its own server. Don't inherit another file's sessions
    # or IP budgets on the disposable instance.
    redis_client.flushdb()
    pem, key = _local_certificate(tmp_path_factory.mktemp("https"))
    server = uvicorn.Server(uvicorn.Config(
        "src.main:app", host="127.0.0.1", port=9443, ssl_certfile=str(pem),
        ssl_keyfile=str(key), lifespan="on", access_log=False, log_config=None,
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not server.started:
            if not thread.is_alive() or time.monotonic() >= deadline:
                pytest.fail("Uvicorn did not complete application startup")
            time.sleep(0.05)
        yield {"base_url": ORIGIN, "verify": ssl.create_default_context(cafile=str(pem)),
               "trust_env": False, "timeout": 10}
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive(), "Uvicorn did not shut down"


@pytest.fixture
def browser(https_api):
    """Every call opens an independent cookie jar, including anonymous visitors."""
    with ExitStack() as stack:
        def create():
            return stack.enter_context(httpx.Client(**https_api))
        yield create


@pytest.fixture
def root(browser):
    client = browser()
    response = client.post("/auth/platform/login", data={
        "username": "root", "password": os.environ["E2E_ROOT_PASSWORD"],
    })
    assert response.raise_for_status().json()["user"]["user_type"] == "root"
    return client


@pytest.fixture
def project(root):
    return create_project(root)


@pytest.fixture
def member(browser, project):
    return register(browser(), project.group)
