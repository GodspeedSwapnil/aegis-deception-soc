"""The bait must match the backend, and customers must never meet it."""

import importlib
import sys
from pathlib import Path
from types import ModuleType

import pytest

from app.auth import SESSION_COOKIE
from app.db import ACCOUNTS, CANARY_ACCOUNT_ID, USERS

BACKEND_APP = Path(__file__).resolve().parents[2] / "backend" / "app"


@pytest.fixture(scope="module")
def backend():
    """Import backend modules under another name, because both packages are called `app`."""
    package = ModuleType("aegis_backend")
    package.__path__ = [str(BACKEND_APP)]
    sys.modules["aegis_backend"] = package
    yield lambda name: importlib.import_module(f"aegis_backend.{name}")
    for name in [name for name in sys.modules if name.split(".")[0] == "aegis_backend"]:
        del sys.modules[name]


def seed(backend, trap_type):
    return next(value for kind, value, _, _ in backend("traps").SEEDS if kind == trap_type)


def test_values_match_the_backend(client, backend):
    assert CANARY_ACCOUNT_ID == seed(backend, "canary_record")
    assert SESSION_COOKIE == backend("fingerprint").SESSION_COOKIE
    for fake in backend("decoys").FAKE_ACCOUNTS:
        real = client.get(f"/api/accounts/{fake['account_id']}").json()
        assert {key: real[key] for key in fake} == fake


def test_robots_txt_lists_the_decoys(client, backend):
    response = client.get("/robots.txt")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    lines = response.text.splitlines()
    for trap_type in ("decoy_endpoint", "breadcrumb_file"):
        path = seed(backend, trap_type)
        assert f"Disallow: {path}" in lines
        assert client.get(path).status_code == 404  # the proxy answers it, not this app


def test_api_schema_is_not_published(client):
    assert client.get("/openapi.json").status_code == 404


def test_canary_is_found_only_by_asking_for_dormant_accounts(client):
    listing = client.get("/api/accounts")
    assert "dormant" in listing.json()["filters"]["status"]  # the hint
    accounts = client.get("/api/accounts?status=dormant").json()["accounts"]
    assert [account["account_id"] for account in accounts] == [CANARY_ACCOUNT_ID]
    assert client.get(f"/api/transactions?account_id={CANARY_ACCOUNT_ID}").json()["total"] == 2


def test_canary_has_no_owner():
    assert [user_id for account_id, user_id, *_ in ACCOUNTS if account_id == CANARY_ACCOUNT_ID] == [None]


def test_anonymous_browsing_never_shows_the_canary(client):
    accounts = client.get("/api/accounts").json()["accounts"]
    pages = ["/", "/robots.txt", "/health", "/api/accounts", "/api/transactions?limit=200"]
    pages += [f"/api/accounts/{account['account_id']}" for account in accounts]
    assert not any(CANARY_ACCOUNT_ID in client.get(page).text for page in pages)


@pytest.mark.parametrize("username", [user[1] for user in USERS])
def test_customers_never_see_the_canary(login, username):
    client = login(username)
    own = client.get("/api/accounts").json()["accounts"]
    assert own
    pages = ["/api/auth/me", "/api/accounts", "/api/accounts?status=dormant", "/api/transactions"]
    pages += [f"/api/accounts/{account['account_id']}" for account in own]
    assert not any(CANARY_ACCOUNT_ID in client.get(page).text for page in pages)
