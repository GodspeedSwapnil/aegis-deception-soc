from urllib.parse import quote

import pytest

from aegis_schemas import HoneyToken, TrapType
from app.traps import MintTrap, Probe, TrapRegistry, normalize_path

DECOY = "/api/v1/admin/export-users"
FILE = "/backup/.env.production.bak"
KEY = "nvp_live_4f9c2b7e8a1d6035c2e9"
CANARY = "ACC-7F3K-99421-QX"


def probe(path="/", query="", headers=(), body=b""):
    return Probe(path=path, query=query, header_values=tuple(headers), body=body)


@pytest.fixture
def registry():
    return TrapRegistry()


def test_seeds_one_active_trap_per_type(registry):
    traps = registry.list()
    assert {t.type: t.value for t in traps} == {
        TrapType.API_KEY: KEY,
        TrapType.DECOY_ENDPOINT: DECOY,
        TrapType.CANARY_RECORD: CANARY,
        TrapType.BREADCRUMB_FILE: FILE,
    }
    assert len(traps) == 4 and all(t.active for t in traps)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("/a/b/", "/a/b"),
        ("//a///b", "/a/b"),
        ("/x/%2e%2e/a", "/a"),
        ("/x/%252e%252e/a", "/a"),
        ("\\x\\..\\a", "/a"),
        ("/../../a", "/a"),
        ("../../a", "/a"),
        ("/A/b", "/a/b"),
        ("", "/"),
    ],
)
def test_normalize_path(raw, expected):
    assert normalize_path(raw) == expected


@pytest.mark.parametrize(
    "request_probe, trap_type",
    [
        (probe(DECOY), TrapType.DECOY_ENDPOINT),
        (probe(DECOY + "/"), TrapType.DECOY_ENDPOINT),
        (probe(DECOY + "/42"), TrapType.DECOY_ENDPOINT),
        (probe("/x/%2e%2e" + DECOY), TrapType.DECOY_ENDPOINT),
        (probe("/api//v1/admin/export-users"), TrapType.DECOY_ENDPOINT),
        (probe(FILE), TrapType.BREADCRUMB_FILE),
        (probe("/static/..%5cbackup%5c.env.production.bak"), TrapType.BREADCRUMB_FILE),
        (probe("/download", "file=../.." + FILE), TrapType.BREADCRUMB_FILE),
        (probe("/download", "file=" + quote("../.." + FILE, safe="")), TrapType.BREADCRUMB_FILE),
        (probe(headers=[KEY]), TrapType.API_KEY),
        (probe(headers=[f"Bearer {KEY}"]), TrapType.API_KEY),
        (probe(query=f"api_key={KEY}"), TrapType.API_KEY),
        (probe(body=f'{{"key": "{KEY}"}}'.encode()), TrapType.API_KEY),
        (probe(f"/accounts/{CANARY}"), TrapType.CANARY_RECORD),
        (probe(query=f"id={CANARY.replace('-', '%2D')}"), TrapType.CANARY_RECORD),
        (probe(body=f"id={CANARY.replace('-', '%2D')}".encode()), TrapType.CANARY_RECORD),
        (probe(body=b"\xff\xfe" + CANARY.encode()), TrapType.CANARY_RECORD),
    ],
)
def test_match(registry, request_probe, trap_type):
    assert registry.match(request_probe).type == trap_type


@pytest.mark.parametrize(
    "request_probe",
    [
        probe(),
        probe(DECOY + "-help"),
        probe("/api/v1/admin"),
        probe("/backup"),
        probe("/download", "file=statement.pdf"),
        probe(headers=[KEY[:-1]]),
        probe(query="id=ACC-1000-20000-AB"),
        probe(body=b"\xff\x00\xfe"),
    ],
)
def test_near_misses_do_not_match(registry, request_probe):
    assert registry.match(request_probe) is None


def test_endpoint_outranks_key(registry):
    assert registry.match(probe(DECOY, headers=[KEY])).type == TrapType.DECOY_ENDPOINT


def test_deactivated_trap_does_not_match(registry):
    token = registry.match(probe(headers=[KEY]))
    assert registry.deactivate(token.id).active is False
    assert registry.match(probe(headers=[KEY])) is None


@pytest.mark.parametrize("trap_type", list(TrapType))
def test_minted_trap_without_value_matches(registry, trap_type):
    token = registry.mint(MintTrap(type=trap_type, label="new", placement="wiki"))
    path = token.value if token.value.startswith("/") else "/"
    assert registry.match(probe(path, headers=[token.value])).id == token.id


def test_crud(client):
    assert len(client.get("/api/traps").json()) == 4

    body = {"type": "api_key", "label": "CI key", "placement": "repo", "value": "ci_live_0123456789"}
    created = client.post("/api/traps", json=body)
    assert created.status_code == 201
    token = HoneyToken.model_validate_json(created.text)
    assert token.active and token.value == body["value"]
    assert client.post("/api/traps", json=body).status_code == 409

    deleted = client.delete(f"/api/traps/{token.id}")
    assert deleted.status_code == 200
    assert HoneyToken.model_validate_json(deleted.text).active is False
    listed = {t["id"]: t["active"] for t in client.get("/api/traps").json()}
    assert listed[token.id] is False
    assert client.post("/api/traps", json=body).status_code == 201  # value is free again


def test_duplicate_path_is_compared_normalized(client):
    body = {"type": "decoy_endpoint", "label": "x", "placement": "x", "value": DECOY.upper() + "/"}
    assert client.post("/api/traps", json=body).status_code == 409


def test_delete_unknown_is_404(client):
    assert client.delete("/api/traps/nope").status_code == 404


@pytest.mark.parametrize(
    "override",
    [
        {"type": "decoy_endpoint", "value": "/"},
        {"type": "decoy_endpoint", "value": "/a/.."},
        {"type": "breadcrumb_file", "value": "no-slash.env"},
        {"value": "ab"},
        {"value": " " * 20},
        {"type": "unknown"},
        {"extra": 1},
    ],
)
def test_unsafe_mint_is_422(client, override):
    body = {"type": "api_key", "label": "x", "placement": "x", **override}
    assert client.post("/api/traps", json=body).status_code == 422
