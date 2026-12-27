import json
import warnings
from dataclasses import replace

import httpx
import pytest
from fastapi import Response
from fastapi.testclient import TestClient

from aegis_schemas import ContainmentMode, TrapHitEvent
from app.decoys import StaticDecoyHandler
from app.main import create_app
from conftest import TEST_SETTINGS
from trap_requests import TRAP_REQUESTS

HOP_BY_HOP = {
    "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
    "proxy-authorization", "x-hop",
}


@pytest.mark.parametrize(
    "method, target, body",
    [
        ("GET", "/", b""),
        ("GET", "/accounts/a%2Fb?q=a%20b+c&q=2&empty=", b""),
        ("POST", "/api/v1/transfers", b'{"to": "ACC-1000", "amount": 5}'),
        ("PUT", "/api/v1/profile?x=%E2%82%B9", "₹ name".encode()),
        ("DELETE", "/api/v1/cards/7", b""),
        ("OPTIONS", "/api/v1/cards", b""),
    ],
)
def test_normal_traffic_is_untouched(client, app, upstream, method, target, body):
    response = client.request(
        method,
        "/proxy" + target,
        content=body,
        headers={
            "Authorization": "Bearer real-user-token",
            "X-Request-Id": "42",
            "Connection": "keep-alive, X-Hop",
            "X-Hop": "1",
            "Keep-Alive": "timeout=5",
            "TE": "trailers",
            "Proxy-Authorization": "Basic x",
        },
    )

    assert response.status_code == 203
    assert response.json() == {"from": "target"}
    [seen] = upstream.received
    path, _, query = target.partition("?")
    assert (seen.method, seen.raw_path, seen.query, seen.body) == (
        method, path.encode(), query.encode(), body,
    )
    headers = dict(seen.headers)
    assert headers["host"] == "target.test"
    assert headers["authorization"] == "Bearer real-user-token"
    assert headers["x-request-id"] == "42"
    assert headers["user-agent"] == "testclient"
    assert not HOP_BY_HOP & headers.keys()
    assert list(app.state.recent_events) == []


@pytest.mark.parametrize("trap_type", TRAP_REQUESTS)
def test_each_trap_emits_valid_event(static_client, static_app, trap_type):
    static_client.request(**TRAP_REQUESTS[trap_type])

    [recorded] = static_app.state.recent_events
    event = TrapHitEvent.model_validate_json(recorded.model_dump_json())
    assert event.schema_version == "1"
    assert event.trap_type == trap_type
    assert event.token_id == f"trap_{trap_type}_01"
    assert event.action_taken == "MONITOR"
    assert 0 <= event.detection_latency_ms < 30
    assert 85 <= event.threat_score <= 100
    assert event.mitre_techniques
    assert event.attacker.user_agent == "testclient"


def test_event_describes_the_request(client, app):
    client.request(**TRAP_REQUESTS["api_key"])
    client.request(**TRAP_REQUESTS["canary_record"])

    api_key, canary = app.state.recent_events
    assert (api_key.request.method, api_key.request.path) == ("POST", "/api/payments")
    assert api_key.request.body_excerpt.replace(" ", "") == '{"amount":10}'
    assert (canary.request.path, canary.request.query) == (
        "/api/accounts", "id=ACC-7F3K-99421-QX",
    )


def test_path_traps_never_reach_upstream(client, upstream):
    export = client.request(**TRAP_REQUESTS["decoy_endpoint"])
    env_file = client.request(**TRAP_REQUESTS["breadcrumb_file"])
    assert export.status_code == env_file.status_code == 200
    assert export.json()["users"]
    assert "nvp_live_4f9c2b7e8a1d6035c2e9" in env_file.text
    assert upstream.received == []


def test_key_and_canary_are_forwarded(static_client, upstream):
    assert static_client.request(**TRAP_REQUESTS["api_key"]).status_code == 203
    assert static_client.request(**TRAP_REQUESTS["canary_record"]).status_code == 203
    assert len(upstream.received) == 2


def test_encoded_proxy_prefix_cannot_skip_detection(client, app, upstream):
    client.get("/%70roxy/api/v1/admin/export-users")
    assert len(app.state.recent_events) == 1
    assert upstream.received == []


def test_cookies_do_not_leak_between_clients(client, upstream):
    client.get("/proxy/login")
    client.cookies.clear()  # the next request comes from someone else
    client.get("/proxy/")
    assert "cookie" not in dict(upstream.received[-1].headers)


def test_duplicate_set_cookie_preserved(client):
    cookies = client.get("/proxy/login").headers.get_list("set-cookie")
    assert [cookie.split(";")[0] for cookie in cookies] == ["session=alice", "theme=dark"]


def test_gzip_response_intact(client):
    response = client.get("/proxy/gzip")
    assert response.headers["content-encoding"] == "gzip"
    assert response.content == b"hello" * 100


@pytest.mark.parametrize("body", [b"\xff\xfe\x00\x80", b"\xe2\x82" * 1024 * 1024])
def test_binary_and_large_body(client, app, upstream, body):
    assert client.post("/proxy/upload", content=body).status_code == 203
    assert upstream.received[0].body == body
    assert not app.state.recent_events


@pytest.mark.parametrize("filler", [b"%41", b"\xff", b"a+b ", b"a" * 64])
def test_large_hostile_body_stays_under_30ms(client, app, filler):
    body = (filler * (2 * 1024 * 1024 // len(filler) + 1))[: 2 * 1024 * 1024]
    client.post(
        "/proxy/upload", content=body, headers={"X-API-Key": "nvp_live_4f9c2b7e8a1d6035c2e9"}
    )
    [event] = app.state.recent_events
    assert event.detection_latency_ms < 30
    assert len(event.request.body_excerpt) <= 2048


def test_huge_query_stays_under_30ms(client, app):
    client.get(
        "/proxy/search?" + "a=%2F&" * 10_000,
        headers={"X-API-Key": "nvp_live_4f9c2b7e8a1d6035c2e9"},
    )
    [event] = app.state.recent_events
    assert event.detection_latency_ms < 30


def test_one_shared_client(upstream, monkeypatch):
    created = []

    class CountingClient(httpx.AsyncClient):
        def __init__(self, *args, **kwargs):
            created.append(self)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", CountingClient)
    app = create_app(TEST_SETTINGS, upstream_transport=httpx.ASGITransport(upstream.app))
    with TestClient(app) as client:
        client.get("/proxy/a")
        client.get("/proxy/b")
    assert len(upstream.received) == 2
    assert len(created) == 1
    assert created[0].is_closed


@pytest.mark.parametrize(
    "error, status", [(httpx.ConnectError("refused"), 502), (httpx.ReadTimeout("slow"), 504)]
)
def test_upstream_failure_still_records_the_hit(error, status):
    def fail(request):
        raise error

    app = create_app(
        TEST_SETTINGS,
        upstream_transport=httpx.MockTransport(fail),
        handler=StaticDecoyHandler(),
    )
    with TestClient(app) as client:
        assert client.request(**TRAP_REQUESTS["api_key"]).status_code == status
        assert len(app.state.recent_events) == 1


def test_custom_handler(upstream):
    class Blocker:
        def action_for(self, token, attacker):
            return ContainmentMode.HARD_BLOCK

        async def respond(self, token, event):
            return Response(status_code=403)

    app = create_app(
        TEST_SETTINGS,
        upstream_transport=httpx.ASGITransport(upstream.app),
        handler=Blocker(),
    )
    with TestClient(app) as client:
        assert client.request(**TRAP_REQUESTS["api_key"]).status_code == 403
        assert app.state.recent_events[0].action_taken == "HARD_BLOCK"
    assert upstream.received == []


def test_openapi_has_no_warnings():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        schema = create_app(TEST_SETTINGS).openapi()
    assert "/proxy/{path}" not in schema["paths"]
    assert "/api/containment" in schema["paths"]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize(
    "location, expected",
    [
        ("/login?next=%2Fa%20b&x=1#top", "/proxy/login?next=%2Fa%20b&x=1#top"),
        ("http://target.test/a%2Fb?q=1", "/proxy/a%2Fb?q=1"),
        ("http://TARGET.test:80", "/proxy/"),
        ("http://target.test?q=1", "/proxy/?q=1"),
        ("//target.test/a", "/proxy/a"),
        ("http://target.test:81/a", "http://target.test:81/a"),
        ("https://target.test/a", "https://target.test/a"),
        ("http://target.test.evil.test/a", "http://target.test.evil.test/a"),
        ("//evil.test/a", "//evil.test/a"),
        ("next/page", "/proxy/next/page"),
        ("http://[bad", "http://[bad"),
    ],
)
def test_redirects_stay_behind_the_proxy(status, location, expected):
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            status, headers={"location": location}, stream=httpx.ByteStream(b"")
        )
    )
    with TestClient(create_app(TEST_SETTINGS, transport), follow_redirects=False) as client:
        response = client.get("/proxy/x")
    assert (response.status_code, response.headers["location"]) == (status, expected)


def test_location_of_a_created_resource_is_untouched():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            201, headers={"location": "/items/1"}, stream=httpx.ByteStream(b"")
        )
    )
    with TestClient(create_app(TEST_SETTINGS, transport)) as client:
        assert client.post("/proxy/items").headers["location"] == "/items/1"


def test_body_limit(upstream):
    app = create_app(
        replace(TEST_SETTINGS, max_proxy_body_bytes=100),
        upstream_transport=httpx.ASGITransport(upstream.app),
    )
    with TestClient(app) as client:
        assert client.post("/proxy/upload", content=b"x" * 100).status_code == 203
        assert client.post("/proxy/upload", content=b"x" * 101).status_code == 413
        chunked = client.post("/proxy/upload", content=iter([b"x" * 60, b"x" * 60]))
        assert chunked.status_code == 413
        assert len(upstream.received) == 1
        assert not app.state.recent_events

        # An oversized body must not hide a trap hit or lift containment.
        client.post(TRAP_REQUESTS["decoy_endpoint"]["url"], content=b"x" * 101)
        assert app.state.recent_events[0].action_taken == "TARPIT"
        assert client.post("/proxy/upload", content=b"x" * 101).status_code == 200
    assert len(upstream.received) == 1


def test_stored_request_is_masked_but_forwarded_intact(static_client, static_app, upstream):
    key = TRAP_REQUESTS["api_key"]["headers"]["X-API-Key"]
    body = json.dumps({"password": "hunter2", "api_token": key, "amount": 10}).encode()
    static_client.post("/proxy/login?pin=1234&page=2", content=body)

    [seen] = upstream.received
    assert (seen.body, seen.query) == (body, b"pin=1234&page=2")
    [event] = static_app.state.recent_events
    assert event.request.query == "pin=[REDACTED]&page=2"
    assert json.loads(event.request.body_excerpt) == {
        "password": "[REDACTED]", "api_token": key, "amount": 10,
    }


def test_transcript_is_masked(client):
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    client.post("/proxy/login", data={"user": "eve", "password": "hunter2"})
    [transcript] = client.get("/api/tarpit/transcripts").json()
    assert transcript["turns"][-2]["content"].endswith("user=eve&password=[REDACTED]")


@pytest.mark.parametrize(
    "location, expected",
    [
        ("../login", "/proxy/a/login"),
        ("../../../../login?next=%2Fa#top", "/proxy/login?next=%2Fa#top"),
        ("next%2Fpage", "/proxy/a/b/next%2Fpage"),
        ("?page=2", "/proxy/a/b/c?page=2"),
        ("../..//evil.test/x", "/proxy/evil.test/x"),
        ("", ""),
    ],
)
def test_relative_redirects_resolve_against_the_upstream_url(location, expected):
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            302, headers={"location": location}, stream=httpx.ByteStream(b"")
        )
    )
    with TestClient(create_app(TEST_SETTINGS, transport), follow_redirects=False) as client:
        assert client.get("/proxy/a/b/c?q=1").headers["location"] == expected
