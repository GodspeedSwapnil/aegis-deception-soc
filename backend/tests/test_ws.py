import asyncio
import time
from types import SimpleNamespace

import pytest
from fastapi import WebSocketDisconnect

from aegis_schemas import ContainmentPolicy, TarpitTranscript, TrapHitEvent
from app.bus import CONTAINMENT, EventBus
from app.ws import live_containment
from fake_redis import FakeRedis
from trap_requests import TRAP_REQUESTS


@pytest.mark.parametrize("path", ["/ws/events", "/ws/alerts"])
def test_only_trap_hits_are_streamed(client, path):
    with client.websocket_connect(path) as socket:
        client.get("/proxy/normal")
        client.request(**TRAP_REQUESTS["canary_record"])
        event = TrapHitEvent.model_validate_json(socket.receive_text())
    assert event.trap_type == "canary_record"
    assert client.get("/api/events").json() == [event.model_dump(mode="json")]


def test_every_trap_type_reaches_every_socket(client):
    with client.websocket_connect("/ws/events") as one, client.websocket_connect("/ws/events") as two:
        for request in TRAP_REQUESTS.values():
            client.request(**request)
        for socket in (one, two):
            assert [socket.receive_json()["trap_type"] for _ in TRAP_REQUESTS] == [*TRAP_REQUESTS]


@pytest.mark.parametrize("path", ["/ws/events", "/ws/tarpit", "/ws/containment"])
def test_idle_disconnect_releases_subscription(client, app, path):
    with client.websocket_connect(path):
        assert app.state.bus.subscriber_count == 1
    deadline = time.monotonic() + 2
    while app.state.bus.subscriber_count and time.monotonic() < deadline:
        time.sleep(0.01)
    assert app.state.bus.subscriber_count == 0


def test_history_is_newest_first(client):
    assert client.get("/api/events").json() == []
    for request in TRAP_REQUESTS.values():
        client.request(**request)
    events = client.get("/api/events").json()
    assert [event["trap_type"] for event in events] == [*TRAP_REQUESTS][::-1]


@pytest.mark.parametrize(
    "origin, allowed", [("http://localhost:3000", True), ("http://evil.test", False)]
)
def test_cors(client, origin, allowed):
    response = client.options(
        "/api/traps",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert (response.headers.get("access-control-allow-origin") == origin) is allowed


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
def test_cors_allows_every_api_method(client, method):
    response = client.options(
        "/api/containment",
        headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": method},
    )
    assert response.status_code == 200
    assert method in response.headers["access-control-allow-methods"]


def test_containment_socket_gets_the_auto_policy_on_the_first_hit(client):
    with client.websocket_connect("/ws/containment") as socket:
        client.request(**TRAP_REQUESTS["decoy_endpoint"])
        policy = ContainmentPolicy.model_validate_json(socket.receive_text())
    assert (policy.mode, policy.set_by) == ("TARPIT", "auto")
    assert client.get("/api/containment").json() == [policy.model_dump(mode="json")]
    assert client.get("/api/events").json()[0]["attacker"]["fingerprint_id"] == policy.fingerprint_id


def test_containment_socket_gets_analyst_changes(client):
    fingerprint_id = "fp_0123456789abcdef"
    with client.websocket_connect("/ws/containment") as socket:
        client.post(
            "/api/containment",
            json={"fingerprint_id": fingerprint_id, "mode": "HARD_BLOCK", "reason": "test"},
        )
        client.delete(f"/api/containment/{fingerprint_id}")
        modes = [ContainmentPolicy.model_validate_json(socket.receive_text()).mode for _ in "12"]
    assert modes == ["HARD_BLOCK", "MONITOR"]


def test_tarpit_socket_gets_each_turn_and_the_close(client):
    with client.websocket_connect("/ws/tarpit") as socket:
        client.request(**TRAP_REQUESTS["breadcrumb_file"])
        attacker_turn, full = (
            TarpitTranscript.model_validate_json(socket.receive_text()) for _ in "12"
        )
        client.delete(f"/api/containment/{full.fingerprint_id}")
        closed = TarpitTranscript.model_validate_json(socket.receive_text())
    assert [turn.role for turn in attacker_turn.turns] == ["attacker"]
    assert [turn.role for turn in full.turns] == ["attacker", "tarpit"]
    assert full.ended_at is None
    assert closed.id == full.id
    assert closed.ended_at is not None


@pytest.mark.anyio
@pytest.mark.parametrize("error", [OSError("gone"), WebSocketDisconnect(1006)])
async def test_failed_send_releases_the_subscription(error):
    bus = EventBus(FakeRedis())  # not started: memory mode

    class DeadSocket:
        app = SimpleNamespace(state=SimpleNamespace(bus=bus))
        accepted = asyncio.Event()

        async def accept(self):
            self.accepted.set()

        async def send_text(self, text):
            raise error

        async def receive(self):
            await asyncio.Event().wait()  # the disconnect never arrives

    socket = DeadSocket()
    feed = asyncio.create_task(live_containment(socket))
    await socket.accepted.wait()
    assert bus.subscriber_count == 1
    await bus.publish(CONTAINMENT, ContainmentPolicy(
        id="pol_1", fingerprint_id="fp_1", mode="MONITOR", reason="test", set_by="auto",
        created_at="2027-01-14T10:00:00Z", expires_at=None,
    ))
    await asyncio.wait_for(feed, 1)
    assert bus.subscriber_count == 0


def test_cors_allows_the_headers_browsers_send(client):
    headers = "content-type,authorization,x-api-key,x-requested-with,x-session-id"
    response = client.options(
        "/api/containment",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": headers,
        },
    )
    assert response.status_code == 200
