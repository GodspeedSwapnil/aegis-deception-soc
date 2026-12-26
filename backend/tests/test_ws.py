import time

import pytest

from aegis_schemas import TrapHitEvent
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


def test_idle_disconnect_releases_subscription(client, app):
    with client.websocket_connect("/ws/events"):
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
