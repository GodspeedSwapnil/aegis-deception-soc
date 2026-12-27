import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from aegis_schemas import ContainmentPolicy
from app.containment import ContainmentEngine, PolicyStoreFull
from app.main import create_app
from conftest import TEST_SETTINGS

FP = "fp_0123456789abcdef"


def after(seconds):
    return datetime.now(timezone.utc) + timedelta(seconds=seconds)


def post(client, **changes):
    body = {"fingerprint_id": FP, "mode": "TARPIT", "reason": "suspicious"} | changes
    return client.post("/api/containment", json=body)


def test_set_and_list_newest_first(client):
    assert client.get("/api/containment").json() == []
    response = post(client, expires_at=after(60).isoformat())
    assert response.status_code == 200
    policy = ContainmentPolicy.model_validate(response.json())
    assert (policy.fingerprint_id, policy.mode, policy.set_by) == (FP, "TARPIT", "analyst")
    assert policy.reason == "suspicious"
    assert policy.id.startswith("pol_")

    post(client, fingerprint_id="fp_ffffffffffffffff", mode="HARD_BLOCK")
    post(client, mode="MONITOR")  # an update makes this fingerprint the newest again
    listed = client.get("/api/containment").json()
    assert [(p["fingerprint_id"], p["mode"]) for p in listed] == [
        (FP, "MONITOR"),
        ("fp_ffffffffffffffff", "HARD_BLOCK"),
    ]


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "BLOCK"},
        {"reason": "  "},
        {"fingerprint_id": "10.0.0.1"},
        {"set_by": "auto"},
        {"expires_at": "2020-01-01T00:00:00Z"},
        {"expires_at": "2999-01-01T00:00:00"},
        {"expires_at": "9999-12-31T23:59:59-10:00"},
    ],
)
def test_invalid_policy_is_rejected(client, changes):
    assert post(client, **changes).status_code == 422
    assert client.get("/api/containment").json() == []


def test_release(client):
    post(client)
    released = ContainmentPolicy.model_validate(client.delete(f"/api/containment/{FP}").json())
    assert (released.fingerprint_id, released.mode, released.set_by) == (FP, "MONITOR", "analyst")
    assert client.get("/api/containment").json() == []
    assert client.delete(f"/api/containment/{FP}").status_code == 404


def test_policy_expires():
    engine = ContainmentEngine()
    engine.set(FP, "HARD_BLOCK", "short", "analyst", expires_at=after(0.05))
    assert engine.active(FP).mode == "HARD_BLOCK"
    time.sleep(0.06)
    assert engine.active(FP) is None
    assert engine.list() == []


@pytest.mark.parametrize(
    "mode, expected", [("HARD_BLOCK", "HARD_BLOCK"), ("TARPIT", "TARPIT"), ("MONITOR", "TARPIT")]
)
def test_escalation_never_replaces_containment(mode, expected):
    engine = ContainmentEngine()
    before = engine.set(FP, mode, "analyst choice", "analyst")
    engine.escalate(FP, "trap hit")
    assert engine.active(FP).mode == expected
    assert (engine.active(FP) == before) is (mode != "MONITOR")


def test_full_store_evicts_weakest_first():
    evicted = []
    engine = ContainmentEngine(max_policies=3, on_evict=evicted.append)
    engine.set("blocked", "HARD_BLOCK", "x", "analyst")
    engine.escalate("auto", "x")
    engine.set("watched", "MONITOR", "x", "analyst")

    engine.escalate("new1", "x")
    engine.escalate("new2", "x")
    assert evicted == ["watched", "auto"]
    assert {policy.fingerprint_id for policy in engine.list()} == {"blocked", "new1", "new2"}


def test_analyst_containment_is_never_evicted():
    engine = ContainmentEngine(max_policies=2)
    engine.set("a", "HARD_BLOCK", "x", "analyst")
    engine.set("b", "TARPIT", "x", "analyst")
    with pytest.raises(PolicyStoreFull):
        engine.set("c", "HARD_BLOCK", "x", "analyst")
    engine.set("a", "TARPIT", "update still works", "analyst")
    engine.escalate("d", "a trap hit is always contained")
    engine.escalate("e", "x")
    assert {policy.fingerprint_id for policy in engine.list()} == {"a", "b", "e"}


def test_expired_policies_make_room():
    engine = ContainmentEngine(max_policies=1)
    engine.set("a", "HARD_BLOCK", "x", "analyst", expires_at=after(0.02))
    time.sleep(0.04)
    engine.set("b", "HARD_BLOCK", "x", "analyst")
    assert [policy.fingerprint_id for policy in engine.list()] == ["b"]


def test_full_store_is_409(upstream):
    with TestClient(create_app(replace(TEST_SETTINGS, max_policies=1))) as client:
        assert post(client).status_code == 200
        assert post(client, fingerprint_id="fp_ffffffffffffffff").status_code == 409


def test_analyst_cannot_take_over_the_overflow_slot():
    evicted = []
    engine = ContainmentEngine(max_policies=2, on_evict=evicted.append)
    engine.set("a", "HARD_BLOCK", "x", "analyst")
    engine.set("b", "HARD_BLOCK", "x", "analyst")
    engine.escalate("overflow", "x")

    for fingerprint_id in ("c", "overflow"):
        with pytest.raises(PolicyStoreFull):
            engine.set(fingerprint_id, "HARD_BLOCK", "x", "analyst")
    # A refused change must not free anyone, including the attacker it was about.
    assert {policy.fingerprint_id for policy in engine.list()} == {"a", "b", "overflow"}
    assert evicted == []

    engine.release("a")
    engine.set("c", "HARD_BLOCK", "x", "analyst")
    assert {policy.fingerprint_id for policy in engine.list()} == {"b", "c"}
    assert evicted == ["overflow"]
