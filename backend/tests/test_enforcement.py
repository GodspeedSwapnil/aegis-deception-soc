"""Containment as an attacker meets it: through the proxy, with the default handler."""

import asyncio
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from app.bus import CONTAINMENT, TRAP_HITS
from app.main import create_app
from conftest import TEST_SETTINGS
from trap_requests import TRAP_REQUESTS

NORMAL = "/proxy/api/accounts"


def own_fingerprint(client):
    """Fingerprint of this test client, read without leaving containment behind."""
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    fingerprint_id = client.get("/api/events").json()[0]["attacker"]["fingerprint_id"]
    client.delete(f"/api/containment/{fingerprint_id}")
    return fingerprint_id


def contain(client, fingerprint_id, mode, **extra):
    body = {"fingerprint_id": fingerprint_id, "mode": mode, "reason": "test"} | extra
    response = client.post("/api/containment", json=body)
    assert response.status_code == 200
    return response.json()


@pytest.mark.parametrize("trap_type", TRAP_REQUESTS)
def test_first_hit_is_tarpitted_and_cannot_be_bypassed(client, app, upstream, trap_type):
    client.request(**TRAP_REQUESTS[trap_type])
    [event] = app.state.recent_events
    assert event.action_taken == "TARPIT"
    assert 0 <= event.detection_latency_ms < 30

    assert client.get(NORMAL).status_code == 200
    assert client.post("/proxy/api/payments", json={"amount": 1}).status_code == 200
    assert upstream.received == []
    assert len(app.state.recent_events) == 1  # normal requests raise no alert


def test_hard_block(client, app, upstream):
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    fingerprint_id = app.state.recent_events[0].attacker.fingerprint_id
    contain(client, fingerprint_id, "HARD_BLOCK")

    blocked = client.get(NORMAL)
    assert (blocked.status_code, blocked.json()) == (403, {"detail": "Forbidden"})
    assert len(app.state.recent_events) == 1
    assert client.request(**TRAP_REQUESTS["api_key"]).status_code == 403
    assert app.state.recent_events[-1].action_taken == "HARD_BLOCK"
    assert client.get("/api/containment").json()[0]["mode"] == "HARD_BLOCK"
    assert upstream.received == []


@pytest.mark.parametrize("leave", ["DELETE", "MONITOR", "HARD_BLOCK"])
def test_leaving_tarpit_closes_the_transcript(client, app, leave):
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    fingerprint_id = app.state.recent_events[0].attacker.fingerprint_id
    if leave == "DELETE":
        client.delete(f"/api/containment/{fingerprint_id}")
    else:
        contain(client, fingerprint_id, leave)
    [transcript] = client.get("/api/tarpit/transcripts").json()
    assert transcript["ended_at"] is not None


@pytest.mark.parametrize("release", ["DELETE", "MONITOR"])
def test_released_client_reaches_the_target_until_the_next_hit(client, app, upstream, release):
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    fingerprint_id = app.state.recent_events[0].attacker.fingerprint_id
    if release == "DELETE":
        client.delete(f"/api/containment/{fingerprint_id}")
    else:
        contain(client, fingerprint_id, "MONITOR")

    assert client.get(NORMAL).status_code == client.get(NORMAL).status_code == 203
    assert len(upstream.received) == 2

    client.request(**TRAP_REQUESTS["canary_record"])
    client.get(NORMAL)
    assert len(upstream.received) == 2
    new, old = client.get("/api/tarpit/transcripts").json()
    assert old["ended_at"] and not new["ended_at"]
    assert new["event_id"] == app.state.recent_events[-1].id


def test_expired_policy_returns_to_monitor(client, app, upstream):
    fingerprint_id = own_fingerprint(client)
    expires_at = time.time() + 0.5
    contain(
        client, fingerprint_id, "TARPIT",
        expires_at=time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(expires_at))
        + f"{expires_at % 1:.6f}"[1:] + "Z",
    )
    client.get(NORMAL)
    assert upstream.received == []
    time.sleep(0.6)
    assert client.get(NORMAL).status_code == 203
    assert client.get("/api/tarpit/transcripts").json()[0]["ended_at"] is not None


def test_manual_tarpit_links_the_latest_event(client, app):
    fingerprint_id = own_fingerprint(client)
    client.request(**TRAP_REQUESTS["api_key"])
    client.get(TRAP_REQUESTS["decoy_endpoint"]["url"], headers={"User-Agent": "someone else"})
    client.delete(f"/api/containment/{fingerprint_id}")
    contain(client, fingerprint_id, "TARPIT")
    client.get(NORMAL)
    transcript = client.get(f"/api/tarpit/transcripts/{fingerprint_id}").json()
    assert transcript["event_id"] == app.state.recent_events[1].id


def test_manual_tarpit_without_an_event_links_the_policy(client, app):
    fingerprint_id = own_fingerprint(client)
    app.state.recent_events.clear()
    policy = contain(client, fingerprint_id, "TARPIT")
    client.get(NORMAL)
    transcript = client.get(f"/api/tarpit/transcripts/{fingerprint_id}").json()
    assert transcript["event_id"] == policy["id"]


def test_repeating_tarpit_keeps_the_open_transcript(client, app):
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    contain(client, app.state.recent_events[0].attacker.fingerprint_id, "TARPIT")
    client.get(NORMAL)
    [transcript] = client.get("/api/tarpit/transcripts").json()
    assert len(transcript["turns"]) == 4
    assert transcript["ended_at"] is None


def test_other_clients_are_unaffected(client, app, upstream):
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    assert client.get(NORMAL, headers={"User-Agent": "real customer"}).status_code == 203
    assert len(upstream.received) == len(app.state.recent_events) == 1


def make_app(upstream, **changes):
    return create_app(
        replace(TEST_SETTINGS, **changes), upstream_transport=httpx.ASGITransport(upstream.app)
    )


def test_below_threshold_stays_in_monitor(upstream):
    app = make_app(upstream, auto_tarpit_threshold=96)
    with TestClient(app) as client:
        assert client.request(**TRAP_REQUESTS["api_key"]).status_code == 203
        assert client.get("/api/containment").json() == []
        assert app.state.recent_events[0].action_taken == "MONITOR"
        client.request(**TRAP_REQUESTS["canary_record"])  # scores 98
        assert app.state.recent_events[1].action_taken == "TARPIT"
    assert len(upstream.received) == 1


def test_delay_is_not_part_of_detection_latency(upstream):
    app = make_app(upstream, tarpit_delay_seconds=0.1)
    with TestClient(app) as client:
        for expected in (1, 2):  # the escalating hit, then a hit while contained
            started = time.perf_counter()
            client.request(**TRAP_REQUESTS["decoy_endpoint"])
            assert time.perf_counter() - started >= 0.09
            assert len(app.state.recent_events) == expected
            assert app.state.recent_events[-1].detection_latency_ms < 30


@pytest.mark.anyio
async def test_slow_publish_leaves_no_gap(app, upstream):
    """Containment must hold before the alert has finished publishing."""
    async with app.router.lifespan_context(app):
        bus = app.state.bus
        publish, publishing, resume = bus.publish, asyncio.Event(), asyncio.Event()

        async def stalled(channel, message):
            if channel == TRAP_HITS:
                publishing.set()
                await resume.wait()
            await publish(channel, message)

        bus.publish = stalled
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app), base_url="http://test"
        ) as client:
            hit = asyncio.create_task(client.get(TRAP_REQUESTS["decoy_endpoint"]["url"]))
            await asyncio.wait_for(publishing.wait(), 2)
            assert (await client.get(NORMAL)).status_code == 200
            resume.set()
            assert (await hit).status_code == 200
    assert upstream.received == []


def assert_consistent(transcripts):
    for transcript in transcripts:
        if transcript["ended_at"]:
            ended_at = datetime.fromisoformat(transcript["ended_at"])
            assert all(datetime.fromisoformat(t["at"]) <= ended_at for t in transcript["turns"])


@pytest.mark.anyio
@pytest.mark.parametrize("contained_before", [False, True])
@pytest.mark.parametrize("change", ["DELETE", "MONITOR", "HARD_BLOCK", "TARPIT"])
@pytest.mark.parametrize("stalled_channel", [TRAP_HITS, CONTAINMENT])
async def test_analyst_acts_while_a_hit_is_publishing(
    app, upstream, contained_before, change, stalled_channel
):
    if contained_before and stalled_channel == CONTAINMENT:
        return  # a contained attacker's hit publishes no policy
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app), base_url="http://test"
        ) as client:
            url = TRAP_REQUESTS["decoy_endpoint"]["url"]
            if contained_before:
                await client.get(url)
            bus = app.state.bus
            publish, publishing, resume = bus.publish, asyncio.Event(), asyncio.Event()
            policies = []

            async def stall_once(channel, message):
                if channel == CONTAINMENT:
                    policies.append(message)
                if channel == stalled_channel and not publishing.is_set():
                    publishing.set()
                    await resume.wait()
                await publish(channel, message)

            bus.publish = stall_once
            hit = asyncio.create_task(client.get(url))
            await asyncio.wait_for(publishing.wait(), 2)
            fingerprint_id = app.state.recent_events[-1].attacker.fingerprint_id
            if change == "DELETE":
                await client.delete(f"/api/containment/{fingerprint_id}")
            else:
                await client.post(
                    "/api/containment",
                    json={"fingerprint_id": fingerprint_id, "mode": change, "reason": "test"},
                )
            resume.set()
            response = await hit
            transcripts = (await client.get("/api/tarpit/transcripts")).json()

    assert response.status_code == (403 if change == "HARD_BLOCK" else 200)
    open_transcripts = [t for t in transcripts if t["ended_at"] is None]
    assert len(open_transcripts) == (change == "TARPIT")
    assert_consistent(transcripts)
    assert upstream.received == []
    if stalled_channel == TRAP_HITS:  # a superseded auto policy is not announced late
        assert [policy.set_by for policy in policies] == ["analyst"]


@pytest.mark.anyio
@pytest.mark.parametrize("change", ["DELETE", "HARD_BLOCK"])
async def test_closed_transcript_gets_no_late_turn(upstream, change):
    app = make_app(upstream, tarpit_delay_seconds=0.15)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app), base_url="http://test"
        ) as client:
            hit = asyncio.create_task(client.get(TRAP_REQUESTS["decoy_endpoint"]["url"]))
            await asyncio.sleep(0.05)
            fingerprint_id = app.state.recent_events[0].attacker.fingerprint_id
            if change == "DELETE":
                await client.delete(f"/api/containment/{fingerprint_id}")
            else:
                await client.post(
                    "/api/containment",
                    json={"fingerprint_id": fingerprint_id, "mode": change, "reason": "test"},
                )
            assert (await hit).status_code == 200
            [transcript] = (await client.get("/api/tarpit/transcripts")).json()
    assert [turn["role"] for turn in transcript["turns"]] == ["attacker"]
    assert_consistent([transcript])


def test_late_turn_does_not_join_the_next_session(upstream):
    app = make_app(upstream)
    with TestClient(app) as client:
        client.request(**TRAP_REQUESTS["decoy_endpoint"])
        [old] = app.state.tarpit.list()
        app.state.tarpit.end(old.fingerprint_id)
        client.get(NORMAL)
        new = app.state.tarpit.latest(old.fingerprint_id)
        client.portal.call(
            app.state.tarpit._append, old.fingerprint_id, old.id, "tarpit", "late", "cache"
        )
        assert app.state.tarpit.list() == [new, app.state.tarpit.list()[1]]
        assert len(app.state.tarpit.list()[1].turns) == 2


@pytest.mark.parametrize("read", ["/api/tarpit/transcripts", "/api/tarpit/transcripts/{}"])
@pytest.mark.parametrize("delay", [0.0, 0.3])
def test_reads_close_an_expired_transcript(upstream, read, delay):
    app = make_app(upstream, tarpit_delay_seconds=delay)
    with TestClient(app) as client:
        client.request(**TRAP_REQUESTS["decoy_endpoint"])
        fingerprint_id = app.state.recent_events[0].attacker.fingerprint_id
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=0.2)
        contain(client, fingerprint_id, "TARPIT", expires_at=expires_at.isoformat())
        client.get(NORMAL)  # with a delay, the policy expires before this reply
        time.sleep(0.25)
        transcript = client.get(read.format(fingerprint_id)).json()
    transcript = transcript[0] if isinstance(transcript, list) else transcript
    assert datetime.fromisoformat(transcript["ended_at"]) == expires_at
    assert len(transcript["turns"]) == (3 if delay else 4)
    assert_consistent([transcript])


def test_policy_read_closes_an_expired_transcript(client, app):
    client.request(**TRAP_REQUESTS["decoy_endpoint"])
    fingerprint_id = app.state.recent_events[0].attacker.fingerprint_id
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=0.1)
    contain(client, fingerprint_id, "TARPIT", expires_at=expires_at.isoformat())
    time.sleep(0.15)
    assert client.get("/api/containment").json() == []
    assert app.state.tarpit._transcripts.popitem()[1].ended_at == expires_at


def test_evicted_attacker_has_no_open_transcript(upstream):
    app = make_app(upstream, max_policies=1)
    with TestClient(app) as client:
        url = TRAP_REQUESTS["decoy_endpoint"]["url"]
        client.get(url, headers={"User-Agent": "one"})
        client.get(url, headers={"User-Agent": "two"})
        new, old = client.get("/api/tarpit/transcripts").json()
    assert old["ended_at"] and not new["ended_at"]


def test_sessions_on_one_machine_are_contained_separately(client, upstream):
    client.get(TRAP_REQUESTS["decoy_endpoint"]["url"], headers={"Cookie": "novapay_session=eve"})
    eve = client.get(NORMAL, headers={"Cookie": "novapay_session=eve"})
    alice = client.get(NORMAL, headers={"Cookie": "novapay_session=alice"})
    assert (eve.status_code, alice.status_code) == (200, 203)
    assert len(upstream.received) == 1
