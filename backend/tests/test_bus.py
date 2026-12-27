import asyncio
from datetime import datetime, timezone

import pytest

from aegis_schemas import ContainmentPolicy
from app.bus import CONTAINMENT, QUEUE_SIZE, EventBus, connect
from fake_redis import FakeRedis

pytestmark = pytest.mark.anyio


def policy(policy_id: str) -> ContainmentPolicy:
    return ContainmentPolicy(
        id=policy_id,
        fingerprint_id="fp_1",
        mode="MONITOR",
        reason="test",
        set_by="auto",
        created_at=datetime.now(timezone.utc),
        expires_at=None,
    )


async def receive(queue) -> str:
    channel, payload = await asyncio.wait_for(queue.get(), 2)
    assert channel == CONTAINMENT
    return ContainmentPolicy.model_validate_json(payload).id


async def wait_for_mode(bus, mode):
    async with asyncio.timeout(2):
        while bus.mode != mode:
            await asyncio.sleep(0.01)


@pytest.fixture
async def fake():
    return FakeRedis()


@pytest.fixture
async def bus(fake):
    event_bus = EventBus(fake, retry_seconds=0.02)
    await event_bus.start()
    yield event_bus
    await event_bus.stop()


async def test_memory_mode_when_redis_unreachable():
    bus = EventBus(connect("redis://127.0.0.1:1/0"))
    await bus.start()
    try:
        assert bus.mode == "memory"
        assert await bus.redis_up() is False
        with bus.subscribe(CONTAINMENT) as queue:
            await bus.publish(CONTAINMENT, policy("p1"))
            assert await receive(queue) == "p1"
    finally:
        await bus.stop()


async def test_redis_mode_relays_once(bus):
    assert bus.mode == "redis"
    assert await bus.redis_up() is True
    with bus.subscribe(CONTAINMENT) as queue:
        await bus.publish(CONTAINMENT, policy("p1"))
        assert await receive(queue) == "p1"
        await asyncio.sleep(0.05)
        assert queue.empty()


async def test_failover_keeps_subscriber(bus, fake):
    with bus.subscribe(CONTAINMENT) as queue:
        fake.down = True
        await bus.publish(CONTAINMENT, policy("p1"))
        assert bus.mode == "memory"
        assert await receive(queue) == "p1"


async def test_recovers_to_redis(bus, fake):
    with bus.subscribe(CONTAINMENT) as queue:
        fake.down = True
        await wait_for_mode(bus, "memory")
        fake.down = False
        await wait_for_mode(bus, "redis")
        await bus.publish(CONTAINMENT, policy("p2"))
        assert await receive(queue) == "p2"


async def test_recovers_after_only_publish_fails(bus, fake):
    fake.publish_fails = True
    await bus.publish(CONTAINMENT, policy("p1"))
    assert bus.mode == "memory"
    fake.publish_fails = False
    await wait_for_mode(bus, "redis")


async def test_slow_subscriber_drops_oldest():
    bus = EventBus(FakeRedis())  # not started: memory mode
    with bus.subscribe(CONTAINMENT) as queue:
        for number in range(QUEUE_SIZE + 1):
            await bus.publish(CONTAINMENT, policy(f"p{number}"))
        assert queue.qsize() == QUEUE_SIZE
        assert await receive(queue) == "p1"


async def test_unsubscribed_queue_gets_nothing():
    bus = EventBus(FakeRedis())
    with bus.subscribe(CONTAINMENT) as queue:
        pass
    await bus.publish(CONTAINMENT, policy("p1"))
    assert queue.empty()


async def test_publish_without_a_redis_receiver_is_delivered_locally_once(bus, fake):
    with bus.subscribe(CONTAINMENT) as queue:
        fake.connections.clear()  # Redis dropped our subscription, but we have not noticed yet
        await bus.publish(CONTAINMENT, policy("p1"))
        assert await receive(queue) == "p1"
        await wait_for_mode(bus, "redis")
        await bus.publish(CONTAINMENT, policy("p2"))
        assert await receive(queue) == "p2"
        await asyncio.sleep(0.05)
        assert queue.empty()
