"""Event bus: Redis pub/sub with an in-memory fallback. Payloads are the shared v1 contracts."""

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Literal

from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import RedisError

from aegis_schemas import ContainmentPolicy, TarpitTranscript, TrapHitEvent

TRAP_HITS = "aegis.trap_hits"
TARPIT = "aegis.tarpit"
CONTAINMENT = "aegis.containment"
CHANNELS = (TRAP_HITS, TARPIT, CONTAINMENT)

QUEUE_SIZE = 100
POLL_SECONDS = 1.0

Message = tuple[str, str]  # (channel, json_payload)


def connect(redis_url: str) -> Redis:
    """Redis client that fails fast, so an outage cannot stall the proxy."""
    return Redis.from_url(
        redis_url,
        decode_responses=True,
        socket_connect_timeout=0.5,
        socket_timeout=0.5,
        retry=Retry(NoBackoff(), 0),
    )


class EventBus:
    """Subscribers read local queues in both modes, so a Redis outage never disconnects them."""

    def __init__(self, redis: Redis, retry_seconds: float = 2.0):
        self.mode: Literal["redis", "memory"] = "memory"
        self._redis = redis
        self._retry_seconds = retry_seconds
        self._subscribers: dict[asyncio.Queue[Message], tuple[str, ...]] = {}
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        """Return once the first connection attempt has settled the mode."""
        attempted = asyncio.Event()
        self._task = asyncio.create_task(self._run(attempted))
        await attempted.wait()

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        await self._redis.aclose()

    async def publish(
        self, channel: str, message: TrapHitEvent | TarpitTranscript | ContainmentPolicy
    ) -> None:
        payload = message.model_dump_json()
        if self.mode == "redis":
            try:
                if await self._redis.publish(channel, payload):
                    return
                # Nobody received it, not even our own relay: the subscription is gone.
            except (RedisError, OSError):
                pass
            self.mode = "memory"  # also makes the relay reconnect
        self._deliver(channel, payload)

    @contextmanager
    def subscribe(self, *channels: str) -> Iterator[asyncio.Queue[Message]]:
        queue: asyncio.Queue[Message] = asyncio.Queue(QUEUE_SIZE)
        self._subscribers[queue] = channels
        try:
            yield queue
        finally:
            del self._subscribers[queue]

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    async def redis_up(self) -> bool:
        try:
            return bool(await self._redis.ping())
        except (RedisError, OSError):
            return False

    def _deliver(self, channel: str, payload: str) -> None:
        for queue, channels in self._subscribers.items():
            if channel in channels:
                if queue.full():
                    queue.get_nowait()  # drop the oldest: a slow reader must not block the proxy
                queue.put_nowait((channel, payload))

    async def _run(self, attempted: asyncio.Event) -> None:
        while True:
            try:
                await self._relay(attempted)
            except (RedisError, OSError):
                pass
            finally:
                self.mode = "memory"
                attempted.set()
            await asyncio.sleep(self._retry_seconds)

    async def _relay(self, attempted: asyncio.Event) -> None:
        """Copy Redis messages into local queues until the connection or a publish fails."""
        async with self._redis.pubsub() as pubsub:
            await pubsub.subscribe(*CHANNELS)
            for _ in CHANNELS:
                if await pubsub.get_message(timeout=POLL_SECONDS) is None:
                    return  # subscription not confirmed
            self.mode = "redis"
            attempted.set()
            while self.mode == "redis":
                message = await pubsub.get_message(timeout=POLL_SECONDS)
                if message and message["type"] == "message":
                    self._deliver(message["channel"], message["data"])
