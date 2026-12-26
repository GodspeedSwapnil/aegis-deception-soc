"""Redis pub/sub wrapper. Payloads are the shared v1 contracts."""

from collections.abc import AsyncIterator

from redis.asyncio import Redis
from redis.exceptions import RedisError

from aegis_schemas import ContainmentPolicy, TarpitTranscript, TrapHitEvent

from .config import settings

TRAP_HITS = "aegis.trap_hits"
TARPIT = "aegis.tarpit"
CONTAINMENT = "aegis.containment"

redis = Redis.from_url(
    settings.redis_url,
    decode_responses=True,
    socket_connect_timeout=0.5,
)


async def publish(channel: str, message: TrapHitEvent | TarpitTranscript | ContainmentPolicy) -> None:
    await redis.publish(channel, message.model_dump_json())


async def subscribe(*channels: str) -> AsyncIterator[tuple[str, str]]:
    """Yield (channel, json_payload) until cancelled."""
    async with redis.pubsub() as pubsub:
        await pubsub.subscribe(*channels)
        async for message in pubsub.listen():
            if message["type"] == "message":
                yield message["channel"], message["data"]


async def is_up() -> bool:
    try:
        return bool(await redis.ping())
    except (RedisError, OSError):
        return False
