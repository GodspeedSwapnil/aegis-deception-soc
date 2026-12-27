import asyncio

from redis.exceptions import ConnectionError as RedisConnectionError


class FakeRedis:
    """The small part of redis.asyncio.Redis that EventBus uses, with an on/off switch."""

    def __init__(self):
        self.down = False
        self.publish_fails = False
        self.connections: list[FakePubSub] = []

    def check(self):
        if self.down:
            raise RedisConnectionError("down")

    async def ping(self):
        self.check()
        return True

    async def publish(self, channel, data):
        self.check()
        if self.publish_fails:
            raise RedisConnectionError("publish failed")
        receivers = [c for c in self.connections if channel in c.channels]
        for connection in receivers:
            connection.inbox.put_nowait({"type": "message", "channel": channel, "data": data})
        return len(receivers)

    def pubsub(self):
        return FakePubSub(self)

    async def aclose(self):
        pass


class FakePubSub:
    def __init__(self, server):
        self.server = server
        self.channels: list[str] = []
        self.inbox = asyncio.Queue()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        if self in self.server.connections:
            self.server.connections.remove(self)

    async def subscribe(self, *channels):
        self.server.check()
        self.server.connections.append(self)
        for count, channel in enumerate(channels, 1):
            self.channels.append(channel)
            self.inbox.put_nowait({"type": "subscribe", "channel": channel, "data": count})

    async def get_message(self, timeout):
        self.server.check()
        try:
            return await asyncio.wait_for(self.inbox.get(), min(timeout, 0.01))
        except TimeoutError:
            return None
