"""Live feeds for alerts, tarpit and containment, plus recent alert history."""

import asyncio

from fastapi import APIRouter, Request, WebSocket

from aegis_schemas import TrapHitEvent

from .bus import CONTAINMENT, TARPIT, TRAP_HITS

router = APIRouter()


@router.get("/api/events")
async def recent_events(request: Request) -> list[TrapHitEvent]:
    return [*reversed(request.app.state.recent_events)]


@router.websocket("/ws/alerts")  # path in CLAUDE.md, docker-compose.yml and the frontend config
@router.websocket("/ws/events")
async def live_events(socket: WebSocket) -> None:
    await _stream(socket, TRAP_HITS)


@router.websocket("/ws/tarpit")
async def live_tarpit(socket: WebSocket) -> None:
    await _stream(socket, TARPIT)


@router.websocket("/ws/containment")
async def live_containment(socket: WebSocket) -> None:
    await _stream(socket, CONTAINMENT)


async def _stream(socket: WebSocket, channel: str) -> None:
    # Subscribe before accepting, so a connected client cannot miss an event.
    with socket.app.state.bus.subscribe(channel) as queue:
        await socket.accept()

        async def send() -> None:
            while True:
                _, payload = await queue.get()
                await socket.send_text(payload)

        sender = asyncio.create_task(send())
        try:
            # Reading is how an idle socket learns that the client has gone.
            while (await socket.receive())["type"] != "websocket.disconnect":
                pass
        finally:
            sender.cancel()
            await asyncio.gather(sender, return_exceptions=True)
