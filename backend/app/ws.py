"""Live feeds for alerts, tarpit and containment, plus recent alert history."""

import asyncio

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect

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

        async def wait_for_disconnect() -> None:
            # Reading is how an idle socket learns that the client has gone.
            while (await socket.receive())["type"] != "websocket.disconnect":
                pass

        tasks = [asyncio.create_task(send()), asyncio.create_task(wait_for_disconnect())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.wait(tasks)
        for task in tasks:
            error = None if task.cancelled() else task.exception()
            # A failed send or read only means that the client has gone.
            if error and not isinstance(error, (OSError, WebSocketDisconnect)):
                raise error
