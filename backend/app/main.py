from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import proxy, traps, ws
from .bus import EventBus, connect
from .config import Settings, settings
from .decoys import StaticDecoyHandler, TrapHandler

RECENT_EVENTS = 500


def create_app(
    settings: Settings = settings,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    handler: TrapHandler | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.traps = traps.TrapRegistry()
        app.state.recent_events = deque(maxlen=RECENT_EVENTS)
        app.state.handler = handler or StaticDecoyHandler()
        app.state.bus = EventBus(connect(settings.redis_url))
        await app.state.bus.start()
        try:
            # trust_env=False: a system proxy setting must not reroute localhost traffic.
            async with httpx.AsyncClient(
                base_url=settings.target_app_url, transport=upstream_transport, trust_env=False
            ) as app.state.upstream:
                yield
        finally:
            await app.state.bus.stop()

    app = FastAPI(title="Aegis Backend", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.frontend_origin],
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["content-type"],
    )
    app.include_router(traps.router)
    app.include_router(ws.router)
    app.include_router(proxy.router)

    @app.get("/health")
    async def health() -> dict[str, str]:
        bus: EventBus = app.state.bus
        return {
            "status": "ok",
            "service": "backend",
            "redis": "up" if await bus.redis_up() else "down",
            "bus_mode": bus.mode,
        }

    return app


app = create_app()
