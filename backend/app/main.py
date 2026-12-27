from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import containment, forensics, ml, proxy, tarpit, traps, ws
from .bus import EventBus, connect
from .config import Settings, settings
from .decoys import TrapHandler

RECENT_EVENTS = 500


def create_app(
    settings: Settings = settings,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    handler: TrapHandler | None = None,
    llm_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ml.profiler()  # train before serving, because training would stall the proxy
        app.state.settings = settings
        app.state.traps = traps.TrapRegistry(settings.max_inactive_traps)
        app.state.recent_events = deque(maxlen=RECENT_EVENTS)
        app.state.bus = EventBus(connect(settings.redis_url))
        await app.state.bus.start()
        try:
            # trust_env=False: a system proxy setting must not reroute localhost traffic.
            async with (
                httpx.AsyncClient(
                    base_url=settings.target_app_url, transport=upstream_transport, trust_env=False
                ) as app.state.upstream,
                tarpit.llm_responder(settings, llm_transport) as llm,
            ):
                app.state.tarpit = tarpit.Tarpit(app.state.bus, settings.tarpit_delay_seconds, llm)
                app.state.containment = containment.ContainmentEngine(
                    settings.max_policies, on_evict=app.state.tarpit.end
                )
                app.state.handler = handler or containment.ContainmentTrapHandler(
                    app.state.containment,
                    app.state.tarpit,
                    app.state.bus,
                    settings.auto_tarpit_threshold,
                )
                yield
        finally:
            await app.state.bus.stop()

    app = FastAPI(title="Aegis Backend", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.frontend_origin],
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=[
            "Content-Type", "Authorization", "X-API-Key", "X-Requested-With", "X-Session-Id",
        ],
        expose_headers=["Content-Disposition"],  # lets the UI read a report's file name
    )
    app.include_router(traps.router)
    app.include_router(containment.router)
    app.include_router(tarpit.router)
    app.include_router(forensics.router)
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
