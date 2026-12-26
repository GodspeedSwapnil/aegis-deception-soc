from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import bus


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    await bus.redis.aclose()


app = FastAPI(title="Aegis Backend", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "backend", "redis": "up" if await bus.is_up() else "down"}
