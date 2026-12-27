import gzip
from dataclasses import dataclass, field

import httpx
import pytest
from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from app.config import Settings
from app.decoys import StaticDecoyHandler
from app.main import create_app
from fake_redis import FakeRedis

# Port 1 has no Redis.
# Explicit values, so a developer's environment cannot slow the tests or send them online.
TEST_SETTINGS = Settings(
    redis_url="redis://127.0.0.1:1/0",
    target_app_url="http://target.test",
    auto_tarpit_threshold=85,
    tarpit_delay_seconds=0.0,
    tarpit_llm_enabled=False,
)


@dataclass
class Received:
    method: str
    raw_path: bytes
    query: bytes
    headers: list[tuple[str, str]]
    body: bytes


@dataclass
class StubUpstream:
    """In-process target app that records every request it receives."""

    received: list[Received] = field(default_factory=list)

    def __post_init__(self):
        self.app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        self.app.add_api_route(
            "/{path:path}",
            self._handle,
            methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        )

    async def _handle(self, path: str, request: Request) -> Response:
        self.received.append(
            Received(
                method=request.method,
                raw_path=request.scope["raw_path"],
                query=request.scope["query_string"],
                headers=request.headers.items(),
                body=await request.body(),
            )
        )
        if path == "login":
            response = Response("ok")
            response.set_cookie("session", "alice")
            response.set_cookie("theme", "dark")
            return response
        if path == "gzip":
            return Response(gzip.compress(b"hello" * 100), headers={"content-encoding": "gzip"})
        return Response('{"from": "target"}', status_code=203, media_type="application/json")


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def redis_is_down(request, monkeypatch):
    """Fail Redis instantly: the real connect timeout costs 0.5 s per app start."""
    if "real_redis_client" not in request.keywords:
        fake = FakeRedis()
        fake.down = True
        monkeypatch.setattr("app.main.connect", lambda url: fake)


@pytest.fixture
def upstream() -> StubUpstream:
    return StubUpstream()


@pytest.fixture
def app(upstream):
    return create_app(TEST_SETTINGS, upstream_transport=httpx.ASGITransport(upstream.app))


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def static_app(upstream):
    """Step 1 behaviour: traps answer with static decoys and never escalate."""
    return create_app(
        TEST_SETTINGS,
        upstream_transport=httpx.ASGITransport(upstream.app),
        handler=StaticDecoyHandler(),
    )


@pytest.fixture
def static_client(static_app):
    with TestClient(static_app) as test_client:
        yield test_client
