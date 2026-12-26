"""Reverse proxy that inspects every request for honey-token use."""

import time
from collections.abc import AsyncIterator, Iterable
from datetime import datetime, timezone
from uuid import uuid4

import httpx
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from aegis_schemas import HoneyToken, RequestInfo, TrapHitEvent

from .bus import TRAP_HITS
from .decoys import TrapHandler
from .fingerprint import assess, identify
from .traps import Probe

BODY_EXCERPT_BYTES = 2048
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
STRIPPED_HEADERS = {
    b"host",
    b"connection",
    b"keep-alive",
    b"transfer-encoding",
    b"te",
    b"trailer",
    b"upgrade",
    b"content-length",
    b"proxy-authenticate",
    b"proxy-authorization",
}

RawHeaders = list[tuple[bytes, bytes]]

router = APIRouter()


@router.api_route("/proxy/{path:path}", methods=METHODS)
async def proxy(path: str, request: Request) -> Response:
    body = await request.body()
    # Detection and forwarding use the same raw path, so they can never disagree.
    target_path = _target_path(request)

    hit = _detect(request, target_path, body)
    if hit:
        token, event = hit
        request.app.state.recent_events.append(event)
        await request.app.state.bus.publish(TRAP_HITS, event)
        response = await request.app.state.handler.respond(token, event)
        if response is not None:
            return response

    return await _forward(request, target_path, body)


def _target_path(request: Request) -> bytes:
    """Still percent-encoded path, without the /proxy segment."""
    segments = request.scope["raw_path"].split(b"/", 2)
    return b"/" + (segments[2] if len(segments) > 2 else b"")


def _detect(
    request: Request, target_path: bytes, body: bytes
) -> tuple[HoneyToken, TrapHitEvent] | None:
    started = time.perf_counter()
    path = target_path.decode("latin-1")
    query = request.scope["query_string"].decode("latin-1")
    token = request.app.state.traps.match(
        Probe(path=path, query=query, header_values=tuple(request.headers.values()), body=body)
    )
    if token is None:
        return None
    attacker = identify(request.client.host if request.client else "", request.headers.items())
    score, techniques = assess(token.type)
    latency_ms = (time.perf_counter() - started) * 1000

    handler: TrapHandler = request.app.state.handler
    return token, TrapHitEvent(
        id=f"evt_{uuid4().hex}",
        token_id=token.id,
        trap_type=token.type,
        occurred_at=datetime.now(timezone.utc),
        attacker=attacker,
        request=RequestInfo(
            method=request.method,
            path=path,
            query=query,
            body_excerpt=body[:BODY_EXCERPT_BYTES].decode("utf-8", errors="replace"),
        ),
        threat_score=score,
        mitre_techniques=techniques,
        detection_latency_ms=latency_ms,
        action_taken=handler.action_for(token, attacker),
    )


async def _forward(request: Request, target_path: bytes, body: bytes) -> Response:
    client: httpx.AsyncClient = request.app.state.upstream
    query = request.scope["query_string"]
    try:
        # Not client.build_request(): that adds default headers and cookies shared by all users.
        upstream_request = httpx.Request(
            request.method,
            client.base_url.copy_with(raw_path=target_path + (b"?" + query if query else b"")),
            headers=_end_to_end(request.headers.raw),
            content=body,
        )
        upstream = await client.send(upstream_request, stream=True)
    except httpx.InvalidURL:
        return JSONResponse({"detail": "Bad request"}, 400)
    except httpx.TimeoutException:
        return JSONResponse({"detail": "Gateway timeout"}, 504)
    except httpx.TransportError:
        return JSONResponse({"detail": "Bad gateway"}, 502)

    response = StreamingResponse(_stream(upstream), upstream.status_code)
    response.raw_headers = _end_to_end(upstream.headers.raw)
    return response


async def _stream(upstream: httpx.Response) -> AsyncIterator[bytes]:
    try:
        async for chunk in upstream.aiter_raw():  # raw: keeps content-encoding valid
            yield chunk
    finally:
        await upstream.aclose()


def _end_to_end(headers: Iterable[tuple[bytes, bytes]]) -> RawHeaders:
    """Drop hop-by-hop headers, including any that Connection names."""
    lowered = [(name.lower(), value) for name, value in headers]
    dropped = STRIPPED_HEADERS | {
        option.strip().lower()
        for name, value in lowered
        if name == b"connection"
        for option in value.split(b",")
    }
    return [(name, value) for name, value in lowered if name not in dropped]
