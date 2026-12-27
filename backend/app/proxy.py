"""Reverse proxy that inspects every request for honey-token use and enforces containment."""

import re
import time
from collections.abc import AsyncIterator, Iterable
from datetime import datetime, timezone
from urllib.parse import urljoin
from uuid import uuid4

import httpx
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from aegis_schemas import Attacker, ContainmentMode, HoneyToken, RequestInfo, TrapHitEvent

from .bus import TARPIT, TRAP_HITS
from .containment import answer_contained
from .decoys import TrapHandler
from .fingerprint import assess, identify
from .sanitize import sanitize_body, sanitize_query
from .traps import Probe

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


# Not in the OpenAPI schema: one function for seven methods gives duplicate operation IDs.
@router.api_route("/proxy/{path:path}", methods=METHODS, include_in_schema=False)
async def proxy(path: str, request: Request) -> Response:
    body, too_large = await _read_body(request)
    # Detection and forwarding use the same raw path, so they can never disagree.
    target_path = _target_path(request)

    state = request.app.state

    # No await until containment is settled, or a parallel request could reach the target.
    started = time.perf_counter()
    attacker = identify(request.client.host if request.client else "", request.headers.items())
    policy = state.containment.active(attacker.fingerprint_id)
    mode = policy.mode if policy else ContainmentMode.MONITOR
    hit = _detect(request, target_path, body, attacker, mode, started)
    if hit:
        state.recent_events.append(hit[1])
    # Open only if a TARPIT policy has expired. Other exits close it in containment.py.
    expired = None if mode is ContainmentMode.TARPIT else state.tarpit.end(attacker.fingerprint_id)

    if hit:
        await state.bus.publish(TRAP_HITS, hit[1])
    if expired:
        await state.bus.publish(TARPIT, expired)

    if mode is ContainmentMode.HARD_BLOCK:
        return JSONResponse({"detail": "Forbidden"}, 403)
    if mode is ContainmentMode.TARPIT:
        return await answer_contained(
            state.containment,
            state.tarpit,
            attacker,
            hit[1].request if hit else _describe(request, target_path, body),
            _latest_event_id(request, attacker) or policy.id,
            hit[0].type if hit else None,
        )
    if hit:
        response = await state.handler.respond(*hit)
        if response is not None:
            return response
    if too_large:  # checked last, so an oversized body cannot hide a trap hit
        return JSONResponse({"detail": "Request body too large"}, 413)
    return await _forward(request, target_path, body)


async def _read_body(request: Request) -> tuple[bytes, bool]:
    """Return (body, whether it was cut at the size limit)."""
    limit = request.app.state.settings.max_proxy_body_bytes
    body = bytearray()
    async for chunk in request.stream():
        body += chunk[: limit - len(body) + 1]
        if len(body) > limit:
            return bytes(body[:limit]), True
    return bytes(body), False


def _latest_event_id(request: Request, attacker: Attacker) -> str | None:
    return next(
        (
            event.id
            for event in reversed(request.app.state.recent_events)
            if event.attacker.fingerprint_id == attacker.fingerprint_id
        ),
        None,
    )


def _target_path(request: Request) -> bytes:
    """Still percent-encoded path, without the /proxy segment."""
    segments = request.scope["raw_path"].split(b"/", 2)
    return b"/" + (segments[2] if len(segments) > 2 else b"")


def _describe(request: Request, target_path: bytes, body: bytes) -> RequestInfo:
    """The request as it is stored, streamed and shown to an LLM: without secrets."""
    honey_values = request.app.state.traps.secrets()
    return RequestInfo(
        method=request.method,
        path=target_path.decode("latin-1"),
        query=sanitize_query(request.scope["query_string"].decode("latin-1"), honey_values),
        body_excerpt=sanitize_body(body, honey_values),
    )


def _detect(
    request: Request,
    target_path: bytes,
    body: bytes,
    attacker: Attacker,
    mode: ContainmentMode,
    started: float,
) -> tuple[HoneyToken, TrapHitEvent] | None:
    token = request.app.state.traps.match(
        Probe(
            path=target_path.decode("latin-1"),
            query=request.scope["query_string"].decode("latin-1"),
            header_values=tuple(request.headers.values()),
            body=body,
        )
    )
    if token is None:
        return None
    score, techniques = assess(token.type)
    handler: TrapHandler = request.app.state.handler
    # Existing containment wins over the handler.
    action = handler.action_for(token, attacker) if mode is ContainmentMode.MONITOR else mode
    latency_ms = (time.perf_counter() - started) * 1000

    return token, TrapHitEvent(
        id=f"evt_{uuid4().hex}",
        token_id=token.id,
        trap_type=token.type,
        occurred_at=datetime.now(timezone.utc),
        attacker=attacker,
        request=_describe(request, target_path, body),
        threat_score=score,
        mitre_techniques=techniques,
        detection_latency_ms=latency_ms,
        action_taken=action,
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
    if 300 <= upstream.status_code < 400:
        response.raw_headers = [
            (name, _public_location(value, upstream_request.url) if name == b"location" else value)
            for name, value in response.raw_headers
        ]
    return response


def _public_location(location: bytes, requested: httpx.URL) -> bytes:
    """Keep a redirect to the target behind the proxy, so it cannot lead around detection."""
    if not location:
        return location
    try:
        # A relative location refers to the requested URL, not to the public /proxy one.
        text = urljoin(str(requested), location.decode("latin-1"))
        url = httpx.URL(text)
    except (ValueError, httpx.InvalidURL):
        return location
    if (url.scheme, url.host, url.port) != (requested.scheme, requested.host, requested.port):
        return location
    # Cut the origin from the text: rebuilding it from the parsed URL could change its encoding.
    rest = re.sub(r"^[^/?#]*//[^/?#]*", "", text).encode("latin-1")
    return b"/proxy" + (rest if rest.startswith(b"/") else b"/" + rest)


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
