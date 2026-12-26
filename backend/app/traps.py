"""Honey-token registry: seeds, request matching, and the REST API."""

import posixpath
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Self
from urllib.parse import parse_qsl, unquote, unquote_plus

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from aegis_schemas import HoneyToken, TrapType

# Limits keep hostile requests inside the 30 ms detection budget.
BODY_SCAN_BYTES = 1024 * 1024
URL_DECODE_CHARS = 32 * 1024  # URL-decoding costs far more than a plain search
MAX_QUERY_PARAMS = 1000

MIN_SECRET_LENGTH = 12
PATH_TYPES = {TrapType.DECOY_ENDPOINT, TrapType.BREADCRUMB_FILE}

# When one request matches several traps, the first type here wins.
MATCH_ORDER = (
    TrapType.DECOY_ENDPOINT,
    TrapType.BREADCRUMB_FILE,
    TrapType.API_KEY,
    TrapType.CANARY_RECORD,
)

SEED_API_KEY = "nvp_live_4f9c2b7e8a1d6035c2e9"

# (type, value, label, placement). Values are fixed: red-team scripts and target data use them.
SEEDS = (
    (TrapType.API_KEY, SEED_API_KEY, "Payments API live key", "Leaked in the production .env backup"),
    (
        TrapType.DECOY_ENDPOINT,
        "/api/v1/admin/export-users",
        "Admin user export",
        "Listed in robots.txt and old API docs",
    ),
    (TrapType.CANARY_RECORD, "ACC-7F3K-99421-QX", "Dormant VIP account", "accounts table"),
    (
        TrapType.BREADCRUMB_FILE,
        "/backup/.env.production.bak",
        "Production .env backup",
        "Web root backup folder",
    ),
)


def normalize_path(raw: str) -> str:
    """Canonical path, so encoding and traversal tricks cannot hide a trap hit."""
    for _ in range(3):
        decoded = unquote(raw)
        if decoded == raw:
            break
        raw = decoded
    segments = [segment for segment in raw.replace("\\", "/").split("/") if segment]
    return posixpath.normpath("/" + "/".join(segments)).casefold()


def _generate_value(trap_type: TrapType) -> str:
    match trap_type:
        case TrapType.API_KEY:
            return f"nvp_live_{secrets.token_hex(10)}"
        case TrapType.DECOY_ENDPOINT:
            return f"/api/internal/v2/ledger-{secrets.token_hex(3)}"
        case TrapType.CANARY_RECORD:
            digits = 10000 + secrets.randbelow(90000)
            return f"ACC-{secrets.token_hex(2).upper()}-{digits}-{secrets.token_hex(1).upper()}"
        case TrapType.BREADCRUMB_FILE:
            return f"/backup/db-dump-{secrets.token_hex(3)}.sql.bak"


class MintTrap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: TrapType
    label: str = Field(min_length=1)
    placement: str = Field(min_length=1)
    value: str | None = None  # generated when omitted

    @model_validator(mode="after")
    def _reject_values_that_match_normal_traffic(self) -> Self:
        if self.value is None:
            return self
        if self.type in PATH_TYPES:
            if not self.value.startswith("/") or normalize_path(self.value) == "/":
                raise ValueError("value must be a path below /")
        elif len(self.value.strip()) < MIN_SECRET_LENGTH:
            raise ValueError(f"value must be at least {MIN_SECRET_LENGTH} characters")
        return self


@dataclass(frozen=True)
class Probe:
    """Everything the detector may inspect in one request."""

    path: str  # without the /proxy prefix
    query: str
    header_values: tuple[str, ...]
    body: bytes


class DuplicateTrap(Exception):
    pass


def _match_key(trap_type: TrapType, value: str) -> str:
    return normalize_path(value) if trap_type in PATH_TYPES else value


class TrapRegistry:
    def __init__(self) -> None:
        now = datetime.now(timezone.utc)
        self._tokens = {
            token.id: token
            for token in (
                HoneyToken(
                    id=f"trap_{trap_type}_01",
                    type=trap_type,
                    value=value,
                    label=label,
                    placement=placement,
                    created_at=now,
                    active=True,
                )
                for trap_type, value, label, placement in SEEDS
            )
        }

    def list(self) -> list[HoneyToken]:
        return [*self._tokens.values()]

    def mint(self, spec: MintTrap) -> HoneyToken:
        value = spec.value or _generate_value(spec.type)
        key = _match_key(spec.type, value)
        if any(
            token.active and token.type == spec.type and _match_key(token.type, token.value) == key
            for token in self._tokens.values()
        ):
            raise DuplicateTrap(value)
        token = HoneyToken(
            id=f"trap_{secrets.token_hex(6)}",
            type=spec.type,
            value=value,
            label=spec.label,
            placement=spec.placement,
            created_at=datetime.now(timezone.utc),
            active=True,
        )
        self._tokens[token.id] = token
        return token

    def deactivate(self, token_id: str) -> HoneyToken:
        """Keep the token, so past events still resolve. Raises KeyError if unknown."""
        token = self._tokens[token_id].model_copy(update={"active": False})
        self._tokens[token_id] = token
        return token

    def match(self, probe: Probe) -> HoneyToken | None:
        path = normalize_path(probe.path)
        params = "&".join(probe.query.split("&", MAX_QUERY_PARAMS)[:MAX_QUERY_PARAMS])
        query_paths = {normalize_path(value) for _, value in parse_qsl(params)}
        body = probe.body[:BODY_SCAN_BYTES].decode("utf-8", errors="replace")
        # Newlines keep a value from matching across two fields.
        head = "\n".join((probe.path, probe.query, *probe.header_values))
        haystacks = (head, body, unquote_plus(head), unquote_plus(body[:URL_DECODE_CHARS]))

        def hit(token: HoneyToken) -> bool:
            if token.type in PATH_TYPES:
                trap_path = normalize_path(token.value)
                if token.type is TrapType.DECOY_ENDPOINT:
                    return path == trap_path or path.startswith(trap_path + "/")
                return path == trap_path or trap_path in query_paths
            return any(token.value in haystack for haystack in haystacks)

        active = [token for token in self._tokens.values() if token.active]
        for trap_type in MATCH_ORDER:
            for token in active:
                if token.type is trap_type and hit(token):
                    return token
        return None


router = APIRouter(prefix="/api/traps")


@router.get("")
async def list_traps(request: Request) -> list[HoneyToken]:
    return request.app.state.traps.list()


@router.post("", status_code=201)
async def mint_trap(spec: MintTrap, request: Request) -> HoneyToken:
    try:
        return request.app.state.traps.mint(spec)
    except DuplicateTrap:
        raise HTTPException(409, "An active trap already uses this value") from None


@router.delete("/{token_id}")
async def deactivate_trap(token_id: str, request: Request) -> HoneyToken:
    try:
        return request.app.state.traps.deactivate(token_id)
    except KeyError:
        raise HTTPException(404, "Trap not found") from None
