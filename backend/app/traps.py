"""Honey-token registry: seeds, request matching, and the REST API."""

from __future__ import annotations

import json
import posixpath
import re
import secrets
from collections import deque
from collections.abc import Collection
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
JSON_PARSE_CHARS = 32 * 1024  # larger JSON is searched as plain text
MAX_QUERY_PARAMS = 1000  # for path traps only; every parameter is searched for secrets

MAX_RETIRED_KEYS = 1000

MIN_SECRET_LENGTH = 12
MIN_RANDOM_CHARS = 8
MIN_DISTINCT_CHARS = 5
NOVAPAY_SECRET = re.compile(r"nvp_live_[0-9a-f]{20}|ACC-[0-9A-Z]{4}-\d{5}-[0-9A-Z]{2}")
ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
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


def is_distinctive(value: str) -> bool:
    """Whether a secret is random enough that normal traffic never contains it."""
    if NOVAPAY_SECRET.fullmatch(value):
        return True
    if len(value) < MIN_SECRET_LENGTH or re.search(r"\s", value) or ISO_DATE.search(value):
        return False
    # Words such as "account" or "number" do not count: only parts that contain a digit do.
    random_part = "".join(
        part for part in re.findall(r"[a-z0-9]+", value.lower()) if re.search(r"\d", part)
    )
    return (
        re.search(r"[a-z]", value.lower()) is not None
        and len(random_part) >= MIN_RANDOM_CHARS
        and len(set(random_part)) >= MIN_DISTINCT_CHARS
    )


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
        elif not is_distinctive(self.value):
            raise ValueError(
                f"value must have at least {MIN_SECRET_LENGTH} characters, no spaces, and a random "
                f"part with letters and digits, for example {SEED_API_KEY}"
            )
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


def _json_values(text: str) -> str | None:
    """Every string value in a JSON body, without the property names. None if not JSON."""
    if len(text) > JSON_PARSE_CHARS or text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        # A list of pairs, not a dict: a dict would drop duplicate names.
        nodes = [json.loads(text, object_pairs_hook=lambda pairs: [value for _, value in pairs])]
    except (ValueError, RecursionError):
        return None
    values = []
    while nodes:
        node = nodes.pop()
        if isinstance(node, list):
            nodes.extend(node)
        elif isinstance(node, str):
            values.append(node)
    return "\n".join(values)


def _query_values(query: str) -> str:
    """Raw values, without the parameter names. A parameter without "=" counts as a value."""
    fields = (field.partition("=") for field in query.split("&"))
    return "\n".join(value if separator else name for name, separator, value in fields)


class TrapRegistry:
    def __init__(self, max_inactive: int = 200) -> None:
        self._max_inactive = max_inactive
        self._inactive: list[str] = []  # token IDs, first deactivated first
        # Values of dropped API keys: old transcripts can still hold them, and reports mask them.
        self._retired_keys: deque[str] = deque(maxlen=MAX_RETIRED_KEYS)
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
        # Active tokens only. The key is the normalized path or the secret itself.
        self._keys = {
            token.id: _match_key(token.type, token.value) for token in self._tokens.values()
        }

    def list(self) -> list[HoneyToken]:
        return [*self._tokens.values()]

    def mint(self, spec: MintTrap) -> HoneyToken:
        value = spec.value or _generate_value(spec.type)
        key = _match_key(spec.type, value)
        if any(
            other == key and self._tokens[token_id].type == spec.type
            for token_id, other in self._keys.items()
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
        self._keys[token.id] = key
        return token

    def deactivate(self, token_id: str, referenced: Collection[str] = ()) -> HoneyToken:
        """Keep the token, so past events still resolve. Raises KeyError if unknown.

        Beyond the limit, the oldest inactive tokens that are not in `referenced` are dropped.
        """
        token = self._tokens[token_id].model_copy(update={"active": False})
        self._tokens[token_id] = token
        if self._keys.pop(token_id, None) is not None:
            self._inactive.append(token_id)
        excess = len(self._inactive) - self._max_inactive
        for old_id in [old_id for old_id in self._inactive if old_id not in referenced]:
            if excess <= 0:
                break
            self._inactive.remove(old_id)
            dropped = self._tokens.pop(old_id)
            if dropped.type is TrapType.API_KEY:
                self._retired_keys.append(dropped.value)
            excess -= 1
        return token

    def retired_keys(self) -> list[str]:
        """API keys that are no longer in list(), up to MAX_RETIRED_KEYS."""
        return [*self._retired_keys]

    def secrets(self) -> list[str]:
        """Active API keys and canary values."""
        return [
            key for token_id, key in self._keys.items()
            if self._tokens[token_id].type not in PATH_TYPES
        ]

    def match(self, probe: Probe) -> HoneyToken | None:
        path = normalize_path(probe.path)
        params = "&".join(probe.query.split("&", MAX_QUERY_PARAMS)[:MAX_QUERY_PARAMS])
        query_paths = {normalize_path(value) for _, value in parse_qsl(params)}
        body = probe.body[:BODY_SCAN_BYTES].decode("utf-8", errors="replace")
        # Newlines keep a value from matching across two fields.
        head = "\n".join((probe.path, _query_values(probe.query), *probe.header_values))
        json_values = _json_values(body)
        if json_values is not None:
            body = json_values
        haystacks = (head, body, unquote_plus(head), unquote_plus(body[:URL_DECODE_CHARS]))

        def hit(trap_type: TrapType, key: str) -> bool:
            if trap_type is TrapType.DECOY_ENDPOINT:
                return path == key or path.startswith(key + "/")
            if trap_type is TrapType.BREADCRUMB_FILE:
                return path == key or key in query_paths
            return any(key in haystack for haystack in haystacks)

        active = [(self._tokens[token_id], key) for token_id, key in self._keys.items()]
        for trap_type in MATCH_ORDER:
            for token, key in active:
                if token.type is trap_type and hit(trap_type, key):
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
    referenced = {event.token_id for event in request.app.state.recent_events}
    try:
        return request.app.state.traps.deactivate(token_id, referenced)
    except KeyError:
        raise HTTPException(404, "Trap not found") from None
