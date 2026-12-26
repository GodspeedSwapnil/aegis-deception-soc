"""Frozen v1 contracts. Source of truth for JSON Schema and TypeScript.

After any change, run `python shared/schemas/export.py`.
"""

from datetime import datetime, timezone
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field

UtcDatetime = Annotated[AwareDatetime, AfterValidator(lambda v: v.astimezone(timezone.utc))]
MitreTechnique = Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]


class TrapType(StrEnum):
    API_KEY = "api_key"
    DECOY_ENDPOINT = "decoy_endpoint"
    CANARY_RECORD = "canary_record"
    BREADCRUMB_FILE = "breadcrumb_file"


class ContainmentMode(StrEnum):
    MONITOR = "MONITOR"
    TARPIT = "TARPIT"
    HARD_BLOCK = "HARD_BLOCK"


class TarpitRole(StrEnum):
    ATTACKER = "attacker"
    TARPIT = "tarpit"


class TarpitSource(StrEnum):
    LLM = "llm"
    CACHE = "cache"


class PolicySetter(StrEnum):
    AUTO = "auto"
    ANALYST = "analyst"


class Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_serialization_defaults_required=True
    )


class VersionedContract(Contract):
    schema_version: Literal["1"] = "1"


class HoneyToken(VersionedContract):
    id: str
    type: TrapType
    value: str
    label: str
    placement: str
    created_at: UtcDatetime
    active: bool


class Attacker(Contract):
    fingerprint_id: str
    ip: str
    user_agent: str
    headers_hash: str


class RequestInfo(Contract):
    method: str
    path: str
    query: str
    body_excerpt: str


class TrapHitEvent(VersionedContract):
    id: str
    token_id: str
    trap_type: TrapType
    occurred_at: UtcDatetime
    attacker: Attacker
    request: RequestInfo
    threat_score: int = Field(ge=0, le=100)
    mitre_techniques: list[MitreTechnique]
    detection_latency_ms: float = Field(ge=0)
    action_taken: ContainmentMode


class TarpitTurn(Contract):
    at: UtcDatetime
    role: TarpitRole
    content: str
    source: TarpitSource | None


class TarpitTranscript(VersionedContract):
    id: str
    event_id: str
    fingerprint_id: str
    started_at: UtcDatetime
    ended_at: UtcDatetime | None
    turns: list[TarpitTurn]


class ContainmentPolicy(VersionedContract):
    id: str
    fingerprint_id: str
    mode: ContainmentMode
    reason: str
    set_by: PolicySetter
    created_at: UtcDatetime
    expires_at: UtcDatetime | None


CONTRACTS: tuple[type[VersionedContract], ...] = (
    HoneyToken,
    TrapHitEvent,
    TarpitTranscript,
    ContainmentPolicy,
)
