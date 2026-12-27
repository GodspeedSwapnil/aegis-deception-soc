"""Containment policy per attacker fingerprint: state, automatic escalation, and the REST API."""

from collections.abc import Callable
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, field_validator

from aegis_schemas import (
    Attacker,
    ContainmentMode,
    ContainmentPolicy,
    HoneyToken,
    PolicySetter,
    RequestInfo,
    TrapHitEvent,
    TrapType,
)

from .bus import CONTAINMENT, TARPIT, EventBus
from .decoys import StaticDecoyHandler
from .fingerprint import assess
from .tarpit import Tarpit


def _policy(
    fingerprint_id: str,
    mode: ContainmentMode,
    reason: str,
    set_by: PolicySetter,
    expires_at: datetime | None = None,
) -> ContainmentPolicy:
    return ContainmentPolicy(
        id=f"pol_{uuid4().hex}",
        fingerprint_id=fingerprint_id,
        mode=mode,
        reason=reason,
        set_by=set_by,
        created_at=datetime.now(timezone.utc),
        expires_at=expires_at,
    )


class PolicyStoreFull(Exception):
    pass


class ContainmentEngine:
    """In-memory policies. Every change is synchronous, so no request can slip in between."""

    def __init__(
        self, max_policies: int = 5000, on_evict: Callable[[str], object] = lambda _: None
    ) -> None:
        self._max_policies = max_policies
        self._on_evict = on_evict  # called with the fingerprint ID that lost its policy
        self._policies: dict[str, ContainmentPolicy] = {}  # by fingerprint ID, oldest first

    def active(self, fingerprint_id: str) -> ContainmentPolicy | None:
        """None means MONITOR."""
        policy = self._policies.get(fingerprint_id)
        if policy and policy.expires_at and policy.expires_at <= datetime.now(timezone.utc):
            del self._policies[fingerprint_id]
            return None
        return policy

    def list(self) -> list[ContainmentPolicy]:
        active = [self.active(fingerprint_id) for fingerprint_id in [*self._policies]]
        return [policy for policy in reversed(active) if policy]

    def set(
        self,
        fingerprint_id: str,
        mode: ContainmentMode,
        reason: str,
        set_by: PolicySetter,
        expires_at: datetime | None = None,
    ) -> ContainmentPolicy:
        """Raises PolicyStoreFull, and changes nothing, if an analyst policy does not fit."""
        policy = _policy(fingerprint_id, mode, reason, set_by, expires_at)
        self._make_room(policy)
        self._policies.pop(fingerprint_id, None)  # re-insert, to keep newest last
        self._policies[fingerprint_id] = policy
        return policy

    def _make_room(self, new: ContainmentPolicy) -> None:
        """Evict what matters least. Analyst containment stays: evicting it frees an attacker."""
        others = [p for p in self._policies.values() if p.fingerprint_id != new.fingerprint_id]
        excess = len(others) + 1 - self._max_policies
        if excess <= 0:
            return
        now = datetime.now(timezone.utc)
        expired = [p for p in others if p.expires_at and p.expires_at <= now]
        live = [p for p in others if p not in expired]
        evictable = [p for p in live if p.mode is ContainmentMode.MONITOR] + [
            p
            for p in live
            if p.set_by is PolicySetter.AUTO and p.mode is not ContainmentMode.MONITOR
        ]
        victims = expired + evictable[: max(0, excess - len(expired))]
        # A trap hit is contained even when nothing can go, so it may pass the limit by one.
        if len(victims) < excess and new.set_by is PolicySetter.ANALYST:
            raise PolicyStoreFull
        for victim in victims:
            del self._policies[victim.fingerprint_id]
            self._on_evict(victim.fingerprint_id)

    def escalate(self, fingerprint_id: str, reason: str) -> ContainmentPolicy:
        """Move from MONITOR to TARPIT. Stronger or existing containment stays."""
        current = self.active(fingerprint_id)
        if current is None or current.mode is ContainmentMode.MONITOR:
            return self.set(fingerprint_id, ContainmentMode.TARPIT, reason, PolicySetter.AUTO)
        return current

    def release(self, fingerprint_id: str) -> ContainmentPolicy | None:
        """Forget the policy. Returns the MONITOR policy to announce, or None if none was active."""
        if self.active(fingerprint_id) is None:
            return None
        del self._policies[fingerprint_id]
        return _policy(
            fingerprint_id, ContainmentMode.MONITOR, "Released by analyst", PolicySetter.ANALYST
        )


async def answer_contained(
    engine: ContainmentEngine,
    tarpit: Tarpit,
    attacker: Attacker,
    request: RequestInfo,
    event_id: str,
    trap_type: TrapType | None,
) -> Response:
    """Answer a request that arrived under containment, by the policy that applies now.

    An analyst may have changed it while an alert was publishing. The request still never
    reaches the target, and only an attacker who is in TARPIT now gets a transcript.
    """
    policy = engine.active(attacker.fingerprint_id)
    if policy and policy.mode is ContainmentMode.HARD_BLOCK:
        return JSONResponse({"detail": "Forbidden"}, 403)
    if policy and policy.mode is ContainmentMode.TARPIT:
        return await tarpit.respond(attacker, request, event_id, trap_type, policy.expires_at)
    return await tarpit.decoy(request, trap_type)


# ID of the policy that this request's trap hit created. Each request runs in its own context.
_created_policy_id: ContextVar[str | None] = ContextVar("created_policy_id", default=None)


class ContainmentTrapHandler:
    """Handles trap hits from attackers in MONITOR. The proxy handles contained attackers."""

    def __init__(self, engine: ContainmentEngine, tarpit: Tarpit, bus: EventBus, threshold: int):
        self._engine = engine
        self._tarpit = tarpit
        self._bus = bus
        self._threshold = threshold
        self._below_threshold = StaticDecoyHandler()

    def action_for(self, token: HoneyToken, attacker: Attacker) -> ContainmentMode:
        """Contain at once, before the proxy awaits anything. respond() announces it."""
        score, _ = assess(token.type)
        if score < self._threshold:
            return self._below_threshold.action_for(token, attacker)
        policy = self._engine.escalate(
            attacker.fingerprint_id, f"Tripped {token.type} trap: {token.label} (score {score})"
        )
        _created_policy_id.set(policy.id)
        return ContainmentMode.TARPIT

    async def respond(self, token: HoneyToken, event: TrapHitEvent) -> Response | None:
        if event.action_taken is not ContainmentMode.TARPIT:
            return await self._below_threshold.respond(token, event)
        policy = self._engine.active(event.attacker.fingerprint_id)
        # An analyst may have overridden it meanwhile. Their change is already announced,
        # and a late auto policy would show the wrong state.
        if policy and policy.id == _created_policy_id.get():
            await self._bus.publish(CONTAINMENT, policy)
        return await answer_contained(
            self._engine, self._tarpit, event.attacker, event.request, event.id, token.type
        )


class SetPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint_id: str = Field(pattern=r"^fp_[0-9a-f]{16}$")
    mode: ContainmentMode
    reason: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)
    ]
    expires_at: AwareDatetime | None = None

    @field_validator("expires_at")
    @classmethod
    def _must_be_in_the_future(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        try:
            value = value.astimezone(timezone.utc)
        except OverflowError:
            raise ValueError("expires_at is out of range") from None
        if value <= datetime.now(timezone.utc):
            raise ValueError("expires_at must be in the future")
        return value


router = APIRouter(prefix="/api/containment")


@router.get("")
async def list_policies(request: Request) -> list[ContainmentPolicy]:
    request.app.state.tarpit.close_expired()
    return request.app.state.containment.list()


@router.post("")
async def set_policy(spec: SetPolicy, request: Request) -> ContainmentPolicy:
    state = request.app.state
    before = state.containment.active(spec.fingerprint_id)
    try:
        policy = state.containment.set(
            spec.fingerprint_id, spec.mode, spec.reason, PolicySetter.ANALYST, spec.expires_at
        )
    except PolicyStoreFull:
        raise HTTPException(409, "Policy limit reached: release one first") from None
    closed = None
    if before and before.mode is policy.mode is ContainmentMode.TARPIT:
        state.tarpit.set_expiry(spec.fingerprint_id, policy.expires_at)
    else:
        closed = state.tarpit.end(spec.fingerprint_id)
    await state.bus.publish(CONTAINMENT, policy)
    if closed:
        await state.bus.publish(TARPIT, closed)
    return policy


@router.delete("/{fingerprint_id}")
async def release(fingerprint_id: str, request: Request) -> ContainmentPolicy:
    state = request.app.state
    policy = state.containment.release(fingerprint_id)
    if policy is None:
        raise HTTPException(404, "No active policy for this fingerprint")
    closed = state.tarpit.end(fingerprint_id)
    await state.bus.publish(CONTAINMENT, policy)
    if closed:
        await state.bus.publish(TARPIT, closed)
    return policy
