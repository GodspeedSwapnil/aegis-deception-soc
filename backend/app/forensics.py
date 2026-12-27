"""Incident forensics: one dossier per attacker fingerprint, built on demand from memory.

Endpoints copy references to the state in one step on the event loop. All other work runs in a
worker thread that pauses often: Python runs one thread at a time, so a long report would otherwise
delay proxied requests.
"""

import re
import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import AwareDatetime, BaseModel, TypeAdapter

from aegis_schemas import (
    ContainmentMode,
    ContainmentPolicy,
    HoneyToken,
    PolicySetter,
    TarpitRole,
    TarpitTranscript,
    TrapHitEvent,
    TrapType,
)

from .ml import MAX_HITS_PER_MINUTE, BehaviorProfile, SessionFeatures, profiler
from .report import render_html, render_markdown
from .sanitize import sanitize_body
from .tarpit import MAX_ATTACKER_CHARS, MAX_TRANSCRIPTS, MAX_TURNS

MAX_TIMELINE = 500
EXCERPT_CHARS = 300
MAX_ENCODED_CHAR = 6  # length of \u006e or %25256e: one character of a key in encoded form

WORK_SECONDS = 0.002
PAUSE_SECONDS = 0.001

# Control, zero-width and bidirectional characters, and lone surrogates. Keeps \t and \n.
UNSAFE_CHARS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff]"
)

# technique ID: (tactic, name, explanation). redteam/mitre_mapping.json has no techniques yet,
# and it is not part of the backend image.
MITRE = {
    "T1595.003": (
        "Reconnaissance",
        "Active Scanning: Wordlist Scanning",
        "The attacker guessed or enumerated URLs to find hidden endpoints.",
    ),
    "T1190": (
        "Initial Access",
        "Exploit Public-Facing Application",
        "The attacker tried to use an exposed admin function of the web application.",
    ),
    "T1083": (
        "Discovery",
        "File and Directory Discovery",
        "The attacker looked for backup and configuration files on the server.",
    ),
    "T1552.001": (
        "Credential Access",
        "Unsecured Credentials: Credentials In Files",
        "The attacker requested a file that appears to contain stored passwords and keys.",
    ),
    "T1078": (
        "Initial Access",
        "Valid Accounts",
        "The attacker presented a credential that looks valid, to pass as a trusted client.",
    ),
    "T1552": (
        "Credential Access",
        "Unsecured Credentials",
        "The attacker holds a key that was only available from a leaked source.",
    ),
    "T1213": (
        "Collection",
        "Data from Information Repositories",
        "The attacker requested a specific customer record from the data store.",
    ),
}

CONTAINMENT_STEPS = {
    ContainmentMode.MONITOR: "Contain this fingerprint: it is in MONITOR and can reach the target.",
    ContainmentMode.TARPIT: "Keep the tarpit open while it yields evidence, then set HARD_BLOCK.",
    ContainmentMode.HARD_BLOCK: "Keep HARD_BLOCK, and block the source IP at the network edge.",
}
TRAP_STEPS = {
    TrapType.DECOY_ENDPOINT: (
        "Check that every real admin route requires authentication and an admin role.",
        "Add rate limits for clients that request many unknown paths.",
    ),
    TrapType.BREADCRUMB_FILE: (
        "Remove real backup and .env files from every web-served folder.",
        "Block requests for .env, .bak, .git and .sql files at the web server.",
    ),
    TrapType.API_KEY: (
        "Find where the honey API key leaked, and rotate every real secret stored beside it.",
        "Search the payment API logs for other keys used from the same source IP.",
    ),
    TrapType.CANARY_RECORD: (
        "Find the query or endpoint that exposed the canary record, and fix its access control.",
        "Review reads of nearby customer records to decide whether real data was exposed.",
    ),
}
FINAL_STEP = "Mint new honey tokens to replace the triggered ones: the attacker may know them now."


class EntryKind(StrEnum):
    TRAP_HIT = "trap_hit"
    CONTAINMENT = "containment"
    TARPIT_OPENED = "tarpit_opened"
    ATTACKER_REQUEST = "attacker_request"
    TARPIT_REPLY = "tarpit_reply"
    TARPIT_CLOSED = "tarpit_closed"


TURN_KINDS = {EntryKind.ATTACKER_REQUEST, EntryKind.TARPIT_REPLY}


class TimelineEntry(BaseModel):
    at: AwareDatetime
    kind: EntryKind
    summary: str  # fixed wording, never attacker text
    excerpt: str  # attacker or analyst text: masked, but consumers must still escape it
    trap_type: TrapType | None = None
    threat_score: int | None = None


class Containment(BaseModel):
    mode: ContainmentMode
    set_by: PolicySetter | None  # None: no active policy
    reason: str | None
    since: AwareDatetime | None
    expires_at: AwareDatetime | None


class Metrics(BaseModel):
    trap_hits: int
    trap_types: list[TrapType]
    peak_threat_score: int
    tarpit_turns: int
    tarpit_dwell_seconds: float  # up to the last turn, so an idle transcript adds nothing
    transcript_status: Literal["active", "closed"] | None  # None: never in the tarpit


class IncidentSummary(BaseModel):
    fingerprint_id: str
    attacker_ip: str | None  # None: no trap hit in memory, so the client is unknown
    user_agent: str | None
    containment: Containment
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    metrics: Metrics


class Technique(BaseModel):
    id: str
    tactic: str
    name: str
    explanation: str


class IncidentDossier(IncidentSummary):
    generated_at: AwareDatetime
    evidence_complete: bool  # False: a memory limit was reached, so older evidence may be gone
    behavior: BehaviorProfile
    mitre_techniques: list[Technique]
    timeline: list[TimelineEntry]
    timeline_omitted: int
    recommended_actions: list[str]


SUMMARIES = TypeAdapter(list[IncidentSummary])


@dataclass
class Evidence:
    """Everything in memory about one fingerprint."""

    hits: list[TrapHitEvent] = field(default_factory=list)  # oldest first
    transcripts: list[TarpitTranscript] = field(default_factory=list)  # oldest first
    policy: ContainmentPolicy | None = None


@dataclass(frozen=True)
class Snapshot:
    """References to immutable contracts, so a worker thread can read them safely."""

    events: list[TrapHitEvent]
    events_full: bool
    transcripts: list[TarpitTranscript]  # oldest first
    policies: list[ContainmentPolicy]
    tokens: list[HoneyToken]
    retired_keys: list[str] = field(default_factory=list)  # API keys that left the registry

    def by_fingerprint(self) -> dict[str, Evidence]:
        result: dict[str, Evidence] = {}
        for event in self.events:
            result.setdefault(event.attacker.fingerprint_id, Evidence()).hits.append(event)
        for transcript in self.transcripts:
            result.setdefault(transcript.fingerprint_id, Evidence()).transcripts.append(transcript)
        for policy in self.policies:
            result.setdefault(policy.fingerprint_id, Evidence()).policy = policy
        return result


def take_snapshot(request: Request) -> Snapshot:
    """Must run on the event loop, without an await, so that all parts agree."""
    state = request.app.state
    return Snapshot(
        events=[*state.recent_events],
        events_full=len(state.recent_events) == state.recent_events.maxlen,
        transcripts=state.tarpit.list()[::-1],
        policies=state.containment.list(),
        tokens=state.traps.list(),
        retired_keys=state.traps.retired_keys(),
    )


class Pacer:
    """Lets the event loop run between short stretches of work in a worker thread."""

    def __init__(self) -> None:
        self._resumed = time.perf_counter()

    def pause_if_due(self) -> None:
        if time.perf_counter() - self._resumed >= WORK_SECONDS:
            time.sleep(PAUSE_SECONDS)
            self._resumed = time.perf_counter()


def _encoded(character: str) -> str:
    """Pattern for a character as it is, percent-encoded (also repeatedly) or JSON-escaped."""
    code = f"{ord(character):02x}"
    return f"(?:{re.escape(character)}|%(?:25)*{code}|\\\\+u00{code})"


ENCODED_CHAR = re.compile(r"(?:%(?:25)*|\\+u00)([2-7][0-9a-f])", re.IGNORECASE)


def _decode(text: str) -> str:
    return ENCODED_CHAR.sub(lambda match: chr(int(match[1], 16)), text)


def make_cleaner(
    tokens: Iterable[HoneyToken], retired_keys: Iterable[str] = ()
) -> Callable[[str], str]:
    """Build the function that makes stored text safe to share.

    Honey API keys keep only their last 4 characters. Canary IDs stay visible as evidence.
    """
    tokens = [*tokens]
    keys = {token.value for token in tokens if token.type is TrapType.API_KEY} | {*retired_keys}
    lowered = [(key.lower(), key) for key in keys]
    canaries = [token.value for token in tokens if token.type is TrapType.CANARY_RECORD]
    # Masking is slow, so only a little more text than the excerpt is masked. The cut can split a
    # key, which then goes unrecognized, so the last `tail` characters are never shown.
    tail = MAX_ENCODED_CHAR * max(map(len, keys), default=0)
    limit = EXCERPT_CHARS + 2 * tail

    def clean(text: str) -> str:
        text = UNSAFE_CHARS.sub("", text)
        shortened = len(text) > limit
        text = text[:limit]
        # A plain search finds the few keys that occur, so many keys do not mean many patterns.
        searched = f"{text}\n{_decode(text)}".lower()
        kept = [*canaries]
        for key in [key for lower, key in lowered if lower in searched]:
            mask = f"****{key[-4:]}"
            pattern = "".join(map(_encoded, key))
            text = re.sub(pattern, lambda _: mask, text, flags=re.IGNORECASE | re.ASCII)
            kept.append(mask)
        text = sanitize_body(text.encode(), kept)
        if shortened and tail:
            text = text[:-tail]
        if shortened or len(text) > EXCERPT_CHARS:
            return text[:EXCERPT_CHARS] + "…"
        return text

    return clean


def _dwell_seconds(transcripts: list[TarpitTranscript]) -> float:
    return sum(
        max(0.0, (max(turn.at for turn in t.turns) - t.started_at).total_seconds())
        for t in transcripts
        if t.turns
    )


def summarize(
    fingerprint_id: str, evidence: Evidence, clean: Callable[[str], str]
) -> IncidentSummary:
    hits, transcripts, policy = evidence.hits, evidence.transcripts, evidence.policy
    seen = [hit.occurred_at for hit in hits] + [t.started_at for t in transcripts]
    seen += [turn.at for t in transcripts for turn in t.turns if turn.role is TarpitRole.ATTACKER]
    if not seen:
        seen = [policy.created_at]
    status = None
    if transcripts:
        status = "active" if any(t.ended_at is None for t in transcripts) else "closed"
    return IncidentSummary(
        fingerprint_id=fingerprint_id,
        attacker_ip=clean(hits[-1].attacker.ip) if hits else None,
        user_agent=clean(hits[-1].attacker.user_agent) if hits else None,
        containment=Containment(
            mode=policy.mode if policy else ContainmentMode.MONITOR,
            set_by=policy.set_by if policy else None,
            reason=clean(policy.reason) if policy else None,
            since=policy.created_at if policy else None,
            expires_at=policy.expires_at if policy else None,
        ),
        first_seen=min(seen),
        last_seen=max(seen),
        metrics=Metrics(
            trap_hits=len(hits),
            trap_types=sorted({hit.trap_type for hit in hits}),
            peak_threat_score=max((hit.threat_score for hit in hits), default=0),
            tarpit_turns=sum(len(t.turns) for t in transcripts),
            tarpit_dwell_seconds=round(_dwell_seconds(transcripts), 3),
            transcript_status=status,
        ),
    )


def extract_features(evidence: Evidence) -> SessionFeatures:
    hits = evidence.hits
    requests = [
        turn.content
        for transcript in evidence.transcripts
        for turn in transcript.turns
        if turn.role is TarpitRole.ATTACKER
    ]
    # A tarpit turn reads "METHOD /path?query", then a blank line and the body.
    methods = {hit.request.method for hit in hits} | {text.split(" ", 1)[0] for text in requests}
    # A trap hit that the tarpit answered is also a turn with the same text. Count it once.
    turns_only = Counter(requests) - Counter(_request_line(hit)[:MAX_ATTACKER_CHARS] for hit in hits)
    bodies = [len(hit.request.body_excerpt) for hit in hits]
    bodies += [len(text.partition("\n\n")[2]) for text in turns_only.elements()]
    rate = 0.0
    if len(hits) > 1:
        times = [hit.occurred_at for hit in hits]
        minutes = (max(times) - min(times)).total_seconds() / 60
        rate = MAX_HITS_PER_MINUTE
        if minutes > 0:
            rate = min(rate, (len(hits) - 1) / minutes)

    def share(*trap_types: TrapType) -> float:
        return sum(hit.trap_type in trap_types for hit in hits) / max(len(hits), 1)

    return SessionFeatures(
        hit_count=len(hits),
        distinct_trap_types=len({hit.trap_type for hit in hits}),
        hits_per_minute=rate,
        tarpit_requests=len(requests),
        dwell_seconds=_dwell_seconds(evidence.transcripts),
        avg_payload_length=sum(bodies) / max(len(bodies), 1),
        method_diversity=len(methods),
        peak_threat_score=max((hit.threat_score for hit in hits), default=0),
        decoy_ratio=share(TrapType.DECOY_ENDPOINT, TrapType.BREADCRUMB_FILE),
        credential_ratio=share(TrapType.API_KEY),
        canary_ratio=share(TrapType.CANARY_RECORD),
    )


def _techniques(hits: list[TrapHitEvent]) -> list[Technique]:
    ids = dict.fromkeys(technique for hit in hits for technique in hit.mitre_techniques)
    unknown = ("Unknown", "Unmapped technique", "Look up this ID on attack.mitre.org.")
    return [
        Technique(id=id_, tactic=tactic, name=name, explanation=explanation)
        for id_ in ids
        for tactic, name, explanation in [MITRE.get(id_, unknown)]
    ]


def _request_line(hit: TrapHitEvent) -> str:
    request = hit.request
    query = f"?{request.query}" if request.query else ""
    body = f"\n\n{request.body_excerpt}" if request.body_excerpt else ""
    return f"{request.method} {request.path}{query}{body}"


def build_timeline(
    evidence: Evidence, clean: Callable[[str], str]
) -> tuple[list[TimelineEntry], int]:
    """Return (entries in time order, number of entries left out)."""
    entries = [
        TimelineEntry(
            at=hit.occurred_at,
            kind=EntryKind.TRAP_HIT,
            summary=f"Triggered {hit.trap_type} trap. Action: {hit.action_taken}",
            excerpt=_request_line(hit),
            trap_type=hit.trap_type,
            threat_score=hit.threat_score,
        )
        for hit in evidence.hits
    ]
    if policy := evidence.policy:
        at = policy.created_at
        trigger = next((hit for hit in evidence.hits if hit.occurred_at >= at), None)
        # The proxy sets an automatic policy just before it stamps the hit that caused it. Show
        # the cause first, but only if a transcript confirms the hit: the real one may be evicted.
        if (
            policy.set_by is PolicySetter.AUTO
            and trigger
            and any(t.event_id == trigger.id and t.started_at >= at for t in evidence.transcripts)
        ):
            at = trigger.occurred_at
        entries.append(
            TimelineEntry(
                at=at,
                kind=EntryKind.CONTAINMENT,
                summary=f"{policy.mode} policy set by {policy.set_by}",
                excerpt=policy.reason,
            )
        )
    for transcript in evidence.transcripts:
        entries.append(
            TimelineEntry(
                at=transcript.started_at,
                kind=EntryKind.TARPIT_OPENED,
                summary="Tarpit session opened",
                excerpt="",
            )
        )
        for turn in transcript.turns:
            attacker = turn.role is TarpitRole.ATTACKER
            entries.append(
                TimelineEntry(
                    at=turn.at,
                    kind=EntryKind.ATTACKER_REQUEST if attacker else EntryKind.TARPIT_REPLY,
                    summary="Attacker request in the tarpit"
                    if attacker
                    else f"Fake reply sent (source: {turn.source or 'unknown'})",
                    excerpt=turn.content,
                )
            )
        if transcript.ended_at:
            entries.append(
                TimelineEntry(
                    at=transcript.ended_at,
                    kind=EntryKind.TARPIT_CLOSED,
                    summary="Tarpit session closed",
                    excerpt="",
                )
            )
    entries.sort(key=lambda entry: entry.at)  # stable: equal times keep the order above

    omitted = max(0, len(entries) - MAX_TIMELINE)
    if omitted:
        # Drop the oldest tarpit turns first, then session markers, then hits and policy.
        def importance(index: int) -> int:
            kind = entries[index].kind
            if kind in TURN_KINDS:
                return 0
            return 2 if kind in (EntryKind.TRAP_HIT, EntryKind.CONTAINMENT) else 1

        dropped = set(sorted(range(len(entries)), key=importance)[:omitted])
        entries = [entry for index, entry in enumerate(entries) if index not in dropped]
    pacer = Pacer()
    for entry in entries:  # after the cut, because masking is the expensive part
        entry.excerpt = clean(entry.excerpt)
        pacer.pause_if_due()
    return entries, omitted


def _recommended_actions(summary: IncidentSummary) -> list[str]:
    actions = [CONTAINMENT_STEPS[summary.containment.mode]]
    for trap_type in summary.metrics.trap_types:
        actions += TRAP_STEPS[trap_type]
    if summary.metrics.trap_types:
        actions.append(FINAL_STEP)
    return actions


def list_summaries(snapshot: Snapshot) -> list[IncidentSummary]:
    clean = make_cleaner(snapshot.tokens, snapshot.retired_keys)
    pacer = Pacer()
    summaries = []
    for fingerprint_id, evidence in snapshot.by_fingerprint().items():
        summaries.append(summarize(fingerprint_id, evidence, clean))
        pacer.pause_if_due()
    return sorted(
        summaries, key=lambda s: (s.metrics.peak_threat_score, s.last_seen), reverse=True
    )


def build_dossier(snapshot: Snapshot, fingerprint_id: str) -> IncidentDossier | None:
    evidence = snapshot.by_fingerprint().get(fingerprint_id)
    if evidence is None:
        return None
    clean = make_cleaner(snapshot.tokens, snapshot.retired_keys)
    summary = summarize(fingerprint_id, evidence, clean)
    timeline, omitted = build_timeline(evidence, clean)
    return IncidentDossier(
        **dict(summary),
        generated_at=datetime.now(timezone.utc),
        evidence_complete=not (
            snapshot.events_full
            or len(snapshot.transcripts) >= MAX_TRANSCRIPTS
            or any(len(t.turns) >= MAX_TURNS for t in evidence.transcripts)
        ),
        behavior=profiler().profile(extract_features(evidence)),
        mitre_techniques=_techniques(evidence.hits),
        timeline=timeline,
        timeline_omitted=omitted,
        recommended_actions=_recommended_actions(summary),
    )


router = APIRouter(prefix="/api/forensics/incidents")

RENDERERS = {
    "markdown": (render_markdown, "md", "text/markdown; charset=utf-8"),
    "html": (render_html, "html", "text/html; charset=utf-8"),
}


async def _build(request: Request, render: Callable[[IncidentDossier], str], fp: str) -> str:
    snapshot = take_snapshot(request)

    def work() -> str | None:
        dossier = build_dossier(snapshot, fp)
        return render(dossier) if dossier else None

    content = await run_in_threadpool(work)
    if content is None:
        raise HTTPException(404, "No evidence for this fingerprint")
    return content


# These return a Response, because FastAPI would serialize a model on the event loop.
@router.get("", response_model=list[IncidentSummary])
async def list_incidents(request: Request) -> Response:
    snapshot = take_snapshot(request)
    content = await run_in_threadpool(lambda: SUMMARIES.dump_json(list_summaries(snapshot)))
    return Response(content, media_type="application/json")


@router.get("/{fingerprint_id}", response_model=IncidentDossier)
async def get_incident(fingerprint_id: str, request: Request) -> Response:
    content = await _build(request, IncidentDossier.model_dump_json, fingerprint_id)
    return Response(content, media_type="application/json")


@router.get(
    "/{fingerprint_id}/report",
    response_class=Response,
    responses={200: {"content": {"text/markdown": {}, "text/html": {}}}},
)
async def download_report(
    fingerprint_id: str, request: Request, format: Literal["markdown", "html"] = "markdown"
) -> Response:
    render, extension, media_type = RENDERERS[format]
    content = await _build(request, render, fingerprint_id)
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", fingerprint_id)[:64]
    return Response(
        content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="aegis-incident-{safe_id}.{extension}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
