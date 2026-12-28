"""Validate the seeded admin decoy in the authorized localhost Aegis demo.

Only the fixed synthetic routes at 127.0.0.1:8000 are requested.
No external targets, arbitrary paths, credentials, scanning, or real data.
"""
from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Any, Callable
from urllib.parse import quote
from uuid import uuid4

import httpx
from rich.console import Console
from rich.table import Table

from .customer_baseline import BaselineError, LOCAL_ORIGIN, expect_ok, get_json

DISCOVERY_PATH = "/proxy/robots.txt"
TARGET_PATH = "/api/v1/admin/export-users"
DECOY_PATH = "/proxy" + TARGET_PATH
EXPECTED_ARCHETYPE = "Automated Recon Scanner"


@dataclass(frozen=True)
class DecoyResult:
    event_id: str
    threat_score: int
    action: str
    policy_mode: str
    latency_ms: float
    transcript_turns: int
    archetype: str


def make_client(user_agent: str) -> httpx.Client:
    return httpx.Client(
        base_url=LOCAL_ORIGIN,
        headers={"User-Agent": user_agent, "Accept": "application/json, text/plain"},
        trust_env=False,
        follow_redirects=False,
        timeout=httpx.Timeout(10.0, connect=3.0),
    )


def read_list(observer: httpx.Client, path: str) -> list[dict[str, Any]]:
    data = get_json(observer, "GET", path)
    if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
        raise BaselineError(f"{path}: invalid response list")
    return data


def event_map(observer: httpx.Client) -> dict[str, dict[str, Any]]:
    result = {}
    for event in read_list(observer, "/api/events"):
        identifier = event.get("id")
        if not isinstance(identifier, str) or not identifier or identifier in result:
            raise BaselineError("SOC event feed contains an invalid event ID")
        result[identifier] = event
    return result


def matching_events(events: dict, old_ids: set[str], user_agent: str) -> list[dict]:
    return [
        event for event_id, event in events.items()
        if event_id not in old_ids
        and isinstance(event.get("attacker"), dict)
        and event["attacker"].get("user_agent") == user_agent
    ]


def verify_event(event: dict) -> str:
    if event.get("trap_type") != "decoy_endpoint":
        raise BaselineError("Expected decoy_endpoint alert type")
    request = event.get("request", {})
    if request.get("method") != "GET" or request.get("path") != TARGET_PATH:
        raise BaselineError("Unexpected route or method in the alert")
    if event.get("action_taken") != "TARPIT":
        raise BaselineError("Expected automatic TARPIT on the seeded trap")
    score = event.get("threat_score")
    if not isinstance(score, int) or not 85 <= score <= 100:
        raise BaselineError("Expected high-severity trap score (85-100)")
    fp = event.get("attacker", {}).get("fingerprint_id")
    if not isinstance(fp, str) or not fp:
        raise BaselineError("Alert has no fingerprint")
    return fp


def demo_get(client: httpx.Client, path: str) -> int:
    if path not in (DISCOVERY_PATH, DECOY_PATH):
        raise BaselineError("Path is outside the fixed demo scenario")
    try:
        response = client.get(path)
    except httpx.RequestError as exc:
        raise BaselineError(f"Local demo request failed ({type(exc).__name__})") from exc
    if response.status_code >= 500:
        raise BaselineError(f"Local demo returned HTTP {response.status_code}")
    return response.status_code


def run_demo(
    observer: httpx.Client,
    demo: httpx.Client,
    user_agent: str,
    *,
    wait: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] = lambda _message: None,
) -> DecoyResult:
    health = expect_ok(get_json(observer, "GET", "/health"), "SOC health")
    if health.get("service") != "backend":
        raise BaselineError("Expected the local Aegis backend")
    before = set(event_map(observer))
    if demo_get(demo, DISCOVERY_PATH) != 200:
        raise BaselineError("Benign fixture request failed")
    wait(0.5)
    if matching_events(event_map(observer), before, user_agent):
        raise BaselineError("Benign fixture request generated an unexpected alert")
    progress("Benign discovery fixture: zero new alerts for this demo")
    status = demo_get(demo, DECOY_PATH)
    progress(f"Synthetic admin decoy interaction: HTTP {status}")
    hits = []
    for _ in range(6):
        hits = matching_events(event_map(observer), before, user_agent)
        if hits:
            break
        wait(0.5)
    if len(hits) != 1:
        raise BaselineError(f"Expected exactly one new correlated alert, got {len(hits)}")
    event = hits[0]
    fp = verify_event(event)
    policies = read_list(observer, "/api/containment")
    active = [policy for policy in policies if policy.get("fingerprint_id") == fp]
    if not any(policy.get("mode") == "TARPIT" and policy.get("set_by") == "auto" for policy in active):
        raise BaselineError("No automatic TARPIT policy for the alert fingerprint")
    progress("Correlated alert and automatic TARPIT policy verified")
    # Two harmless fixed local requests enrich the synthetic containment transcript.
    for _ in range(2):
        wait(0.75)
        demo_get(demo, DISCOVERY_PATH)
    encoded_fp = quote(fp, safe="")
    transcript = get_json(observer, "GET", f"/api/tarpit/transcripts/{encoded_fp}")
    if not isinstance(transcript, dict) or transcript.get("fingerprint_id") != fp:
        raise BaselineError("Unexpected tarpit transcript identity")
    turns = transcript.get("turns")
    if not isinstance(turns, list) or len(turns) < 2:
        raise BaselineError("Containment transcript has fewer than two turns")
    dossier = get_json(observer, "GET", f"/api/forensics/incidents/{encoded_fp}")
    if not isinstance(dossier, dict):
        raise BaselineError("Incident dossier is missing")
    behavior = dossier.get("behavior")
    archetype = behavior.get("archetype") if isinstance(behavior, dict) else None
    if archetype != EXPECTED_ARCHETYPE:
        raise BaselineError(f"Forensics reported archetype {archetype!r}; expected {EXPECTED_ARCHETYPE}")
    return DecoyResult(
        event_id=event["id"],
        threat_score=event["threat_score"],
        action=event["action_taken"],
        policy_mode="TARPIT",
        latency_ms=float(event.get("detection_latency_ms", 0.0)),
        transcript_turns=len(turns),
        archetype=archetype,
    )


def main() -> int:
    console = Console()
    user_agent = f"AegisReconBot/1.0-local-demo-{uuid4().hex[:10]}"
    try:
        with make_client("AegisDecoyObserver/1.0") as observer, make_client(user_agent) as demo:
            result = run_demo(observer, demo, user_agent, progress=console.print)
    except (BaselineError, httpx.HTTPError, ValueError) as exc:
        console.print(f"[red]FAIL: {exc}[/red]")
        return 1
    table = Table(title="Aegis seeded admin-decoy verification")
    table.add_column("Check")
    table.add_column("Result")
    for name, value in (
        ("Alert ID", result.event_id),
        ("Threat score", result.threat_score),
        ("Detection latency (ms)", f"{result.latency_ms:.2f}"),
        ("Automatic policy", result.policy_mode),
        ("Transcript turns", result.transcript_turns),
        ("Forensics archetype", result.archetype),
    ):
        table.add_row(name, str(value))
    console.print(table)
    console.print("[green]PASS: seeded admin decoy generated the expected SOC evidence.[/green]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
