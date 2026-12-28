"""Controlled Aegis localhost fixture demonstrations.

These cases are hard-coded to the team's synthetic Aegis SOC and NovaPay
fixtures. The module has no target URL, arbitrary route, credential, or
network-scanning input. Only the fixed loopback demo is contacted; response
contents and the synthetic honey key are never printed or exported.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import time
from typing import Callable
from urllib.parse import quote
from uuid import uuid4

import httpx
from rich.console import Console
from rich.table import Table

from .admin_decoy_demo import (
    DISCOVERY_PATH, DECOY_PATH, TARGET_PATH, event_map, make_client,
    matching_events, read_list,
)
from .customer_baseline import BaselineError, expect_ok, get_json, LOCAL_ORIGIN

# The exact fake identifiers are the seeded fixtures in the integration handoff.
# They are not live credentials or real customer records.
DEMO_HONEY_TOKEN = "nvp_live_4f9c2b7e8a1d6035c2e9"
DEMO_CANARY_ID = "ACC-7F3K-99421-QX"
CONFIG_PATH = "/backup/.env.production.bak"
CANARY_PATH = "/api/accounts/" + DEMO_CANARY_ID
HONEY_PATH = "/api/accounts"


@dataclass(frozen=True)
class FixtureStep:
    path: str
    params: tuple[tuple[str, str], ...] = ()
    honey_header: bool = False
    marker: str | None = None


# All requests are static, bounded, and routed via the mock SOC proxy.
STEPS = {
    "benign": FixtureStep(DISCOVERY_PATH),
    "admin": FixtureStep(DECOY_PATH),
    "config": FixtureStep("/proxy" + CONFIG_PATH, marker="PAYMENTS_API_KEY"),
    "honey": FixtureStep("/proxy" + HONEY_PATH, honey_header=True),
    "canary_listing": FixtureStep("/proxy/api/accounts", (("status", "dormant"),), marker=DEMO_CANARY_ID),
    "canary": FixtureStep("/proxy" + CANARY_PATH),
}


@dataclass(frozen=True)
class Scenario:
    label: str
    user_agent: str
    preflight: tuple[str, ...]
    trigger: str
    trap_type: str
    expected_path: str
    followup: tuple[str, ...]
    expected_archetype: str
    minimum_turns: int


SCENARIOS = {
    "breadcrumb": Scenario(
        "Breadcrumb config fixture", "AegisEnvDumper", ("benign",),
        "config", "breadcrumb_file", CONFIG_PATH, ("benign", "benign"),
        "Automated Recon Scanner", 6,
    ),
    "apikey": Scenario(
        "Synthetic honey API key fixture", "AegisKeyAbuser", (),
        "honey", "api_key", HONEY_PATH, ("benign", "benign"),
        "Credential / Key Abuser", 6,
    ),
    "canary": Scenario(
        "Synthetic canary-record fixture", "AegisCanaryExfil", ("canary_listing",),
        "canary", "canary_record", CANARY_PATH, ("benign", "benign"),
        "Canary Data Exfiltrator", 6,
    ),
    "combined": Scenario(
        "Combined local containment demo", "AegisCombinedDemo", ("benign",),
        "admin", "decoy_endpoint", TARGET_PATH, ("config", "honey", "canary"),
        "Interactive Intruder", 8,
    ),
}


@dataclass(frozen=True)
class ScenarioResult:
    scenario: str
    alert_id: str
    type: str
    threat_score: int
    latency_ms: float
    action: str
    turns: int
    archetype: str


def request_fixture(
    client: httpx.Client, step_name: str, *, verify_marker: bool = False
) -> int:
    """Request only a named, predeclared local synthetic fixture."""
    if str(client.base_url).rstrip("/") != LOCAL_ORIGIN:
        raise BaselineError("Only the literal local Aegis origin is permitted")
    if step_name not in STEPS:
        raise BaselineError("Unknown synthetic fixture step")
    step = STEPS[step_name]
    headers = {"X-API-Key": DEMO_HONEY_TOKEN} if step.honey_header else {}
    try:
        response = client.get(step.path, params=dict(step.params), headers=headers)
    except httpx.RequestError as exc:
        raise BaselineError(f"{step_name}: local transport error ({type(exc).__name__})") from exc
    if response.status_code >= 500:
        raise BaselineError(f"{step_name}: HTTP {response.status_code}")
    if verify_marker and step.marker and step.marker not in response.text:
        raise BaselineError(f"{step_name}: the expected synthetic fixture marker was missing")
    return response.status_code


def check_event(scenario: Scenario, event: dict) -> str:
    if event.get("trap_type") != scenario.trap_type:
        raise BaselineError(f"Wrong trap type: expected {scenario.trap_type}")
    request = event.get("request")
    if not isinstance(request, dict) or request.get("path") != scenario.expected_path or request.get("method") != "GET":
        raise BaselineError("The alert does not match the fixed demo request")
    if event.get("action_taken") != "TARPIT":
        raise BaselineError("Expected automatic TARPIT")
    score = event.get("threat_score")
    if not isinstance(score, int) or not 85 <= score <= 100:
        raise BaselineError("Expected a trap score between 85 and 100")
    attacker = event.get("attacker")
    fingerprint = attacker.get("fingerprint_id") if isinstance(attacker, dict) else None
    if not isinstance(fingerprint, str) or not fingerprint:
        raise BaselineError("The correlated alert lacks a fingerprint")
    return fingerprint


def run_scenario(
    scenario: Scenario,
    observer: httpx.Client,
    demo: httpx.Client,
    user_agent: str,
    *,
    wait: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] = lambda _message: None,
) -> ScenarioResult:
    health = expect_ok(get_json(observer, "GET", "/health"), "SOC health")
    if health.get("service") != "backend":
        raise BaselineError("Local Aegis backend not detected")
    before = set(event_map(observer))
    for step in scenario.preflight:
        if request_fixture(demo, step, verify_marker=True) != 200:
            raise BaselineError("Benign local fixture returned an unexpected response")
    wait(0.5)
    if matching_events(event_map(observer), before, user_agent):
        raise BaselineError("Benign preflight unexpectedly created a correlated alert")
    progress("Benign preflight: no new correlated alert")
    status = request_fixture(demo, scenario.trigger, verify_marker=scenario.trigger == "config")
    progress(f"Fixed synthetic {scenario.trigger} fixture: HTTP {status}")
    hits = []
    for _ in range(6):
        hits = matching_events(event_map(observer), before, user_agent)
        if hits:
            break
        wait(0.5)
    if len(hits) != 1:
        raise BaselineError(f"Expected one new correlated alert; observed {len(hits)}")
    event = hits[0]
    fp = check_event(scenario, event)
    policies = read_list(observer, "/api/containment")
    if not any(
        p.get("fingerprint_id") == fp and p.get("mode") == "TARPIT" and p.get("set_by") == "auto"
        for p in policies
    ):
        raise BaselineError("Automatic containment policy not found")
    progress(f"Verified {scenario.trap_type} alert and automatic TARPIT")
    for step in scenario.followup:
        wait(0.75)
        request_fixture(demo, step)
    enc = quote(fp, safe="")
    transcript = get_json(observer, "GET", f"/api/tarpit/transcripts/{enc}")
    if not isinstance(transcript, dict) or transcript.get("fingerprint_id") != fp:
        raise BaselineError("Missing or mismatched containment transcript")
    turns = transcript.get("turns")
    if not isinstance(turns, list) or len(turns) < scenario.minimum_turns:
        raise BaselineError(f"Expected at least {scenario.minimum_turns} transcript turns")
    dossier = get_json(observer, "GET", f"/api/forensics/incidents/{enc}")
    behavior = dossier.get("behavior") if isinstance(dossier, dict) else None
    archetype = behavior.get("archetype") if isinstance(behavior, dict) else None
    if archetype != scenario.expected_archetype:
        raise BaselineError(f"Forensics classification {archetype!r}; expected {scenario.expected_archetype}")
    return ScenarioResult(
        scenario=scenario.label, alert_id=event["id"], type=event["trap_type"],
        threat_score=event["threat_score"],
        latency_ms=float(event.get("detection_latency_ms", 0.0)),
        action=event["action_taken"], turns=len(turns), archetype=archetype,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run fixed Aegis localhost fixture validations.")
    parser.add_argument("--scenario", choices=(*SCENARIOS, "all"), default="all")
    args = parser.parse_args()
    chosen = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    console = Console()
    results = Table(title="Aegis local fixture verification")
    for column in ("Scenario", "Trap", "Score", "Latency ms", "Policy", "Turns", "Forensics", "Result"):
        results.add_column(column)
    failed = False
    for key in chosen:
        scenario = SCENARIOS[key]
        user_agent = f"{scenario.user_agent}/1.0-local-demo-{uuid4().hex[:10]}"
        console.print(f"[bold cyan]{scenario.label}[/bold cyan]")
        try:
            with make_client("AegisFixtureObserver/1.0") as observer, make_client(user_agent) as demo:
                result = run_scenario(scenario, observer, demo, user_agent, progress=console.print)
            results.add_row(key, result.type, str(result.threat_score), f"{result.latency_ms:.2f}",
                            result.action, str(result.turns), result.archetype, "[green]PASS[/green]")
        except (BaselineError, httpx.HTTPError, ValueError) as exc:
            failed = True
            console.print(f"[red]FAIL: {exc}[/red]")
            results.add_row(key, "-", "-", "-", "-", "-", "-", "[red]FAIL[/red]")
    console.print(results)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
