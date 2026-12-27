import re
import warnings
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from aegis_schemas import (
    Attacker,
    ContainmentMode,
    ContainmentPolicy,
    PolicySetter,
    RequestInfo,
    TarpitRole,
    TarpitTranscript,
    TarpitTurn,
    TrapHitEvent,
    TrapType,
)
from app import ml
from app.decoys import FAKE_ENV
from app.fingerprint import ASSESSMENTS, assess
from app.forensics import (
    EXCERPT_CHARS,
    MAX_TIMELINE,
    MITRE,
    EntryKind,
    Evidence,
    Snapshot,
    build_dossier,
    build_timeline,
    extract_features,
    make_cleaner,
)
from app.main import RECENT_EVENTS, create_app
from app.report import render_html, render_markdown
from app.tarpit import MAX_TURNS
from app.traps import MAX_RETIRED_KEYS, SEED_API_KEY, MintTrap, TrapRegistry
from trap_requests import TRAP_REQUESTS

URL = "/api/forensics/incidents"
FP = "fp_00000000000000aa"
CANARY = "ACC-7F3K-99421-QX"
MASKED_KEY = "****c2e9"
XSS = "<script>alert(1)</script>"
T0 = datetime(2026, 12, 27, 10, 0, tzinfo=timezone.utc)


def make_hit(trap_type, seconds=0.0, fingerprint_id=FP, user_agent="curl/8", **request):
    score, techniques = assess(trap_type)
    fields = {"method": "GET", "path": "/x", "query": "", "body_excerpt": ""} | request
    return TrapHitEvent(
        id=f"evt_{seconds}",
        token_id=f"trap_{trap_type}_01",
        trap_type=trap_type,
        occurred_at=T0 + timedelta(seconds=seconds),
        attacker=Attacker(
            fingerprint_id=fingerprint_id, ip="10.0.0.9", user_agent=user_agent, headers_hash="h"
        ),
        request=RequestInfo(**fields),
        threat_score=score,
        mitre_techniques=techniques,
        detection_latency_ms=0.2,
        action_taken=ContainmentMode.MONITOR,
    )


def make_transcript(contents, step=1.0, start=0.0, ended=None):
    """Turns alternate between attacker and tarpit, one every `step` seconds."""
    return TarpitTranscript(
        id=f"tar_{start}",
        event_id="evt_0",
        fingerprint_id=FP,
        started_at=T0 + timedelta(seconds=start),
        ended_at=None if ended is None else T0 + timedelta(seconds=ended),
        turns=[
            TarpitTurn(
                at=T0 + timedelta(seconds=start + step * index),
                role=TarpitRole.TARPIT if index % 2 else TarpitRole.ATTACKER,
                content=content,
                source=None,
            )
            for index, content in enumerate(contents)
        ],
    )


def make_snapshot(events=(), transcripts=(), events_full=False):
    return Snapshot([*events], events_full, [*transcripts], [], TrapRegistry().list())


def send(client, name, user_agent="curl/8", **extra):
    request = TRAP_REQUESTS[name]
    headers = request.get("headers", {}) | {"User-Agent": user_agent}
    return client.request(**request | {"headers": headers} | extra)


def only_incident(client):
    [incident] = client.get(URL).json()
    return incident


# --- API -----------------------------------------------------------------------------------


def test_no_incidents(client):
    assert client.get(URL).json() == []


def test_normal_traffic_creates_no_incident(client):
    client.get("/proxy/api/accounts")
    assert client.get(URL).json() == []


@pytest.mark.parametrize("fingerprint_id", [FP, "nonsense", "%3Cscript%3E"])
@pytest.mark.parametrize("suffix", ["", "/report", "/report?format=html"])
def test_unknown_fingerprint_is_404(client, fingerprint_id, suffix):
    assert client.get(f"{URL}/{fingerprint_id}{suffix}").status_code == 404


def test_invalid_format_is_422(client):
    send(client, "api_key")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    assert client.get(f"{URL}/{fingerprint_id}/report?format=pdf").status_code == 422


def test_incidents_sort_by_score_then_latest_activity(client):
    for name, agent in [
        ("canary_record", "old-canary"),
        ("decoy_endpoint", "recon"),
        ("api_key", "key"),
        ("canary_record", "new-canary"),
    ]:
        send(client, name, agent)
    client.post(
        "/api/containment", json={"fingerprint_id": FP, "mode": "HARD_BLOCK", "reason": "x"}
    )
    incidents = client.get(URL).json()
    assert [i["user_agent"] for i in incidents] == [
        "new-canary", "old-canary", "key", "recon", None,
    ]
    assert [i["metrics"]["peak_threat_score"] for i in incidents] == [98, 98, 95, 85, 0]


def test_full_dossier(client):
    for name in ("decoy_endpoint", "breadcrumb_file", "api_key", "canary_record"):
        send(client, name)
    client.get("/proxy/api/wallets", headers={"User-Agent": "curl/8"})
    summary = only_incident(client)
    dossier = client.get(f"{URL}/{summary['fingerprint_id']}").json()

    assert summary.items() <= dossier.items()
    assert dossier["attacker_ip"] == "testclient"
    assert dossier["containment"]["mode"] == "TARPIT"
    assert dossier["containment"]["set_by"] == "auto"
    assert dossier["first_seen"] <= dossier["last_seen"]
    assert dossier["evidence_complete"] is True
    metrics = dossier["metrics"]
    assert metrics["trap_hits"] == 4
    assert set(metrics["trap_types"]) == {*TrapType}
    assert metrics["peak_threat_score"] == 98
    assert metrics["tarpit_turns"] == 10
    assert metrics["transcript_status"] == "active"

    ids = [technique["id"] for technique in dossier["mitre_techniques"]]
    assert sorted(ids) == sorted(MITRE)  # each technique once
    timeline = dossier["timeline"]
    assert [e["at"] for e in timeline] == sorted(e["at"] for e in timeline)
    # The cause comes before the containment that it triggered.
    assert [e["kind"] for e in timeline[:5]] == [
        "trap_hit", "containment", "tarpit_opened", "attacker_request", "tarpit_reply",
    ]
    assert dossier["behavior"]["archetype"] == ml.INTRUDER
    actions = " ".join(dossier["recommended_actions"])
    assert "rotate every real secret" in actions and "canary record" in actions


def test_manual_tarpit_without_a_trap_hit(client):
    client.get("/proxy/api/accounts", headers={"User-Agent": "quiet"})
    send(client, "decoy_endpoint", "quiet")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    client.delete(f"/api/containment/{fingerprint_id}")
    client.app.state.recent_events.clear()
    client.app.state.tarpit._transcripts.clear()

    body = {"fingerprint_id": fingerprint_id, "mode": "TARPIT", "reason": "Looks odd"}
    client.post("/api/containment", json=body)
    dossier = client.get(f"{URL}/{fingerprint_id}").json()
    assert dossier["behavior"]["archetype"] == ml.NO_EVIDENCE  # policy only: no behavior to judge
    assert dossier["behavior"]["confidence"] == 0

    client.get("/proxy/api/accounts", headers={"User-Agent": "quiet"})
    dossier = client.get(f"{URL}/{fingerprint_id}").json()
    assert dossier["attacker_ip"] is dossier["user_agent"] is None
    assert dossier["containment"]["reason"] == "Looks odd"
    assert dossier["metrics"]["trap_hits"] == dossier["metrics"]["peak_threat_score"] == 0
    assert dossier["metrics"]["tarpit_turns"] == 2
    assert dossier["mitre_techniques"] == []
    assert dossier["behavior"]["archetype"] == ml.INTRUDER
    for format in ("markdown", "html"):
        report = client.get(f"{URL}/{fingerprint_id}/report?format={format}")
        assert "unknown (no trap hit recorded)" in report.text


def test_release_closes_the_transcript_and_keeps_the_incident(client):
    send(client, "api_key")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    client.delete(f"/api/containment/{fingerprint_id}")
    incident = only_incident(client)
    assert incident["containment"] == {
        "mode": "MONITOR", "set_by": None, "reason": None, "since": None, "expires_at": None,
    }
    assert incident["metrics"]["transcript_status"] == "closed"


def test_expired_policy_counts_as_monitor(client):
    send(client, "api_key")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    state = client.app.state
    expiry = datetime.now(timezone.utc) + timedelta(milliseconds=20)
    state.containment.set(
        fingerprint_id, ContainmentMode.TARPIT, "short", PolicySetter.ANALYST, expiry
    )
    state.tarpit.set_expiry(fingerprint_id, expiry)
    while datetime.now(timezone.utc) <= expiry:
        pass
    incident = only_incident(client)
    assert incident["containment"]["mode"] == "MONITOR"
    assert incident["metrics"]["transcript_status"] == "closed"


def test_reading_forensics_changes_no_state(client):
    send(client, "api_key")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    state = client.app.state

    def snapshot():
        return [*state.recent_events], state.containment.list(), state.tarpit.list()

    before = snapshot()
    client.get(f"{URL}/{fingerprint_id}")
    client.get(f"{URL}/{fingerprint_id}/report?format=html")
    assert snapshot() == before


def test_full_event_buffer_is_reported(client):
    client.app.state.recent_events.extend(
        make_hit(TrapType.DECOY_ENDPOINT, i) for i in range(RECENT_EVENTS + 5)
    )
    dossier = client.get(f"{URL}/{FP}").json()
    assert dossier["evidence_complete"] is False
    assert dossier["metrics"]["trap_hits"] == RECENT_EVENTS
    assert "Older evidence may be missing" in client.get(f"{URL}/{FP}/report").text


def test_openapi_has_no_warnings(app):
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        paths = app.openapi()["paths"]
    assert {URL, URL + "/{fingerprint_id}", URL + "/{fingerprint_id}/report"} <= paths.keys()


# --- Aggregation ---------------------------------------------------------------------------


def test_dwell_time_ignores_idle_time_after_the_last_turn():
    transcripts = [
        make_transcript(["GET /a", "{}", "GET /b"], step=2, ended=9999),
        make_transcript(["GET /a", "{}"], step=3, start=10000),
    ]
    metrics = build_dossier(make_snapshot(transcripts=transcripts), FP).metrics
    assert metrics.tarpit_dwell_seconds == 7
    assert metrics.transcript_status == "active"


def test_timeline_limit_keeps_trap_hits_and_newest_turns():
    hits = [make_hit(TrapType.API_KEY, i) for i in range(50)]
    transcripts = [
        make_transcript([f"GET /{t}-{i}" for i in range(MAX_TURNS)], start=100 + t * 1000)
        for t in range(4)
    ]
    entries, omitted = build_timeline(Evidence(hits, transcripts), str)
    assert len(entries) == MAX_TIMELINE
    assert omitted == 50 + 4 * (MAX_TURNS + 1) - MAX_TIMELINE
    assert sum(entry.kind is EntryKind.TRAP_HIT for entry in entries) == 50
    assert entries[-1].excerpt == f"GET /3-{MAX_TURNS - 1}"
    assert not any(entry.excerpt == "GET /0-0" for entry in entries)


def make_auto_policy(seconds):
    return ContainmentPolicy(
        id="pol_1", fingerprint_id=FP, mode=ContainmentMode.TARPIT, reason="Tripped",
        set_by=PolicySetter.AUTO, created_at=T0 + timedelta(seconds=seconds), expires_at=None,
    )


def test_containment_keeps_its_time_when_the_trigger_was_evicted():
    later = make_hit(TrapType.API_KEY, 60)  # the transcript names evt_0, which is gone
    evidence = Evidence([later], [make_transcript(["GET /a", "{}"], start=1)], make_auto_policy(0))
    entries, _ = build_timeline(evidence, str)
    assert entries[0].kind is EntryKind.CONTAINMENT
    assert entries[0].at == T0


def test_containment_follows_the_hit_that_caused_it():
    hit = make_hit(TrapType.API_KEY, 0.001).model_copy(update={"id": "evt_0"})
    evidence = Evidence([hit], [make_transcript(["GET /a"], start=1)], make_auto_policy(0))
    entries, _ = build_timeline(evidence, str)
    assert [entry.kind for entry in entries[:2]] == [EntryKind.TRAP_HIT, EntryKind.CONTAINMENT]


def test_every_assessed_technique_has_a_description():
    assert {t for _, techniques in ASSESSMENTS.values() for t in techniques} <= MITRE.keys()


# --- Masking -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        SEED_API_KEY,
        SEED_API_KEY.replace("_", "%5F"),
        "".join(f"%{ord(c):02X}" for c in SEED_API_KEY),
        SEED_API_KEY.replace("_", "%255f"),
        SEED_API_KEY.replace("n", "\\u006e"),
        SEED_API_KEY[:9] + "\u200b" + SEED_API_KEY[9:],
        "x" * (EXCERPT_CHARS - 10) + SEED_API_KEY,
    ],
)
def test_honey_key_is_masked_in_every_encoding(text):
    result = make_cleaner(TrapRegistry().list())(text)
    assert MASKED_KEY[:4] in result
    assert "4f9c2b" not in result.lower()


def test_a_key_split_by_the_length_limit_never_shows():
    clean = make_cleaner(TrapRegistry().list())
    encoded = "".join(f"%{ord(c):02X}" for c in SEED_API_KEY)
    for key in (SEED_API_KEY, encoded):
        for padding in range(0, 700, 7):
            # Masking shrinks the repeated keys, which moves later text into the excerpt.
            result = clean("x" * padding + " ".join([key] * 30))
            assert "4f9c" not in result and "%34%66" not in result.lower()


def test_deactivated_and_minted_keys_are_masked():
    registry = TrapRegistry()
    spec = MintTrap(type="api_key", label="a", placement="b", value="partner-9f8e7d6c5b4a")
    registry.deactivate(registry.mint(spec).id)
    assert make_cleaner(registry.list())("k partner-9f8e7d6c5b4a") == "k ****5b4a"


def test_evicted_key_in_a_transcript_stays_masked(client):
    key = "partner-9f8e7d6c5b4a"

    def mint(value):
        body = {"type": "api_key", "label": "a", "placement": "b", "value": value}
        return client.post("/api/traps", json=body).json()["id"]

    send(client, "decoy_endpoint")  # opens the tarpit
    fingerprint_id = only_incident(client)["fingerprint_id"]
    token_id = mint(key)
    client.delete(f"/api/traps/{token_id}")
    # The key is inactive, so only the transcript records it, with no trap hit.
    for path in (key, key.replace("-", "%2D")):
        client.get(f"/proxy/api/{path}", headers={"User-Agent": "curl/8"})
    for i in range(client.app.state.settings.max_inactive_traps):
        client.delete(f"/api/traps/{mint(f'filler-1a2b3c4d{i:04}')}")
    assert token_id not in {token["id"] for token in client.get("/api/traps").json()}

    for path in ("", "/report", "/report?format=html"):
        text = client.get(f"{URL}/{fingerprint_id}{path}").text
        assert "9f8e7d6c" not in text
        assert text.count("****5b4a") == 2


def test_retired_keys_are_bounded_and_only_api_keys():
    registry = TrapRegistry(max_inactive=0)
    for i in range(MAX_RETIRED_KEYS + 1):
        spec = MintTrap(type="api_key", label="a", placement="b", value=f"key-1a2b3c4d{i:05}")
        registry.deactivate(registry.mint(spec).id)
    registry.deactivate("trap_canary_record_01")
    assert len(registry.list()) == 3
    retired = registry.retired_keys()
    assert len(retired) == MAX_RETIRED_KEYS
    assert retired[-1] == f"key-1a2b3c4d{MAX_RETIRED_KEYS:05}"


def test_credentials_are_masked_and_canary_ids_stay():
    clean = make_cleaner(TrapRegistry().list())
    assert clean("curl password=hunter2") == "curl password=[REDACTED]"
    assert CANARY in clean(f"GET /api/accounts?id={CANARY}")
    env = clean(FAKE_ENV)
    assert "Vault-rotated" not in env and MASKED_KEY in env


def test_no_secret_reaches_any_output(client):
    send(client, "breadcrumb_file", f"bot {SEED_API_KEY}")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    headers = {"User-Agent": f"bot {SEED_API_KEY}"}
    client.post(
        "/proxy/api/login", headers=headers, json={"password": "hunter2", "key": SEED_API_KEY}
    )
    client.get(f"/proxy/api/{SEED_API_KEY}/{CANARY}", headers=headers)
    for path in ("", f"/{fingerprint_id}", f"/{fingerprint_id}/report",
                 f"/{fingerprint_id}/report?format=html"):
        text = client.get(URL + path).text
        assert SEED_API_KEY not in text
        assert "hunter2" not in text
        assert "Vault-rotated" not in text
        assert MASKED_KEY in text
        assert path == "" or CANARY in text


# --- ML profiler ---------------------------------------------------------------------------

STYLES = {
    ml.RECON: Evidence(
        [make_hit(t, i * 0.5) for i, t in enumerate(
            [TrapType.DECOY_ENDPOINT, TrapType.BREADCRUMB_FILE] * 6)],
        [make_transcript(["GET /admin", "{}"] * 12, step=0.5)],
    ),
    ml.KEY_ABUSER: Evidence(
        [make_hit(TrapType.API_KEY, i, method="POST", body_excerpt='{"amount": 10}')
         for i in range(8)],
        [make_transcript(["POST /pay\n\n{}", "{}"] * 8)],
    ),
    ml.EXFILTRATOR: Evidence(
        [make_hit(TrapType.CANARY_RECORD, i) for i in range(10)],
        [make_transcript(["GET /accounts", "{}"] * 10)],
    ),
    ml.INTRUDER: Evidence(
        [make_hit(t, i * 30) for i, t in enumerate([*TrapType, TrapType.DECOY_ENDPOINT])],
        [make_transcript(["GET /a", "{}", "POST /b\n\n{}", "{}"] * 6, step=10)],
    ),
}


@pytest.mark.parametrize("archetype", STYLES)
def test_attack_styles_are_classified_and_explained(archetype):
    profile = ml.profiler().profile(extract_features(STYLES[archetype]))
    assert profile.archetype == archetype
    assert profile.confidence > 0.7
    assert 0 <= profile.anomaly_score <= 1
    assert ml.MIN_SIGNALS <= len(profile.top_signals) <= ml.MAX_SIGNALS


@pytest.mark.parametrize(
    ("trap_type", "archetype"),
    [
        (TrapType.DECOY_ENDPOINT, ml.RECON),
        (TrapType.BREADCRUMB_FILE, ml.RECON),
        (TrapType.API_KEY, ml.KEY_ABUSER),
        (TrapType.CANARY_RECORD, ml.EXFILTRATOR),
    ],
)
def test_a_single_hit_is_enough_to_classify(trap_type, archetype):
    evidence = Evidence([make_hit(trap_type)], [make_transcript(["GET /x", "{}"], step=0.5)])
    assert ml.profiler().profile(extract_features(evidence)).archetype == archetype


def test_top_signal_names_the_deciding_behavior():
    def first(archetype):
        return ml.profiler().profile(extract_features(STYLES[archetype])).top_signals[0]

    assert first(ml.KEY_ABUSER) == "100% of trap hits used a stolen honey API key"
    assert first(ml.EXFILTRATOR) == "100% of trap hits touched canary records"
    assert first(ml.RECON) == "100% of trap hits probed decoy paths or bait files"


def test_retraining_gives_identical_profiles():
    features = [extract_features(evidence) for evidence in STYLES.values()]
    first, second = ml.Profiler(), ml.Profiler()
    assert [first.profile(f) for f in features] == [second.profile(f) for f in features]


def test_unusual_session_scores_higher_than_a_typical_one():
    extreme = ml.SessionFeatures(500, 4, 600, 200, 90000, 2000, 7, 98, 0.3, 0.3, 0.4)
    typical = extract_features(STYLES[ml.RECON])
    profile = ml.profiler().profile
    assert profile(extreme).anomaly_score > 0.9 > profile(typical).anomaly_score


def test_model_is_trained_once_per_process(app, upstream):
    with TestClient(app):
        trained = ml.profiler()
    with TestClient(create_app(app.state.settings)):
        assert ml.profiler() is trained
    assert ml.profiler.cache_info().misses == 1


def test_features_come_from_hits_and_turns():
    evidence = Evidence(
        [make_hit(TrapType.API_KEY, 0, body_excerpt="1234"), make_hit(TrapType.API_KEY, 30)],
        [make_transcript(["PUT /x\n\n12", "{}", "GET /y"], step=5)],
    )
    assert extract_features(evidence) == ml.SessionFeatures(
        hit_count=2, distinct_trap_types=1, hits_per_minute=2, tarpit_requests=2,
        dwell_seconds=10, avg_payload_length=1.5, method_diversity=2, peak_threat_score=95,
        decoy_ratio=0, credential_ratio=1, canary_ratio=0,
    )


def test_tarpitted_trap_hit_counts_once_in_the_payload_average(client):
    send(client, "api_key", json=None, content="x" * 90)
    client.post("/proxy/api/other", headers={"User-Agent": "curl/8"}, content="y" * 10)
    # A repeat of the same request is a second request.
    send(client, "api_key", json=None, content="x" * 90)
    state = client.app.state
    evidence = Evidence([*state.recent_events], state.tarpit.list())
    assert len(evidence.hits) == 2 and len(evidence.transcripts[0].turns) == 6
    assert extract_features(evidence).avg_payload_length == pytest.approx((90 + 90 + 10) / 3)


# --- Reports -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "extension", "media_type"),
    [
        ("", "md", "text/markdown"),
        ("?format=markdown", "md", "text/markdown"),
        ("?format=html", "html", "text/html"),
    ],
)
def test_report_download(client, query, extension, media_type):
    send(client, "canary_record")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    response = client.get(
        f"{URL}/{fingerprint_id}/report{query}", headers={"Origin": "http://localhost:3000"}
    )
    assert response.status_code == 200
    assert response.headers["content-type"] == f"{media_type}; charset=utf-8"
    assert response.headers["content-disposition"] == (
        f'attachment; filename="aegis-incident-{fingerprint_id}.{extension}"'
    )
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["access-control-expose-headers"] == "Content-Disposition"
    for expected in (fingerprint_id, CANARY, "T1213", ml.EXFILTRATOR, "Recommended actions"):
        assert expected in response.text


def test_html_escapes_attacker_input(client):
    agent = f'"><img src=x onerror=alert(1)>{XSS}'
    send(client, "decoy_endpoint", agent, url=f"/proxy/api/v1/admin/export-users/{XSS}?q={XSS}")
    client.post("/proxy/api/x", headers={"User-Agent": agent}, content=f"</pre>{XSS}")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    client.post(
        "/api/containment",
        json={"fingerprint_id": fingerprint_id, "mode": "TARPIT", "reason": f"</td>{XSS}"},
    )
    page = client.get(f"{URL}/{fingerprint_id}/report?format=html").text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "&lt;/pre&gt;&lt;script&gt;" in page
    assert "&lt;/td&gt;&lt;script&gt;" in page
    assert "<script" not in page.lower()
    assert "<img" not in page.lower()


def test_html_escapes_a_raw_script_tag_in_every_field():
    hit = make_hit(
        TrapType.API_KEY, user_agent=XSS, method=XSS, path=XSS, query=XSS, body_excerpt=XSS
    )
    snapshot = make_snapshot([hit], [make_transcript([XSS, XSS])])
    page = render_html(build_dossier(snapshot, FP))
    assert "<script" not in page
    assert page.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 7


def test_html_loads_nothing_from_outside(client):
    send(client, "api_key")
    fingerprint_id = only_incident(client)["fingerprint_id"]
    page = client.get(f"{URL}/{fingerprint_id}/report?format=html").text
    assert "default-src 'none'" in page
    assert not re.search(r"https?://|<link|<script|@import|url\(|\ssrc=", page)


def test_markdown_neutralizes_attacker_input():
    attack = f"a```\n\n# Fake heading\n![x](http://evil.test/p.png) | {XSS} \x1b[31m\u202e"
    hit = make_hit(TrapType.API_KEY, user_agent=attack, path=attack, body_excerpt=attack)
    text = render_markdown(build_dossier(make_snapshot([hit], [make_transcript([attack])]), FP))
    assert "\x1b" not in text and "\u202e" not in text
    assert "\n# Fake heading" not in text
    attacked = [line for line in text.splitlines() if "evil.test" in line]
    assert len(attacked) == 3
    for line in attacked:
        # All attacker text is between two fences that are longer than any run inside.
        inside = re.fullmatch(r"[^`]*(?<!`)````(?!`) (.*) ````", line)[1]
        assert "````" not in inside and XSS in inside
