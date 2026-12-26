"""Deterministic attacker identity and threat assessment."""

import hashlib
from collections.abc import Sequence

from aegis_schemas import Attacker, TrapType

# These vary between requests from one client, so they would split one attacker into many.
PER_REQUEST_HEADERS = {"authorization", "x-api-key", "cookie", "content-type", "content-length"}

# Provisional until redteam/mitre_mapping.json is filled in.
ASSESSMENTS: dict[TrapType, tuple[int, tuple[str, ...]]] = {
    TrapType.DECOY_ENDPOINT: (85, ("T1595.003", "T1190")),
    TrapType.BREADCRUMB_FILE: (90, ("T1083", "T1552.001")),
    TrapType.API_KEY: (95, ("T1078", "T1552")),
    TrapType.CANARY_RECORD: (98, ("T1213",)),
}


def _sha256(*parts: str) -> str:
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def identify(ip: str, headers: Sequence[tuple[str, str]]) -> Attacker:
    lowered = [(name.lower(), value) for name, value in headers]
    user_agent = next((value for name, value in lowered if name == "user-agent"), "")
    headers_hash = _sha256(*(name for name, _ in lowered if name not in PER_REQUEST_HEADERS))
    return Attacker(
        fingerprint_id="fp_" + _sha256(ip, user_agent, headers_hash)[:16],
        ip=ip,
        user_agent=user_agent,
        headers_hash=headers_hash,
    )


def assess(trap_type: TrapType) -> tuple[int, list[str]]:
    """Return (threat_score, MITRE ATT&CK technique IDs)."""
    score, techniques = ASSESSMENTS[trap_type]
    return score, list(techniques)
