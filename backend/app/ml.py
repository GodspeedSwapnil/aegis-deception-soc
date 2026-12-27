"""Offline behavioral profiler: classifies an attacker session and explains the result.

The models learn from synthetic sessions, so confidence describes the fit to those profiles, not
accuracy measured on real attacks. Never call this from the proxy.
"""

from collections.abc import Callable
from dataclasses import astuple, dataclass, fields
from functools import lru_cache

import numpy as np
from pydantic import BaseModel, Field
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from aegis_schemas import TrapType

from .fingerprint import assess

RECON = "Automated Recon Scanner"
KEY_ABUSER = "Credential / Key Abuser"
EXFILTRATOR = "Canary Data Exfiltrator"
INTRUDER = "Interactive Intruder"
NO_EVIDENCE = "Insufficient Evidence"

SEED = 1337
SESSIONS_PER_ARCHETYPE = 100
CLASSIFIER_TREES = 25
ANOMALY_TREES = 15
MAX_HITS_PER_MINUTE = 600.0
MIN_SIGNALS, MAX_SIGNALS = 2, 3
MIN_SIGNAL_DROP = 0.02  # confidence lost when a feature is neutralized

TRAP_TYPES = (
    TrapType.DECOY_ENDPOINT,
    TrapType.BREADCRUMB_FILE,
    TrapType.API_KEY,
    TrapType.CANARY_RECORD,
)


@dataclass(frozen=True)
class SessionFeatures:
    hit_count: float
    distinct_trap_types: float
    hits_per_minute: float  # 0 for a single hit
    tarpit_requests: float
    dwell_seconds: float
    avg_payload_length: float
    method_diversity: float
    peak_threat_score: float
    decoy_ratio: float  # decoy endpoints and breadcrumb files
    credential_ratio: float
    canary_ratio: float


# Plain-English wording of each feature, for presenters.
SIGNALS: dict[str, Callable[[float], str]] = {
    "hit_count": lambda v: f"Trap hits in this session: {v:.0f}",
    "distinct_trap_types": lambda v: f"Different trap types triggered: {v:.0f} of 4",
    "hits_per_minute": lambda v: (
        f"Trap hits arrived at {v:.1f} per minute" if v else "No repeated trap hits to time"
    ),
    "tarpit_requests": lambda v: f"Requests sent while in the tarpit: {v:.0f}",
    "dwell_seconds": lambda v: f"Time spent in the tarpit: {v:.0f} seconds",
    "avg_payload_length": lambda v: f"Average request body length: {v:.0f} characters",
    "method_diversity": lambda v: f"Different HTTP methods used: {v:.0f}",
    "peak_threat_score": lambda v: f"Peak threat score: {v:.0f} of 100",
    "decoy_ratio": lambda v: f"{v:.0%} of trap hits probed decoy paths or bait files",
    "credential_ratio": lambda v: f"{v:.0%} of trap hits used a stolen honey API key",
    "canary_ratio": lambda v: f"{v:.0%} of trap hits touched canary records",
}


class BehaviorProfile(BaseModel):
    archetype: str
    confidence: float = Field(ge=0, le=1)
    anomaly_score: float = Field(ge=0, le=1)
    top_signals: list[str]


@dataclass(frozen=True)
class Style:
    """Value ranges that describe one synthetic attack style."""

    type_weights: tuple[float, float, float, float]  # in the order of TRAP_TYPES
    max_hits: int
    hits_per_minute: tuple[float, float]
    tarpit_requests: tuple[int, int]
    seconds_per_request: tuple[float, float]
    payload_length: tuple[float, float]
    methods: tuple[int, int]
    min_types: int = 1


STYLES = {
    RECON: Style((0.55, 0.43, 0.01, 0.01), 40, (20, 600), (0, 60), (0.05, 3), (0, 30), (1, 2)),
    KEY_ABUSER: Style((0.05, 0.1, 0.83, 0.02), 25, (2, 300), (0, 30), (0.05, 8), (0, 400), (1, 3)),
    EXFILTRATOR: Style((0.05, 0.02, 0.05, 0.88), 30, (2, 300), (0, 40), (0.05, 8), (0, 80), (1, 2)),
    INTRUDER: Style(
        (0.25, 0.25, 0.25, 0.25), 15, (0.2, 60), (3, 100), (1, 30), (0, 300), (1, 4), min_types=2
    ),
}
TARPIT_ONLY_SHARE = 0.15  # intruders that an analyst tarpitted before any trap hit


EMPTY_BODY_SHARE = 0.5


def _skewed(rng: np.random.Generator, low: float, high: float) -> float:
    """Log-uniform draw: short and slow sessions are common, long and fast ones are rare."""
    return float(np.expm1(rng.uniform(np.log1p(low), np.log1p(high))))


def _synthetic_session(style: Style, rng: np.random.Generator, tarpit_only: bool) -> tuple:
    counts = np.zeros(4, dtype=int)
    if not tarpit_only:
        hits = round(_skewed(rng, style.min_types, style.max_hits))
        while np.count_nonzero(counts) < style.min_types:
            counts = rng.multinomial(hits, style.type_weights)
    hits = int(counts.sum())
    tarpit_requests = round(_skewed(rng, *style.tarpit_requests))
    present = [trap_type for trap_type, count in zip(TRAP_TYPES, counts) if count]
    share = counts / max(hits, 1)
    return astuple(
        SessionFeatures(
            hit_count=hits,
            distinct_trap_types=len(present),
            hits_per_minute=_skewed(rng, *style.hits_per_minute) if hits > 1 else 0,
            tarpit_requests=tarpit_requests,
            dwell_seconds=tarpit_requests * _skewed(rng, *style.seconds_per_request),
            avg_payload_length=(
                0 if rng.random() < EMPTY_BODY_SHARE else rng.uniform(*style.payload_length)
            ),
            method_diversity=int(rng.integers(*style.methods, endpoint=True)),
            peak_threat_score=max((assess(trap_type)[0] for trap_type in present), default=0),
            decoy_ratio=share[0] + share[1],
            credential_ratio=share[2],
            canary_ratio=share[3],
        )
    )


class Profiler:
    def __init__(self) -> None:
        rng = np.random.default_rng(SEED)
        labels, rows = [], []
        for archetype, style in STYLES.items():
            for index in range(SESSIONS_PER_ARCHETYPE):
                tarpit_only = (
                    archetype == INTRUDER and index < SESSIONS_PER_ARCHETYPE * TARPIT_ONLY_SHARE
                )
                labels.append(archetype)
                rows.append(_synthetic_session(style, rng, tarpit_only))
        samples = np.log1p(np.array(rows, dtype=float))  # counts and durations span decades
        targets = np.array(labels)
        # n_jobs=1: no worker processes or threads that compete with the proxy.
        self._classifier = RandomForestClassifier(
            n_estimators=CLASSIFIER_TREES, max_depth=8, random_state=SEED, n_jobs=1
        ).fit(samples, targets)
        self._anomaly = IsolationForest(
            n_estimators=ANOMALY_TREES, random_state=SEED, n_jobs=1
        ).fit(samples)
        self._reference_scores = self._anomaly.score_samples(samples)
        # For each archetype, a typical value of every feature in the other archetypes.
        self._neutral = {
            archetype: np.median(samples[targets != archetype], axis=0) for archetype in STYLES
        }

    def profile(self, features: SessionFeatures) -> BehaviorProfile:
        values = np.array(astuple(features), dtype=float)
        if not features.hit_count and not features.tarpit_requests:
            return BehaviorProfile(
                archetype=NO_EVIDENCE,
                confidence=0,
                anomaly_score=0,
                top_signals=["No trap hits or tarpit requests recorded for this fingerprint"],
            )
        sample = np.log1p(values)
        probabilities = self._classifier.predict_proba(sample.reshape(1, -1))[0]
        winner = int(probabilities.argmax())
        archetype = str(self._classifier.classes_[winner])

        # Neutralize one feature per row: the confidence lost is how much it drove the result.
        variants = np.tile(sample, (len(sample), 1))
        np.fill_diagonal(variants, self._neutral[archetype])
        drops = probabilities[winner] - self._classifier.predict_proba(variants)[:, winner]
        names = [field.name for field in fields(SessionFeatures)]
        # A ratio of zero only repeats what the other ratios say.
        ranked = [
            i
            for i in np.argsort(-drops, kind="stable")
            if values[i] or not names[i].endswith("_ratio")
        ][:MAX_SIGNALS]
        strong = [i for i in ranked if drops[i] >= MIN_SIGNAL_DROP]

        score = self._anomaly.score_samples(sample.reshape(1, -1))[0]  # lower is more unusual
        return BehaviorProfile(
            archetype=archetype,
            confidence=round(float(probabilities[winner]), 3),
            anomaly_score=round(float(np.mean(self._reference_scores > score)), 3),
            top_signals=[
                SIGNALS[names[i]](values[i])
                for i in (strong if len(strong) >= MIN_SIGNALS else ranked[:MIN_SIGNALS])
            ],
        )


@lru_cache(maxsize=1)
def profiler() -> Profiler:
    """Trained once per process. The app calls this at startup, before it serves traffic."""
    return Profiler()
