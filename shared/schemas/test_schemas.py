from datetime import datetime

import pytest
from pydantic import ValidationError

from aegis_schemas import ContainmentPolicy
from export import JSON_DIR, build_schemas

POLICY = {
    "id": "pol_1",
    "fingerprint_id": "fp_1",
    "mode": "TARPIT",
    "reason": "honey key used",
    "set_by": "auto",
    "created_at": "2027-01-14T15:30:00+05:30",
    "expires_at": None,
}


def test_generated_json_matches_models():
    for name, content in build_schemas().items():
        assert (JSON_DIR / name).read_text(encoding="utf-8") == content, f"{name} is stale: run export.py"


def test_timestamps_are_normalised_to_utc():
    policy = ContainmentPolicy(**POLICY)
    assert policy.model_dump(mode="json")["created_at"] == "2027-01-14T10:00:00Z"
    assert policy.schema_version == "1"


@pytest.mark.parametrize(
    "override",
    [{"extra": 1}, {"mode": "BLOCK"}, {"created_at": datetime(2027, 1, 14)}],
)
def test_invalid_payloads_are_rejected(override):
    with pytest.raises(ValidationError):
        ContainmentPolicy(**{**POLICY, **override})
