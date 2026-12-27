import shutil
import subprocess
from datetime import datetime

import pytest
from pydantic import ValidationError

from aegis_schemas import ContainmentPolicy
from export import COMBINED, JSON_DIR, ROOT, TS_FILE, build_schemas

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


def test_generated_typescript_matches_the_committed_file(tmp_path):
    cli = ROOT / "node_modules" / "json-schema-to-typescript" / "dist" / "src" / "cli.js"
    node = shutil.which("node")
    if not node or not cli.exists():
        pytest.skip("needs Node and `npm install` in shared/schemas")
    generated = tmp_path / "index.ts"
    subprocess.run(
        [node, str(cli), "-i", str(JSON_DIR / COMBINED), "-o", str(generated)],
        check=True,
        timeout=60,
    )
    # read_text() turns CRLF into LF, so the Git line-ending setting does not matter.
    committed = TS_FILE.read_text(encoding="utf-8")
    assert generated.read_text(encoding="utf-8") == committed, "index.ts is stale: run export.py"
