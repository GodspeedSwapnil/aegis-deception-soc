"""Regenerate json/*.schema.json and ts/index.ts from the Pydantic models.

Usage: python export.py   (needs `npm install` in this folder for TypeScript)
"""

import json
import subprocess
import sys
from pathlib import Path

from pydantic.json_schema import models_json_schema

from aegis_schemas import CONTRACTS

ROOT = Path(__file__).resolve().parent
JSON_DIR = ROOT / "json"
TS_FILE = ROOT / "ts" / "index.ts"
COMBINED = "aegis.schema.json"


def _strip_property_titles(node):
    """Without this, json2ts emits a named type alias for every field."""
    if isinstance(node, dict):
        for prop in node.get("properties", {}).values():
            prop.pop("title", None)
        for value in node.values():
            _strip_property_titles(value)
    elif isinstance(node, list):
        for value in node:
            _strip_property_titles(value)
    return node


def build_schemas() -> dict[str, str]:
    """Return {filename: file content}."""
    # "serialization" mode marks defaulted fields (schema_version) as required.
    schemas = {
        f"{model.__name__}.schema.json": model.model_json_schema(mode="serialization")
        for model in CONTRACTS
    }
    _, combined = models_json_schema(
        [(model, "serialization") for model in CONTRACTS], title="AegisContracts"
    )
    combined["type"] = "object"
    combined["additionalProperties"] = False
    combined["properties"] = {m.__name__: {"$ref": f"#/$defs/{m.__name__}"} for m in CONTRACTS}
    combined["required"] = [m.__name__ for m in CONTRACTS]
    schemas[COMBINED] = combined
    return {
        name: json.dumps(_strip_property_titles(schema), indent=2) + "\n"
        for name, schema in schemas.items()
    }


def main() -> None:
    JSON_DIR.mkdir(exist_ok=True)
    for name, content in build_schemas().items():
        (JSON_DIR / name).write_text(content, encoding="utf-8", newline="\n")

    cli = ROOT / "node_modules" / "json-schema-to-typescript" / "dist" / "src" / "cli.js"
    if not cli.exists():
        sys.exit("JSON written. TypeScript skipped: run `npm install` in shared/schemas first.")
    TS_FILE.parent.mkdir(exist_ok=True)
    subprocess.run(
        ["node", str(cli), "-i", str(JSON_DIR / COMBINED), "-o", str(TS_FILE)],
        check=True,
    )


if __name__ == "__main__":
    main()
