# Shared contracts (v1, frozen)

Source of truth: `python/aegis_schemas/models.py`. Never hand-edit `json/` or `ts/`.

Change a contract:

1. Edit `models.py`.
2. Run `python export.py` (first time: `npm install`, and `pip install -e python`).
3. Run `pytest`.
4. Tell the whole team.

Python: `from aegis_schemas import TrapHitEvent`
TypeScript: `import type { TrapHitEvent } from "@shared/index";`
