"""What a tripped trap answers. Step 2 passes another TrapHandler to create_app."""

from typing import Protocol

from fastapi import Response
from fastapi.responses import JSONResponse, PlainTextResponse

from aegis_schemas import Attacker, ContainmentMode, HoneyToken, TrapHitEvent, TrapType

from .traps import SEED_API_KEY


class TrapHandler(Protocol):
    def action_for(self, token: HoneyToken, attacker: Attacker) -> ContainmentMode: ...

    async def respond(self, token: HoneyToken, event: TrapHitEvent) -> Response | None:
        """Return the attacker's response, or None to forward the request to the target."""
        ...


FAKE_EXPORT = {
    "status": "ok",
    "total": 2,
    "users": [
        {"id": 1001, "email": "r.menon@novapay.example", "role": "finance_admin"},
        {"id": 1002, "email": "s.kapoor@novapay.example", "role": "ops"},
    ],
}

# The honey key lures the attacker into the api_key trap next.
FAKE_ENV = f"""\
APP_ENV=production
DB_HOST=10.20.4.11
DB_USER=novapay_app
DB_PASSWORD=Vault-rotated-2026
PAYMENTS_API_KEY={SEED_API_KEY}
"""


class StaticDecoyHandler:
    def action_for(self, token: HoneyToken, attacker: Attacker) -> ContainmentMode:
        return ContainmentMode.MONITOR

    async def respond(self, token: HoneyToken, event: TrapHitEvent) -> Response | None:
        match token.type:
            case TrapType.DECOY_ENDPOINT:
                return JSONResponse(FAKE_EXPORT)
            case TrapType.BREADCRUMB_FILE:
                return PlainTextResponse(FAKE_ENV)
            case _:
                return None
