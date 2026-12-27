"""Decoy data and the static trap handler. containment.py has the default handler."""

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

# The first account is the seeded canary: asking for it raises another alert.
FAKE_ACCOUNTS = [
    {"account_id": "ACC-7F3K-99421-QX", "holder": "V. Raghunathan", "currency": "INR",
     "balance": "18450200.75", "status": "dormant"},
    {"account_id": "ACC-2B8M-41077-LD", "holder": "Meridian Exports LLP", "currency": "INR",
     "balance": "6120400.00", "status": "active"},
    {"account_id": "ACC-9C1T-63518-ZN", "holder": "A. Fernandes", "currency": "INR",
     "balance": "284310.40", "status": "active"},
]

FAKE_ENTRIES = [
    {"entry_id": "led_88213", "type": "credit", "amount": "250000.00", "memo": "NEFT settlement"},
    {"entry_id": "led_88207", "type": "debit", "amount": "41999.00", "memo": "Vendor payout"},
]

FAKE_PAYMENTS = [
    {"id": "pay_5d20c1", "amount": 41999, "currency": "INR", "status": "settled"},
    {"id": "pay_5d1fb8", "amount": 250000, "currency": "INR", "status": "processing"},
]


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
