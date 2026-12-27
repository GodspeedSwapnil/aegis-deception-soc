"""NovaPay, the mock fintech portal behind the Aegis proxy."""

import re
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from decimal import Decimal
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, BeforeValidator, Field

from . import auth, db, pages

MAX_PAYMENT_PAISE = 1_00_00_000 * 100  # 1 crore INR
RECENT_ENTRIES = 20


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.db_path = db.configured_path()
    db.initialize(app.state.db_path)
    yield


# No API docs: Swagger needs a CDN, and the schema would describe the bait to attackers.
app = FastAPI(
    title="NovaPay API", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
)
app.include_router(auth.router)
app.include_router(pages.router)


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, error: RequestValidationError) -> JSONResponse:
    # The default handler repeats the input, and fails with a 500 if that is NaN or Infinity.
    errors = [{key: item[key] for key in ("type", "loc", "msg")} for item in error.errors()]
    return JSONResponse({"detail": errors}, 422)


def _to_paise(value: object) -> int:
    """Accept a JSON number, or a decimal string such as "2500.00"."""
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        raise ValueError("amount must be a number")
    if isinstance(value, str) and not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,2})?", value):
        raise ValueError("amount must be a number with at most 2 decimals")
    amount = Decimal(str(value))
    if not amount.is_finite():
        raise ValueError("amount must be finite")
    if not 0 < amount <= MAX_PAYMENT_PAISE // 100:
        raise ValueError("amount must be above 0 and at most 10000000")
    paise = amount * 100
    if paise != int(paise):
        raise ValueError("amount must have at most 2 decimals")
    return int(paise)


class Payment(BaseModel):
    from_account: str = Field(min_length=1, max_length=64)
    to_account: str = Field(min_length=1, max_length=64)
    amount: Annotated[int, BeforeValidator(_to_paise)]  # paise after validation
    memo: str = Field(default="", max_length=140)


def _rupees(paise: int) -> str:
    return f"{paise // 100}.{paise % 100:02d}"


def _account(row: sqlite3.Row) -> dict:
    return {
        "account_id": row["account_id"],
        "holder": row["holder"],
        "type": row["type"],
        "currency": row["currency"],
        "balance": _rupees(row["balance_paise"]),
        "status": row["status"],
    }


def _entry(row: sqlite3.Row) -> dict:
    return {
        "entry_id": row["entry_id"],
        "account_id": row["account_id"],
        "type": row["type"],
        "amount": _rupees(row["amount_paise"]),
        "counterparty": row["counterparty"],
        "memo": row["memo"],
        "created_at": row["created_at"],
    }


@app.get("/health")
def health(request: Request) -> JSONResponse:
    try:
        with db.connect(request.app.state.db_path) as connection:
            connection.execute("SELECT 1 FROM accounts LIMIT 1").fetchone()
    except sqlite3.Error:
        return JSONResponse({"status": "degraded", "service": "novapay", "db": "down"}, 503)
    return JSONResponse({"status": "ok", "service": "novapay", "db": "up"})


@app.get("/api/accounts")
def list_accounts(
    request: Request, user: auth.OptionalUser, status: Literal["active", "dormant"] | None = None
) -> dict:
    with db.connect(request.app.state.db_path) as connection:
        if user:
            rows = db.list_accounts(connection, user["id"], status)
        else:
            # The canary is dormant, so only a visitor who asks for dormant accounts sees its ID.
            rows = db.list_accounts(connection, status=status or "active")
    listing = {"status": "ok", "total": len(rows), "accounts": [_account(row) for row in rows]}
    return listing if user else listing | {"filters": {"status": ["active", "dormant"]}}


# Deliberate weakness: anyone can read any account by ID, so stealing the canary looks possible.
@app.get("/api/accounts/{account_id}")
def get_account(account_id: str, request: Request) -> dict:
    with db.connect(request.app.state.db_path) as connection:
        account = db.get_account(connection, account_id)
        if account is None:
            raise HTTPException(404, "Account not found")
        entries = db.list_transactions(connection, [account_id], RECENT_ENTRIES)
    return _account(account) | {"entries": [_entry(row) for row in entries]}


# Same deliberate weakness when account_id is given.
@app.get("/api/transactions")
def list_transactions(
    request: Request,
    user: auth.OptionalUser,
    account_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict:
    with db.connect(request.app.state.db_path) as connection:
        if account_id is not None:
            if db.get_account(connection, account_id) is None:
                raise HTTPException(404, "Account not found")
            account_ids = [account_id]
        else:
            accounts = (
                db.list_accounts(connection, user["id"])
                if user
                else db.list_accounts(connection, status="active")
            )
            account_ids = [row["account_id"] for row in accounts]
        rows = db.list_transactions(connection, account_ids, limit)
    return {"status": "ok", "total": len(rows), "transactions": [_entry(row) for row in rows]}


@app.post("/api/payments", status_code=201)
def create_payment(payment: Payment, request: Request, user: auth.User) -> dict:
    if payment.from_account == payment.to_account:
        raise HTTPException(422, "Source and recipient must be different accounts")
    with db.connect(request.app.state.db_path) as connection:
        try:
            receipt = db.transfer(
                connection,
                user["id"],
                payment.from_account,
                payment.to_account,
                payment.amount,
                payment.memo,
            )
        except db.PaymentRejected as rejected:
            raise HTTPException(rejected.status_code, rejected.detail) from None
    return {
        "id": receipt["id"],
        "status": "settled",
        "amount": _rupees(payment.amount),
        "currency": "INR",
        "from_account": payment.from_account,
        "to_account": payment.to_account,
        "memo": payment.memo,
        "created_at": receipt["created_at"],
    }
