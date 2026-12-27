"""SQLite schema, seed data and queries. Money is stored as integer paise."""

import os
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .passwords import hash_password

# Absolute, because uvicorn may be started from the repo root.
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "novapay.db"

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        password_hash TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users (id),
        expires_at INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS accounts (
        account_id TEXT PRIMARY KEY,
        user_id TEXT REFERENCES users (id),
        holder TEXT NOT NULL,
        type TEXT NOT NULL CHECK (type IN ('savings', 'current')),
        currency TEXT NOT NULL DEFAULT 'INR',
        balance_paise INTEGER NOT NULL CHECK (balance_paise >= 0),
        status TEXT NOT NULL CHECK (status IN ('active', 'dormant'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS transactions (
        seq INTEGER PRIMARY KEY,
        entry_id TEXT NOT NULL UNIQUE,
        account_id TEXT NOT NULL REFERENCES accounts (account_id),
        type TEXT NOT NULL CHECK (type IN ('credit', 'debit')),
        amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
        counterparty TEXT NOT NULL,
        memo TEXT NOT NULL,
        payment_id TEXT,
        created_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS transactions_by_account ON transactions (account_id, created_at)",
)

# (id, username, email, name, password). Demo logins, listed in PROGRESS.md.
USERS = (
    ("usr_2001", "a.fernandes", "a.fernandes@novapay.example", "A. Fernandes", "Monsoon#4821"),
    (
        "usr_2002",
        "meridian",
        "accounts@meridian-exports.example",
        "Meridian Exports LLP",
        "Harbour#7350",
    ),
    ("usr_2003", "k.iyer", "k.iyer@novapay.example", "K. Iyer", "Filter#2694"),
)

# Aegis raises an alert when a request contains this ID. It must equal the canary_record seed in
# backend/app/traps.py. Never show it to a customer: opening it would be a false positive.
CANARY_ACCOUNT_ID = "ACC-7F3K-99421-QX"

# (account_id, user_id, holder, type, balance_paise, status). The first, third and canary rows
# repeat FAKE_ACCOUNTS in backend/app/decoys.py, so the tarpit and this app show the same bank.
ACCOUNTS = (
    ("ACC-9C1T-63518-ZN", "usr_2001", "A. Fernandes", "savings", 28431040, "active"),
    ("ACC-5H6P-28834-VW", "usr_2001", "A. Fernandes", "current", 9175025, "active"),
    ("ACC-2B8M-41077-LD", "usr_2002", "Meridian Exports LLP", "current", 612040000, "active"),
    ("ACC-3D9R-70256-MB", "usr_2003", "K. Iyer", "savings", 14268890, "active"),
    (CANARY_ACCOUNT_ID, None, "V. Raghunathan", "savings", 1845020075, "dormant"),
)

# (entry_id, account_id, type, amount_paise, counterparty, memo, days before seeding)
TRANSACTIONS = (
    ("led_90412", "ACC-9C1T-63518-ZN", "credit", 14500000, "Lumen Softworks Pvt Ltd", "NEFT salary credit", 3),
    ("led_90418", "ACC-9C1T-63518-ZN", "debit", 3200000, "S. D'Mello", "IMPS house rent", 2),
    ("led_90425", "ACC-9C1T-63518-ZN", "debit", 184950, "FreshCart Grocers", "UPI groceries", 1),
    ("led_90377", "ACC-9C1T-63518-ZN", "debit", 241300, "City Power Supply", "Electricity bill", 6),
    ("led_90391", "ACC-5H6P-28834-VW", "credit", 4500000, "Northlight Studio", "Invoice 0147", 5),
    ("led_90402", "ACC-5H6P-28834-VW", "debit", 118000, "NovaPay", "Quarterly account fee incl. GST", 4),
    ("led_90360", "ACC-2B8M-41077-LD", "credit", 184000000, "Hansa Trading GmbH", "Inward remittance", 8),
    ("led_90384", "ACC-2B8M-41077-LD", "debit", 62750000, "Konkan Freight Carriers", "RTGS freight settlement", 6),
    ("led_90409", "ACC-2B8M-41077-LD", "debit", 21486000, "GST Payment", "GSTR-3B monthly", 3),
    ("led_90421", "ACC-2B8M-41077-LD", "debit", 4199900, "Packwell Industries", "Vendor payout", 1),
    ("led_90366", "ACC-3D9R-70256-MB", "credit", 9800000, "Vidya Public School", "NEFT salary credit", 7),
    ("led_90398", "ACC-3D9R-70256-MB", "debit", 1000000, "Bluepeak Mutual Fund", "SIP instalment", 5),
    ("led_90423", "ACC-3D9R-70256-MB", "debit", 64900, "MetroRide", "UPI card recharge", 1),
    ("led_88213", CANARY_ACCOUNT_ID, "credit", 25000000, "Treasury Operations", "NEFT settlement", 412),
    ("led_88207", CANARY_ACCOUNT_ID, "debit", 4199900, "Treasury Operations", "Vendor payout", 415),
)


class PaymentRejected(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def configured_path() -> Path:
    return Path(os.getenv("NOVAPAY_DB_PATH") or DEFAULT_DB_PATH).resolve()


def _timestamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def connect(path: Path, create: bool = False) -> Iterator[sqlite3.Connection]:
    """One connection per use: SQLite connections must stay in the thread that opened them."""
    # Without mode=rw, SQLite would replace a missing database with an empty file.
    uri = f"{path.as_uri()}?mode={'rwc' if create else 'rw'}"
    db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5)
    try:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        yield db
    finally:
        db.close()


@contextmanager
def write_transaction(db: sqlite3.Connection) -> Iterator[None]:
    """All or nothing. IMMEDIATE takes the write lock first, so reads inside stay true."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def initialize(path: Path) -> None:
    """Create and seed whatever is missing. Existing rows, such as balances, stay unchanged."""
    path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    with connect(path, create=True) as db, write_transaction(db):
        for statement in SCHEMA:
            db.execute(statement)
        db.executemany(
            "INSERT OR IGNORE INTO users (id, username, email, name, password_hash)"
            " VALUES (?, ?, ?, ?, ?)",
            [(*user, hash_password(password)) for *user, password in USERS],
        )
        db.executemany(
            "INSERT OR IGNORE INTO accounts"
            " (account_id, user_id, holder, type, balance_paise, status) VALUES (?, ?, ?, ?, ?, ?)",
            ACCOUNTS,
        )
        db.executemany(
            "INSERT OR IGNORE INTO transactions"
            " (entry_id, account_id, type, amount_paise, counterparty, memo, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (*entry, _timestamp(now - timedelta(days=days, minutes=37 * number)))
                for number, (*entry, days) in enumerate(TRANSACTIONS)
            ],
        )


def list_accounts(
    db: sqlite3.Connection, user_id: str | None = None, status: str | None = None
) -> list[sqlite3.Row]:
    return db.execute(
        "SELECT * FROM accounts WHERE (:user_id IS NULL OR user_id = :user_id)"
        " AND (:status IS NULL OR status = :status) ORDER BY rowid",
        {"user_id": user_id, "status": status},
    ).fetchall()


def get_account(db: sqlite3.Connection, account_id: str) -> sqlite3.Row | None:
    return db.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()


def list_transactions(
    db: sqlite3.Connection, account_ids: list[str], limit: int
) -> list[sqlite3.Row]:
    """Newest first."""
    marks = ", ".join("?" * len(account_ids))
    return db.execute(
        f"SELECT * FROM transactions WHERE account_id IN ({marks})"
        " ORDER BY created_at DESC, seq DESC LIMIT ?",
        (*account_ids, limit),
    ).fetchall()


def transfer(
    db: sqlite3.Connection, user_id: str, source_id: str, target_id: str, paise: int, memo: str
) -> dict[str, str]:
    """Move money and record both sides, or raise PaymentRejected and change nothing."""
    payment_id = f"pay_{secrets.token_hex(8)}"
    created_at = _timestamp(datetime.now(timezone.utc))
    with write_transaction(db):
        source = get_account(db, source_id)
        # The same answer for a missing account and for someone else's.
        if source is None or source["user_id"] != user_id:
            raise PaymentRejected(404, "Source account not found")
        target = get_account(db, target_id)
        if target is None:
            raise PaymentRejected(404, "Recipient account not found")
        if source["status"] != "active" or target["status"] != "active":
            raise PaymentRejected(409, "Account is not active")
        debit = db.execute(
            "UPDATE accounts SET balance_paise = balance_paise - ?"
            " WHERE account_id = ? AND balance_paise >= ?",
            (paise, source_id, paise),
        )
        if debit.rowcount != 1:
            raise PaymentRejected(409, "Insufficient funds")
        db.execute(
            "UPDATE accounts SET balance_paise = balance_paise + ? WHERE account_id = ?",
            (paise, target_id),
        )
        db.executemany(
            "INSERT INTO transactions (entry_id, account_id, type, amount_paise, counterparty,"
            " memo, payment_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (f"led_{secrets.token_hex(8)}", account_id, kind, paise, other, memo, payment_id,
                 created_at)
                for account_id, kind, other in (
                    (source_id, "debit", target["holder"]),
                    (target_id, "credit", source["holder"]),
                )
            ],
        )
    return {"id": payment_id, "created_at": created_at}
