"""Login sessions. The cookie holds a random token; the database holds only its hash."""

import hashlib
import secrets
import sqlite3
import time
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import db
from .passwords import hash_password, verify_password

# The Aegis fingerprint reads this cookie: SESSION_COOKIE in backend/app/fingerprint.py.
SESSION_COOKIE = "novapay_session"
SESSION_SECONDS = 8 * 60 * 60
# Path=/ because the browser sees this app under /proxy/.
COOKIE_OPTIONS = {"path": "/", "httponly": True, "samesite": "lax"}

# Checked for unknown users, so response time does not reveal which usernames exist.
_UNKNOWN_USER_HASH = hash_password(secrets.token_hex(16))

router = APIRouter(prefix="/api/auth")


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=254)  # username or email
    password: str = Field(min_length=1, max_length=128)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _profile(user: sqlite3.Row) -> dict:
    return {"status": "ok", "user": {key: user[key] for key in ("id", "username", "email", "name")}}


def current_user(request: Request) -> sqlite3.Row | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    with db.connect(request.app.state.db_path) as connection:
        return connection.execute(
            "SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id"
            " WHERE token_hash = ? AND expires_at > ?",
            (_token_hash(token), int(time.time())),
        ).fetchone()


OptionalUser = Annotated[sqlite3.Row | None, Depends(current_user)]


def require_user(user: OptionalUser) -> sqlite3.Row:
    if user is None:
        raise HTTPException(401, "Not authenticated")
    return user


User = Annotated[sqlite3.Row, Depends(require_user)]


@router.post("/login")
def login(credentials: Credentials, request: Request, response: Response) -> dict:
    name = credentials.username.strip().lower()
    with db.connect(request.app.state.db_path) as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?", (name, name)
        ).fetchone()
        stored = user["password_hash"] if user else _UNKNOWN_USER_HASH
        if not verify_password(credentials.password, stored) or user is None:
            raise HTTPException(401, "Invalid username or password")
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with db.write_transaction(connection):
            connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            connection.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (_token_hash(token), user["id"], now + SESSION_SECONDS),
            )
    response.set_cookie(SESSION_COOKIE, token, max_age=SESSION_SECONDS, **COOKIE_OPTIONS)
    return _profile(user)


@router.post("/logout")
def logout(request: Request, response: Response) -> dict[str, str]:
    if token := request.cookies.get(SESSION_COOKIE):
        with db.connect(request.app.state.db_path) as connection:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
    response.delete_cookie(SESSION_COOKIE, **COOKIE_OPTIONS)
    return {"status": "ok"}


@router.get("/me")
def me(user: User) -> dict:
    return _profile(user)
