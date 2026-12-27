import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db import USERS
from app.main import app

PASSWORDS = {username: password for _, username, _, _, password in USERS}


@pytest.fixture
def db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "novapay.db"
    monkeypatch.setenv("NOVAPAY_DB_PATH", str(path))
    return path


@pytest.fixture
def client(db_path: Path):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def login(client: TestClient):
    def _login(username: str = "a.fernandes") -> TestClient:
        response = client.post(
            "/api/auth/login", json={"username": username, "password": PASSWORDS[username]}
        )
        assert response.status_code == 200
        return client

    return _login


@pytest.fixture
def query(db_path: Path):
    """Run one statement directly on the test database."""

    def _query(sql: str, *args: object) -> list[tuple]:
        db = sqlite3.connect(db_path)
        try:
            with db:
                return db.execute(sql, args).fetchall()
        finally:
            db.close()

    return _query
