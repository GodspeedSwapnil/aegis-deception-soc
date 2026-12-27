import re
from pathlib import Path

from fastapi.testclient import TestClient

from app import db
from app.main import app

TABLES = ("users", "accounts", "transactions")


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "novapay", "db": "up"}


def test_health_reports_a_missing_database_and_does_not_recreate_it(client, db_path):
    db_path.unlink()
    response = client.get("/health")
    assert response.status_code == 503
    assert response.json()["db"] == "down"
    assert not db_path.exists()


def test_restart_keeps_balances_and_adds_no_rows(db_path, query):
    with TestClient(app):
        before = {table: query(f"SELECT COUNT(*) FROM {table}") for table in TABLES}
        query("UPDATE accounts SET balance_paise = 5 WHERE account_id = 'ACC-9C1T-63518-ZN'")
        dates = query("SELECT entry_id, created_at FROM transactions")
    with TestClient(app):
        assert {table: query(f"SELECT COUNT(*) FROM {table}") for table in TABLES} == before
        assert query("SELECT entry_id, created_at FROM transactions") == dates
        assert query(
            "SELECT balance_paise FROM accounts WHERE account_id = 'ACC-9C1T-63518-ZN'"
        ) == [(5,)]
    assert before["users"] == [(3,)]


def test_default_path_does_not_depend_on_the_working_directory(monkeypatch, tmp_path):
    monkeypatch.delenv("NOVAPAY_DB_PATH", raising=False)
    monkeypatch.chdir(tmp_path)
    assert db.configured_path() == Path(__file__).resolve().parents[1] / "data" / "novapay.db"


def test_passwords_are_stored_hashed(client, query):
    stored = " ".join(row[0] for row in query("SELECT password_hash FROM users"))
    assert not any(user[-1] in stored for user in db.USERS)


def test_landing_page_works_offline_and_behind_the_proxy(client):
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "NovaPay" in response.text and "/robots.txt" in response.text
    links = re.findall(r'(?:href|src)="([^"]*)"', response.text)
    assert links and not any(link.startswith(("/", "http")) for link in links)
