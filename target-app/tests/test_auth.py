import pytest

from app.auth import SESSION_COOKIE


@pytest.mark.parametrize(
    "name", ["a.fernandes", "a.fernandes@novapay.example", " A.Fernandes@NovaPay.example "]
)
def test_login_sets_the_session_cookie(client, name):
    response = client.post("/api/auth/login", json={"username": name, "password": "Monsoon#4821"})
    assert response.status_code == 200
    assert response.json()["user"] == {
        "id": "usr_2001",
        "username": "a.fernandes",
        "email": "a.fernandes@novapay.example",
        "name": "A. Fernandes",
    }
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
    assert {"httponly", "samesite=lax", "path=/"} <= attributes
    assert "secure" not in attributes  # the demo runs on plain http


def test_failed_logins_look_the_same(client):
    wrong = client.post("/api/auth/login", json={"username": "k.iyer", "password": "nope"})
    unknown = client.post("/api/auth/login", json={"username": "nobody", "password": "nope"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert "set-cookie" not in wrong.headers


def test_only_the_token_hash_is_stored(login, query):
    token = login().cookies[SESSION_COOKIE]
    [(stored,)] = query("SELECT token_hash FROM sessions")
    assert stored != token and len(stored) == 64


def test_me_needs_a_valid_session(client, login):
    assert client.get("/api/auth/me").status_code == 401
    login("k.iyer")
    assert client.get("/api/auth/me").json()["user"]["username"] == "k.iyer"
    client.cookies.set(SESSION_COOKIE, "forged")
    fresh = client.get("/api/auth/me", headers={"Cookie": f"{SESSION_COOKIE}=forged"})
    assert fresh.status_code == 401


def test_expired_session_is_rejected(login, query):
    client = login()
    query("UPDATE sessions SET expires_at = 1")
    assert client.get("/api/auth/me").status_code == 401


def test_logout_ends_the_session_on_the_server(login, query):
    client = login()
    token = client.cookies[SESSION_COOKIE]
    response = client.post("/api/auth/logout")
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "max-age=0" in cookie and "path=/" in cookie
    assert query("SELECT * FROM sessions") == []
    replay = client.get("/api/auth/me", headers={"Cookie": f"{SESSION_COOKIE}={token}"})
    assert replay.status_code == 401
    assert client.post("/api/auth/logout").status_code == 200
