SAVINGS = "ACC-9C1T-63518-ZN"
CURRENT = "ACC-5H6P-28834-VW"
MERIDIAN = "ACC-2B8M-41077-LD"


def ids(response):
    return {account["account_id"] for account in response.json()["accounts"]}


def test_customer_sees_only_their_accounts(login):
    response = login().get("/api/accounts")
    assert ids(response) == {SAVINGS, CURRENT}
    assert response.json()["total"] == 2
    assert response.json()["accounts"][0] == {
        "account_id": SAVINGS,
        "holder": "A. Fernandes",
        "type": "savings",
        "currency": "INR",
        "balance": "284310.40",
        "status": "active",
    }


def test_anonymous_directory_lists_active_accounts(client):
    response = client.get("/api/accounts")
    assert response.status_code == 200
    assert len(ids(response)) == 4
    assert {account["status"] for account in response.json()["accounts"]} == {"active"}
    assert client.get("/api/accounts?status=other").status_code == 422


def test_account_detail_is_open_to_anyone(client):
    response = client.get(f"/api/accounts/{MERIDIAN}")
    assert response.status_code == 200
    body = response.json()
    assert (body["holder"], body["balance"]) == ("Meridian Exports LLP", "6120400.00")
    assert body["entries"] and {entry["account_id"] for entry in body["entries"]} == {MERIDIAN}


def test_unknown_account_is_404(client):
    assert client.get("/api/accounts/ACC-0000-00000-XX").status_code == 404
    assert client.get("/api/transactions?account_id=ACC-0000-00000-XX").status_code == 404


def test_transactions_are_newest_first(client):
    entries = client.get("/api/transactions").json()["transactions"]
    dates = [entry["created_at"] for entry in entries]
    assert len(dates) > 5 and dates == sorted(dates, reverse=True)


def test_transactions_scope_filter_and_limit(client, login):
    filtered = client.get(f"/api/transactions?account_id={MERIDIAN}").json()["transactions"]
    assert {entry["account_id"] for entry in filtered} == {MERIDIAN}
    login()
    own = client.get("/api/transactions").json()["transactions"]
    assert {entry["account_id"] for entry in own} == {SAVINGS, CURRENT}
    assert client.get("/api/transactions?limit=1").json()["total"] == 1
    assert client.get("/api/transactions?limit=0").status_code == 422
