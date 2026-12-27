from concurrent.futures import ThreadPoolExecutor

import pytest

from app.db import CANARY_ACCOUNT_ID

SAVINGS = "ACC-9C1T-63518-ZN"
CURRENT = "ACC-5H6P-28834-VW"
IYER = "ACC-3D9R-70256-MB"


def pay(client, amount=2500, source=SAVINGS, target=IYER, **extra):
    body = {"from_account": source, "to_account": target, "amount": amount, **extra}
    return client.post("/api/payments", json=body)


@pytest.fixture
def ledger(query):
    """Everything a rejected payment must leave unchanged."""
    return lambda: (
        query("SELECT account_id, balance_paise FROM accounts ORDER BY account_id"),
        query("SELECT COUNT(*) FROM transactions"),
    )


def test_payment_moves_money_and_records_both_sides(login, query):
    client = login()
    response = pay(client, "1500.25", memo="Dinner")
    assert response.status_code == 201
    receipt = response.json()
    assert receipt["id"].startswith("pay_")
    assert (receipt["status"], receipt["amount"], receipt["currency"]) == ("settled", "1500.25", "INR")
    assert client.get(f"/api/accounts/{SAVINGS}").json()["balance"] == "282810.15"
    assert client.get(f"/api/accounts/{IYER}").json()["balance"] == "144189.15"
    assert query(
        "SELECT account_id, type, amount_paise, counterparty, memo FROM transactions"
        " WHERE payment_id = ? ORDER BY seq",
        receipt["id"],
    ) == [
        (SAVINGS, "debit", 150025, "K. Iyer", "Dinner"),
        (IYER, "credit", 150025, "A. Fernandes", "Dinner"),
    ]
    assert client.get("/api/transactions").json()["transactions"][0]["memo"] == "Dinner"


@pytest.mark.parametrize(("amount", "paise"), [(1, 100), (0.01, 1), (19.99, 1999), ("10", 1000)])
def test_amounts_convert_exactly(login, query, amount, paise):
    receipt = pay(login(), amount).json()
    assert query(
        "SELECT DISTINCT amount_paise FROM transactions WHERE payment_id = ?", receipt["id"]
    ) == [(paise,)]


@pytest.mark.parametrize(
    "amount",
    ["true", "false", "NaN", "Infinity", "-Infinity", "1e400", "0", "-0.0", "-5", "0.001",
     "10000000.01", "1e308", "9" * 60, "null", "[]", "{}", '""', '"abc"', '"NaN"', '"-5"',
     '"1e3"', '" 10 "', '"1_000"', '"\\u0661"'],
)
def test_invalid_amounts_are_rejected(login, ledger, amount):
    client = login()
    before = ledger()
    body = f'{{"from_account": "{SAVINGS}", "to_account": "{IYER}", "amount": {amount}}}'
    response = client.post(
        "/api/payments", content=body, headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "amount"]
    assert ledger() == before


@pytest.mark.parametrize(
    ("changes", "status", "detail"),
    [
        ({"amount": 284310.41}, 409, "Insufficient funds"),
        ({"target": "ACC-0000-00000-XX"}, 404, "Recipient account not found"),
        ({"source": "ACC-0000-00000-XX"}, 404, "Source account not found"),
        ({"source": IYER, "target": SAVINGS}, 404, "Source account not found"),
        ({"target": CANARY_ACCOUNT_ID}, 409, "Account is not active"),
        ({"target": SAVINGS}, 422, "Source and recipient must be different accounts"),
    ],
)
def test_rejected_payments_change_nothing(login, ledger, changes, status, detail):
    client = login()
    before = ledger()
    response = pay(client, **changes)
    assert (response.status_code, response.json()["detail"]) == (status, detail)
    assert ledger() == before


def test_whole_balance_can_be_spent(login):
    client = login()
    assert pay(client, "284310.40").status_code == 201
    assert client.get(f"/api/accounts/{SAVINGS}").json()["balance"] == "0.00"


def test_login_is_checked_before_the_body(client):
    assert pay(client).status_code == 401
    assert client.post("/api/payments", json={"amount": True}).status_code == 401


def test_failure_halfway_rolls_back_the_debit(login, ledger, query):
    client = login()
    query(
        "CREATE TRIGGER fail_credit BEFORE INSERT ON transactions WHEN NEW.type = 'credit'"
        " BEGIN SELECT RAISE(ABORT, 'disk trouble'); END"
    )
    before = ledger()
    with pytest.raises(Exception, match="disk trouble"):
        pay(client)
    assert ledger() == before


def test_parallel_payments_cannot_overdraw(login, query):
    client = login()
    total = query("SELECT SUM(balance_paise) FROM accounts")
    query("UPDATE accounts SET balance_paise = 100000 WHERE account_id = ?", CURRENT)
    changed_total = query("SELECT SUM(balance_paise) FROM accounts")
    assert changed_total != total
    with ThreadPoolExecutor(8) as pool:
        codes = [*pool.map(lambda _: pay(client, 300, source=CURRENT).status_code, range(8))]
    assert sorted(codes) == [201] * 3 + [409] * 5
    assert query("SELECT balance_paise FROM accounts WHERE account_id = ?", CURRENT) == [(10000,)]
    assert query("SELECT SUM(balance_paise) FROM accounts") == changed_total
