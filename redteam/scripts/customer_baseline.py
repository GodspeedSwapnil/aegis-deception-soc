"""Verify that ordinary NovaPay customer activity produces no new Aegis alerts.

This runner is intentionally restricted to the local, synthetic demo stack.
It does not submit payments, access arbitrary accounts, or target any remote host.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import os
import time
from typing import Any, Callable

import httpx
from rich.console import Console
from rich.table import Table

LOCAL_ORIGIN = "http://127.0.0.1:8000"
PASSWORD_ENV = "AEGIS_DEMO_PASSWORD"
USER_AGENT = "AegisCustomerBaseline/1.0"


class BaselineError(RuntimeError):
    """The baseline could not be completed or verified."""


@dataclass(frozen=True)
class BaselineResult:
    accounts: int
    transactions: int
    alerts_before: int
    alerts_after: int
    new_alerts: int
    disappeared_alerts: int

    @property
    def passed(self) -> bool:
        return self.new_alerts == 0 and self.disappeared_alerts == 0


def make_client(*, customer: bool) -> httpx.Client:
    ua = USER_AGENT if customer else "AegisBaselineObserver/1.0"
    return httpx.Client(
        base_url=LOCAL_ORIGIN,
        headers={"User-Agent": ua, "Accept": "application/json"},
        timeout=httpx.Timeout(10.0, connect=3.0),
        follow_redirects=False,
        trust_env=False,
    )


def get_json(client: httpx.Client, method: str, path: str, **kwargs: Any) -> Any:
    try:
        response = client.request(method, path, **kwargs)
    except httpx.RequestError as exc:
        raise BaselineError(f"{method} {path}: transport error ({type(exc).__name__})") from exc
    if response.status_code != 200:
        raise BaselineError(f"{method} {path}: expected HTTP 200, got {response.status_code}")
    try:
        return response.json()
    except ValueError as exc:
        raise BaselineError(f"{method} {path}: response was not valid JSON") from exc


def event_ids(observer: httpx.Client) -> set[str]:
    events = get_json(observer, "GET", "/api/events")
    if not isinstance(events, list):
        raise BaselineError("SOC event feed is not a list")
    ids: set[str] = set()
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("id"), str):
            raise BaselineError("SOC event feed contains an invalid event identifier")
        event_id = event["id"]
        if not event_id or event_id in ids:
            raise BaselineError("SOC event feed contains empty or duplicate event identifiers")
        ids.add(event_id)
    return ids


def expect_ok(data: Any, operation: str) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("status") != "ok":
        raise BaselineError(f"{operation}: expected an OK JSON response")
    return data


def list_count(data: Any, key: str) -> int:
    payload = expect_ok(data, key)
    values = payload.get(key)
    if not isinstance(values, list) or payload.get("total") != len(values):
        raise BaselineError(f"{key}: missing list or inconsistent total")
    return len(values)


def run_baseline(
    observer: httpx.Client,
    customer: httpx.Client,
    username: str,
    password: str,
    *,
    wait: Callable[[float], None] = time.sleep,
    progress: Callable[[str], None] = lambda _message: None,
) -> BaselineResult:
    health = expect_ok(get_json(observer, "GET", "/health"), "SOC health")
    if health.get("service") != "backend":
        raise BaselineError("The local endpoint is not the Aegis backend")
    before = event_ids(observer)
    progress(f"Initial SOC event count: {len(before)}")
    session_started = False
    try:
        login = expect_ok(
            get_json(customer, "POST", "/proxy/api/auth/login",
                     json={"username": username, "password": password}),
            "customer login",
        )
        session_started = bool(customer.cookies.get("novapay_session"))
        if not session_started:
            raise BaselineError("Login did not establish the expected NovaPay session")
        if not isinstance(login.get("user"), dict):
            raise BaselineError("Login response is missing the customer profile")
        progress("Normal login: HTTP 200")
        profile = expect_ok(get_json(customer, "GET", "/proxy/api/auth/me"), "customer profile")
        user = profile.get("user")
        if not isinstance(user, dict) or username.strip().lower() not in {
            str(user.get("username", "")).lower(),
            str(user.get("email", "")).lower(),
        }:
            raise BaselineError("Authenticated profile does not match the supplied demo account")
        progress("Authenticated profile: HTTP 200")
        accounts = list_count(
            get_json(customer, "GET", "/proxy/api/accounts", params={"status": "active"}),
            "accounts",
        )
        if accounts < 1:
            raise BaselineError("The seeded demo customer has no active accounts")
        progress(f"Normal account list: HTTP 200 ({accounts} accounts)")
        transactions = list_count(
            get_json(customer, "GET", "/proxy/api/transactions", params={"limit": 10}),
            "transactions",
        )
        progress(f"Normal transaction list: HTTP 200 ({transactions} transactions)")
    finally:
        if session_started:
            expect_ok(get_json(customer, "POST", "/proxy/api/auth/logout"), "customer logout")
            progress("Normal logout: HTTP 200")
    # Allow asynchronous alert delivery to settle without repeatedly polling.
    wait(0.75)
    after = event_ids(observer)
    return BaselineResult(
        accounts=accounts,
        transactions=transactions,
        alerts_before=len(before),
        alerts_after=len(after),
        new_alerts=len(after - before),
        disappeared_alerts=len(before - after),
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify zero new alerts for normal traffic against the local NovaPay demo."
    )
    parser.add_argument("--username", default="a.fernandes", help="Seeded demo username or email")
    args = parser.parse_args()
    console = Console()
    password = os.environ.get(PASSWORD_ENV)
    if not password:
        if not os.isatty(0):
            console.print(f"[red]Set {PASSWORD_ENV} in the environment or run interactively.[/red]")
            return 2
        password = getpass.getpass("Seeded NovaPay demo password: ")
    try:
        with make_client(customer=False) as observer, make_client(customer=True) as customer:
            result = run_baseline(observer, customer, args.username, password, progress=console.print)
    except BaselineError as exc:
        console.print(f"[red]INCONCLUSIVE: {exc}[/red]")
        return 2
    table = Table(title="Aegis customer baseline")
    table.add_column("Check")
    table.add_column("Result", justify="right")
    for name, value in (
        ("SOC alerts before", result.alerts_before),
        ("SOC alerts after", result.alerts_after),
        ("New alerts", result.new_alerts),
        ("Prior alerts missing", result.disappeared_alerts),
    ):
        table.add_row(name, str(value))
    console.print(table)
    if result.new_alerts:
        console.print("[red]FAIL: New alerts appeared during normal customer traffic.[/red]")
        return 1
    if result.disappeared_alerts:
        console.print("[yellow]INCONCLUSIVE: SOC event history changed; repeat on an idle stack.[/yellow]")
        return 2
    console.print("[green]PASS: Zero new SOC alerts during normal customer traffic.[/green]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
