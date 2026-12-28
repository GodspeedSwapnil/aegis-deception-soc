"""Offline tests for the normal-customer baseline (no real network traffic)."""
import unittest

import httpx

from redteam.scripts.customer_baseline import BaselineError, run_baseline


class CustomerBaselineTests(unittest.TestCase):
    def run_fixture(self, *, before_events=None, after_events=None, login_status=200, broken_feed=False):
        events = before_events or []
        paths = []
        user = {"username": "demo", "email": "demo@example.invalid"}
        observer_count = 0

        def observer_handler(request):
            nonlocal observer_count
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "ok", "service": "backend"})
            self.assertEqual(request.url.path, "/api/events")
            observer_count += 1
            if broken_feed:
                return httpx.Response(200, json={"unexpected": True})
            return httpx.Response(200, json=events if observer_count == 1 else (events if after_events is None else after_events))

        def customer_handler(request):
            path = request.url.path
            paths.append(path)
            self.assertEqual(request.url.host, "127.0.0.1")
            if path == "/proxy/api/auth/login":
                if login_status != 200:
                    return httpx.Response(login_status, json={"status": "error"})
                return httpx.Response(200, json={"status": "ok", "user": user},
                                      headers={"Set-Cookie": "novapay_session=mock; Path=/"})
            self.assertIn("novapay_session=mock", request.headers.get("cookie", ""))
            if path == "/proxy/api/auth/me":
                return httpx.Response(200, json={"status": "ok", "user": user})
            if path == "/proxy/api/accounts":
                self.assertEqual(request.url.params.get("status"), "active")
                return httpx.Response(200, json={"status": "ok", "total": 1, "accounts": [{}]})
            if path == "/proxy/api/transactions":
                self.assertEqual(request.url.params.get("limit"), "10")
                return httpx.Response(200, json={"status": "ok", "total": 2, "transactions": [{}, {}]})
            if path == "/proxy/api/auth/logout":
                return httpx.Response(200, json={"status": "ok"})
            self.fail(f"Unexpected customer request: {path}")

        with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(observer_handler)) as observer:
            with httpx.Client(base_url="http://127.0.0.1:8000", transport=httpx.MockTransport(customer_handler)) as customer:
                result = run_baseline(observer, customer, "demo", "mock-password", wait=lambda _: None)
        self.assertEqual(paths, [
            "/proxy/api/auth/login", "/proxy/api/auth/me", "/proxy/api/accounts",
            "/proxy/api/transactions", "/proxy/api/auth/logout",
        ])
        return result

    def test_normal_customer_has_no_new_alerts(self):
        result = self.run_fixture()
        self.assertTrue(result.passed)
        self.assertEqual(result.new_alerts, 0)

    def test_new_alert_fails_baseline(self):
        result = self.run_fixture(after_events=[{"id": "synthetic-alert"}])
        self.assertFalse(result.passed)
        self.assertEqual(result.new_alerts, 1)

    def test_existing_alert_does_not_fail_clean_baseline(self):
        result = self.run_fixture(before_events=[{"id": "old-alert"}])
        self.assertTrue(result.passed)
        self.assertEqual(result.alerts_before, 1)
        self.assertEqual(result.alerts_after, 1)

    def test_missing_history_is_inconclusive(self):
        result = self.run_fixture(before_events=[{"id": "old-alert"}], after_events=[])
        self.assertFalse(result.passed)
        self.assertEqual(result.disappeared_alerts, 1)

    def test_bad_login_is_not_a_pass(self):
        with self.assertRaisesRegex(BaselineError, "401"):
            self.run_fixture(login_status=401)

    def test_invalid_event_feed_is_not_a_pass(self):
        with self.assertRaisesRegex(BaselineError, "not a list"):
            self.run_fixture(broken_feed=True)


if __name__ == "__main__":
    unittest.main()
