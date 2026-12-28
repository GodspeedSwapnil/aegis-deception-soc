"""Offline unit tests for fixed Aegis demo fixtures."""
import unittest

import httpx

from redteam.scripts.remaining_demos import (
    BaselineError, LOCAL_ORIGIN, SCENARIOS, STEPS, check_event, request_fixture,
)


class ScenarioTests(unittest.TestCase):
    def test_each_synthetic_case_matches_its_alert(self):
        for scenario in SCENARIOS.values():
            with self.subTest(scenario=scenario.label):
                event = {
                    "trap_type": scenario.trap_type,
                    "request": {"method": "GET", "path": scenario.expected_path},
                    "action_taken": "TARPIT",
                    "threat_score": 95,
                    "attacker": {"fingerprint_id": "mock-fp"},
                }
                self.assertEqual(check_event(scenario, event), "mock-fp")

    def test_unknown_fixture_is_rejected(self):
        with httpx.Client(base_url=LOCAL_ORIGIN, transport=httpx.MockTransport(
            lambda _: self.fail("Unknown fixture must not be sent")
        )) as client:
            with self.assertRaisesRegex(BaselineError, "Unknown"):
                request_fixture(client, "unknown")

    def test_non_local_origin_is_rejected_before_request(self):
        with httpx.Client(base_url="https://example.invalid", transport=httpx.MockTransport(
            lambda _: self.fail("External origin must not be contacted")
        )) as client:
            with self.assertRaisesRegex(BaselineError, "literal local"):
                request_fixture(client, "config")

    def test_all_fixture_paths_are_under_the_mock_proxy(self):
        for step in STEPS.values():
            self.assertTrue(step.path.startswith("/proxy/"))

    def test_wrong_classification_input_fails_validation(self):
        scenario = SCENARIOS["canary"]
        with self.assertRaisesRegex(BaselineError, "Wrong trap type"):
            check_event(scenario, {"trap_type": "decoy_endpoint"})

    def test_combined_uses_the_same_first_trap_and_fixed_followups(self):
        scenario = SCENARIOS["combined"]
        self.assertEqual(scenario.trigger, "admin")
        self.assertEqual(scenario.followup, ("config", "honey", "canary"))


if __name__ == "__main__":
    unittest.main()
