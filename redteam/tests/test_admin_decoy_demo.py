"""Offline unit tests for checking synthetic SOC alert evidence."""
import unittest

from redteam.scripts.admin_decoy_demo import (
    BaselineError, TARGET_PATH, matching_events, verify_event,
)


def synthetic_event():
    return {
        "id": "evt_test",
        "trap_type": "decoy_endpoint",
        "request": {"method": "GET", "path": TARGET_PATH},
        "action_taken": "TARPIT",
        "threat_score": 90,
        "attacker": {"user_agent": "test-demo", "fingerprint_id": "fp_test"},
    }


class DecoyEvidenceTests(unittest.TestCase):
    def test_correct_event(self):
        self.assertEqual(verify_event(synthetic_event()), "fp_test")

    def test_wrong_trap_type_fails(self):
        event = synthetic_event()
        event["trap_type"] = "api_key"
        with self.assertRaisesRegex(BaselineError, "decoy_endpoint"):
            verify_event(event)

    def test_missing_containment_fails(self):
        event = synthetic_event()
        event["action_taken"] = "MONITOR"
        with self.assertRaisesRegex(BaselineError, "TARPIT"):
            verify_event(event)

    def test_matches_only_new_own_alert(self):
        event = synthetic_event()
        other = dict(event, attacker={"user_agent": "unrelated"})
        events = {"old": event, "new": event, "other": other}
        self.assertEqual(matching_events(events, {"old"}, "test-demo"), [event])


if __name__ == "__main__":
    unittest.main()
