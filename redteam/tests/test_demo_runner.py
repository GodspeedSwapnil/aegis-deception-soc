"""Offline dispatch and scope tests for the unified local demo CLI."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from redteam import demo_runner


class RunnerTests(unittest.TestCase):
    def test_all_runs_six_in_order(self):
        with patch.object(demo_runner, "run_check", return_value=0) as run:
            self.assertEqual(demo_runner.main(["--scenario", "all"]), 0)
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             ["customer", "recon", "env", "apikey", "canary", "full"])

    def test_baseline_failure_stops_all(self):
        with patch.object(demo_runner, "run_check", return_value=2) as run:
            self.assertEqual(demo_runner.main(["--scenario", "all"]), 2)
            run.assert_called_once_with("customer")

    def test_single_scenario_failure_propagates(self):
        with patch.object(demo_runner, "run_check", return_value=1) as run:
            self.assertEqual(demo_runner.main(["--scenario", "apikey"]), 1)
            run.assert_called_once_with("apikey")

    def test_external_origin_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                demo_runner.parse_args(["--scenario", "full", "--base-url", "https://example.invalid"])

    def test_only_fixed_module_arguments(self):
        with patch.object(demo_runner.subprocess, "run") as run:
            run.return_value.returncode = 0
            self.assertEqual(demo_runner.run_check("env"), 0)
            args = run.call_args.args[0]
            self.assertEqual(args[1:], ["-B", "-m", "redteam.scripts.remaining_demos",
                                       "--scenario", "breadcrumb"])
            self.assertFalse(run.call_args.kwargs["check"])

    def test_mitre_mapping_covers_backend_fixture_labels(self):
        mapping = json.loads((Path(demo_runner.__file__).parent / "mitre_mapping.json").read_text())
        self.assertEqual(mapping, {
            "api_recon_scanner": {"techniques": ["T1595.003", "T1190"]},
            "leaked_key_abuse": {"techniques": ["T1078", "T1552"]},
            "canary_exfiltration": {"techniques": ["T1213"]},
            "path_traversal_bruteforce": {"techniques": ["T1083", "T1552.001"]},
        })

    def test_timeout_returns_inconclusive(self):
        with patch.object(demo_runner.subprocess, "run", side_effect=subprocess.TimeoutExpired("test", 120)):
            self.assertEqual(demo_runner.run_check("recon"), 2)

    def test_launch_failure_returns_inconclusive(self):
        with patch.object(demo_runner.subprocess, "run", side_effect=OSError("test")):
            self.assertEqual(demo_runner.run_check("customer"), 2)


if __name__ == "__main__":
    unittest.main()
