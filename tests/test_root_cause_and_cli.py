"""Unit tests for ados_core.root_cause and ados_core.cli."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ados_core.cli import main as cli_main
from ados_core.root_cause import (
    EVIDENCE_LEVELS,
    analyze_incident,
    apply_false_positive_guardian,
    rank_root_causes,
    replay_incident,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "examples"


class TestRootCauseAndCli(unittest.TestCase):
    def test_gpu_thermal_throttling_confirmed(self) -> None:
        incident = {
            "trigger_type": "PRESENTMON_SPIKE",
            "target_app": "game.exe",
            "duration_sec": 5.0,
            "before": [{"ts": 1.0, "gpu_temp_c": 75.0, "gpu_thermal_throttling": False, "stale_channels": []}],
            "during": [
                {"ts": 2.0, "gpu_temp_c": 92.0, "gpu_thermal_throttling": True, "frametime_ms": 65.0, "stale_channels": []},
                {"ts": 4.0, "gpu_temp_c": 93.0, "gpu_thermal_throttling": True, "frametime_ms": 70.0, "stale_channels": []},
            ],
            "after": [{"ts": 6.0, "gpu_temp_c": 80.0, "gpu_thermal_throttling": False, "stale_channels": []}],
        }
        report = apply_false_positive_guardian(analyze_incident(incident), incident)
        self.assertEqual(report["category"], "GPU_THERMAL_THROTTLING")
        self.assertEqual(report["evidence_level"], "CONFIRMED")
        self.assertIn(report["evidence_level"], EVIDENCE_LEVELS)

    def test_missing_ring_window_reports_unknown_and_zero_coverage(self) -> None:
        incident = {
            "trigger_type": "PRESENTMON_SPIKE",
            "during": [{"ts": 2.0, "frametime_ms": 95.0, "stale_channels": ["ring_window_not_captured"]}],
        }
        report = apply_false_positive_guardian(analyze_incident(incident), incident)
        self.assertEqual(report["evidence_level"], "UNKNOWN")
        self.assertEqual(report["data_quality"]["coverage"], 0.0)

    def test_false_positive_guardian_downgrades_browser_target(self) -> None:
        incident = {
            "trigger_type": "PRESENTMON_SPIKE",
            "target": "chrome.exe",
            "duration_sec": 1.0,
            "during": [{"ts": 2.0, "frametime_ms": 80.0, "stale_channels": []}],
        }
        raw = {
            "category": "CPU_PRESSURE",
            "evidence_level": "CONFIRMED",
            "duration_sec": 1.0,
            "missing_measurements": [],
        }
        guarded = apply_false_positive_guardian(raw, incident)
        self.assertNotEqual(guarded["evidence_level"], "CONFIRMED")
        self.assertTrue(guarded["false_positive_checks"])

    def test_rank_and_replay_incident(self) -> None:
        incidents = [
            {
                "root_cause": {
                    "category": "DISK_PRESSURE",
                    "affected_component": "Disk",
                    "evidence_level": "POSSIBLE",
                    "probable_cause": "Disk latency spike",
                }
            },
            {
                "root_cause": {
                    "category": "GPU_THERMAL_THROTTLING",
                    "affected_component": "GPU",
                    "evidence_level": "CONFIRMED",
                    "probable_cause": "NVML thermal flag",
                }
            },
        ]
        ranked = rank_root_causes(incidents)
        self.assertGreaterEqual(len(ranked), 2)
        self.assertEqual(ranked[0]["category"], "GPU_THERMAL_THROTTLING")
        replayed = replay_incident({"trigger_type": "PRESENTMON_SPIKE", "during": []})
        self.assertIn("evidence_level", replayed)

    def test_cli_frametimes_focus_and_diagnose_examples(self) -> None:
        for cmd, filename, expected_key in (
            ("frametimes", "sample_frametimes.csv", "metrics"),
            ("focus", "sample_focus_session.json", "dual_stats"),
            ("diagnose", "sample_incident.json", "report"),
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([cmd, str(EXAMPLES_DIR / filename)])
            self.assertEqual(rc, 0, msg=f"CLI failed for {cmd}")
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["command"], cmd)
            self.assertIn(expected_key, payload)


if __name__ == "__main__":
    unittest.main()
