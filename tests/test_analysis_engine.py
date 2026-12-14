"""Unit tests for ados_core.analysis_engine."""
from __future__ import annotations

import math
import unittest

from ados_core.analysis_engine import DiskWatch, compare_sessions, frame_stats, valid


class TestAnalysisEngine(unittest.TestCase):
    def test_valid_filters_non_finite_and_non_numeric(self) -> None:
        self.assertTrue(valid(10))
        self.assertTrue(valid(8.33))
        self.assertFalse(valid(True))
        self.assertFalse(valid(float("nan")))
        self.assertFalse(valid(float("inf")))
        self.assertFalse(valid("8.33"))

    def test_frame_stats_percentiles_and_microstutter_counts(self) -> None:
        frames = [8.33] * 96 + [20.0, 30.0, 55.0, 80.0]
        stats = frame_stats(frames)
        self.assertEqual(stats["median_ms"], 8.33)
        self.assertEqual(stats["frames_over_50ms"], 2)
        self.assertEqual(stats["frames_over_2x_median"], 4)
        self.assertEqual(stats["frames_over_3x_median"], 3)
        self.assertEqual(stats["spike_threshold_ms"], 50)
        self.assertEqual(stats["spike_count"], 2)
        self.assertEqual(stats["spike_pct"], 2.0)
        self.assertIsNotNone(stats["p99_ms"])

    def test_frame_stats_small_sample_omits_p99(self) -> None:
        stats = frame_stats([10.0, 12.0, 11.0, 10.5])
        self.assertIsNone(stats["p99_ms"])
        self.assertEqual(stats["spike_count"], 0)

    def test_frame_stats_rejects_invalid_inputs(self) -> None:
        for bad in ([], [0.0], [-1.0, 8.0], [8.0, math.nan], [8.0, math.inf]):
            with self.assertRaises(ValueError):
                frame_stats(bad)

    def test_compare_sessions_matches_same_application_case_insensitively(self) -> None:
        sessions = [
            {
                "target": "Game.exe",
                "started": "2026-01-02T00:00:00Z",
                "ended": "2026-01-02T00:05:00Z",
                "summary": {"average_fps": 120.0, "low_1": 90.0, "p99_ms": 11.0},
            },
            {
                "target": "other.exe",
                "started": "2026-01-01T12:00:00Z",
                "ended": "2026-01-01T12:05:00Z",
                "summary": {"average_fps": 60.0},
            },
            {
                "target": "game.exe",
                "started": "2026-01-01T00:00:00Z",
                "ended": "2026-01-01T00:05:00Z",
                "summary": {"average_fps": 100.0, "low_1": 80.0, "p99_ms": 12.5},
            },
        ]
        diff = compare_sessions(sessions)
        self.assertIsNotNone(diff)
        assert diff is not None
        self.assertEqual(diff["fps_change_pct"], 20.0)
        self.assertEqual(diff["low_change_pct"], 12.5)
        self.assertEqual(diff["p99_change_pct"], -12.0)

    def test_disk_watch_flags_consecutive_pressure_and_resets_on_stale(self) -> None:
        watch = DiskWatch()
        for ts in (10.0, 20.0, 30.0):
            res = watch.update(
                {
                    "available": True,
                    "stale": False,
                    "paused": False,
                    "updated_at": ts,
                    "data": [{"name": "NVMe0", "active_pct": 95.0, "read_latency_ms": 25.0}],
                }
            )
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["consecutive_high"], 3)
        self.assertTrue(res[0]["pressure_hint"])
        self.assertEqual(watch.update({"available": True, "stale": True, "updated_at": 40.0}), [])


if __name__ == "__main__":
    unittest.main()
