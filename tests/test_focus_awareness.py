"""Unit tests for ados_core.focus_awareness."""
from __future__ import annotations

import unittest

from ados_core.focus_awareness import (
    classify_frame_states,
    compute_dual_performance_stats,
    validate_focus_reliability,
)


class TestFocusAwareness(unittest.TestCase):
    def _build_session(self) -> tuple[list[dict[str, object]], list[dict[str, object]], float]:
        start_unix = 1700000000.0
        frames: list[dict[str, object]] = []
        t = 0.0
        for idx in range(100):
            if 30 <= idx <= 45:
                ft = 50.0
                pm = "Composed: Flip"
            elif idx == 80:
                ft = 65.0
                pm = "Hardware: Independent Flip"
            else:
                ft = 8.33
                pm = "Hardware: Independent Flip"
            frames.append({"t_offset_sec": round(t, 6), "frametime_ms": ft, "present_mode": pm})
            t += ft / 1000.0
        lost_t = float(frames[29]["t_offset_sec"]) + 0.004
        restored_t = float(frames[46]["t_offset_sec"]) - 0.004
        events = [
            {
                "event_type": "ACTIVE_GAMEPLAY",
                "ts_unix": start_unix,
                "is_target_foreground": True,
                "minimized": False,
                "foreground_exe": "game.exe",
            },
            {
                "event_type": "FOCUS_LOST",
                "ts_unix": start_unix + lost_t,
                "is_target_foreground": False,
                "minimized": False,
                "foreground_exe": "browser.exe",
            },
            {
                "event_type": "FOCUS_RESTORED",
                "ts_unix": start_unix + restored_t,
                "is_target_foreground": True,
                "minimized": False,
                "foreground_exe": "game.exe",
            },
        ]
        return frames, events, start_unix

    def test_separates_alt_tab_frames_while_preserving_real_stutter(self) -> None:
        frames, events, start_unix = self._build_session()
        classified, focus_avail = classify_frame_states(frames, events, session_start_unix=start_unix)
        self.assertTrue(focus_avail)
        self.assertEqual(len(classified), 100)

        dual = compute_dual_performance_stats(frames, events, session_start_unix=start_unix)
        self.assertTrue(dual["focus_data_available"])
        self.assertTrue(dual["focus_reliability"]["reliable"])
        self.assertEqual(dual["clean_gameplay_performance"]["real_stutter_count"], 1)
        self.assertGreater(
            dual["clean_gameplay_performance"]["average_fps"],
            dual["raw_performance"]["average_fps"],
        )

    def test_validate_focus_reliability_flags_missing_events(self) -> None:
        rel = validate_focus_reliability(
            focus_events=[],
            raw_frames=100,
            out_of_focus_sec=0.0,
            hw_flip_out_of_focus=0,
            out_of_focus_frames=0,
        )
        self.assertFalse(rel["reliable"])


if __name__ == "__main__":
    unittest.main()
