"""Unit tests for ados_core.etw_parser and ados_core.path_guard."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from ados_core.etw_parser import EtwEventAnalyzer, StreamingHistogram, capture_quality
from ados_core.path_guard import PathSecurityError, assert_no_reparse_in_chain


class TestEtwParserAndPathGuard(unittest.TestCase):
    def test_streaming_histogram_percentiles_and_bounds(self) -> None:
        hist = StreamingHistogram()
        for value in [8.0] * 95 + [16.0, 25.0, 40.0, 60.0, 100.0]:
            hist.add(value)
        self.assertEqual(hist.total, 100)
        self.assertAlmostEqual(hist.percentile(0.50), 8.0, delta=1.5)
        self.assertGreaterEqual(hist.percentile(0.99), 50.0)
        self.assertGreaterEqual(hist.percentile(1.0), 90.0)

    def test_etw_event_analyzer_empty_trace_honesty(self) -> None:
        analyzer = EtwEventAnalyzer()
        summary = analyzer.build_summary()
        self.assertEqual(summary["total_events_parsed"], 0)
        self.assertIn("NO_KERNEL_EVENTS_IN_TRACE", summary["coverage_note"])
        self.assertIn("providers_seen", summary)

    def test_etw_event_analyzer_cswitch_and_spike_correlation(self) -> None:
        analyzer = EtwEventAnalyzer()
        analyzer.track_frame_windows(
            [
                {
                    "index": 0,
                    "offset_sec": 1.0,
                    "measured_offset_sec": 1.0,
                    "frametime_ms": 60.0,
                    "frame_time_basis": "CPU_START_TO_NEXT",
                    "frame_boundary_verified": True,
                }
            ]
        )
        analyzer.ingest_dict_event(
            {
                "kind": "CSWITCH",
                "ts_sec": 1.005,
                "cpu": 0,
                "old_pid": 4242,
                "old_tid": 100,
                "new_pid": 4,
                "new_tid": 8,
                "old_state": 5,
                "wait_reason": 6,
            }
        )
        analyzer.ingest_dict_event(
            {
                "kind": "CSWITCH",
                "ts_sec": 1.055,
                "cpu": 0,
                "old_pid": 4,
                "old_tid": 8,
                "new_pid": 4242,
                "new_tid": 100,
                "old_state": 5,
                "wait_reason": 0,
            }
        )
        summary = analyzer.build_summary()
        self.assertGreaterEqual(summary["total_events_parsed"], 2)
        corr = analyzer.correlate_with_spikes(
            [
                {
                    "index": 0,
                    "offset_sec": 1.0,
                    "measured_offset_sec": 1.0,
                    "frametime_ms": 60.0,
                    "frame_time_basis": "CPU_START_TO_NEXT",
                    "frame_boundary_verified": True,
                }
            ]
        )
        self.assertIsInstance(corr, list)

    def test_capture_quality_marks_lossy_and_lossless_traces(self) -> None:
        q_loss = capture_quality(
            events=1000,
            lost=12,
            buffers_lost=0,
            cancelled=False,
            truncated=False,
            time_coverage=99.5,
        )
        self.assertEqual(q_loss["capture_status"], "LOSS_REPORTED")
        self.assertTrue(q_loss["limits_diagnosis"])
        q_ok = capture_quality(
            events=1000,
            lost=0,
            buffers_lost=0,
            cancelled=False,
            truncated=False,
            time_coverage=99.5,
        )
        self.assertEqual(q_ok["capture_status"], "NO_LOSS_REPORTED")
        self.assertFalse(q_ok["limits_diagnosis"])

    def test_path_guard_allows_regular_file_and_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            regular = root / "trace.etl"
            regular.write_bytes(b"")
            assert_no_reparse_in_chain(regular, stop_at=root)

            link = root / "link.etl"
            try:
                os.symlink(regular, link)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation requires elevated privileges on this Windows host.")
            with self.assertRaises(PathSecurityError):
                assert_no_reparse_in_chain(link, stop_at=root)


if __name__ == "__main__":
    unittest.main()
