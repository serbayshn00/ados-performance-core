"""Unit tests for ados_core.etw_capture_quality."""
from __future__ import annotations

import unittest

from ados_core.etw_capture_quality import (
    capture_evidence,
    lifecycle,
    presentmon_integrity,
    summarize_overhead,
)

_SESSION_ID = "ADOS-UNIFIED-0123456789abcdef0123456789abcdef"
_SESSION_GUID = "12345678-1234-1234-1234-123456789abc"


class TestEtwCaptureQuality(unittest.TestCase):
    def test_presentmon_integrity_verifies_lossless_final_stop(self) -> None:
        obs = {"session_id": _SESSION_ID, "presentmon_integrity_required": True}
        live = {
            "presentmon_integrity_version": 2,
            "presentmon_name": _SESSION_ID,
            "samples": [
                {
                    "presentmon_session": {
                        "name": _SESSION_ID,
                        "error": 0,
                        "session_guid": _SESSION_GUID,
                        "events_lost": 0,
                        "log_buffers_lost": 0,
                        "realtime_buffers_lost": 0,
                    }
                }
            ],
            "presentmon_final_kernel": {
                "name": _SESSION_ID,
                "error": 0,
                "session_guid": _SESSION_GUID,
                "events_lost": 0,
                "log_buffers_lost": 0,
                "realtime_buffers_lost": 0,
            },
            "presentmon_consumer": {
                "source": "PRESENTMON_ADOS_TERMINAL_V1",
                "status_samples": 1,
                "sampled_overflowed_presents": 0,
                "process_close_mode": "EXITED_AFTER_OWNED_STOP",
            },
        }
        res = presentmon_integrity(obs, live)
        self.assertEqual(res["kernel"]["events_lost"], 0)
        self.assertEqual(res["kernel"]["scope"], "FINAL_STOP")
        self.assertTrue(res["kernel"]["final_zero"])
        self.assertEqual(res["kernel"]["state"], "FINAL_ZERO")

    def test_presentmon_integrity_rejects_counter_decrease(self) -> None:
        obs = {"session_id": _SESSION_ID, "presentmon_integrity_required": True}
        live = {
            "presentmon_integrity_version": 2,
            "presentmon_name": _SESSION_ID,
            "samples": [
                {
                    "presentmon_session": {
                        "name": _SESSION_ID,
                        "error": 0,
                        "session_guid": _SESSION_GUID,
                        "events_lost": 5,
                        "log_buffers_lost": 0,
                        "realtime_buffers_lost": 0,
                    }
                },
                {
                    "presentmon_session": {
                        "name": _SESSION_ID,
                        "error": 0,
                        "session_guid": _SESSION_GUID,
                        "events_lost": 0,
                        "log_buffers_lost": 0,
                        "realtime_buffers_lost": 0,
                    }
                },
            ],
        }
        res = presentmon_integrity(obs, live)
        self.assertFalse(res["kernel"]["final_zero"])
        self.assertNotEqual(res["kernel"]["state"], "NO_LOSS_OBSERVED")

    def test_summarize_overhead_returns_structured_dict(self) -> None:
        live = {
            "samples": [
                {"cpu_pct": 1.2, "rss_mib": 45.0},
                {"cpu_pct": 1.6, "rss_mib": 48.0},
                {"cpu_pct": 1.4, "rss_mib": 46.5},
            ]
        }
        out = summarize_overhead(live)
        self.assertIsInstance(out, dict)

    def test_lifecycle_and_capture_evidence_return_expected_structures(self) -> None:
        lc = lifecycle({})
        ev = capture_evidence({})
        self.assertIsInstance(lc, str)
        self.assertEqual(ev["evidence_quality"], "UNKNOWN")
        self.assertTrue(ev["limits_diagnosis"])


if __name__ == "__main__":
    unittest.main()
