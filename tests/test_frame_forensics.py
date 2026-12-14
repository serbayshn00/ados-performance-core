"""Unit tests for ados_core.frame_forensics."""
from __future__ import annotations

import struct
import unittest

from ados_core.frame_forensics import (
    CPU_START_TO_NEXT,
    DXGI_PROVIDER_GUID,
    DXGK_PROVIDER_GUID,
    PREVIOUS_PRESENT_TO_PRESENT,
    build_frame_timing,
    decode_graphics_identity,
    frame_context_seconds,
    interval_union_ms,
    measured_frame_offsets,
)


class TestFrameForensics(unittest.TestCase):
    def test_decode_dxgi_present_start_and_stop(self) -> None:
        start_payload = struct.pack("<QIIII", 0x12345678, 0x200, 0, 0, 0)
        decoded = decode_graphics_identity(DXGI_PROVIDER_GUID, 42, 1, 0, 100, 200, start_payload, ptr_size=8)
        self.assertIsNotNone(decoded)
        assert decoded is not None
        kind, fields = decoded
        self.assertEqual(kind, "PRESENT_START")
        self.assertEqual(fields["swapchain"], 0x12345678)
        self.assertEqual(fields["present_flags"], 0x200)

        stop_payload = struct.pack("<I", 0)
        decoded_stop = decode_graphics_identity(DXGI_PROVIDER_GUID, 43, 2, 0, 100, 200, stop_payload, ptr_size=8)
        self.assertIsNotNone(decoded_stop)
        assert decoded_stop is not None
        self.assertEqual(decoded_stop[0], "PRESENT_STOP")
        self.assertEqual(decoded_stop[1]["result_code"], 0)

    def test_decode_dxgk_queue_and_fence_events(self) -> None:
        submit_payload = struct.pack("<QIIQIIIQQQ", 0xAA, 1, 7, 0, 0, 0, 1, 0, 0xBB, 42)
        sub = decode_graphics_identity(DXGK_PROVIDER_GUID, 178, 1, 1, 100, 200, submit_payload, ptr_size=8)
        self.assertIsNotNone(sub)
        assert sub is not None
        self.assertEqual(sub[0], "GPU_QUEUE_SUBMIT")
        self.assertTrue(sub[1]["is_present_packet"])
        self.assertEqual(sub[1]["progress_fence_value"], 42)

        complete_payload = struct.pack("<QIIIIQ", 0xAA, 1, 7, 0, 1, 0xBB)
        comp = decode_graphics_identity(DXGK_PROVIDER_GUID, 180, 2, 1, 100, 200, complete_payload, ptr_size=8)
        self.assertIsNotNone(comp)
        assert comp is not None
        self.assertEqual(comp[0], "GPU_QUEUE_COMPLETE")
        self.assertTrue(comp[1]["timed_out"])

        wait_payload = struct.pack("<QIIQQQ", 0xAA, 7, 0, 0xF00D, 99, 0xBB)
        wait = decode_graphics_identity(DXGK_PROVIDER_GUID, 244, 1, 1, 100, 200, wait_payload, ptr_size=8)
        self.assertIsNotNone(wait)
        assert wait is not None
        self.assertEqual(wait[0], "GPU_FENCE_WAIT")
        self.assertEqual(wait[1]["fence_value"], 99)

        signal_payload = struct.pack("<QIIIQQQ", 0xAA, 7, 0, 1, 0xF00D, 99, 0xBB)
        sig = decode_graphics_identity(DXGK_PROVIDER_GUID, 245, 1, 2, 100, 200, signal_payload, ptr_size=8)
        self.assertIsNotNone(sig)
        assert sig is not None
        self.assertEqual(sig[0], "GPU_FENCE_SIGNAL")
        self.assertEqual(sig[1]["fence_object"], 0xF00D)

    def test_decode_rejects_invalid_pointer_size_or_payload(self) -> None:
        self.assertIsNone(decode_graphics_identity(DXGI_PROVIDER_GUID, 42, 1, 0, 1, 2, b"\x00" * 24, ptr_size=16))
        self.assertIsNone(decode_graphics_identity(DXGI_PROVIDER_GUID, 42, 1, 0, 1, 2, b"\x00" * 4, ptr_size=8))

    def test_measured_frame_offsets_and_context_bounds(self) -> None:
        self.assertEqual(
            measured_frame_offsets({"measured_offset_sec": 1.0, "frametime_ms": 50.0, "frame_time_basis": CPU_START_TO_NEXT}),
            (1.0, 1.05),
        )
        self.assertEqual(
            measured_frame_offsets({"measured_offset_sec": 1.0, "frametime_ms": 50.0, "frame_time_basis": PREVIOUS_PRESENT_TO_PRESENT}),
            (0.95, 1.0),
        )
        self.assertIsNone(
            measured_frame_offsets({"measured_offset_sec": 1.0, "frametime_ms": 50.0, "frame_boundary_verified": False})
        )
        self.assertEqual(frame_context_seconds(10.0), 0.1)
        self.assertEqual(frame_context_seconds(500.0), 0.25)

    def test_interval_union_merges_overlaps(self) -> None:
        merged = interval_union_ms([(1.0, 1.010), (1.005, 1.020), (1.030, 1.035)])
        self.assertAlmostEqual(merged, 25.0, places=3)

    def test_build_frame_timing_preserves_limitations_without_window(self) -> None:
        spike = {"measured_offset_sec": 2.0, "frametime_ms": 60.0, "frame_time_basis": CPU_START_TO_NEXT}
        timing = build_frame_timing(spike, None, target_pid=1234, limited=True)
        self.assertEqual(timing["event_timeline"]["status"], "UNAVAILABLE")
        self.assertTrue(timing["limitations"])


if __name__ == "__main__":
    unittest.main()
