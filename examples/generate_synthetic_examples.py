"""Generate deterministic, reproducible synthetic examples for ados-performance-core.

All data produced by this script is 100% synthetic (no personal telemetry or live captures).
Run:
    python examples/generate_synthetic_examples.py
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

EXAMPLES_DIR = Path(__file__).resolve().parent


def generate_frametimes_csv(out_path: Path) -> None:
    """Create a 120-frame synthetic CSV with 116 steady ~8.33 ms frames and 4 microstutter spikes."""
    rows: list[tuple[int, float]] = []
    spike_indices = {25: 58.4, 52: 74.2, 81: 63.0, 105: 91.5}
    for idx in range(1, 121):
        base = 8.20 + ((idx % 5) * 0.08)
        ft = spike_indices.get(idx, round(base, 2))
        rows.append((idx, ft))
    with out_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["frame_index", "MsBetweenPresents"])
        writer.writerows(rows)


def generate_focus_session_json(out_path: Path) -> None:
    """Create a synthetic gameplay session with one Alt-Tab background interval and one real spike."""
    session_start_unix = 1700000000.0
    frames: list[dict[str, object]] = []
    t_sec = 0.0
    for idx in range(120):
        if 40 <= idx <= 55:
            # Out-of-focus / background period (e.g. user Alt-Tabbed to browser)
            ft_ms = 66.7 if idx == 45 else 33.3
            present_mode = "Composed: Flip"
        elif idx == 90:
            # Real in-focus microstutter spike during active gameplay
            ft_ms = 72.5
            present_mode = "Hardware: Independent Flip"
        else:
            ft_ms = 8.33
            present_mode = "Hardware: Independent Flip"
        frames.append(
            {
                "frame_index": idx,
                "t_offset_sec": round(t_sec, 6),
                "frametime_ms": ft_ms,
                "present_mode": present_mode,
            }
        )
        t_sec += ft_ms / 1000.0

    # Focus lost right before frame 40, restored right after frame 55
    lost_t = float(frames[39]["t_offset_sec"]) + 0.005
    restored_t = float(frames[56]["t_offset_sec"]) - 0.005
    focus_events = [
        {
            "event_type": "ACTIVE_GAMEPLAY",
            "ts_unix": round(session_start_unix, 6),
            "is_target_foreground": True,
            "minimized": False,
            "foreground_exe": "synthetic_game.exe",
        },
        {
            "event_type": "FOCUS_LOST",
            "ts_unix": round(session_start_unix + lost_t, 6),
            "is_target_foreground": False,
            "minimized": False,
            "foreground_exe": "browser.exe",
        },
        {
            "event_type": "FOCUS_RESTORED",
            "ts_unix": round(session_start_unix + restored_t, 6),
            "is_target_foreground": True,
            "minimized": False,
            "foreground_exe": "synthetic_game.exe",
        },
    ]
    payload = {
        "description": "Synthetic focus-aware session with one Alt-Tab window and one active-gameplay spike.",
        "session_start_unix": session_start_unix,
        "frames": frames,
        "focus_events": focus_events,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def generate_incident_json(out_path: Path) -> None:
    """Create a synthetic before/during/after incident with GPU thermal throttling evidence."""
    incident = {
        "trigger_type": "PRESENTMON_SPIKE",
        "target_app": "synthetic_game.exe",
        "duration_sec": 6.0,
        "before": [
            {
                "ts": 1000.0,
                "cpu_pct": 42.0,
                "gpu_util_pct": 88.0,
                "gpu_temp_c": 74.0,
                "gpu_thermal_throttling": False,
                "ram_used_pct": 54.0,
                "vram_used_pct": 62.0,
                "stale_channels": [],
                "top_processes": [{"name": "synthetic_game.exe", "cpu_pct": 38.0}],
            }
        ],
        "during": [
            {
                "ts": 1002.0,
                "cpu_pct": 46.0,
                "gpu_util_pct": 97.0,
                "gpu_temp_c": 91.0,
                "gpu_thermal_throttling": True,
                "frametime_ms": 68.4,
                "ram_used_pct": 55.0,
                "vram_used_pct": 65.0,
                "stale_channels": [],
                "top_processes": [{"name": "synthetic_game.exe", "cpu_pct": 41.0}],
            },
            {
                "ts": 1004.0,
                "cpu_pct": 45.0,
                "gpu_util_pct": 98.0,
                "gpu_temp_c": 92.0,
                "gpu_thermal_throttling": True,
                "frametime_ms": 74.1,
                "ram_used_pct": 55.0,
                "vram_used_pct": 65.0,
                "stale_channels": [],
                "top_processes": [{"name": "synthetic_game.exe", "cpu_pct": 40.0}],
            },
        ],
        "after": [
            {
                "ts": 1008.0,
                "cpu_pct": 41.0,
                "gpu_util_pct": 85.0,
                "gpu_temp_c": 82.0,
                "gpu_thermal_throttling": False,
                "ram_used_pct": 54.0,
                "vram_used_pct": 63.0,
                "stale_channels": [],
                "top_processes": [{"name": "synthetic_game.exe", "cpu_pct": 36.0}],
            }
        ],
    }
    payload = {
        "description": "Synthetic incident demonstrating evidence-based GPU thermal throttling correlation.",
        "incident": incident,
        "etw_summary": None,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    generate_frametimes_csv(EXAMPLES_DIR / "sample_frametimes.csv")
    generate_focus_session_json(EXAMPLES_DIR / "sample_focus_session.json")
    generate_incident_json(EXAMPLES_DIR / "sample_incident.json")
    print(f"Generated synthetic examples in {EXAMPLES_DIR}")


if __name__ == "__main__":
    main()
