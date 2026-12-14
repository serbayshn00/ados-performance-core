"""Lightweight command-line interface for ados-performance-core."""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .analysis_engine import frame_stats
from .etw_parser import parse_etl_file
from .focus_awareness import (
    classify_frame_states,
    compute_dual_performance_stats,
    validate_focus_reliability,
)
from .root_cause import analyze_incident, apply_false_positive_guardian

_FRAMETIME_COLUMNS = (
    "frametime_ms",
    "msbetweenpresents",
    "ms_between_presents",
    "frametime",
)


def _load_frametimes(path: Path, column: str | None = None) -> list[float]:
    suffix = path.suffix.lower()
    if suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict):
            raw = payload.get("frametimes_ms") or payload.get("frames") or []
            if raw and isinstance(raw[0], dict):
                return [float(row["frametime_ms"]) for row in raw if "frametime_ms" in row]
            return [float(x) for x in raw]
        if isinstance(payload, list):
            return [float(x) for x in payload]
        raise ValueError("Unsupported JSON frametime structure.")

    values: list[float] = []
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("CSV file has no header row.")
        field_map = {name.strip().lower(): name for name in reader.fieldnames if name}
        chosen: str | None = None
        if column:
            chosen = field_map.get(column.strip().lower())
            if chosen is None:
                raise ValueError(f"Column '{column}' not found in {reader.fieldnames}.")
        else:
            for candidate in _FRAMETIME_COLUMNS:
                if candidate in field_map:
                    chosen = field_map[candidate]
                    break
        if chosen is None:
            raise ValueError(
                f"No recognized frametime column found in {reader.fieldnames}. "
                "Pass --column explicitly."
            )
        for row in reader:
            raw_val = (row.get(chosen) or "").strip()
            if not raw_val:
                continue
            values.append(float(raw_val))
    return values


def _emit(payload: dict[str, Any], fmt: str, out_path: str | None) -> int:
    if fmt == "json":
        rendered = json.dumps(payload, indent=2, sort_keys=False)
    else:
        lines: list[str] = []
        for key, value in payload.items():
            if isinstance(value, (dict, list)):
                lines.append(f"{key}: {json.dumps(value, ensure_ascii=False)}")
            else:
                lines.append(f"{key}: {value}")
        rendered = "\n".join(lines)
    if out_path:
        Path(out_path).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


def _cmd_frametimes(args: argparse.Namespace) -> int:
    path = Path(args.input)
    frames = _load_frametimes(path, column=args.column)
    stats = frame_stats(frames)
    result = {
        "schema_version": "1.0",
        "command": "frametimes",
        "source_file": path.name,
        "sample_count": len(frames),
        "metrics": stats,
        "limitations": [
            "Frametime thresholds (2x/3x median, >=50 ms) are descriptive heuristics, not causal root-cause proof."
        ],
    }
    return _emit(result, args.format, args.output)


def _cmd_focus(args: argparse.Namespace) -> int:
    path = Path(args.input)
    data = json.loads(path.read_text(encoding="utf-8"))
    frames = data.get("frames") or []
    focus_events = data.get("focus_events") or []
    session_start_unix = data.get("session_start_unix")

    dual_stats = compute_dual_performance_stats(
        frames,
        focus_events=focus_events,
        session_start_unix=session_start_unix,
    )
    result = {
        "schema_version": "1.0",
        "command": "focus",
        "source_file": path.name,
        "frame_count": len(frames),
        "focus_event_count": len(focus_events),
        "dual_stats": dual_stats,
    }
    return _emit(result, args.format, args.output)


def _cmd_diagnose(args: argparse.Namespace) -> int:
    path = Path(args.input)
    data = json.loads(path.read_text(encoding="utf-8"))
    if "incident" in data and isinstance(data["incident"], dict):
        incident = data["incident"]
        etw_summary = data.get("etw_summary")
    else:
        incident = data
        etw_summary = None

    raw_report = analyze_incident(incident, etw_summary=etw_summary)
    guarded_report = apply_false_positive_guardian(raw_report, incident)
    result = {
        "schema_version": "1.0",
        "command": "diagnose",
        "source_file": path.name,
        "report": guarded_report,
    }
    return _emit(result, args.format, args.output)


def _cmd_etw(args: argparse.Namespace) -> int:
    if os.name != "nt":
        payload = {
            "schema_version": "1.0",
            "command": "etw",
            "status": "UNSUPPORTED_PLATFORM",
            "reason": "Native Windows ETW (.etl) parsing requires Windows advapi32.dll (OpenTraceW/ProcessTrace).",
        }
        _emit(payload, args.format, args.output)
        return 2

    path = Path(args.input)
    spikes = None
    if args.spikes_json:
        spikes = json.loads(Path(args.spikes_json).read_text(encoding="utf-8"))
        if isinstance(spikes, dict):
            spikes = spikes.get("spikes") or []

    parsed = parse_etl_file(
        path,
        max_events=args.max_events,
        start_sec=args.start_sec,
        end_sec=args.end_sec,
        spike_windows=spikes,
    )
    result = {
        "schema_version": "1.0",
        "command": "etw",
        "source_file": path.name,
        "etw_summary": parsed,
    }
    return _emit(result, args.format, args.output)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ados-core",
        description=(
            "ADOS Performance Core — deterministic frametime analysis, "
            "focus-aware forensic classification, ETW correlation, and evidence-based diagnosis."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_ft = sub.add_parser("frametimes", help="Analyze frametime CSV or JSON for percentiles and microstutter spikes.")
    p_ft.add_argument("input", help="Path to CSV or JSON file containing frametime values (ms).")
    p_ft.add_argument("--column", default=None, help="Explicit CSV column name for frametimes in milliseconds.")
    p_ft.add_argument("--format", choices=("json", "text"), default="json")
    p_ft.add_argument("-o", "--output", default=None, help="Optional output file path.")
    p_ft.set_defaults(func=_cmd_frametimes)

    p_focus = sub.add_parser("focus", help="Classify frames by window focus state and compute dual performance stats.")
    p_focus.add_argument("input", help="Path to JSON session with 'frames' and 'focus_events'.")
    p_focus.add_argument("--format", choices=("json", "text"), default="json")
    p_focus.add_argument("-o", "--output", default=None, help="Optional output file path.")
    p_focus.set_defaults(func=_cmd_focus)

    p_diag = sub.add_parser("diagnose", help="Correlate a before/during/after incident with false-positive guarding.")
    p_diag.add_argument("input", help="Path to JSON incident file (optionally containing 'etw_summary').")
    p_diag.add_argument("--format", choices=("json", "text"), default="json")
    p_diag.add_argument("-o", "--output", default=None, help="Optional output file path.")
    p_diag.set_defaults(func=_cmd_diagnose)

    p_etw = sub.add_parser("etw", help="Parse a local Windows .etl trace file (Windows only).")
    p_etw.add_argument("input", help="Path to local .etl trace file.")
    p_etw.add_argument("--max-events", type=int, default=None, help="Optional maximum event count to process.")
    p_etw.add_argument("--start-sec", type=float, default=None, help="Optional window start offset in seconds.")
    p_etw.add_argument("--end-sec", type=float, default=None, help="Optional window end offset in seconds.")
    p_etw.add_argument("--spikes-json", default=None, help="Optional JSON file with spike window definitions.")
    p_etw.add_argument("--format", choices=("json", "text"), default="json")
    p_etw.add_argument("-o", "--output", default=None, help="Optional output file path.")
    p_etw.set_defaults(func=_cmd_etw)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
