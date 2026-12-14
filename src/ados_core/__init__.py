"""ADOS Performance Core — deterministic frametime, ETW, and focus-aware diagnostics."""
from __future__ import annotations

from .analysis_engine import DiskWatch, compare_sessions, frame_stats, valid
from .etw_capture_quality import (
    capture_evidence,
    lifecycle,
    presentmon_integrity,
    summarize_overhead,
)
from .etw_parser import (
    EtwEventAnalyzer,
    StreamingHistogram,
    analyze_event_stream,
    capture_quality,
    parse_etl_file,
)
from .focus_awareness import (
    GAMEPLAY_STATES,
    OUT_OF_FOCUS_STATES,
    FocusAwarenessMonitor,
    classify_frame_states,
    compute_dual_performance_stats,
    compute_dual_performance_stats_compact,
    validate_focus_reliability,
)
from .frame_forensics import (
    CPU_START_TO_NEXT,
    PREVIOUS_PRESENT_TO_PRESENT,
    build_frame_timing,
    decode_graphics_identity,
    frame_context_seconds,
    interval_union_ms,
    measured_frame_offsets,
)
from .root_cause import (
    EVIDENCE_LEVELS,
    RISK_LEVELS,
    analyze_incident,
    apply_false_positive_guardian,
    rank_root_causes,
    replay_incident,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CPU_START_TO_NEXT",
    "EVIDENCE_LEVELS",
    "GAMEPLAY_STATES",
    "OUT_OF_FOCUS_STATES",
    "PREVIOUS_PRESENT_TO_PRESENT",
    "RISK_LEVELS",
    "DiskWatch",
    "EtwEventAnalyzer",
    "FocusAwarenessMonitor",
    "StreamingHistogram",
    "analyze_event_stream",
    "analyze_incident",
    "apply_false_positive_guardian",
    "build_frame_timing",
    "capture_evidence",
    "capture_quality",
    "classify_frame_states",
    "compare_sessions",
    "compute_dual_performance_stats",
    "compute_dual_performance_stats_compact",
    "decode_graphics_identity",
    "frame_context_seconds",
    "frame_stats",
    "interval_union_ms",
    "lifecycle",
    "measured_frame_offsets",
    "parse_etl_file",
    "presentmon_integrity",
    "rank_root_causes",
    "replay_incident",
    "summarize_overhead",
    "valid",
    "validate_focus_reliability",
]
