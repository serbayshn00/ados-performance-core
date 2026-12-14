# Changelog

All notable changes to `ados-performance-core` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial standalone extraction of the ADOS deterministic performance diagnostics core:
  - `ados_core.analysis_engine`: frametime percentile/microstutter statistics (`frame_stats`), session comparison (`compare_sessions`), and `DiskWatch`.
  - `ados_core.frame_forensics`: DXGI/DxgKrnl ETW graphics-identity decoding, measured frame offsets, interval union, and bounded frame-timing summaries.
  - `ados_core.etw_parser`: `StreamingHistogram`, `EtwEventAnalyzer`, `analyze_event_stream`, `capture_quality`, and Windows-native local `.etl` parsing (`parse_etl_file`) with symlink/reparse-point safety checks (`ados_core.path_guard`).
  - `ados_core.etw_capture_quality`: owned PresentMon session-integrity verification, monotonic loss-counter checks, capture lifecycle classification, and overhead summarization.
  - `ados_core.focus_awareness`: focus-aware frame state classification, dual raw vs. active-gameplay performance metrics, focus-reliability validation, and optional Windows `FocusAwarenessMonitor`.
  - `ados_core.root_cause`: deterministic before/during/after incident correlation, strict four-level evidence scale (`CONFIRMED`, `STRONG SUSPECT`, `POSSIBLE`, `UNKNOWN`), false-positive guarding, and incident ranking/replay.
- Lightweight `ados-core` CLI (`frametimes`, `focus`, `diagnose`, `etw`).
- Reproducible synthetic examples (`examples/generate_synthetic_examples.py`) and offline `unittest` suite.
- GitHub Actions CI across Ubuntu and Windows (Python 3.10–3.12).
