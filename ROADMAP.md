# Roadmap

This roadmap reflects realistic, incremental engineering milestones for `ados-performance-core`.

## Near Term (`0.2.x`)

- **Full English Diagnostic Localization:** Standardize all remaining Turkish descriptive strings in `root_cause.py`, `frame_forensics.py`, and `focus_awareness.py` to English (with optional structured message keys for localization).
- **Schema Documentation & JSON Schema Files:** Publish formal JSON Schema definitions for `frametimes`, `focus`, `diagnose`, and `etw` CLI inputs and outputs.
- **Expanded PresentMon CSV Compatibility:** Add direct support for additional PresentMon v2 column layouts (e.g. `FrameTime`, `CPUStartTime`, `GPUDuration`) with explicit unit validation.

## Medium Term (`0.3.x`)

- **Synthetic ETW Record Fixtures:** Add richer synthetic binary payload fixtures for DXGI/DxgKrnl fence-wait chains and scheduler wait-reason attribution tests across Linux and Windows CI.
- **Batch Session Comparison CLI:** Expose `compare_sessions` through a dedicated `ados-core compare` subcommand for A/B regression analysis.
- **Typed Public Interfaces:** Add `py.typed` marker and complete static type annotations across all public functions.

## Out of Scope

To keep this library focused, lightweight, and auditable, the following are intentionally **out of scope**:

- Bundled third-party executables, drivers, or GUI frameworks.
- Automated system modification, registry tweaks, or process priority enforcement.
- Paid API integrations or cloud telemetry upload.
