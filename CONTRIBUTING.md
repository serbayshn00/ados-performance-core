# Contributing to ADOS Performance Core

Thank you for your interest in contributing to `ados-performance-core`.

## Engineering Principles

All contributions must preserve the project's core diagnostic guarantees:

1. **Telemetry Honesty:** Never mix real measurements with fabricated data or estimates. Never invent confidence percentages — use only `CONFIRMED`, `STRONG SUSPECT`, `POSSIBLE`, and `UNKNOWN`.
2. **Zero Unnecessary Dependencies:** Keep the core offline library strictly Python standard library only. Any optional platform dependency must be justified, permissively licensed (MIT-compatible), and isolated behind an optional extra.
3. **Deterministic & Reproducible Tests:** All unit tests must run offline using synthetic fixtures, without requiring live games, personal telemetry, or administrator privileges.
4. **Safety First:** Preserve local-path and symlink/reparse-point checks (`path_guard.py`). Do not introduce kernel drivers, anti-cheat interference, or system-modifying actions into this core diagnostics library.

## Local Development Setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .venv\Scripts\activate
pip install -e .
python -m unittest discover -s tests -v
```

## Submitting Changes

1. Open an issue first for substantial API or schema changes so scope can be agreed upon.
2. Keep pull requests focused and small, with matching unit tests in `tests/`.
3. Verify that all CLI commands and examples in `README.md` still work against `examples/`.
4. Ensure no local paths, personal telemetry, `.etl` traces, or credentials are included in commits.
