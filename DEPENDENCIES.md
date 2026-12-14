# Dependencies and Third-Party Attribution

`ados-performance-core` is designed with **zero required third-party runtime dependencies**. All core offline analysis, frametime statistics, focus-aware classification, ETW event-stream forensics, and evidence-based root-cause correlation modules use only the Python standard library.

## Runtime Dependencies

| Component | Required? | License | Purpose |
| :--- | :--- | :--- | :--- |
| **Python Standard Library** (`>=3.10`) | Required | PSF-2.0 | Core runtime, `ctypes` ETW bindings, statistics, CLI, and `unittest` |
| **psutil** (`>=5.9,<8`, extra `[windows]`) | Optional | BSD-3-Clause | Optional live Windows foreground process-name lookup in `FocusAwarenessMonitor` |

## Build Dependencies

| Component | License | Purpose |
| :--- | :--- | :--- |
| **setuptools** (`>=68.0`) | MIT | PEP 517 / PEP 621 package build backend |

## External Tools & Interoperability (Not Bundled)

This repository does **not** bundle any third-party binaries, drivers, or proprietary SDKs:

- **Intel PresentMon** (MIT License): External Windows capture tool whose CSV outputs (`MsBetweenPresents`) and session-integrity metadata schemas are supported as inputs. PresentMon is not bundled in this repository.
- **Windows ETW (`advapi32.dll`)**: System library provided by Microsoft Windows, accessed via `ctypes` only when parsing local `.etl` files on Windows hosts.

## License Compatibility

All source code in this repository is original work extracted from the ADOS diagnostics core under single-maintainer authorship and licensed under the **MIT License**. Both the Python standard library (PSF-2.0) and optional `psutil` (BSD-3-Clause) are permissive and compatible with MIT distribution.
