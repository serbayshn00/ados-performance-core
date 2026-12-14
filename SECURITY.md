# Security Policy

## Scope

`ados-performance-core` is a read-only, offline performance diagnostics library and CLI. It does not bind network sockets, modify the Windows Registry, install drivers, or execute external shell commands.

Security-relevant surfaces in this repository include:

- **Untrusted input parsing:** CSV/JSON frametime and incident files, and binary Windows `.etl` trace files parsed via `ctypes` (`advapi32.dll`).
- **Filesystem safety:** `ados_core.path_guard` rejects symlinks and Windows NTFS reparse points/junctions in the target path chain when opening `.etl` files, and `parse_etl_file` restricts inputs to local storage paths.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately using GitHub Security Advisories ("Report a vulnerability" in the repository's **Security** tab) with:

- A clear description of the issue and affected module/function.
- Minimal reproduction steps or a synthetic proof-of-concept input (no personal data or real user traces).
- Expected vs. actual behavior and potential impact.

## Response Expectations

This project is maintained by a single maintainer on a best-effort basis. Reports will be acknowledged as promptly as possible, and confirmed fixes will be documented in `CHANGELOG.md` once released.
