"""Automatic Focus & Gameplay Awareness Engine (Out-of-process Win32 SetWinEventHook + Dual Stats)."""
from __future__ import annotations

import ctypes
import json
import os
import statistics
import threading
import time
from pathlib import Path
from typing import Any

if os.name == "nt":
    import ctypes.wintypes as wintypes
else:
    wintypes = None  # type: ignore[assignment]

try:
    import psutil
except ImportError:
    psutil = None  # type: ignore[assignment]

GAMEPLAY_STATES = (
    "ACTIVE_GAMEPLAY",
    "FOCUS_LOST",
    "BACKGROUND_GAME",
    "FOCUS_RESTORED",
    "DISPLAY_TRANSITION",
    "MINIMIZED",
    "LOADING_CANDIDATE",
    "REAL_STUTTER_CANDIDATE",
    "UNKNOWN",
)

OUT_OF_FOCUS_STATES = frozenset({
    "FOCUS_LOST",
    "BACKGROUND_GAME",
    "FOCUS_RESTORED",
    "DISPLAY_TRANSITION",
    "MINIMIZED",
    "LOADING_CANDIDATE",
})

TIMELINE_MARKER_LABELS: dict[str, dict[str, str]] = {
    "FOCUS_LOST": {"tr": "Oyundan çıkıldı", "en": "Left game"},
    "FOCUS_RESTORED": {"tr": "Oyuna dönüldü", "en": "Returned to game"},
    "MINIMIZED": {"tr": "Pencere küçültüldü", "en": "Window minimized"},
    "DISPLAY_TRANSITION": {"tr": "Sunum modu değişti", "en": "Presentation mode changed"},
    "MONITOR_SWITCH": {"tr": "Monitör değişti", "en": "Monitor switched"},
    "REAL_STUTTER_CANDIDATE": {"tr": "Gerçek mikro takılma adayı", "en": "Real micro-stutter candidate"},
    "FPS_DROP": {"tr": "FPS düşüşü", "en": "FPS drop"},
    "CPU_THREAD_DELAY": {"tr": "CPU thread gecikmesi", "en": "CPU thread delay"},
    "GPU_WAIT": {"tr": "GPU beklemesi", "en": "GPU wait"},
}

EVENT_SYSTEM_FOREGROUND = 0x0003
EVENT_SYSTEM_MOVESIZEEND = 0x000B
EVENT_SYSTEM_MINIMIZESTART = 0x0016
EVENT_SYSTEM_MINIMIZEEND = 0x0017
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
WM_QUIT = 0x0012
MONITOR_DEFAULTTONEAREST = 0x0002

WINEVENTPROC = (
    ctypes.WINFUNCTYPE(
        None,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.HWND,
        wintypes.LONG,
        wintypes.LONG,
        wintypes.DWORD,
        wintypes.DWORD,
    )
    if os.name == "nt"
    else None
)


def _configure_win32_apis(u32: Any, k32: Any = None) -> None:
    """Bind explicit 64-bit-safe ctypes argtypes/restype on real Win32 DLLs."""
    if os.name != "nt":
        return
    if isinstance(u32, ctypes.CDLL) and not getattr(u32, "_ados_fa_configured", False):
        u32.GetForegroundWindow.argtypes = []
        u32.GetForegroundWindow.restype = wintypes.HWND
        u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        u32.GetWindowThreadProcessId.restype = wintypes.DWORD
        u32.IsIconic.argtypes = [wintypes.HWND]
        u32.IsIconic.restype = wintypes.BOOL
        u32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
        u32.MonitorFromWindow.restype = wintypes.HMONITOR
        u32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        u32.GetWindowRect.restype = wintypes.BOOL
        u32.GetSystemMetrics.argtypes = [ctypes.c_int]
        u32.GetSystemMetrics.restype = ctypes.c_int
        u32.SetWinEventHook.argtypes = [
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HMODULE,
            WINEVENTPROC,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        u32.SetWinEventHook.restype = wintypes.HANDLE
        u32.UnhookWinEvent.argtypes = [wintypes.HANDLE]
        u32.UnhookWinEvent.restype = wintypes.BOOL
        u32.MsgWaitForMultipleObjects.argtypes = [
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.BOOL,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        u32.MsgWaitForMultipleObjects.restype = wintypes.DWORD
        u32.PeekMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
            wintypes.UINT,
        ]
        u32.PeekMessageW.restype = wintypes.BOOL
        u32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u32.TranslateMessage.restype = wintypes.BOOL
        u32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        u32.DispatchMessageW.restype = ctypes.c_ssize_t
        u32.PostThreadMessageW.argtypes = [
            wintypes.DWORD,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        u32.PostThreadMessageW.restype = wintypes.BOOL
        setattr(u32, "_ados_fa_configured", True)
    if k32 is not None and isinstance(k32, ctypes.CDLL) and not getattr(k32, "_ados_fa_configured", False):
        k32.GetCurrentThreadId.argtypes = []
        k32.GetCurrentThreadId.restype = wintypes.DWORD
        setattr(k32, "_ados_fa_configured", True)


def _qpc_now() -> tuple[int, int]:
    if os.name != "nt":
        return int(time.monotonic_ns() // 100), 10_000_000
    k32 = ctypes.windll.kernel32
    cnt = ctypes.c_int64()
    freq = ctypes.c_int64()
    k32.QueryPerformanceCounter(ctypes.byref(cnt))
    k32.QueryPerformanceFrequency(ctypes.byref(freq))
    return int(cnt.value), max(1, int(freq.value))


def _proc_name(pid: int) -> str:
    if pid <= 0 or psutil is None:
        return ""
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return ""


def _inspect_foreground_state(target_exe: str, target_pid: int | None = None) -> dict[str, Any]:
    """Read-only Win32 foreground/window/monitor inspection (no hooks, no keyloggers)."""
    qpc, freq = _qpc_now()
    now_unix = time.time()
    if os.name != "nt":
        return {
            "ts_unix": round(now_unix, 3),
            "qpc": qpc,
            "qpc_freq": freq,
            "foreground_pid": 0,
            "foreground_exe": "",
            "is_target_foreground": False,
            "minimized": False,
            "monitor_handle": 0,
            "is_fullscreen": False,
        }
    u32 = ctypes.windll.user32
    _configure_win32_apis(u32)
    hwnd = u32.GetForegroundWindow()
    pid_val = wintypes.DWORD(0)
    if hwnd:
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
    fg_pid = int(pid_val.value)
    fg_exe = _proc_name(fg_pid)
    name_matches = not target_exe or fg_exe.casefold() == target_exe.casefold()
    is_fg = bool(name_matches and (fg_pid == target_pid if target_pid else target_exe))
    minimized = bool(hwnd and u32.IsIconic(hwnd))
    mon = int(u32.MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST)) if hwnd else 0
    is_fs = False
    if hwnd and not minimized:
        rect = wintypes.RECT()
        if u32.GetWindowRect(hwnd, ctypes.byref(rect)):
            sw = int(u32.GetSystemMetrics(0))
            sh = int(u32.GetSystemMetrics(1))
            w = int(rect.right - rect.left)
            h = int(rect.bottom - rect.top)
            is_fs = (sw > 0 and sh > 0 and w >= sw and h >= sh)
    return {
        "ts_unix": round(now_unix, 3),
        "qpc": qpc,
        "qpc_freq": freq,
        "foreground_pid": fg_pid,
        "foreground_exe": fg_exe,
        "is_target_foreground": is_fg,
        "minimized": minimized,
        "monitor_handle": mon,
        "is_fullscreen": is_fs,
    }


class FocusAwarenessMonitor:
    """Event-driven Win32 SetWinEventHook monitor active ONLY during capture."""

    def __init__(
        self,
        target_exe: str,
        target_pid: int | None = None,
        output_path: Path | None = None,
    ) -> None:
        self.target_exe = str(target_exe or "").strip()
        self.target_pid = int(target_pid) if target_pid else None
        self.output_path = Path(output_path) if output_path else None
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._win_thread_id: int = 0
        self.events: list[dict[str, Any]] = []
        self._last_state: dict[str, Any] | None = None
        self.started_at_unix: float | None = None

    def _record_snapshot(self, trigger: str) -> None:
        snap = _inspect_foreground_state(self.target_exe, self.target_pid)
        with self._lock:
            prev = self._last_state
            ev_type = "SNAPSHOT"
            if prev is None:
                ev_type = "FOCUS_RESTORED" if snap["is_target_foreground"] else "FOCUS_LOST"
            else:
                if snap["minimized"] and not prev["minimized"] and (prev["is_target_foreground"] or snap["is_target_foreground"]):
                    ev_type = "MINIMIZED"
                elif snap["is_target_foreground"] and not prev["is_target_foreground"]:
                    ev_type = "FOCUS_RESTORED"
                elif not snap["is_target_foreground"] and prev["is_target_foreground"]:
                    ev_type = "FOCUS_LOST"
                elif snap["monitor_handle"] != prev["monitor_handle"] and snap["is_target_foreground"]:
                    ev_type = "MONITOR_SWITCH"
                elif snap["is_fullscreen"] != prev["is_fullscreen"] and snap["is_target_foreground"]:
                    ev_type = "DISPLAY_TRANSITION"
                elif trigger in ("MINIMIZESTART", "MINIMIZEEND", "MOVESIZEEND") and snap["is_target_foreground"]:
                    ev_type = "DISPLAY_TRANSITION"
                else:
                    return
            snap["event_type"] = ev_type
            snap["trigger"] = trigger
            self._last_state = snap
            self.events.append(snap)
            self._flush_locked()

    def _flush_locked(self) -> None:
        if self.output_path is None:
            return
        try:
            self.output_path.parent.mkdir(parents=True, exist_ok=True)
            cur = self._last_state or {}
            payload = {
                "available": True,
                "target_exe": self.target_exe,
                "target_pid": self.target_pid,
                "started_at_unix": self.started_at_unix,
                "is_target_foreground": bool(cur.get("is_target_foreground", False)),
                "minimized": bool(cur.get("minimized", False)),
                "updated_at_unix": cur.get("ts_unix") or round(time.time(), 3),
                "events": list(self.events),
            }
            tmp = self.output_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.output_path)
        except OSError:
            pass

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.started_at_unix = round(time.time(), 3)
        self._record_snapshot("START")
        if os.name != "nt":
            return
        self._thread = threading.Thread(target=self._run_hook_loop, daemon=True)
        self._thread.start()

    def _run_hook_loop(self) -> None:
        u32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        _configure_win32_apis(u32, k32)
        self._win_thread_id = int(k32.GetCurrentThreadId())

        def _cb(_hook, event, _hwnd, _id_obj, _id_child, _ev_thread, _ev_time):
            if self._stop_event.is_set():
                return
            trig = {
                EVENT_SYSTEM_FOREGROUND: "FOREGROUND",
                EVENT_SYSTEM_MINIMIZESTART: "MINIMIZESTART",
                EVENT_SYSTEM_MINIMIZEEND: "MINIMIZEEND",
                EVENT_SYSTEM_MOVESIZEEND: "MOVESIZEEND",
            }.get(int(event), "EVENT")
            self._record_snapshot(trig)

        cb_ref = WINEVENTPROC(_cb)
        flags = WINEVENT_OUTOFCONTEXT
        hooks = []
        for ev in (
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_MOVESIZEEND,
            EVENT_SYSTEM_MINIMIZESTART,
            EVENT_SYSTEM_MINIMIZEEND,
        ):
            hk = u32.SetWinEventHook(ev, ev, None, cb_ref, 0, 0, flags)
            if hk:
                hooks.append(hk)
        msg = wintypes.MSG()
        QS_ALLINPUT = 0x04FF
        PM_REMOVE = 0x0001
        WAIT_TIMEOUT = 0x00000102
        try:
            while not self._stop_event.is_set():
                wait_rc = u32.MsgWaitForMultipleObjects(0, None, False, 250, QS_ALLINPUT)
                while u32.PeekMessageW(ctypes.byref(msg), None, 0, 0, PM_REMOVE):
                    if msg.message == WM_QUIT:
                        self._stop_event.set()
                        break
                    u32.TranslateMessage(ctypes.byref(msg))
                    u32.DispatchMessageW(ctypes.byref(msg))
                if self._stop_event.is_set():
                    break
                if wait_rc == WAIT_TIMEOUT:
                    self._record_snapshot("RECONCILE")
        finally:
            for hk in hooks:
                try:
                    u32.UnhookWinEvent(hk)
                except Exception:
                    pass

    def stop(self) -> list[dict[str, Any]]:
        self._stop_event.set()
        if os.name == "nt" and self._win_thread_id:
            try:
                u32 = ctypes.windll.user32
                _configure_win32_apis(u32)
                u32.PostThreadMessageW(self._win_thread_id, WM_QUIT, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        with self._lock:
            self._flush_locked()
            return list(self.events)


def _compute_metrics(fts: Any) -> dict[str, Any]:
    n = len(fts)
    if n == 0:
        return {
            "frames": 0,
            "average_fps": None,
            "low_1": None,
            "low_01": None,
            "median_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
            "duration_sec": 0.0,
        }
    if n > 50_000:
        import heapq
        from .etw_parser import StreamingHistogram
        hist = StreamingHistogram()
        total_ms = 0.0
        for v in fts:
            fv = float(v)
            total_ms += fv
            hist.add(fv)
        avg_ms = total_ms / n
        k1 = max(1, n - int(n * 0.99))
        k01 = max(1, n - int(n * 0.999))
        top1 = heapq.nlargest(k1, fts)
        top01 = top1[:k01]
        return {
            "frames": n,
            "average_fps": round(1000.0 / avg_ms, 2) if avg_ms > 0 else None,
            "low_1": round(1000.0 / (sum(top1) / len(top1)), 2),
            "low_01": round(1000.0 / (sum(top01) / len(top01)), 2),
            "median_ms": round(hist.percentile(0.50) or avg_ms, 2),
            "p95_ms": round(hist.percentile(0.95) or avg_ms, 2),
            "p99_ms": round(hist.percentile(0.99) or avg_ms, 2),
            "max_ms": round(float(top1[0]), 2),
            "duration_sec": round(total_ms / 1000.0, 3),
        }
    s = sorted(fts)
    total_ms = sum(s)
    avg_ms = total_ms / n
    low1_slice = s[int(n * 0.99):] or s[-1:]
    low01_slice = s[int(n * 0.999):] or s[-1:]
    res = {
        "frames": n,
        "average_fps": round(1000.0 / avg_ms, 2) if avg_ms > 0 else None,
        "low_1": round(1000.0 / (sum(low1_slice) / len(low1_slice)), 2),
        "low_01": round(1000.0 / (sum(low01_slice) / len(low01_slice)), 2),
        "median_ms": round(statistics.median(s), 2),
        "p95_ms": round(s[min(n - 1, int(n * 0.95))], 2),
        "p99_ms": round(s[min(n - 1, int(n * 0.99))], 2),
        "max_ms": round(s[-1], 2),
        "duration_sec": round(total_ms / 1000.0, 3),
    }
    del s
    return res


def classify_frame_states(
    frames: list[dict[str, Any]],
    focus_events: list[dict[str, Any]] | None = None,
    session_start_unix: float | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Classify every frame into one of GAMEPLAY_STATES without hiding real stutters."""
    if not frames:
        return [], bool(focus_events)
    fts = [float(f["frametime_ms"]) for f in frames if float(f.get("frametime_ms") or 0) > 0]
    med = statistics.median(fts) if fts else 16.67
    stutter_thresh = max(20.0, med * 2.0)

    ev_list = sorted(list(focus_events or []), key=lambda e: float(e.get("ts_unix") or 0.0))
    focus_avail = len(ev_list) > 0
    base_unix = float(session_start_unix) if session_start_unix is not None else (
        float(ev_list[0].get("ts_unix") or 0.0) if ev_list else 0.0
    )

    classified: list[dict[str, Any]] = []
    ev_idx = 0
    cur_ev: dict[str, Any] | None = None

    for idx, fr in enumerate(frames):
        ft = float(fr.get("frametime_ms") or 0.0)
        t_off = float(fr.get("t_offset_sec") or 0.0)
        pm = str(fr.get("present_mode") or "").strip()
        prev_pm = str(frames[idx - 1].get("present_mode") or "").strip() if idx > 0 else pm
        gpu_busy = fr.get("gpu_busy_ms")
        state = "ACTIVE_GAMEPLAY"
        reason = ""

        if focus_avail:
            frame_unix = base_unix + t_off
            while ev_idx < len(ev_list) and float(ev_list[ev_idx].get("ts_unix") or 0.0) <= frame_unix:
                cur_ev = ev_list[ev_idx]
                ev_idx += 1
            # Tight ±150ms transition edge check so real gameplay stutters outside transitions are preserved
            near_ev = None
            for cand in (cur_ev, ev_list[ev_idx] if ev_idx < len(ev_list) else None):
                if cand is not None and abs(float(cand.get("ts_unix") or 0.0) - frame_unix) <= 0.150:
                    near_ev = cand
                    break

            if near_ev is not None and near_ev.get("event_type") in ("MINIMIZED", "FOCUS_LOST", "FOCUS_RESTORED", "DISPLAY_TRANSITION", "MONITOR_SWITCH"):
                et = str(near_ev["event_type"])
                state = "DISPLAY_TRANSITION" if et == "MONITOR_SWITCH" else et
                reason = f"Win32 {et} ({near_ev.get('foreground_exe') or 'window'})"
            elif cur_ev is not None:
                if cur_ev.get("minimized"):
                    state = "MINIMIZED"
                    reason = "Oyun penceresi küçültüldü / Window minimized"
                elif not cur_ev.get("is_target_foreground", True):
                    state = "BACKGROUND_GAME"
                    reason = f"Oyun arka planda ({cur_ev.get('foreground_exe') or 'başka pencere'})"

        # Presentation-mode / swapchain transition evidence (independent of focus hook)
        if state == "ACTIVE_GAMEPLAY":
            if pm and pm in ("Composed: Flip", "Other") and (
                prev_pm not in ("Composed: Flip", "Other") or ft >= stutter_thresh
            ):
                state = "DISPLAY_TRANSITION"
                reason = f"Sunum modu / DWM geçişi ({prev_pm or 'None'} -> {pm})"
            elif prev_pm in ("Composed: Flip", "Other") and pm.startswith("Hardware:") and ft >= stutter_thresh:
                state = "DISPLAY_TRANSITION"
                reason = f"Sunum modundan oyuna dönüş ({prev_pm} -> {pm})"
            elif t_off < 2.0 and ft >= 80.0 and (gpu_busy is None or float(gpu_busy) < 0.2):
                state = "LOADING_CANDIDATE"
                reason = "Oturum başlangıcı / yükleme karesi (GPU etkin değil)"
            elif ft >= stutter_thresh:
                state = "REAL_STUTTER_CANDIDATE"
                reason = f"Aktif oyun içi mikro takılma adayı ({round(ft, 2)} ms >= {round(stutter_thresh, 1)} ms)"

        item = dict(fr)
        item["state"] = state
        item["reason"] = reason
        classified.append(item)

    return classified, focus_avail


def compute_dual_performance_stats(
    frames: list[dict[str, Any]],
    focus_events: list[dict[str, Any]] | None = None,
    session_start_unix: float | None = None,
) -> dict[str, Any]:
    """Compute RAW PERFORMANCE and CLEAN GAMEPLAY PERFORMANCE without modifying raw frames."""
    classified, focus_avail = classify_frame_states(frames, focus_events, session_start_unix)
    all_fts = [float(f["frametime_ms"]) for f in classified if float(f.get("frametime_ms") or 0) > 0]
    med_all = statistics.median(all_fts) if all_fts else 16.67
    spike_thresh = max(20.0, med_all * 2.0)

    raw_metrics = _compute_metrics(all_fts)
    raw_metrics["total_spikes_count"] = sum(1 for x in all_fts if x >= spike_thresh)

    clean_fts = [
        float(f["frametime_ms"])
        for f in classified
        if f["state"] in ("ACTIVE_GAMEPLAY", "REAL_STUTTER_CANDIDATE") and float(f.get("frametime_ms") or 0) > 0
    ]
    out_fts = [
        float(f["frametime_ms"])
        for f in classified
        if f["state"] in OUT_OF_FOCUS_STATES and float(f.get("frametime_ms") or 0) > 0
    ]
    filtered_events = [
        {
            "t_offset_sec": round(float(f.get("t_offset_sec") or 0.0), 3),
            "frametime_ms": round(float(f.get("frametime_ms") or 0.0), 2),
            "state": f["state"],
            "present_mode": f.get("present_mode"),
            "reason": f["reason"],
        }
        for f in classified
        if f["state"] in OUT_OF_FOCUS_STATES
    ]
    real_stutters = [
        {
            "t_offset_sec": round(float(f.get("t_offset_sec") or 0.0), 3),
            "frametime_ms": round(float(f.get("frametime_ms") or 0.0), 2),
            "present_mode": f.get("present_mode"),
            "reason": f["reason"],
        }
        for f in classified
        if f["state"] == "REAL_STUTTER_CANDIDATE"
    ]

    clean_metrics = _compute_metrics(clean_fts)
    clean_metrics["real_stutter_candidates"] = real_stutters
    clean_metrics["real_stutter_count"] = len(real_stutters)
    clean_metrics["active_gameplay_sec"] = clean_metrics.pop("duration_sec")
    clean_metrics["out_of_focus_sec"] = round(sum(out_fts) / 1000.0, 3)
    clean_metrics["filtered_count"] = len(filtered_events)
    clean_metrics["filtered_events"] = filtered_events[:50]
    clean_metrics["focus_data_available"] = focus_avail

    markers: list[dict[str, Any]] = []
    base_unix = float(session_start_unix) if session_start_unix is not None else 0.0
    if focus_avail:
        for ev in (focus_events or [])[:40]:
            et = str(ev.get("event_type") or "")
            if et in TIMELINE_MARKER_LABELS:
                lbl = TIMELINE_MARKER_LABELS[et]
                markers.append({
                    "t_offset_sec": round(float(ev.get("ts_unix") or 0.0) - base_unix, 3) if base_unix else None,
                    "ts_unix": ev.get("ts_unix"),
                    "qpc_ts": ev.get("qpc"),
                    "marker_type": et,
                    "label_tr": lbl["tr"],
                    "label_en": lbl["en"],
                    "detail": ev.get("foreground_exe") or "",
                })
    for rs in real_stutters[:20]:
        lbl = TIMELINE_MARKER_LABELS["REAL_STUTTER_CANDIDATE"]
        markers.append({
            "t_offset_sec": rs["t_offset_sec"],
            "ts_unix": round(base_unix + rs["t_offset_sec"], 3) if base_unix else None,
            "qpc_ts": None,
            "marker_type": "REAL_STUTTER_CANDIDATE",
            "label_tr": lbl["tr"],
            "label_en": lbl["en"],
            "detail": f"{rs['frametime_ms']} ms ({rs.get('present_mode') or ''})",
        })
    for fe in filtered_events[:20]:
        if fe["frametime_ms"] >= spike_thresh and fe["state"] == "DISPLAY_TRANSITION":
            lbl = TIMELINE_MARKER_LABELS["DISPLAY_TRANSITION"]
            markers.append({
                "t_offset_sec": fe["t_offset_sec"],
                "ts_unix": round(base_unix + fe["t_offset_sec"], 3) if base_unix else None,
                "qpc_ts": None,
                "marker_type": "DISPLAY_TRANSITION",
                "label_tr": lbl["tr"],
                "label_en": lbl["en"],
                "detail": f"{fe['frametime_ms']} ms — {fe['reason']}",
            })
    markers.sort(key=lambda m: float(m.get("t_offset_sec") or 0.0))

    hw_flip_cnt = sum(
        1 for fe in filtered_events
        if fe.get("state") in ("BACKGROUND_GAME", "FOCUS_LOST")
        and str(fe.get("present_mode") or "").startswith("Hardware:")
    )
    rel_info = validate_focus_reliability(
        focus_events=focus_events,
        raw_frames=raw_metrics["frames"],
        out_of_focus_sec=clean_metrics["out_of_focus_sec"],
        hw_flip_out_of_focus=hw_flip_cnt,
        out_of_focus_frames=clean_metrics["filtered_count"],
    )

    return {
        "focus_data_available": focus_avail,
        "focus_reliability": rel_info,
        "raw_performance": raw_metrics,
        "clean_gameplay_performance": clean_metrics,
        "timeline_markers": markers[:60],
    }


def validate_focus_reliability(
    focus_events: list[dict[str, Any]] | None,
    raw_frames: int,
    out_of_focus_sec: float,
    hw_flip_out_of_focus: int,
    out_of_focus_frames: int,
) -> dict[str, Any]:
    """Verify whether focus timeline is consistent with PresentMon Hardware Flip activity."""
    evs = list(focus_events or [])
    if not evs:
        return {
            "reliable": False,
            "status": "NO_FOCUS_DATA",
            "reason": "Odak verisi kaydedilmedi; CLEAN GAMEPLAY yalnızca sunum modu ayrımına dayanır.",
        }
    if (
        out_of_focus_sec >= 30.0
        and out_of_focus_frames >= 300
        and (hw_flip_out_of_focus / max(1, out_of_focus_frames)) >= 0.80
        and len(evs) <= 4
    ):
        return {
            "reliable": False,
            "status": "SUSPECT_DESYNC",
            "reason": (
                f"Odak verisi {round(out_of_focus_sec, 1)}s boyunca arka plan bildirdi ancak karelerin "
                f"%{round(100.0 * hw_flip_out_of_focus / max(1, out_of_focus_frames), 1)}'i Hardware Flip; "
                "UAC/Secure Desktop kaynaklı kaçırılmış odak olayı olabilir."
            ),
        }
    return {
        "reliable": True,
        "status": "VERIFIED",
        "reason": "Odak zaman çizelgesi PresentMon sunum verisiyle tutarlı.",
    }


def compute_dual_performance_stats_compact(
    t_offs: Any,
    fts: Any,
    pm_ids: Any,
    pm_vocab: list[str],
    gb_vals: Any = None,
    focus_events: list[dict[str, Any]] | None = None,
    session_start_unix: float | None = None,
) -> dict[str, Any]:
    """Bounded-memory dual stats over array('f')/array('B') columns for >25 MiB CSVs."""
    n = min(len(t_offs), len(fts), len(pm_ids))
    if n == 0:
        return compute_dual_performance_stats([], focus_events=focus_events, session_start_unix=session_start_unix)

    # Sample up to 20k frames for median estimate if very large, or exact median
    step = max(1, n // 20_000)
    med = statistics.median(float(fts[i]) for i in range(0, n, step) if float(fts[i]) > 0) or 16.67
    stutter_thresh = max(20.0, med * 2.0)

    ev_list = sorted(list(focus_events or []), key=lambda e: float(e.get("ts_unix") or 0.0))
    focus_avail = len(ev_list) > 0
    base_unix = float(session_start_unix) if session_start_unix is not None else (
        float(ev_list[0].get("ts_unix") or 0.0) if ev_list else 0.0
    )

    from array import array as _arr
    clean_fts = _arr("f")
    out_total_ms = 0.0
    total_spikes_count = 0
    filtered_count = 0
    hw_flip_out_of_focus = 0
    real_stutter_count = 0
    filtered_events: list[dict[str, Any]] = []
    real_stutters: list[dict[str, Any]] = []

    ev_idx = 0
    cur_ev: dict[str, Any] | None = None
    prev_pm = pm_vocab[pm_ids[0]] if n > 0 else ""

    for i in range(n):
        ft = float(fts[i])
        if ft <= 0:
            continue
        if ft >= stutter_thresh:
            total_spikes_count += 1
        t_off = float(t_offs[i])
        pm = pm_vocab[pm_ids[i]]
        gb = float(gb_vals[i]) if gb_vals is not None and i < len(gb_vals) else -1.0
        state = "ACTIVE_GAMEPLAY"
        reason = ""

        if focus_avail:
            frame_unix = base_unix + t_off
            while ev_idx < len(ev_list) and float(ev_list[ev_idx].get("ts_unix") or 0.0) <= frame_unix:
                cur_ev = ev_list[ev_idx]
                ev_idx += 1
            near_ev = None
            for cand in (cur_ev, ev_list[ev_idx] if ev_idx < len(ev_list) else None):
                if cand is not None and abs(float(cand.get("ts_unix") or 0.0) - frame_unix) <= 0.150:
                    near_ev = cand
                    break
            if near_ev is not None and near_ev.get("event_type") in ("MINIMIZED", "FOCUS_LOST", "FOCUS_RESTORED", "DISPLAY_TRANSITION", "MONITOR_SWITCH"):
                et = str(near_ev["event_type"])
                state = "DISPLAY_TRANSITION" if et == "MONITOR_SWITCH" else et
                reason = f"Win32 {et} ({near_ev.get('foreground_exe') or 'window'})"
            elif cur_ev is not None:
                if cur_ev.get("minimized"):
                    state = "MINIMIZED"
                    reason = "Oyun penceresi küçültüldü / Window minimized"
                elif not cur_ev.get("is_target_foreground", True):
                    state = "BACKGROUND_GAME"
                    reason = f"Oyun arka planda ({cur_ev.get('foreground_exe') or 'başka pencere'})"

        if state == "ACTIVE_GAMEPLAY":
            if pm and pm in ("Composed: Flip", "Other") and (
                prev_pm not in ("Composed: Flip", "Other") or ft >= stutter_thresh
            ):
                state = "DISPLAY_TRANSITION"
                reason = f"Sunum modu / DWM geçişi ({prev_pm or 'None'} -> {pm})"
            elif prev_pm in ("Composed: Flip", "Other") and pm.startswith("Hardware:") and ft >= stutter_thresh:
                state = "DISPLAY_TRANSITION"
                reason = f"Sunum modundan oyuna dönüş ({prev_pm} -> {pm})"
            elif t_off < 2.0 and ft >= 80.0 and gb < 0.2:
                state = "LOADING_CANDIDATE"
                reason = "Oturum başlangıcı / yükleme karesi (GPU etkin değil)"
            elif ft >= stutter_thresh:
                state = "REAL_STUTTER_CANDIDATE"
                reason = f"Aktif oyun içi mikro takılma adayı ({round(ft, 2)} ms >= {round(stutter_thresh, 1)} ms)"

        prev_pm = pm
        if state in OUT_OF_FOCUS_STATES:
            out_total_ms += ft
            filtered_count += 1
            if state in ("BACKGROUND_GAME", "FOCUS_LOST") and pm.startswith("Hardware:"):
                hw_flip_out_of_focus += 1
            if len(filtered_events) < 50:
                filtered_events.append({
                    "t_offset_sec": round(t_off, 3),
                    "frametime_ms": round(ft, 2),
                    "state": state,
                    "present_mode": pm,
                    "reason": reason,
                })
        else:
            clean_fts.append(ft)
            if state == "REAL_STUTTER_CANDIDATE":
                real_stutter_count += 1
                if len(real_stutters) < 50:
                    real_stutters.append({
                        "t_offset_sec": round(t_off, 3),
                        "frametime_ms": round(ft, 2),
                        "present_mode": pm,
                        "reason": reason,
                    })

    raw_metrics = _compute_metrics(fts)
    raw_metrics["total_spikes_count"] = total_spikes_count
    clean_metrics = _compute_metrics(clean_fts)
    del clean_fts
    clean_metrics["real_stutter_candidates"] = real_stutters
    clean_metrics["real_stutter_count"] = real_stutter_count
    clean_metrics["active_gameplay_sec"] = clean_metrics.pop("duration_sec")
    clean_metrics["out_of_focus_sec"] = round(out_total_ms / 1000.0, 3)
    clean_metrics["filtered_count"] = filtered_count
    clean_metrics["filtered_events"] = filtered_events
    clean_metrics["focus_data_available"] = focus_avail

    markers: list[dict[str, Any]] = []
    if focus_avail:
        for ev in (focus_events or [])[:40]:
            et = str(ev.get("event_type") or "")
            if et in TIMELINE_MARKER_LABELS:
                lbl = TIMELINE_MARKER_LABELS[et]
                markers.append({
                    "t_offset_sec": round(float(ev.get("ts_unix") or 0.0) - base_unix, 3) if base_unix else None,
                    "ts_unix": ev.get("ts_unix"),
                    "qpc_ts": ev.get("qpc"),
                    "marker_type": et,
                    "label_tr": lbl["tr"],
                    "label_en": lbl["en"],
                    "detail": ev.get("foreground_exe") or "",
                })
    for rs in real_stutters[:20]:
        lbl = TIMELINE_MARKER_LABELS["REAL_STUTTER_CANDIDATE"]
        markers.append({
            "t_offset_sec": rs["t_offset_sec"],
            "ts_unix": round(base_unix + rs["t_offset_sec"], 3) if base_unix else None,
            "qpc_ts": None,
            "marker_type": "REAL_STUTTER_CANDIDATE",
            "label_tr": lbl["tr"],
            "label_en": lbl["en"],
            "detail": f"{rs['frametime_ms']} ms ({rs.get('present_mode') or ''})",
        })
    markers.sort(key=lambda m: float(m.get("t_offset_sec") or 0.0))

    rel_info = validate_focus_reliability(
        focus_events=focus_events,
        raw_frames=raw_metrics["frames"],
        out_of_focus_sec=clean_metrics["out_of_focus_sec"],
        hw_flip_out_of_focus=hw_flip_out_of_focus,
        out_of_focus_frames=clean_metrics["filtered_count"],
    )

    return {
        "focus_data_available": focus_avail,
        "focus_reliability": rel_info,
        "raw_performance": raw_metrics,
        "clean_gameplay_performance": clean_metrics,
        "timeline_markers": markers[:60],
    }
