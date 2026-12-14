"""Native Win64 ETW (.etl) kernel event parser & analyzer (Standard User offline parsing; capture requires Admin)."""
from __future__ import annotations

import bisect
import ctypes
import math
import os
import statistics
import struct
import threading
import uuid
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .path_guard import assert_no_reparse_in_chain
from .frame_forensics import MAX_SPIKE_WINDOWS, decode_graphics_identity

# NT Kernel Logger / SystemTraceProvider MOF Class GUIDs (lowercase)
GUID_PROCESS = "3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c"
GUID_THREAD = "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c"
GUID_PAGEFAULT = "3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c"
GUID_DISKIO = "3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c"
GUID_IMAGE = "2cb15d1d-5fc1-11d2-abe1-00a0c911f518"
GUID_PERFINFO = "ce1dbfb4-137e-4da6-87b0-3f59aa102cbc"
GUID_DXGKRNL = "802ec45a-1e99-4b83-9920-87c98277ba9d"
GUID_DXGI = "ca11c036-0102-4a2d-a6ad-f03cfed5d3c9"

_FAST_GUID_PREFIX_MAP: dict[tuple[int, int, int], tuple[str, str]] = {
    (0x3D6FA8D0, 0xFE05, 0x11D0): (GUID_PROCESS, "process"),
    (0x3D6FA8D1, 0xFE05, 0x11D0): (GUID_THREAD, "cpu_scheduler"),
    (0x3D6FA8D3, 0xFE05, 0x11D0): (GUID_PAGEFAULT, "memory_hard_faults"),
    (0x3D6FA8D4, 0xFE05, 0x11D0): (GUID_DISKIO, "disk_io"),
    (0x2CB15D1D, 0x5FC1, 0x11D2): (GUID_IMAGE, "image"),
    (0xCE1DBFB4, 0x137E, 0x4DA6): (GUID_PERFINFO, "dpc_isr"),
    (0x802EC45A, 0x1E99, 0x4B83): (GUID_DXGKRNL, "gpu_dxgkrnl"),
    (0xCA11C036, 0x0102, 0x4A2D): (GUID_DXGI, "gpu_dxgkrnl"),
}
_GRAPHICS_GUID_TAILS = {
    GUID_DXGI: bytes.fromhex("a6adf03cfed5d3c9"),
    GUID_DXGKRNL: bytes.fromhex("992087c98277ba9d"),
}
_FRAME_DEPENDENCY_KINDS = frozenset({
    "PRESENT_START", "PRESENT_STOP", "GPU_QUEUE_SUBMIT", "GPU_QUEUE_COMPLETE", "GPU_FENCE_WAIT", "GPU_FENCE_SIGNAL",
    "THREAD_WAIT", "THREAD_DISPATCH", "THREAD_RUNNING",
})

PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
PROCESS_TRACE_MODE_RAW_TIMESTAMP = 0x00001000
FILETIME_UNIX_EPOCH = 116444736000000000
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF
MAX_PENDING_DISK_REQUESTS = 8192


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    def to_uuid(self) -> str:
        return str(uuid.UUID(bytes_le=bytes(self))).lower()


class EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", ctypes.c_uint16),
        ("Version", ctypes.c_uint8),
        ("Channel", ctypes.c_uint8),
        ("Level", ctypes.c_uint8),
        ("Opcode", ctypes.c_uint8),
        ("Task", ctypes.c_uint16),
        ("Keyword", ctypes.c_uint64),
    ]


class EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_uint16),
        ("HeaderType", ctypes.c_uint16),
        ("Flags", ctypes.c_uint16),
        ("EventProperty", ctypes.c_uint16),
        ("ThreadId", ctypes.c_uint32),
        ("ProcessId", ctypes.c_uint32),
        ("TimeStamp", ctypes.c_int64),
        ("ProviderId", GUID),
        ("EventDescriptor", EVENT_DESCRIPTOR),
        ("ProcessorTime", ctypes.c_uint64),
        ("ActivityId", GUID),
    ]


class ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [("ProcessorIndex", ctypes.c_uint16), ("LoggerId", ctypes.c_uint16)]


class EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", EVENT_HEADER),
        ("BufferContext", ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", ctypes.c_uint16),
        ("UserDataLength", ctypes.c_uint16),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", ctypes.c_uint16),
        ("wMonth", ctypes.c_uint16),
        ("wDayOfWeek", ctypes.c_uint16),
        ("wDay", ctypes.c_uint16),
        ("wHour", ctypes.c_uint16),
        ("wMinute", ctypes.c_uint16),
        ("wSecond", ctypes.c_uint16),
        ("wMilliseconds", ctypes.c_uint16),
    ]


class TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", ctypes.c_long),
        ("StandardName", ctypes.c_wchar * 32),
        ("StandardDate", SYSTEMTIME),
        ("StandardBias", ctypes.c_long),
        ("DaylightName", ctypes.c_wchar * 32),
        ("DaylightDate", SYSTEMTIME),
        ("DaylightBias", ctypes.c_long),
    ]


class TRACE_LOGFILE_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("StartBuffers", ctypes.c_uint32),
        ("PointerSize", ctypes.c_uint32),
        ("EventsLost", ctypes.c_uint32),
        ("CpuSpeedInMHz", ctypes.c_uint32),
    ]


class TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", ctypes.c_uint32),
        ("Version", ctypes.c_uint32),
        ("ProviderVersion", ctypes.c_uint32),
        ("NumberOfProcessors", ctypes.c_uint32),
        ("EndTime", ctypes.c_int64),
        ("TimerResolution", ctypes.c_uint32),
        ("MaximumFileSize", ctypes.c_uint32),
        ("LogFileMode", ctypes.c_uint32),
        ("BuffersWritten", ctypes.c_uint32),
        ("Counters", TRACE_LOGFILE_COUNTERS),
        ("LoggerName", ctypes.c_void_p),
        ("LogFileName", ctypes.c_void_p),
        ("TimeZone", TIME_ZONE_INFORMATION),
        ("BootTime", ctypes.c_int64),
        ("PerfFreq", ctypes.c_int64),
        ("StartTime", ctypes.c_int64),
        ("ReservedFlags", ctypes.c_uint32),
        ("BuffersLost", ctypes.c_uint32),
    ]


class EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_uint16),
        ("HeaderType", ctypes.c_uint16),
        ("MarkerFlags", ctypes.c_uint32),
        ("ThreadId", ctypes.c_uint32),
        ("ProcessId", ctypes.c_uint32),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", GUID),
        ("ProcessorTime", ctypes.c_uint64),
    ]


class EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", EVENT_TRACE_HEADER),
        ("InstanceId", ctypes.c_uint32),
        ("ParentInstanceId", ctypes.c_uint32),
        ("ParentGuid", GUID),
        ("MofData", ctypes.c_void_p),
        ("MofLength", ctypes.c_uint32),
        ("BufferContext", ctypes.c_uint32),
    ]


_WIN_CALLBACK = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)
EVENT_RECORD_CB = _WIN_CALLBACK(None, ctypes.POINTER(EVENT_RECORD))
BUFFER_CB = _WIN_CALLBACK(ctypes.c_uint32, ctypes.c_void_p)


class EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", ctypes.c_wchar_p),
        ("LoggerName", ctypes.c_wchar_p),
        ("CurrentTime", ctypes.c_int64),
        ("BuffersRead", ctypes.c_uint32),
        ("ProcessTraceMode", ctypes.c_uint32),
        ("CurrentEvent", EVENT_TRACE),
        ("LogfileHeader", TRACE_LOGFILE_HEADER),
        ("BufferCallback", BUFFER_CB),
        ("BufferSize", ctypes.c_uint32),
        ("Filled", ctypes.c_uint32),
        ("EventsLost", ctypes.c_uint32),
        ("EventRecordCallback", EVENT_RECORD_CB),
        ("IsKernelTrace", ctypes.c_uint32),
        ("Context", ctypes.c_void_p),
    ]


def _read_utf16z(buf: bytes, offset: int) -> str:
    if offset >= len(buf):
        return ""
    raw = buf[offset:]
    end = raw.find(b"\x00\x00")
    if end != -1:
        if end % 2 == 1:
            end += 1
        raw = raw[:end]
    try:
        return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
    except Exception:
        return ""


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset >= len(buf):
        return ""
    raw = buf[offset:]
    end = raw.find(b"\x00")
    if end != -1:
        raw = raw[:end]
    return raw.decode("utf-8", errors="replace")


class StreamingHistogram:
    """Bounded ~1 KB log-linear histogram for accurate streaming P95/P99 over millions of samples."""

    def __init__(self) -> None:
        # 128 logarithmic buckets from 0.001 ms to ~5000 ms
        self._edges = [0.001 * (1.132 ** i) for i in range(128)]
        self._counts = [0] * 129
        self.total = 0

    def add(self, value: float) -> None:
        v = max(0.0, float(value))
        idx = bisect.bisect_right(self._edges, v)
        self._counts[idx] += 1
        self.total += 1

    def percentile(self, p: float) -> float | None:
        if self.total == 0:
            return None
        target = max(1, math.ceil(self.total * p))
        acc = 0
        for idx, c in enumerate(self._counts):
            acc += c
            if acc >= target:
                if idx == 0:
                    return round(self._edges[0], 3)
                if idx >= len(self._edges):
                    return round(self._edges[-1], 3)
                return round((self._edges[idx - 1] + self._edges[idx]) * 0.5, 3)
        return round(self._edges[-1], 3)


_ANALYTICAL_FRAME_KINDS = frozenset({"THREAD_DISPATCH", "DPC", "ISR", "HARD_FAULT", "DISK_IO"})
_GRAPHICS_DEP_FRAME_KINDS = frozenset({
    "PRESENT_START", "PRESENT_STOP", "GPU_QUEUE_SUBMIT", "GPU_QUEUE_COMPLETE", "GPU_FENCE_WAIT", "GPU_FENCE_SIGNAL",
})
_SCHED_FREQ_FRAME_KINDS = frozenset({"THREAD_WAIT", "THREAD_RUNNING"})


def _event_severity(kind: str, record: dict[str, Any], timestamp: int, start_tick: int | None) -> float:
    if kind == "THREAD_DISPATCH":
        return float(record.get("dispatch_delay_ms") or 0.0)
    if kind in ("DPC", "ISR"):
        return float(record.get("duration_ms") or 0.0)
    if kind == "DISK_IO":
        return float(record.get("latency_ms") or 0.0)
    if kind == "HARD_FAULT":
        return float(record.get("bytes") or 0.0)
    if kind in ("THREAD_WAIT", "THREAD_RUNNING") and start_tick is not None and timestamp > start_tick:
        return float(timestamp - start_tick)
    return 0.0


class _KindRepresentativeBucket:
    """Bounded deterministic representative selector (Early + Middle + Late + High-Relevance)."""

    __slots__ = ("kind", "phase", "cap", "early_cap", "mid_cap", "late_cap", "top_cap",
                 "total", "initial", "middle", "late", "top")

    def __init__(self, kind: str, phase: str) -> None:
        self.kind = kind
        self.phase = phase
        self.total = 0
        if kind in _ANALYTICAL_FRAME_KINDS:
            self.cap = 10
            self.early_cap = self.mid_cap = self.late_cap = 0
            self.top_cap = 10
        elif kind in _GRAPHICS_DEP_FRAME_KINDS:
            self.cap = 12
            self.early_cap = 12
            self.mid_cap = self.late_cap = self.top_cap = 0
        elif kind in _SCHED_FREQ_FRAME_KINDS and phase == "during":
            self.cap = 16
            self.early_cap = 4
            self.mid_cap = 4
            self.late_cap = 4
            self.top_cap = 4
        else:
            # DXGKRNL_MARKER or before/after scheduler kinds: cap 6 (Early 2 + Middle 2 + Late 2).
            self.cap = 6
            self.early_cap = 2
            self.mid_cap = 2
            self.late_cap = 2
            self.top_cap = 0
        self.initial: list[tuple] = []
        self.middle: list[tuple] = []
        self.late: deque[tuple] = deque(maxlen=self.late_cap) if self.late_cap else deque(maxlen=0)
        self.top: list[tuple[float, int, tuple]] = []

    def add(self, seq: int, timestamp: int, third: int, severity: float, row: tuple) -> None:
        self.total += 1
        if self.kind in _ANALYTICAL_FRAME_KINDS:
            # Deterministic top-K by (-severity, timestamp, seq).
            item = (severity, -timestamp, -seq, row)
            if len(self.top) < self.top_cap:
                self.top.append(item)
                if len(self.top) == self.top_cap:
                    self.top.sort()
            elif item > self.top[0]:
                self.top[0] = item
                self.top.sort()
            return
        if self.kind in _GRAPHICS_DEP_FRAME_KINDS:
            if len(self.initial) < self.cap:
                self.initial.append(row)
            return
        if len(self.initial) < self.cap:
            self.initial.append(row)
        if third == 1 and len(self.middle) < self.mid_cap:
            self.middle.append(row)
        if self.late_cap:
            self.late.append(row)
        if self.top_cap and severity > 0.0:
            item = (severity, -timestamp, -seq, row)
            if len(self.top) < self.top_cap:
                self.top.append(item)
                if len(self.top) == self.top_cap:
                    self.top.sort()
            elif item > self.top[0]:
                self.top[0] = item
                self.top.sort()

    def finalize(self) -> list[tuple]:
        if self.kind in _ANALYTICAL_FRAME_KINDS:
            rows = [item[3] for item in self.top]
            rows.sort(key=lambda r: (r[0], r[5]))
            return rows
        if self.kind in _GRAPHICS_DEP_FRAME_KINDS or self.total <= self.cap:
            return list(self.initial)
        chosen: dict[int, tuple] = {}
        for row in self.initial[: self.early_cap]:
            chosen[row[5]] = row
        for row in self.middle[: self.mid_cap]:
            if len(chosen) < self.cap:
                chosen.setdefault(row[5], row)
        for row in self.late:
            if len(chosen) < self.cap:
                chosen.setdefault(row[5], row)
        if self.top:
            for item in sorted(self.top, reverse=True):
                if len(chosen) < self.cap:
                    chosen.setdefault(item[3][5], item[3])
        if len(chosen) < self.cap:
            for row in self.initial:
                if len(chosen) >= self.cap:
                    break
                chosen.setdefault(row[5], row)
        rows = list(chosen.values())
        rows.sort(key=lambda r: (r[0], r[5]))
        return rows


class _PhaseWindowState:
    """Complete-window streaming aggregator + bounded representative selector for one phase."""

    __slots__ = (
        "phase", "p_start", "p_end", "third1", "third2",
        "total_events", "counts_by_kind", "target_pid_events", "other_pid_events",
        "tid_counts", "tid_overflow", "wait_reasons", "first_ts", "last_ts", "thirds",
        "wait_count", "wait_total_ticks", "wait_max_ticks", "wait_max_meta",
        "run_count", "run_total_ticks", "run_max_ticks", "run_max_meta",
        "dispatch_count", "dispatch_target_count", "dispatch_other_count", "dispatch_max_ms", "best_target_dispatch",
        "dpc_isr_count", "dpc_isr_total_ms", "dpc_isr_max_ms",
        "hard_fault_count", "hard_fault_target_count", "hard_fault_other_count", "hard_fault_total_bytes",
        "disk_io_count", "disk_io_max_ms", "disk_io_total_bytes",
        "buckets",
    )

    def __init__(self, phase: str, p_start: int, p_end: int) -> None:
        self.phase = phase
        self.p_start = p_start
        self.p_end = max(p_start, p_end)
        span = max(1, self.p_end - self.p_start)
        self.third1 = self.p_start + span // 3
        self.third2 = self.p_start + (2 * span) // 3
        self.total_events = 0
        self.counts_by_kind: dict[str, int] = {}
        self.target_pid_events = 0
        self.other_pid_events = 0
        self.tid_counts: Counter[int] = Counter()
        self.tid_overflow = 0
        self.wait_reasons: Counter[int] = Counter()
        self.first_ts: int | None = None
        self.last_ts: int | None = None
        self.thirds = [0, 0, 0]
        self.wait_count = 0
        self.wait_total_ticks = 0
        self.wait_max_ticks = 0
        self.wait_max_meta: dict[str, Any] | None = None
        self.run_count = 0
        self.run_total_ticks = 0
        self.run_max_ticks = 0
        self.run_max_meta: dict[str, Any] | None = None
        self.dispatch_count = 0
        self.dispatch_target_count = 0
        self.dispatch_other_count = 0
        self.dispatch_max_ms = 0.0
        self.best_target_dispatch: tuple[float, int, dict[str, Any], int | None] | None = None
        self.dpc_isr_count = 0
        self.dpc_isr_total_ms = 0.0
        self.dpc_isr_max_ms = 0.0
        self.hard_fault_count = 0
        self.hard_fault_target_count = 0
        self.hard_fault_other_count = 0
        self.hard_fault_total_bytes = 0
        self.disk_io_count = 0
        self.disk_io_max_ms = 0.0
        self.disk_io_total_bytes = 0
        self.buckets: dict[str, _KindRepresentativeBucket] = {}

    def record(
        self,
        timestamp: int,
        kind: str,
        record: dict[str, Any],
        target_pid: int | None,
        ready_tick: int | None = None,
        start_tick: int | None = None,
    ) -> None:
        self.total_events += 1
        seq = self.total_events
        self.counts_by_kind[kind] = self.counts_by_kind.get(kind, 0) + 1
        if self.first_ts is None or timestamp < self.first_ts:
            self.first_ts = timestamp
        if self.last_ts is None or timestamp > self.last_ts:
            self.last_ts = timestamp
        third = 0 if timestamp < self.third1 else (1 if timestamp < self.third2 else 2)
        self.thirds[third] += 1

        ev_pid = record.get("pid")
        if target_pid is not None and ev_pid is not None:
            if ev_pid == target_pid:
                self.target_pid_events += 1
            else:
                self.other_pid_events += 1
        ev_tid = record.get("tid")
        if isinstance(ev_tid, int) and ev_tid > 0:
            if ev_tid in self.tid_counts or len(self.tid_counts) < 64:
                self.tid_counts[ev_tid] += 1
            else:
                self.tid_overflow += 1

        if kind == "THREAD_WAIT":
            self.wait_count += 1
            wr = record.get("wait_reason")
            if wr is not None:
                self.wait_reasons[int(wr)] += 1
            if start_tick is not None and timestamp > start_tick:
                clipped_start = max(start_tick, self.p_start)
                clipped_end = min(timestamp, self.p_end) if self.p_end > self.p_start else timestamp
                dur = max(0, clipped_end - clipped_start)
                self.wait_total_ticks += dur
                if dur > self.wait_max_ticks:
                    self.wait_max_ticks = dur
                    self.wait_max_meta = {"tid": ev_tid, "wait_reason": wr, "ts_tick": timestamp}
        elif kind == "THREAD_RUNNING":
            self.run_count += 1
            if start_tick is not None and timestamp > start_tick:
                clipped_start = max(start_tick, self.p_start)
                clipped_end = min(timestamp, self.p_end) if self.p_end > self.p_start else timestamp
                dur = max(0, clipped_end - clipped_start)
                self.run_total_ticks += dur
                if dur > self.run_max_ticks:
                    self.run_max_ticks = dur
                    self.run_max_meta = {"tid": ev_tid, "core": record.get("core"), "ts_tick": timestamp}
        elif kind == "THREAD_DISPATCH":
            self.dispatch_count += 1
            d_ms = float(record.get("dispatch_delay_ms") or 0.0)
            if d_ms > self.dispatch_max_ms:
                self.dispatch_max_ms = d_ms
            if target_pid is not None and ev_pid == target_pid:
                self.dispatch_target_count += 1
                overlap_ticks = (timestamp - max(ready_tick, self.p_start)) if ready_tick is not None else 0
                score = float(overlap_ticks) if overlap_ticks > 0 else d_ms
                if self.best_target_dispatch is None or score > self.best_target_dispatch[0]:
                    self.best_target_dispatch = (score, timestamp, record, ready_tick)
            else:
                self.dispatch_other_count += 1
        elif kind in ("DPC", "ISR"):
            self.dpc_isr_count += 1
            dur_ms = float(record.get("duration_ms") or 0.0)
            self.dpc_isr_total_ms += dur_ms
            if dur_ms > self.dpc_isr_max_ms:
                self.dpc_isr_max_ms = dur_ms
        elif kind == "HARD_FAULT":
            self.hard_fault_count += 1
            self.hard_fault_total_bytes += max(0, int(record.get("bytes") or 0))
            if target_pid is not None and ev_pid == target_pid:
                self.hard_fault_target_count += 1
            else:
                self.hard_fault_other_count += 1
        elif kind == "DISK_IO":
            self.disk_io_count += 1
            lat = float(record.get("latency_ms") or 0.0)
            if lat > self.disk_io_max_ms:
                self.disk_io_max_ms = lat
            self.disk_io_total_bytes += max(0, int(record.get("bytes") or 0))

        bucket = self.buckets.get(kind)
        if bucket is None:
            bucket = _KindRepresentativeBucket(kind, self.phase)
            self.buckets[kind] = bucket
        sev = _event_severity(kind, record, timestamp, start_tick)
        bucket.add(seq, timestamp, third, sev, (timestamp, kind, record, ready_tick, start_tick, seq))


class _FrameEtwWindow:
    __slots__ = ("first", "start", "end", "last", "phases")

    def __init__(self, first: int, start: int, end: int, last: int) -> None:
        self.first = first
        self.start = start
        self.end = end
        self.last = last
        self.phases = {
            "before": _PhaseWindowState("before", first, start),
            "during": _PhaseWindowState("during", start, end),
            "after": _PhaseWindowState("after", end, last),
        }


class EtwEventAnalyzer:
    """Aggregates ETW kernel & GPU events into bounded diagnostic summaries."""

    def __init__(
        self,
        perf_freq: int = 10_000_000,
        data_source: str = "ETW_SYNTHETIC_TEST",
        clock_freq: int = 10_000_000,
    ) -> None:
        self.perf_freq = max(1, int(perf_freq))
        self.clock_freq = max(1, int(clock_freq))
        self.data_source = data_source
        self.total_events = 0
        self.providers_seen: Counter[str] = Counter()
        self.start_ts: int | None = None
        self.end_ts: int | None = None

        # Image ranges for module resolution: parallel sorted bases list + metadata
        self._img_bases: list[int] = []
        self._img_entries: list[tuple[int, int, str]] = []
        self.pid_names: dict[int, str] = {}
        self.tid_to_pid: dict[int, int] = {}

        # CPU / Thread / Scheduler tracking
        self.core_cswitch_counts: Counter[int] = Counter()
        self.proc_cswitch_counts: Counter[int] = Counter()
        self.preempted_cswitches = 0
        self.voluntary_wait_cswitches = 0
        self.proc_cpu_ms: defaultdict[int, float] = defaultdict(float)
        self._core_current_tid: dict[int, tuple[int, int]] = {}  # core -> (tid, ts)
        self._ready_ts: dict[int, int] = {}
        self._ready_event_source: dict[int, tuple[int | None, int | None, str]] = {}
        self._target_waits: dict[int, tuple[int, int | None]] = {}
        self.dispatch_delays_ms: deque[float] = deque(maxlen=20_000)
        self.dispatch_hist = StreamingHistogram()
        self.dispatch_count = 0
        self.target_pid: int | None = None
        self.target_dispatch_count = 0
        self.dispatch_sum_ms = 0.0
        self.dispatch_max_ms = 0.0
        self.thread_max_dispatch_ms: defaultdict[int, float] = defaultdict(float)
        self.dispatch_spikes: list[dict[str, Any]] = []
        self.target_dispatch_spikes: list[dict[str, Any]] = []

        # DPC / ISR tracking
        self.dpc_count = 0
        self.isr_count = 0
        self.dpc_total_ms = 0.0
        self.isr_total_ms = 0.0
        self.driver_dpc_ms: defaultdict[str, float] = defaultdict(float)
        self.driver_dpc_count: Counter[str] = Counter()
        self.driver_isr_ms: defaultdict[str, float] = defaultdict(float)
        self.driver_isr_count: Counter[str] = Counter()
        self.dpc_isr_events: list[dict[str, Any]] = []

        # Hard Page Faults & Disk I/O
        self.hard_fault_count = 0
        self.hard_fault_bytes = 0
        self.proc_hard_faults: Counter[int] = Counter()
        self.hard_fault_events: list[dict[str, Any]] = []

        self._disk_inflight: dict[int, int] = {}  # IRP -> initiation timestamp
        self.disk_io_count = 0
        self.disk_io_bytes = 0
        self.disk_latencies_ms: deque[float] = deque(maxlen=20_000)
        self.disk_lat_hist = StreamingHistogram()
        self.disk_lat_count = 0
        self.disk_lat_sum_ms = 0.0
        self.disk_lat_max_ms = 0.0
        self.disk_max_latency_by_disk: defaultdict[int, float] = defaultdict(float)
        self.disk_io_events: list[dict[str, Any]] = []

        # GPU (DxgKrnl)
        self.dxgkrnl_events = 0
        self.dxgkrnl_by_id: Counter[int] = Counter()
        self.dxgkrnl_timestamps: list[float] = []
        self._frame_segments: list[int] = []
        self._frame_segment_matches: list[tuple] = []
        self._windows_by_frame: dict[int, _FrameEtwWindow] = {}
        self._gpu_submissions: set[tuple[int, int, int]] = set()

    def track_frame_windows(self, windows):
        """Retain capped context around measured frame bounds while decoding the trace."""
        for window in (windows or ())[:MAX_SPIKE_WINDOWS]:
            fields = ("frame_index", "context_start_qpc", "start_qpc", "end_qpc", "context_end_qpc")
            idx, first, start, end, last = (window.get(key) for key in fields)
            if (not all(type(value) is int for value in (idx, first, start, end, last))
                    or not 0 <= first <= start < end <= last or idx in self._windows_by_frame):
                continue
            if len(self._windows_by_frame) >= MAX_SPIKE_WINDOWS:
                break
            self._windows_by_frame[idx] = _FrameEtwWindow(first, start, end, last)
        ordered = sorted(self._windows_by_frame.values(), key=lambda win: win.first, reverse=True)
        self._frame_segments = sorted({tick for win in ordered for tick in (win.first, win.start, win.end + 1, win.last + 1)})
        self._frame_segment_matches = [tuple(
            (win, "before" if tick < win.start else "after" if tick > win.end else "during")
            for win in ordered if win.first <= tick <= win.last
        ) for tick in self._frame_segments]

    def _matching_frames(self, timestamp):
        segments = self._frame_segments
        if not segments or not segments[0] <= timestamp < segments[-1]:
            return ()
        return self._frame_segment_matches[bisect.bisect_right(segments, timestamp) - 1]

    def _record_frame_event(
        self,
        timestamp: int,
        kind: str,
        record: dict[str, Any],
        *,
        matches=None,
        ready_tick: int | None = None,
        start_tick: int | None = None,
    ) -> None:
        if matches is None:
            matches = self._matching_frames(timestamp)
        if not matches:
            return
        for win, phase in matches:
            win.phases[phase].record(timestamp, kind, record, self.target_pid, ready_tick=ready_tick, start_tick=start_tick)

    def _thread_lifecycle(self, thread_id, proc_id, opcode):
        if not thread_id:
            return
        previous_pid = self.tid_to_pid.get(thread_id)
        if opcode in (2, 4) and previous_pid == proc_id:
            self.tid_to_pid.pop(thread_id, None)
        elif opcode in (1, 3):
            self.tid_to_pid[thread_id] = proc_id
        else:
            return
        if opcode != 3 or previous_pid != proc_id:
            self._ready_ts.pop(thread_id, None)
            self._ready_event_source.pop(thread_id, None)
            self._target_waits.pop(thread_id, None)

    def _record_ready(self, thread_id, timestamp, cpu_index, source_tid=0, flags=0):
        wait = self._target_waits.pop(thread_id, None) if self._target_waits else None
        if flags & 0x6:  # Swapped-out threads receive a later ReadyThread event.
            self._ready_ts.pop(thread_id, None)
            self._ready_event_source.pop(thread_id, None)
            return
        self._ready_ts[thread_id] = timestamp
        if not self._frame_segments or not self.target_pid or self.tid_to_pid.get(thread_id) != self.target_pid:
            return
        if wait and wait[0] < timestamp:
            matches = self._matching_frames(timestamp)
            if matches:
                self._record_frame_event(timestamp, "THREAD_WAIT", {
                    "pid": self.target_pid, "tid": thread_id, "wait_reason": wait[1], "source": "ETW_CSWITCH_READY",
                }, matches=matches, ready_tick=timestamp, start_tick=wait[0])
        running = self._core_current_tid.get(cpu_index)
        if flags & 1:
            self._ready_event_source[thread_id] = (None, None, "DPC")
        elif source_tid and source_tid != thread_id and running and running[0] == source_tid:
            self._ready_event_source[thread_id] = (source_tid, self.tid_to_pid.get(source_tid), "RUNNING_THREAD_CONTEXT")
        else:
            self._ready_event_source[thread_id] = (None, None, "UNKNOWN")

    def _ts_sec(self, ts: int) -> float:
        base = self.start_ts if self.start_ts is not None else ts
        return round((ts - base) / float(self.clock_freq), 6)

    def _ticks_to_ms(self, dt_ticks: int) -> float:
        return (dt_ticks * 1000.0) / float(self.clock_freq)

    def _add_image(self, base: int, size: int, filename: str) -> None:
        if base <= 0 or size <= 0 or not filename:
            return
        short = Path(filename.replace("\\Device\\HarddiskVolume", "Drive")).name or filename
        idx = bisect.bisect_left(self._img_bases, base)
        if idx < len(self._img_bases) and self._img_bases[idx] == base:
            self._img_entries[idx] = (base, base + size, short)
        else:
            self._img_bases.insert(idx, base)
            self._img_entries.insert(idx, (base, base + size, short))

    def resolve_module(self, addr: int) -> str:
        if addr <= 0:
            return "UNKNOWN_ADDRESS (ImageLoad/symbol eksik)"
        idx = bisect.bisect_right(self._img_bases, addr) - 1
        if idx >= 0:
            start, end, name = self._img_entries[idx]
            if start <= addr < end:
                return name
        return f"UNKNOWN_0x{addr:x} (ImageLoad/symbol eksik)"

    def ingest_raw_record(
        self,
        provider_guid: str,
        opcode: int,
        event_id: int,
        pid: int,
        tid: int,
        timestamp: int,
        cpu_index: int,
        user_data: bytes,
        ptr_size: int = 8,
        *,
        version: int = 0,
    ) -> None:
        """Decode real Win32/Win64 ETW binary MOF payloads."""
        guid = provider_guid.lower()
        self.total_events += 1
        self.providers_seen[guid] += 1
        if self.start_ts is None or timestamp < self.start_ts:
            self.start_ts = timestamp
        if self.end_ts is None or timestamp > self.end_ts:
            self.end_ts = timestamp

        pfmt = "<I" if ptr_size == 4 else "<Q"
        psz = 4 if ptr_size == 4 else 8

        if guid == GUID_IMAGE and opcode in (1, 2, 3, 4, 10) and len(user_data) >= (psz * 2 + 4):
            img_base = struct.unpack_from(pfmt, user_data, 0)[0]
            img_size = struct.unpack_from(pfmt, user_data, psz)[0]
            proc_id = struct.unpack_from("<I", user_data, psz * 2)[0]
            fname = ""
            for off in (48, 56, 40, 32, 24):
                cand = _read_utf16z(user_data, off)
                if "." in cand and ("\\" in cand or cand.lower().endswith((".sys", ".dll", ".exe"))):
                    fname = cand
                    break
            if fname:
                self._add_image(img_base, int(img_size & 0xFFFFFFFF), fname)
                if proc_id and fname.lower().endswith(".exe") and proc_id not in self.pid_names:
                    self.pid_names[proc_id] = Path(fname).name
            return

        if guid == GUID_PROCESS and opcode in (1, 2, 3, 4) and len(user_data) >= (psz + 20):
            proc_id = struct.unpack_from("<I", user_data, psz)[0]
            for off in range(psz + 20, min(len(user_data), 96)):
                s = _read_cstr(user_data, off)
                if s.lower().endswith(".exe"):
                    self.pid_names[proc_id] = Path(s).name
                    break
            return

        if guid == GUID_THREAD:
            if opcode in (1, 2, 3, 4) and len(user_data) >= 8:
                proc_id, thread_id = struct.unpack_from("<II", user_data, 0)
                self._thread_lifecycle(thread_id, proc_id, opcode)
            elif opcode == 36 and len(user_data) >= 16:
                new_tid, old_tid = struct.unpack_from("<II", user_data, 0)
                self._record_cswitch(cpu_index, timestamp, old_tid, new_tid, old_state=user_data[14],
                                     wait_reason=user_data[12])
            elif opcode == 50 and len(user_data) >= 4:
                t_tid = struct.unpack_from("<I", user_data, 0)[0]
                self._record_ready(t_tid, timestamp, cpu_index, tid, user_data[6] if len(user_data) >= 7 else 0)
            return

        if guid == GUID_PERFINFO:
            if opcode in (66, 68, 69) and len(user_data) >= (8 + psz):
                initial_time = struct.unpack_from("<q", user_data, 0)[0]
                routine = struct.unpack_from(pfmt, user_data, 8)[0]
                dur_ms = self._ticks_to_ms(timestamp - initial_time)
                if 0 <= dur_ms < 5000.0:
                    self._record_dpc(timestamp, routine, dur_ms)
            elif opcode == 67 and len(user_data) >= (8 + psz):
                initial_time = struct.unpack_from("<q", user_data, 0)[0]
                routine = struct.unpack_from(pfmt, user_data, 8)[0]
                dur_ms = self._ticks_to_ms(timestamp - initial_time)
                if 0 <= dur_ms < 5000.0:
                    self._record_isr(timestamp, routine, dur_ms)
            return

        if guid == GUID_PAGEFAULT and opcode == 32 and len(user_data) >= 24 + psz * 2:
            # The event header may identify the completing thread, not the faulting thread.
            t_tid, byte_cnt = struct.unpack_from("<II", user_data, 16 + psz * 2)
            fault_pid = self.tid_to_pid.get(t_tid) or (pid if t_tid and tid == t_tid and pid > 4 else 0)
            self._record_hard_fault(timestamp, fault_pid, t_tid, byte_cnt)
            return

        if guid == GUID_DISKIO:
            if opcode in (12, 13) and len(user_data) >= psz:
                irp = struct.unpack_from(pfmt, user_data, 0)[0]
                if irp:
                    self._disk_inflight.pop(irp, None)
                    if len(self._disk_inflight) >= MAX_PENDING_DISK_REQUESTS:
                        del self._disk_inflight[next(iter(self._disk_inflight))]
                    self._disk_inflight[irp] = timestamp
            elif opcode in (10, 11) and len(user_data) >= 24 + psz * 2:
                disk_num, _, transfer_size = struct.unpack_from("<III", user_data, 0)
                irp = struct.unpack_from(pfmt, user_data, 24 + psz)[0]
                issued_at = self._disk_inflight.pop(irp, None)
                high_res_at = 24 + psz * 2
                high_res = struct.unpack_from("<Q", user_data, high_res_at)[0] if len(user_data) >= high_res_at + 8 else 0
                lat_ms = high_res * 1000.0 / self.perf_freq if high_res else None
                if lat_ms is None and issued_at is not None and issued_at <= timestamp:
                    lat_ms = self._ticks_to_ms(timestamp - issued_at)
                self._record_disk_io(timestamp, disk_num, transfer_size, lat_ms)
            return

        if guid == GUID_DXGKRNL:
            self.dxgkrnl_events += 1
            self.dxgkrnl_by_id[int(event_id)] += 1
            if len(self.dxgkrnl_timestamps) < 500:
                self.dxgkrnl_timestamps.append(self._ts_sec(timestamp))
            if self._frame_segments and pid == self.target_pid:
                matches = self._matching_frames(timestamp)
                if matches:
                    self._record_frame_event(timestamp, "DXGKRNL_MARKER", {"pid": pid, "event_id": event_id}, matches=matches)
        if guid in (GUID_DXGKRNL, GUID_DXGI) and self._frame_segments and self.target_pid:
            self._record_graphics_identity(guid, event_id, opcode, version, pid, tid, timestamp, user_data, ptr_size)

    def _record_graphics_identity(self, guid, event_id, opcode, version, pid, tid, timestamp, user_data, ptr_size):
        if pid != self.target_pid and (pid not in (0, 4) or not self._gpu_submissions):
            return
        matches = self._matching_frames(timestamp)
        if not matches:
            return
        decoded = decode_graphics_identity(guid, event_id, opcode, version, pid, tid, user_data, ptr_size)
        if decoded is None:
            return
        kind, evidence = decoded
        key = (evidence.get("gpu_context"), evidence.get("submit_sequence"), evidence.get("packet_id"))
        if pid != self.target_pid and (kind != "GPU_QUEUE_COMPLETE" or key not in self._gpu_submissions):
            return
        self._record_frame_event(timestamp, kind, evidence, matches=matches)
        if kind in ("GPU_QUEUE_SUBMIT", "GPU_FENCE_WAIT", "GPU_FENCE_SIGNAL"):
            self._gpu_submissions.add(key)

    def _record_cswitch(
        self,
        cpu_index: int,
        timestamp: int,
        old_tid: int,
        new_tid: int,
        *,
        old_state: int | None = None,
        wait_reason: int | None = None,
    ) -> None:
        self.core_cswitch_counts[cpu_index] += 1
        if old_state == 1:
            self.preempted_cswitches += 1
        elif old_state == 5:
            self.voluntary_wait_cswitches += 1
        prev = self._core_current_tid.get(cpu_index)
        if prev is not None:
            prev_tid, prev_ts = prev
            dt_ms = max(0.0, self._ticks_to_ms(timestamp - prev_ts))
            if dt_ms < 5000.0:
                p_pid = self.tid_to_pid.get(prev_tid, 0)
                self.proc_cpu_ms[p_pid] += dt_ms
                if (self._frame_segments and p_pid and p_pid == self.target_pid and prev_tid == old_tid
                        and prev_ts < timestamp):
                    matches = self._matching_frames(timestamp)
                    if matches:
                        self._record_frame_event(timestamp, "THREAD_RUNNING", {
                            "pid": p_pid, "tid": old_tid, "core": cpu_index, "source": "ETW_CSWITCH",
                        }, matches=matches, start_tick=prev_ts)
                    if old_state == 5 and (len(self._target_waits) < 4096 or old_tid in self._target_waits):
                        self._target_waits[old_tid] = (timestamp, wait_reason)
        self._core_current_tid[cpu_index] = (new_tid, timestamp)

        new_pid = self.tid_to_pid.get(new_tid, 0)
        self.proc_cswitch_counts[new_pid] += 1

        r_ts = self._ready_ts.pop(new_tid, None)
        if self._target_waits:
            self._target_waits.pop(new_tid, None)  # Dispatch without ReadyThread leaves the wait endpoint unknown.
        source = self._ready_event_source.pop(new_tid, (None, None, "UNKNOWN")) if self._ready_event_source else (None, None, "UNKNOWN")
        if r_ts is not None and timestamp >= r_ts:
            delay_ms = self._ticks_to_ms(timestamp - r_ts)
            if delay_ms < 5000.0:
                self.dispatch_delays_ms.append(delay_ms)
                self.dispatch_hist.add(delay_ms)
                self.dispatch_count += 1
                targeted = new_pid == self.target_pid
                if targeted:
                    self.target_dispatch_count += 1
                self.dispatch_sum_ms += delay_ms
                if delay_ms > self.dispatch_max_ms:
                    self.dispatch_max_ms = delay_ms
                if delay_ms > self.thread_max_dispatch_ms[new_tid]:
                    self.thread_max_dispatch_ms[new_tid] = delay_ms
                target_list = self.target_dispatch_spikes if targeted else self.dispatch_spikes
                if delay_ms >= 2.0:
                    matches = self._matching_frames(timestamp) if targeted and self._frame_segments else ()
                    if not matches and len(target_list) >= 200:
                        return
                    event = {
                        "tid": new_tid,
                        "pid": new_pid,
                        "process": self.pid_names.get(new_pid),
                        "core": cpu_index,
                        "dispatch_delay_ms": round(delay_ms, 3),
                    }
                    if len(target_list) < 200:
                        event["ts_sec"] = self._ts_sec(timestamp)
                        target_list.append(event)
                    if matches:
                        self._record_frame_event(timestamp, "THREAD_DISPATCH", {
                            **event, "ready_event_source_tid": source[0],
                            "ready_event_source_pid": source[1], "ready_event_source": source[2],
                        }, matches=matches, ready_tick=r_ts)

    def _record_dpc(self, timestamp: int, routine: int, dur_ms: float) -> None:
        self.dpc_count += 1
        self.dpc_total_ms += dur_ms
        mod = self.resolve_module(routine)
        self.driver_dpc_ms[mod] += dur_ms
        self.driver_dpc_count[mod] += 1
        if dur_ms >= 0.5:
            matches = self._matching_frames(timestamp) if self._frame_segments else ()
            if not matches and len(self.dpc_isr_events) >= 200:
                return
            event = {
                "kind": "DPC",
                "driver": mod,
                "duration_ms": round(dur_ms, 3),
            }
            if len(self.dpc_isr_events) < 200:
                event["ts_sec"] = self._ts_sec(timestamp)
                self.dpc_isr_events.append(event)
            if matches:
                self._record_frame_event(timestamp, "DPC", event, matches=matches)

    def _record_isr(self, timestamp: int, routine: int, dur_ms: float) -> None:
        self.isr_count += 1
        self.isr_total_ms += dur_ms
        mod = self.resolve_module(routine)
        self.driver_isr_ms[mod] += dur_ms
        self.driver_isr_count[mod] += 1
        if dur_ms >= 0.2:
            matches = self._matching_frames(timestamp) if self._frame_segments else ()
            if not matches and len(self.dpc_isr_events) >= 200:
                return
            event = {
                "kind": "ISR",
                "driver": mod,
                "duration_ms": round(dur_ms, 3),
            }
            if len(self.dpc_isr_events) < 200:
                event["ts_sec"] = self._ts_sec(timestamp)
                self.dpc_isr_events.append(event)
            if matches:
                self._record_frame_event(timestamp, "ISR", event, matches=matches)

    def _record_hard_fault(self, timestamp: int, pid: int, tid: int, byte_count: int) -> None:
        self.hard_fault_count += 1
        self.hard_fault_bytes += max(0, int(byte_count))
        self.proc_hard_faults[pid] += 1
        matches = self._matching_frames(timestamp) if self._frame_segments and pid == self.target_pid else ()
        if len(self.hard_fault_events) < 200 or matches:
            event = {
                "pid": pid,
                "tid": tid,
                "process": self.pid_names.get(pid),
                "bytes": int(byte_count),
            }
            if len(self.hard_fault_events) < 200:
                event["ts_sec"] = self._ts_sec(timestamp)
                self.hard_fault_events.append(event)
            if matches:
                self._record_frame_event(timestamp, "HARD_FAULT", event, matches=matches)

    def _record_disk_io(self, timestamp: int, disk_num: int, size_bytes: int, latency_ms: float | None) -> None:
        self.disk_io_count += 1
        self.disk_io_bytes += max(0, int(size_bytes))
        if latency_ms is not None and 0 <= latency_ms < 30_000.0:
            self.disk_latencies_ms.append(latency_ms)
            self.disk_lat_hist.add(latency_ms)
            self.disk_lat_count += 1
            self.disk_lat_sum_ms += latency_ms
            if latency_ms > self.disk_lat_max_ms:
                self.disk_lat_max_ms = latency_ms
            if latency_ms > self.disk_max_latency_by_disk[disk_num]:
                self.disk_max_latency_by_disk[disk_num] = latency_ms
            if latency_ms >= 10.0:
                matches = self._matching_frames(timestamp) if self._frame_segments else ()
                if not matches and len(self.disk_io_events) >= 200:
                    return
                event = {
                    "disk_number": disk_num,
                    "bytes": int(size_bytes),
                    "latency_ms": round(latency_ms, 3),
                }
                if len(self.disk_io_events) < 200:
                    event["ts_sec"] = self._ts_sec(timestamp)
                    self.disk_io_events.append(event)
                if matches:
                    self._record_frame_event(timestamp, "DISK_IO", event, matches=matches)

    def ingest_dict_event(self, ev: dict[str, Any]) -> None:
        """Ingest normalized dictionary event for deterministic testing & validation."""
        kind = str(ev.get("type") or "")
        ts_100ns = int(float(ev.get("ts_sec", 0.0)) * 10_000_000)
        self.total_events += 1
        self.providers_seen[kind] += 1
        if self.start_ts is None or ts_100ns < self.start_ts:
            self.start_ts = ts_100ns
        if self.end_ts is None or ts_100ns > self.end_ts:
            self.end_ts = ts_100ns

        if kind == "ImageLoad":
            self._add_image(int(ev["base"]), int(ev["size"]), str(ev["filename"]))
        elif kind == "Process":
            self.pid_names[int(ev["pid"])] = str(ev["name"])
        elif kind in ("ThreadStart", "ThreadEnd"):
            self._thread_lifecycle(int(ev["tid"]), int(ev["pid"]), 1 if kind == "ThreadStart" else 2)
        elif kind == "ReadyThread":
            self._record_ready(int(ev["tid"]), ts_100ns, int(ev.get("core", 0)),
                               int(ev.get("source_tid", 0)), int(ev.get("flags", 0)))
        elif kind == "CSwitch":
            self._record_cswitch(
                int(ev.get("core", 0)),
                ts_100ns,
                int(ev.get("old_tid", 0)),
                int(ev.get("new_tid", 0)),
                old_state=ev.get("old_state"), wait_reason=ev.get("wait_reason"),
            )
        elif kind == "DPC":
            self._record_dpc(ts_100ns, int(ev.get("routine", 0)), float(ev.get("duration_ms", 0.0)))
        elif kind == "ISR":
            self._record_isr(ts_100ns, int(ev.get("routine", 0)), float(ev.get("duration_ms", 0.0)))
        elif kind == "HardFault":
            tid = int(ev.get("tid", 0))
            pid = int(ev.get("pid", self.tid_to_pid.get(tid, 0)))
            self._record_hard_fault(ts_100ns, pid, tid, int(ev.get("bytes", 4096)))
        elif kind == "DiskIo":
            self._record_disk_io(
                ts_100ns,
                int(ev.get("disk_number", 0)),
                int(ev.get("bytes", 0)),
                float(ev.get("latency_ms", 0.0)),
            )
        elif kind == "DxgKrnl":
            self.dxgkrnl_events += 1
            self.dxgkrnl_by_id[int(ev.get("event_id", 1))] += 1
            if len(self.dxgkrnl_timestamps) < 500:
                self.dxgkrnl_timestamps.append(self._ts_sec(ts_100ns))
            if self._frame_segments and ev.get("pid") == self.target_pid:
                matches = self._matching_frames(ts_100ns)
                if matches:
                    self._record_frame_event(ts_100ns, "DXGKRNL_MARKER", {"pid": ev.get("pid"), "event_id": ev.get("event_id")}, matches=matches)

    def correlate_with_spikes(self, spike_windows: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        if not spike_windows:
            return []
        correlated: list[dict[str, Any]] = []
        for win in spike_windows[:MAX_SPIKE_WINDOWS]:
            s_t = float(win.get("start_sec", 0.0))
            e_t = float(win.get("end_sec", s_t))
            result = {
                "frame_index": win.get("frame_index"),
                "window_start_sec": s_t,
                "window_end_sec": e_t,
                "frametime_ms": win.get("frametime_ms"),
            }
            tracked = self._windows_by_frame.get(win.get("frame_index"))
            if tracked is not None and self.start_ts is not None and self.end_ts is not None:
                phases: dict[str, list[dict[str, Any]]] = {"before": [], "during": [], "after": []}
                phase_meta: dict[str, dict[str, int]] = {}
                total_dropped = 0
                dep_dropped = 0
                for phase_name, pstate in tracked.phases.items():
                    raw_rows: list[tuple] = []
                    for kind, bucket in pstate.buckets.items():
                        kept = bucket.finalize()
                        raw_rows.extend(kept)
                        omitted = max(0, bucket.total - len(kept))
                        total_dropped += omitted
                        if kind in _FRAME_DEPENDENCY_KINDS:
                            dep_dropped += omitted
                    raw_rows.sort(key=lambda row: (row[0], row[5]))
                    out_rows = phases[phase_name]
                    for timestamp, kind, event, ready, start, _seq in raw_rows:
                        entry = {**event, "ts_sec": self._ts_sec(timestamp), "kind": kind}
                        if ready is not None:
                            entry["ready_sec"] = self._ts_sec(ready)
                        if start is not None:
                            key = "wait_start_sec" if kind == "THREAD_WAIT" else "run_start_sec"
                            entry[key] = self._ts_sec(start)
                        out_rows.append(entry)
                    phase_meta[phase_name] = {
                        "total_events": pstate.total_events,
                        "retained_events": len(out_rows),
                        "omitted_events": max(0, pstate.total_events - len(out_rows)),
                    }
                during = phases["during"]
                dstate = tracked.phases["during"]
                frame_span_ticks = max(1, tracked.end - tracked.start)
                if dstate.first_ts is not None and dstate.last_ts is not None:
                    obs_span = [self._ts_sec(dstate.first_ts), self._ts_sec(dstate.last_ts)]
                    cov_pct = round(min(100.0, max(0.0, (dstate.last_ts - dstate.first_ts) * 100.0 / frame_span_ticks)), 2)
                else:
                    obs_span = None
                    cov_pct = 0.0
                best_td = None
                if dstate.best_target_dispatch is not None:
                    _score, b_ts, b_rec, b_ready = dstate.best_target_dispatch
                    best_td = {
                        **b_rec,
                        "kind": "THREAD_DISPATCH",
                        "ts_sec": self._ts_sec(b_ts),
                        "ready_sec": self._ts_sec(b_ready) if b_ready is not None else None,
                    }
                window_evidence_summary = {
                    "evaluation_scope": "COMPLETE_WINDOW_AGGREGATED",
                    "selection_policy": "EARLY_MIDDLE_LATE_AND_TOP_SEVERITY",
                    "during": {
                        "total_events": dstate.total_events,
                        "retained_events": len(during),
                        "omitted_events": max(0, dstate.total_events - len(during)),
                        "counts_by_kind": dict(sorted(dstate.counts_by_kind.items())),
                        "target_pid_events": dstate.target_pid_events,
                        "other_pid_events": dstate.other_pid_events,
                        "top_tids": [
                            {"tid": tid, "events": cnt}
                            for tid, cnt in dstate.tid_counts.most_common(8)
                        ],
                        "tid_overflow_events": dstate.tid_overflow,
                        "thirds_distribution": {
                            "early": dstate.thirds[0],
                            "middle": dstate.thirds[1],
                            "late": dstate.thirds[2],
                        },
                        "observed_span_sec": obs_span,
                        "window_time_coverage_pct": cov_pct,
                        "wait_reasons": {str(k): v for k, v in sorted(dstate.wait_reasons.items())},
                        "thread_wait": {
                            "count": dstate.wait_count,
                            "total_ms": round(self._ticks_to_ms(dstate.wait_total_ticks), 3),
                            "max_ms": round(self._ticks_to_ms(dstate.wait_max_ticks), 3),
                            "max_tid": dstate.wait_max_meta["tid"] if dstate.wait_max_meta else None,
                            "max_wait_reason": dstate.wait_max_meta["wait_reason"] if dstate.wait_max_meta else None,
                        },
                        "thread_running": {
                            "count": dstate.run_count,
                            "total_ms": round(self._ticks_to_ms(dstate.run_total_ticks), 3),
                            "max_ms": round(self._ticks_to_ms(dstate.run_max_ticks), 3),
                            "max_tid": dstate.run_max_meta["tid"] if dstate.run_max_meta else None,
                        },
                        "thread_dispatch": {
                            "count": dstate.dispatch_count,
                            "target_count": dstate.dispatch_target_count,
                            "other_count": dstate.dispatch_other_count,
                            "max_delay_ms": round(dstate.dispatch_max_ms, 3),
                            "best_target": best_td,
                        },
                        "dpc_isr": {
                            "count": dstate.dpc_isr_count,
                            "total_ms": round(dstate.dpc_isr_total_ms, 3),
                            "max_ms": round(dstate.dpc_isr_max_ms, 3),
                        },
                        "hard_faults": {
                            "count": dstate.hard_fault_count,
                            "target_count": dstate.hard_fault_target_count,
                            "other_count": dstate.hard_fault_other_count,
                            "total_bytes": dstate.hard_fault_total_bytes,
                        },
                        "disk_io": {
                            "count": dstate.disk_io_count,
                            "max_latency_ms": round(dstate.disk_io_max_ms, 3),
                            "total_bytes": dstate.disk_io_total_bytes,
                        },
                    },
                    "phases": phase_meta,
                }
                result.update(
                    frame_events=phases, frame_events_dropped=total_dropped,
                    frame_dependency_events_dropped=dep_dropped,
                    window_evidence_summary=window_evidence_summary,
                    frame_start_sec=self._ts_sec(tracked.start), frame_end_sec=self._ts_sec(tracked.end),
                    frame_bounds_covered=(self.start_ts <= tracked.start < tracked.end <= self.end_ts),
                    context_bounds_covered=(self.start_ts <= tracked.first and self.end_ts >= tracked.last),
                    dpc_isr_spikes=[row for row in during if row["kind"] in ("DPC", "ISR")][:10],
                    thread_dispatch_spikes=[row for row in during if row["kind"] == "THREAD_DISPATCH"],
                    hard_faults=[row for row in during if row["kind"] == "HARD_FAULT"],
                    disk_io_spikes=[row for row in during if row["kind"] == "DISK_IO"],
                    dxgkrnl_events_in_window=dstate.counts_by_kind.get("DXGKRNL_MARKER", 0),
                )
            else:
                dpcs = [x for x in self.dpc_isr_events if s_t <= x["ts_sec"] <= e_t]
                sched = [x for x in self.target_dispatch_spikes if s_t <= x["ts_sec"] <= e_t]
                sched.extend(x for x in self.dispatch_spikes if s_t <= x["ts_sec"] <= e_t)
                faults = [x for x in self.hard_fault_events if s_t <= x["ts_sec"] <= e_t]
                disks = [x for x in self.disk_io_events if s_t <= x["ts_sec"] <= e_t]
                result.update(dpc_isr_spikes=dpcs[:10], thread_dispatch_spikes=sched[:10], hard_faults=faults[:10],
                              disk_io_spikes=disks[:10],
                              dxgkrnl_events_in_window=sum(1 for t in self.dxgkrnl_timestamps if s_t <= t <= e_t))
            correlated.append(result)
        return correlated

    def build_summary(self, *, spike_windows: list[dict[str, Any]] | None = None, file_path: str | None = None) -> dict[str, Any]:
        dur_sec = (
            round(max(0.0, (self.end_ts - self.start_ts) / float(self.clock_freq)), 3)
            if self.start_ts is not None and self.end_ts is not None
            else 0.0
        )
        delays = sorted(self.dispatch_delays_ms)
        if self.dispatch_count > len(delays) and self.dispatch_hist.total > 0:
            d_p95 = self.dispatch_hist.percentile(0.95)
            d_p99 = self.dispatch_hist.percentile(0.99)
        else:
            d_p95 = round(delays[int(0.95 * (len(delays) - 1))], 3) if delays else None
            d_p99 = round(delays[int(0.99 * (len(delays) - 1))], 3) if delays else None
        disk_lats = sorted(self.disk_latencies_ms)
        if self.disk_lat_count > len(disk_lats) and self.disk_lat_hist.total > 0:
            disk_p95 = self.disk_lat_hist.percentile(0.95)
            disk_p99 = self.disk_lat_hist.percentile(0.99)
        else:
            disk_p95 = round(disk_lats[int(0.95 * (len(disk_lats) - 1))], 3) if disk_lats else None
            disk_p99 = round(disk_lats[int(0.99 * (len(disk_lats) - 1))], 3) if disk_lats else None

        top_drivers = sorted(
            [
                {
                    "driver": mod,
                    "dpc_ms": round(self.driver_dpc_ms.get(mod, 0.0), 3),
                    "dpc_count": self.driver_dpc_count.get(mod, 0),
                    "isr_ms": round(self.driver_isr_ms.get(mod, 0.0), 3),
                    "isr_count": self.driver_isr_count.get(mod, 0),
                    "total_ms": round(self.driver_dpc_ms.get(mod, 0.0) + self.driver_isr_ms.get(mod, 0.0), 3),
                }
                for mod in set(self.driver_dpc_ms) | set(self.driver_isr_ms)
            ],
            key=lambda x: x["total_ms"],
            reverse=True,
        )[:10]

        top_threads = sorted(
            [
                {
                    "tid": tid,
                    "pid": self.tid_to_pid.get(tid),
                    "process": self.pid_names.get(self.tid_to_pid.get(tid, -1)),
                    "max_dispatch_delay_ms": round(ms, 3),
                }
                for tid, ms in self.thread_max_dispatch_ms.items()
            ],
            key=lambda x: x["max_dispatch_delay_ms"],
            reverse=True,
        )[:10]

        top_processes = sorted(
            [
                {
                    "pid": pid,
                    "name": self.pid_names.get(pid, f"PID {pid}"),
                    "cswitches": self.proc_cswitch_counts.get(pid, 0),
                    "cpu_run_ms": round(self.proc_cpu_ms.get(pid, 0.0), 2),
                    "hard_faults": self.proc_hard_faults.get(pid, 0),
                }
                for pid in set(self.proc_cswitch_counts) | set(self.proc_hard_faults)
            ],
            key=lambda x: (x["cpu_run_ms"], x["cswitches"]),
            reverse=True,
        )[:10]

        event_groups_present: list[str] = []
        if sum(self.core_cswitch_counts.values()) > 0 or len(delays) > 0:
            event_groups_present.append("cpu_scheduler")
        if (self.dpc_count + self.isr_count) > 0:
            event_groups_present.append("dpc_isr")
        if self.hard_fault_count > 0:
            event_groups_present.append("memory_hard_faults")
        if self.disk_io_count > 0:
            event_groups_present.append("disk_io")
        if self.dxgkrnl_events > 0:
            event_groups_present.append("gpu_dxgkrnl")

        return {
            "available": True,
            "data_source": self.data_source,
            "file_path": file_path,
            "duration_sec": dur_sec,
            "total_events_parsed": self.total_events,
            "kernel_events_found": bool(event_groups_present),
            "event_groups_present": event_groups_present,
            "coverage_note": (
                "KERNEL_EVENTS_PARSED"
                if event_groups_present
                else "NO_KERNEL_EVENTS_IN_TRACE (trace may contain only WPP or user-mode events)"
            ),
            "providers_seen": dict(self.providers_seen),
            "requires_admin_for_capture": True,
            "offline_parse_requires_admin": False,
            "symbol_resolution": "MODULE_BASE_SIZE_ONLY (PDB fonksiyon sembol cozumleme dahil degil)",
            "cpu_scheduler": {
                "total_cswitches": sum(self.core_cswitch_counts.values()),
                "preempted_cswitches": self.preempted_cswitches,
                "voluntary_wait_cswitches": self.voluntary_wait_cswitches,
                "core_cswitches": dict(sorted(self.core_cswitch_counts.items())),
                "dispatch_samples": self.dispatch_count,
                "dispatch_mean_ms": round(self.dispatch_sum_ms / self.dispatch_count, 3) if self.dispatch_count else None,
                "dispatch_p95_ms": d_p95,
                "dispatch_p99_ms": d_p99,
                "dispatch_max_ms": round(self.dispatch_max_ms, 3) if self.dispatch_count else None,
                "top_threads": top_threads,
                "top_processes": top_processes,
            },
            "dpc_isr": {
                "dpc_count": self.dpc_count,
                "dpc_total_ms": round(self.dpc_total_ms, 3),
                "isr_count": self.isr_count,
                "isr_total_ms": round(self.isr_total_ms, 3),
                "top_drivers": top_drivers,
            },
            "memory_hard_faults": {
                "count": self.hard_fault_count,
                "bytes": self.hard_fault_bytes,
            },
            "disk_io": {
                "completed_count": self.disk_io_count,
                "total_bytes": self.disk_io_bytes,
                "latency_mean_ms": round(self.disk_lat_sum_ms / self.disk_lat_count, 3) if self.disk_lat_count else None,
                "latency_p95_ms": disk_p95,
                "latency_p99_ms": disk_p99,
                "latency_max_ms": round(self.disk_lat_max_ms, 3) if self.disk_lat_count else None,
                "max_by_disk": {str(k): round(v, 3) for k, v in self.disk_max_latency_by_disk.items()},
            },
            "gpu_dxgkrnl": {
                "dxgkrnl_present": self.dxgkrnl_events > 0,
                "event_count": self.dxgkrnl_events,
                "event_ids": dict(self.dxgkrnl_by_id),
            },
            "spike_correlations": self.correlate_with_spikes(spike_windows),
        }


def analyze_event_stream(
    events: Iterable[dict[str, Any]],
    *,
    data_source: str = "ETW_SYNTHETIC_TEST",
    spike_windows: list[dict[str, Any]] | None = None,
    target_pid: int | None = None,
) -> dict[str, Any]:
    """Analyze normalized event records (for deterministic unit/regression verification)."""
    analyzer = EtwEventAnalyzer(data_source=data_source)
    analyzer.target_pid = target_pid
    analyzer.track_frame_windows(spike_windows)
    for ev in events:
        analyzer.ingest_dict_event(ev)
    return analyzer.build_summary(spike_windows=spike_windows)


def _validate_local_etl_path(etl_path: str | Path) -> Path:
    raw = str(etl_path or "").strip()
    if not raw or raw.startswith("\\\\") or raw.startswith("//"):
        raise ValueError("UNC veya aygit yolu (\\\\) guvenlik nedeniyle reddedildi; yerel surucu yolu girin.")
    if not (len(raw) >= 3 and raw[0].isalpha() and raw[1] == ":" and raw[2] in ("\\", "/")):
        raise ValueError("Mutlak yerel surucu yolu (or. C:\\...) gerekli.")
    p = Path(raw)
    if ".." in p.parts:
        raise ValueError("Yol gecisi (..) iceren yollar reddedildi.")
    if os.name == "nt":
        get_drive_type = ctypes.WinDLL("kernel32").GetDriveTypeW
        get_drive_type.argtypes = (ctypes.c_wchar_p,)
        get_drive_type.restype = ctypes.c_uint
        if get_drive_type(p.anchor) not in (2, 3, 5, 6):
            raise ValueError("Only ETL files on local storage are supported.")
    assert_no_reparse_in_chain(p)
    if p.suffix.lower() != ".etl" or not p.is_file():
        raise ValueError("Gecerli bir yerel .etl dosyasi gerekli")
    return p


def capture_quality(*, events, lost, buffers_lost, cancelled, truncated, time_coverage):
    complete = not (cancelled or truncated)
    loss_pct = round(100 * lost / (events + lost), 2) if complete and events + lost > 0 else None
    capture_status = "LOSS_REPORTED" if lost or buffers_lost else "NO_LOSS_REPORTED"
    if events <= 0 and not (lost or buffers_lost):
        capture_status = "UNKNOWN"
    return {
        "capture_status": capture_status,
        "parse_status": "CANCELLED" if cancelled else ("PARTIAL" if truncated else "COMPLETE"),
        "event_loss_pct": loss_pct,
        "limits_diagnosis": bool(lost or buffers_lost or not complete or not events
                                 or time_coverage is None or time_coverage < 95),
    }


def _align_spike_windows(windows, first_tick, raw_qpc, trace_start, trace_end, clock_reference=None):
    if first_tick is None or (not windows and not clock_reference):
        return windows, None, "UNAVAILABLE"
    if raw_qpc:
        reference = clock_reference or windows[0]
        freq = reference["qpc_freq"]
        origin = reference["anchor_unix"] + (first_tick - reference["anchor_qpc"]) / freq
        if trace_start is None or trace_end is None or not trace_start - 2 <= origin <= trace_end + 2:
            return [], None, "QPC_ANCHOR_MISMATCH"
        return [
            {**row, "start_sec": max(0.0, (row["start_qpc"] - first_tick) / freq),
             "end_sec": max(0.0, (row["end_qpc"] - first_tick) / freq)}
            for row in (windows or ())
        ], origin, "QPC_SHARED"
    if any("start_unix" in row for row in (windows or ())):
        origin = (first_tick - FILETIME_UNIX_EPOCH) / 1e7
        return [
            {**row, "start_sec": round(max(0.0, row["start_unix"] - origin), 4),
             "end_sec": round(max(0.0, row["end_unix"] - origin), 4)}
            if "start_unix" in row else row for row in windows
        ], origin, "FILETIME_ESTIMATED"
    return windows, None, "ESTIMATED"


def parse_etl_file(
    etl_path: str | Path,
    *,
    max_events: int | None = None,
    start_sec: float | None = None,
    end_sec: float | None = None,
    allowed_groups: set[str] | None = None,
    spike_windows: list[dict[str, Any]] | None = None,
    clock_reference: dict[str, Any] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Parse a real local .etl trace using native Win64 advapi32 OpenTraceW/ProcessTrace."""
    if os.name != "nt":
        raise RuntimeError("Native ETW .etl parsing requires Windows")
    p = _validate_local_etl_path(etl_path)

    adv = ctypes.WinDLL("advapi32.dll")
    adv.OpenTraceW.argtypes = [ctypes.POINTER(EVENT_TRACE_LOGFILEW)]
    adv.OpenTraceW.restype = ctypes.c_uint64
    adv.ProcessTrace.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p]
    adv.ProcessTrace.restype = ctypes.c_uint32
    adv.CloseTrace.argtypes = [ctypes.c_uint64]
    adv.CloseTrace.restype = ctypes.c_uint32

    analyzer = EtwEventAnalyzer(data_source="ETW_REAL_ETL")
    analyzer.target_pid = (clock_reference or {}).get("target_pid")
    limit = max(1, int(max_events)) if max_events is not None else None
    truncated = False
    cancelled = False
    events_seen = 0
    first_raw_ts: int | None = None
    allowed = set(allowed_groups) if allowed_groups else None

    def on_buffer(_buf_ptr) -> int:
        nonlocal cancelled
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            return 0
        if limit is not None and events_seen >= limit:
            return 0  # Cancel ProcessTrace early once event cap is reached
        return 1

    def on_record(rec_ptr) -> None:
        nonlocal truncated, events_seen, first_raw_ts
        if cancel_event is not None and cancel_event.is_set():
            return
        if limit is not None and events_seen >= limit:
            truncated = True
            return
        events_seen += 1
        r = rec_ptr.contents
        hdr = r.EventHeader
        ts = int(hdr.TimeStamp)
        if first_raw_ts is None:
            first_raw_ts = ts
        pg = hdr.ProviderId
        mapped = _FAST_GUID_PREFIX_MAP.get((pg.Data1, pg.Data2, pg.Data3))
        if mapped is None:
            return
        guid_str, grp = mapped
        if grp == "gpu_dxgkrnl" and bytes(pg.Data4) != _GRAPHICS_GUID_TAILS[guid_str]:
            return
        if allowed is not None and grp not in allowed and grp not in ("image", "process"):
            return
        if (start_sec is not None or end_sec is not None) and grp not in ("image", "process"):
            rel_sec = max(0.0, (ts - first_raw_ts) / float(analyzer.clock_freq))
            if start_sec is not None and rel_sec < start_sec:
                return
            if end_sec is not None and rel_sec > end_sec:
                return
        ptr_size = 4 if (int(hdr.Flags) & 0x0020) else 8
        udata = ctypes.string_at(r.UserData, r.UserDataLength) if (r.UserData and r.UserDataLength > 0) else b""
        analyzer.ingest_raw_record(
            provider_guid=guid_str,
            opcode=int(hdr.EventDescriptor.Opcode),
            event_id=int(hdr.EventDescriptor.Id),
            version=int(hdr.EventDescriptor.Version),
            pid=int(hdr.ProcessId),
            tid=int(hdr.ThreadId),
            timestamp=ts,
            cpu_index=int(r.BufferContext.ProcessorIndex),
            user_data=udata,
            ptr_size=ptr_size,
        )

    cb = EVENT_RECORD_CB(on_record)
    bcb = BUFFER_CB(on_buffer)
    logfile = EVENT_TRACE_LOGFILEW()
    logfile.LogFileName = str(p)
    qpc_freq = (clock_reference or {}).get("qpc_freq")
    if not qpc_freq and spike_windows and all("start_qpc" in row for row in spike_windows):
        qpc_freq = spike_windows[0].get("qpc_freq")
    raw_qpc = bool(qpc_freq)
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | (PROCESS_TRACE_MODE_RAW_TIMESTAMP if raw_qpc else 0)
    logfile.EventRecordCallback = cb
    logfile.BufferCallback = bcb

    handle = adv.OpenTraceW(ctypes.byref(logfile))
    if handle == INVALID_PROCESSTRACE_HANDLE:
        raise OSError(f"OpenTraceW basarisiz: {p}")
    if raw_qpc and (logfile.LogfileHeader.ReservedFlags != 1 or logfile.LogfileHeader.PerfFreq != qpc_freq):
        adv.CloseTrace(handle)
        raw_qpc = False
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD
        handle = adv.OpenTraceW(ctypes.byref(logfile))
        if handle == INVALID_PROCESSTRACE_HANDLE:
            raise OSError(f"OpenTraceW basarisiz: {p}")
    try:
        pf = int(logfile.LogfileHeader.PerfFreq)
        if pf > 0:
            analyzer.perf_freq = pf
        if raw_qpc:
            analyzer.clock_freq = pf
            analyzer.track_frame_windows(spike_windows)
        hdr_start = int(logfile.LogfileHeader.StartTime)
        hdr_end = int(logfile.LogfileHeader.EndTime)
        hdr_dur = round(max(0.0, (hdr_end - hdr_start) / 1e7), 3) if hdr_end > hdr_start else 0.0
        bufs_written = int(logfile.LogfileHeader.BuffersWritten)
        bufs_lost = int(logfile.LogfileHeader.BuffersLost)
        h_val = ctypes.c_uint64(handle)
        rc = adv.ProcessTrace(ctypes.byref(h_val), 1, None, None)
        if rc not in (0, 1223):  # 1223 = ERROR_CANCELLED from bounded BufferCallback stop
            raise OSError(f"ProcessTrace hata kodu: {rc}")
        if rc == 1223:
            truncated = True
    finally:
        adv.CloseTrace(handle)

    trace_start = (hdr_start - FILETIME_UNIX_EPOCH) / 1e7 if hdr_start > FILETIME_UNIX_EPOCH else None
    trace_end = (hdr_end - FILETIME_UNIX_EPOCH) / 1e7 if hdr_end > FILETIME_UNIX_EPOCH else None
    spike_windows, event_origin, clock_alignment = _align_spike_windows(
        spike_windows, analyzer.start_ts, raw_qpc, trace_start, trace_end, clock_reference,
    )
    summary = analyzer.build_summary(spike_windows=spike_windows, file_path=str(p))
    lost = int(logfile.LogfileHeader.Counters.EventsLost)
    summary["spike_window_origin_unix"] = event_origin
    summary["clock_alignment"] = clock_alignment
    if qpc_freq and not raw_qpc:
        summary["clock_alignment"] = "QPC_CLOCK_OR_FREQUENCY_MISMATCH"
    target_pid = analyzer.target_pid
    if target_pid is not None:
        summary["cpu_scheduler"]["target_cswitches"] = analyzer.proc_cswitch_counts.get(target_pid, 0)
        summary["cpu_scheduler"]["target_dispatch_samples"] = analyzer.target_dispatch_count
    summary["total_events_seen"] = events_seen
    summary["kernel_events_parsed"] = summary["total_events_parsed"]
    summary["total_events_parsed"] = events_seen
    summary["header_duration_sec"] = hdr_dur
    summary["trace_start_unix"] = trace_start
    summary["trace_end_unix"] = trace_end
    summary["buffers_written"] = bufs_written
    summary["buffers_lost"] = bufs_lost
    summary["buffer_size_kib"] = logfile.LogfileHeader.BufferSize // 1024
    summary["trace_bytes"] = p.stat().st_size
    if hdr_dur > 0 and not (truncated or cancelled):
        summary["loaded_events_per_sec"] = round(events_seen / hdr_dur, 2)
        summary["file_mib_per_sec"] = round(summary["trace_bytes"] / 2**20 / hdr_dur, 2)
    summary["events_lost_in_trace"] = lost
    summary["events_lost_warning"] = (lost > 0) or (bufs_lost > 0)
    summary["truncated_at_max_events"] = truncated
    summary["cancelled"] = cancelled
    summary["cpu_count_in_trace"] = int(logfile.LogfileHeader.NumberOfProcessors)
    time_cov = (
        min(100.0, round(100.0 * summary["duration_sec"] / hdr_dur, 1))
        if hdr_dur > 0
        else None
    )
    summary["coverage_pct"] = time_cov
    summary["time_coverage_pct"] = time_cov
    summary["event_coverage_pct"] = (
        round(100.0 * events_seen / (events_seen + lost), 2)
        if (not truncated and not cancelled and events_seen > 0)
        else None
    )
    summary["quality"] = capture_quality(events=events_seen, lost=lost, buffers_lost=bufs_lost,
                                         cancelled=cancelled, truncated=truncated, time_coverage=time_cov)
    return summary
