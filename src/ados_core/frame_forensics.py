"""Shared measurement rules for existing PresentMon/ETW Black Box incidents."""
from __future__ import annotations

import math
import struct


MAX_SPIKE_WINDOWS = 20
CONTEXT_SECONDS = 0.100
MAX_CONTEXT_SECONDS = 0.250
MAX_PHASE_EVENTS = 96
DXGI_PROVIDER_GUID = "ca11c036-0102-4a2d-a6ad-f03cfed5d3c9"
DXGK_PROVIDER_GUID = "802ec45a-1e99-4b83-9920-87c98277ba9d"
# An inferred frame boundary is historical context only. Candidate evidence needs
# the measured interval of the same frame, rather than an adjacent Present row.
CPU_START_TO_NEXT = "CPU_START_TO_NEXT"
PREVIOUS_PRESENT_TO_PRESENT = "PREVIOUS_PRESENT_TO_PRESENT"


def finite(value):
    return (type(value) is int and value.bit_length() <= 63
            or type(value) is float and math.isfinite(value))


def frame_context_seconds(duration_ms):
    """Keep ordinary capture context and allow long frames a bounded wider view."""
    if not finite(duration_ms) or duration_ms <= 0:
        return CONTEXT_SECONDS
    return min(MAX_CONTEXT_SECONDS, max(CONTEXT_SECONDS, duration_ms / 500))


def decode_graphics_identity(provider_guid, event_id, opcode, version, pid, tid, user_data, ptr_size=8):
    """Decode named fields from the observed Windows ETW manifest layouts only."""
    if ptr_size not in (4, 8):
        return None
    pointer = "I" if ptr_size == 4 else "Q"
    descriptor = (event_id, opcode, version)
    if provider_guid == DXGI_PROVIDER_GUID:
        if descriptor == (42, 1, 0) and len(user_data) == ptr_size + 16:
            swapchain, flags = struct.unpack_from("<" + pointer + "I", user_data)
            if swapchain:
                return "PRESENT_START", {"pid": pid, "tid": tid, "source": "ETW_DXGI",
                                         "swapchain": swapchain, "present_flags": flags}
        elif descriptor == (43, 2, 0) and len(user_data) == 4:
            result, = struct.unpack("<I", user_data)
            return "PRESENT_STOP", {"pid": pid, "tid": tid, "source": "ETW_DXGI", "result_code": result}
        return None
    if provider_guid != DXGK_PROVIDER_GUID:
        return None

    fields = {"pid": pid, "tid": tid, "source": "ETW_DXGKRNL"}
    if descriptor == (178, 1, 1) and len(user_data) == 3 * ptr_size + 36:
        ctx, packet_type, seq, _, _, _, present, _, packet, progress = struct.unpack(
            f"<{pointer}IIQIII{pointer}{pointer}Q", user_data)
        if ctx and seq and packet and present in (0, 1):
            return "GPU_QUEUE_SUBMIT", {**fields, "gpu_context": ctx, "submit_sequence": seq,
                                       "packet_id": packet, "packet_type": packet_type,
                                       "is_present_packet": bool(present), "progress_fence_value": progress}
    elif descriptor == (180, 2, 1) and len(user_data) == 2 * ptr_size + 16:
        ctx, packet_type, seq, preempted, timed_out, packet = struct.unpack(f"<{pointer}IIII{pointer}", user_data)
        if ctx and seq and packet and preempted in (0, 1) and timed_out in (0, 1):
            return "GPU_QUEUE_COMPLETE", {**fields, "gpu_context": ctx, "submit_sequence": seq,
                                         "packet_id": packet, "packet_type": packet_type,
                                         "preempted": bool(preempted), "timed_out": bool(timed_out)}
    elif descriptor in ((244, 1, 1), (244, 1, 2)):
        layout = f"<{pointer}II{pointer}Q{pointer}" + (pointer if version == 2 else "")
        if len(user_data) != struct.calcsize(layout):
            return None
        ctx, seq, _, sync_object, fence, packet, *kernel = struct.unpack(layout, user_data)
        if ctx and seq and packet and sync_object:
            return "GPU_FENCE_WAIT", {**fields, "gpu_context": ctx, "submit_sequence": seq,
                                     "packet_id": packet, "fence_object": sync_object, "fence_value": fence,
                                     "kernel_fence_object": kernel[0] if kernel else None}
    elif descriptor in ((245, 1, 2), (245, 1, 3)):
        # Restrict this first cut to one explicit synchronization object.
        layout = f"<{pointer}III{pointer}Q{pointer}" + (pointer if version == 3 else "")
        if len(user_data) != struct.calcsize(layout):
            return None
        ctx, seq, _, object_count, sync_object, fence, packet, *kernel = struct.unpack(layout, user_data)
        if object_count == 1 and ctx and seq and packet and sync_object:
            return "GPU_FENCE_SIGNAL", {**fields, "gpu_context": ctx, "submit_sequence": seq,
                                       "packet_id": packet, "fence_object": sync_object, "fence_value": fence,
                                       "kernel_fence_object": kernel[0] if kernel else None}
    return None


def measured_frame_offsets(spike):
    start = spike.get("measured_offset_sec")
    duration = spike.get("frametime_ms")
    if (spike.get("frame_boundary_verified") is False or not finite(start) or start < 0
            or not finite(duration) or duration <= 0):
        return None
    length = duration / 1000.0
    basis = spike.get("frame_time_basis")
    if basis == CPU_START_TO_NEXT:
        return start, start + length
    if basis == PREVIOUS_PRESENT_TO_PRESENT and start >= length:
        return start - length, start
    return None


def build_frame_timing(spike, window, target_pid, limited):
    """Summarize candidate stages for this incident without claiming a dependency chain."""
    offsets = measured_frame_offsets(spike)
    duration = spike.get("frametime_ms")
    timing_known = offsets is not None and spike.get("frame_time_basis") == CPU_START_TO_NEXT
    phases = {"before": [], "during": [], "after": []}
    if window and isinstance(window.get("frame_events"), dict):
        for phase in phases:
            rows = window["frame_events"].get(phase)
            if isinstance(rows, (tuple, list)):
                phases[phase] = list(rows[:MAX_PHASE_EVENTS])
    drops = window.get("frame_events_dropped") if window else None
    dependency_drops = window.get("frame_dependency_events_dropped", drops) if window else None
    timeline = {"status": ("LIMITED" if limited or drops or not window.get("context_bounds_covered") else "BOUNDED_WINDOW")
                if window and isinstance(window.get("frame_events"), dict) else "UNAVAILABLE",
                "events": phases, "dropped_by_retention": drops,
                "dependency_events_dropped_by_retention": dependency_drops}
    if window and isinstance(window.get("window_evidence_summary"), dict):
        timeline["complete_window_summary"] = window["window_evidence_summary"]
    result = {
        "status": "UNOBSERVED", "evidence_level": "UNKNOWN", "candidate": None,
        "frame_time_basis": spike.get("frame_time_basis"), "frame_duration_ms": duration,
        "timings_ms": {}, "scheduler": None, "alternatives": [], "event_timeline": timeline,
        "critical_path": {"status": "UNKNOWN", "reason": "FRAME_BOUNDARY_UNVERIFIED"},
        "limitations": ["Tam kritik yol için GPU yürütme başlangıcı ve kareyi engelleyen bağımlılık gerekir."],
    }
    if not timing_known or spike.get("classification") != "IN_GAME_STUTTER_CANDIDATE":
        result["limitations"].append("Etkin oyun karesi ve ölçülmüş CPU kare başlangıcı gerekli.")
        return result

    limits = {"cpu_busy_ms": duration, "cpu_wait_ms": duration,
              "gpu_busy_ms": duration * 4, "gpu_wait_ms": duration * 4}
    timings = {name: spike[name] for name, upper in limits.items()
               if finite(spike.get(name)) and 0 <= spike[name] <= upper}
    result["timings_ms"] = timings
    if limited:
        result["limitations"].append("ETW güveni sınırlı veya kare ile eşleşmiyor.")
    scheduler = None
    frame_start = window.get("frame_start_sec") if window else None
    frame_end = window.get("frame_end_sec") if window else None
    bounded = (not limited and target_pid and window and window.get("frame_bounds_covered") is True
               and finite(frame_start) and finite(frame_end)
               and 0 < frame_end - frame_start and abs((frame_end - frame_start) * 1000 - duration) <= 1)
    if bounded:
        during_for_sched = list(phases["during"])
        best_td = (
            ((window.get("window_evidence_summary") or {}).get("during") or {})
            .get("thread_dispatch", {})
            .get("best_target")
        )
        if isinstance(best_td, dict):
            during_for_sched.append(best_td)
        scheduler = _longest_target_ready_wait(during_for_sched, target_pid, frame_start, frame_end)
        result["critical_path"] = _observed_path(spike, phases, target_pid, frame_start, frame_end, dependency_drops)
        if result["critical_path"].get("reason") == "PRESENT_THREAD_STATE_OVERLAP":
            scheduler = None
    elif limited:
        result["critical_path"]["reason"] = "ETW_EVIDENCE_LIMITED"
    result["scheduler"] = scheduler

    cpu, gpu = timings.get("cpu_busy_ms"), timings.get("gpu_busy_ms")
    ready = scheduler is not None and scheduler["overlap_ms"] >= max(3.0, duration * 0.20)
    # These durations can overlap in a pipelined renderer. Never add them or
    # infer a direct CPU→GPU dependency from aggregate busy timings.
    cpu_heavy = cpu is not None and cpu >= duration * 0.75
    gpu_heavy = gpu is not None and gpu >= duration * 0.75
    if gpu is not None and gpu > duration:
        result["alternatives"].append("GPU çalışması CPU kare sınırına sığmıyor; işlem hatları örtüşebilir.")
        gpu_heavy = False
    if (ready or cpu_heavy) and gpu_heavy:
        result["status"] = "AMBIGUOUS"
        result["evidence_level"] = "POSSIBLE"
        result["alternatives"].extend(["Hedef süreç scheduling veya CPU hesaplama gecikmesi.", "Aynı karede GPU yürütme yükü."])
    elif ready:
        result.update(status="CANDIDATE", evidence_level="POSSIBLE", candidate="TARGET_READY_QUEUE_WAIT")
        result["alternatives"].append("Geciken hedef thread, kareyi üreten thread olmayabilir.")
    elif gpu_heavy and cpu is not None and cpu <= duration * 0.60:
        result.update(status="CANDIDATE", evidence_level="POSSIBLE", candidate="GPU_EXECUTION")
        result["alternatives"].append("GPU kuyruk, senkronizasyon ve sunum gecikmesi ayrı ölçüm gerektirir.")
    elif cpu_heavy and gpu is not None and gpu <= duration * 0.60:
        result.update(status="CANDIDATE", evidence_level="POSSIBLE", candidate="CPU_EXECUTION")
        result["alternatives"].append("Motor işi, derleme veya CPU/GPU senkronizasyonu ayrıştırılmadı.")
    else:
        result["alternatives"].append("Kare sınırlayıcı, kare sunumu veya başka bir bekleme kaynağı araştırılabilir.")
    return result


def _longest_target_ready_wait(events, target_pid, frame_start, frame_end):
    strongest = None
    for row in events:
        if not isinstance(row, dict) or row.get("kind") != "THREAD_DISPATCH" or str(row.get("pid")) != str(target_pid):
            continue
        ready, running, delay = row.get("ready_sec"), row.get("ts_sec"), row.get("dispatch_delay_ms")
        if not all(finite(value) for value in (ready, running, delay)):
            continue
        measured = (running - ready) * 1000.0
        if not 0 <= ready < running <= frame_end or abs(measured - delay) > 0.05:
            continue
        overlap = (running - max(ready, frame_start)) * 1000.0
        if overlap <= 0 or strongest and overlap <= strongest["overlap_ms"]:
            continue
        strongest = {"pid": row["pid"], "tid": row.get("tid"), "core": row.get("core"),
                     "ready_sec": ready, "dispatch_sec": running,
                     "ready_queue_ms": round(measured, 3), "overlap_ms": round(overlap, 3),
                     "ready_event_source_tid": row.get("ready_event_source_tid"),
                     "ready_event_source_pid": row.get("ready_event_source_pid"),
                     "ready_event_source": row.get("ready_event_source", "UNKNOWN")}
    return strongest


def _positive_id(value):
    if type(value) is str and 0 < len(value) <= 20:
        try:
            value = int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError:
            return None
    return value if type(value) is int and 0 < value < 2**64 else None


def _packet_key(row):
    parts = tuple(row.get(field) for field in ("gpu_context", "submit_sequence", "packet_id"))
    return parts if all(type(part) is int and 0 < part < 2**64 for part in parts) else None


def _single_completion(row, finishes, pid):
    matches = finishes.get(_packet_key(row), ())
    if len(matches) != 1:
        return None
    done, = matches
    if (done.get("pid") not in (0, 4, pid) or done["ts_sec"] <= row["ts_sec"]
            or done.get("preempted") is not False or done.get("timed_out") is not False):
        return None
    return done


def interval_union_ms(intervals):
    """Sum disjoint elapsed intervals in milliseconds from validated second bounds."""
    spans = iter(sorted(intervals))
    first = next(spans, None)
    if first is None:
        return 0.0
    covered, (start, end) = 0.0, first
    for following_start, following_end in spans:
        if following_start > end:
            covered += end - start
            start, end = following_start, following_end
        else:
            end = max(end, following_end)
    return (covered + (end - start)) * 1000.0


def _observed_path(spike, phases, target_pid, start, end, drops):
    """Link only scoped observed events. Report overlapping residence as a union."""
    if drops != 0 or any(len(rows) >= MAX_PHASE_EVENTS for rows in phases.values()):
        return {"status": "UNKNOWN", "reason": "TIMELINE_RETENTION_LIMITED"}
    pid, swapchain = _positive_id(target_pid), _positive_id(spike.get("swapchain"))
    if pid is None or swapchain is None:
        return {"status": "UNKNOWN", "reason": "FRAME_IDENTITY_MISSING"}

    rows = [row for seq in phases.values() for row in seq if isinstance(row, dict) and finite(row.get("ts_sec"))]
    calls = [row for row in rows if row.get("source") == "ETW_DXGI" and row.get("pid") == pid]
    starts = [row for row in calls if row.get("kind") == "PRESENT_START" and row.get("swapchain") == swapchain
              and start <= row["ts_sec"] < end and _positive_id(row.get("tid")) is not None
              and type(row.get("present_flags")) is int and not row["present_flags"] & 1]  # DXGI_PRESENT_TEST
    if len(starts) != 1:
        return {"status": "UNKNOWN", "reason": "PRESENT_IDENTITY_AMBIGUOUS" if starts else "PRESENT_START_MISSING"}

    present, = starts
    tid, began = present["tid"], present["ts_sec"]
    next_call = min((row["ts_sec"] for row in calls if row is not present and row.get("kind") == "PRESENT_START"
                     and row.get("tid") == tid and row["ts_sec"] >= began), default=math.inf)
    stops = [row for row in calls if row.get("kind") == "PRESENT_STOP" and row.get("tid") == tid
             and began < row["ts_sec"] < next_call]
    status = {"status": "PARTIAL", "evidence_level": "POSSIBLE", "reason": "PRESENT_STOP_UNVERIFIED",
              "present": {"pid": pid, "tid": tid, "swapchain": swapchain, "start_sec": began,
                          "association": "PID_SWAPCHAIN_UNIQUE_START_IN_FRAME"}}
    # The DXGI stop does not carry a swapchain. Nested/duplicate starts on the
    # caller or an unsuccessful terminal HRESULT invalidate the pairing.
    previous_time = max((row["ts_sec"] for row in calls if row.get("tid") == tid and row["ts_sec"] < began
                         and row.get("kind") in ("PRESENT_START", "PRESENT_STOP")), default=None)
    if previous_time is not None and any(row.get("tid") == tid and row["ts_sec"] == previous_time
                                         and row.get("kind") == "PRESENT_START" for row in calls):
        return {**status, "reason": "PRESENT_CALL_CONTEXT_AMBIGUOUS"}
    if len(stops) != 1 or stops[0].get("result_code") != 0:
        return status

    ended = stops[0]["ts_sec"]
    status["present"]["stop_sec"] = ended
    stages = _present_thread_intervals(rows, pid, tid, start, end)
    status["present_thread_ms"] = {key: round(interval_union_ms(values), 3) if values else None for key, values in stages.items()}
    intervals = [interval for values in stages.values() for interval in values]
    union = round(interval_union_ms(intervals), 3) if intervals else None
    status["observed_frame_interval_union_ms"] = union
    if union is not None and abs(sum(value or 0 for value in status["present_thread_ms"].values()) - union) > 0.005:
        return {**status, "reason": "PRESENT_THREAD_STATE_OVERLAP"}

    graphics = [row for row in rows if row.get("source") == "ETW_DXGKRNL" and _packet_key(row)]
    occurrences = {}
    finishes = {}
    for row in graphics:
        groups = finishes if row.get("kind") == "GPU_QUEUE_COMPLETE" else occurrences
        groups.setdefault(_packet_key(row), []).append(row)
    submitted = [row for row in graphics if row.get("kind") == "GPU_QUEUE_SUBMIT" and row.get("pid") == pid
                 and row.get("tid") == tid and row.get("is_present_packet") is True and began < row["ts_sec"] < ended]
    status["reason"] = "GPU_PRESENT_PACKET_UNVERIFIED"
    if len(submitted) != 1 or len(occurrences[_packet_key(submitted[0])]) != 1:
        return status
    submit, = submitted
    complete = _single_completion(submit, finishes, pid)
    if complete is None or complete.get("packet_type") != submit.get("packet_type"):
        status["reason"] = "GPU_COMPLETION_UNVERIFIED"
        return status

    queue_start, queue_end = submit["ts_sec"], complete["ts_sec"]
    status["reason"] = "GPU_EXECUTION_START_UNOBSERVED"
    status["present_packet"] = {"context_id": submit["gpu_context"], "submit_sequence": submit["submit_sequence"],
                                "packet_id": submit["packet_id"], "submit_sec": queue_start,
                                "complete_sec": queue_end, "residence_ms": round((queue_end - queue_start) * 1000, 3)}
    if min(end, queue_end) > max(start, queue_start):
        intervals.append((max(start, queue_start), min(end, queue_end)))
    status["observed_frame_interval_union_ms"] = round(interval_union_ms(intervals), 3) if intervals else None
    status["fence"] = _fence_relationship(graphics, occurrences, finishes, submit, queue_end, began, pid, tid)
    return status


def _present_thread_intervals(rows, pid, tid, start, end):
    fields = {"THREAD_WAIT": ("waiting", "wait_start_sec"), "THREAD_DISPATCH": ("ready", "ready_sec"),
              "THREAD_RUNNING": ("running", "run_start_sec")}
    stages = {group: [] for group, _ in fields.values()}
    for row in rows:
        item = fields.get(row.get("kind"))
        if item is None or row.get("pid") != pid or row.get("tid") != tid:
            continue
        name, field = item
        first, last = row.get(field), row["ts_sec"]
        if not finite(first) or not 0 <= first < last:
            continue
        if name == "waiting" and (not finite(row.get("ready_sec")) or abs(row["ready_sec"] - last) > 0.000_001):
            continue
        if name == "ready":
            delay = row.get("dispatch_delay_ms")
            if not finite(delay) or abs((last - first) * 1000 - delay) > 0.05:
                continue
        clipped = (max(start, first), min(end, last))
        if clipped[1] > clipped[0]:
            stages[name].append(clipped)
    return stages


def _fence_relationship(graphics, occurrences, finishes, submit, queue_end, present_start, pid, tid):
    waits = [row for row in graphics if row.get("kind") == "GPU_FENCE_WAIT" and row.get("pid") == pid
             and row.get("tid") == tid and row["gpu_context"] == submit["gpu_context"]
             and row["submit_sequence"] < submit["submit_sequence"] and present_start < row["ts_sec"] < submit["ts_sec"]]
    if len(waits) != 1 or len(occurrences[_packet_key(waits[0])]) != 1:
        return {"status": "UNKNOWN", "reason": "ORDERED_FENCE_WAIT_UNVERIFIED"}
    wait, = waits
    wait_end = _single_completion(wait, finishes, pid)
    if wait_end is None or wait_end["ts_sec"] > queue_end:
        return {"status": "UNKNOWN", "reason": "FENCE_WAIT_COMPLETION_UNVERIFIED"}

    value = wait.get("fence_value")
    def same_fence(row):
        a, b = _positive_id(wait.get("kernel_fence_object")), _positive_id(row.get("kernel_fence_object"))
        handle = _positive_id(wait.get("fence_object"))
        return (a == b if a is not None and b is not None
                else handle is not None and handle == _positive_id(row.get("fence_object")))

    signals = [row for row in graphics if row.get("kind") == "GPU_FENCE_SIGNAL" and row.get("pid") == pid
               and type(value) is int and value >= 0 and row.get("fence_value") == value and same_fence(row)
               and row["gpu_context"] != wait["gpu_context"] and row["ts_sec"] < wait_end["ts_sec"]]
    if len(signals) != 1 or len(occurrences[_packet_key(signals[0])]) != 1:
        return {"status": "UNKNOWN", "reason": "FENCE_SIGNAL_IDENTITY_UNVERIFIED"}
    signal, = signals
    signal_end = _single_completion(signal, finishes, pid)
    if signal_end is None or not wait["ts_sec"] < signal_end["ts_sec"] <= wait_end["ts_sec"]:
        return {"status": "UNKNOWN", "reason": "FENCE_SIGNAL_ORDER_UNVERIFIED"}
    return {"status": "ORDERED_CANDIDATE", "evidence_level": "POSSIBLE", "fence_value": value,
            "waiting_context_id": wait["gpu_context"], "signaling_context_id": signal["gpu_context"],
            "wait_submit_sequence": wait["submit_sequence"], "signal_submit_sequence": signal["submit_sequence"],
            "wait_submit_sec": wait["ts_sec"], "signal_complete_sec": signal_end["ts_sec"],
            "wait_complete_sec": wait_end["ts_sec"],
            "wait_packet_residence_ms": round((wait_end["ts_sec"] - wait["ts_sec"]) * 1000, 3)}
