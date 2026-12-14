"""Evidence and resource interpretation for combined FPS and ETW captures."""

import math
import re

MAX_EXTENDED_SAMPLES = 768

_SESSION_NAME = re.compile(r"ADOS-UNIFIED-[a-f0-9]{32}")
_SESSION_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_LOSS_COUNTERS = ("events_lost", "log_buffers_lost", "realtime_buffers_lost")
_ROW_COUNTERS = ("malformed_rows", "truncated_samples", "duplicate_rows", "out_of_order_rows",
                 "missing_timestamp_rows")
_PRESENTMON_SCHEMA_FIELDS = ("presentmon_integrity_version", "presentmon_name",
                             "presentmon_final_kernel", "presentmon_consumer")
_PROCESS_CLOSE_MODES = ("UNOBSERVED", "EXITED_BEFORE_STOP", "EXITED_AFTER_OWNED_STOP",
                        "EXITED_WITHOUT_FINAL_STOP", "FORCE_TERMINATED")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _records(value, limit):
    if isinstance(value, list):
        return (row for row in value[:limit] if isinstance(row, dict))
    return ()


def _counter(value):
    return value if type(value) is int and 0 <= value <= 0xFFFFFFFF else None


def _positive_counter(value):
    count = _counter(value)
    return count if count else None


def _nonnegative(value):
    return value if type(value) in (int, float) and 0 <= value < math.inf else None


def presentmon_integrity(observations, live):
    """Use measured owned-session counters. Counts for missing fields remain None."""
    live = _dict(live)
    schema = live.get("presentmon_integrity_version")
    versioned = type(schema) is int and schema in (1, 2)
    declared = (observations.get("presentmon_integrity_required") is True
                or any(field in live for field in _PRESENTMON_SCHEMA_FIELDS))
    expected = observations.get("session_id")
    owned = isinstance(expected, str) and _SESSION_NAME.fullmatch(expected) is not None
    if declared:
        owned &= versioned and live.get("presentmon_name") == expected
    maxima = dict.fromkeys(_LOSS_COUNTERS)
    previous = dict.fromkeys(_LOSS_COUNTERS)
    errors = set()
    guid = None
    samples = 0
    invalid = declared and not owned
    presentmon_samples = 0
    final_values = None
    sample_scope = "LIVE_QUERY"
    records = [row.get("presentmon_session") for row in _records(live.get("samples"), MAX_EXTENDED_SAMPLES)]
    if versioned and live.get("presentmon_final_kernel") is not None:
        records.append(live["presentmon_final_kernel"])
    final_record = live.get("presentmon_final_kernel") if versioned else None
    for sample in records:
        if sample is None:
            continue
        presentmon_samples += 1
        if not isinstance(sample, dict) or not owned or sample.get("name") != expected:
            invalid = True
            continue
        result = _counter(sample.get("error"))
        if result != 0:
            if result is not None:
                errors.add(result)
            elif sample.get("state") != "SESSION_OWNERSHIP_UNVERIFIED":
                invalid = True
            continue
        if versioned:
            identity = sample.get("session_guid")
            if (not isinstance(identity, str) or not _SESSION_GUID.fullmatch(identity)
                    or identity == "00000000-0000-0000-0000-000000000000"):
                invalid = True
                continue
            identity = identity.lower()
            if guid is not None and guid != identity:
                invalid = True
                continue
            guid = identity
        values = {name: _counter(sample.get(name)) for name in _LOSS_COUNTERS}
        if any(value is None for value in values.values()):
            invalid = True
        if sample is final_record and all(value is not None for value in values.values()):
            final_values = values
        else:
            samples += 1
        for name, count in values.items():
            if count is None:
                continue
            if previous[name] is not None and count < previous[name]:
                # A reset/decrease cannot certify zero, even when the final sample happens to be zero.
                invalid = True
            maxima[name] = count if maxima[name] is None else max(count, maxima[name])
            previous[name] = count
    if final_values is not None and not invalid:
        sample_scope = "FINAL_STOP"
    final_zero = sample_scope == "FINAL_STOP" and all(value == 0 for value in final_values.values())
    has_owned_loss = any(value is not None and value > 0 for value in maxima.values())

    consumer = _dict(live.get("presentmon_consumer"))
    stock_tool = schema == 1 and consumer.get("source") == "PRESENTMON_2_6_0_DIAGNOSTICS"
    terminal_tool = schema == 2 and consumer.get("source") == "PRESENTMON_ADOS_TERMINAL_V1"
    from_pinned_tool = versioned and owned and (stock_tool or terminal_tool)
    sample_count = _counter(consumer.get("status_samples")) if from_pinned_tool else None
    sampled_overflow = _counter(consumer.get("sampled_overflowed_presents")) if sample_count else None
    final_overflow = _positive_counter(consumer.get("final_overflowed_presents")) if from_pinned_tool else None
    terminal_events = _positive_counter(consumer.get("final_events_lost")) if from_pinned_tool else None
    terminal_buffers = _positive_counter(consumer.get("final_buffers_lost")) if from_pinned_tool else None
    close_mode = consumer.get("process_close_mode") if from_pinned_tool else None
    drained_overflow = None
    if (from_pinned_tool and terminal_tool and sample_scope == "FINAL_STOP"
            and close_mode == "EXITED_AFTER_OWNED_STOP" and _counter(consumer.get("exit_code")) == 0
            and consumer.get("streams_drained") is True and consumer.get("state") is None):
        drained_overflow = _counter(consumer.get("drained_overflowed_presents"))
    overflow = max((value for value in (sampled_overflow, final_overflow, drained_overflow)
                    if value is not None), default=None)
    consumer_final_zero = drained_overflow == 0 and overflow == 0
    row_counters = _dict(observations.get("presentmon_frame_rows"))
    rows = {key: _counter(row_counters.get(key)) for key in _ROW_COUNTERS}
    clock = observations.get("presentmon_clock")
    bad_clock = (clock == "DISCONTINUOUS" or (rows["duplicate_rows"] or 0) > 0
                 or (rows["out_of_order_rows"] or 0) > 0)
    rejected_rows = (rows["malformed_rows"] or 0) > 0 or (rows["truncated_samples"] or 0) > 0
    missing_timestamps = (rows["missing_timestamp_rows"] or 0) > 0
    stream_error = consumer.get("state")
    return {
        "kernel": {
            **maxima, "scope": sample_scope if any(value is not None for value in maxima.values()) else None,
            "query_samples": samples, "query_errors": sorted(errors), "final_zero": final_zero,
            "state": ("LOSS_OBSERVED" if has_owned_loss else "INVALID" if invalid else
                      "FINAL_ZERO" if final_zero else "SAMPLED_ZERO" if samples else
                      "UNAVAILABLE" if presentmon_samples or declared else "NOT_RECORDED"),
        },
        "consumer": {
            "state": ("OVERFLOW_OBSERVED" if overflow else "FINAL_ZERO" if consumer_final_zero else
                      "SAMPLED_ZERO" if sampled_overflow == 0 else "UNKNOWN"),
            "overflowed_presents": overflow, "samples": sample_count,
            "final_overflowed_presents": (max(drained_overflow or 0, final_overflow or 0)
                                          if drained_overflow is not None or final_overflow is not None else None),
            "terminal_state": ("FINAL_ZERO" if consumer_final_zero else "POSITIVE_REPORTED"
                               if drained_overflow or final_overflow else "UNKNOWN"),
            "diagnostic_error": stream_error if stream_error in ("DIAGNOSTIC_DRAIN_FAILED", "DIAGNOSTIC_DRAIN_TIMEOUT") else None,
        },
        # The CLI only emits positive counts and exposes no split between log and real-time buffer loss.
        "terminal_diagnostics": {"events_lost": terminal_events, "buffers_lost": terminal_buffers,
                                 "process_close_mode": close_mode if close_mode in _PROCESS_CLOSE_MODES else None},
        "frame_rows": rows,
        "frame_continuity": "UNKNOWN",  # Row counts and timestamp gaps do not tell how many presents were emitted.
        "clock": "DISCONTINUOUS" if bad_clock else clock if clock in ("QPC", "UNAVAILABLE") else "UNKNOWN",
        "uses_owned_counter_schema": versioned,
        "requires_terminal_evidence": declared,
        "rejected_rows": rejected_rows,
        "missing_timestamps": missing_timestamps,
    }


def lifecycle(manifest):
    status = manifest.get("data_quality")
    status = status if isinstance(status, str) else ""
    if manifest.get("cancelled") or "CANCELLED" in status:
        return "CANCELLED"
    if status == "COMPLETE":
        return "COMPLETE"
    if status.startswith("PARTIAL"):
        return "PARTIAL"
    return "PARTIAL" if manifest.get("published") and status != "FAILED" else "FAILED"


def capture_evidence(observations, *, parse_status=None, live=None):
    """Prioritize positive loss evidence, even when other counters are missing."""
    live = _dict(live)
    observations = _dict(observations)
    presentmon = presentmon_integrity(observations, live)
    kernel = presentmon["kernel"]
    terminal = presentmon["terminal_diagnostics"]
    events = _counter(observations.get("events_lost"))
    buffers = _counter(observations.get("buffers_lost"))
    phases = {}
    pressure = False
    event_loss_seen = False
    buffer_loss_seen = False
    peak_mib_s = 0.0
    previous = {}
    clean_sample_count = 0
    for sample in _records(live.get("samples"), MAX_EXTENDED_SAMPLES):
        phase = sample.get("phase")
        if not isinstance(phase, str):
            phase = "UNKNOWN"
        at = _nonnegative(sample.get("elapsed_sec"))
        for counter in _records(sample.get("collectors"), 128):
            if _counter(counter.get("error")) != 0:
                continue
            name = counter.get("name")
            if not isinstance(name, str) or not name:
                continue
            current = tuple(_counter(counter.get(field)) for field in _LOSS_COUNTERS)
            if all(count is not None for count in current):
                clean_sample_count += 1
            event_loss_seen |= (current[0] or 0) > 0
            buffer_loss_seen |= bool(current[1] or current[2])
            written = _counter(counter.get("buffers_written"))
            old, old_at, old_written = previous.get(name, ((0, 0, 0), None, None))
            seconds = at - old_at if at is not None and old_at is not None else None
            if any(now is not None and now > (before or 0) for now, before in zip(current, old)):
                label = phase if seconds is not None and 0 <= seconds <= 6 else "FIRST_OBSERVED_" + phase
                phases.setdefault(label, set()).add(name)
            buffer_kib = _counter(counter.get("buffer_size_kib"))
            if (seconds is not None and seconds >= 0.001 and buffer_kib is not None
                    and written is not None and old_written is not None and written >= old_written):
                rate = (written - old_written) * buffer_kib / (1024 * seconds)
                peak_mib_s = max(peak_mib_s, rate)
            previous[name] = (current, at, written)
            allocated = _counter(counter.get("allocated_buffers"))
            free = _counter(counter.get("free_buffers"))
            pressure |= bool(allocated and free is not None and free / allocated <= .10)

    if ((buffers or 0) > 0 or buffer_loss_seen or kernel["log_buffers_lost"]
            or kernel["realtime_buffers_lost"] or terminal["buffers_lost"]):
        quality = "BUFFER_LOSS"
    elif (events or 0) > 0 or event_loss_seen or kernel["events_lost"] or terminal["events_lost"]:
        quality = "EVENT_LOSS"
    elif presentmon["clock"] == "DISCONTINUOUS":
        quality = "DESYNC"
    elif (observations.get("target_identity") == "UNVERIFIED" or presentmon["rejected_rows"]
          or presentmon["missing_timestamps"] or presentmon["consumer"]["overflowed_presents"]):
        quality = "INSUFFICIENT_COVERAGE"
    elif (parse_status is None or events is None or buffers is None or (presentmon["requires_terminal_evidence"]
          and (not kernel["final_zero"] or presentmon["consumer"]["terminal_state"] != "FINAL_ZERO"))):
        quality = "UNKNOWN"
    elif parse_status != "COMPLETE":
        quality = "INSUFFICIENT_COVERAGE"
    elif observations.get("clock_alignment") != "QPC_SHARED":
        quality = "DESYNC"
    elif ((_nonnegative(observations.get("time_coverage_pct")) or 0) < 95
          or (_nonnegative(observations.get("presentmon_overlap_pct")) or 0) < 95
          or _nonnegative(observations.get("event_coverage_pct")) != 100
          or observations.get("scheduling_evidence") != "TARGET_SAMPLES_PRESENT"):
        quality = "INSUFFICIENT_COVERAGE"
    else:
        quality = "LOSSLESS"

    recommendation = "KEEP_PROFILE"
    if live.get("stop_reason") in ("DISK_RESERVE", "TRACE_BUDGET", "BUFFER_BUDGET"):
        recommendation = "CHECK_RESOURCE_BUDGET"
    elif observations.get("profile") in ("CPU", "CPU+DiskIO") and (
        quality in {"EVENT_LOSS", "BUFFER_LOSS"} or pressure
        or max(peak_mib_s, _nonnegative(observations.get("etl_mib_per_sec")) or 0) >= 20
    ):
        recommendation = "EVALUATE_CPU_LIGHT_SEPARATELY"
    elif quality in {"EVENT_LOSS", "BUFFER_LOSS"} or pressure:
        recommendation = "REVIEW_COLLECTOR_PRESSURE"
    elif quality != "LOSSLESS":
        recommendation = "VERIFY_EVIDENCE"

    if not phases and ((events or 0) > 0 or (buffers or 0) > 0):
        phases["FINAL_HEADER_ONLY"] = set()
    if not phases and (terminal["events_lost"] or terminal["buffers_lost"]):
        phases["PRESENTMON_TERMINAL_REPORT"] = set()

    return {
        "evidence_quality": quality,
        "limits_diagnosis": quality != "LOSSLESS",
        "profile_recommendation": recommendation,
        "buffer_pressure_observed": pressure,
        "peak_collector_write_proxy_mib_s": round(peak_mib_s, 3) if peak_mib_s else None,
        "loss_first_observed_in": {phase: sorted(names) for phase, names in phases.items()},
        "collector_query_results": clean_sample_count,
        "collector_query_state": ("READ" if clean_sample_count else
                                  "UNAVAILABLE" if live else "NOT_RECORDED"),
        "resource_stop_reason": live.get("stop_reason"),
        "presentmon_integrity": presentmon,
    }


def summarize_overhead(live):
    """Report observed process deltas and file growth, with missing values explicit."""
    live = _dict(live)
    if not live:
        return None
    samples = tuple(_records(live.get("samples"), MAX_EXTENDED_SAMPLES))
    processes = {}
    for sample in samples:
        for row in _records(sample.get("processes"), 64):
            pid = _counter(row.get("pid"))
            started = row.get("started_ticks")
            if not pid or not isinstance(started, str) or not started.isascii() or not started.isdecimal():
                continue
            key = (pid, started)
            first, _last = processes.get(key, (row, row))
            processes[key] = first, row
    roles = {}
    for first, last in processes.values():
        # A single sample is an absolute counter, not a measurable capture delta.
        role_name = last.get("role")
        if first is last or not isinstance(role_name, str):
            continue
        role = roles.setdefault(role_name, {})
        for field in ("cpu_sec", "read_bytes", "write_bytes"):
            start, end = _nonnegative(first.get(field)), _nonnegative(last.get(field))
            if start is not None and end is not None and end >= start:
                role[field] = role.get(field, 0) + (end - start)
    for role in roles.values():
        if "cpu_sec" in role:
            role["cpu_sec"] = round(role["cpu_sec"], 4)
    private = [_nonnegative(row.get("known_private_bytes")) for row in samples]
    temporary = [_nonnegative(row.get("temporary_etl_bytes")) for row in samples]
    free = [_nonnegative(row.get("free_disk_bytes")) for row in samples]
    return {
        "process_deltas": roles,
        "process_scope": "OBSERVED_ADOS_TREE_AND_CAPTURE_HELPERS",
        "process_io_scope": "PROCESS_IO_NOT_PHYSICAL_DISK",
        "peak_observed_private_bytes": max((value for value in private if value is not None), default=None),
        "peak_temporary_etl_bytes": max((value for value in temporary if value is not None), default=None),
        "minimum_free_disk_bytes": min((value for value in free if value is not None), default=None),
        "observed_phases": list(dict.fromkeys(row["phase"] for row in samples if isinstance(row.get("phase"), str))),
    }
