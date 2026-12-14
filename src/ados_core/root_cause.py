"""Deterministic, evidence-based Root Cause Correlation Engine V2 (zero invented percentages)."""
from __future__ import annotations

import math
from typing import Any

EVIDENCE_LEVELS = ("CONFIRMED", "STRONG SUSPECT", "POSSIBLE", "UNKNOWN")
RISK_LEVELS = ("READ_ONLY", "LOW", "MEDIUM", "HIGH", "BLOCKED")


def _num(v: Any) -> bool:
    return type(v) in (int, float) and math.isfinite(v)


def _safe_int(v: Any, default: int = 0) -> int:
    if _num(v):
        return int(v)
    if isinstance(v, str):
        try:
            f = float(v.strip())
            if math.isfinite(f):
                return int(f)
        except ValueError:
            pass
    return default


_NORMAL_GAMEPLAY_EVENTS = frozenset({
    "FOCUS_OR_MODE_TRANSITION",
    "TRANSITION_OR_MENU",
    "BACKGROUND_GAME",
    "LOADING_SCREEN",
    "DEATH_OR_RESPAWN",
    "NORMAL_GAMEPLAY_EFFECT",
})


def _max_field(frames: list[dict[str, Any]], key: str) -> float | None:
    vals = [float(f[key]) for f in frames if _num(f.get(key))]
    return max(vals) if vals else None


def _any_true(frames: list[dict[str, Any]], key: str) -> bool:
    return any(f.get(key) is True for f in frames)


def _values_at_least(frame, **thresholds):
    return all(_num(frame.get(key)) and frame[key] >= limit for key, limit in thresholds.items())


def _top_process(frames: list[dict[str, Any]]) -> str | None:
    for f in reversed(frames):
        procs = f.get("top_processes") or []
        for p in procs:
            name = p.get("name")
            if name:
                return str(name)
    return None


def _competing_gpu_process(frames: list[dict[str, Any]], target: str | None, *,
                          count_vram: bool = True) -> dict[str, Any] | None:
    t_low = str(target or "").strip().casefold()
    for f in reversed(frames):
        for gp in f.get("top_gpu_processes") or []:
            nm = str(gp.get("name") or "").strip()
            if not nm or (t_low and nm.casefold() == t_low):
                continue
            if (_values_at_least(gp, gpu_util_pct=20)
                    or (count_vram and _values_at_least(gp, dedicated_vram_mib=1024))):
                return gp
    return None


def _classify_findings(report, incident, candidates, contributing):
    primary = report["category"]
    findings = []
    if report["evidence_level"] != "UNKNOWN":
        summary = next((text for category, _, _, text in candidates if category == primary), report["probable_cause"])
        findings.append({"role": "PRIMARY_CAUSE", "category": primary,
                         "evidence_level": report["evidence_level"],
                         "summary": summary})
    for category, component, level, summary in candidates:
        if category == primary:
            continue
        signal = apply_false_positive_guardian(
            {"category": category, "evidence_level": level, "duration_sec": report["duration_sec"],
             "missing_measurements": report["missing_measurements"]}, incident,
        )
        findings.append({"role": "CONTRIBUTING_FACTOR" if category in contributing else "SECONDARY_CAUSE",
                         "category": category, "affected_component": component,
                         "evidence_level": signal["evidence_level"], "summary": summary})
    findings.extend({"role": "ALTERNATIVE_EXPLANATION", "evidence_level": "UNKNOWN", "summary": summary}
                    for summary in report["alternative_causes"])
    if report["evidence_level"] == "UNKNOWN" or report["missing_measurements"]:
        findings.append({"role": "INSUFFICIENT_EVIDENCE", "evidence_level": "UNKNOWN",
                         "summary": report["recommended_verification"],
                         "missing_measurements": report["missing_measurements"]})
    return findings


def analyze_incident(
    incident: dict[str, Any],
    etw_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Correlate before/during/after timeline frames (+ optional ETW summary) into an 8-question root-cause report."""
    before = list(incident.get("before") or [])
    during = list(incident.get("during") or [])
    after = list(incident.get("after") or [])
    window = during + after
    trigger = str(incident.get("trigger_type") or "UNKNOWN")

    all_frames = before + window
    stale_union = sorted({s for f in all_frames for s in (f.get("stale_channels") or [])})
    all_channels = {"fast", "gpu", "disk_metrics", "system_perf", "processes", "hardware_errors"}
    # A frame-time event without the concurrent ring window is valid frame
    # evidence, but before/after samples cannot prove coverage at that event.
    missing_ring = trigger == "PRESENTMON_SPIKE" and "ring_window_not_captured" in stale_union
    fresh_sources = [] if missing_ring else sorted(all_channels - set(stale_union))
    coverage = round(len(fresh_sources) / len(all_channels), 2) if all_frames else 0.0
    if missing_ring:
        sampling_quality = "SPARSE"
    elif during and len(stale_union) <= 1:
        sampling_quality = "GOOD"
    else:
        sampling_quality = "DEGRADED" if len(stale_union) <= 3 else "SPARSE"

    gpu_throttle = _any_true(during, "gpu_thermal_throttling")
    gpu_power_throttle = _any_true(during, "gpu_power_throttling")
    gpu_temp_max = _max_field(during, "gpu_temp_c")
    cpu_throttle = _any_true(during, "cpu_thermal_throttling")
    cpu_temp_max = _max_field(during, "cpu_temp_c")
    ssd_temp_max = _max_field(during, "ssd_temp_c")
    gpu_vram_max = _max_field(during, "gpu_vram_pct")
    vram_spike = next((f for f in during if _values_at_least(f, gpu_vram_pct=95, live_frame_ms=50)), None)
    ram_max = _max_field(during, "ram_used_pct")
    hard_faults_max = _max_field(during, "hard_faults_per_sec")
    cpu_core_max = _max_field(during, "cpu_max_core_pct")
    paging = next((f for f in during if _values_at_least(f, hard_faults_per_sec=500) and
                   (_values_at_least(f, ram_used_pct=90) or _values_at_least(f, commit_pct=85))), None)
    storage = next((f for f in during if f.get("disk_pressure_same_device") is not False and
                    _values_at_least(f, disk_max_latency_ms=50, disk_max_active_pct=85)), None)
    interrupts = next((f for f in during if _values_at_least(f, dpc_pct=0, isr_pct=0) and
                       f["dpc_pct"] + f["isr_pct"] >= 15), None)
    scheduler = next((f for f in during if _values_at_least(f, cpu_max_core_pct=95, cpu_queue_length=4)), None)
    live_frame_max = _max_field(during, "live_frame_ms")
    gpu_busy_max = _max_field(during, "gpu_busy_ms")
    cpu_busy_max = _max_field(during, "cpu_busy_ms")
    gpu_wait_max = _max_field(during, "gpu_wait_ms")
    net_jitter_max = _max_field(during, "net_jitter_ms")
    net_loss_max = _max_field(during, "net_loss_pct")
    overlay_max = _max_field(during, "overlay_count")
    slc_suspect = _any_true(during, "slc_suspect")
    spike_samples = [f for f in during if _values_at_least(f, live_frame_ms=50)]
    comp_gpu = _competing_gpu_process(spike_samples, incident.get("target"))

    whea_before = _max_field(before, "whea_count") or 0
    whea_during = _max_field(window, "whea_count") or 0
    tdr_before = _max_field(before, "tdr_count") or 0
    tdr_during = _max_field(window, "tdr_count") or 0
    tdr_delta = max(0, int(tdr_during - tdr_before))
    whea_delta = max(0, int(whea_during - whea_before))

    supporting: list[str] = []
    direct_evidence: list[str] = []
    correlated_signals: list[str] = []
    contradicting: list[str] = []
    alternatives: list[str] = []
    missing = list(stale_union)
    affected_proc = _top_process(during) or incident.get("target")
    affected_thread: str | None = None
    affected_driver: str | None = None

    # Optional ETW (.etl) enrichment
    etw_limited = bool(isinstance(etw_summary, dict) and (etw_summary.get("quality") or {}).get("limits_diagnosis"))
    etw_evidence = correlated_signals if etw_limited else direct_evidence
    if isinstance(etw_summary, dict) and etw_summary.get("available"):
        if etw_limited:
            missing.append("ETW_CAPTURE_OR_PARSE_INCOMPLETE")
        etw_drivers = (etw_summary.get("dpc_isr") or {}).get("top_drivers") or []
        if etw_drivers and _num(etw_drivers[0].get("total_ms")) and etw_drivers[0]["total_ms"] >= 1.0:
            top_drv = etw_drivers[0]
            driver = str(top_drv.get("driver"))
            if not etw_limited:
                affected_driver = driver
            basis = "pencereye düşen örtüşmesiz süre" if top_drv.get("time_basis") == "CLIPPED_INTERVAL_UNION" else "toplam"
            msg = f"ETW ({etw_summary.get('data_source')}): {driver} DPC/ISR {basis} {top_drv.get('total_ms')} ms."
            supporting.append(msg)
            etw_evidence.append(msg)
        etw_sched = etw_summary.get("cpu_scheduler") or {}
        etw_threads = etw_sched.get("top_threads") or []
        if etw_threads and _num(etw_threads[0].get("max_dispatch_delay_ms")) and etw_threads[0]["max_dispatch_delay_ms"] >= 5.0:
            th = etw_threads[0]
            thread = f"TID {th.get('tid')} ({th.get('process') or 'Bilinmiyor'})"
            if not etw_limited:
                affected_thread = thread
            msg = f"ETW Zamanlayici: {thread} maks dagitim gecikmesi {th.get('max_dispatch_delay_ms')} ms."
            supporting.append(msg)
            etw_evidence.append(msg)
        if _safe_int(etw_sched.get("preempted_cswitches")) > 0:
            msg = f"ETW CPU Preemption (thread starvation): {etw_sched.get('preempted_cswitches')} adet hazir durumda kesme."
            supporting.append(msg)
            etw_evidence.append(msg)

    # Priority 1: Hardware / Driver Error
    if tdr_delta > 0 or whea_delta > 0 or trigger == "DRIVER_OR_HW_ERROR":
        if tdr_delta > 0 or whea_delta > 0:
            evidence_level = "CONFIRMED"
            if tdr_delta > 0:
                msg = f"Olay penceresinde GPU TDR (Display 4101) sayisi +{tdr_delta} artti."
                supporting.append(msg)
                direct_evidence.append(msg)
            if whea_delta > 0:
                msg = f"Olay penceresinde WHEA donanim hatasi sayisi +{whea_delta} artti."
                supporting.append(msg)
                direct_evidence.append(msg)
        else:
            evidence_level = "POSSIBLE"
            msg = "Donanim/surucu hatasi tetikleyicisi alindi ancak olay sayac artisi dogrulanamadi."
            supporting.append(msg)
            correlated_signals.append(msg)
        category = "HARDWARE_OR_DRIVER_ERROR"
        probable_cause = "Surucu zaman asimi (TDR) veya WHEA donanim hatasi gozlendi."
        affected_component = "GPU/Surucu veya Sistem Donanimi"
        verification = "Windows Olay Gunlugu (System) icindeki son WHEA/Display 4101 kayitlarini incele."
        guidance = "Ekran karti surucusunu temiz kurulumla dogrula; hiz asirtma varsa varsayilana al."
        risk = "READ_ONLY"

    # Priority 2: GPU Thermal Throttling
    elif gpu_throttle or (gpu_temp_max is not None and gpu_temp_max >= 90.0):
        category = "GPU_THERMAL_THROTTLING"
        affected_component = "GPU"
        gpu_sensor_conflict = gpu_throttle and gpu_temp_max is not None and gpu_temp_max < 65.0
        if gpu_throttle and not gpu_sensor_conflict:
            evidence_level = "CONFIRMED"
            supporting.append("NVML termal saat kisitlamasi (thermal_throttling) bayragi aktif.")
            if gpu_temp_max is not None:
                supporting.append(f"Olay sirasinda maksimum GPU sicakligi {gpu_temp_max:.1f} C.")
        elif gpu_sensor_conflict:
            evidence_level = "POSSIBLE"
            supporting.append("NVML termal saat kisitlamasi bayragi aktif ancak anlik cekirdek/kenar sicakligi dusuk.")
            contradicting.append(
                f"Sensor/bayrak zamanlama veya olcum farki: thermal_throttling=True iken anlik GPU sicakligi {gpu_temp_max:.1f} C "
                "(gecmis/kilitli bayrak, ornekleme gecikmesi veya hotspot/VRAM sicaklik farki olabilir; kesin ariza kaniti degildir)."
            )
        else:
            evidence_level = "POSSIBLE"
            supporting.append(f"GPU sicakligi {gpu_temp_max:.1f} C esigini asti; NVML kisitlama biti dogrulanamadi.")
            contradicting.append("NVML termal kisitlama bayragi dogrudan gozlenmedi.")
        alternatives.append("Guc limiti (power throttling) veya oyun motoru kare hizi siniri.")
        verification = "Ayni sahnede fan hizi artirilarak GPU saat frekansi ve frametime tekrar olculmeli."
        guidance = "Kasa hava akisi, GPU fan egrisi ve toz temizligini kontrol et."
        risk = "READ_ONLY"

    # Priority 2b: CPU Thermal Throttling
    elif cpu_throttle or (cpu_temp_max is not None and cpu_temp_max >= 95.0):
        category = "CPU_THERMAL_THROTTLING"
        affected_component = "CPU"
        cpu_sensor_conflict = cpu_throttle and cpu_temp_max is not None and cpu_temp_max < 65.0
        if cpu_throttle and not cpu_sensor_conflict:
            evidence_level = "CONFIRMED"
            probable_cause = "CPU termal kisitlama (thermal throttling) bayragi ve yuksek sicaklik gozlendi."
            supporting.append("CPU termal kisitlama bayragi aktif.")
            if cpu_temp_max is not None:
                supporting.append(f"Olay sirasinda maksimum CPU sicakligi {cpu_temp_max:.1f} C.")
        elif cpu_sensor_conflict:
            evidence_level = "POSSIBLE"
            probable_cause = "CPU termal kisitlama bayragi ile anlik sicaklik sensoru arasinda zamanlama veya olcum farki gozlendi."
            supporting.append("CPU termal kisitlama bayragi aktif ancak anlik sicaklik dusuk.")
            contradicting.append(
                f"Sensor/bayrak zamanlama veya olcum farki: cpu_thermal_throttling=True iken anlik CPU sicakligi {cpu_temp_max:.1f} C "
                "(kilitli bayrak, ornekleme gecikmesi veya cekirdek-hotspot farki olabilir; kesin ariza kaniti degildir)."
            )
        else:
            evidence_level = "POSSIBLE"
            probable_cause = "Yuksek CPU sicakligi gozlendi ancak dogrudan termal kisitlama bayragi dogrulanamadi."
            supporting.append(f"CPU sicakligi {cpu_temp_max:.1f} C esigini asti; tek metrik kisilmayi kanitlamaz.")
            contradicting.append("CPU termal kisitlama veya efektif frekans dususu dogrudan dogrulanamadi.")
        alternatives.append("Yuksek ortam sicakligi, yetersiz sogutma montaji veya PBO/boost termal hedefi.")
        verification = "Yuk altinda CPU sicakligi, efektif frekans ve paket gucu birlikte olculmeli."
        guidance = "Sogutucu temasini, fan egrisini ve kasa hava akisini kontrol et."
        risk = "READ_ONLY"

    # Priority 3: RAM Commit / Hard-Fault Paging
    elif paging is not None:
        category = "RAM_PAGING_PRESSURE"
        evidence_level = "STRONG SUSPECT"
        affected_component = "RAM / Sanal Bellek"
        supporting.append(f"Sayfa okuma (hard fault) hizi {paging['hard_faults_per_sec']:.1f}/sn seviyesine cikti.")
        if _num(paging.get("ram_used_pct")):
            supporting.append(f"Fiziksel RAM kullanimi %{paging['ram_used_pct']:.1f}.")
        if _num(paging.get("commit_pct")):
            supporting.append(f"Commit bellek kullanimi %{paging['commit_pct']:.1f}.")
        alternatives.append("Oyun ici varlik (asset) yuklemesi kaynakli gecici disk okumasi.")
        verification = "Gereksiz arka plan uygulamalari kapatilarak ayni sahnede Page Reads/sec tekrar olculmeli."
        guidance = "Yüksek bellek kullanan arka plan uygulamalarını incele ve aynı sahnede ölçümü tekrarla."
        risk = "LOW"

    # Priority 4: Storage Latency Contention
    elif storage is not None:
        category = "STORAGE_LATENCY_CONTENTION"
        evidence_level = "STRONG SUSPECT"
        affected_component = "Depolama (NVMe/SATA)"
        if storage.get("disk_pressure_same_device") is True:
            supporting.append("Aynı fiziksel diskte gecikme ve etkin süre eşikleri birlikte aşıldı.")
        else:
            evidence_level = "POSSIBLE"
            supporting.append("Disk gecikmesi ve etkin süre eşzamanlı arttı; eski kayıtta disk kimliği doğrulanamadı.")
        if ssd_temp_max is not None and ssd_temp_max >= 70.0:
            supporting.append(
                f"Es zamanli SSD sicakligi {ssd_temp_max:.1f} C (genel 70 C izleme referansi; modele ozgu termal limit farkli olabilir)."
            )
            alternatives.append("NVMe/SSD yuksek sicaklik kaynakli olasi termal kisitlama (model spesifikasyonu ile dogrulanmali).")
        alternatives.append("Arka plan Windows Update, Defender taramasi veya oyun shader/harita yuklemesi.")
        verification = "Arka plan I/O durdugunda disk gecikmesi ve frametime birlikte tekrar olculmeli."
        guidance = "Yoğun disk erişimi yapan arka plan işlemlerini incele ve disk verisini oyun süresiyle karşılaştır."
        risk = "LOW"

    # Priority 5: Elevated Kernel DPC/ISR Latency
    elif interrupts is not None:
        category = "DPC_ISR_LATENCY"
        evidence_level = "STRONG SUSPECT"
        affected_component = "Cekirdek Surucu / DPC-ISR"
        dpc, isr = interrupts["dpc_pct"], interrupts["isr_pct"]
        supporting.append(f"Sistem DPC+ISR suresi %{dpc + isr:.1f} (DPC %{dpc:.1f}, ISR %{isr:.1f}).")
        alternatives.append("Ag, ses veya USB surucu kesmeleri.")
        if not affected_driver:
            missing.append("Surucu (.sys) bazli dagilim icin .etl ETW kaydi ayrıştırılmalıdır.")
        verification = "Onayli kisa sureli DEEP_TRACE (WPR/ETW) .etl kaydi ADOS ETW ayrıştırıcısı ile incelenmeli."
        guidance = "Ag/ses/chipset suruculerini resmi uretici kaynagindan kontrol et."
        risk = "READ_ONLY"

    # Priority 6: Competing Background GPU Process Contention
    elif comp_gpu is not None and (live_frame_max is not None and live_frame_max >= 50.0):
        category = "GPU_RESOURCE_CONTENTION"
        evidence_level = "STRONG SUSPECT"
        affected_component = f"GPU / Engine ({comp_gpu.get('top_engine', '3D')})"
        affected_proc = str(comp_gpu.get("name"))
        supporting.append(
            f"Rakip GPU sureci {affected_proc} (PID {comp_gpu.get('pid')}): "
            f"GPU %{comp_gpu.get('gpu_util_pct')} ({comp_gpu.get('top_engine')}), "
            f"Ayrilmis VRAM {comp_gpu.get('dedicated_vram_mib')} MiB; frametime {live_frame_max:.1f} ms."
        )
        alternatives.append("Oyun motorunun kendi render gecikmesi veya surucu VSync/Overlay etkisi.")
        verification = "Arka plan GPU sureci (tarayici/kayit/overlay) kapatilarak 1% Low FPS tekrar olculmeli."
        guidance = "Arka planda video/3D kullanan uygulamaları incele ve aynı sahnede tek değişkeni karşılaştır."
        risk = "LOW"

    # Priority 7: VRAM Pressure
    elif gpu_vram_max is not None and gpu_vram_max >= 95.0:
        category = "VRAM_PRESSURE"
        evidence_level = "STRONG SUSPECT" if vram_spike else "POSSIBLE"
        affected_component = "VRAM"
        supporting.append(f"VRAM kullanimi %{gpu_vram_max:.1f} seviyesine ulasti.")
        if vram_spike:
            supporting.append(f"Es zamanli frametime {vram_spike['live_frame_ms']:.1f} ms.")
        else:
            contradicting.append("Es zamanli frametime sicramasi dogrulanamadi.")
        alternatives.append("Oyun motorunun VRAM onbellek tahsisi (gercek tasma olmayabilir).")
        verification = "Doku kalitesi bir kademe dusurulerek 1% Low FPS A/B testi yapilmali."
        guidance = "Oyun ici doku/golge kalitesini kontrollu sekilde test et."
        risk = "READ_ONLY"

    # Priority 8: CPU Scheduler Queue Contention (NEVER confirmed from utilization alone!)
    elif scheduler is not None:
        category = "CPU_SCHEDULER_CONTENTION"
        evidence_level = "STRONG SUSPECT"
        affected_component = "CPU / Zamanlayici"
        supporting.append(
            f"En az bir CPU cekirdegi %{scheduler['cpu_max_core_pct']:.1f} yukte ve "
            f"islemci kuyrugu {scheduler['cpu_queue_length']:.1f}."
        )
        if cpu_busy_max is not None and gpu_busy_max is not None:
            supporting.append(f"PresentMon V2: CPUBusy {cpu_busy_max:.1f} ms vs GPUBusy {gpu_busy_max:.1f} ms.")
        alternatives.append("Oyun ana is parcacigi siniri veya arka plan surec cakismasi.")
        verification = "Arka plan surecleri azaltilarak ayni sahnede CPU kuyrugu ve 1% Low tekrar olculmeli."
        guidance = "Süreç ve iş parçacığını doğrula. Olası bir değişikliğin etkisini tek değişkenli A/B ile ölç."
        risk = "LOW"

    # Priority 9: GPU Power Limit (distinct from thermal throttling; normal at max TDP unless frametime drops)
    elif gpu_power_throttle:
        category = "GPU_POWER_LIMIT"
        evidence_level = "STRONG SUSPECT" if (live_frame_max is not None and live_frame_max >= 50.0) else "POSSIBLE"
        affected_component = "GPU Guc Limiti (TDP)"
        probable_cause = "GPU guc limiti (power_throttling) bayragi aktif."
        supporting.append("NVML guc kisitlamasi (power_throttling) bayragi gozlendi.")
        if live_frame_max is not None:
            supporting.append(f"Es zamanli maksimum frametime {live_frame_max:.1f} ms.")
        else:
            contradicting.append("Yuksek yukte TDP sinirina ulasmak tek basina ariza veya takilma kaniti degildir.")
        alternatives.append("GPU fabrika TDP siniri, guc baglantisi veya kare hizi sinirsiz calisma.")
        verification = "Kare hizi sinirlandirilarak GPU saat kararliligi ve frametime tekrar olculmeli."
        guidance = "Guc yonetimi rehberini incele; otomatik sistem guc plani degistirilmez."
        risk = "READ_ONLY"

    # Priority 10: Network Jitter / Packet Loss (strictly separated from local GPU/CPU frametime stutters!)
    elif (net_jitter_max is not None and net_jitter_max >= 15.0) or (net_loss_max is not None and net_loss_max >= 2.0):
        category = "NETWORK_INSTABILITY"
        evidence_level = "STRONG SUSPECT"
        affected_component = "Ag / ICMP Baglantisi"
        probable_cause = "Ag jitter veya paket kaybi tespit edildi (yerel GPU/CPU frametime takilmasindan ayridir)."
        if net_jitter_max is not None:
            supporting.append(f"ICMP jitter {net_jitter_max:.1f} ms.")
        if net_loss_max is not None:
            supporting.append(f"ICMP paket kaybi %{net_loss_max:.1f}.")
        alternatives.append("Wi-Fi paraziti, ISS yonlendirme dalgalanmasi veya arka plan indirme trafigi.")
        verification = "Kablolu Ethernet ve arka plan trafigi durdurularak 10 ICMP ping tekrar olculmeli."
        guidance = "Ag kararsizligi rehberini uygula; yerel frametime ile karistirma."
        risk = "READ_ONLY"

    # Fallback: High utilization alone or insufficient corroboration
    else:
        category = "UNCORROBORATED_ANOMALY"
        evidence_level = "UNKNOWN"
        affected_component = "Belirlenemedi"
        if cpu_core_max is not None and cpu_core_max >= 95.0:
            contradicting.append(f"Tekil yuksek cekirdek kullanimi (%{cpu_core_max:.1f}) tek basina darbogaz kaniti degildir.")
        if ram_max is not None and ram_max >= 90.0 and (hard_faults_max is None or hard_faults_max < 500.0):
            contradicting.append("Yuksek RAM dolulugu gozlendi ancak es zamanli hard-fault artisi gorulmedi.")
        if cpu_busy_max is not None and gpu_busy_max is not None:
            supporting.append(
                f"PresentMon V2: CPUBusy {cpu_busy_max:.1f} ms, GPUBusy {gpu_busy_max:.1f} ms"
                + (f", GPUWait {gpu_wait_max:.1f} ms." if gpu_wait_max is not None else ".")
            )
        supporting.append(f"Tetikleyici: {trigger}; ancak yeterli dogrulayici korelasyon bulunamadi.")
        alternatives.append("Oyun motoru ici shader/PSO derlemesi veya gecici sahne gecisi.")
        verification = "PresentMon kaydi ile daha uzun ornekleme penceresinde tekrar gozlem yapilmali."
        guidance = "Yetersiz kanit nedeniyle otomatik sistem degisikligi onerilmez."
        risk = "READ_ONLY"

    if slc_suspect:
        alternatives.append("OLASI (dolayli): NVMe/SSD yogun yazma sirasinda olasi SLC onbellek doygunlugu gozlendi.")
    if overlay_max is not None and overlay_max >= 2:
        alternatives.append(f"OLASI (dolayli): {int(overlay_max)} adet aktif overlay/yakalama sureci cakisma adayi.")
    if any(f.get("spike_classification") in _NORMAL_GAMEPLAY_EVENTS for f in during):
        alternatives.append("Normal oyun ici gecis / Alt+Tab / yukleme ekrani / olum-yeniden dogma veya efekt sicramasi.")
        if category == "UNCORROBORATED_ANOMALY":
            probable_cause = "PresentMon kaydinda normal oyun gecisi (Alt+Tab, sahne yukleme, yeniden dogma veya efekt) sirasinda frametime sicramasi gozlendi; kalici donanim darbogazi kaniti yok."

    probable_cause = probable_cause if "probable_cause" in locals() else "Yeterli korelasyon kaniti bulunamadi."
    has_etw = isinstance(etw_summary, dict) and bool(etw_summary.get("available"))
    if not direct_evidence and category in ("GPU_THERMAL_THROTTLING",) and gpu_throttle:
        direct_evidence.append("NVML termal saat kisitlamasi (thermal_throttling) bayragi aktif.")
    if not direct_evidence and category == "GPU_POWER_LIMIT" and gpu_power_throttle:
        direct_evidence.append("NVML guc kisitlamasi (power_throttling) bayragi aktif.")
    if not direct_evidence and cpu_busy_max is not None and gpu_busy_max is not None:
        direct_evidence.append(f"PresentMon V2: CPUBusy {cpu_busy_max:.1f} ms, GPUBusy {gpu_busy_max:.1f} ms")
    if not correlated_signals:
        for item in supporting:
            if item not in direct_evidence:
                correlated_signals.append(item)

    result = {
        "category": category,
        "evidence_level": evidence_level,
        "what_happened": f"{trigger} tetikleyicisi ile {affected_component} alaninda anomali gozlendi.",
        "when_happened": {
            "started_at": incident.get("started_at"),
            "duration_sec": incident.get("duration_sec"),
        },
        "probable_cause": probable_cause,
        "direct_evidence": direct_evidence,
        "correlated_signals": correlated_signals,
        "supporting_evidence": supporting,
        "contradicting_evidence": contradicting,
        "alternative_causes": alternatives,
        "causation_disclaimer": "Zamansal korelasyon tek basina kesin nedensellik kaniti degildir; dogrulama adimi uygulanmalidir.",
        "data_quality": {
            "before_samples": len(before),
            "during_samples": len(during),
            "after_samples": len(after),
            "coverage": coverage,
            "data_sources": fresh_sources,
            "time_resolution_ms": 3000,
            "sampling_quality": sampling_quality,
            "etw_deep_trace_active": bool(incident.get("etw_deep_trace_active", False)),
            "etw_analysis_status": "CORRELATED_WITH_ETL" if has_etw else "READY_OFFLINE_ETL_NO_TRACE_ATTACHED",
            "etw_honesty_note": (
                "Yerel .etl ETW cekirdek olaylariyla iliskilendirildi."
                if has_etw
                else "ETW ayrıştırıcı hazir; bu olaya bagli yerel .etl kaydi henuz eklenmedi."
            ),
            "stale_or_missing_channels": missing,
        },
        "missing_measurements": missing,
        "affected_component": affected_component,
        "affected_process": affected_proc,
        "affected_thread": affected_thread,
        "affected_driver": affected_driver,
        "started_at": incident.get("started_at"),
        "duration_sec": incident.get("duration_sec"),
        "recommended_verification": verification,
        "safe_solution_guidance": guidance,
        "solution_risk_level": risk,
        "one_click_available": risk in ("READ_ONLY", "LOW") and evidence_level in ("CONFIRMED", "STRONG SUSPECT"),
    }
    candidates = []
    contributing = set()
    if gpu_throttle:
        gpu_conflict = gpu_temp_max is not None and gpu_temp_max < 65.0
        candidates.append(("GPU_THERMAL_THROTTLING", "GPU", "POSSIBLE" if gpu_conflict else "CONFIRMED",
                           "GPU termal kısıtlama bayrağı ölçüldü."))
    if cpu_throttle:
        cpu_conflict = cpu_temp_max is not None and cpu_temp_max < 65.0
        candidates.append(("CPU_THERMAL_THROTTLING", "CPU", "POSSIBLE" if cpu_conflict else "CONFIRMED",
                           "CPU termal kısıtlama bayrağı ölçüldü."))
    if gpu_vram_max is not None and gpu_vram_max >= 95:
        candidates.append(("VRAM_PRESSURE", "VRAM", "STRONG SUSPECT" if vram_spike else "POSSIBLE",
                           f"VRAM kullanımı %{gpu_vram_max:.1f} seviyesine ulaştı."))
    if paging:
        candidates.append(("RAM_PAGING_PRESSURE", "RAM", "STRONG SUSPECT",
                           f"Bellek baskısıyla birlikte {paging['hard_faults_per_sec']:.0f}/sn sayfa okuması ölçüldü."))
    if scheduler:
        candidates.append(("CPU_SCHEDULER_CONTENTION", "CPU / Zamanlayıcı", "STRONG SUSPECT",
                           f"Çekirdek doygunluğu ile birlikte CPU kuyruğu {scheduler['cpu_queue_length']:.1f} oldu."))
    active_gpu = _competing_gpu_process(spike_samples, incident.get("target"), count_vram=False)
    if active_gpu:
        candidates.append(("GPU_RESOURCE_CONTENTION", "GPU / Engine", "STRONG SUSPECT",
                           f"Kare sıçraması örneğinde başka bir süreç GPU yükü oluşturdu (%{active_gpu['gpu_util_pct']:.1f})."))
    if storage and storage.get("disk_pressure_same_device") is True:
        candidates.append(("STORAGE_LATENCY_CONTENTION", "Depolama", "STRONG SUSPECT",
                           "Aynı fiziksel diskte gecikme ve etkin süre eşikleri birlikte aşıldı."))
    if any(f.get("gpu_power_throttling") is True and f.get("gpu_thermal_throttling") is True for f in during):
        candidates.append(("GPU_POWER_LIMIT", "GPU", "POSSIBLE", "Termal kısıtlamayla birlikte GPU güç sınırı görüldü."))
        contributing.add("GPU_POWER_LIMIT")
    if any(f.get("ados_observer_anomaly") is True for f in during):
        candidates.append((
            "ADOS_OBSERVER_EFFECT",
            "ADOS Self-Observer",
            "STRONG SUSPECT",
            "Olay penceresinde ADOS süreç/alt-süreç CPU kullanımı yükseldi; ölçüm gözlemci etkisi (observer effect) ayrı kaynak olarak işaretlendi.",
        ))
        if result["category"] == "UNCORROBORATED_ANOMALY":
            result["category"] = "ADOS_OBSERVER_EFFECT"
            result["affected_component"] = "ADOS Self-Observer"
            result["what_happened"] = f"{trigger} tetikleyicisi ile ADOS öz-gözlemci yükü eşzamanlı gözlendi."
            result["evidence_level"] = "STRONG SUSPECT"
            result["probable_cause"] = "Anomali penceresiyle eşzamanlı ADOS öz-gözlemci yükü tespit edildi; oyun/donanım hatası olarak etiketlenmedi."
            result["supporting_evidence"] = ["ADOS kendi süreç ağacı CPU/alt-süreç sıçraması olayla çakıştı."]
            result["correlated_signals"] = ["ADOS süreç/alt-süreç CPU sıçraması anomali penceresiyle örtüştü."]
            result["safe_solution_guidance"] = "ADOS GAMING profilini etkinleştirerek arka plan sorgularını duraklatın; işletim sistemi ayarı değiştirilmez."
            result["solution_risk_level"] = "READ_ONLY"

    result = apply_false_positive_guardian(result, incident)
    frame_timing = incident.get("frame_timing")
    if isinstance(frame_timing, dict):
        result["frame_timing"] = frame_timing
        for explanation in frame_timing.get("alternatives") or ():
            if explanation not in result["alternative_causes"]:
                result["alternative_causes"].append(explanation)
    result["findings"] = _classify_findings(result, incident, candidates, contributing)
    result["forensic_graph"] = _build_forensic_graph(result, incident, result["findings"])
    return result


def _build_forensic_graph(
    report: dict[str, Any],
    incident: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build structured Forensic Root Cause Graph strictly aligned with downgraded findings."""
    primary_cat = report.get("category", "UNCORROBORATED_ANOMALY")
    conf = report.get("evidence_level", "UNKNOWN")
    if conf not in EVIDENCE_LEVELS:
        conf = "UNKNOWN"

    secondary = [
        {
            "category": f.get("category"),
            "component": f.get("affected_component"),
            "confidence_level": f.get("evidence_level") if f.get("evidence_level") in EVIDENCE_LEVELS else "UNKNOWN",
            "summary": f.get("summary"),
        }
        for f in findings
        if f.get("role") in ("SECONDARY_CAUSE", "CONTRIBUTING_FACTOR") and f.get("category") != primary_cat
    ]
    concurrent = sorted({
        str(f.get("category"))
        for f in findings
        if f.get("role") in ("PRIMARY_CAUSE", "SECONDARY_CAUSE", "CONTRIBUTING_FACTOR") and f.get("category")
    })

    causal_chain: list[dict[str, Any]] = [
        {"stage": "TRIGGER", "detail": str(incident.get("trigger_type") or "UNKNOWN")},
    ]
    for ev in (report.get("direct_evidence") or [])[:4]:
        causal_chain.append({"stage": "DIRECT_EVIDENCE", "detail": ev})
    for ev in (report.get("correlated_signals") or [])[:4]:
        causal_chain.append({"stage": "CORRELATED_SIGNAL", "detail": ev})
    causal_chain.append({
        "stage": "DIAGNOSIS",
        "category": primary_cat,
        "confidence_level": conf,
        "detail": report.get("probable_cause", ""),
    })

    pattern = str(incident.get("anomaly_pattern") or "UNKNOWN")
    if pattern == "PERIODIC_MICRO_STUTTER":
        repro = "PERIODIC_PATTERN"
    elif pattern in ("CLUSTERED_MICRO_STUTTER", "SUSTAINED_JITTER"):
        repro = "RECURRING_CLUSTER"
    elif len(incident.get("during") or []) >= 2:
        repro = "MULTI_SAMPLE_OBSERVATION"
    elif len(incident.get("during") or []) == 1:
        repro = "SINGLE_OBSERVATION"
    else:
        repro = "UNVERIFIED"

    dq = report.get("data_quality") or {}
    limitations: list[str] = [
        f"Temel Black Box çözünürlüğü: ~{dq.get('time_resolution_ms', 3000)} ms (ETW eklenmedikçe alt-milisaniye çekirdek olayları gözlenemez)."
    ]
    if not dq.get("etw_deep_trace_active"):
        limitations.append("Olay anında aktif ETW derin izleme yok; olay sonrası başlatılan trace geçmiş çekirdek olaylarını üretemez.")
    if report.get("missing_measurements"):
        limitations.append(f"Eksik/bayat kanallar: {', '.join(report['missing_measurements'])}.")
    if any(isinstance(f, dict) and f.get("clock_jump_or_wake") for f in (incident.get("during") or [])):
        limitations.append("Olay penceresinde saat kayması veya uyku/uyanma sıçraması tespit edildi.")

    frame_timing = report.get("frame_timing") or {}
    critical_path = frame_timing.get("critical_path") or {}
    return {
        "primary_cause": {
            "category": primary_cat,
            "component": report.get("affected_component"),
            "confidence_level": conf,
            "summary": report.get("probable_cause"),
        },
        "secondary_causes": secondary,
        "concurrent_independent_anomalies": concurrent,
        "causal_chain": causal_chain,
        "supporting_evidence": list(report.get("supporting_evidence") or []),
        "conflicting_evidence": list(report.get("contradicting_evidence") or []),
        "missing_evidence": list(report.get("missing_measurements") or []),
        "alternative_hypotheses": list(report.get("alternative_causes") or []),
        "confidence_level": conf,
        "reproducibility": repro,
        "anomaly_pattern": pattern,
        "measurement_limitations": limitations,
        "frame_timing_candidate": frame_timing.get("candidate"),
        "critical_path_status": critical_path.get("status"),
        "present_thread_id": (critical_path.get("present") or {}).get("tid"),
    }


NON_GAME_BROWSERS = frozenset({"firefox.exe", "chrome.exe", "msedge.exe", "brave.exe", "opera.exe"})


def apply_false_positive_guardian(report: dict[str, Any], incident: dict[str, Any]) -> dict[str, Any]:
    """Downgrade overconfident claims when channels are stale, browser-only, or single-sample transient."""
    checks: list[str] = []
    target_low = str(incident.get("target") or "").strip().casefold()
    stale = set(report.get("missing_measurements") or [])
    dur = report.get("duration_sec")

    if target_low in NON_GAME_BROWSERS:
        checks.append("Hedef uygulama tarayici; tarayici olcumu oyun darbogazi kaniti degildir.")
        if report["evidence_level"] == "CONFIRMED" and report["category"] not in ("HARDWARE_OR_DRIVER_ERROR", "GPU_THERMAL_THROTTLING"):
            report["evidence_level"] = "POSSIBLE"

    if len(stale) >= 3 and report["evidence_level"] == "STRONG SUSPECT":
        checks.append("Coklu telemetri kanali bayat/eksik; kanit seviyesi POSSIBLE olarak dusuruldu.")
        report["evidence_level"] = "POSSIBLE"

    if dur is not None and dur == 0.0 and len(incident.get("during") or []) <= 1 and report["evidence_level"] == "STRONG SUSPECT":
        checks.append("Tek orneklik anlik gecici sicrama; sureklilik dogrulanmadi.")
        if report["category"] in ("CPU_SCHEDULER_CONTENTION", "VRAM_PRESSURE", "GPU_RESOURCE_CONTENTION", "ADOS_OBSERVER_EFFECT"):
            report["evidence_level"] = "POSSIBLE"

    during_frames = incident.get("during") or []
    if (
        during_frames
        and all(f.get("spike_classification") in _NORMAL_GAMEPLAY_EVENTS for f in during_frames if isinstance(f, dict))
        and report.get("category") != "HARDWARE_OR_DRIVER_ERROR"
    ):
        checks.append("Tum olay ornekleri normal oyun/gecis sinifinda; otomatik donanim arizasi siniflandirmasi engellendi.")
        if report["evidence_level"] in ("CONFIRMED", "STRONG SUSPECT"):
            report["evidence_level"] = "POSSIBLE"

    if (
        during_frames
        and any(isinstance(f, dict) and f.get("clock_jump_or_wake") for f in during_frames)
        and report.get("category") != "HARDWARE_OR_DRIVER_ERROR"
    ):
        checks.append("Olay penceresinde saat kaymasi veya uyku/uyanma sicramasi var; kanit seviyesi dusuruldu.")
        if report["evidence_level"] in ("CONFIRMED", "STRONG SUSPECT"):
            report["evidence_level"] = "POSSIBLE"

    report["false_positive_checks"] = checks
    report["one_click_available"] = (
        report.get("solution_risk_level") in ("READ_ONLY", "LOW")
        and report.get("evidence_level") in ("CONFIRMED", "STRONG SUSPECT")
    )
    return report


_EVIDENCE_TIER = {
    "CONFIRMED": 4,
    "STRONG SUSPECT": 3,
    "POSSIBLE": 2,
    "UNKNOWN": 1,
}


def rank_root_causes(
    incidents: list[dict[str, Any]] | None,
    unified_latest: dict[str, Any] | None = None,
    fps_data: dict[str, Any] | None = None,
    hardware_errors: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Aggregate and deterministically rank root causes without inventing confidence percentages."""
    candidates: dict[tuple[str, str], dict[str, Any]] = {}
    focus_rel = (fps_data or {}).get("focus_reliability") if isinstance(fps_data, dict) else None
    focus_status = str((focus_rel or {}).get("status") or "").upper()

    def _upsert(
        category: str,
        component: str,
        process: str,
        evidence_level: str,
        source: str,
        summary: str,
        severity: int = 10,
        fps_only: bool = False,
        extra: dict[str, Any] | None = None,
    ) -> None:
        cat = str(category or "UNCORROBORATED_ANOMALY")
        proc = str(process or "")
        comp = str(component or proc or "System")
        key = (cat, (proc or comp).casefold())
        ev = evidence_level if evidence_level in _EVIDENCE_TIER else "UNKNOWN"
        note = None
        if fps_only and focus_status == "SUSPECT_DESYNC" and ev in ("CONFIRMED", "STRONG SUSPECT"):
            ev = "POSSIBLE"
            note = "Odak verisi SUSPECT_DESYNC; FPS-temelli kanit POSSIBLE seviyesine dusuruldu."

        existing = candidates.get(key)
        if existing is None:
            item: dict[str, Any] = {
                "category": cat,
                "affected_component": comp,
                "affected_process": proc or None,
                "evidence_level": ev,
                "sources": [source],
                "summary": summary,
                "severity": int(severity),
                "fps_only": bool(fps_only),
            }
            if note:
                item["focus_reliability_note"] = note
            if extra:
                item.update(extra)
            candidates[key] = item
        else:
            if source not in existing["sources"]:
                existing["sources"].append(source)
            if _EVIDENCE_TIER[ev] > _EVIDENCE_TIER[existing["evidence_level"]]:
                existing["evidence_level"] = ev
            existing["severity"] = max(existing["severity"], int(severity))
            existing["fps_only"] = existing["fps_only"] and fps_only
            if note and "focus_reliability_note" not in existing:
                existing["focus_reliability_note"] = note
            if extra and extra.get("role") == "PRIMARY_CAUSE" and existing.get("role") == "SECONDARY_CAUSE":
                existing.update(extra)

    for inc in (incidents or [])[:20]:
        rc = inc.get("root_cause") if isinstance(inc, dict) else None
        if not isinstance(rc, dict):
            continue
        ev = str(rc.get("evidence_level") or "UNKNOWN")
        cat = str(rc.get("category") or "UNCORROBORATED_ANOMALY")
        if ev == "UNKNOWN" and cat == "UNCORROBORATED_ANOMALY":
            continue
        findings = rc.get("findings") or []
        primary = next((finding for finding in findings if finding.get("role") == "PRIMARY_CAUSE"), {})
        _upsert(
            cat,
            str(rc.get("affected_component") or "System"),
            str(rc.get("affected_process") or ""),
            ev,
            "black_box",
            str(primary.get("summary") or rc.get("probable_cause") or cat),
            severity=20 if inc.get("severity") == "CRITICAL" else 12,
            fps_only=False,
            extra={"incident_id": inc.get("id"), "role": "PRIMARY_CAUSE"},
        )
        for finding in findings:
            if finding.get("role") != "SECONDARY_CAUSE":
                continue
            _upsert(
                finding["category"], finding["affected_component"], str(rc.get("affected_process") or ""),
                finding["evidence_level"], "black_box", finding["summary"], severity=10,
                extra={"incident_id": inc.get("id"), "role": "SECONDARY_CAUSE"},
            )

    if isinstance(unified_latest, dict) and unified_latest.get("time_aligned"):
        pid_sum = unified_latest.get("pid_match_summary") or {}
        target_dispatch = _safe_int(pid_sum.get("target_pid_dispatch_spikes"))
        other_dispatch = _safe_int(pid_sum.get("other_pid_dispatch_spikes"))
        tier = ("STRONG SUSPECT" if unified_latest.get("frame_clock") == "QPC"
                and not (unified_latest.get("etw_quality") or {}).get("limits_diagnosis") else "POSSIBLE")
        if target_dispatch or other_dispatch:
            _upsert(
                "CPU_SCHEDULER_CONTENTION",
                "CPU Scheduler",
                str(unified_latest.get("target") or "") if target_dispatch else "",
                tier if target_dispatch else "POSSIBLE",
                "unified_etw",
                "Kare sıçraması penceresinde hedef süreç dispatch gecikmesi gözlendi." if target_dispatch
                else "ETW penceresinde diğer süreçlerin dispatch gecikmeleri gözlendi.",
                severity=18,
            )
        if _safe_int(pid_sum.get("target_pid_hard_faults")) > 0:
            _upsert(
                "DISK_IO_PRESSURE",
                "Storage / Pagefault",
                str(unified_latest.get("target") or ""),
                "POSSIBLE",
                "unified_etw",
                "Kare sıçraması penceresinde hedef süreç sayfa hatası gözlendi.",
                severity=16,
            )
        for ev_txt in (unified_latest.get("direct_evidence") or [])[:5]:
            low = str(ev_txt).casefold()
            if "dpc" in low or "isr" in low or ".sys" in low:
                _upsert(
                    "DPC_ISR_LATENCY",
                    "Kernel Driver DPC/ISR",
                    "",
                    tier,
                    "unified_etw",
                    str(ev_txt),
                    severity=19,
                )

    if isinstance(fps_data, dict):
        clean = fps_data.get("clean_gameplay_performance")
        source = clean if focus_status == "VERIFIED" and isinstance(clean, dict) else fps_data
        stutters = (source.get("real_stutter_candidates") or source.get("stutter_events") or
                    source.get("stutters") or source.get("spike_events") or [])
        transitions = _NORMAL_GAMEPLAY_EVENTS
        p99 = source.get("p99_ms")
        median = source.get("median_ms")
        candidates_found = isinstance(stutters, list) and any(
            not isinstance(event, dict) or
            (event.get("classification") or event.get("spike_classification")) not in transitions
            for event in stutters
        )
        varying_tail = (not stutters and _num(p99) and _num(median) and
                        p99 > 25 and p99 >= 1.5 * median > 0)
        if candidates_found or varying_tail:
            _upsert(
                "FRAME_PACING_STUTTER",
                "PresentMon Frame Pacing",
                str(fps_data.get("application") or ""),
                "STRONG SUSPECT",
                "presentmon_fps",
                f"PresentMon kare suresi sicramasi (P99={p99} ms).",
                severity=14,
                fps_only=True,
            )

    if isinstance(hardware_errors, dict):
        whea = _safe_int(hardware_errors.get("whea_count"))
        tdr = _safe_int(hardware_errors.get("tdr_count"))
        if whea > 0 or tdr > 0:
            _upsert(
                "HARDWARE_OR_DRIVER_ERROR",
                "WHEA / GPU TDR",
                "",
                "CONFIRMED",
                "hardware_errors",
                f"Donanim/surucu hatasi kaydedildi (WHEA={whea}, TDR={tdr}).",
                severity=25,
            )

    ranked: list[dict[str, Any]] = []
    for item in candidates.values():
        tier = _EVIDENCE_TIER[item["evidence_level"]]
        base = {4: 70, 3: 50, 2: 30, 1: 10}[tier]
        score = min(100, base + min(15, len(item["sources"]) * 5) + min(15, int(item["severity"]) // 2))
        item["priority_score"] = score
        item["priority_label"] = "ONCELIKLI_TRIAJ"
        ranked.append(item)

    ranked.sort(key=lambda x: (_EVIDENCE_TIER[x["evidence_level"]], x["priority_score"]), reverse=True)
    for idx, item in enumerate(ranked, start=1):
        item["rank"] = idx
    return ranked


def replay_incident(
    incident: dict[str, Any],
    etw_summary: dict[str, Any] | None = None,
    *,
    synthetic_fixture: bool = False,
) -> dict[str, Any]:
    """Deterministically replay a saved or fixture incident through the real Root Cause engine."""
    report = analyze_incident(incident, etw_summary)
    dq = report.get("data_quality") if isinstance(report.get("data_quality"), dict) else {}
    sampling_quality = str(dq.get("sampling_quality") or report.get("sampling_quality") or "SPARSE").upper()
    cov_raw = dq.get("coverage", report.get("source_coverage", 0.0))
    coverage = float(cov_raw) if _num(cov_raw) else 0.0
    evidence_level = str(report.get("evidence_level") or "UNKNOWN").upper()

    if evidence_level == "UNKNOWN" or coverage <= 0.0:
        confidence = "UNKNOWN"
    elif sampling_quality == "GOOD" and coverage >= 0.75:
        confidence = "HIGH"
    elif coverage >= 0.4:
        confidence = "MEDIUM"
    else:
        confidence = "LOW"

    distinguishing: list[str] = []
    if report.get("missing_measurements"):
        distinguishing.append(
            f"Eksik kanallari topla: {', '.join(str(m) for m in report['missing_measurements'])}."
        )
    if etw_summary is None:
        distinguishing.append("DPC/ISR ve zamanlayici ayrimi icin QPC hizali ETW izi ekle.")
    if report.get("alternative_causes"):
        distinguishing.append(
            f"Alternatifleri ayirmak icin ek dogrulama: {report.get('recommended_verification') or 'PresentMon V2 + ETW korelasyonu'}"
        )

    return {
        **report,
        "replay_mode": "SYNTHETIC_FIXTURE" if synthetic_fixture else "ARCHIVED_RECORD",
        "is_real_hardware_validation": not bool(synthetic_fixture),
        "data_quality_confidence": confidence,
        "distinguishing_evidence": distinguishing,
        "correlation_vs_causation_note": (
            "Zamansal eszamanlilik tek basina fiziksel nedensellik kaniti degildir; "
            "dogrudan kanal kaniti olmadan ariza kesinlestirilmez."
        ),
    }
