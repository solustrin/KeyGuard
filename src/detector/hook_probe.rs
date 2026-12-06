use crate::detector::pe_analyzer::analyze_pe_imports_quick;
use crate::models::{HookProbeResult, HookProbeSuspect, RiskLevel};
use crate::win32::process::{enumerate_processes, sample_all_process_activity};
use crate::win32::signature::verify_file_signature;
use crate::win32::{current_timestamp, is_windows_system_dir};
use std::time::{Duration, Instant};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
};

/// Unassigned / benign virtual key code (VK_NONAME = 0xFC) that traverses the Windows
/// low-level keyboard hook chain without typing text or triggering application hotkeys.
const VK_NONAME: u16 = 0xFC;

pub fn run_active_hook_probe() -> HookProbeResult {
    let self_pid = std::process::id();
    let procs = enumerate_processes(false);
    let pids: Vec<u32> = procs
        .iter()
        .filter(|p| p.pid != self_pid)
        .map(|p| p.pid)
        .collect();

    // Phase 1: Quiet baseline measurement (300ms with no synthetic keystrokes)
    let base_start = sample_all_process_activity(&pids);
    std::thread::sleep(Duration::from_millis(300));
    let base_end = sample_all_process_activity(&pids);

    // Phase 2: Synthetic benign keystroke burst (50 down/up pairs = 100 hook events)
    let burst_start = sample_all_process_activity(&pids);
    let events_to_send: u32 = 50;
    let mut latencies_us: Vec<f64> = Vec::with_capacity(events_to_send as usize);
    let mut received: u32 = 0;

    for _ in 0..events_to_send {
        let t0 = Instant::now();
        let sent = send_benign_key_pair();
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        if sent == 2 {
            received += 1;
            latencies_us.push(elapsed_us);
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // Small settle delay for buffered disk writes in hook listeners
    std::thread::sleep(Duration::from_millis(50));
    let burst_end = sample_all_process_activity(&pids);

    // Compute latency statistics
    latencies_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let avg_latency_us = if latencies_us.is_empty() {
        0.0
    } else {
        latencies_us.iter().sum::<f64>() / latencies_us.len() as f64
    };
    let p95_latency_us = if latencies_us.is_empty() {
        0.0
    } else {
        let idx = ((latencies_us.len() as f64 * 0.95) as usize).min(latencies_us.len() - 1);
        latencies_us[idx]
    };
    let max_latency_us = latencies_us.last().copied().unwrap_or(0.0);

    // A normal SendInput without heavy synchronous WH_KEYBOARD_LL hooks completes in ~40-400 us.
    // Sustained p95 > 1800 us or max > 8000 us indicates synchronous external hook overhead.
    let latency_anomaly = p95_latency_us > 1800.0 || max_latency_us > 10_000.0;

    // Phase 3: Correlate CPU & disk write spikes against baseline for non-Microsoft processes
    let mut suspects = Vec::new();
    for proc_info in &procs {
        if proc_info.pid == self_pid || proc_info.path.is_empty() {
            continue;
        }
        if is_windows_system_dir(&proc_info.path) {
            continue;
        }

        let (Some(b0), Some(b1), Some(s0), Some(s1)) = (
            base_start.get(&proc_info.pid),
            base_end.get(&proc_info.pid),
            burst_start.get(&proc_info.pid),
            burst_end.get(&proc_info.pid),
        ) else {
            continue;
        };

        let base_cpu_ms = b1.cpu_time_100ns.saturating_sub(b0.cpu_time_100ns) as f64 / 10_000.0;
        let burst_cpu_ms = s1.cpu_time_100ns.saturating_sub(s0.cpu_time_100ns) as f64 / 10_000.0;
        let base_io_ops = b1.io_write_ops.saturating_sub(b0.io_write_ops);
        let burst_io_ops = s1.io_write_ops.saturating_sub(s0.io_write_ops);
        let burst_io_bytes = s1.io_write_bytes.saturating_sub(s0.io_write_bytes);

        let io_spike = burst_io_ops >= 8 && burst_io_ops > base_io_ops.saturating_mul(3).saturating_add(5);
        let cpu_spike = burst_cpu_ms >= 15.0 && burst_cpu_ms > (base_cpu_ms * 3.5 + 8.0);

        if !io_spike && !cpu_spike {
            continue;
        }

        let sig = verify_file_signature(&proc_info.path);
        if sig.is_microsoft() {
            continue;
        }

        let keylog_apis = analyze_pe_imports_quick(&proc_info.path);
        let has_keylog_apis = !keylog_apis.is_empty();

        // Only flag processes that either have keylogging APIs OR are unsigned with correlated I/O writes
        if has_keylog_apis || (!sig.is_valid() && io_spike) {
            let mut reasons = Vec::new();
            if io_spike {
                reasons.push(format!(
                    "Disk write burst during keystroke probe ({} write ops / {} bytes vs {} baseline ops)",
                    burst_io_ops, burst_io_bytes, base_io_ops
                ));
            }
            if cpu_spike {
                reasons.push(format!(
                    "CPU spike correlated with keystrokes ({:.1} ms vs {:.1} ms baseline)",
                    burst_cpu_ms, base_cpu_ms
                ));
            }
            if has_keylog_apis {
                reasons.push(format!("Imports {}", keylog_apis.join(", ")));
            }

            suspects.push(HookProbeSuspect {
                pid: proc_info.pid,
                name: proc_info.name.clone(),
                path: proc_info.path.clone(),
                cpu_delta_ms: burst_cpu_ms,
                io_write_bytes_delta: burst_io_bytes,
                io_write_ops_delta: burst_io_ops,
                has_keylog_apis,
                reason: reasons.join(" • "),
            });
        }
    }

    let (risk_level, verdict) = if suspects.iter().any(|s| s.has_keylog_apis) {
        (
            RiskLevel::Critical,
            format!(
                "Behavioral correlation detected {} keylogging-capable process(es) reacting synchronously to synthetic keystrokes.",
                suspects.len()
            ),
        )
    } else if !suspects.is_empty() {
        (
            RiskLevel::High,
            format!(
                "Detected {} unsigned process(es) writing to disk synchronously during the synthetic keystroke probe.",
                suspects.len()
            ),
        )
    } else if latency_anomaly {
        (
            RiskLevel::Medium,
            format!(
                "Elevated keyboard dispatch latency detected (p95: {:.0} µs, max: {:.0} µs). An external low-level hook (such as a macro utility, overlay, or hook listener) may be active.",
                p95_latency_us, max_latency_us
            ),
        )
    } else {
        (
            RiskLevel::Safe,
            format!(
                "Keyboard input pipeline looks clean (avg {:.0} µs, p95 {:.0} µs). No unauthorized processes reacted to synthetic keystrokes.",
                avg_latency_us, p95_latency_us
            ),
        )
    };

    HookProbeResult {
        timestamp: current_timestamp(),
        probe_events_sent: events_to_send,
        probe_events_received: received,
        avg_latency_us,
        p95_latency_us,
        max_latency_us,
        latency_anomaly,
        suspects,
        verdict,
        risk_level,
    }
}

fn send_benign_key_pair() -> u32 {
    unsafe {
        let inputs = [
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_NONAME,
                        wScan: 0,
                        dwFlags: 0,
                        time: 0,
                        dwExtraInfo: 0x4B47_5052, // "KGPR" marker
                    },
                },
            },
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_NONAME,
                        wScan: 0,
                        dwFlags: KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0x4B47_5052,
                    },
                },
            },
        ];
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    }
}
