use crate::detector::pe_analyzer::analyze_pe_imports_quick;
use crate::models::{AllowlistConfig, HookProbeResult, HookProbeSuspect, RiskLevel};
use crate::win32::process::{enumerate_processes, sample_all_process_activity};
use crate::win32::signature::verify_file_signature;
use crate::win32::{current_timestamp, is_windows_system_dir};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
};

/// Unassigned / benign virtual key code (VK_NONAME = 0xFC) that traverses the Windows
/// low-level keyboard hook chain without typing text or triggering application hotkeys.
const VK_NONAME: u16 = 0xFC;

const ROUNDS: usize = 3;
const EVENTS_PER_ROUND: u32 = 25;

#[derive(Default)]
struct RoundStats {
    quiet_cpu_ms: f64,
    burst_cpu_ms: f64,
    quiet_io_ops: u64,
    burst_io_ops: u64,
    burst_io_bytes: u64,
    correlated_io_rounds: usize,
    correlated_cpu_rounds: usize,
}

pub fn run_active_hook_probe(allowlist: &AllowlistConfig) -> HookProbeResult {
    let self_pid = std::process::id();
    let procs = enumerate_processes(false);
    let pids: Vec<u32> = procs
        .iter()
        .filter(|p| p.pid != self_pid)
        .map(|p| p.pid)
        .collect();

    let mut per_pid: HashMap<u32, RoundStats> = HashMap::with_capacity(pids.len());
    let mut latencies_us: Vec<f64> = Vec::with_capacity((ROUNDS as u32 * EVENTS_PER_ROUND) as usize);
    let mut total_received: u32 = 0;

    // Run 3 interleaved Quiet -> Burst rounds so random background app timers (Chrome/Discord/etc.)
    // do not coincide with the probe and cause false positives, while a real hook/keylogger reacts
    // consistently across multiple bursts.
    for _ in 0..ROUNDS {
        // Quiet window (~180 ms)
        let q0 = sample_all_process_activity(&pids);
        std::thread::sleep(Duration::from_millis(180));
        let q1 = sample_all_process_activity(&pids);

        // Synthetic keystroke burst (~180 ms: 25 down/up pairs spaced 5 ms apart + 45 ms settle)
        let b0 = sample_all_process_activity(&pids);
        for _ in 0..EVENTS_PER_ROUND {
            let t0 = Instant::now();
            let sent = send_benign_key_pair();
            let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            if sent == 2 {
                total_received += 1;
                latencies_us.push(elapsed_us);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(45));
        let b1 = sample_all_process_activity(&pids);

        for &pid in &pids {
            let (Some(sq0), Some(sq1), Some(sb0), Some(sb1)) =
                (q0.get(&pid), q1.get(&pid), b0.get(&pid), b1.get(&pid))
            else {
                continue;
            };

            let q_cpu = sq1.cpu_time_100ns.saturating_sub(sq0.cpu_time_100ns) as f64 / 10_000.0;
            let b_cpu = sb1.cpu_time_100ns.saturating_sub(sb0.cpu_time_100ns) as f64 / 10_000.0;
            let q_ops = sq1.io_write_ops.saturating_sub(sq0.io_write_ops);
            let b_ops = sb1.io_write_ops.saturating_sub(sb0.io_write_ops);
            let b_bytes = sb1.io_write_bytes.saturating_sub(sb0.io_write_bytes);

            let entry = per_pid.entry(pid).or_default();
            entry.quiet_cpu_ms += q_cpu;
            entry.burst_cpu_ms += b_cpu;
            entry.quiet_io_ops += q_ops;
            entry.burst_io_ops += b_ops;
            entry.burst_io_bytes += b_bytes;

            // Did this process write significantly more during the burst than during the adjacent quiet window?
            if b_ops >= 6 && b_ops > q_ops.saturating_mul(3).saturating_add(4) {
                entry.correlated_io_rounds += 1;
            }
            if b_cpu >= 12.0 && b_cpu > (q_cpu * 3.0 + 8.0) {
                entry.correlated_cpu_rounds += 1;
            }
        }
    }

    let total_sent = ROUNDS as u32 * EVENTS_PER_ROUND;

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

    // Sustained p95 > 2500 us indicates heavy synchronous hook overhead across the chain
    let latency_anomaly = p95_latency_us > 2500.0;

    let mut suspects = Vec::new();
    let mut has_unsigned_suspect = false;

    for proc_info in &procs {
        if proc_info.pid == self_pid || proc_info.path.is_empty() {
            continue;
        }
        if is_windows_system_dir(&proc_info.path) {
            continue;
        }
        if allowlist.is_trusted(&proc_info.path, "") {
            continue;
        }

        let Some(stats) = per_pid.get(&proc_info.pid) else {
            continue;
        };

        // Require correlation across at least 2 of 3 independent rounds to eliminate random background noise
        let multi_io = stats.correlated_io_rounds >= 2
            && stats.burst_io_ops > stats.quiet_io_ops.saturating_mul(2).saturating_add(10);
        let multi_cpu = stats.correlated_cpu_rounds >= 2
            && stats.burst_cpu_ms > (stats.quiet_cpu_ms * 2.5 + 18.0);

        if !multi_io && !multi_cpu {
            continue;
        }

        let sig = verify_file_signature(&proc_info.path);
        if sig.is_microsoft() {
            continue;
        }

        let keylog_apis = analyze_pe_imports_quick(&proc_info.path);
        let has_keylog_apis = !keylog_apis.is_empty();

        if sig.is_valid() {
            // For validly signed third-party apps (e.g. Razer Synapse, Logitech, Discord, macro tools),
            // only surface if they react with synchronized disk writes on ALL 3 rounds AND import hook APIs.
            if !(has_keylog_apis && stats.correlated_io_rounds == ROUNDS) {
                continue;
            }
        } else {
            // Unsigned process reacting across >= 2/3 rounds with disk writes or keylogging APIs
            if !has_keylog_apis && !multi_io {
                continue;
            }
            has_unsigned_suspect = true;
        }

        let mut reasons = Vec::new();
        if multi_io {
            reasons.push(format!(
                "Repeated disk writes during {}/{} keystroke bursts ({} write ops / {} bytes vs {} quiet ops)",
                stats.correlated_io_rounds,
                ROUNDS,
                stats.burst_io_ops,
                stats.burst_io_bytes,
                stats.quiet_io_ops
            ));
        }
        if multi_cpu {
            reasons.push(format!(
                "Repeated CPU spikes during {}/{} bursts ({:.1} ms vs {:.1} ms quiet)",
                stats.correlated_cpu_rounds, ROUNDS, stats.burst_cpu_ms, stats.quiet_cpu_ms
            ));
        }
        if has_keylog_apis {
            reasons.push(format!("Imports {}", keylog_apis.join(", ")));
        }

        suspects.push(HookProbeSuspect {
            pid: proc_info.pid,
            name: proc_info.name.clone(),
            path: proc_info.path.clone(),
            cpu_delta_ms: stats.burst_cpu_ms,
            io_write_bytes_delta: stats.burst_io_bytes,
            io_write_ops_delta: stats.burst_io_ops,
            has_keylog_apis,
            reason: reasons.join(" · "),
        });
    }

    let (risk_level, verdict) = if has_unsigned_suspect {
        (
            RiskLevel::Critical,
            format!(
                "Detected {} unsigned process(es) reacting repeatedly across keystroke probe bursts.",
                suspects.len()
            ),
        )
    } else if !suspects.is_empty() {
        (
            RiskLevel::Medium,
            format!(
                "Detected {} signed background app(s) reacting consistently to keystrokes (could be a macro, gaming, or hotkey tool).",
                suspects.len()
            ),
        )
    } else if latency_anomaly {
        (
            RiskLevel::Medium,
            format!(
                "Elevated keyboard hook latency (p95: {:.0} µs, max: {:.0} µs). An external low-level hook (macro tool, overlay, or hook listener) may be active.",
                p95_latency_us, max_latency_us
            ),
        )
    } else {
        (
            RiskLevel::Safe,
            format!(
                "Keyboard input pipeline looks clean across {} rounds (avg {:.0} µs, p95 {:.0} µs). No unauthorized processes reacted to keystrokes.",
                ROUNDS, avg_latency_us, p95_latency_us
            ),
        )
    };

    HookProbeResult {
        timestamp: current_timestamp(),
        probe_events_sent: total_sent,
        probe_events_received: total_received,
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
