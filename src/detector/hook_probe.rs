use crate::detector::pe_analyzer::analyze_pe_imports_quick;
use crate::models::{
    AllowlistConfig, HookProbeResult, HookProbeSuspect, ProbeMode, ProbeProgress,
    ProbeRoundSummary, RiskLevel,
};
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

/// Sustained P95 latency above 2,500 µs (2.5 ms) indicates noticeable hook-chain overhead.
pub const LATENCY_ANOMALY_THRESHOLD_US: f64 = 2500.0;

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

/// Runs the standard 3-round Active Hook Probe without progress callbacks (used by CLI/tests).
pub fn run_active_hook_probe(allowlist: &AllowlistConfig) -> HookProbeResult {
    run_active_hook_probe_with_progress(allowlist, ProbeMode::Standard, |_| {})
}

/// Runs the Active Hook Probe with configurable depth and live progress updates.
pub fn run_active_hook_probe_with_progress<F>(
    allowlist: &AllowlistConfig,
    mode: ProbeMode,
    mut on_progress: F,
) -> HookProbeResult
where
    F: FnMut(ProbeProgress),
{
    let started = Instant::now();
    let rounds = mode.rounds();
    let events_per_round = mode.events_per_round();

    on_progress(ProbeProgress {
        stage: "Preparing probe".to_string(),
        detail: "Enumerating running processes to watch for keystroke reactions...".to_string(),
        round: 0,
        total_rounds: rounds,
        fraction: 0.04,
    });

    let self_pid = std::process::id();
    let procs = enumerate_processes(false);
    let pids: Vec<u32> = procs
        .iter()
        .filter(|p| p.pid != self_pid)
        .map(|p| p.pid)
        .collect();

    let mut per_pid: HashMap<u32, RoundStats> = HashMap::with_capacity(pids.len());
    let mut all_latencies_us: Vec<f64> =
        Vec::with_capacity((rounds as u32 * events_per_round) as usize);
    let mut round_summaries: Vec<ProbeRoundSummary> = Vec::with_capacity(rounds);
    let mut total_received: u32 = 0;

    // Run interleaved Quiet -> Burst rounds so random background app timers (Chrome/Discord/etc.)
    // do not coincide with the probe and cause false positives, while a real hook/keylogger reacts
    // consistently across multiple bursts.
    for round_idx in 0..rounds {
        let round_num = round_idx + 1;
        let base_frac = 0.08 + 0.78 * (round_idx as f32 / rounds as f32);
        let half_step = 0.78 / (rounds as f32 * 2.0);

        // Phase A: Quiet baseline window (~180 ms)
        on_progress(ProbeProgress {
            stage: format!("Round {}/{} — Quiet baseline", round_num, rounds),
            detail: "Measuring normal background CPU and disk-write activity with no test keys..."
                .to_string(),
            round: round_num,
            total_rounds: rounds,
            fraction: base_frac,
        });
        let q0 = sample_all_process_activity(&pids);
        std::thread::sleep(Duration::from_millis(180));
        let q1 = sample_all_process_activity(&pids);

        // Phase B: Synthetic keystroke burst (~180 ms)
        on_progress(ProbeProgress {
            stage: format!("Round {}/{} — Sending harmless test keys", round_num, rounds),
            detail: format!(
                "Dispatching {} invisible VK_NONAME events through the Windows hook chain...",
                events_per_round
            ),
            round: round_num,
            total_rounds: rounds,
            fraction: base_frac + half_step,
        });

        let mut round_latencies: Vec<f64> = Vec::with_capacity(events_per_round as usize);
        let mut round_received: u32 = 0;

        let b0 = sample_all_process_activity(&pids);
        for _ in 0..events_per_round {
            let t0 = Instant::now();
            let sent = send_benign_key_pair();
            let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            if sent == 2 {
                total_received += 1;
                round_received += 1;
                all_latencies_us.push(elapsed_us);
                round_latencies.push(elapsed_us);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(45));
        let b1 = sample_all_process_activity(&pids);

        let (r_avg, _r_med, r_p95, r_max) = compute_latency_stats(&round_latencies);
        round_summaries.push(ProbeRoundSummary {
            round: round_num,
            events_sent: events_per_round,
            events_received: round_received,
            avg_latency_us: r_avg,
            p95_latency_us: r_p95,
            max_latency_us: r_max,
        });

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

    on_progress(ProbeProgress {
        stage: "Correlating process reactions".to_string(),
        detail: "Verifying digital signatures and PE imports for any processes that reacted..."
            .to_string(),
        round: rounds,
        total_rounds: rounds,
        fraction: 0.90,
    });

    let total_sent = rounds as u32 * events_per_round;
    let (avg_latency_us, median_latency_us, p95_latency_us, max_latency_us) =
        compute_latency_stats(&all_latencies_us);
    let jitter_us = (p95_latency_us - median_latency_us).max(0.0);

    // Anti-FP latency anomaly check: require sustained overhead (both P95 > 2500 us AND median > 900 us)
    // OR very high P95 (> 4000 us), so a single random Windows scheduler spike never causes a false alarm.
    let latency_anomaly = is_sustained_latency_anomaly(median_latency_us, p95_latency_us);

    // Require correlation across majority of rounds to eliminate random background noise
    let min_corr_rounds = match rounds {
        0..=2 => 2,
        3 => 2,
        _ => 3,
    };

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

        let multi_io = stats.correlated_io_rounds >= min_corr_rounds
            && stats.burst_io_ops > stats.quiet_io_ops.saturating_mul(2).saturating_add(10);
        let multi_cpu = stats.correlated_cpu_rounds >= min_corr_rounds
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
        let is_signed = sig.is_valid();

        if is_signed {
            // For validly signed third-party apps (e.g. Razer Synapse, Logitech, Discord, macro tools),
            // only surface if they react with synchronized disk writes on ALL rounds AND import hook APIs.
            if !(has_keylog_apis && stats.correlated_io_rounds == rounds) {
                continue;
            }
        } else {
            // Unsigned process reacting across >= min_corr_rounds with disk writes or keylogging APIs
            if !has_keylog_apis && !multi_io {
                continue;
            }
            has_unsigned_suspect = true;
        }

        let confidence = if !is_signed && has_keylog_apis && multi_io {
            "High"
        } else if !is_signed && (has_keylog_apis || stats.correlated_io_rounds == rounds) {
            "Medium"
        } else {
            "Low"
        };

        let mut reasons = Vec::new();
        if multi_io {
            reasons.push(format!(
                "Wrote to disk during {}/{} keystroke bursts ({} write ops / {} bytes vs {} ops while quiet)",
                stats.correlated_io_rounds,
                rounds,
                stats.burst_io_ops,
                stats.burst_io_bytes,
                stats.quiet_io_ops
            ));
        }
        if multi_cpu {
            reasons.push(format!(
                "Spiked CPU during {}/{} bursts ({:.1} ms vs {:.1} ms while quiet)",
                stats.correlated_cpu_rounds, rounds, stats.burst_cpu_ms, stats.quiet_cpu_ms
            ));
        }
        if has_keylog_apis {
            reasons.push(format!("Imports {}", keylog_apis.join(", ")));
        }

        suspects.push(HookProbeSuspect {
            pid: proc_info.pid,
            name: proc_info.name.clone(),
            path: proc_info.path.clone(),
            is_signed,
            signature_label: sig.short_label(),
            confidence: confidence.to_string(),
            quiet_cpu_ms: stats.quiet_cpu_ms,
            cpu_delta_ms: stats.burst_cpu_ms,
            quiet_io_ops: stats.quiet_io_ops,
            io_write_bytes_delta: stats.burst_io_bytes,
            io_write_ops_delta: stats.burst_io_ops,
            correlated_io_rounds: stats.correlated_io_rounds,
            correlated_cpu_rounds: stats.correlated_cpu_rounds,
            total_rounds: rounds,
            has_keylog_apis,
            keylog_apis,
            reason: reasons.join(" · "),
        });
    }

    // Sort unsigned suspects first, then by write ops delta descending
    suspects.sort_by(|a, b| {
        a.is_signed
            .cmp(&b.is_signed)
            .then_with(|| b.io_write_ops_delta.cmp(&a.io_write_ops_delta))
    });

    let (risk_level, health_grade, verdict, recommendations) = if has_unsigned_suspect {
        (
            RiskLevel::Critical,
            "Suspect Detected",
            format!(
                "Detected {} unsigned process(es) reacting repeatedly across keystroke probe bursts.",
                suspects.len()
            ),
            vec![
                "Inspect each flagged unsigned process immediately using 'Inspect' below.".to_string(),
                "If you do not recognize the app, end the process and quarantine its file.".to_string(),
                "Run a Deep Scan afterwards to check if it installed startup persistence or injected DLLs.".to_string(),
            ],
        )
    } else if !suspects.is_empty() {
        (
            RiskLevel::Medium,
            "Signed Listener",
            format!(
                "Detected {} signed background app(s) reacting consistently to keystrokes (often a macro, gaming peripheral, or hotkey utility).",
                suspects.len()
            ),
            vec![
                "Check if you recognize the signed app(s) below (e.g., keyboard software, game overlay, AutoHotkey, or clipboard manager).".to_string(),
                "If it is an app you installed and trust, click 'Trust' so future probes stay quiet.".to_string(),
                "If it looks unfamiliar, inspect its folder and outbound network connections.".to_string(),
            ],
        )
    } else if latency_anomaly {
        (
            RiskLevel::Medium,
            "Elevated Latency",
            format!(
                "Sustained keyboard hook latency detected (median: {:.0} µs, P95: {:.0} µs — threshold is {:.0} µs). An active low-level hook or heavy system load may be slowing input.",
                median_latency_us, p95_latency_us, LATENCY_ANOMALY_THRESHOLD_US
            ),
            vec![
                "Close gaming overlays, macro tools, remote-desktop apps, or screen recorders and re-run the probe to compare latency.".to_string(),
                "If latency stays elevated while idle, run a Deep Scan and inspect processes importing SetWindowsHookEx.".to_string(),
            ],
        )
    } else {
        let grade = if p95_latency_us < 1200.0 {
            "Excellent"
        } else {
            "Normal"
        };
        (
            RiskLevel::Safe,
            grade,
            format!(
                "Keyboard input pipeline looks clean across {} rounds (median {:.0} µs, P95 {:.0} µs). No unauthorized processes reacted to test keystrokes.",
                rounds, median_latency_us, p95_latency_us
            ),
            vec![
                "No action needed — Windows dispatched all test key events smoothly with no suspicious background reactions.".to_string(),
                "Re-run this probe anytime if you install new software or notice typing lag.".to_string(),
            ],
        )
    };

    let what_happened = vec![
        format!(
            "Monitored {} running processes across {} alternating quiet-vs-burst rounds.",
            pids.len(),
            rounds
        ),
        format!(
            "Sent {}/{} harmless invisible VK_NONAME (0xFC) key events — no text was typed and no hotkeys were triggered.",
            total_received, total_sent
        ),
        format!(
            "Dispatch timing: median {:.0} µs, avg {:.0} µs, P95 {:.0} µs, spread/jitter {:.0} µs (warning threshold: {:.0} µs).",
            median_latency_us, avg_latency_us, p95_latency_us, jitter_us, LATENCY_ANOMALY_THRESHOLD_US
        ),
        if suspects.is_empty() {
            "Compared every non-Microsoft process's disk writes and CPU during key bursts against its quiet baseline: none reacted suspiciously.".to_string()
        } else {
            format!(
                "Flagged {} process(es) whose disk-write or CPU activity repeatedly spiked in lockstep with the keystroke bursts.",
                suspects.len()
            )
        },
    ];

    on_progress(ProbeProgress {
        stage: "Probe complete".to_string(),
        detail: verdict.clone(),
        round: rounds,
        total_rounds: rounds,
        fraction: 1.0,
    });

    HookProbeResult {
        timestamp: current_timestamp(),
        mode_label: mode.short_label().to_string(),
        rounds,
        events_per_round,
        duration_ms: started.elapsed().as_millis() as u64,
        monitored_processes: pids.len(),
        probe_events_sent: total_sent,
        probe_events_received: total_received,
        avg_latency_us,
        median_latency_us,
        p95_latency_us,
        max_latency_us,
        jitter_us,
        health_grade: health_grade.to_string(),
        latency_anomaly,
        latency_samples_us: all_latencies_us,
        round_summaries,
        suspects,
        verdict,
        what_happened,
        recommendations,
        risk_level,
    }
}

pub fn is_sustained_latency_anomaly(median_us: f64, p95_us: f64) -> bool {
    (p95_us > LATENCY_ANOMALY_THRESHOLD_US && median_us > 900.0) || p95_us > 4000.0
}

pub fn compute_latency_stats(samples: &[f64]) -> (f64, f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let avg = sorted.iter().sum::<f64>() / sorted.len() as f64;
    let med = sorted[sorted.len() / 2];
    let idx = ((sorted.len() as f64 * 0.95) as usize).min(sorted.len() - 1);
    let p95 = sorted[idx];
    let max = *sorted.last().unwrap_or(&0.0);
    (avg, med, p95, max)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_stats_computes_avg_median_p95_max() {
        let samples = vec![100.0, 200.0, 300.0, 400.0, 500.0, 600.0, 700.0, 800.0, 900.0, 1000.0];
        let (avg, med, p95, max) = compute_latency_stats(&samples);
        assert!((avg - 550.0).abs() < 0.01);
        assert!((med - 600.0).abs() < 0.01);
        assert!((p95 - 1000.0).abs() < 0.01);
        assert!((max - 1000.0).abs() < 0.01);
    }

    #[test]
    fn single_scheduler_spike_does_not_trigger_false_latency_anomaly() {
        assert!(!is_sustained_latency_anomaly(450.0, 2800.0));
        assert!(is_sustained_latency_anomaly(1200.0, 2800.0));
        assert!(is_sustained_latency_anomaly(500.0, 4500.0));
    }

    #[test]
    fn probe_modes_have_expected_round_counts() {
        assert_eq!(ProbeMode::Quick.rounds(), 2);
        assert_eq!(ProbeMode::Standard.rounds(), 3);
        assert_eq!(ProbeMode::Thorough.rounds(), 5);
    }
}
