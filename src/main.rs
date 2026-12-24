#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod detector;
mod models;
mod ui;
mod win32;

use crate::actions::load_allowlist;
use crate::detector::engine::{run_full_scan, scan_single_file};
use crate::detector::hook_probe::run_active_hook_probe;
use crate::models::RiskLevel;
use crate::ui::app::SolusVeilApp;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // Optional CLI headless modes for automated testing & quick terminal scans
    if args.iter().any(|a| a == "--scan" || a == "--probe") {
        run_cli_mode(&args);
        return Ok(());
    }
    if let Some(pos) = args.iter().position(|a| a == "--scan-file") {
        if let Some(path) = args.get(pos + 1) {
            let (score, risk, evidence, _) = scan_single_file(path);
            println!("File: {}", path);
            println!("Score: {}/100 ({})", score, risk.label());
            for ev in evidence {
                println!("  [{} +{}] {}: {}", ev.category, ev.weight, ev.tag, ev.detail);
            }
            return Ok(());
        }
    }

    let icon_rgba = include_bytes!("../assets/icon_64.rgba").to_vec();
    let app_icon = egui::IconData {
        rgba: icon_rgba,
        width: 64,
        height: 64,
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SolusVeil — Input Privacy & Keylogger Inspector")
            .with_icon(std::sync::Arc::new(app_icon))
            .with_inner_size([1160.0, 760.0])
            .with_min_inner_size([880.0, 580.0]),
        ..Default::default()
    };

    eframe::run_native(
        "SolusVeil",
        options,
        Box::new(|cc| Ok(Box::new(SolusVeilApp::new(cc)))),
    )
}

fn run_cli_mode(args: &[String]) {
    let allowlist = load_allowlist();
    let deep = args.iter().any(|a| a == "--deep");
    let report = run_full_scan(deep, &allowlist, |_| {});

    println!("=== SolusVeil Scan Summary ({}) ===", report.timestamp);
    println!(
        "Duration: {} ms | Admin: {} | Processes: {} | Modules: {} | Drivers: {} | Input Devices: {} | Persistence: {}",
        report.duration_ms,
        report.is_admin,
        report.total_processes_scanned,
        report.total_modules_scanned,
        report.total_drivers_scanned,
        report.input_devices.len(),
        report.total_persistence_scanned
    );
    println!(
        "Threats (High/Critical): {} | Warnings (Medium): {} | Overall: {}",
        report.threat_count(),
        report.warning_count(),
        report.highest_risk().label()
    );

    for p in report.processes.iter().filter(|x| x.risk_level >= RiskLevel::Medium) {
        println!(
            "  [PROC {} {}] {} (PID {}) -> {}",
            p.risk_level.label(),
            p.risk_score,
            p.name,
            p.pid,
            p.summary
        );
    }
    for d in report.drivers.iter().filter(|x| x.risk_level >= RiskLevel::Medium || x.filter_class.is_some()) {
        println!(
            "  [DRV  {} {}] {} ({}) -> {}",
            d.risk_level.label(),
            d.risk_score,
            d.name,
            d.filter_class.as_deref().unwrap_or("Driver"),
            d.reason
        );
    }
    for e in report.persistence.iter().filter(|x| x.risk_level >= RiskLevel::Medium) {
        println!(
            "  [PERS {} {}] {} [{}] -> {}",
            e.risk_level.label(),
            e.risk_score,
            e.name,
            e.location,
            e.summary
        );
    }

    if args.iter().any(|a| a == "--probe") {
        let hp = run_active_hook_probe(&allowlist);
        println!(
            "=== Active Hook Probe [{}]: {} (median {:.0}us, avg {:.0}us, p95 {:.0}us, max {:.0}us, suspects {}) ===",
            hp.mode_label,
            hp.risk_level.label(),
            hp.median_latency_us,
            hp.avg_latency_us,
            hp.p95_latency_us,
            hp.max_latency_us,
            hp.suspects.len()
        );
        println!("  Verdict: {}", hp.verdict);
        for line in &hp.what_happened {
            println!("  - {}", line);
        }
    }
}
