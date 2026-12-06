use crate::actions::{
    delete_quarantine, disable_persistence_entry, export_report_markdown, list_quarantine,
    load_allowlist, open_in_explorer, quarantine_file, restore_quarantine, save_allowlist,
};
use crate::detector::engine::run_full_scan;
use crate::detector::hook_probe::run_active_hook_probe;
use crate::detector::monitor::LiveMonitorHandle;
use crate::models::{
    AllowlistConfig, HookProbeResult, LiveAlert, ProcessFinding, QuarantineRecord, RiskLevel,
    ScanProgress, ScanReport,
};
use crate::ui::theme::{
    apply_theme, draw_check_icon, draw_keyguard_logo, draw_shield_mark, hairline_divider,
    help_tip, install_windows_fonts, list_frame, panel_frame, status_dot_label, Palette,
};
use crate::win32::process::terminate_process_by_pid;
use egui::{
    Align, Button, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense,
    Stroke, Vec2,
};
use parking_lot::RwLock;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Overview,
    Processes,
    Audit,
    LiveShield,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcessFilter {
    Attention,
    All,
    Trusted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuditSection {
    Drivers,
    Persistence,
    HookProbe,
    NetworkClipboard,
}

enum ScanMsg {
    Progress(ScanProgress),
    Done(ScanReport),
}

enum PendingConfirm {
    Terminate {
        pid: u32,
        name: String,
    },
    Quarantine {
        pid: u32,
        name: String,
        path: String,
        hash: String,
        reason: String,
    },
}

pub struct KeyGuardApp {
    dark_mode: bool,
    tab: NavTab,
    process_filter: ProcessFilter,
    audit_section: AuditSection,
    search_query: String,

    report: Option<ScanReport>,
    hook_probe: Option<HookProbeResult>,
    selected_pid: Option<u32>,

    scanning: bool,
    scan_progress: ScanProgress,
    scan_rx: Option<Receiver<ScanMsg>>,

    probing: bool,
    probe_rx: Option<Receiver<HookProbeResult>>,

    allowlist: Arc<RwLock<AllowlistConfig>>,
    quarantine_items: Vec<QuarantineRecord>,

    live_monitor: LiveMonitorHandle,
    live_rx: Receiver<LiveAlert>,
    live_alerts: Vec<LiveAlert>,

    pending_confirm: Option<PendingConfirm>,
    notice: Option<(String, bool)>,
}

impl KeyGuardApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_windows_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, true);

        let allowlist = Arc::new(RwLock::new(load_allowlist()));
        let quarantine_items = list_quarantine();

        let (live_tx, live_rx) = mpsc::channel();
        let live_monitor = LiveMonitorHandle::start(true, Arc::clone(&allowlist), live_tx);

        let mut app = Self {
            dark_mode: true,
            tab: NavTab::Overview,
            process_filter: ProcessFilter::Attention,
            audit_section: AuditSection::Drivers,
            search_query: String::new(),
            report: None,
            hook_probe: None,
            selected_pid: None,
            scanning: false,
            scan_progress: ScanProgress {
                stage: "Ready".to_string(),
                fraction: 0.0,
            },
            scan_rx: None,
            probing: false,
            probe_rx: None,
            allowlist,
            quarantine_items,
            live_monitor,
            live_rx,
            live_alerts: Vec::new(),
            pending_confirm: None,
            notice: None,
        };

        app.start_scan(false, cc.egui_ctx.clone());
        app
    }

    fn start_scan(&mut self, deep: bool, ctx: egui::Context) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        self.scan_progress = ScanProgress {
            stage: if deep {
                "Starting deep scan...".to_string()
            } else {
                "Checking running processes...".to_string()
            },
            fraction: 0.04,
        };
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        let al = self.allowlist.read().clone();

        std::thread::Builder::new()
            .name("keyguard-scan".to_string())
            .spawn(move || {
                let report = run_full_scan(deep, &al, |prog| {
                    let _ = tx.send(ScanMsg::Progress(prog));
                    ctx.request_repaint();
                });
                let _ = tx.send(ScanMsg::Done(report));
                ctx.request_repaint();
            })
            .ok();
    }

    fn start_hook_probe(&mut self, ctx: egui::Context) {
        if self.probing {
            return;
        }
        self.probing = true;
        let (tx, rx) = mpsc::channel();
        self.probe_rx = Some(rx);
        let al = self.allowlist.read().clone();

        std::thread::Builder::new()
            .name("keyguard-hook-probe".to_string())
            .spawn(move || {
                let res = run_active_hook_probe(&al);
                let _ = tx.send(res);
                ctx.request_repaint();
            })
            .ok();
    }

    fn poll_background_channels(&mut self) {
        if let Some(rx) = &self.scan_rx {
            let mut finished = false;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ScanMsg::Progress(p) => self.scan_progress = p,
                    ScanMsg::Done(mut rep) => {
                        rep.hook_probe = self.hook_probe.clone();
                        self.report = Some(rep);
                        self.scanning = false;
                        finished = true;
                    }
                }
            }
            if finished {
                self.scan_rx = None;
            }
        }

        if let Some(rx) = &self.probe_rx {
            if let Ok(res) = rx.try_recv() {
                if let Some(rep) = &mut self.report {
                    rep.hook_probe = Some(res.clone());
                }
                self.hook_probe = Some(res);
                self.probing = false;
                self.probe_rx = None;
            }
        }

        while let Ok(alert) = self.live_rx.try_recv() {
            self.live_alerts.insert(0, alert);
            if self.live_alerts.len() > 200 {
                self.live_alerts.truncate(200);
            }
        }
    }

    fn set_notice(&mut self, msg: impl Into<String>, is_error: bool) {
        self.notice = Some((msg.into(), is_error));
    }

    fn trust_process(&mut self, path: &str, hash: &str) {
        {
            let mut al = self.allowlist.write();
            if !hash.is_empty() {
                al.trusted_hashes.insert(hash.to_string());
            }
            if !path.is_empty() {
                al.trusted_paths.insert(path.to_ascii_lowercase());
            }
            let _ = save_allowlist(&al);
        }
        if let Some(rep) = &mut self.report {
            let al = self.allowlist.read();
            for p in &mut rep.processes {
                if al.is_trusted(&p.path, &p.blake3_hash) {
                    p.is_trusted_by_user = true;
                    p.risk_level = RiskLevel::Safe;
                    p.risk_score = 0;
                    p.summary = "Marked as trusted in your allowlist.".to_string();
                }
            }
            for e in &mut rep.persistence {
                if al.is_trusted(&e.target_path, "") {
                    e.is_trusted_by_user = true;
                    e.risk_level = RiskLevel::Safe;
                    e.risk_score = 0;
                    e.summary = "Trusted by user allowlist.".to_string();
                }
            }
        }
        self.set_notice("Added to your trusted allowlist.", false);
    }
}

impl eframe::App for KeyGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background_channels();
        if self.scanning || self.probing {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        } else if self.live_monitor.is_enabled() {
            ctx.request_repaint_after(std::time::Duration::from_millis(1500));
        }

        let p = apply_theme(ctx, self.dark_mode);

        // --- Quiet Native Left Sidebar ---
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(214.0)
            .frame(
                Frame::new()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.divider))
                    .inner_margin(Margin::symmetric(14, 18)),
            )
            .show(ctx, |ui| {
                // App Title
                let (status_col, status_text) = if self.scanning {
                    (p.accent, "Scanning...".to_string())
                } else if let Some(rep) = &self.report {
                    let t = rep.threat_count();
                    let w = rep.warning_count();
                    if t > 0 {
                        (p.critical, format!("{} threat{}", t, if t == 1 { "" } else { "s" }))
                    } else if w > 0 {
                        (p.medium, format!("{} to review", w))
                    } else {
                        (p.safe, "Protected".to_string())
                    }
                } else {
                    (p.safe, "Ready".to_string())
                };

                ui.horizontal(|ui| {
                    draw_keyguard_logo(ui, 34.0, status_col);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(RichText::new("KeyGuard").size(15.5).strong().color(p.text));
                        ui.label(RichText::new(status_text).size(11.5).color(status_col));
                    });
                });

                ui.add_space(22.0);

                // Navigation links — each badge shows only its own section's count (hidden when 0)
                let proc_cnt = self
                    .report
                    .as_ref()
                    .map(|r| r.process_attention_count())
                    .unwrap_or(0);
                let audit_cnt = self
                    .report
                    .as_ref()
                    .map(|r| r.audit_attention_count())
                    .unwrap_or(0);
                let live_cnt = self
                    .live_alerts
                    .iter()
                    .filter(|a| a.risk_level >= RiskLevel::Medium)
                    .count();

                sidebar_item(ui, &p, "Overview", self.tab == NavTab::Overview, 0, || {
                    self.tab = NavTab::Overview;
                });
                sidebar_item(
                    ui,
                    &p,
                    "Processes",
                    self.tab == NavTab::Processes,
                    proc_cnt,
                    || {
                        self.tab = NavTab::Processes;
                    },
                );
                sidebar_item(ui, &p, "System Audit", self.tab == NavTab::Audit, audit_cnt, || {
                    self.tab = NavTab::Audit;
                });
                sidebar_item(
                    ui,
                    &p,
                    "Live Shield",
                    self.tab == NavTab::LiveShield,
                    live_cnt,
                    || {
                        self.tab = NavTab::LiveShield;
                    },
                );

                // Bottom utility controls
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    let is_admin = self.report.as_ref().map(|r| r.is_admin).unwrap_or(false);
                    ui.label(
                        RichText::new(if is_admin {
                            "Administrator mode"
                        } else {
                            "Standard user mode"
                        })
                        .size(11.0)
                        .color(p.text_muted),
                    );

                    ui.add_space(6.0);

                    let theme_label = if self.dark_mode {
                        "Switch to Light"
                    } else {
                        "Switch to Dark"
                    };
                    if quiet_sidebar_button(ui, &p, theme_label).clicked() {
                        self.dark_mode = !self.dark_mode;
                    }

                    ui.add_space(4.0);

                    let live_on = self.live_monitor.is_enabled();
                    let resp = Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0_f32, p.divider))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                status_dot_label(
                                    ui,
                                    if live_on { p.safe } else { p.text_muted },
                                    if live_on { "Live Shield" } else { "Shield Paused" },
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    help_tip(
                                        ui,
                                        &p,
                                        "Watches in the background for newly launched suspicious processes, new startup entries, and keyboard driver changes.",
                                    );
                                    ui.label(
                                        RichText::new(if live_on { "On" } else { "Off" })
                                            .size(11.5)
                                            .color(p.text_muted),
                                    );
                                });
                            });
                        })
                        .response
                        .interact(Sense::click());
                    if resp.clicked() {
                        self.live_monitor.set_enabled(!live_on);
                    }
                });
            });

        // --- Quiet Bottom Notice Bar (only when needed) ---
        if let Some((msg, is_err)) = self.notice.clone() {
            egui::TopBottomPanel::bottom("notice_bar")
                .frame(
                    Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0_f32, p.divider))
                        .inner_margin(Margin::symmetric(20, 8)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let col = if is_err { p.critical } else { p.safe };
                        status_dot_label(ui, col, &msg);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button("Dismiss").clicked() {
                                self.notice = None;
                            }
                        });
                    });
                });
        }

        // --- Main Comfortable Workspace ---
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 24)))
            .show(ctx, |ui| match self.tab {
                NavTab::Overview => self.render_overview(ui, ctx, &p),
                NavTab::Processes => self.render_processes(ui, ctx, &p),
                NavTab::Audit => self.render_audit(ui, ctx, &p),
                NavTab::LiveShield => self.render_live_shield(ui, &p),
            });

        self.render_confirm_modal(ctx, &p);
    }
}

impl KeyGuardApp {
    fn render_overview(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut clicked_full = false;
        let mut clicked_quick = false;
        let mut clicked_probe = false;
        let mut open_pid: Option<u32> = None;
        let mut open_processes_tab = false;
        let mut open_audit_section: Option<AuditSection> = None;

        centered_page(ui, 940.0, |ui| {
            // 1. Calm Status Header Panel
            panel_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (col, soft, ok, title, subtitle) = if self.scanning {
                        (
                            p.accent,
                            p.accent_soft,
                            None,
                            "Scanning your system".to_string(),
                            self.scan_progress.stage.clone(),
                        )
                    } else if let Some(rep) = &self.report {
                        let t = rep.threat_count();
                        let w = rep.warning_count();
                        let meta = format!(
                            "Last checked {} · {:.1}s · {} processes, {} drivers, {} startup items",
                            rep.timestamp,
                            rep.duration_ms as f64 / 1000.0,
                            rep.total_processes_scanned,
                            rep.total_drivers_scanned,
                            rep.total_persistence_scanned
                        );
                        if t > 0 {
                            (
                                p.critical,
                                p.critical_soft,
                                Some(false),
                                format!(
                                    "{} threat{} detected",
                                    t,
                                    if t == 1 { "" } else { "s" }
                                ),
                                meta,
                            )
                        } else if w > 0 {
                            (
                                p.medium,
                                p.medium_soft,
                                Some(false),
                                format!(
                                    "{} item{} to review",
                                    w,
                                    if w == 1 { "" } else { "s" }
                                ),
                                meta,
                            )
                        } else {
                            (
                                p.safe,
                                p.safe_soft,
                                Some(true),
                                "Everything looks clean".to_string(),
                                meta,
                            )
                        }
                    } else {
                        (
                            p.text_muted,
                            p.surface_hover,
                            None,
                            "Ready to scan".to_string(),
                            "Run a scan to check running apps, hooks, memory, drivers, and startup items.".to_string(),
                        )
                    };

                    draw_shield_mark(ui, 48.0, col, soft, ok);
                    ui.add_space(10.0);

                    ui.vertical(|ui| {
                        ui.add_space(2.0);
                        ui.label(RichText::new(title).size(20.0).strong().color(p.text));
                        ui.label(RichText::new(subtitle).size(12.5).color(p.text_secondary));
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        help_tip(
                            ui,
                            p,
                            "Deep Scan checks all running processes, loaded DLLs, digital signatures, startup items, kernel drivers, AND private memory regions for hidden injected code.",
                        );
                        let primary = Button::new(
                            RichText::new(if self.scanning { "Scanning..." } else { "Deep Scan" })
                                .size(13.0)
                                .color(Color32::WHITE),
                        )
                        .fill(if self.scanning { p.text_muted } else { p.accent })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(100.0, 34.0));

                        if ui.add_enabled(!self.scanning, primary).clicked() {
                            clicked_full = true;
                        }

                        ui.add_space(4.0);
                        help_tip(
                            ui,
                            p,
                            "Quick Scan inspects running processes, scripts, DLLs, digital signatures, startup items, and kernel filters in a couple of seconds (skips private memory scan).",
                        );
                        let secondary = Button::new(
                            RichText::new("Quick Scan").size(12.5).color(p.text),
                        )
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0_f32, p.divider))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(88.0, 34.0));

                        if ui.add_enabled(!self.scanning, secondary).clicked() {
                            clicked_quick = true;
                        }
                    });
                });

                if self.scanning {
                    ui.add_space(14.0);
                    ui.add(
                        egui::ProgressBar::new(self.scan_progress.fraction)
                            .desired_height(5.0)
                            .fill(p.accent)
                            .corner_radius(CornerRadius::same(99)),
                    );
                }

                // Compact unified 4-stat summary strip inside the same calm panel
                if let Some(rep) = &self.report {
                    ui.add_space(16.0);
                    hairline_divider(ui, p);
                    ui.add_space(14.0);

                    let proc_issues = rep
                        .processes
                        .iter()
                        .filter(|x| !x.is_trusted_by_user && x.risk_level >= RiskLevel::Medium)
                        .count();
                    let drv_issues = rep
                        .drivers
                        .iter()
                        .filter(|d| d.risk_level >= RiskLevel::Medium)
                        .count();
                    let pers_issues = rep
                        .persistence
                        .iter()
                        .filter(|e| !e.is_trusted_by_user && e.risk_level >= RiskLevel::Medium)
                        .count();
                    let probe_label = self
                        .hook_probe
                        .as_ref()
                        .map(|h| format!("{} ({:.0} µs)", h.risk_level.label(), h.p95_latency_us))
                        .unwrap_or_else(|| "Not run".to_string());

                    ui.columns(4, |cols| {
                        compact_stat(
                            &mut cols[0],
                            p,
                            "Processes",
                            &rep.total_processes_scanned.to_string(),
                            if proc_issues == 0 {
                                "All clear".to_string()
                            } else {
                                format!("{} flagged", proc_issues)
                            },
                            if proc_issues == 0 { p.safe } else { p.critical },
                        );
                        compact_stat(
                            &mut cols[1],
                            p,
                            "Kernel & Filters",
                            &rep.total_drivers_scanned.to_string(),
                            if drv_issues == 0 {
                                "Filters verified".to_string()
                            } else {
                                format!("{} anomaly", drv_issues)
                            },
                            if drv_issues == 0 { p.safe } else { p.medium },
                        );
                        compact_stat(
                            &mut cols[2],
                            p,
                            "Startup & Tasks",
                            &rep.total_persistence_scanned.to_string(),
                            if pers_issues == 0 {
                                "No hijacks".to_string()
                            } else {
                                format!("{} suspicious", pers_issues)
                            },
                            if pers_issues == 0 { p.safe } else { p.critical },
                        );
                        cols[3].vertical(|ui| {
                            ui.label(RichText::new("Active Hook Probe").size(11.5).color(p.text_muted));
                            ui.add_space(2.0);
                            ui.label(RichText::new(probe_label).size(15.0).strong().color(p.text));
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(
                                        !self.probing,
                                        Button::new(
                                            RichText::new(if self.probing { "Probing..." } else { "Run probe →" })
                                                .size(11.5)
                                                .color(p.accent),
                                        )
                                        .fill(Color32::TRANSPARENT)
                                        .stroke(Stroke::NONE)
                                        .min_size(Vec2::ZERO),
                                    )
                                    .clicked()
                                {
                                    clicked_probe = true;
                                }
                                help_tip(
                                    ui,
                                    p,
                                    "Sends harmless invisible key events (VK_NONAME) across 3 short rounds to measure keyboard hook latency and check if any hidden app reacts to keystrokes. Never types into your apps.",
                                );
                            });
                        });
                    });

                    if !rep.is_admin {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new("Tip: Run KeyGuard as Administrator if you also want deep memory inspection on protected system services.")
                                .size(11.5)
                                .color(p.text_muted),
                        );
                    }
                }
            });

            ui.add_space(18.0);

            // 2. Actionable items (processes + startup entries + kernel drivers) OR calm checklist
            let attention_procs: Vec<ProcessFinding> = self
                .report
                .as_ref()
                .map(|r| {
                    r.processes
                        .iter()
                        .filter(|x| !x.is_trusted_by_user && x.risk_level >= RiskLevel::Medium)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();

            let attention_persistence: Vec<_> = self
                .report
                .as_ref()
                .map(|r| {
                    r.persistence
                        .iter()
                        .filter(|e| !e.is_trusted_by_user && e.risk_level >= RiskLevel::Medium)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();

            let attention_drivers: Vec<_> = self
                .report
                .as_ref()
                .map(|r| {
                    r.drivers
                        .iter()
                        .filter(|d| d.risk_level >= RiskLevel::Medium)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();

            let has_any_attention = !attention_procs.is_empty()
                || !attention_persistence.is_empty()
                || !attention_drivers.is_empty();

            if has_any_attention {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Needs attention").size(14.0).strong().color(p.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !attention_procs.is_empty()
                            && ui.link(RichText::new("View processes").size(12.0).color(p.accent)).clicked()
                        {
                            open_processes_tab = true;
                        }
                    });
                });
                ui.add_space(8.0);

                list_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let mut row_idx = 0usize;

                    for item in attention_procs.iter().take(8) {
                        if row_idx > 0 {
                            hairline_divider(ui, p);
                        }
                        row_idx += 1;
                        if process_row(ui, p, item, false) {
                            open_pid = Some(item.pid);
                        }
                    }

                    for entry in attention_persistence.iter().take(6) {
                        if row_idx > 0 {
                            hairline_divider(ui, p);
                        }
                        row_idx += 1;
                        let resp = Frame::new()
                            .inner_margin(Margin::symmetric(16, 11))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(&entry.name).size(13.5).strong().color(p.text));
                                            ui.label(RichText::new("Startup / Task").size(11.5).color(p.text_muted));
                                            ui.label(RichText::new(&entry.location).size(11.5).color(p.text_secondary));
                                        });
                                        ui.label(RichText::new(&entry.summary).size(12.0).color(p.text_secondary));
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(RichText::new("Review →").size(12.0).color(p.accent));
                                        ui.add_space(8.0);
                                        status_dot_label(ui, p.risk_color(entry.risk_level), entry.risk_level.label());
                                    });
                                });
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            open_audit_section = Some(AuditSection::Persistence);
                        }
                    }

                    for drv in attention_drivers.iter().take(6) {
                        if row_idx > 0 {
                            hairline_divider(ui, p);
                        }
                        row_idx += 1;
                        let resp = Frame::new()
                            .inner_margin(Margin::symmetric(16, 11))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(&drv.name).size(13.5).strong().color(p.text));
                                            ui.label(RichText::new("Kernel Driver").size(11.5).color(p.text_muted));
                                        });
                                        ui.label(RichText::new(&drv.reason).size(12.0).color(p.text_secondary));
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(RichText::new("Inspect →").size(12.0).color(p.accent));
                                        ui.add_space(8.0);
                                        status_dot_label(ui, p.risk_color(drv.risk_level), drv.risk_level.label());
                                    });
                                });
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            open_audit_section = Some(AuditSection::Drivers);
                        }
                    }
                });
            } else {
                ui.label(RichText::new("What KeyGuard checks").size(14.0).strong().color(p.text));
                ui.add_space(8.0);

                panel_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let checks = [
                        ("Keyboard hooks & raw input", "Inspects PE imports and delay-load tables for SetWindowsHookEx, GetAsyncKeyState, and Raw Input APIs."),
                        ("Hidden scripts & encoded commands", "Reads interpreter command lines (Python, PowerShell Base64, AHK, VBS) and scans target scripts."),
                        ("DLL injection & unbacked memory", "Checks loaded modules for unsigned foreign DLLs and scans private executable memory regions."),
                        ("Windows Authenticode & catalogs", "Cryptographically verifies embedded and Windows Catalog signatures to distinguish genuine OS services."),
                        ("Kernel keyboard filter drivers", "Audits Keyboard and HID Class UpperFilters (kbdclass) and loaded kernel .sys drivers."),
                        ("Startup persistence & active probe", "Checks Registry Run, AppInit_DLLs, Winlogon, Tasks, Services, clipboard locks, and live hook latency."),
                    ];

                    ui.columns(2, |cols| {
                        for (i, (head, desc)) in checks.iter().enumerate() {
                            let col = &mut cols[i % 2];
                            col.horizontal_top(|ui| {
                                ui.add_space(1.0);
                                draw_check_icon(ui, 14.0, p.safe);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(*head).size(13.0).strong().color(p.text));
                                    ui.label(RichText::new(*desc).size(12.0).color(p.text_secondary));
                                });
                            });
                            col.add_space(10.0);
                        }
                    });
                });
            }
        });

        if clicked_full {
            self.start_scan(true, ctx.clone());
        } else if clicked_quick {
            self.start_scan(false, ctx.clone());
        } else if clicked_probe {
            self.start_hook_probe(ctx.clone());
        }
        if let Some(pid) = open_pid {
            self.selected_pid = Some(pid);
            self.tab = NavTab::Processes;
            self.process_filter = ProcessFilter::Attention;
        } else if let Some(sec) = open_audit_section {
            self.tab = NavTab::Audit;
            self.audit_section = sec;
        } else if open_processes_tab {
            self.tab = NavTab::Processes;
        }
    }

    fn render_processes(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        // Clean header bar
        ui.horizontal(|ui| {
            ui.label(RichText::new("Processes").size(19.0).strong().color(p.text));
            ui.add_space(14.0);

            segment_tab(ui, p, "Attention", self.process_filter == ProcessFilter::Attention, || {
                self.process_filter = ProcessFilter::Attention;
            });
            segment_tab(ui, p, "All", self.process_filter == ProcessFilter::All, || {
                self.process_filter = ProcessFilter::All;
            });
            segment_tab(ui, p, "Trusted", self.process_filter == ProcessFilter::Trusted, || {
                self.process_filter = ProcessFilter::Trusted;
            });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                help_tip(
                    ui,
                    p,
                    "Exports a readable Markdown summary of this scan to %LOCALAPPDATA%\\KeyGuard\\reports and opens the folder.",
                );
                if let Some(rep) = self.report.clone() {
                    if ui.button("Export Report").clicked() {
                        match export_report_markdown(&rep) {
                            Ok(path) => {
                                self.set_notice(format!("Saved report to {}", path.display()), false);
                                let _ = open_in_explorer(&path.to_string_lossy());
                            }
                            Err(e) => self.set_notice(e, true),
                        }
                    }
                }
                help_tip(
                    ui,
                    p,
                    "Re-runs a full deep scan to refresh running processes, loaded DLLs, memory, and startup entries.",
                );
                if ui.add_enabled(!self.scanning, Button::new("Rescan")).clicked() {
                    self.start_scan(true, ctx.clone());
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.search_query)
                        .hint_text("Filter processes...")
                        .desired_width(210.0),
                );
            });
        });

        ui.add_space(14.0);

        let query = self.search_query.to_ascii_lowercase();
        let filtered: Vec<ProcessFinding> = self
            .report
            .as_ref()
            .map(|r| {
                r.processes
                    .iter()
                    .filter(|proc_item| {
                        let tab_ok = match self.process_filter {
                            ProcessFilter::Attention => {
                                !proc_item.is_trusted_by_user && proc_item.risk_level >= RiskLevel::Medium
                            }
                            ProcessFilter::All => true,
                            ProcessFilter::Trusted => proc_item.is_trusted_by_user,
                        };
                        if !tab_ok {
                            return false;
                        }
                        if query.is_empty() {
                            return true;
                        }
                        proc_item.name.to_ascii_lowercase().contains(&query)
                            || proc_item.path.to_ascii_lowercase().contains(&query)
                            || proc_item.summary.to_ascii_lowercase().contains(&query)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let selected = self
            .selected_pid
            .and_then(|pid| {
                self.report
                    .as_ref()
                    .and_then(|r| r.processes.iter().find(|x| x.pid == pid).cloned())
            });

        let avail = ui.available_width();
        let inspector_w = 400.0_f32.min(avail * 0.44);
        let list_w = if selected.is_some() {
            (avail - inspector_w - 16.0).max(300.0)
        } else {
            avail.min(980.0)
        };

        ui.horizontal_top(|ui| {
            // Left: Clean hairline-divided table
            ui.allocate_ui_with_layout(
                Vec2::new(list_w, ui.available_height()),
                Layout::top_down(Align::Min),
                |ui| {
                    if filtered.is_empty() {
                        panel_frame(p).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let msg = match self.process_filter {
                                ProcessFilter::Attention => {
                                    "No suspicious processes found. Switch to 'All' to inspect every running app."
                                }
                                ProcessFilter::Trusted => "No custom trusted apps in your allowlist yet.",
                                ProcessFilter::All => "No running processes match your filter.",
                            };
                            ui.label(RichText::new(msg).size(13.0).color(p.text_secondary));
                        });
                    } else {
                        list_frame(p).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ScrollArea::vertical().id_salt("proc_list").show(ui, |ui| {
                                for (idx, item) in filtered.iter().enumerate() {
                                    if idx > 0 {
                                        hairline_divider(ui, p);
                                    }
                                    let is_sel = self.selected_pid == Some(item.pid);
                                    if process_row(ui, p, item, is_sel) {
                                        self.selected_pid = Some(item.pid);
                                    }
                                }
                            });
                        });
                    }
                },
            );

            // Right: Calm slide-in detail inspector
            if let Some(item) = selected {
                ui.add_space(16.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(inspector_w, ui.available_height()),
                    Layout::top_down(Align::Min),
                    |ui| {
                        self.render_inspector(ui, p, &item);
                    },
                );
            }
        });
    }

    fn render_inspector(&mut self, ui: &mut egui::Ui, p: &Palette, item: &ProcessFinding) {
        let col = p.risk_color(item.risk_level);
        panel_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().id_salt("proc_inspector").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&item.name).size(17.0).strong().color(p.text));
                        ui.horizontal(|ui| {
                            status_dot_label(
                                ui,
                                col,
                                &format!("{} ({}/100)", item.risk_level.label(), item.risk_score),
                            );
                            ui.label(
                                RichText::new(format!("· PID {}", item.pid))
                                    .size(12.0)
                                    .color(p.text_muted),
                            );
                        });
                    });
                    ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                        if ui.small_button("Close").clicked() {
                            self.selected_pid = None;
                        }
                    });
                });

                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!(
                        "{} · {}",
                        item.signature.short_label(),
                        if item.has_visible_window {
                            "Desktop window"
                        } else {
                            "Background process"
                        }
                    ))
                    .size(12.0)
                    .color(p.text_secondary),
                );

                ui.add_space(12.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(
                            Button::new(RichText::new("End Process").color(Color32::WHITE))
                                .fill(p.critical)
                                .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        self.pending_confirm = Some(PendingConfirm::Terminate {
                            pid: item.pid,
                            name: item.name.clone(),
                        });
                    }
                    if !item.path.is_empty() && ui.button("Quarantine").clicked() {
                        self.pending_confirm = Some(PendingConfirm::Quarantine {
                            pid: item.pid,
                            name: item.name.clone(),
                            path: item.path.clone(),
                            hash: item.blake3_hash.clone(),
                            reason: item.summary.clone(),
                        });
                    }
                    if !item.path.is_empty() {
                        help_tip(
                            ui,
                            p,
                            "Stops the process and moves its file into KeyGuard's locked Quarantine Vault so it cannot run. You can restore it anytime from Live Shield.",
                        );
                    }
                    if !item.is_trusted_by_user && ui.button("Trust").clicked() {
                        self.trust_process(&item.path, &item.blake3_hash);
                    }
                    if !item.is_trusted_by_user {
                        help_tip(
                            ui,
                            p,
                            "Marks this app as safe in your local allowlist so KeyGuard won't flag it in future scans or probes.",
                        );
                    }
                    if !item.path.is_empty() && ui.button("Open Folder").clicked() {
                        if let Err(e) = open_in_explorer(&item.path) {
                            self.set_notice(e, true);
                        }
                    }
                });

                ui.add_space(14.0);
                hairline_divider(ui, p);
                ui.add_space(12.0);

                ui.label(RichText::new("Findings").size(13.0).strong().color(p.text));
                ui.add_space(6.0);
                if item.evidence.is_empty() {
                    ui.label(
                        RichText::new("No keylogging indicators detected for this process.")
                            .size(12.5)
                            .color(p.safe),
                    );
                } else {
                    for ev in &item.evidence {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&ev.tag).size(12.5).strong().color(p.text));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("+{}", ev.weight))
                                        .size(11.5)
                                        .color(col),
                                );
                            });
                        });
                        ui.label(RichText::new(&ev.detail).size(12.0).color(p.text_secondary));
                        ui.add_space(8.0);
                    }
                }

                ui.add_space(6.0);
                hairline_divider(ui, p);
                ui.add_space(12.0);

                ui.label(RichText::new("Details").size(13.0).strong().color(p.text));
                ui.add_space(6.0);
                detail_line(
                    ui,
                    p,
                    "Path",
                    if item.path.is_empty() {
                        "Protected / inaccessible"
                    } else {
                        &item.path
                    },
                );
                if !item.command_line.is_empty() {
                    detail_line(ui, p, "Command", &item.command_line);
                }
                if !item.blake3_hash.is_empty() {
                    detail_line(ui, p, "BLAKE3", &item.blake3_hash);
                }
                detail_line(
                    ui,
                    p,
                    "Memory",
                    &format!(
                        "{} modules · {} unbacked RWX · entropy {:.2}",
                        item.total_modules,
                        item.unbacked_rwx_regions,
                        item.pe_summary.max_section_entropy
                    ),
                );

                if !item.suspicious_modules.is_empty() {
                    ui.add_space(10.0);
                    hairline_divider(ui, p);
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("Suspicious Loaded DLLs")
                            .size(13.0)
                            .strong()
                            .color(p.critical),
                    );
                    ui.add_space(4.0);
                    for m in &item.suspicious_modules {
                        ui.label(RichText::new(&m.name).strong().size(12.5).color(p.text));
                        ui.label(RichText::new(&m.path).monospace().size(11.0).color(p.text_muted));
                        if let Some(r) = &m.suspicious_reason {
                            ui.label(RichText::new(r).size(11.5).color(p.critical));
                        }
                        ui.add_space(6.0);
                    }
                }

                let ext: Vec<_> = item.connections.iter().filter(|c| c.is_external).collect();
                if !ext.is_empty() {
                    ui.add_space(10.0);
                    hairline_divider(ui, p);
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(format!("Outbound Connections ({})", ext.len()))
                            .size(13.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.add_space(4.0);
                    for c in ext.iter().take(10) {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{} {}", c.protocol, c.remote_addr))
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_secondary),
                            );
                            if let Some(lbl) = &c.suspicious_port_label {
                                ui.label(RichText::new(lbl).size(11.0).color(p.critical));
                            }
                        });
                    }
                }
            });
        });
    }

    fn render_audit(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut trigger_probe = false;
        let mut rescan_after_disable = false;
        let mut pending_notice: Option<(String, bool)> = None;
        let mut trust_target_path: Option<String> = None;

        centered_page(ui, 940.0, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("System Audit").size(19.0).strong().color(p.text));
                ui.add_space(14.0);
                segment_tab(ui, p, "Kernel Drivers", self.audit_section == AuditSection::Drivers, || {
                    self.audit_section = AuditSection::Drivers;
                });
                segment_tab(ui, p, "Startup & Tasks", self.audit_section == AuditSection::Persistence, || {
                    self.audit_section = AuditSection::Persistence;
                });
                segment_tab(ui, p, "Hook Probe", self.audit_section == AuditSection::HookProbe, || {
                    self.audit_section = AuditSection::HookProbe;
                });
                segment_tab(ui, p, "Network & Clipboard", self.audit_section == AuditSection::NetworkClipboard, || {
                    self.audit_section = AuditSection::NetworkClipboard;
                });
            });

            ui.add_space(14.0);

            match self.audit_section {
                AuditSection::Drivers => {
                    let drivers = self.report.as_ref().map(|r| r.drivers.clone()).unwrap_or_default();
                    list_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if drivers.is_empty() {
                            Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                                ui.label(
                                    RichText::new("All keyboard filters and kernel drivers are verified Microsoft binaries.")
                                        .color(p.safe),
                                );
                            });
                        } else {
                            for (idx, d) in drivers.iter().enumerate() {
                                if idx > 0 {
                                    hairline_divider(ui, p);
                                }
                                Frame::new().inner_margin(Margin::symmetric(16, 11)).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        status_dot_label(ui, p.risk_color(d.risk_level), d.risk_level.label());
                                        ui.add_space(6.0);
                                        ui.label(RichText::new(&d.name).strong().color(p.text));
                                        if let Some(fc) = &d.filter_class {
                                            ui.label(RichText::new(fc).size(11.5).color(p.text_muted));
                                        }
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(
                                                RichText::new(d.signature.short_label())
                                                    .size(11.5)
                                                    .color(p.text_secondary),
                                            );
                                        });
                                    });
                                    ui.label(RichText::new(&d.reason).size(12.0).color(p.text_secondary));
                                    ui.label(RichText::new(&d.path).monospace().size(11.0).color(p.text_muted));
                                });
                            }
                        }
                    });
                }

                AuditSection::Persistence => {
                    let entries = self.report.as_ref().map(|r| r.persistence.clone()).unwrap_or_default();
                    list_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if entries.is_empty() {
                            Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                                ui.label(RichText::new("No persistence entries found.").color(p.text_secondary));
                            });
                        } else {
                            for (idx, entry) in entries.iter().enumerate() {
                                if idx > 0 {
                                    hairline_divider(ui, p);
                                }
                                Frame::new().inner_margin(Margin::symmetric(16, 11)).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        status_dot_label(ui, p.risk_color(entry.risk_level), entry.risk_level.label());
                                        ui.add_space(6.0);
                                        ui.label(RichText::new(&entry.name).strong().color(p.text));
                                        ui.label(RichText::new(&entry.location).size(11.5).color(p.text_muted));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if !entry.is_trusted_by_user && entry.risk_level >= RiskLevel::Medium {
                                                if ui.small_button("Disable").clicked() {
                                                    match disable_persistence_entry(entry) {
                                                        Ok(msg) => {
                                                            pending_notice = Some((msg, false));
                                                            rescan_after_disable = true;
                                                        }
                                                        Err(e) => pending_notice = Some((e, true)),
                                                    }
                                                }
                                                if !entry.target_path.is_empty() && ui.small_button("Trust").clicked() {
                                                    trust_target_path = Some(entry.target_path.clone());
                                                }
                                            }
                                            if !entry.target_path.is_empty() && ui.small_button("Locate").clicked() {
                                                let _ = open_in_explorer(&entry.target_path);
                                            }
                                        });
                                    });
                                    ui.label(RichText::new(&entry.summary).size(12.0).color(p.text_secondary));
                                    ui.label(RichText::new(&entry.raw_value).monospace().size(11.0).color(p.text_muted));
                                });
                            }
                        }
                    });
                }

                AuditSection::HookProbe => {
                    panel_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new("Active Behavioral Hook Probe").size(15.0).strong().color(p.text));
                                ui.label(
                                    RichText::new("Sends harmless unassigned virtual key events (VK_NONAME) to measure hook chain latency and spot processes reacting synchronously to keystrokes.")
                                        .size(12.0)
                                        .color(p.text_secondary),
                                );
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                help_tip(
                                    ui,
                                    p,
                                    "Runs 3 short alternating quiet/burst rounds using harmless invisible key events (VK_NONAME). Measures hook latency and checks if any hidden process repeatedly writes to disk or spikes CPU in sync with keystrokes.",
                                );
                                let btn = Button::new(
                                    RichText::new(if self.probing { "Running..." } else { "Run Probe" })
                                        .color(Color32::WHITE),
                                )
                                .fill(p.accent)
                                .stroke(Stroke::NONE);
                                if ui.add_enabled(!self.probing, btn).clicked() {
                                    trigger_probe = true;
                                }
                            });
                        });

                        ui.add_space(14.0);
                        hairline_divider(ui, p);
                        ui.add_space(14.0);

                        if let Some(hp) = &self.hook_probe {
                            status_dot_label(ui, p.risk_color(hp.risk_level), &hp.verdict);
                            ui.add_space(12.0);
                            ui.columns(4, |cols| {
                                compact_stat(&mut cols[0], p, "Events", &format!("{}/{}", hp.probe_events_received, hp.probe_events_sent), "VK_NONAME".into(), p.text_secondary);
                                compact_stat(&mut cols[1], p, "Avg Latency", &format!("{:.0} µs", hp.avg_latency_us), "Dispatch".into(), p.text_secondary);
                                compact_stat(&mut cols[2], p, "P95 Latency", &format!("{:.0} µs", hp.p95_latency_us), if hp.latency_anomaly { "Elevated".into() } else { "Normal".into() }, if hp.latency_anomaly { p.medium } else { p.safe });
                                compact_stat(&mut cols[3], p, "Suspects", &hp.suspects.len().to_string(), hp.timestamp.clone(), if hp.suspects.is_empty() { p.safe } else { p.critical });
                            });

                            if !hp.suspects.is_empty() {
                                ui.add_space(12.0);
                                hairline_divider(ui, p);
                                ui.add_space(10.0);
                                for s in &hp.suspects {
                                    ui.label(RichText::new(format!("{} (PID {})", s.name, s.pid)).strong().color(p.critical));
                                    ui.label(RichText::new(&s.reason).size(12.0).color(p.text_secondary));
                                    ui.label(RichText::new(&s.path).monospace().size(11.0).color(p.text_muted));
                                    ui.add_space(6.0);
                                }
                            }
                        } else {
                            ui.label(
                                RichText::new("No probe run yet. Takes under 1 second and never types text into any app.")
                                    .size(12.5)
                                    .color(p.text_muted),
                            );
                        }
                    });
                }

                AuditSection::NetworkClipboard => {
                    if let Some(rep) = &self.report {
                        panel_frame(p).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(RichText::new("Clipboard").size(14.5).strong().color(p.text));
                            ui.add_space(4.0);
                            status_dot_label(
                                ui,
                                if rep.clipboard.suspicious { p.high } else { p.safe },
                                &rep.clipboard.note,
                            );
                        });

                        ui.add_space(14.0);
                        ui.label(RichText::new("Outbound Connections (Non-Microsoft Processes)").size(14.0).strong().color(p.text));
                        ui.add_space(8.0);

                        let net_procs: Vec<_> = rep
                            .processes
                            .iter()
                            .filter(|x| {
                                x.connections.iter().any(|c| c.is_external)
                                    && !(x.signature.is_microsoft() && x.risk_score == 0)
                            })
                            .collect();

                        list_frame(p).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            if net_procs.is_empty() {
                                Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                                    ui.label(RichText::new("No non-Microsoft processes with active outbound connections.").color(p.text_secondary));
                                });
                            } else {
                                for (idx, proc_item) in net_procs.iter().enumerate() {
                                    if idx > 0 {
                                        hairline_divider(ui, p);
                                    }
                                    let ext: Vec<_> = proc_item.connections.iter().filter(|c| c.is_external).collect();
                                    Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            status_dot_label(ui, p.risk_color(proc_item.risk_level), proc_item.risk_level.label());
                                            ui.add_space(6.0);
                                            ui.label(RichText::new(&proc_item.name).strong().color(p.text));
                                            ui.label(RichText::new(format!("PID {} · {} outbound", proc_item.pid, ext.len())).size(11.5).color(p.text_muted));
                                        });
                                        for c in ext.iter().take(4) {
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new(format!("{} -> {}", c.protocol, c.remote_addr)).monospace().size(11.5).color(p.text_secondary));
                                                if let Some(lbl) = &c.suspicious_port_label {
                                                    ui.label(RichText::new(lbl).size(11.5).color(p.critical));
                                                }
                                            });
                                        }
                                    });
                                }
                            }
                        });
                    }
                }
            }
        });

        if trigger_probe {
            self.start_hook_probe(ctx.clone());
        }
        if let Some(tp) = trust_target_path {
            self.trust_process(&tp, "");
        }
        if let Some((m, err)) = pending_notice {
            self.set_notice(m, err);
        }
        if rescan_after_disable {
            self.start_scan(false, ctx.clone());
        }
    }

    fn render_live_shield(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut clear_feed = false;
        let mut remove_trusted: Option<String> = None;
        let mut restore_rec: Option<QuarantineRecord> = None;
        let mut delete_rec: Option<QuarantineRecord> = None;

        centered_page(ui, 940.0, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Live Shield").size(19.0).strong().color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Clear Activity").clicked() {
                        clear_feed = true;
                    }
                });
            });
            ui.label(
                RichText::new("Watches newly launched processes, startup changes, and keyboard filter drivers in the background.")
                    .size(12.5)
                    .color(p.text_secondary),
            );
            ui.add_space(12.0);

            list_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                if self.live_alerts.is_empty() {
                    Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                        ui.label(RichText::new("No live events recorded yet.").color(p.text_muted));
                    });
                } else {
                    for (idx, alert) in self.live_alerts.iter().take(40).enumerate() {
                        if idx > 0 {
                            hairline_divider(ui, p);
                        }
                        Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                status_dot_label(ui, p.risk_color(alert.risk_level), &alert.title);
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(RichText::new(&alert.timestamp).size(11.0).color(p.text_muted));
                                });
                            });
                            ui.label(RichText::new(&alert.detail).size(12.0).color(p.text_secondary));
                        });
                    }
                }
            });

            ui.add_space(18.0);
            ui.label(RichText::new("Quarantine Vault").size(14.5).strong().color(p.text));
            ui.add_space(8.0);

            list_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                if self.quarantine_items.is_empty() {
                    Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                        ui.label(RichText::new("Quarantine vault is empty.").size(12.5).color(p.text_muted));
                    });
                } else {
                    for (idx, rec) in self.quarantine_items.iter().enumerate() {
                        if idx > 0 {
                            hairline_divider(ui, p);
                        }
                        Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&rec.original_path).monospace().size(11.5).color(p.text));
                                    ui.label(
                                        RichText::new(format!("{} · {}", rec.quarantined_at, rec.reason))
                                            .size(11.5)
                                            .color(p.text_secondary),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Delete").clicked() {
                                        delete_rec = Some(rec.clone());
                                    }
                                    if ui.small_button("Restore").clicked() {
                                        restore_rec = Some(rec.clone());
                                    }
                                });
                            });
                        });
                    }
                }
            });

            ui.add_space(18.0);
            ui.label(RichText::new("Trusted Allowlist").size(14.5).strong().color(p.text));
            ui.add_space(8.0);

            let paths: Vec<String> = self.allowlist.read().trusted_paths.iter().cloned().collect();
            list_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                if paths.is_empty() {
                    Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                        ui.label(RichText::new("No custom trusted paths configured.").size(12.5).color(p.text_muted));
                    });
                } else {
                    for (idx, tp) in paths.iter().enumerate() {
                        if idx > 0 {
                            hairline_divider(ui, p);
                        }
                        Frame::new().inner_margin(Margin::symmetric(16, 9)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(tp).monospace().size(11.5).color(p.text_secondary));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Remove").clicked() {
                                        remove_trusted = Some(tp.clone());
                                    }
                                });
                            });
                        });
                    }
                }
            });
        });

        if clear_feed {
            self.live_alerts.clear();
        }
        if let Some(tp) = remove_trusted {
            let mut al = self.allowlist.write();
            al.trusted_paths.remove(&tp);
            let _ = save_allowlist(&al);
        }
        if let Some(rec) = restore_rec {
            match restore_quarantine(&rec) {
                Ok(()) => {
                    self.quarantine_items = list_quarantine();
                    self.set_notice("Restored file to original path.", false);
                }
                Err(e) => self.set_notice(e, true),
            }
        }
        if let Some(rec) = delete_rec {
            match delete_quarantine(&rec) {
                Ok(()) => {
                    self.quarantine_items = list_quarantine();
                    self.set_notice("Permanently deleted quarantined file.", false);
                }
                Err(e) => self.set_notice(e, true),
            }
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context, p: &Palette) {
        let Some(confirm) = self.pending_confirm.take() else {
            return;
        };

        let mut keep_open = true;
        let mut execute = false;

        let (title, body, cta) = match &confirm {
            PendingConfirm::Terminate { pid, name } => (
                "End process?",
                format!(
                    "Terminate '{}' (PID {})? Any unsaved work in this process will be lost.",
                    name, pid
                ),
                "End Process",
            ),
            PendingConfirm::Quarantine { name, path, .. } => (
                "Quarantine file?",
                format!(
                    "KeyGuard will terminate '{}' and move '{}' into the locked Quarantine Vault so it cannot run. You can restore it later from Live Shield.",
                    name, path
                ),
                "Quarantine",
            ),
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .max_width(400.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(body).size(13.0).color(p.text_secondary));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                Button::new(RichText::new(cta).color(Color32::WHITE))
                                    .fill(p.critical)
                                    .stroke(Stroke::NONE),
                            )
                            .clicked()
                        {
                            execute = true;
                            keep_open = false;
                        }
                        if ui.button("Cancel").clicked() {
                            keep_open = false;
                        }
                    });
                });
            });

        if execute {
            match confirm {
                PendingConfirm::Terminate { pid, name } => match terminate_process_by_pid(pid) {
                    Ok(()) => {
                        self.set_notice(format!("Ended '{}' (PID {}).", name, pid), false);
                        self.start_scan(false, ctx.clone());
                    }
                    Err(e) => self.set_notice(e, true),
                },
                PendingConfirm::Quarantine {
                    pid,
                    path,
                    hash,
                    reason,
                    ..
                } => match quarantine_file(&path, Some(pid), &hash, &reason) {
                    Ok(_) => {
                        self.quarantine_items = list_quarantine();
                        self.set_notice(format!("Quarantined '{}'.", path), false);
                        self.start_scan(false, ctx.clone());
                    }
                    Err(e) => self.set_notice(e, true),
                },
            }
        } else if keep_open {
            self.pending_confirm = Some(confirm);
        }
    }
}

fn sidebar_item(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    active: bool,
    count: usize,
    on_click: impl FnOnce(),
) {
    let bg = if active { p.surface_hover } else { Color32::TRANSPARENT };
    let text_col = if active { p.text } else { p.text_secondary };

    let resp = Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(label)
                        .size(13.5)
                        .color(text_col),
                );
                if count > 0 {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(count.to_string()).size(12.0).color(p.critical));
                    });
                }
            });
        })
        .response
        .interact(Sense::click());

    if resp.hovered() && !active {
        ui.painter().rect_filled(resp.rect, CornerRadius::same(7), p.surface_hover.linear_multiply(0.55));
    }
    if resp.clicked() {
        on_click();
    }
}

fn quiet_sidebar_button(ui: &mut egui::Ui, p: &Palette, label: &str) -> egui::Response {
    ui.add(
        Button::new(RichText::new(label).size(12.0).color(p.text_secondary))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::new(1.0_f32, p.divider))
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(ui.available_width(), 30.0)),
    )
}

fn segment_tab(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    active: bool,
    on_click: impl FnOnce(),
) {
    let fill = if active { p.surface_hover } else { Color32::TRANSPARENT };
    let text_col = if active { p.text } else { p.text_secondary };
    if ui
        .add(
            Button::new(RichText::new(label).size(12.5).color(text_col))
                .fill(fill)
                .stroke(if active {
                    Stroke::new(1.0_f32, p.divider)
                } else {
                    Stroke::NONE
                })
                .corner_radius(CornerRadius::same(6)),
        )
        .clicked()
    {
        on_click();
    }
}

fn compact_stat(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    value: &str,
    sub: String,
    sub_col: Color32,
) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).size(11.5).color(p.text_muted));
        ui.add_space(2.0);
        ui.label(RichText::new(value).size(19.0).strong().color(p.text));
        ui.label(RichText::new(sub).size(11.5).color(sub_col));
    });
}

fn process_row(ui: &mut egui::Ui, p: &Palette, item: &ProcessFinding, selected: bool) -> bool {
    let bg = if selected { p.surface_hover } else { Color32::TRANSPARENT };
    let col = p.risk_color(item.risk_level);

    let resp = Frame::new()
        .fill(bg)
        .inner_margin(Margin::symmetric(16, 11))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&item.name).size(13.5).strong().color(p.text));
                        ui.label(
                            RichText::new(format!("PID {}", item.pid))
                                .size(11.5)
                                .color(p.text_muted),
                        );
                        ui.label(
                            RichText::new(item.signature.short_label())
                                .size(11.5)
                                .color(p.text_secondary),
                        );
                    });
                    ui.label(
                        RichText::new(if item.evidence.is_empty() {
                            if item.path.is_empty() {
                                "Protected system process".to_string()
                            } else {
                                item.path.clone()
                            }
                        } else {
                            item.summary.clone()
                        })
                        .size(12.0)
                        .color(p.text_secondary),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if item.risk_score > 0 {
                        ui.label(RichText::new(format!("{}", item.risk_score)).size(12.0).color(p.text_muted));
                        ui.add_space(6.0);
                    }
                    status_dot_label(ui, col, item.risk_level.label());
                });
            });
        })
        .response
        .interact(Sense::click());

    resp.clicked()
}

fn detail_line(ui: &mut egui::Ui, p: &Palette, label: &str, value: &str) {
    ui.label(RichText::new(label).size(11.0).color(p.text_muted));
    ui.label(RichText::new(value).monospace().size(11.5).color(p.text_secondary));
    ui.add_space(6.0);
}

fn centered_page(ui: &mut egui::Ui, max_w: f32, content: impl FnOnce(&mut egui::Ui)) {
    let avail = ui.available_width();
    let target_w = avail.min(max_w);
    let side_pad = ((avail - target_w) * 0.5).max(0.0);

    ScrollArea::vertical().show(ui, |ui| {
        ui.horizontal(|ui| {
            if side_pad > 0.0 {
                ui.add_space(side_pad);
            }
            ui.allocate_ui_with_layout(
                Vec2::new(target_w, ui.available_height()),
                Layout::top_down(Align::Min),
                content,
            );
        });
    });
}
