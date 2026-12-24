use crate::actions::{
    append_scan_history, build_diagnostic_summary, clear_scan_history, compute_sha256_file,
    delete_quarantine, disable_persistence_entry, export_report_json, export_report_markdown,
    list_quarantine, load_allowlist, load_scan_history, load_settings, open_data_dir,
    open_in_explorer, pick_file_dialog, pick_folder_dialog, quarantine_file, restore_quarantine,
    save_allowlist, save_settings,
};
use crate::detector::engine::{run_full_scan, scan_path_recursive};
use crate::detector::hook_probe::run_active_hook_probe_with_progress;
use crate::detector::monitor::LiveMonitorHandle;
use crate::models::{
    AllowlistConfig, AppSettings, FileScanItem, FileScanProgress, HookProbeResult, LiveAlert,
    ProbeMode, ProbeProgress, ProcessFinding, QuarantineRecord, RiskLevel, ScanHistoryEntry,
    ScanProgress, ScanReport,
};
use crate::ui::probe_view::{render_hook_probe_view, ProbeAction};
use crate::ui::scanner_view::{render_file_scanner_view, FileFilter, FileScannerAction};
use crate::ui::theme::{
    apply_theme, draw_check_icon, draw_nav_icon, draw_score_ring, draw_solusveil_logo,
    hairline_divider, help_tip, inset_card_frame, install_windows_fonts, list_frame, panel_frame,
    pill_chip, risk_score_bar, split_header_row, status_dot_label, wrapped_mono, NavIcon, Palette,
};
use crate::win32::process::{clear_clipboard, terminate_process_by_pid};
use crate::win32::{open_url, relaunch_as_admin};
use egui::{
    Align, Button, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense,
    Stroke, Vec2,
};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Overview,
    Processes,
    HookProbe,
    FileScanner,
    Audit,
    LiveShield,
    Settings,
}

impl NavTab {
    fn title(self) -> &'static str {
        match self {
            NavTab::Overview => "Overview",
            NavTab::Processes => "Processes",
            NavTab::HookProbe => "Active Hook Probe",
            NavTab::FileScanner => "File & Folder Scanner",
            NavTab::Audit => "System Audit",
            NavTab::LiveShield => "Live Shield & Vault",
            NavTab::Settings => "Settings",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcessFilter {
    Attention,
    All,
    Trusted,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcessTraitFilter {
    Any,
    KeylogApis,
    Unsigned,
    WithNetwork,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcessSort {
    Risk,
    Name,
    Pid,
    Modules,
    Network,
}

impl ProcessSort {
    fn label(self) -> &'static str {
        match self {
            ProcessSort::Risk => "Risk Score",
            ProcessSort::Name => "Name",
            ProcessSort::Pid => "PID",
            ProcessSort::Modules => "Loaded DLLs",
            ProcessSort::Network => "Outbound Net",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuditSection {
    Drivers,
    InputDevices,
    Persistence,
    NetworkClipboard,
}

enum ScanMsg {
    Progress(ScanProgress),
    Done(ScanReport, bool),
}

enum ProbeMsg {
    Progress(ProbeProgress),
    Done(HookProbeResult),
}

enum FileScanMsg {
    Progress(FileScanProgress),
    Done(Vec<FileScanItem>),
}

enum PendingConfirm {
    Terminate {
        pid: u32,
        name: String,
    },
    Quarantine {
        pid: Option<u32>,
        name: String,
        path: String,
        hash: String,
        reason: String,
    },
}

pub struct SolusVeilApp {
    settings: AppSettings,
    tab: NavTab,
    process_filter: ProcessFilter,
    process_trait_filter: ProcessTraitFilter,
    process_sort: ProcessSort,
    audit_section: AuditSection,
    search_query: String,
    audit_search: String,
    audit_flagged_only: bool,
    manual_trust_input: String,

    // Quick Command Palette (Ctrl+K)
    palette_open: bool,
    palette_query: String,

    report: Option<ScanReport>,
    scan_history: Vec<ScanHistoryEntry>,
    selected_pid: Option<u32>,
    sha256_cache: HashMap<String, String>,

    scanning: bool,
    scan_progress: ScanProgress,
    scan_rx: Option<Receiver<ScanMsg>>,

    // Active Hook Probe state
    probing: bool,
    probe_progress: Option<ProbeProgress>,
    probe_rx: Option<Receiver<ProbeMsg>>,
    hook_probe: Option<HookProbeResult>,
    probe_history: Vec<HookProbeResult>,
    show_probe_guide: bool,

    // File & Folder Scanner state
    file_path_input: String,
    file_filter: FileFilter,
    file_scanning: bool,
    file_scan_progress: Option<FileScanProgress>,
    file_scan_rx: Option<Receiver<FileScanMsg>>,
    file_results: Vec<FileScanItem>,
    selected_file_idx: Option<usize>,
    picker_rx: Option<Receiver<Option<String>>>,

    allowlist: Arc<RwLock<AllowlistConfig>>,
    quarantine_items: Vec<QuarantineRecord>,

    live_monitor: LiveMonitorHandle,
    live_rx: Receiver<LiveAlert>,
    live_alerts: Vec<LiveAlert>,

    pending_confirm: Option<PendingConfirm>,
    notice: Option<(String, bool)>,
}

impl SolusVeilApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_windows_fonts(&cc.egui_ctx);
        let settings = load_settings();
        apply_theme(&cc.egui_ctx, settings.dark_mode);

        let allowlist = Arc::new(RwLock::new(load_allowlist()));
        let quarantine_items = list_quarantine();
        let scan_history = load_scan_history();
        let auto_scan = settings.auto_scan_on_startup;

        let (live_tx, live_rx) = mpsc::channel();
        let live_monitor = LiveMonitorHandle::start(
            settings.live_shield_enabled,
            settings.watch_processes,
            settings.watch_persistence,
            settings.watch_drivers,
            Arc::clone(&allowlist),
            live_tx,
        );

        let mut app = Self {
            settings,
            tab: NavTab::Overview,
            process_filter: ProcessFilter::Attention,
            process_trait_filter: ProcessTraitFilter::Any,
            process_sort: ProcessSort::Risk,
            audit_section: AuditSection::Drivers,
            search_query: String::new(),
            audit_search: String::new(),
            audit_flagged_only: false,
            manual_trust_input: String::new(),
            palette_open: false,
            palette_query: String::new(),
            report: None,
            scan_history,
            selected_pid: None,
            sha256_cache: HashMap::new(),
            scanning: false,
            scan_progress: ScanProgress {
                stage: "Ready".to_string(),
                fraction: 0.0,
            },
            scan_rx: None,
            probing: false,
            probe_progress: None,
            probe_rx: None,
            hook_probe: None,
            probe_history: Vec::new(),
            show_probe_guide: true,
            file_path_input: String::new(),
            file_filter: FileFilter::All,
            file_scanning: false,
            file_scan_progress: None,
            file_scan_rx: None,
            file_results: Vec::new(),
            selected_file_idx: None,
            picker_rx: None,
            allowlist,
            quarantine_items,
            live_monitor,
            live_rx,
            live_alerts: Vec::new(),
            pending_confirm: None,
            notice: None,
        };

        if auto_scan {
            app.start_scan(false, cc.egui_ctx.clone());
        }
        app
    }

    fn persist_settings(&self) {
        save_settings(&self.settings);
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
            .name("solusveil-scan".to_string())
            .spawn(move || {
                let report = run_full_scan(deep, &al, |prog| {
                    let _ = tx.send(ScanMsg::Progress(prog));
                    ctx.request_repaint();
                });
                let _ = tx.send(ScanMsg::Done(report, deep));
                ctx.request_repaint();
            })
            .ok();
    }

    fn start_hook_probe(&mut self, mode: ProbeMode, ctx: egui::Context) {
        if self.probing {
            return;
        }
        self.probing = true;
        self.probe_progress = Some(ProbeProgress {
            stage: "Starting probe...".to_string(),
            detail: "Preparing quiet baseline and harmless test keystrokes...".to_string(),
            round: 0,
            total_rounds: mode.rounds(),
            fraction: 0.03,
        });
        let (tx, rx) = mpsc::channel();
        self.probe_rx = Some(rx);
        let al = self.allowlist.read().clone();

        std::thread::Builder::new()
            .name("solusveil-hook-probe".to_string())
            .spawn(move || {
                let res = run_active_hook_probe_with_progress(&al, mode, |prog| {
                    let _ = tx.send(ProbeMsg::Progress(prog));
                    ctx.request_repaint();
                });
                let _ = tx.send(ProbeMsg::Done(res));
                ctx.request_repaint();
            })
            .ok();
    }

    fn start_file_scan(&mut self, target: String, ctx: egui::Context) {
        if self.file_scanning || target.trim().is_empty() {
            return;
        }
        let target_clean = target.trim().trim_matches('"').to_string();
        if !std::path::Path::new(&target_clean).exists() {
            self.set_notice(format!("Path does not exist: {}", target_clean), true);
            return;
        }

        self.file_path_input = target_clean.clone();
        self.file_scanning = true;
        self.selected_file_idx = None;
        self.file_scan_progress = Some(FileScanProgress {
            scanned: 0,
            total: 1,
            current_file: "Enumerating files...".to_string(),
        });
        let (tx, rx) = mpsc::channel();
        self.file_scan_rx = Some(rx);
        let al = self.allowlist.read().clone();

        std::thread::Builder::new()
            .name("solusveil-file-scan".to_string())
            .spawn(move || {
                let items = scan_path_recursive(&target_clean, &al, |prog| {
                    let _ = tx.send(FileScanMsg::Progress(prog));
                    ctx.request_repaint();
                });
                let _ = tx.send(FileScanMsg::Done(items));
                ctx.request_repaint();
            })
            .ok();
    }

    fn start_browse_dialog(&mut self, folder: bool, ctx: egui::Context) {
        if self.picker_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.picker_rx = Some(rx);
        std::thread::Builder::new()
            .name("solusveil-picker".to_string())
            .spawn(move || {
                let picked = if folder {
                    pick_folder_dialog()
                } else {
                    pick_file_dialog()
                };
                let _ = tx.send(picked);
                ctx.request_repaint();
            })
            .ok();
    }

    fn poll_background_channels(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.scan_rx {
            let mut finished = false;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ScanMsg::Progress(p) => self.scan_progress = p,
                    ScanMsg::Done(mut rep, deep) => {
                        rep.hook_probe = self.hook_probe.clone();
                        let entry = ScanHistoryEntry {
                            timestamp: rep.timestamp.clone(),
                            scan_type: if deep { "Deep Scan" } else { "Quick Scan" }.to_string(),
                            duration_ms: rep.duration_ms,
                            processes_scanned: rep.total_processes_scanned,
                            threats: rep.threat_count(),
                            warnings: rep.warning_count(),
                            probe_p95_us: rep.hook_probe.as_ref().map(|h| h.p95_latency_us),
                        };
                        self.scan_history = append_scan_history(entry);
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
            let mut finished = false;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    ProbeMsg::Progress(p) => self.probe_progress = Some(p),
                    ProbeMsg::Done(res) => {
                        if let Some(rep) = &mut self.report {
                            rep.hook_probe = Some(res.clone());
                        }
                        self.probe_history.insert(0, res.clone());
                        if self.probe_history.len() > 10 {
                            self.probe_history.truncate(10);
                        }
                        self.hook_probe = Some(res);
                        self.show_probe_guide = false;
                        self.probing = false;
                        self.probe_progress = None;
                        finished = true;
                    }
                }
            }
            if finished {
                self.probe_rx = None;
            }
        }

        let mut file_scan_notice: Option<(String, bool)> = None;
        if let Some(rx) = &self.file_scan_rx {
            let mut finished = false;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    FileScanMsg::Progress(p) => self.file_scan_progress = Some(p),
                    FileScanMsg::Done(items) => {
                        let count = items.len();
                        let flagged = items
                            .iter()
                            .filter(|i| !i.is_trusted_by_user && i.risk_level >= RiskLevel::Medium)
                            .count();
                        self.file_results = items;
                        self.selected_file_idx = if count == 1 { Some(0) } else { None };
                        self.file_scanning = false;
                        self.file_scan_progress = None;
                        finished = true;
                        if count == 0 {
                            file_scan_notice = Some((
                                "No scannable executables or scripts found in that folder.".to_string(),
                                false,
                            ));
                        } else if flagged > 0 {
                            file_scan_notice = Some((
                                format!("Scanned {} file(s) — {} flagged for review.", count, flagged),
                                true,
                            ));
                        } else {
                            file_scan_notice =
                                Some((format!("Scanned {} file(s) — all look clean.", count), false));
                        }
                    }
                }
            }
            if finished {
                self.file_scan_rx = None;
            }
        }
        if let Some((msg, err)) = file_scan_notice {
            self.set_notice(msg, err);
        }

        let mut picked_to_scan: Option<String> = None;
        if let Some(rx) = &self.picker_rx {
            if let Ok(opt) = rx.try_recv() {
                picked_to_scan = opt;
                self.picker_rx = None;
            }
        }
        if let Some(path) = picked_to_scan {
            self.start_file_scan(path, ctx.clone());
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

    fn get_or_compute_sha256(&mut self, path: &str) -> String {
        if path.is_empty() {
            return String::new();
        }
        if let Some(cached) = self.sha256_cache.get(path) {
            return cached.clone();
        }
        let h = compute_sha256_file(path);
        if !h.is_empty() {
            self.sha256_cache.insert(path.to_string(), h.clone());
        }
        h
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
        {
            let al = self.allowlist.read();
            for f in &mut self.file_results {
                if al.is_trusted(&f.path, &f.blake3_hash) {
                    f.is_trusted_by_user = true;
                    f.risk_level = RiskLevel::Safe;
                    f.risk_score = 0;
                    f.summary = "Marked as trusted in your allowlist.".to_string();
                }
            }
        }
        self.set_notice("Added to your trusted allowlist.", false);
    }

    fn jump_to_process(&mut self, pid: u32) {
        self.selected_pid = Some(pid);
        self.tab = NavTab::Processes;
        let is_attention = self
            .report
            .as_ref()
            .and_then(|r| r.processes.iter().find(|p| p.pid == pid))
            .map(|p| !p.is_trusted_by_user && p.risk_level >= RiskLevel::Medium)
            .unwrap_or(false);
        self.process_filter = if is_attention {
            ProcessFilter::Attention
        } else {
            ProcessFilter::All
        };
    }

    fn handle_drag_and_drop(&mut self, ctx: &egui::Context, p: &Palette) {
        let hovered = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if hovered {
            let screen = ctx.viewport_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                screen,
                CornerRadius::ZERO,
                Color32::from_rgba_unmultiplied(15, 18, 26, 200),
            );
            let card = egui::Rect::from_center_size(screen.center(), Vec2::new(420.0, 140.0));
            painter.rect(
                card,
                CornerRadius::same(12),
                p.surface,
                Stroke::new(2.0_f32, p.accent),
                egui::StrokeKind::Inside,
            );
            painter.text(
                card.center() - Vec2::new(0.0, 12.0),
                egui::Align2::CENTER_CENTER,
                "Drop file or folder to inspect",
                egui::FontId::proportional(17.0),
                p.text,
            );
            painter.text(
                card.center() + Vec2::new(0.0, 14.0),
                egui::Align2::CENTER_CENTER,
                "SolusVeil will analyze signatures, hooks, scripts, and hashes",
                egui::FontId::proportional(12.0),
                p.text_secondary,
            );
        }

        let dropped: Vec<std::path::PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });

        if let Some(first) = dropped.first() {
            let path_str = first.to_string_lossy().into_owned();
            self.tab = NavTab::FileScanner;
            self.start_file_scan(path_str, ctx.clone());
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::K)) {
            self.palette_open = !self.palette_open;
            if self.palette_open {
                self.palette_query.clear();
            }
        }
        if ctx.input(|i| i.key_pressed(egui::Key::F5)) && !self.scanning {
            self.start_scan(false, ctx.clone());
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.palette_open {
                self.palette_open = false;
            } else if self.pending_confirm.is_some() {
                self.pending_confirm = None;
            } else if self.tab == NavTab::Processes && self.selected_pid.is_some() {
                self.selected_pid = None;
            } else if self.tab == NavTab::FileScanner && self.selected_file_idx.is_some() {
                self.selected_file_idx = None;
            }
        }
    }
}

impl eframe::App for SolusVeilApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background_channels(ctx);
        self.handle_shortcuts(ctx);

        if self.scanning || self.probing || self.file_scanning {
            ctx.request_repaint_after(std::time::Duration::from_millis(75));
        } else if self.live_monitor.is_enabled() {
            ctx.request_repaint_after(std::time::Duration::from_millis(1500));
        }

        let p = apply_theme(ctx, self.settings.dark_mode);

        // --- Refined Grouped Left Navigation Rail ---
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(226.0)
            .frame(
                Frame::new()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.divider))
                    .inner_margin(Margin::symmetric(14, 16)),
            )
            .show(ctx, |ui| {
                // Brand Mark & Live Status
                let (status_col, logo_core, status_text) = if self.scanning {
                    (p.accent, p.accent, "Scanning...".to_string())
                } else if self.probing {
                    (p.accent, p.accent, "Probing hooks...".to_string())
                } else if let Some(rep) = &self.report {
                    let t = rep.threat_count();
                    let w = rep.warning_count();
                    if t > 0 {
                        (p.critical, p.critical, format!("{} threat{}", t, if t == 1 { "" } else { "s" }))
                    } else if w > 0 {
                        (p.medium, p.medium, format!("{} to review", w))
                    } else {
                        (p.safe, p.accent, "Protected".to_string())
                    }
                } else {
                    (p.safe, p.accent, "Ready".to_string())
                };

                ui.horizontal(|ui| {
                    draw_solusveil_logo(ui, 36.0, logo_core);
                    ui.add_space(5.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(RichText::new("SolusVeil").size(16.0).strong().color(p.text));
                        ui.label(RichText::new(status_text).size(11.5).color(status_col));
                    });
                });

                ui.add_space(18.0);

                let proc_cnt = self
                    .report
                    .as_ref()
                    .map(|r| r.process_attention_count())
                    .unwrap_or(0);
                let probe_cnt = self
                    .hook_probe
                    .as_ref()
                    .map(|h| {
                        if !h.suspects.is_empty() {
                            h.suspects.len()
                        } else if h.latency_anomaly {
                            1
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0);
                let file_cnt = self
                    .file_results
                    .iter()
                    .filter(|f| !f.is_trusted_by_user && f.risk_level >= RiskLevel::Medium)
                    .count();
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

                sidebar_section_label(ui, &p, "MONITOR");
                sidebar_item(ui, &p, NavIcon::Overview, "Overview", self.tab == NavTab::Overview, 0, || {
                    self.tab = NavTab::Overview;
                });
                sidebar_item(ui, &p, NavIcon::Processes, "Processes", self.tab == NavTab::Processes, proc_cnt, || {
                    self.tab = NavTab::Processes;
                });
                sidebar_item(ui, &p, NavIcon::LiveShield, "Live Shield", self.tab == NavTab::LiveShield, live_cnt, || {
                    self.tab = NavTab::LiveShield;
                });

                ui.add_space(10.0);
                sidebar_section_label(ui, &p, "TOOLS");
                sidebar_item(ui, &p, NavIcon::HookProbe, "Hook Probe", self.tab == NavTab::HookProbe, probe_cnt, || {
                    self.tab = NavTab::HookProbe;
                });
                sidebar_item(ui, &p, NavIcon::FileScanner, "File Scanner", self.tab == NavTab::FileScanner, file_cnt, || {
                    self.tab = NavTab::FileScanner;
                });

                ui.add_space(10.0);
                sidebar_section_label(ui, &p, "SYSTEM");
                sidebar_item(ui, &p, NavIcon::Audit, "System Audit", self.tab == NavTab::Audit, audit_cnt, || {
                    self.tab = NavTab::Audit;
                });
                sidebar_item(ui, &p, NavIcon::Settings, "Settings", self.tab == NavTab::Settings, 0, || {
                    self.tab = NavTab::Settings;
                });

                // Bottom utility controls
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    let is_admin = self.report.as_ref().map(|r| r.is_admin).unwrap_or(false);
                    if is_admin {
                        ui.label(RichText::new("Administrator mode").size(11.0).color(p.safe));
                    } else {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Standard user").size(11.0).color(p.text_muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .link(RichText::new("Elevate").size(11.0).color(p.accent))
                                    .on_hover_text("Restart SolusVeil as Administrator (UAC) to inspect protected system processes and memory.")
                                    .clicked()
                                {
                                    match relaunch_as_admin() {
                                        Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                                        Err(e) => self.set_notice(e, true),
                                    }
                                }
                            });
                        });
                    }

                    ui.add_space(6.0);

                    let live_on = self.live_monitor.is_enabled();
                    let resp = Frame::new()
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0_f32, p.divider))
                        .corner_radius(CornerRadius::same(8))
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
                                    pill_chip(
                                        ui,
                                        if live_on { "ON" } else { "OFF" },
                                        if live_on { p.safe } else { p.text_muted },
                                        if live_on { p.safe_soft } else { p.surface_elevated },
                                    );
                                });
                            });
                        })
                        .response
                        .interact(Sense::click());
                    if resp.clicked() {
                        let next = !live_on;
                        self.live_monitor.set_enabled(next);
                        self.settings.live_shield_enabled = next;
                        self.persist_settings();
                    }
                });
            });

        // --- Subtle Contextual Top Header Bar ---
        let mut toggle_theme_top = false;
        let mut open_palette_top = false;
        let tab_title = self.tab.title();
        let top_scanning = self.scanning;
        let top_scan_pct = self.scan_progress.fraction * 100.0;
        let top_probing = self.probing;
        let top_probe_pct = self
            .probe_progress
            .as_ref()
            .map(|pr| pr.fraction * 100.0)
            .unwrap_or(15.0);
        let dark_now = self.settings.dark_mode;

        egui::TopBottomPanel::top("top_context_bar")
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .stroke(Stroke::new(1.0_f32, p.border_subtle))
                    .inner_margin(Margin::symmetric(24, 9)),
            )
            .show(ctx, |ui| {
                split_header_row(
                    ui,
                    360.0,
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(tab_title)
                                    .size(13.5)
                                    .strong()
                                    .color(p.text),
                            );
                            if top_scanning {
                                pill_chip(
                                    ui,
                                    &format!("Scanning {:.0}%", top_scan_pct),
                                    p.accent,
                                    p.accent_soft,
                                );
                            } else if top_probing {
                                pill_chip(
                                    ui,
                                    &format!("Hook Probe {:.0}%", top_probe_pct),
                                    p.accent,
                                    p.accent_soft,
                                );
                            }
                        });
                    },
                    |ui| {
                        let theme_txt = if dark_now { "Frost Light" } else { "Soft Dark" };
                        if ui
                            .add(
                                Button::new(RichText::new(theme_txt).size(11.5).color(p.text_secondary))
                                    .fill(p.surface)
                                    .stroke(Stroke::new(1.0_f32, p.divider))
                                    .corner_radius(CornerRadius::same(6)),
                            )
                            .on_hover_text("Switch color theme")
                            .clicked()
                        {
                            toggle_theme_top = true;
                        }

                        if ui
                            .add(
                                Button::new(
                                    RichText::new("Quick Actions  Ctrl+K")
                                        .size(11.5)
                                        .color(p.text_secondary),
                                )
                                .fill(p.surface)
                                .stroke(Stroke::new(1.0_f32, p.divider))
                                .corner_radius(CornerRadius::same(6)),
                            )
                            .clicked()
                        {
                            open_palette_top = true;
                        }
                    },
                );
            });
        if toggle_theme_top {
            self.settings.dark_mode = !self.settings.dark_mode;
            self.persist_settings();
        }
        if open_palette_top {
            self.palette_open = true;
            self.palette_query.clear();
        }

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
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 20)))
            .show(ctx, |ui| match self.tab {
                NavTab::Overview => self.render_overview(ui, ctx, &p),
                NavTab::Processes => self.render_processes(ui, ctx, &p),
                NavTab::HookProbe => self.render_hook_probe_tab(ui, ctx, &p),
                NavTab::FileScanner => self.render_file_scanner_tab(ui, ctx, &p),
                NavTab::Audit => self.render_audit(ui, ctx, &p),
                NavTab::LiveShield => self.render_live_shield(ui, &p),
                NavTab::Settings => self.render_settings(ui, ctx, &p),
            });

        self.render_command_palette(ctx, &p);
        self.render_confirm_modal(ctx, &p);
        self.handle_drag_and_drop(ctx, &p);
    }
}

impl SolusVeilApp {
    fn render_overview(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut clicked_full = false;
        let mut clicked_quick = false;
        let mut clicked_probe = false;
        let mut clicked_export_md = false;
        let mut clicked_export_json = false;
        let mut clicked_copy_summary = false;
        let mut clicked_elevate = false;
        let mut open_pid: Option<u32> = None;
        let mut goto_tab: Option<NavTab> = None;
        let mut goto_audit: Option<AuditSection> = None;
        let live_on = self.live_monitor.is_enabled();

        centered_page(ui, 980.0, |ui| {
            // 1. Hero Security Posture Card with Ring Gauge
            panel_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());

                let (ring_score, ring_col, grade_lbl, title, subtitle) = if self.scanning {
                    (
                        (self.scan_progress.fraction * 100.0) as u32,
                        p.accent,
                        "Scanning",
                        "Scanning your system".to_string(),
                        self.scan_progress.stage.clone(),
                    )
                } else if let Some(rep) = &self.report {
                    let (score, grade) = rep.security_score(live_on);
                    let t = rep.threat_count();
                    let w = rep.warning_count();
                    let meta = format!(
                        "Last checked {} · {:.1}s · {} processes, {} drivers, {} startup items, {} keyboard devices",
                        rep.timestamp,
                        rep.duration_ms as f64 / 1000.0,
                        rep.total_processes_scanned,
                        rep.total_drivers_scanned,
                        rep.total_persistence_scanned,
                        rep.input_devices.len()
                    );
                    if t > 0 {
                        (
                            score,
                            p.critical,
                            grade,
                            format!("{} threat{} detected", t, if t == 1 { "" } else { "s" }),
                            meta,
                        )
                    } else if w > 0 {
                        (
                            score,
                            p.medium,
                            grade,
                            format!("{} item{} to review", w, if w == 1 { "" } else { "s" }),
                            meta,
                        )
                    } else {
                        (score, p.safe, grade, "System looks clean".to_string(), meta)
                    }
                } else {
                    (
                        0,
                        p.text_muted,
                        "Idle",
                        "Ready to scan".to_string(),
                        "Run a scan to inspect running processes, hooks, memory, drivers, input devices, and startup items.".to_string(),
                    )
                };

                split_header_row(
                    ui,
                    255.0,
                    |ui| {
                        ui.horizontal_top(|ui| {
                            draw_score_ring(ui, p, 68.0, ring_score, ring_col);
                            ui.add_space(12.0);
                            ui.vertical(|ui| {
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(title).size(20.0).strong().color(p.text));
                                    pill_chip(ui, grade_lbl, ring_col, p.surface_elevated);
                                });
                                ui.add_space(2.0);
                                ui.label(RichText::new(subtitle).size(12.2).color(p.text_secondary));
                            });
                        });
                    },
                    |ui| {
                        help_tip(
                            ui,
                            p,
                            "Deep Scan checks all running processes, loaded DLLs, digital signatures, startup items, kernel drivers, AND private executable memory regions.",
                        );
                        let primary = Button::new(
                            RichText::new(if self.scanning { "Scanning..." } else { "Deep Scan" })
                                .size(13.0)
                                .color(Color32::WHITE),
                        )
                        .fill(if self.scanning { p.text_muted } else { p.accent })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(98.0, 34.0));

                        if ui.add_enabled(!self.scanning, primary).clicked() {
                            clicked_full = true;
                        }

                        help_tip(
                            ui,
                            p,
                            "Quick Scan inspects running processes, scripts, DLLs, digital signatures, startup items, input devices, and kernel filters (Shortcut: F5).",
                        );
                        let secondary = Button::new(RichText::new("Quick Scan").size(12.5).color(p.text))
                            .fill(p.surface_elevated)
                            .stroke(Stroke::new(1.0_f32, p.divider))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(Vec2::new(88.0, 34.0));

                        if ui.add_enabled(!self.scanning, secondary).clicked() {
                            clicked_quick = true;
                        }
                    },
                );

                if self.scanning {
                    ui.add_space(14.0);
                    ui.add(
                        egui::ProgressBar::new(self.scan_progress.fraction)
                            .desired_height(5.0)
                            .fill(p.accent)
                            .corner_radius(CornerRadius::same(99)),
                    );
                }

                // 4 Inset Interactive KPI Cards
                if let Some(rep) = &self.report {
                    ui.add_space(16.0);

                    let proc_issues = rep.process_attention_count();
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
                    let (probe_val, probe_sub, probe_col) = if self.probing {
                        ("Running...".to_string(), "Testing hook chain".to_string(), p.accent)
                    } else if let Some(h) = &self.hook_probe {
                        (
                            format!("{:.0} µs", h.median_latency_us),
                            format!("{} · P95 {:.0} µs", h.health_grade, h.p95_latency_us),
                            p.risk_color(h.risk_level),
                        )
                    } else {
                        ("Not run".to_string(), "Click to open probe".to_string(), p.accent)
                    };

                    ui.columns(4, |cols| {
                        if clickable_stat_card(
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
                        ) {
                            goto_tab = Some(NavTab::Processes);
                        }
                        if clickable_stat_card(
                            &mut cols[1],
                            p,
                            "Drivers & Keyboards",
                            &format!("{} / {}", rep.total_drivers_scanned, rep.input_devices.len()),
                            if drv_issues == 0 {
                                "Filters verified".to_string()
                            } else {
                                format!("{} anomaly", drv_issues)
                            },
                            if drv_issues == 0 { p.safe } else { p.medium },
                        ) {
                            goto_audit = Some(AuditSection::Drivers);
                        }
                        if clickable_stat_card(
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
                        ) {
                            goto_audit = Some(AuditSection::Persistence);
                        }
                        if clickable_stat_card(
                            &mut cols[3],
                            p,
                            "Active Hook Probe",
                            &probe_val,
                            probe_sub,
                            probe_col,
                        ) {
                            goto_tab = Some(NavTab::HookProbe);
                        }
                    });

                    ui.add_space(14.0);
                    hairline_divider(ui, p);
                    ui.add_space(10.0);

                    // Quick Action Strip (cleanly wrapped, tip on separate line below)
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(!self.probing, Button::new("Run Active Hook Probe"))
                            .clicked()
                        {
                            clicked_probe = true;
                        }
                        if ui.button("Scan File / Folder").clicked() {
                            goto_tab = Some(NavTab::FileScanner);
                        }
                        if ui.button("Copy Summary").clicked() {
                            clicked_copy_summary = true;
                        }
                        if ui.button("Export Markdown").clicked() {
                            clicked_export_md = true;
                        }
                        if ui.button("Export JSON").clicked() {
                            clicked_export_json = true;
                        }
                        if !rep.is_admin {
                            if ui
                                .add(
                                    Button::new(RichText::new("Restart as Admin").color(p.accent))
                                        .fill(p.accent_soft)
                                        .stroke(Stroke::new(1.0_f32, p.accent)),
                                )
                                .on_hover_text("Elevates SolusVeil via Windows UAC so it can inspect protected system services and memory.")
                                .clicked()
                            {
                                clicked_elevate = true;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Tip: Drag & drop any file or folder onto this window to scan it immediately, or press Ctrl+K for Quick Actions.")
                            .size(11.5)
                            .color(p.text_muted),
                    );
                }
            });

            ui.add_space(18.0);

            // 2. Needs Attention List (only shown when real findings exist)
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
                split_header_row(
                    ui,
                    140.0,
                    |ui| {
                        ui.label(RichText::new("Needs Attention").size(14.5).strong().color(p.text));
                    },
                    |ui| {
                        if !attention_procs.is_empty()
                            && ui.link(RichText::new("View all processes").size(12.0).color(p.accent)).clicked()
                        {
                            goto_tab = Some(NavTab::Processes);
                        }
                    },
                );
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
                                split_header_row(
                                    ui,
                                    145.0,
                                    |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new(&entry.name).size(13.5).strong().color(p.text));
                                            ui.label(RichText::new("Startup / Task").size(11.5).color(p.text_muted));
                                            ui.label(RichText::new(&entry.location).size(11.5).color(p.text_secondary));
                                        });
                                        ui.label(RichText::new(&entry.summary).size(12.0).color(p.text_secondary));
                                    },
                                    |ui| {
                                        ui.label(RichText::new("Review →").size(12.0).color(p.accent));
                                        status_dot_label(ui, p.risk_color(entry.risk_level), entry.risk_level.label());
                                    },
                                );
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            goto_audit = Some(AuditSection::Persistence);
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
                                split_header_row(
                                    ui,
                                    145.0,
                                    |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new(&drv.name).size(13.5).strong().color(p.text));
                                            ui.label(RichText::new("Kernel Driver").size(11.5).color(p.text_muted));
                                        });
                                        ui.label(RichText::new(&drv.reason).size(12.0).color(p.text_secondary));
                                    },
                                    |ui| {
                                        ui.label(RichText::new("Inspect →").size(12.0).color(p.accent));
                                        status_dot_label(ui, p.risk_color(drv.risk_level), drv.risk_level.label());
                                    },
                                );
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            goto_audit = Some(AuditSection::Drivers);
                        }
                    }
                });
                ui.add_space(18.0);
            }

            // 3. Defense-in-Depth Protection Layers
            ui.label(RichText::new("Defense-in-Depth Coverage").size(14.5).strong().color(p.text));
            ui.add_space(8.0);

            panel_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let probe_status = if let Some(h) = &self.hook_probe {
                    (
                        format!("{} ({:.0} µs)", h.health_grade, h.median_latency_us),
                        p.risk_color(h.risk_level),
                    )
                } else {
                    ("Ready".to_string(), p.text_muted)
                };
                let dev_count = self
                    .report
                    .as_ref()
                    .map(|r| r.input_devices.len())
                    .unwrap_or(0);
                let live_status = if live_on {
                    ("Active".to_string(), p.safe)
                } else {
                    ("Paused".to_string(), p.text_muted)
                };

                let checks: [(&str, &str, String, Color32); 6] = [
                    (
                        "Keyboard hooks & raw input",
                        "Inspects PE imports & delay-load tables for SetWindowsHookEx, GetAsyncKeyState, and RIDEV_INPUTSINK.",
                        if attention_procs.is_empty() { "Verified".into() } else { "Flagged".into() },
                        if attention_procs.is_empty() { p.safe } else { p.critical },
                    ),
                    (
                        "Scripts & Base64 commands",
                        "Reads PEB command lines for Python, PowerShell -EncodedCommand, AHK, VBS, and Node keyloggers.",
                        "Verified".into(),
                        p.safe,
                    ),
                    (
                        "DLL injection & RWX memory",
                        "Audits loaded modules for unsigned foreign DLLs and scans unbacked executable memory regions.",
                        "Verified".into(),
                        p.safe,
                    ),
                    (
                        "Kernel filters & hardware HID",
                        "Checks Keyboard & HID Class UpperFilters (kbdclass) and inventories physical/virtual keyboards.",
                        if attention_drivers.is_empty() {
                            format!("{} devices", dev_count)
                        } else {
                            "Review".into()
                        },
                        if attention_drivers.is_empty() { p.safe } else { p.medium },
                    ),
                    (
                        "Active Hook Probe",
                        "Sends harmless invisible VK_NONAME events to measure hook latency and catch hidden listeners.",
                        probe_status.0,
                        probe_status.1,
                    ),
                    (
                        "Live Shield & Clipboard",
                        "Real-time watcher for new processes, startup hijacks, driver changes, and clipboard locks.",
                        live_status.0,
                        live_status.1,
                    ),
                ];

                ui.columns(2, |cols| {
                    for (i, (head, desc, badge, bcol)) in checks.iter().enumerate() {
                        let col = &mut cols[i % 2];
                        col.horizontal_top(|ui| {
                            ui.add_space(1.0);
                            draw_check_icon(ui, 14.0, *bcol);
                            ui.vertical(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(*head).size(13.0).strong().color(p.text));
                                    pill_chip(ui, badge, *bcol, p.surface_elevated);
                                });
                                ui.label(RichText::new(*desc).size(11.8).color(p.text_secondary));
                            });
                        });
                        col.add_space(10.0);
                    }
                });
            });

            // 4. Recent Scan History
            if !self.scan_history.is_empty() {
                ui.add_space(18.0);
                ui.label(RichText::new("Recent Scan History").size(14.0).strong().color(p.text));
                ui.add_space(8.0);

                list_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for (idx, h) in self.scan_history.iter().take(5).enumerate() {
                        if idx > 0 {
                            hairline_divider(ui, p);
                        }
                        Frame::new()
                            .inner_margin(Margin::symmetric(16, 9))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                split_header_row(
                                    ui,
                                    215.0,
                                    |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            let (scol, slbl) = if h.threats > 0 {
                                                (p.critical, format!("{} threat(s)", h.threats))
                                            } else if h.warnings > 0 {
                                                (p.medium, format!("{} warning(s)", h.warnings))
                                            } else {
                                                (p.safe, "Clean".to_string())
                                            };
                                            status_dot_label(ui, scol, &slbl);
                                            ui.label(RichText::new(&h.scan_type).size(12.5).strong().color(p.text));
                                            ui.label(RichText::new(&h.timestamp).size(11.5).color(p.text_muted));
                                        });
                                    },
                                    |ui| {
                                        let probe_txt = h
                                            .probe_p95_us
                                            .map(|v| format!(" · Probe {:.0} µs", v))
                                            .unwrap_or_default();
                                        ui.label(
                                            RichText::new(format!(
                                                "{} procs · {:.1}s{}",
                                                h.processes_scanned,
                                                h.duration_ms as f64 / 1000.0,
                                                probe_txt
                                            ))
                                            .size(11.5)
                                            .color(p.text_secondary),
                                        );
                                    },
                                );
                            });
                    }
                });
            }
        });

        if clicked_full {
            self.start_scan(true, ctx.clone());
        } else if clicked_quick {
            self.start_scan(false, ctx.clone());
        } else if clicked_probe {
            self.tab = NavTab::HookProbe;
            self.start_hook_probe(self.settings.probe_mode, ctx.clone());
        } else if clicked_copy_summary {
            if let Some(rep) = &self.report {
                let text = build_diagnostic_summary(rep, self.live_monitor.is_enabled());
                ctx.copy_text(text);
                self.set_notice("Copied security summary to clipboard.", false);
            }
        } else if clicked_export_md {
            if let Some(rep) = self.report.clone() {
                match export_report_markdown(&rep) {
                    Ok(path) => {
                        self.set_notice(format!("Saved Markdown report to {}", path.display()), false);
                        let _ = open_in_explorer(&path.to_string_lossy());
                    }
                    Err(e) => self.set_notice(e, true),
                }
            }
        } else if clicked_export_json {
            if let Some(rep) = self.report.clone() {
                match export_report_json(&rep) {
                    Ok(path) => {
                        self.set_notice(format!("Saved JSON report to {}", path.display()), false);
                        let _ = open_in_explorer(&path.to_string_lossy());
                    }
                    Err(e) => self.set_notice(e, true),
                }
            }
        } else if clicked_elevate {
            match relaunch_as_admin() {
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => self.set_notice(e, true),
            }
        }

        if let Some(pid) = open_pid {
            self.jump_to_process(pid);
        } else if let Some(sec) = goto_audit {
            self.tab = NavTab::Audit;
            self.audit_section = sec;
        } else if let Some(t) = goto_tab {
            self.tab = t;
        }
    }

    fn render_hook_probe_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut actions = Vec::new();
        centered_page(ui, 980.0, |ui| {
            actions = render_hook_probe_view(
                ui,
                p,
                self.probing,
                self.settings.probe_mode,
                self.probe_progress.as_ref(),
                self.hook_probe.as_ref(),
                &self.probe_history,
                self.show_probe_guide,
            );
        });

        for action in actions {
            match action {
                ProbeAction::RunProbe(mode) => self.start_hook_probe(mode, ctx.clone()),
                ProbeAction::ChangeMode(mode) => {
                    self.settings.probe_mode = mode;
                    self.persist_settings();
                }
                ProbeAction::ToggleGuide => {
                    self.show_probe_guide = !self.show_probe_guide;
                }
                ProbeAction::CopyProbeSummary => {
                    if let Some(hp) = &self.hook_probe {
                        let text = format!(
                            "SolusVeil Active Hook Probe ({} · {} mode)\nResult: {} ({})\nLatency: Median {:.0} us | Avg {:.0} us | P95 {:.0} us | Peak {:.0} us\nSuspects: {}\nVerdict: {}\n",
                            hp.timestamp,
                            hp.mode_label,
                            hp.risk_level.label(),
                            hp.health_grade,
                            hp.median_latency_us,
                            hp.avg_latency_us,
                            hp.p95_latency_us,
                            hp.max_latency_us,
                            hp.suspects.len(),
                            hp.verdict
                        );
                        ctx.copy_text(text);
                        self.set_notice("Copied Active Hook Probe summary to clipboard.", false);
                    }
                }
                ProbeAction::InspectPid(pid) => self.jump_to_process(pid),
                ProbeAction::TrustPath(path) => self.trust_process(&path, ""),
                ProbeAction::OpenFolder(path) => {
                    if let Err(e) = open_in_explorer(&path) {
                        self.set_notice(e, true);
                    }
                }
                ProbeAction::TerminatePid { pid, name } => {
                    self.pending_confirm = Some(PendingConfirm::Terminate { pid, name });
                }
            }
        }
    }

    fn render_file_scanner_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut actions = Vec::new();
        let avail = ui.available_width();
        let target_w = avail.min(1080.0);
        let side_pad = ((avail - target_w) * 0.5).max(0.0);

        ui.horizontal(|ui| {
            if side_pad > 0.0 {
                ui.add_space(side_pad);
            }
            ui.allocate_ui_with_layout(
                Vec2::new(target_w, ui.available_height()),
                Layout::top_down(Align::Min),
                |ui| {
                    actions = render_file_scanner_view(
                        ui,
                        p,
                        &mut self.file_path_input,
                        &mut self.file_filter,
                        self.file_scanning,
                        self.file_scan_progress.as_ref(),
                        &self.file_results,
                        self.selected_file_idx,
                    );
                },
            );
        });

        for action in actions {
            match action {
                FileScannerAction::ScanPath(path) => self.start_file_scan(path, ctx.clone()),
                FileScannerAction::BrowseFile => self.start_browse_dialog(false, ctx.clone()),
                FileScannerAction::BrowseFolder => self.start_browse_dialog(true, ctx.clone()),
                FileScannerAction::ClearResults => {
                    self.file_results.clear();
                    self.selected_file_idx = None;
                }
                FileScannerAction::SelectIndex(idx) => self.selected_file_idx = idx,
                FileScannerAction::QuarantineFile {
                    path,
                    name,
                    hash,
                    reason,
                } => {
                    self.pending_confirm = Some(PendingConfirm::Quarantine {
                        pid: None,
                        name,
                        path,
                        hash,
                        reason,
                    });
                }
                FileScannerAction::TrustFile { path, hash } => self.trust_process(&path, &hash),
                FileScannerAction::OpenFolder(path) => {
                    if let Err(e) = open_in_explorer(&path) {
                        self.set_notice(e, true);
                    }
                }
                FileScannerAction::CopyText(label, val) => {
                    ctx.copy_text(val);
                    self.set_notice(format!("Copied {} to clipboard.", label), false);
                }
                FileScannerAction::OpenVirusTotal(sha256) => {
                    let url = format!("https://www.virustotal.com/gui/file/{}", sha256);
                    if let Err(e) = open_url(&url) {
                        self.set_notice(e, true);
                    }
                }
            }
        }
    }

    fn render_processes(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut clicked_export_json = false;
        let mut clicked_export_md = false;
        let mut clicked_rescan = false;
        let has_report = self.report.is_some();
        let is_scanning = self.scanning;
        let proc_filter = &mut self.process_filter;

        split_header_row(
            ui,
            275.0,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Processes").size(19.0).strong().color(p.text));
                    ui.add_space(8.0);
                    segment_tab(ui, p, "Attention", *proc_filter == ProcessFilter::Attention, || {
                        *proc_filter = ProcessFilter::Attention;
                    });
                    segment_tab(ui, p, "All", *proc_filter == ProcessFilter::All, || {
                        *proc_filter = ProcessFilter::All;
                    });
                    segment_tab(ui, p, "Trusted", *proc_filter == ProcessFilter::Trusted, || {
                        *proc_filter = ProcessFilter::Trusted;
                    });
                });
            },
            |ui| {
                if has_report {
                    if ui.button("Export JSON").clicked() {
                        clicked_export_json = true;
                    }
                    if ui.button("Export MD").clicked() {
                        clicked_export_md = true;
                    }
                }
                if ui.add_enabled(!is_scanning, Button::new("Deep Rescan")).clicked() {
                    clicked_rescan = true;
                }
            },
        );

        if clicked_export_json {
            if let Some(rep) = self.report.clone() {
                match export_report_json(&rep) {
                    Ok(path) => {
                        self.set_notice(format!("Saved JSON report to {}", path.display()), false);
                        let _ = open_in_explorer(&path.to_string_lossy());
                    }
                    Err(e) => self.set_notice(e, true),
                }
            }
        }
        if clicked_export_md {
            if let Some(rep) = self.report.clone() {
                match export_report_markdown(&rep) {
                    Ok(path) => {
                        self.set_notice(format!("Saved report to {}", path.display()), false);
                        let _ = open_in_explorer(&path.to_string_lossy());
                    }
                    Err(e) => self.set_notice(e, true),
                }
            }
        }
        if clicked_rescan {
            self.start_scan(true, ctx.clone());
        }

        ui.add_space(8.0);

        let search_query = &mut self.search_query;
        let trait_filter = &mut self.process_trait_filter;
        let proc_sort = &mut self.process_sort;
        split_header_row(
            ui,
            160.0,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(search_query)
                            .hint_text("Search name, PID, path...")
                            .desired_width(185.0),
                    );
                    for (tfilter, lbl) in [
                        (ProcessTraitFilter::Any, "Any"),
                        (ProcessTraitFilter::KeylogApis, "Keylog APIs"),
                        (ProcessTraitFilter::Unsigned, "Unsigned"),
                        (ProcessTraitFilter::WithNetwork, "Outbound Net"),
                    ] {
                        segment_tab(ui, p, lbl, *trait_filter == tfilter, || {
                            *trait_filter = tfilter;
                        });
                    }
                });
            },
            |ui| {
                egui::ComboBox::from_id_salt("proc_sort_combo")
                    .selected_text(format!("Sort: {}", proc_sort.label()))
                    .width(145.0)
                    .show_ui(ui, |ui| {
                        for opt in [
                            ProcessSort::Risk,
                            ProcessSort::Name,
                            ProcessSort::Pid,
                            ProcessSort::Modules,
                            ProcessSort::Network,
                        ] {
                            ui.selectable_value(proc_sort, opt, opt.label());
                        }
                    });
            },
        );

        ui.add_space(10.0);

        let query = self.search_query.to_ascii_lowercase();
        let mut filtered: Vec<ProcessFinding> = self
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
                        let trait_ok = match self.process_trait_filter {
                            ProcessTraitFilter::Any => true,
                            ProcessTraitFilter::KeylogApis => proc_item.pe_summary.has_any_keylog_capability(),
                            ProcessTraitFilter::Unsigned => !proc_item.signature.is_valid(),
                            ProcessTraitFilter::WithNetwork => proc_item.connections.iter().any(|c| c.is_external),
                        };
                        if !trait_ok {
                            return false;
                        }
                        if query.is_empty() {
                            return true;
                        }
                        proc_item.name.to_ascii_lowercase().contains(&query)
                            || proc_item.path.to_ascii_lowercase().contains(&query)
                            || proc_item.summary.to_ascii_lowercase().contains(&query)
                            || proc_item.pid.to_string().contains(&query)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        match self.process_sort {
            ProcessSort::Risk => filtered.sort_by(|a, b| {
                a.is_trusted_by_user
                    .cmp(&b.is_trusted_by_user)
                    .then_with(|| b.risk_score.cmp(&a.risk_score))
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            }),
            ProcessSort::Name => filtered.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid))
            }),
            ProcessSort::Pid => filtered.sort_by(|a, b| a.pid.cmp(&b.pid)),
            ProcessSort::Modules => filtered.sort_by(|a, b| b.total_modules.cmp(&a.total_modules)),
            ProcessSort::Network => filtered.sort_by(|a, b| {
                let an = a.connections.iter().filter(|c| c.is_external).count();
                let bn = b.connections.iter().filter(|c| c.is_external).count();
                bn.cmp(&an).then_with(|| b.risk_score.cmp(&a.risk_score))
            }),
        }

        let selected = self.selected_pid.and_then(|pid| {
            self.report
                .as_ref()
                .and_then(|r| r.processes.iter().find(|x| x.pid == pid).cloned())
        });

        let parent_lookup: Option<(u32, String)> = selected.as_ref().and_then(|sel| {
            if sel.parent_pid == 0 {
                return None;
            }
            self.report
                .as_ref()
                .and_then(|r| r.processes.iter().find(|x| x.pid == sel.parent_pid))
                .map(|p| (p.pid, p.name.clone()))
        });

        let children_lookup: Vec<(u32, String)> = selected
            .as_ref()
            .map(|sel| {
                self.report
                    .as_ref()
                    .map(|r| {
                        r.processes
                            .iter()
                            .filter(|x| x.parent_pid == sel.pid && x.pid != sel.pid)
                            .take(8)
                            .map(|x| (x.pid, x.name.clone()))
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default();

        let avail = ui.available_width();
        let inspector_w = 420.0_f32.min(avail * 0.45);
        let list_w = if selected.is_some() {
            (avail - inspector_w - 16.0).max(300.0)
        } else {
            avail.min(1040.0)
        };

        ui.horizontal_top(|ui| {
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

            if let Some(item) = selected {
                ui.add_space(16.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(inspector_w, ui.available_height()),
                    Layout::top_down(Align::Min),
                    |ui| {
                        self.render_inspector(ui, ctx, p, &item, parent_lookup, &children_lookup);
                    },
                );
            }
        });
    }

    fn render_inspector(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        p: &Palette,
        item: &ProcessFinding,
        parent_lookup: Option<(u32, String)>,
        children_lookup: &[(u32, String)],
    ) {
        let col = p.risk_color(item.risk_level);
        let sha256 = self.get_or_compute_sha256(&item.path);
        let mut jump_pid: Option<u32> = None;

        panel_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical().id_salt("proc_inspector").show(ui, |ui| {
                split_header_row(
                    ui,
                    56.0,
                    |ui| {
                        ui.label(RichText::new(&item.name).size(17.0).strong().color(p.text));
                        ui.horizontal_wrapped(|ui| {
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
                    },
                    |ui| {
                        if ui.small_button("Close").clicked() {
                            self.selected_pid = None;
                        }
                    },
                );

                ui.add_space(8.0);
                risk_score_bar(ui, p, item.risk_score, item.risk_level);
                ui.add_space(8.0);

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

                // Parent & Child Process Chain Links
                if let Some((ppid, pname)) = parent_lookup {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Launched by:").size(11.5).color(p.text_muted));
                        if ui
                            .link(RichText::new(format!("{} (PID {})", pname, ppid)).size(11.5).color(p.accent))
                            .clicked()
                        {
                            jump_pid = Some(ppid);
                        }
                    });
                } else if item.parent_pid != 0 {
                    ui.label(
                        RichText::new(format!("Parent PID: {}", item.parent_pid))
                            .size(11.5)
                            .color(p.text_muted),
                    );
                }

                if !children_lookup.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("Children ({}):", children_lookup.len()))
                                .size(11.5)
                                .color(p.text_muted),
                        );
                        for (cpid, cname) in children_lookup {
                            if ui
                                .link(RichText::new(format!("{} ({})", cname, cpid)).size(11.5).color(p.accent))
                                .clicked()
                            {
                                jump_pid = Some(*cpid);
                            }
                        }
                    });
                }

                // Capability Chips
                let mut caps: Vec<(&str, Color32, Color32)> = Vec::new();
                if !item.pe_summary.hook_apis.is_empty() {
                    caps.push(("Keyboard Hooks", p.critical, p.critical_soft));
                }
                if !item.pe_summary.polling_apis.is_empty() {
                    caps.push(("Keystate Polling", p.medium, p.medium_soft));
                }
                if !item.pe_summary.raw_input_apis.is_empty() {
                    caps.push(("Raw Input", p.medium, p.medium_soft));
                }
                if !item.pe_summary.clipboard_apis.is_empty() || item.is_clipboard_owner {
                    caps.push(("Clipboard", p.accent, p.accent_soft));
                }
                if !item.pe_summary.window_tracking_apis.is_empty() {
                    caps.push(("Window Titles", p.low, p.accent_soft));
                }
                if !item.pe_summary.screen_capture_apis.is_empty() {
                    caps.push(("Screen Capture", p.medium, p.medium_soft));
                }
                if !item.pe_summary.exfil_indicators.is_empty() {
                    caps.push(("Exfil URLs", p.critical, p.critical_soft));
                }
                if !item.pe_summary.packer_names.is_empty() {
                    caps.push(("Packed", p.medium, p.medium_soft));
                }
                if item.unbacked_rwx_regions > 0 {
                    caps.push(("Unbacked RWX", p.critical, p.critical_soft));
                }

                if !caps.is_empty() {
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        for (lbl, tc, fc) in caps {
                            pill_chip(ui, lbl, tc, fc);
                        }
                    });
                }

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
                            pid: Some(item.pid),
                            name: item.name.clone(),
                            path: item.path.clone(),
                            hash: item.blake3_hash.clone(),
                            reason: item.summary.clone(),
                        });
                    }
                    if !item.is_trusted_by_user && ui.button("Trust").clicked() {
                        self.trust_process(&item.path, &item.blake3_hash);
                    }
                    if !item.path.is_empty() && ui.button("Open Folder").clicked() {
                        if let Err(e) = open_in_explorer(&item.path) {
                            self.set_notice(e, true);
                        }
                    }
                    if !sha256.is_empty() && ui.button("VirusTotal").clicked() {
                        let url = format!("https://www.virustotal.com/gui/file/{}", sha256);
                        if let Err(e) = open_url(&url) {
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
                        split_header_row(
                            ui,
                            42.0,
                            |ui| {
                                ui.label(RichText::new(&ev.tag).size(12.5).strong().color(p.text));
                            },
                            |ui| {
                                ui.label(RichText::new(format!("+{}", ev.weight)).size(11.5).color(col));
                            },
                        );
                        ui.label(RichText::new(&ev.detail).size(12.0).color(p.text_secondary));
                        ui.add_space(8.0);
                    }
                }

                ui.add_space(6.0);
                hairline_divider(ui, p);
                ui.add_space(12.0);

                ui.label(RichText::new("Details & Hashes").size(13.0).strong().color(p.text));
                ui.add_space(6.0);
                if let Some((lbl, val)) = detail_line_copyable(
                    ui,
                    p,
                    "Path",
                    if item.path.is_empty() {
                        "Protected / inaccessible"
                    } else {
                        &item.path
                    },
                    !item.path.is_empty(),
                ) {
                    ctx.copy_text(val);
                    self.set_notice(format!("Copied {} to clipboard.", lbl), false);
                }
                if !item.command_line.is_empty() {
                    if let Some((lbl, val)) =
                        detail_line_copyable(ui, p, "Command", &item.command_line, true)
                    {
                        ctx.copy_text(val);
                        self.set_notice(format!("Copied {} to clipboard.", lbl), false);
                    }
                }
                if !sha256.is_empty() {
                    if let Some((lbl, val)) = detail_line_copyable(ui, p, "SHA-256", &sha256, true) {
                        ctx.copy_text(val);
                        self.set_notice(format!("Copied {} to clipboard.", lbl), false);
                    }
                }
                if !item.blake3_hash.is_empty() {
                    if let Some((lbl, val)) =
                        detail_line_copyable(ui, p, "BLAKE3", &item.blake3_hash, true)
                    {
                        ctx.copy_text(val);
                        self.set_notice(format!("Copied {} to clipboard.", lbl), false);
                    }
                }
                detail_line_copyable(
                    ui,
                    p,
                    "Memory",
                    &format!(
                        "{} modules · {} unbacked RWX · code entropy {:.2}",
                        item.total_modules,
                        item.unbacked_rwx_regions,
                        item.pe_summary.max_section_entropy
                    ),
                    false,
                );

                let mut trust_dll_path: Option<String> = None;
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
                        split_header_row(
                            ui,
                            78.0,
                            |ui| {
                                ui.label(RichText::new(&m.name).strong().size(12.5).color(p.text));
                            },
                            |ui| {
                                if !m.path.is_empty() && ui.small_button("Trust DLL").clicked() {
                                    trust_dll_path = Some(m.path.clone());
                                }
                            },
                        );
                        wrapped_mono(ui, &m.path, 11.0, p.text_muted);
                        if let Some(r) = &m.suspicious_reason {
                            ui.label(RichText::new(r).size(11.5).color(p.critical));
                        }
                        ui.add_space(6.0);
                    }
                }
                if let Some(dll_p) = trust_dll_path {
                    self.trust_process(&dll_p, "");
                    self.start_scan(false, ctx.clone());
                }

                let ext: Vec<_> = item.connections.iter().filter(|c| c.is_external).collect();
                let lan: Vec<_> = item.connections.iter().filter(|c| c.is_lan).collect();
                if !ext.is_empty() || !lan.is_empty() {
                    ui.add_space(10.0);
                    hairline_divider(ui, p);
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new(format!(
                            "Network ({} Internet · {} LAN)",
                            ext.len(),
                            lan.len()
                        ))
                        .size(13.0)
                        .strong()
                        .color(p.text),
                    );
                    ui.add_space(4.0);
                    for c in ext.iter().take(8) {
                        ui.horizontal_wrapped(|ui| {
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
                    for c in lan.iter().take(4) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("{} {} (LAN)", c.protocol, c.remote_addr))
                                    .monospace()
                                    .size(11.2)
                                    .color(p.text_muted),
                            );
                        });
                    }
                }
            });
        });

        if let Some(target_pid) = jump_pid {
            self.jump_to_process(target_pid);
        }
    }

    fn render_audit(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut rescan_after_disable = false;
        let mut pending_notice: Option<(String, bool)> = None;
        let mut trust_target_path: Option<String> = None;
        let mut inspect_pid: Option<u32> = None;

        centered_page(ui, 980.0, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("System Audit").size(19.0).strong().color(p.text));
                ui.add_space(10.0);
                segment_tab(ui, p, "Kernel Drivers", self.audit_section == AuditSection::Drivers, || {
                    self.audit_section = AuditSection::Drivers;
                });
                segment_tab(ui, p, "Input Devices", self.audit_section == AuditSection::InputDevices, || {
                    self.audit_section = AuditSection::InputDevices;
                });
                segment_tab(ui, p, "Startup & Tasks", self.audit_section == AuditSection::Persistence, || {
                    self.audit_section = AuditSection::Persistence;
                });
                segment_tab(ui, p, "Network & Clipboard", self.audit_section == AuditSection::NetworkClipboard, || {
                    self.audit_section = AuditSection::NetworkClipboard;
                });
            });

            if matches!(self.audit_section, AuditSection::Drivers | AuditSection::Persistence) {
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.audit_search)
                            .hint_text("Filter by name, path, or location...")
                            .desired_width(240.0),
                    );
                    ui.checkbox(&mut self.audit_flagged_only, "Flagged only");
                });
            }

            ui.add_space(14.0);
            let q = self.audit_search.to_ascii_lowercase();

            match self.audit_section {
                AuditSection::Drivers => {
                    let all_drivers = self.report.as_ref().map(|r| r.drivers.clone()).unwrap_or_default();
                    let kbd_filters: Vec<_> = all_drivers
                        .iter()
                        .filter(|d| d.filter_class.is_some())
                        .collect();

                    panel_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Keyboard & HID Filter Chain")
                                    .size(14.0)
                                    .strong()
                                    .color(p.text),
                            );
                            help_tip(
                                ui,
                                p,
                                "Kernel-mode keyloggers often attach an extra UpperFilter driver alongside Windows' built-in kbdclass driver to intercept keystrokes before any user-mode app sees them.",
                            );
                        });
                        ui.add_space(6.0);
                        if kbd_filters.is_empty() {
                            ui.label(
                                RichText::new("Standard Windows keyboard filter chain (kbdclass) verified.")
                                    .size(12.0)
                                    .color(p.safe),
                            );
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                for d in &kbd_filters {
                                    let col = p.risk_color(d.risk_level);
                                    let soft = p.risk_soft(d.risk_level);
                                    pill_chip(
                                        ui,
                                        &format!(
                                            "{} ({})",
                                            d.name,
                                            d.filter_class.as_deref().unwrap_or("Filter")
                                        ),
                                        col,
                                        soft,
                                    );
                                }
                            });
                        }
                    });

                    ui.add_space(12.0);

                    let drivers: Vec<_> = all_drivers
                        .iter()
                        .filter(|d| {
                            if self.audit_flagged_only && d.risk_level < RiskLevel::Medium {
                                return false;
                            }
                            if !q.is_empty()
                                && !d.name.to_ascii_lowercase().contains(&q)
                                && !d.path.to_ascii_lowercase().contains(&q)
                                && !d.reason.to_ascii_lowercase().contains(&q)
                            {
                                return false;
                            }
                            true
                        })
                        .collect();

                    list_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if drivers.is_empty() {
                            Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                                ui.label(
                                    RichText::new(if all_drivers.is_empty() {
                                        "All keyboard filters and kernel drivers are verified Microsoft binaries."
                                    } else {
                                        "No drivers match your current filter."
                                    })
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
                                    split_header_row(
                                        ui,
                                        210.0,
                                        |ui| {
                                            ui.horizontal_wrapped(|ui| {
                                                status_dot_label(ui, p.risk_color(d.risk_level), d.risk_level.label());
                                                ui.label(RichText::new(&d.name).strong().color(p.text));
                                                if let Some(fc) = &d.filter_class {
                                                    ui.label(RichText::new(fc).size(11.5).color(p.text_muted));
                                                }
                                            });
                                        },
                                        |ui| {
                                            if !d.path.is_empty() && ui.small_button("Locate").clicked() {
                                                let _ = open_in_explorer(&d.path);
                                            }
                                            ui.label(
                                                RichText::new(d.signature.short_label())
                                                    .size(11.5)
                                                    .color(p.text_secondary),
                                            );
                                        },
                                    );
                                    ui.label(RichText::new(&d.reason).size(12.0).color(p.text_secondary));
                                    wrapped_mono(ui, &d.path, 11.0, p.text_muted);
                                });
                            }
                        }
                    });
                }

                AuditSection::InputDevices => {
                    let devices = self
                        .report
                        .as_ref()
                        .map(|r| r.input_devices.clone())
                        .unwrap_or_default();

                    panel_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Registered Keyboard Input Devices")
                                    .size(14.5)
                                    .strong()
                                    .color(p.text),
                            );
                            help_tip(
                                ui,
                                p,
                                "Lists every physical USB/Bluetooth/PS2 keyboard and virtual software keyboard registered in Windows Raw Input. Useful for spotting rogue USB HID injectors (BadUSB) or unexpected virtual keyboard drivers.",
                            );
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "Detected {} keyboard interface(s) on this machine. Gaming mice and headsets often expose an extra HID keyboard interface for media/macro buttons, which is normal.",
                                devices.len()
                            ))
                            .size(12.0)
                            .color(p.text_secondary),
                        );
                    });

                    ui.add_space(12.0);

                    list_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if devices.is_empty() {
                            Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                                ui.label(
                                    RichText::new("No keyboard devices reported yet. Run a scan to enumerate hardware input devices.")
                                        .color(p.text_secondary),
                                );
                            });
                        } else {
                            for (idx, dev) in devices.iter().enumerate() {
                                if idx > 0 {
                                    hairline_divider(ui, p);
                                }
                                Frame::new().inner_margin(Margin::symmetric(16, 11)).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    split_header_row(
                                        ui,
                                        155.0,
                                        |ui| {
                                            ui.horizontal_wrapped(|ui| {
                                                status_dot_label(
                                                    ui,
                                                    if dev.is_virtual_or_rdp { p.low } else { p.safe },
                                                    if dev.is_virtual_or_rdp { "Virtual / RDP" } else { "Hardware" },
                                                );
                                                ui.label(RichText::new(&dev.friendly_name).strong().color(p.text));
                                            });
                                        },
                                        |ui| {
                                            pill_chip(ui, &dev.bus_type, p.text_secondary, p.surface_elevated);
                                        },
                                    );
                                    ui.label(RichText::new(&dev.note).size(12.0).color(p.text_secondary));
                                    if !dev.device_path.is_empty() {
                                        wrapped_mono(ui, &dev.device_path, 10.8, p.text_muted);
                                    }
                                });
                            }
                        }
                    });
                }

                AuditSection::Persistence => {
                    let all_entries = self.report.as_ref().map(|r| r.persistence.clone()).unwrap_or_default();
                    let entries: Vec<_> = all_entries
                        .iter()
                        .filter(|e| {
                            if self.audit_flagged_only
                                && (e.is_trusted_by_user || e.risk_level < RiskLevel::Medium)
                            {
                                return false;
                            }
                            if !q.is_empty()
                                && !e.name.to_ascii_lowercase().contains(&q)
                                && !e.location.to_ascii_lowercase().contains(&q)
                                && !e.raw_value.to_ascii_lowercase().contains(&q)
                            {
                                return false;
                            }
                            true
                        })
                        .collect();

                    list_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if entries.is_empty() {
                            Frame::new().inner_margin(Margin::same(16)).show(ui, |ui| {
                                ui.label(
                                    RichText::new("No persistence entries match your filter.")
                                        .color(p.text_secondary),
                                );
                            });
                        } else {
                            for (idx, entry) in entries.iter().enumerate() {
                                if idx > 0 {
                                    hairline_divider(ui, p);
                                }
                                Frame::new().inner_margin(Margin::symmetric(16, 11)).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    split_header_row(
                                        ui,
                                        195.0,
                                        |ui| {
                                            ui.horizontal_wrapped(|ui| {
                                                status_dot_label(ui, p.risk_color(entry.risk_level), entry.risk_level.label());
                                                ui.label(RichText::new(&entry.name).strong().color(p.text));
                                                ui.label(RichText::new(&entry.location).size(11.5).color(p.text_muted));
                                            });
                                        },
                                        |ui| {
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
                                        },
                                    );
                                    ui.label(RichText::new(&entry.summary).size(12.0).color(p.text_secondary));
                                    wrapped_mono(ui, &entry.raw_value, 11.0, p.text_muted);
                                });
                            }
                        }
                    });
                }

                AuditSection::NetworkClipboard => {
                    if let Some(rep) = &self.report {
                        panel_frame(p).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            split_header_row(
                                ui,
                                235.0,
                                |ui| {
                                    ui.label(RichText::new("Windows Clipboard Guard").size(14.5).strong().color(p.text));
                                    ui.add_space(4.0);
                                    let clip_col = if rep.clipboard.suspicious { p.high } else { p.safe };
                                    ui.label(RichText::new(&rep.clipboard.note).size(12.0).color(clip_col));
                                },
                                |ui| {
                                    if ui
                                        .button("Clear Clipboard")
                                        .on_hover_text("Empties the Windows clipboard immediately so any copied password or token cannot be read by background monitors.")
                                        .clicked()
                                    {
                                        match clear_clipboard() {
                                            Ok(()) => pending_notice = Some(("Windows clipboard cleared.".to_string(), false)),
                                            Err(e) => pending_notice = Some((e, true)),
                                        }
                                    }
                                    if let Some(opid) = rep.clipboard.open_window_pid.or(rep.clipboard.owner_pid) {
                                        if ui.button("Inspect Owner").clicked() {
                                            inspect_pid = Some(opid);
                                        }
                                    }
                                },
                            );
                        });

                        ui.add_space(14.0);
                        ui.label(
                            RichText::new("External Internet Connections (Non-Microsoft Processes)")
                                .size(14.0)
                                .strong()
                                .color(p.text),
                        );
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
                                    ui.label(
                                        RichText::new("No non-Microsoft processes with active outbound Internet connections.")
                                            .color(p.text_secondary),
                                    );
                                });
                            } else {
                                for (idx, proc_item) in net_procs.iter().enumerate() {
                                    if idx > 0 {
                                        hairline_divider(ui, p);
                                    }
                                    let ext: Vec<_> = proc_item.connections.iter().filter(|c| c.is_external).collect();
                                    Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        split_header_row(
                                            ui,
                                            95.0,
                                            |ui| {
                                                ui.horizontal_wrapped(|ui| {
                                                    status_dot_label(ui, p.risk_color(proc_item.risk_level), proc_item.risk_level.label());
                                                    ui.label(RichText::new(&proc_item.name).strong().color(p.text));
                                                    ui.label(
                                                        RichText::new(format!("PID {} · {} external", proc_item.pid, ext.len()))
                                                            .size(11.5)
                                                            .color(p.text_muted),
                                                    );
                                                });
                                            },
                                            |ui| {
                                                if ui.small_button("Inspect →").clicked() {
                                                    inspect_pid = Some(proc_item.pid);
                                                }
                                            },
                                        );
                                        for c in ext.iter().take(4) {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    RichText::new(format!("{} -> {}", c.protocol, c.remote_addr))
                                                        .monospace()
                                                        .size(11.5)
                                                        .color(p.text_secondary),
                                                );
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

        if let Some(pid) = inspect_pid {
            self.jump_to_process(pid);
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
        let mut add_trusted: Option<String> = None;
        let mut restore_rec: Option<QuarantineRecord> = None;
        let mut delete_rec: Option<QuarantineRecord> = None;
        let mut inspect_pid: Option<u32> = None;
        let mut open_folder_path: Option<String> = None;
        let mut trust_alert_path: Option<String> = None;
        let mut settings_changed = false;

        centered_page(ui, 980.0, |ui| {
            split_header_row(
                ui,
                125.0,
                |ui| {
                    ui.label(RichText::new("Live Shield & Quarantine Vault").size(19.0).strong().color(p.text));
                    ui.label(
                        RichText::new("Watches newly launched processes, startup changes, and keyboard filter drivers in real time.")
                            .size(12.5)
                            .color(p.text_secondary),
                    );
                },
                |ui| {
                    if ui.button("Clear Activity").clicked() {
                        clear_feed = true;
                    }
                },
            );
            ui.add_space(12.0);

            panel_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    let mut master = self.live_monitor.is_enabled();
                    if ui.checkbox(&mut master, RichText::new("Live Shield Active").strong()).changed() {
                        self.live_monitor.set_enabled(master);
                        self.settings.live_shield_enabled = master;
                        settings_changed = true;
                    }
                    ui.add_space(12.0);

                    let mut wp = self.live_monitor.is_watching_processes();
                    if ui.add_enabled(master, egui::Checkbox::new(&mut wp, "New Processes")).changed() {
                        self.live_monitor.set_watch_processes(wp);
                        self.settings.watch_processes = wp;
                        settings_changed = true;
                    }

                    let mut wpers = self.live_monitor.is_watching_persistence();
                    if ui.add_enabled(master, egui::Checkbox::new(&mut wpers, "Startup Persistence")).changed() {
                        self.live_monitor.set_watch_persistence(wpers);
                        self.settings.watch_persistence = wpers;
                        settings_changed = true;
                    }

                    let mut wdrv = self.live_monitor.is_watching_drivers();
                    if ui.add_enabled(master, egui::Checkbox::new(&mut wdrv, "Keyboard Filter Drivers")).changed() {
                        self.live_monitor.set_watch_drivers(wdrv);
                        self.settings.watch_drivers = wdrv;
                        settings_changed = true;
                    }
                });
            });

            ui.add_space(14.0);
            ui.label(RichText::new("Live Activity Feed").size(14.5).strong().color(p.text));
            ui.add_space(8.0);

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
                            split_header_row(
                                ui,
                                285.0,
                                |ui| {
                                    status_dot_label(ui, p.risk_color(alert.risk_level), &alert.title);
                                },
                                |ui| {
                                    ui.label(RichText::new(&alert.timestamp).size(11.0).color(p.text_muted));
                                    if let Some(ref ap) = alert.path {
                                        if !ap.is_empty() {
                                            if ui.small_button("Trust").clicked() {
                                                trust_alert_path = Some(ap.clone());
                                            }
                                            if ui.small_button("Folder").clicked() {
                                                open_folder_path = Some(ap.clone());
                                            }
                                        }
                                    }
                                    if let Some(pid) = alert.pid {
                                        if ui.small_button("Inspect").clicked() {
                                            inspect_pid = Some(pid);
                                        }
                                    }
                                },
                            );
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
                            split_header_row(
                                ui,
                                135.0,
                                |ui| {
                                    wrapped_mono(ui, &rec.original_path, 11.5, p.text);
                                    ui.label(
                                        RichText::new(format!("{} · {}", rec.quarantined_at, rec.reason))
                                            .size(11.5)
                                            .color(p.text_secondary),
                                    );
                                },
                                |ui| {
                                    if ui.small_button("Delete").clicked() {
                                        delete_rec = Some(rec.clone());
                                    }
                                    if ui.small_button("Restore").clicked() {
                                        restore_rec = Some(rec.clone());
                                    }
                                },
                            );
                        });
                    }
                }
            });

            ui.add_space(18.0);
            split_header_row(
                ui,
                365.0,
                |ui| {
                    ui.label(RichText::new("Trusted Allowlist").size(14.5).strong().color(p.text));
                },
                |ui| {
                    if ui
                        .add_enabled(!self.manual_trust_input.trim().is_empty(), Button::new("Add Path"))
                        .clicked()
                    {
                        add_trusted = Some(self.manual_trust_input.trim().trim_matches('"').to_string());
                        self.manual_trust_input.clear();
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.manual_trust_input)
                            .hint_text("Manually add trusted executable path...")
                            .desired_width(265.0),
                    );
                },
            );
            ui.add_space(8.0);

            let mut paths: Vec<String> = self.allowlist.read().trusted_paths.iter().cloned().collect();
            paths.sort();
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
                            split_header_row(
                                ui,
                                80.0,
                                |ui| {
                                    wrapped_mono(ui, tp, 11.5, p.text_secondary);
                                },
                                |ui| {
                                    if ui.small_button("Remove").clicked() {
                                        remove_trusted = Some(tp.clone());
                                    }
                                },
                            );
                        });
                    }
                }
            });
        });

        if settings_changed {
            self.persist_settings();
        }
        if clear_feed {
            self.live_alerts.clear();
        }
        if let Some(pid) = inspect_pid {
            self.jump_to_process(pid);
        }
        if let Some(op) = open_folder_path {
            let _ = open_in_explorer(&op);
        }
        if let Some(tp) = trust_alert_path.or(add_trusted) {
            self.trust_process(&tp, "");
        }
        if let Some(tp) = remove_trusted {
            {
                let mut al = self.allowlist.write();
                al.trusted_paths.remove(&tp);
                let _ = save_allowlist(&al);
            }
            self.set_notice("Removed path from allowlist.", false);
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

    fn render_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        let mut settings_changed = false;
        let mut cleared_history = false;
        let mut open_data_err: Option<String> = None;
        let mut elevate_clicked = false;
        let is_admin = self.report.as_ref().map(|r| r.is_admin).unwrap_or(false);

        centered_page(ui, 820.0, |ui| {
            ui.label(RichText::new("Settings & Preferences").size(20.0).strong().color(p.text));
            ui.label(
                RichText::new("Preferences are saved automatically to %LOCALAPPDATA%\\SolusVeil\\settings.toml.")
                    .size(12.5)
                    .color(p.text_secondary),
            );
            ui.add_space(14.0);

            // Appearance & Startup
            panel_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Appearance & Startup").size(14.5).strong().color(p.text));
                ui.add_space(10.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Theme:").size(12.5).color(p.text_secondary));
                    segment_tab(ui, p, "Minimalist Frost", !self.settings.dark_mode, || {
                        self.settings.dark_mode = false;
                        settings_changed = true;
                    });
                    segment_tab(ui, p, "Soft Ink Dark", self.settings.dark_mode, || {
                        self.settings.dark_mode = true;
                        settings_changed = true;
                    });
                });

                ui.add_space(10.0);
                if ui
                    .checkbox(
                        &mut self.settings.auto_scan_on_startup,
                        "Run an automatic Quick Scan when SolusVeil launches",
                    )
                    .changed()
                {
                    settings_changed = true;
                }

                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Default Hook Probe Depth:").size(12.5).color(p.text_secondary));
                    for mode in [ProbeMode::Quick, ProbeMode::Standard, ProbeMode::Thorough] {
                        segment_tab(ui, p, mode.label(), self.settings.probe_mode == mode, || {
                            self.settings.probe_mode = mode;
                            settings_changed = true;
                        });
                    }
                });
            });

            ui.add_space(14.0);

            // Privileges & Storage
            panel_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Privileges & Local Data").size(14.5).strong().color(p.text));
                ui.add_space(10.0);

                split_header_row(
                    ui,
                    160.0,
                    |ui| {
                        status_dot_label(
                            ui,
                            if is_admin { p.safe } else { p.medium },
                            if is_admin {
                                "Running with Administrator privileges (full process & memory visibility)."
                            } else {
                                "Running as Standard User (protected system services are skipped)."
                            },
                        );
                    },
                    |ui| {
                        if !is_admin && ui.button("Restart as Admin").clicked() {
                            elevate_clicked = true;
                        }
                    },
                );

                ui.add_space(12.0);
                hairline_divider(ui, p);
                ui.add_space(12.0);

                ui.horizontal_wrapped(|ui| {
                    if ui.button("Open SolusVeil Data Folder").clicked() {
                        if let Err(e) = open_data_dir() {
                            open_data_err = Some(e);
                        }
                    }
                    if ui.button("Clear Scan History").clicked() {
                        clear_scan_history();
                        cleared_history = true;
                    }
                });

                ui.add_space(8.0);
                ui.label(
                    RichText::new("Keyboard Shortcuts:  Ctrl+K (Quick Actions)  ·  F5 (Quick Scan)  ·  Esc (Close Inspector / Dialog)")
                        .size(11.5)
                        .color(p.text_muted),
                );
            });
        });

        if settings_changed {
            self.persist_settings();
        }
        if cleared_history {
            self.scan_history.clear();
            self.set_notice("Cleared saved scan history.", false);
        }
        if let Some(e) = open_data_err {
            self.set_notice(e, true);
        }
        if elevate_clicked {
            match relaunch_as_admin() {
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(e) => self.set_notice(e, true),
            }
        }
    }

    fn render_command_palette(&mut self, ctx: &egui::Context, p: &Palette) {
        if !self.palette_open {
            return;
        }

        let mut close_now = false;
        let mut run_cmd: Option<&'static str> = None;
        let mut jump_pid: Option<u32> = None;

        egui::Window::new("Quick Actions")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, 72.0))
            .default_width(480.0)
            .max_width(480.0)
            .frame(
                Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.5_f32, p.accent.linear_multiply(0.75)))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(14)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.palette_query)
                            .hint_text("Type a command or running process name...")
                            .desired_width(ui.available_width() - 56.0),
                    );
                    resp.request_focus();
                    if ui.small_button("Esc").clicked() {
                        close_now = true;
                    }
                });

                ui.add_space(10.0);
                hairline_divider(ui, p);
                ui.add_space(6.0);

                let q = self.palette_query.trim().to_ascii_lowercase();
                let commands: &[(&str, &str, &str)] = &[
                    ("quick_scan", "Run Quick Scan", "F5"),
                    ("deep_scan", "Run Deep Scan (includes RWX memory)", "Scan"),
                    ("hook_probe", "Run Active Keyboard Hook Probe", "Probe"),
                    ("file_scanner", "Open File & Folder Scanner", "Tool"),
                    ("input_devices", "Inspect Hardware Keyboard Devices", "Audit"),
                    ("clear_clipboard", "Clear Windows Clipboard Now", "Guard"),
                    ("copy_summary", "Copy Security Summary to Clipboard", "Export"),
                    ("open_data", "Open SolusVeil Data & Reports Folder", "System"),
                    ("toggle_theme", "Toggle Dark / Light Theme", "Theme"),
                    ("settings", "Open Settings", "Config"),
                ];

                ScrollArea::vertical().max_height(310.0).show(ui, |ui| {
                    for &(id, title, tag) in commands {
                        if !q.is_empty() && !title.to_ascii_lowercase().contains(&q) {
                            continue;
                        }
                        if palette_row(ui, p, title, tag) {
                            run_cmd = Some(id);
                            close_now = true;
                        }
                    }

                    // Also match running processes when user types a query
                    if !q.is_empty() {
                        if let Some(rep) = &self.report {
                            let matches: Vec<_> = rep
                                .processes
                                .iter()
                                .filter(|pr| {
                                    pr.name.to_ascii_lowercase().contains(&q)
                                        || pr.pid.to_string().contains(&q)
                                })
                                .take(6)
                                .collect();
                            if !matches.is_empty() {
                                ui.add_space(6.0);
                                ui.label(RichText::new("RUNNING PROCESSES").size(10.5).color(p.text_muted));
                                ui.add_space(4.0);
                                for pr in matches {
                                    if palette_row(
                                        ui,
                                        p,
                                        &format!("{} (PID {})", pr.name, pr.pid),
                                        pr.risk_level.label(),
                                    ) {
                                        jump_pid = Some(pr.pid);
                                        close_now = true;
                                    }
                                }
                            }
                        }
                    }
                });
            });

        if close_now {
            self.palette_open = false;
        }
        if let Some(pid) = jump_pid {
            self.jump_to_process(pid);
        }
        if let Some(cmd) = run_cmd {
            match cmd {
                "quick_scan" => self.start_scan(false, ctx.clone()),
                "deep_scan" => self.start_scan(true, ctx.clone()),
                "hook_probe" => {
                    self.tab = NavTab::HookProbe;
                    self.start_hook_probe(self.settings.probe_mode, ctx.clone());
                }
                "file_scanner" => self.tab = NavTab::FileScanner,
                "input_devices" => {
                    self.tab = NavTab::Audit;
                    self.audit_section = AuditSection::InputDevices;
                }
                "clear_clipboard" => match clear_clipboard() {
                    Ok(()) => self.set_notice("Windows clipboard cleared.", false),
                    Err(e) => self.set_notice(e, true),
                },
                "copy_summary" => {
                    if let Some(rep) = &self.report {
                        let text = build_diagnostic_summary(rep, self.live_monitor.is_enabled());
                        ctx.copy_text(text);
                        self.set_notice("Copied security summary to clipboard.", false);
                    }
                }
                "open_data" => {
                    if let Err(e) = open_data_dir() {
                        self.set_notice(e, true);
                    }
                }
                "toggle_theme" => {
                    self.settings.dark_mode = !self.settings.dark_mode;
                    self.persist_settings();
                }
                "settings" => self.tab = NavTab::Settings,
                _ => {}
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
            PendingConfirm::Quarantine { pid, name, path, .. } => (
                "Quarantine file?",
                if pid.is_some() {
                    format!(
                        "SolusVeil will terminate '{}' and move '{}' into the locked Quarantine Vault so it cannot run. You can restore it later from Live Shield.",
                        name, path
                    )
                } else {
                    format!(
                        "SolusVeil will move '{}' into the locked Quarantine Vault so it cannot run. You can restore it later from Live Shield.",
                        path
                    )
                },
                "Quarantine",
            ),
        };

        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .max_width(420.0)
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
                } => match quarantine_file(&path, pid, &hash, &reason) {
                    Ok(_) => {
                        self.quarantine_items = list_quarantine();
                        self.file_results.retain(|f| !f.path.eq_ignore_ascii_case(&path));
                        self.selected_file_idx = None;
                        self.set_notice(format!("Quarantined '{}'.", path), false);
                        if pid.is_some() {
                            self.start_scan(false, ctx.clone());
                        }
                    }
                    Err(e) => self.set_notice(e, true),
                },
            }
        } else if keep_open {
            self.pending_confirm = Some(confirm);
        }
    }
}

fn sidebar_section_label(ui: &mut egui::Ui, p: &Palette, text: &str) {
    ui.add_space(2.0);
    ui.label(RichText::new(text).size(10.0).strong().color(p.text_muted));
    ui.add_space(3.0);
}

fn sidebar_item(
    ui: &mut egui::Ui,
    p: &Palette,
    icon: NavIcon,
    label: &str,
    active: bool,
    count: usize,
    on_click: impl FnOnce(),
) {
    let bg = if active { p.surface } else { Color32::TRANSPARENT };
    let stroke = if active {
        Stroke::new(1.0_f32, p.divider)
    } else {
        Stroke::NONE
    };
    let text_col = if active { p.text } else { p.text_secondary };
    let icon_col = if active { p.accent } else { p.text_muted };

    let resp = Frame::new()
        .fill(bg)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                draw_nav_icon(ui, icon, 15.0, icon_col);
                ui.add_space(3.0);
                ui.label(RichText::new(label).size(13.2).color(text_col));
                if count > 0 {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        pill_chip(ui, &count.to_string(), p.critical, p.critical_soft);
                    });
                }
            });
        })
        .response
        .interact(Sense::click());

    // Sleek 3px left accent indicator bar on the active item
    if active {
        let bar = egui::Rect::from_min_size(
            egui::pos2(resp.rect.min.x, resp.rect.min.y + 6.0),
            egui::vec2(3.0, (resp.rect.height() - 12.0).max(8.0)),
        );
        ui.painter().rect_filled(bar, CornerRadius::same(2), p.accent);
    } else if resp.hovered() {
        ui.painter().rect_filled(
            resp.rect,
            CornerRadius::same(7),
            p.surface_hover.linear_multiply(0.55),
        );
    }
    if resp.clicked() {
        on_click();
    }
}

fn segment_tab(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    active: bool,
    on_click: impl FnOnce(),
) {
    let fill = if active { p.surface_elevated } else { Color32::TRANSPARENT };
    let text_col = if active { p.text } else { p.text_secondary };
    if ui
        .add(
            Button::new(RichText::new(label).size(12.0).color(text_col))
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

fn clickable_stat_card(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    value: &str,
    sub: String,
    sub_col: Color32,
) -> bool {
    let resp = inset_card_frame(p)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical(|ui| {
                ui.label(RichText::new(label).size(11.0).color(p.text_muted));
                ui.add_space(3.0);
                ui.label(RichText::new(value).size(19.0).strong().color(p.text));
                ui.label(RichText::new(sub).size(11.2).color(sub_col));
            });
        })
        .response
        .interact(Sense::click());

    if resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            CornerRadius::same(9),
            Stroke::new(1.0_f32, p.accent.linear_multiply(0.75)),
            egui::StrokeKind::Inside,
        );
    }
    resp.clicked()
}

fn palette_row(ui: &mut egui::Ui, p: &Palette, title: &str, badge: &str) -> bool {
    let resp = Frame::new()
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            split_header_row(
                ui,
                72.0,
                |ui| {
                    ui.label(RichText::new(title).size(12.5).color(p.text));
                },
                |ui| {
                    pill_chip(ui, badge, p.text_secondary, p.surface_elevated);
                },
            );
        })
        .response
        .interact(Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(
            resp.rect,
            CornerRadius::same(6),
            p.accent_soft,
        );
    }
    resp.clicked()
}

fn process_row(ui: &mut egui::Ui, p: &Palette, item: &ProcessFinding, selected: bool) -> bool {
    let bg = if selected { p.surface_elevated } else { Color32::TRANSPARENT };
    let col = p.risk_color(item.risk_level);

    let resp = Frame::new()
        .fill(bg)
        .inner_margin(Margin::symmetric(16, 11))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            split_header_row(
                ui,
                110.0,
                |ui| {
                    ui.horizontal_wrapped(|ui| {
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
                },
                |ui| {
                    if item.risk_score > 0 {
                        ui.label(
                            RichText::new(format!("{}", item.risk_score))
                                .size(12.0)
                                .color(p.text_muted),
                        );
                    }
                    status_dot_label(ui, col, item.risk_level.label());
                },
            );
        })
        .response
        .interact(Sense::click());

    if resp.hovered() && !selected {
        ui.painter().rect_filled(
            resp.rect,
            CornerRadius::ZERO,
            p.surface_hover.linear_multiply(0.45),
        );
    }

    resp.clicked()
}

fn detail_line_copyable(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    value: &str,
    copyable: bool,
) -> Option<(String, String)> {
    let mut copied = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(11.0).color(p.text_muted));
        if copyable {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Copy").clicked() {
                    copied = Some((label.to_string(), value.to_string()));
                }
            });
        }
    });
    wrapped_mono(ui, value, 11.2, p.text_secondary);
    ui.add_space(6.0);
    copied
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
