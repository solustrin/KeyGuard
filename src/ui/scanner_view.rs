use crate::actions::{format_bytes, user_downloads_dir, user_startup_dir, user_temp_dir};
use crate::models::{FileScanItem, FileScanProgress, RiskLevel};
use crate::ui::theme::{
    hairline_divider, help_tip, list_frame, panel_frame, pill_chip, risk_score_bar,
    split_header_row, status_dot_label, wrapped_mono, Palette,
};
use egui::{
    Align, Button, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense,
    Stroke, Vec2,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileFilter {
    All,
    Flagged,
    Clean,
}

pub enum FileScannerAction {
    ScanPath(String),
    BrowseFile,
    BrowseFolder,
    ClearResults,
    SelectIndex(Option<usize>),
    QuarantineFile {
        path: String,
        name: String,
        hash: String,
        reason: String,
    },
    TrustFile {
        path: String,
        hash: String,
    },
    OpenFolder(String),
    CopyText(String, String),
    OpenVirusTotal(String),
}

#[allow(clippy::too_many_arguments)]
pub fn render_file_scanner_view(
    ui: &mut egui::Ui,
    p: &Palette,
    path_input: &mut String,
    filter: &mut FileFilter,
    scanning: bool,
    progress: Option<&FileScanProgress>,
    results: &[FileScanItem],
    selected_idx: Option<usize>,
) -> Vec<FileScannerAction> {
    let mut actions = Vec::new();

    // Header
    split_header_row(
        ui,
        115.0,
        |ui| {
            ui.label(
                RichText::new("File & Folder Scanner")
                    .size(20.0)
                    .strong()
                    .color(p.text),
            );
            ui.label(
                RichText::new("Inspect any downloaded executable, DLL, or script (.exe, .dll, .py, .ps1, .vbs, .ahk) before running it — or drag & drop files anywhere onto this window.")
                    .size(12.5)
                    .color(p.text_secondary),
            );
        },
        |ui| {
            if !results.is_empty() && ui.button("Clear Results").clicked() {
                actions.push(FileScannerAction::ClearResults);
            }
        },
    );

    ui.add_space(12.0);

    // Input & Quick Targets Card
    panel_frame(p).show(ui, |ui| {
        ui.set_width(ui.available_width());

        ui.horizontal_wrapped(|ui| {
            let input_w = (ui.available_width() - 348.0).max(200.0);
            let resp = ui.add(
                egui::TextEdit::singleline(path_input)
                    .hint_text("Paste a file or folder path, or drag & drop onto SolusVeil...")
                    .desired_width(input_w),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let trimmed = path_input.trim().trim_matches('"').to_string();
                if !trimmed.is_empty() && !scanning {
                    actions.push(FileScannerAction::ScanPath(trimmed));
                }
            }

            let scan_btn = Button::new(
                RichText::new(if scanning { "Scanning..." } else { "Scan Target" })
                    .size(12.5)
                    .color(Color32::WHITE),
            )
            .fill(if scanning { p.text_muted } else { p.accent })
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(92.0, 28.0));

            if ui
                .add_enabled(!scanning && !path_input.trim().is_empty(), scan_btn)
                .clicked()
            {
                let trimmed = path_input.trim().trim_matches('"').to_string();
                actions.push(FileScannerAction::ScanPath(trimmed));
            }

            if ui
                .add_enabled(!scanning, Button::new("Browse File"))
                .clicked()
            {
                actions.push(FileScannerAction::BrowseFile);
            }

            if ui
                .add_enabled(!scanning, Button::new("Browse Folder"))
                .clicked()
            {
                actions.push(FileScannerAction::BrowseFolder);
            }
        });

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Quick Scan Folders:").size(12.0).color(p.text_muted));
            if let Some(dl) = user_downloads_dir() {
                if ui.add_enabled(!scanning, Button::new("Downloads")).clicked() {
                    *path_input = dl.clone();
                    actions.push(FileScannerAction::ScanPath(dl));
                }
            }
            let tmp = user_temp_dir();
            if ui.add_enabled(!scanning, Button::new("User Temp")).clicked() {
                *path_input = tmp.clone();
                actions.push(FileScannerAction::ScanPath(tmp));
            }
            if let Some(st) = user_startup_dir() {
                if ui.add_enabled(!scanning, Button::new("Startup Folder")).clicked() {
                    *path_input = st.clone();
                    actions.push(FileScannerAction::ScanPath(st));
                }
            }
            help_tip(
                ui,
                p,
                "Folder scans recursively inspect up to 400 executables, DLLs, and scripts (.exe, .dll, .scr, .sys, .py, .pyw, .ps1, .vbs, .js, .ahk, .bat, .cmd) up to 4 folders deep.",
            );
        });

        if scanning {
            ui.add_space(12.0);
            if let Some(prog) = progress {
                let frac = if prog.total == 0 {
                    0.15
                } else {
                    (prog.scanned as f32 / prog.total as f32).clamp(0.05, 1.0)
                };
                ui.horizontal(|ui| {
                    status_dot_label(
                        ui,
                        p.accent,
                        &format!("Inspecting ({}/{}) — {}", prog.scanned, prog.total, prog.current_file),
                    );
                });
                ui.add_space(6.0);
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_height(5.0)
                        .fill(p.accent)
                        .corner_radius(CornerRadius::same(99)),
                );
            }
        }
    });

    ui.add_space(14.0);

    // Filter + Summary bar when results exist
    if results.is_empty() && !scanning {
        panel_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.add_space(18.0);
                ui.label(
                    RichText::new("Drop any file or folder here to inspect it")
                        .size(15.0)
                        .strong()
                        .color(p.text),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "SolusVeil analyzes Authenticode signatures, PE import tables, script keylogging patterns, webhook exfiltration URLs, code-section entropy, and computes BLAKE3 + SHA-256 hashes.",
                    )
                    .size(12.0)
                    .color(p.text_secondary),
                );
                ui.add_space(18.0);
            });
        });
        return actions;
    }

    let flagged_cnt = results
        .iter()
        .filter(|r| !r.is_trusted_by_user && r.risk_level >= RiskLevel::Medium)
        .count();
    let clean_cnt = results.len().saturating_sub(flagged_cnt);

    ui.horizontal(|ui| {
        filter_pill(ui, p, &format!("All ({})", results.len()), *filter == FileFilter::All, || {
            *filter = FileFilter::All;
        });
        filter_pill(ui, p, &format!("Flagged ({})", flagged_cnt), *filter == FileFilter::Flagged, || {
            *filter = FileFilter::Flagged;
        });
        filter_pill(ui, p, &format!("Clean ({})", clean_cnt), *filter == FileFilter::Clean, || {
            *filter = FileFilter::Clean;
        });
    });

    ui.add_space(10.0);

    let visible: Vec<(usize, &FileScanItem)> = results
        .iter()
        .enumerate()
        .filter(|(_, item)| match *filter {
            FileFilter::All => true,
            FileFilter::Flagged => !item.is_trusted_by_user && item.risk_level >= RiskLevel::Medium,
            FileFilter::Clean => item.is_trusted_by_user || item.risk_level < RiskLevel::Medium,
        })
        .collect();

    let selected_item = selected_idx.and_then(|i| results.get(i));
    let avail = ui.available_width();
    let inspector_w = 400.0_f32.min(avail * 0.45);
    let list_w = if selected_item.is_some() {
        (avail - inspector_w - 16.0).max(280.0)
    } else {
        avail
    };

    ui.horizontal_top(|ui| {
        // Left list
        ui.allocate_ui_with_layout(
            Vec2::new(list_w, ui.available_height().max(320.0)),
            Layout::top_down(Align::Min),
            |ui| {
                if visible.is_empty() {
                    panel_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("No scanned files match this filter.")
                                .size(12.5)
                                .color(p.text_secondary),
                        );
                    });
                } else {
                    list_frame(p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ScrollArea::vertical().id_salt("file_scan_list").show(ui, |ui| {
                            for (row_i, (orig_idx, item)) in visible.iter().enumerate() {
                                if row_i > 0 {
                                    hairline_divider(ui, p);
                                }
                                let is_sel = selected_idx == Some(*orig_idx);
                                if file_scan_row(ui, p, item, is_sel) {
                                    actions.push(FileScannerAction::SelectIndex(Some(*orig_idx)));
                                }
                            }
                        });
                    });
                }
            },
        );

        // Right Inspector
        if let Some(item) = selected_item {
            ui.add_space(16.0);
            ui.allocate_ui_with_layout(
                Vec2::new(inspector_w, ui.available_height().max(320.0)),
                Layout::top_down(Align::Min),
                |ui| {
                    render_file_inspector(ui, p, item, &mut actions);
                },
            );
        }
    });

    actions
}

fn filter_pill(ui: &mut egui::Ui, p: &Palette, label: &str, active: bool, on_click: impl FnOnce()) {
    let fill = if active { p.surface_hover } else { Color32::TRANSPARENT };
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

fn file_scan_row(ui: &mut egui::Ui, p: &Palette, item: &FileScanItem, selected: bool) -> bool {
    let col = p.risk_color(item.risk_level);
    let bg = if selected { p.surface_hover } else { Color32::TRANSPARENT };
    let resp = Frame::new()
        .fill(bg)
        .inner_margin(Margin::symmetric(16, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            split_header_row(
                ui,
                110.0,
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&item.file_name).size(13.5).strong().color(p.text));
                        ui.label(
                            RichText::new(format_bytes(item.file_size))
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
                        RichText::new(&item.summary)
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

fn render_file_inspector(
    ui: &mut egui::Ui,
    p: &Palette,
    item: &FileScanItem,
    actions: &mut Vec<FileScannerAction>,
) {
    let col = p.risk_color(item.risk_level);
    panel_frame(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ScrollArea::vertical().id_salt("file_inspector").show(ui, |ui| {
            split_header_row(
                ui,
                56.0,
                |ui| {
                    ui.label(RichText::new(&item.file_name).size(16.5).strong().color(p.text));
                    ui.horizontal_wrapped(|ui| {
                        status_dot_label(
                            ui,
                            col,
                            &format!("{} ({}/100)", item.risk_level.label(), item.risk_score),
                        );
                        ui.label(
                            RichText::new(format!("· {}", format_bytes(item.file_size)))
                                .size(12.0)
                                .color(p.text_muted),
                        );
                    });
                },
                |ui| {
                    if ui.small_button("Close").clicked() {
                        actions.push(FileScannerAction::SelectIndex(None));
                    }
                },
            );

            ui.add_space(8.0);
            risk_score_bar(ui, p, item.risk_score, item.risk_level);
            ui.add_space(8.0);

            ui.label(
                RichText::new(item.signature.short_label())
                    .size(12.0)
                    .color(p.text_secondary),
            );

            // Capability chips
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
            if !item.pe_summary.clipboard_apis.is_empty() {
                caps.push(("Clipboard", p.accent, p.accent_soft));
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
                        Button::new(RichText::new("Quarantine").color(Color32::WHITE))
                            .fill(p.critical)
                            .stroke(Stroke::NONE),
                    )
                    .clicked()
                {
                    actions.push(FileScannerAction::QuarantineFile {
                        path: item.path.clone(),
                        name: item.file_name.clone(),
                        hash: item.blake3_hash.clone(),
                        reason: item.summary.clone(),
                    });
                }
                if !item.is_trusted_by_user && ui.button("Trust").clicked() {
                    actions.push(FileScannerAction::TrustFile {
                        path: item.path.clone(),
                        hash: item.blake3_hash.clone(),
                    });
                }
                if ui.button("Open Folder").clicked() {
                    actions.push(FileScannerAction::OpenFolder(item.path.clone()));
                }
                if !item.sha256_hash.is_empty() && ui.button("VirusTotal").clicked() {
                    actions.push(FileScannerAction::OpenVirusTotal(item.sha256_hash.clone()));
                }
            });

            ui.add_space(12.0);
            hairline_divider(ui, p);
            ui.add_space(10.0);

            ui.label(RichText::new("Findings").size(13.0).strong().color(p.text));
            ui.add_space(6.0);
            if item.evidence.is_empty() {
                ui.label(
                    RichText::new("No keylogging indicators detected in this file.")
                        .size(12.0)
                        .color(p.safe),
                );
            } else {
                for ev in &item.evidence {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&ev.tag).size(12.5).strong().color(p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(RichText::new(format!("+{}", ev.weight)).size(11.5).color(col));
                        });
                    });
                    ui.label(RichText::new(&ev.detail).size(12.0).color(p.text_secondary));
                    ui.add_space(6.0);
                }
            }

            ui.add_space(8.0);
            hairline_divider(ui, p);
            ui.add_space(10.0);

            ui.label(RichText::new("File Metadata & Hashes").size(13.0).strong().color(p.text));
            ui.add_space(6.0);

            copyable_field(ui, p, "Path", &item.path, actions);
            if !item.sha256_hash.is_empty() {
                copyable_field(ui, p, "SHA-256", &item.sha256_hash, actions);
            }
            if !item.blake3_hash.is_empty() {
                copyable_field(ui, p, "BLAKE3", &item.blake3_hash, actions);
            }
            ui.label(RichText::new("Entropy").size(11.0).color(p.text_muted));
            ui.label(
                RichText::new(format!("{:.2} / 8.00", item.pe_summary.max_section_entropy))
                    .monospace()
                    .size(11.5)
                    .color(p.text_secondary),
            );
        });
    });
}

fn copyable_field(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    value: &str,
    actions: &mut Vec<FileScannerAction>,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(11.0).color(p.text_muted));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.small_button("Copy").clicked() {
                actions.push(FileScannerAction::CopyText(
                    label.to_string(),
                    value.to_string(),
                ));
            }
        });
    });
    wrapped_mono(ui, value, 11.0, p.text_secondary);
    ui.add_space(6.0);
}
