use crate::actions::format_bytes;
use crate::detector::hook_probe::LATENCY_ANOMALY_THRESHOLD_US;
use crate::models::{HookProbeResult, ProbeMode, ProbeProgress, RiskLevel};
use crate::ui::theme::{
    draw_check_icon, draw_latency_chart, hairline_divider, help_tip, info_callout_frame,
    inset_card_frame, list_frame, panel_frame, pill_chip, split_header_row, status_dot_label,
    wrapped_mono, Palette,
};
use egui::{Align, Button, Color32, CornerRadius, Frame, Layout, Margin, RichText, Stroke, Vec2};

pub enum ProbeAction {
    RunProbe(ProbeMode),
    ChangeMode(ProbeMode),
    ToggleGuide,
    CopyProbeSummary,
    InspectPid(u32),
    TrustPath(String),
    OpenFolder(String),
    TerminatePid { pid: u32, name: String },
}

pub fn render_hook_probe_view(
    ui: &mut egui::Ui,
    p: &Palette,
    probing: bool,
    probe_mode: ProbeMode,
    probe_progress: Option<&ProbeProgress>,
    current_result: Option<&HookProbeResult>,
    probe_history: &[HookProbeResult],
    show_guide: bool,
) -> Vec<ProbeAction> {
    let mut actions = Vec::new();

    // Header row (strictly split so subtitle wraps and never collides with buttons)
    split_header_row(
        ui,
        232.0,
        |ui| {
            ui.label(
                RichText::new("Active Keyboard Hook Probe")
                    .size(20.0)
                    .strong()
                    .color(p.text),
            );
            ui.label(
                RichText::new("Tests your Windows keyboard pipeline live to catch stealth hooks or hidden apps reacting to keystrokes.")
                    .size(12.5)
                    .color(p.text_secondary),
            );
        },
        |ui| {
            let run_btn = Button::new(
                RichText::new(if probing { "Running Probe..." } else { "Run Hook Probe" })
                    .size(13.0)
                    .color(Color32::WHITE),
            )
            .fill(if probing { p.text_muted } else { p.accent })
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
            .min_size(Vec2::new(124.0, 34.0));

            if ui.add_enabled(!probing, run_btn).clicked() {
                actions.push(ProbeAction::RunProbe(probe_mode));
            }

            let guide_label = if show_guide { "Hide Guide" } else { "How It Works" };
            if ui
                .add(
                    Button::new(RichText::new(guide_label).size(12.0).color(p.text_secondary))
                        .fill(p.surface)
                        .stroke(Stroke::new(1.0_f32, p.divider))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(88.0, 34.0)),
                )
                .clicked()
            {
                actions.push(ProbeAction::ToggleGuide);
            }
        },
    );

    ui.add_space(12.0);

    // Probe Depth / Mode Selector bar (buttons on row 1, tip cleanly on row 2 — zero overlap)
    panel_frame(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Probe Depth:").size(12.5).strong().color(p.text));
            ui.add_space(2.0);
            for mode in [ProbeMode::Quick, ProbeMode::Standard, ProbeMode::Thorough] {
                let active = probe_mode == mode;
                let btn = Button::new(
                    RichText::new(format!("{} · {}", mode.label(), mode.est_seconds()))
                        .size(12.0)
                        .color(if active { p.text } else { p.text_secondary }),
                )
                .fill(if active { p.accent_soft } else { Color32::TRANSPARENT })
                .stroke(Stroke::new(
                    1.0_f32,
                    if active { p.accent } else { p.divider },
                ))
                .corner_radius(CornerRadius::same(6));

                if ui.add_enabled(!probing, btn).clicked() {
                    actions.push(ProbeAction::ChangeMode(mode));
                }
            }
            help_tip(
                ui,
                p,
                "Quick (2 rounds) is great for a fast sanity check. Standard (3 rounds) balances speed and accuracy. Thorough (5 rounds) filters out noisy background apps when your PC is busy.",
            );
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new("Tip: Avoid typing for 1–2 seconds while running for the cleanest readings.")
                .size(11.5)
                .color(p.text_muted),
        );
    });

    // Live Progress Panel while running
    if probing {
        ui.add_space(12.0);
        panel_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let (stage, detail, frac) = if let Some(prog) = probe_progress {
                (prog.stage.as_str(), prog.detail.as_str(), prog.fraction)
            } else {
                (
                    "Running active hook probe...",
                    "Sampling baseline activity and dispatching invisible test keystrokes...",
                    0.15,
                )
            };

            ui.horizontal(|ui| {
                status_dot_label(ui, p.accent, stage);
                if let Some(prog) = probe_progress {
                    if prog.round > 0 && prog.total_rounds > 0 {
                        pill_chip(
                            ui,
                            &format!("Round {}/{}", prog.round, prog.total_rounds),
                            p.accent,
                            p.accent_soft,
                        );
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{:.0}%", frac * 100.0))
                            .size(12.0)
                            .color(p.text_muted),
                    );
                });
            });
            ui.add_space(4.0);
            ui.label(RichText::new(detail).size(12.0).color(p.text_secondary));
            ui.add_space(10.0);
            ui.add(
                egui::ProgressBar::new(frac)
                    .desired_height(6.0)
                    .fill(p.accent)
                    .corner_radius(CornerRadius::same(99)),
            );
        });
    }

    // Plain-English "How It Works" Educational Guide
    if show_guide || current_result.is_none() {
        ui.add_space(14.0);
        panel_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            split_header_row(
                ui,
                195.0,
                |ui| {
                    ui.label(
                        RichText::new("What does the Active Hook Probe actually do?")
                            .size(14.5)
                            .strong()
                            .color(p.text),
                    );
                },
                |ui| {
                    pill_chip(ui, "100% Safe · Never types text", p.safe, p.safe_soft);
                },
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Static file scans check what an app is capable of, while the Active Hook Probe tests how your PC behaves right now when keystrokes flow through Windows. It works in three quick steps:",
                )
                .size(12.0)
                .color(p.text_secondary),
            );
            ui.add_space(12.0);

            ui.columns(3, |cols| {
                step_card(
                    &mut cols[0],
                    p,
                    "1",
                    "Quiet Baseline",
                    "SolusVeil watches every running process's normal CPU and disk writes for ~180 ms while no test keys are sent. This filters out normal background activity from browsers or games.",
                );
                step_card(
                    &mut cols[1],
                    p,
                    "2",
                    "Invisible Test Keys",
                    "Sends bursts of VK_NONAME (0xFC) — an unassigned Windows key code. It passes through every low-level keyboard hook, but never types letters, triggers hotkeys, or interrupts your apps.",
                );
                step_card(
                    &mut cols[2],
                    p,
                    "3",
                    "Latency & Reaction Check",
                    "Measures how long Windows takes to deliver each key (in microseconds) and checks if any hidden app repeatedly writes to disk or spikes CPU in lockstep with the bursts.",
                );
            });

            ui.add_space(12.0);
            hairline_divider(ui, p);
            ui.add_space(10.0);

            ui.label(
                RichText::new("How to read the numbers")
                    .size(12.5)
                    .strong()
                    .color(p.text),
            );
            ui.add_space(6.0);
            ui.columns(3, |cols| {
                legend_item(
                    &mut cols[0],
                    p,
                    p.safe,
                    "Under 500 µs (0.5 ms)",
                    "Clean, instant Windows dispatch.",
                );
                legend_item(
                    &mut cols[1],
                    p,
                    p.low,
                    "500 – 2,500 µs",
                    "Normal with overlays, macro tools, or moderate CPU load.",
                );
                legend_item(
                    &mut cols[2],
                    p,
                    p.medium,
                    "Over 2,500 µs (P95)",
                    "Elevated hook delay — worth checking overlays or hooks.",
                );
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("P95 Latency means 95% of test keystrokes finished faster than this number — it ignores a single random OS hiccup while catching sustained hook delays.")
                    .size(11.5)
                    .color(p.text_muted),
            );
        });
    }

    // Results Section
    if let Some(hp) = current_result {
        ui.add_space(14.0);

        let risk_col = p.risk_color(hp.risk_level);
        let verdict_tint = match hp.risk_level {
            RiskLevel::Safe | RiskLevel::Low => p.safe_soft,
            RiskLevel::Medium => p.medium_soft,
            RiskLevel::High | RiskLevel::Critical => p.critical_soft,
        };

        // Verdict + KPIs + Latency Chart Card
        panel_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());

            // Verdict callout
            info_callout_frame(p, verdict_tint).show(ui, |ui| {
                ui.set_width(ui.available_width());
                split_header_row(
                    ui,
                    125.0,
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            status_dot_label(ui, risk_col, hp.risk_level.label());
                            pill_chip(ui, &hp.health_grade, risk_col, p.surface);
                        });
                        ui.add_space(3.0);
                        ui.label(RichText::new(&hp.verdict).size(13.0).strong().color(p.text));
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "Completed {} · {} mode ({} rounds) · {:.2}s · watched {} processes",
                                hp.timestamp,
                                hp.mode_label,
                                hp.rounds,
                                hp.duration_ms as f64 / 1000.0,
                                hp.monitored_processes
                            ))
                            .size(11.5)
                            .color(p.text_secondary),
                        );
                    },
                    |ui| {
                        if ui.small_button("Copy Summary").clicked() {
                            actions.push(ProbeAction::CopyProbeSummary);
                        }
                    },
                );
            });

            ui.add_space(14.0);

            // 4 Inset KPI Metrics
            ui.columns(4, |cols| {
                metric_box(
                    &mut cols[0],
                    p,
                    "Median Latency (P50)",
                    &format!("{:.0} µs", hp.median_latency_us),
                    &format!("Avg {:.0} µs ({:.2} ms)", hp.avg_latency_us, hp.avg_latency_us / 1000.0),
                    p.text_secondary,
                );
                metric_box(
                    &mut cols[1],
                    p,
                    "P95 Latency",
                    &format!("{:.0} µs", hp.p95_latency_us),
                    if hp.latency_anomaly {
                        "Sustained delay"
                    } else {
                        "Healthy range"
                    },
                    if hp.latency_anomaly { p.medium } else { p.safe },
                );
                metric_box(
                    &mut cols[2],
                    p,
                    "Spread / Peak",
                    &format!("{:.0} µs", hp.jitter_us),
                    &format!("Peak {:.0} µs · {}/{} keys", hp.max_latency_us, hp.probe_events_received, hp.probe_events_sent),
                    p.text_secondary,
                );
                metric_box(
                    &mut cols[3],
                    p,
                    "Reactive Suspects",
                    &hp.suspects.len().to_string(),
                    if hp.suspects.is_empty() {
                        "No hidden listeners"
                    } else {
                        "Review processes below"
                    },
                    if hp.suspects.is_empty() { p.safe } else { p.critical },
                );
            });

            ui.add_space(16.0);

            // Interactive Latency Chart with Round Dividers & Median Line
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Keystroke Dispatch Latency Timeline")
                        .size(13.0)
                        .strong()
                        .color(p.text),
                );
                help_tip(
                    ui,
                    p,
                    "Each vertical bar is one harmless VK_NONAME test keystroke sent through Windows, grouped by round (R1, R2, R3...). The blue line marks your median latency and the amber line marks the 2500 µs warning threshold.",
                );
            });
            ui.add_space(6.0);
            draw_latency_chart(
                ui,
                p,
                &hp.latency_samples_us,
                hp.median_latency_us,
                LATENCY_ANOMALY_THRESHOLD_US,
                hp.events_per_round,
                142.0,
            );
        });

        ui.add_space(14.0);

        // Suspects List (with Quiet vs Burst telemetry + Direct Actions!)
        if !hp.suspects.is_empty() {
            ui.label(
                RichText::new(format!("Processes That Reacted to Keystrokes ({})", hp.suspects.len()))
                    .size(14.5)
                    .strong()
                    .color(p.text),
            );
            ui.add_space(6.0);

            list_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                for (idx, s) in hp.suspects.iter().enumerate() {
                    if idx > 0 {
                        hairline_divider(ui, p);
                    }
                    let accent = if s.is_signed { p.medium } else { p.critical };
                    Frame::new()
                        .inner_margin(Margin::symmetric(16, 12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            split_header_row(
                                ui,
                                265.0,
                                |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        status_dot_label(
                                            ui,
                                            accent,
                                            if s.is_signed { "Signed Listener" } else { "Unsigned Suspect" },
                                        );
                                        pill_chip(
                                            ui,
                                            &format!("{} confidence", s.confidence),
                                            accent,
                                            if s.is_signed { p.medium_soft } else { p.critical_soft },
                                        );
                                        ui.label(RichText::new(&s.name).size(14.0).strong().color(p.text));
                                        ui.label(
                                            RichText::new(format!("PID {} · {}", s.pid, s.signature_label))
                                                .size(11.5)
                                                .color(p.text_muted),
                                        );
                                    });
                                },
                                |ui| {
                                    if ui
                                        .add(
                                            Button::new(RichText::new("End").size(11.5).color(Color32::WHITE))
                                                .fill(p.critical)
                                                .stroke(Stroke::NONE),
                                        )
                                        .clicked()
                                    {
                                        actions.push(ProbeAction::TerminatePid {
                                            pid: s.pid,
                                            name: s.name.clone(),
                                        });
                                    }
                                    if !s.path.is_empty() && ui.small_button("Trust").clicked() {
                                        actions.push(ProbeAction::TrustPath(s.path.clone()));
                                    }
                                    if !s.path.is_empty() && ui.small_button("Folder").clicked() {
                                        actions.push(ProbeAction::OpenFolder(s.path.clone()));
                                    }
                                    if ui.small_button("Inspect").clicked() {
                                        actions.push(ProbeAction::InspectPid(s.pid));
                                    }
                                },
                            );

                            ui.add_space(6.0);
                            ui.label(RichText::new(&s.reason).size(12.0).color(p.text_secondary));
                            ui.add_space(6.0);

                            // Quiet vs Burst Telemetry pills
                            ui.horizontal_wrapped(|ui| {
                                pill_chip(
                                    ui,
                                    &format!(
                                        "Disk Writes: {} ops ({}) burst vs {} quiet",
                                        s.io_write_ops_delta,
                                        format_bytes(s.io_write_bytes_delta),
                                        s.quiet_io_ops
                                    ),
                                    p.text_secondary,
                                    p.surface_hover,
                                );
                                pill_chip(
                                    ui,
                                    &format!(
                                        "CPU: {:.1} ms burst vs {:.1} ms quiet",
                                        s.cpu_delta_ms, s.quiet_cpu_ms
                                    ),
                                    p.text_secondary,
                                    p.surface_hover,
                                );
                                pill_chip(
                                    ui,
                                    &format!(
                                        "Correlated: {}/{} IO · {}/{} CPU rounds",
                                        s.correlated_io_rounds,
                                        s.total_rounds,
                                        s.correlated_cpu_rounds,
                                        s.total_rounds
                                    ),
                                    accent,
                                    if s.is_signed { p.medium_soft } else { p.critical_soft },
                                );
                                if !s.keylog_apis.is_empty() {
                                    pill_chip(
                                        ui,
                                        &format!("APIs: {}", s.keylog_apis.join(", ")),
                                        p.critical,
                                        p.critical_soft,
                                    );
                                }
                            });

                            ui.add_space(4.0);
                            wrapped_mono(ui, &s.path, 11.0, p.text_muted);
                        });
                }
            });

            ui.add_space(14.0);
        }

        // Plain-English Breakdown: What Happened + Recommended Next Steps
        panel_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.columns(2, |cols| {
                cols[0].label(
                    RichText::new("What this probe checked")
                        .size(13.5)
                        .strong()
                        .color(p.text),
                );
                cols[0].add_space(6.0);
                for line in &hp.what_happened {
                    cols[0].horizontal_top(|ui| {
                        ui.add_space(1.0);
                        draw_check_icon(ui, 13.0, p.safe);
                        ui.label(RichText::new(line).size(12.0).color(p.text_secondary));
                    });
                    cols[0].add_space(5.0);
                }

                cols[1].label(
                    RichText::new("Recommended next steps")
                        .size(13.5)
                        .strong()
                        .color(p.text),
                );
                cols[1].add_space(6.0);
                for (i, rec) in hp.recommendations.iter().enumerate() {
                    cols[1].horizontal_top(|ui| {
                        ui.label(
                            RichText::new(format!("{}.", i + 1))
                                .size(12.0)
                                .strong()
                                .color(p.accent),
                        );
                        ui.label(RichText::new(rec).size(12.0).color(p.text_secondary));
                    });
                    cols[1].add_space(5.0);
                }
            });

            // Per-round table
            if !hp.round_summaries.is_empty() {
                ui.add_space(10.0);
                hairline_divider(ui, p);
                ui.add_space(10.0);
                egui::CollapsingHeader::new(
                    RichText::new(format!("Per-Round Timing Breakdown ({} rounds)", hp.round_summaries.len()))
                        .size(12.5)
                        .color(p.text_secondary),
                )
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    egui::Grid::new("probe_rounds_grid")
                        .num_columns(5)
                        .spacing([24.0, 6.0])
                        .striped(true)
                        .show(ui, |ui| {
                            ui.label(RichText::new("Round").size(11.5).strong().color(p.text_muted));
                            ui.label(RichText::new("Events").size(11.5).strong().color(p.text_muted));
                            ui.label(RichText::new("Avg Latency").size(11.5).strong().color(p.text_muted));
                            ui.label(RichText::new("P95 Latency").size(11.5).strong().color(p.text_muted));
                            ui.label(RichText::new("Peak Latency").size(11.5).strong().color(p.text_muted));
                            ui.end_row();

                            for r in &hp.round_summaries {
                                ui.label(RichText::new(format!("Round {}", r.round)).size(12.0).color(p.text));
                                ui.label(
                                    RichText::new(format!("{}/{}", r.events_received, r.events_sent))
                                        .size(12.0)
                                        .color(p.text_secondary),
                                );
                                ui.label(
                                    RichText::new(format!("{:.0} µs", r.avg_latency_us))
                                        .monospace()
                                        .size(12.0)
                                        .color(p.text_secondary),
                                );
                                let p95_col = if r.p95_latency_us > LATENCY_ANOMALY_THRESHOLD_US {
                                    p.medium
                                } else {
                                    p.safe
                                };
                                ui.label(
                                    RichText::new(format!("{:.0} µs", r.p95_latency_us))
                                        .monospace()
                                        .size(12.0)
                                        .color(p95_col),
                                );
                                ui.label(
                                    RichText::new(format!("{:.0} µs", r.max_latency_us))
                                        .monospace()
                                        .size(12.0)
                                        .color(p.text_secondary),
                                );
                                ui.end_row();
                            }
                        });
                });
            }
        });
    }

    // Session Probe History (useful to compare before/after closing an overlay or macro tool)
    if probe_history.len() > 1 {
        ui.add_space(14.0);
        ui.label(
            RichText::new("Session Probe History (Compare Runs)")
                .size(13.5)
                .strong()
                .color(p.text),
        );
        ui.add_space(6.0);
        list_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            for (idx, run) in probe_history.iter().take(6).enumerate() {
                if idx > 0 {
                    hairline_divider(ui, p);
                }
                Frame::new()
                    .inner_margin(Margin::symmetric(16, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        split_header_row(
                            ui,
                            270.0,
                            |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    status_dot_label(ui, p.risk_color(run.risk_level), run.risk_level.label());
                                    ui.label(
                                        RichText::new(format!("{} · {} mode", run.timestamp, run.mode_label))
                                            .size(12.0)
                                            .color(p.text),
                                    );
                                });
                            },
                            |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "Avg {:.0} µs · P95 {:.0} µs · {} suspects",
                                        run.avg_latency_us,
                                        run.p95_latency_us,
                                        run.suspects.len()
                                    ))
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_secondary),
                                );
                            },
                        );
                    });
            }
        });
    }

    actions
}

fn step_card(ui: &mut egui::Ui, p: &Palette, num: &str, title: &str, body: &str) {
    Frame::new()
        .fill(p.surface_elevated)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::same(13))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                Frame::new()
                    .fill(p.accent_soft)
                    .corner_radius(CornerRadius::same(99))
                    .inner_margin(Margin::symmetric(7, 2))
                    .show(ui, |ui| {
                        ui.label(RichText::new(num).size(11.0).strong().color(p.accent));
                    });
                ui.label(RichText::new(title).size(13.0).strong().color(p.text));
            });
            ui.add_space(6.0);
            ui.label(RichText::new(body).size(11.8).color(p.text_secondary));
        });
}

fn legend_item(ui: &mut egui::Ui, p: &Palette, dot_col: Color32, range: &str, desc: &str) {
    ui.vertical(|ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let (rect, _) = ui.allocate_exact_size(Vec2::new(8.0, 14.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 3.5, dot_col);
            ui.label(RichText::new(range).size(11.5).strong().color(p.text));
        });
        ui.label(RichText::new(desc).size(11.5).color(p.text_secondary));
    });
}

fn metric_box(
    ui: &mut egui::Ui,
    p: &Palette,
    label: &str,
    value: &str,
    sub: &str,
    sub_col: Color32,
) {
    inset_card_frame(p).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.vertical(|ui| {
            ui.label(RichText::new(label).size(11.0).color(p.text_muted));
            ui.add_space(3.0);
            ui.label(RichText::new(value).size(19.0).strong().color(p.text));
            ui.label(RichText::new(sub).size(11.2).color(sub_col));
        });
    });
}
