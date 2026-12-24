use crate::models::RiskLevel;
use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Frame, Margin, Stroke, Style,
    Visuals,
};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub surface: Color32,
    pub surface_elevated: Color32,
    pub surface_hover: Color32,
    pub divider: Color32,
    pub border_subtle: Color32,
    pub text: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub safe: Color32,
    pub safe_soft: Color32,
    pub low: Color32,
    pub medium: Color32,
    pub medium_soft: Color32,
    pub high: Color32,
    pub critical: Color32,
    pub critical_soft: Color32,
}

impl Palette {
    /// Minimalist Frost (Default) — ultra-clean daylight alabaster, monochrome ink, electric indigo accent.
    pub fn light() -> Self {
        Self {
            bg: Color32::from_rgb(246, 247, 251),
            sidebar: Color32::from_rgb(238, 241, 247),
            surface: Color32::from_rgb(255, 255, 255),
            surface_elevated: Color32::from_rgb(243, 245, 250),
            surface_hover: Color32::from_rgb(235, 239, 248),
            divider: Color32::from_rgb(224, 228, 238),
            border_subtle: Color32::from_rgb(234, 237, 245),
            text: Color32::from_rgb(15, 23, 42),
            text_secondary: Color32::from_rgb(71, 85, 105),
            text_muted: Color32::from_rgb(134, 146, 166),
            accent: Color32::from_rgb(79, 70, 229),
            accent_soft: Color32::from_rgba_unmultiplied(79, 70, 229, 22),
            safe: Color32::from_rgb(5, 150, 105),
            safe_soft: Color32::from_rgba_unmultiplied(5, 150, 105, 20),
            low: Color32::from_rgb(59, 130, 246),
            medium: Color32::from_rgb(217, 119, 6),
            medium_soft: Color32::from_rgba_unmultiplied(217, 119, 6, 20),
            high: Color32::from_rgb(234, 88, 12),
            critical: Color32::from_rgb(220, 38, 38),
            critical_soft: Color32::from_rgba_unmultiplied(220, 38, 38, 20),
        }
    }

    /// Soft Ink Dark — calm midnight slate with luminous electric indigo accents.
    pub fn dark() -> Self {
        Self {
            bg: Color32::from_rgb(15, 18, 26),
            sidebar: Color32::from_rgb(20, 24, 34),
            surface: Color32::from_rgb(26, 31, 44),
            surface_elevated: Color32::from_rgb(33, 39, 55),
            surface_hover: Color32::from_rgb(40, 47, 66),
            divider: Color32::from_rgb(47, 55, 76),
            border_subtle: Color32::from_rgb(38, 45, 63),
            text: Color32::from_rgb(241, 245, 249),
            text_secondary: Color32::from_rgb(148, 163, 184),
            text_muted: Color32::from_rgb(100, 116, 139),
            accent: Color32::from_rgb(129, 140, 248),
            accent_soft: Color32::from_rgba_unmultiplied(129, 140, 248, 28),
            safe: Color32::from_rgb(52, 211, 153),
            safe_soft: Color32::from_rgba_unmultiplied(52, 211, 153, 22),
            low: Color32::from_rgb(96, 165, 250),
            medium: Color32::from_rgb(251, 191, 36),
            medium_soft: Color32::from_rgba_unmultiplied(251, 191, 36, 22),
            high: Color32::from_rgb(251, 146, 60),
            critical: Color32::from_rgb(248, 113, 113),
            critical_soft: Color32::from_rgba_unmultiplied(248, 113, 113, 24),
        }
    }

    pub fn risk_color(&self, level: RiskLevel) -> Color32 {
        match level {
            RiskLevel::Safe => self.safe,
            RiskLevel::Low => self.low,
            RiskLevel::Medium => self.medium,
            RiskLevel::High => self.high,
            RiskLevel::Critical => self.critical,
        }
    }

    pub fn risk_soft(&self, level: RiskLevel) -> Color32 {
        match level {
            RiskLevel::Safe => self.safe_soft,
            RiskLevel::Low => self.accent_soft,
            RiskLevel::Medium => self.medium_soft,
            RiskLevel::High | RiskLevel::Critical => self.critical_soft,
        }
    }
}

pub fn install_windows_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    if let Ok(bytes) = std::fs::read("C:\\Windows\\Fonts\\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), FontData::from_owned(bytes).into());
        if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
            family.insert(0, "segoe_ui".to_owned());
        }
    }

    if let Ok(bytes) = std::fs::read("C:\\Windows\\Fonts\\consola.ttf") {
        fonts
            .font_data
            .insert("consolas".to_owned(), FontData::from_owned(bytes).into());
        if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
            family.insert(0, "consolas".to_owned());
        }
    }

    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &egui::Context, dark: bool) -> Palette {
    let p = if dark { Palette::dark() } else { Palette::light() };
    let mut visuals = if dark { Visuals::dark() } else { Visuals::light() };

    visuals.panel_fill = p.bg;
    visuals.window_fill = p.surface;
    visuals.extreme_bg_color = p.bg;
    visuals.faint_bg_color = p.surface_elevated;
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.window_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.window_corner_radius = CornerRadius::same(12);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = p.surface_elevated;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = p.surface_hover;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent.linear_multiply(0.65));
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = p.surface_hover;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    let mut style = Style::default();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = Margin::same(16);
    ctx.set_style(style);

    p
}

/// Clean elevated card container with a razor-thin 1px frost border.
pub fn panel_frame(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.divider))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(20))
}

/// Inset sub-card container for metrics and nested groups.
pub fn inset_card_frame(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.surface_elevated)
        .stroke(Stroke::new(1.0_f32, p.border_subtle))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 11))
}

/// Container for hairline-divided lists (no extra outer padding on rows).
pub fn list_frame(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.divider))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(0, 4))
}

/// Subtle understated status dot + text label.
pub fn status_dot_label(ui: &mut egui::Ui, color: Color32, text: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.5, color);
        ui.label(egui::RichText::new(text).size(12.0).color(color));
    });
}

/// Draws a crisp anti-aliased circular Security Posture Ring Gauge (0..=100).
pub fn draw_score_ring(ui: &mut egui::Ui, p: &Palette, size: f32, score: u32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    let radius = size * 0.43;
    let stroke_w = (size * 0.085).clamp(4.0, 6.5);

    painter.circle_stroke(center, radius, Stroke::new(stroke_w, p.divider));

    let frac = (score.min(100) as f32) / 100.0;
    let segments = 48usize;
    let active_segs = ((segments as f32 * frac).round() as usize).max(1);
    let start_angle = -std::f32::consts::FRAC_PI_2;
    let total_sweep = std::f32::consts::TAU * frac;

    if frac > 0.01 {
        let mut pts = Vec::with_capacity(active_segs + 1);
        for i in 0..=active_segs {
            let t = i as f32 / active_segs as f32;
            let a = start_angle + total_sweep * t;
            pts.push(egui::pos2(
                center.x + radius * a.cos(),
                center.y + radius * a.sin(),
            ));
        }
        painter.add(egui::Shape::line(pts, Stroke::new(stroke_w, color)));
    }

    painter.text(
        egui::pos2(center.x, center.y - size * 0.06),
        egui::Align2::CENTER_CENTER,
        format!("{}", score),
        egui::FontId::proportional((size * 0.30).clamp(15.0, 22.0)),
        p.text,
    );
    painter.text(
        egui::pos2(center.x, center.y + size * 0.17),
        egui::Align2::CENTER_CENTER,
        "/ 100",
        egui::FontId::proportional((size * 0.14).clamp(9.5, 11.5)),
        p.text_muted,
    );
}

/// Draws the minimalist SolusVeil Frost-Ink squircle + faceted shield/V-veil + electric indigo diamond core.
pub fn draw_solusveil_logo(ui: &mut egui::Ui, size: f32, core_color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();
    let s = size / 256.0;
    let ox = rect.min.x;
    let oy = rect.min.y;

    // Outer Nordic Ink squircle
    let outer = egui::Rect::from_min_size(
        egui::pos2(ox + 12.0 * s, oy + 12.0 * s),
        egui::vec2(232.0 * s, 232.0 * s),
    );
    painter.rect(
        outer,
        CornerRadius::same((54.0 * s).round() as u8),
        Color32::from_rgb(15, 23, 42),
        Stroke::new((3.2 * s).max(1.0), Color32::from_rgb(43, 58, 85)),
        egui::StrokeKind::Inside,
    );

    // Subtle inner frost bevel
    if size >= 28.0 {
        let inner = egui::Rect::from_min_size(
            egui::pos2(ox + 28.0 * s, oy + 28.0 * s),
            egui::vec2(200.0 * s, 200.0 * s),
        );
        painter.rect_stroke(
            inner,
            CornerRadius::same((40.0 * s).round() as u8),
            Stroke::new((1.6 * s).max(0.8), Color32::from_rgba_unmultiplied(71, 85, 105, 120)),
            egui::StrokeKind::Inside,
        );
    }

    // Inner faceted V-chevron
    let chev_stroke = Stroke::new((7.0 * s).max(1.1), Color32::from_rgba_unmultiplied(148, 163, 184, 150));
    painter.line_segment(
        [
            egui::pos2(ox + 84.0 * s, oy + 94.0 * s),
            egui::pos2(ox + 128.0 * s, oy + 164.0 * s),
        ],
        chev_stroke,
    );
    painter.line_segment(
        [
            egui::pos2(ox + 128.0 * s, oy + 164.0 * s),
            egui::pos2(ox + 172.0 * s, oy + 94.0 * s),
        ],
        chev_stroke,
    );

    // Outer geometric shield/veil outline
    let shield_pts = vec![
        egui::pos2(ox + 128.0 * s, oy + 50.0 * s),
        egui::pos2(ox + 188.0 * s, oy + 78.0 * s),
        egui::pos2(ox + 176.0 * s, oy + 146.0 * s),
        egui::pos2(ox + 128.0 * s, oy + 198.0 * s),
        egui::pos2(ox + 80.0 * s, oy + 146.0 * s),
        egui::pos2(ox + 68.0 * s, oy + 78.0 * s),
    ];
    painter.add(egui::Shape::convex_polygon(
        shield_pts,
        Color32::TRANSPARENT,
        Stroke::new((11.5 * s).max(1.5), Color32::from_rgb(248, 250, 252)),
    ));

    // Electric indigo / status core diamond
    let dia_pts = vec![
        egui::pos2(ox + 128.0 * s, oy + 84.0 * s),
        egui::pos2(ox + 152.0 * s, oy + 114.0 * s),
        egui::pos2(ox + 128.0 * s, oy + 148.0 * s),
        egui::pos2(ox + 104.0 * s, oy + 114.0 * s),
    ];
    painter.add(egui::Shape::convex_polygon(dia_pts, core_color, Stroke::NONE));

    // Crisp frost core pinpoint
    painter.circle_filled(
        egui::pos2(ox + 128.0 * s, oy + 114.0 * s),
        (7.0 * s).max(1.5),
        Color32::from_rgb(248, 250, 252),
    );
}

pub fn hairline_divider(ui: &mut egui::Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.divider);
}

/// Crisp vector checkmark drawn via egui Painter.
pub fn draw_check_icon(ui: &mut egui::Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();
    let x = rect.min.x;
    let y = rect.min.y;
    let stroke = Stroke::new(1.8_f32, color);
    painter.line_segment(
        [
            egui::pos2(x + size * 0.16, y + size * 0.54),
            egui::pos2(x + size * 0.42, y + size * 0.78),
        ],
        stroke,
    );
    painter.line_segment(
        [
            egui::pos2(x + size * 0.42, y + size * 0.78),
            egui::pos2(x + size * 0.86, y + size * 0.24),
        ],
        stroke,
    );
}

/// Quiet circular '?' button that shows a clean plain-English explanation on hover.
pub fn help_tip(ui: &mut egui::Ui, p: &Palette, tip: &str) {
    let size = 17.0_f32;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let hovered = resp.hovered();
    let stroke_col = if hovered { p.text_secondary } else { p.text_muted };
    let fill_col = if hovered { p.surface_hover } else { Color32::TRANSPARENT };

    let painter = ui.painter();
    painter.circle(
        rect.center(),
        size * 0.46,
        fill_col,
        Stroke::new(1.0_f32, stroke_col),
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "?",
        egui::FontId::proportional(11.0),
        stroke_col,
    );

    resp.on_hover_ui(|ui| {
        ui.set_max_width(290.0);
        ui.label(egui::RichText::new(tip).size(12.0).color(p.text));
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NavIcon {
    Overview,
    Processes,
    HookProbe,
    FileScanner,
    Audit,
    LiveShield,
    Settings,
}

/// Crisp vector sidebar icons drawn via egui Painter.
pub fn draw_nav_icon(ui: &mut egui::Ui, icon: NavIcon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    let s = Stroke::new(1.4_f32, color);
    let x = rect.min.x;
    let y = rect.min.y;
    let w = rect.width();
    let h = rect.height();

    match icon {
        NavIcon::Overview => {
            let g = w * 0.40;
            let gap = w * 0.16;
            let r = CornerRadius::same(2);
            for row in 0..2 {
                for col in 0..2 {
                    let rx = x + w * 0.02 + col as f32 * (g + gap);
                    let ry = y + h * 0.02 + row as f32 * (g + gap);
                    p.rect_stroke(
                        egui::Rect::from_min_size(egui::pos2(rx, ry), egui::vec2(g, g)),
                        r,
                        s,
                        egui::StrokeKind::Inside,
                    );
                }
            }
        }
        NavIcon::Processes => {
            for i in 0..3 {
                let ly = y + h * (0.22 + i as f32 * 0.28);
                p.circle_filled(egui::pos2(x + w * 0.16, ly), 1.4, color);
                p.line_segment(
                    [egui::pos2(x + w * 0.34, ly), egui::pos2(x + w * 0.90, ly)],
                    s,
                );
            }
        }
        NavIcon::HookProbe => {
            let pts = [
                egui::pos2(x + w * 0.06, y + h * 0.56),
                egui::pos2(x + w * 0.28, y + h * 0.56),
                egui::pos2(x + w * 0.42, y + h * 0.18),
                egui::pos2(x + w * 0.58, y + h * 0.84),
                egui::pos2(x + w * 0.72, y + h * 0.56),
                egui::pos2(x + w * 0.94, y + h * 0.56),
            ];
            for seg in pts.windows(2) {
                p.line_segment([seg[0], seg[1]], s);
            }
        }
        NavIcon::FileScanner => {
            let doc = egui::Rect::from_min_size(
                egui::pos2(x + w * 0.14, y + h * 0.10),
                egui::vec2(w * 0.56, h * 0.76),
            );
            p.rect_stroke(doc, CornerRadius::same(2), s, egui::StrokeKind::Inside);
            let c = egui::pos2(x + w * 0.70, y + h * 0.66);
            p.circle_stroke(c, w * 0.17, s);
            p.line_segment(
                [
                    egui::pos2(c.x + w * 0.12, c.y + h * 0.12),
                    egui::pos2(x + w * 0.93, y + h * 0.90),
                ],
                s,
            );
        }
        NavIcon::Audit => {
            let top = egui::Rect::from_min_size(
                egui::pos2(x + w * 0.12, y + h * 0.14),
                egui::vec2(w * 0.76, h * 0.26),
            );
            let bot = egui::Rect::from_min_size(
                egui::pos2(x + w * 0.12, y + h * 0.56),
                egui::vec2(w * 0.76, h * 0.26),
            );
            p.rect_stroke(top, CornerRadius::same(2), s, egui::StrokeKind::Inside);
            p.rect_stroke(bot, CornerRadius::same(2), s, egui::StrokeKind::Inside);
        }
        NavIcon::LiveShield => {
            let cx = rect.center().x;
            let cy = rect.center().y;
            let r = w * 0.42;
            let pts = vec![
                egui::pos2(cx, cy - r),
                egui::pos2(cx + r * 0.82, cy - r * 0.60),
                egui::pos2(cx + r * 0.72, cy + r * 0.22),
                egui::pos2(cx, cy + r),
                egui::pos2(cx - r * 0.72, cy + r * 0.22),
                egui::pos2(cx - r * 0.82, cy - r * 0.60),
            ];
            p.add(egui::Shape::convex_polygon(pts, Color32::TRANSPARENT, s));
        }
        NavIcon::Settings => {
            let c = rect.center();
            p.circle_stroke(c, w * 0.20, s);
            for i in 0..6 {
                let a = (i as f32) * std::f32::consts::TAU / 6.0;
                let p0 = egui::pos2(c.x + w * 0.26 * a.cos(), c.y + h * 0.26 * a.sin());
                let p1 = egui::pos2(c.x + w * 0.42 * a.cos(), c.y + h * 0.42 * a.sin());
                p.line_segment([p0, p1], s);
            }
        }
    }
}

/// Compact rounded badge/chip for capabilities, signatures, or tags.
pub fn pill_chip(ui: &mut egui::Ui, text: &str, text_col: Color32, fill_col: Color32) {
    Frame::new()
        .fill(fill_col)
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(11.0).color(text_col));
        });
}

/// Sleek horizontal risk score bar (0..=100) for inspector headers.
pub fn risk_score_bar(ui: &mut egui::Ui, p: &Palette, score: u32, level: RiskLevel) {
    let frac = (score.min(100) as f32) / 100.0;
    let col = p.risk_color(level);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 6.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(99), p.divider);
    if frac > 0.0 {
        let fill_w = (rect.width() * frac).max(6.0);
        let fill_rect = egui::Rect::from_min_size(rect.min, egui::vec2(fill_w, rect.height()));
        painter.rect_filled(fill_rect, CornerRadius::same(99), col);
    }
}

/// Subtle tinted callout box for explanations and tips.
pub fn info_callout_frame(p: &Palette, tint: Color32) -> Frame {
    Frame::new()
        .fill(tint)
        .stroke(Stroke::new(1.0_f32, p.divider))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(14, 11))
}

/// Horizontal split row that strictly reserves `right_w` pixels on the right so
/// wrapped text on the left can never overlap right-aligned buttons or badges,
/// and right-aligned controls always pin crisply to the right edge.
pub fn split_header_row(
    ui: &mut egui::Ui,
    right_w: f32,
    left: impl FnOnce(&mut egui::Ui),
    right: impl FnOnce(&mut egui::Ui),
) {
    let total_w = ui.available_width();
    let gap = 12.0;
    let left_w = (total_w - right_w - gap).max(120.0);
    let actual_right_w = (total_w - left_w - gap).max(40.0);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.allocate_ui_with_layout(
            egui::vec2(left_w, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_min_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.x = 8.0;
                left(ui);
            },
        );
        ui.add_space(gap);
        ui.allocate_ui_with_layout(
            egui::vec2(actual_right_w, 0.0),
            egui::Layout::right_to_left(egui::Align::Min),
            |ui| {
                ui.set_min_width(actual_right_w);
                ui.set_max_width(actual_right_w);
                ui.spacing_mut().item_spacing.x = 6.0;
                right(ui);
            },
        );
    });
}

/// Renders a monospace string that wraps cleanly inside its container (even without spaces).
pub fn wrapped_mono(ui: &mut egui::Ui, text: &str, size: f32, color: Color32) {
    ui.add(
        egui::Label::new(egui::RichText::new(text).monospace().size(size).color(color)).wrap(),
    );
}

/// Interactive bar chart of Active Hook Probe latency samples (µs) with round markers, median, and threshold lines.
pub fn draw_latency_chart(
    ui: &mut egui::Ui,
    p: &Palette,
    samples: &[f64],
    median_us: f64,
    threshold_us: f64,
    events_per_round: u32,
    height: f32,
) {
    let avail_w = ui.available_width().max(200.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(avail_w, height), egui::Sense::hover());
    let painter = ui.painter();

    painter.rect(
        rect,
        CornerRadius::same(9),
        p.surface_elevated,
        Stroke::new(1.0_f32, p.divider),
        egui::StrokeKind::Inside,
    );

    if samples.is_empty() {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "No latency samples recorded",
            egui::FontId::proportional(12.0),
            p.text_muted,
        );
        return;
    }

    let pad_l = 46.0_f32;
    let pad_r = 12.0_f32;
    let pad_t = 16.0_f32;
    let pad_b = 20.0_f32;
    let plot = egui::Rect::from_min_max(
        egui::pos2(rect.min.x + pad_l, rect.min.y + pad_t),
        egui::pos2(rect.max.x - pad_r, rect.max.y - pad_b),
    );

    let max_sample = samples.iter().copied().fold(0.0_f64, f64::max);
    let y_max = max_sample.max(threshold_us * 1.15).max(500.0);

    for (frac, val) in [(0.0, 0.0), (0.5, y_max * 0.5), (1.0, y_max)] {
        let gy = plot.max.y - (plot.height() * frac as f32);
        painter.line_segment(
            [egui::pos2(plot.min.x, gy), egui::pos2(plot.max.x, gy)],
            Stroke::new(1.0_f32, p.divider.linear_multiply(0.55)),
        );
        painter.text(
            egui::pos2(plot.min.x - 6.0, gy),
            egui::Align2::RIGHT_CENTER,
            format!("{:.0}", val),
            egui::FontId::proportional(10.0),
            p.text_muted,
        );
    }

    let n = samples.len();
    let step = plot.width() / n as f32;

    let epr = events_per_round.max(1) as usize;
    if epr < n {
        let mut idx = epr;
        let mut rnum = 2usize;
        while idx < n {
            let rx = plot.min.x + idx as f32 * step;
            painter.line_segment(
                [egui::pos2(rx, plot.min.y), egui::pos2(rx, plot.max.y)],
                Stroke::new(1.0_f32, p.divider.linear_multiply(0.85)),
            );
            painter.text(
                egui::pos2(rx + 4.0, plot.min.y + 2.0),
                egui::Align2::LEFT_TOP,
                format!("R{}", rnum),
                egui::FontId::proportional(9.5),
                p.text_muted,
            );
            idx += epr;
            rnum += 1;
        }
        painter.text(
            egui::pos2(plot.min.x + 4.0, plot.min.y + 2.0),
            egui::Align2::LEFT_TOP,
            "R1",
            egui::FontId::proportional(9.5),
            p.text_muted,
        );
    }

    let bar_w = (step * 0.72).clamp(2.0, 12.0);
    let mut hovered_sample: Option<(usize, usize, f64)> = None;

    for (i, &val) in samples.iter().enumerate() {
        let frac = (val / y_max).clamp(0.02, 1.0) as f32;
        let bh = plot.height() * frac;
        let bx = plot.min.x + i as f32 * step + (step - bar_w) * 0.5;
        let bar_rect = egui::Rect::from_min_size(
            egui::pos2(bx, plot.max.y - bh),
            egui::vec2(bar_w, bh),
        );

        let col = if val > threshold_us {
            p.critical
        } else if val > threshold_us * 0.5 {
            p.medium
        } else {
            p.safe
        };

        let is_hovered = resp
            .hover_pos()
            .map(|pos| {
                pos.x >= plot.min.x + i as f32 * step
                    && pos.x < plot.min.x + (i + 1) as f32 * step
            })
            .unwrap_or(false);

        if is_hovered {
            hovered_sample = Some((i + 1, (i / epr) + 1, val));
            painter.rect_filled(bar_rect, CornerRadius::same(2), p.accent);
        } else {
            painter.rect_filled(bar_rect, CornerRadius::same(2), col);
        }
    }

    if median_us > 0.0 {
        let med_frac = (median_us / y_max).clamp(0.0, 1.0) as f32;
        let my = plot.max.y - plot.height() * med_frac;
        painter.line_segment(
            [egui::pos2(plot.min.x, my), egui::pos2(plot.max.x, my)],
            Stroke::new(1.1_f32, p.accent),
        );
    }

    let thresh_frac = (threshold_us / y_max).clamp(0.0, 1.0) as f32;
    let ty = plot.max.y - plot.height() * thresh_frac;
    painter.line_segment(
        [egui::pos2(plot.min.x, ty), egui::pos2(plot.max.x, ty)],
        Stroke::new(1.2_f32, p.medium),
    );
    painter.text(
        egui::pos2(plot.max.x - 4.0, ty - 5.0),
        egui::Align2::RIGHT_BOTTOM,
        format!("Warning ({:.0} µs)", threshold_us),
        egui::FontId::proportional(10.0),
        p.medium,
    );

    painter.text(
        egui::pos2(plot.min.x, rect.max.y - 4.0),
        egui::Align2::LEFT_BOTTOM,
        format!(
            "{} test key events · Median {:.0} µs (indigo line) · Hover bars to inspect",
            n, median_us
        ),
        egui::FontId::proportional(10.5),
        p.text_muted,
    );

    if let Some((idx, round_num, val)) = hovered_sample {
        resp.on_hover_ui(|ui| {
            ui.label(
                egui::RichText::new(format!(
                    "Round {} · Event #{}: {:.0} µs ({:.2} ms)",
                    round_num,
                    idx,
                    val,
                    val / 1000.0
                ))
                .size(12.0)
                .strong()
                .color(p.text),
            );
            let note = if val > threshold_us {
                "Above threshold — noticeable hook delay"
            } else if val > threshold_us * 0.5 {
                "Moderate — normal under CPU load or overlays"
            } else {
                "Fast — clean Windows dispatch"
            };
            ui.label(egui::RichText::new(note).size(11.0).color(p.text_secondary));
        });
    }
}
