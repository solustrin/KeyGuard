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
    pub surface_hover: Color32,
    pub divider: Color32,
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
    /// Warm neutral charcoal dark theme — calm and easy on the eyes.
    pub fn dark() -> Self {
        Self {
            bg: Color32::from_rgb(22, 22, 24),
            sidebar: Color32::from_rgb(27, 27, 30),
            surface: Color32::from_rgb(31, 31, 35),
            surface_hover: Color32::from_rgb(40, 40, 45),
            divider: Color32::from_rgb(46, 46, 52),
            text: Color32::from_rgb(235, 235, 239),
            text_secondary: Color32::from_rgb(161, 161, 170),
            text_muted: Color32::from_rgb(113, 113, 122),
            accent: Color32::from_rgb(91, 141, 239),
            accent_soft: Color32::from_rgba_unmultiplied(91, 141, 239, 24),
            safe: Color32::from_rgb(62, 180, 137),
            safe_soft: Color32::from_rgba_unmultiplied(62, 180, 137, 22),
            low: Color32::from_rgb(116, 158, 235),
            medium: Color32::from_rgb(217, 158, 54),
            medium_soft: Color32::from_rgba_unmultiplied(217, 158, 54, 22),
            high: Color32::from_rgb(222, 122, 62),
            critical: Color32::from_rgb(217, 91, 91),
            critical_soft: Color32::from_rgba_unmultiplied(217, 91, 91, 24),
        }
    }

    /// Warm soft-paper light theme — comfortable for daytime desktop use.
    pub fn light() -> Self {
        Self {
            bg: Color32::from_rgb(245, 245, 243),
            sidebar: Color32::from_rgb(238, 238, 235),
            surface: Color32::from_rgb(255, 255, 255),
            surface_hover: Color32::from_rgb(244, 244, 241),
            divider: Color32::from_rgb(227, 227, 223),
            text: Color32::from_rgb(28, 28, 31),
            text_secondary: Color32::from_rgb(92, 92, 102),
            text_muted: Color32::from_rgb(142, 142, 152),
            accent: Color32::from_rgb(56, 107, 214),
            accent_soft: Color32::from_rgba_unmultiplied(56, 107, 214, 18),
            safe: Color32::from_rgb(31, 142, 100),
            safe_soft: Color32::from_rgba_unmultiplied(31, 142, 100, 18),
            low: Color32::from_rgb(66, 114, 209),
            medium: Color32::from_rgb(184, 125, 24),
            medium_soft: Color32::from_rgba_unmultiplied(184, 125, 24, 18),
            high: Color32::from_rgb(199, 92, 36),
            critical: Color32::from_rgb(196, 61, 61),
            critical_soft: Color32::from_rgba_unmultiplied(196, 61, 61, 18),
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
    visuals.faint_bg_color = p.surface_hover;
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.window_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.window_corner_radius = CornerRadius::same(10);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = p.surface;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = p.surface_hover;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.divider);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = p.surface_hover;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    let mut style = Style::default();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = Margin::same(16);
    ctx.set_style(style);

    p
}

/// Clean flat panel container with a subtle 1px hairline border.
pub fn panel_frame(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.divider))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(18))
}

/// Container for hairline-divided lists (no extra outer padding on rows).
pub fn list_frame(p: &Palette) -> Frame {
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.divider))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(0, 4))
}

/// Subtle understated status dot + text label (replaces loud glowing badges).
pub fn status_dot_label(ui: &mut egui::Ui, color: Color32, text: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.5, color);
        ui.label(egui::RichText::new(text).size(12.0).color(color));
    });
}

/// Draws the tactile KeyGuard keycap + shield + keyhole brand mark.
pub fn draw_keyguard_logo(ui: &mut egui::Ui, size: f32, keyhole_color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();
    let s = size / 256.0;
    let ox = rect.min.x;
    let oy = rect.min.y;

    // Outer matte keycap base
    let outer = egui::Rect::from_min_size(egui::pos2(ox + 10.0 * s, oy + 10.0 * s), egui::vec2(236.0 * s, 236.0 * s));
    painter.rect(
        outer,
        CornerRadius::same((48.0 * s).round() as u8),
        Color32::from_rgb(24, 24, 28),
        Stroke::new((3.0 * s).max(1.0), Color32::from_rgb(46, 46, 54)),
        egui::StrokeKind::Inside,
    );

    // Inner PBT keycap top dish
    let inner = egui::Rect::from_min_size(egui::pos2(ox + 30.0 * s, oy + 23.0 * s), egui::vec2(196.0 * s, 192.0 * s));
    painter.rect(
        inner,
        CornerRadius::same((34.0 * s).round() as u8),
        Color32::from_rgb(35, 35, 40),
        Stroke::new((2.0 * s).max(1.0), Color32::from_rgb(53, 53, 62)),
        egui::StrokeKind::Inside,
    );

    // Subtle homing ridge
    if size >= 28.0 {
        let bar = egui::Rect::from_min_size(
            egui::pos2(ox + 110.0 * s, oy + 196.0 * s),
            egui::vec2(36.0 * s, (5.0 * s).max(1.2)),
        );
        painter.rect_filled(bar, CornerRadius::same(2), Color32::from_rgb(66, 66, 76));
    }

    // Minimal geometric shield outline
    let shield_pts = vec![
        egui::pos2(ox + 128.0 * s, oy + 52.0 * s),
        egui::pos2(ox + 178.0 * s, oy + 71.0 * s),
        egui::pos2(ox + 176.0 * s, oy + 124.0 * s),
        egui::pos2(ox + 162.0 * s, oy + 156.0 * s),
        egui::pos2(ox + 128.0 * s, oy + 178.0 * s),
        egui::pos2(ox + 94.0 * s, oy + 156.0 * s),
        egui::pos2(ox + 80.0 * s, oy + 124.0 * s),
        egui::pos2(ox + 78.0 * s, oy + 71.0 * s),
    ];
    painter.add(egui::Shape::convex_polygon(
        shield_pts,
        Color32::TRANSPARENT,
        Stroke::new((12.0 * s).max(1.6), Color32::from_rgb(236, 236, 240)),
    ));

    // Keyhole circle + stem
    painter.circle_filled(
        egui::pos2(ox + 128.0 * s, oy + 107.0 * s),
        (12.0 * s).max(2.0),
        keyhole_color,
    );
    let stem = vec![
        egui::pos2(ox + 122.0 * s, oy + 114.0 * s),
        egui::pos2(ox + 134.0 * s, oy + 114.0 * s),
        egui::pos2(ox + 137.0 * s, oy + 145.0 * s),
        egui::pos2(ox + 119.0 * s, oy + 145.0 * s),
    ];
    painter.add(egui::Shape::convex_polygon(stem, keyhole_color, Stroke::NONE));
}

/// Clean minimalist shield mark drawn with crisp thin geometry.
pub fn draw_shield_mark(ui: &mut egui::Ui, size: f32, color: Color32, bg: Color32, ok: Option<bool>) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();
    let cx = rect.center().x;
    let cy = rect.center().y;
    let r = size * 0.42;

    painter.rect_filled(rect, CornerRadius::same((size * 0.26) as u8), bg);

    let pts = vec![
        egui::pos2(cx, cy - r),
        egui::pos2(cx + r * 0.80, cy - r * 0.62),
        egui::pos2(cx + r * 0.70, cy + r * 0.22),
        egui::pos2(cx, cy + r),
        egui::pos2(cx - r * 0.70, cy + r * 0.22),
        egui::pos2(cx - r * 0.80, cy - r * 0.62),
    ];
    painter.add(egui::Shape::convex_polygon(
        pts,
        Color32::TRANSPARENT,
        Stroke::new(1.8_f32, color),
    ));

    match ok {
        Some(true) => {
            let s = Stroke::new(1.9_f32, color);
            painter.line_segment(
                [egui::pos2(cx - r * 0.28, cy + r * 0.02), egui::pos2(cx - r * 0.05, cy + r * 0.26)],
                s,
            );
            painter.line_segment(
                [egui::pos2(cx - r * 0.05, cy + r * 0.26), egui::pos2(cx + r * 0.34, cy - r * 0.20)],
                s,
            );
        }
        Some(false) => {
            let s = Stroke::new(2.0_f32, color);
            painter.line_segment(
                [egui::pos2(cx, cy - r * 0.32), egui::pos2(cx, cy + r * 0.12)],
                s,
            );
            painter.circle_filled(egui::pos2(cx, cy + r * 0.35), 1.6, color);
        }
        None => {
            painter.circle_stroke(rect.center(), r * 0.28, Stroke::new(1.8_f32, color));
        }
    }
}

pub fn hairline_divider(ui: &mut egui::Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.divider);
}

/// Crisp vector checkmark drawn via egui Painter (avoids missing Unicode glyphs in Segoe UI).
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
        ui.set_max_width(270.0);
        ui.label(egui::RichText::new(tip).size(12.0).color(p.text));
    });
}
