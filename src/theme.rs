use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Painter, Pos2, Shape, Stroke,
    Vec2,
};

// AvtoSoft brand palette; the chipmark is bundled in assets/avtosoft-mark.svg.
pub const INK: Color32 = Color32::from_rgb(0x15, 0x17, 0x1c);
pub const STEEL: Color32 = Color32::from_rgb(0x2c, 0x35, 0x43);
pub const AMBER: Color32 = Color32::from_rgb(0xff, 0xb0, 0x20);
pub const AMBER_HOVER: Color32 = Color32::from_rgb(0xff, 0xbe, 0x47);
pub const MUTED: Color32 = Color32::from_rgb(0xae, 0xb6, 0xc2);
pub const TEXT: Color32 = Color32::from_rgb(0xf4, 0xf5, 0xf7);
pub const SURFACE: Color32 = Color32::from_rgb(0x1e, 0x23, 0x2c);
pub const BORDER: Color32 = Color32::from_rgb(0x3e, 0x49, 0x59);

pub fn display(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("Manrope display".into()))
}

pub fn install(ctx: &egui::Context) {
    egui_extras::install_image_loaders(ctx);
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "Manrope".into(),
        FontData::from_static(include_bytes!("../assets/Manrope-500.ttf")).into(),
    );
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "Manrope".into());
    fonts.font_data.insert(
        "Manrope display".into(),
        FontData::from_static(include_bytes!("../assets/Manrope-800.ttf")).into(),
    );
    fonts.families.insert(
        FontFamily::Name("Manrope display".into()),
        vec!["Manrope display".into()],
    );
    ctx.set_fonts(fonts);
    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = INK;
    style.visuals.window_fill = SURFACE;
    style.visuals.override_text_color = Some(TEXT);
    style.visuals.selection.bg_fill = AMBER;
    style.visuals.selection.stroke = Stroke::new(1.0_f32, INK);
    style.visuals.widgets.inactive.bg_fill = STEEL;
    style.visuals.widgets.hovered.bg_fill = BORDER;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, AMBER);
    style.visuals.widgets.active.bg_fill = STEEL;
    style.visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, AMBER);
    style.spacing.button_padding = Vec2::new(16.0, 10.0);
    style.spacing.item_spacing = Vec2::new(12.0, 12.0);
    style
        .text_styles
        .insert(egui::TextStyle::Body, FontId::proportional(15.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, FontId::proportional(14.0));
    ctx.set_style(style);
}

pub fn power_icon(p: &Painter, center: Pos2, radius: f32, color: Color32) {
    let stroke = Stroke::new(3.8_f32, color);
    let points: Vec<Pos2> = (0..=48)
        .map(|i| {
            let angle = (-55.0 + i as f32 * 290.0 / 48.0).to_radians();
            center + Vec2::new(angle.cos(), angle.sin()) * radius
        })
        .collect();
    // Arc leaves an opening at the top for the vertical power stem.
    p.add(Shape::line(points, stroke));
    p.line_segment(
        [
            center - Vec2::new(0.0, radius * 1.12),
            center - Vec2::new(0.0, radius * 0.12),
        ],
        stroke,
    );
}

pub fn telegram_icon(p: &Painter, center: Pos2, color: Color32) {
    let point = |x, y| center + Vec2::new(x, y);
    // Paper-plane silhouette, with a cutout fold for legibility at 24px.
    p.add(Shape::convex_polygon(
        vec![point(-13.0, -1.0), point(13.0, -11.0), point(-6.0, 2.0)],
        color,
        Stroke::NONE,
    ));
    p.add(Shape::convex_polygon(
        vec![point(13.0, -11.0), point(8.0, 12.0), point(-4.0, 3.0)],
        color,
        Stroke::NONE,
    ));
    p.add(Shape::convex_polygon(
        vec![point(-6.0, 2.0), point(-5.0, 10.0), point(0.0, 6.0)],
        color,
        Stroke::NONE,
    ));
    p.line_segment(
        [point(-6.0, 2.0), point(8.0, -6.0)],
        Stroke::new(1.8_f32, INK),
    );
    p.line_segment(
        [point(-5.0, 10.0), point(0.0, 6.0)],
        Stroke::new(1.2_f32, INK),
    );
}
