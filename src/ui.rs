use crate::{
    config::Config,
    i18n::Language,
    logging::Logger,
    session::{Event, Task},
    theme,
};
use eframe::egui::{self, Align2, FontId, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use std::{
    fs::{File, OpenOptions},
    time::Duration,
};
use theme::{AMBER, INK, MUTED, SURFACE, TEXT};

struct App {
    logger: Logger,
    language: Language,
    task: Option<Task>,
    running: bool,
    stopping: bool,
    status: String,
    network_info: String,
    error: Option<String>,
    instance: Option<File>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, logger: Logger, error: Option<String>) -> Self {
        theme::install(&cc.egui_ctx);
        let mut app = Self {
            logger,
            language: Language::default(),
            task: None,
            running: false,
            stopping: false,
            status: String::new(),
            network_info: String::new(),
            error,
            instance: None,
        };
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(std::env::temp_dir().join("avtosoft-dns.instance.lock"));
        match lock {
            Ok(file) => match fs2::FileExt::try_lock_exclusive(&file) {
                Ok(()) => app.instance = Some(file),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    app.error = Some(
                        "AvtoSoft is already running. Use the existing application window.".into(),
                    )
                }
                Err(e) => app.error = Some(format!("Cannot check application lock: {e}")),
            },
            Err(e) => app.error = Some(format!("Cannot create application lock: {e}")),
        }
        if let Some(error) = &app.error {
            app.logger.write(error);
        }
        app.logger.write("Application window initialized");
        app
    }

    fn toggle(&mut self) {
        if let Some(task) = &self.task {
            self.logger.write("DNS OFF requested by user");
            task.stop();
            self.stopping = true;
            self.running = false;
            self.status = "Stopping DNS and restoring network...".into();
            return;
        }
        self.error = None;
        self.logger.write("DNS ON requested by user");
        let result = (|| {
            let config = Config::embedded()?;
            Task::start(config, self.logger.clone())
        })();
        match result {
            Ok(task) => {
                self.task = Some(task);
                self.running = false;
                self.stopping = false;
                self.status = "Preparing hotspot...".into();
            }
            Err(e) => {
                self.logger.write(&e);
                self.error = Some(e);
            }
        }
    }

    fn poll_session(&mut self) {
        while let Some(task) = &self.task {
            let event = match task.events.try_recv() {
                Ok(event) => event,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.task.take();
                    self.running = false;
                    self.stopping = false;
                    self.error = Some("The network worker stopped unexpectedly. Tap DNS again to recover its changes.".into());
                    self.logger.write(self.error.as_deref().unwrap());
                    break;
                }
            };
            match event {
                Event::Progress(message) => {
                    self.status = message;
                }
                Event::Ready(info) => {
                    self.network_info = info;
                    if !self.stopping {
                        self.running = true;
                        self.status.clear();
                    }
                }
                Event::Restoring => {
                    self.running = false;
                    self.stopping = true;
                    self.status = "Restoring network...".into();
                }
                Event::Finished(result) => {
                    self.task.take();
                    self.running = false;
                    self.stopping = false;
                    self.status.clear();
                    self.network_info.clear();
                    if let Err(error) = result {
                        self.error = Some(error);
                    }
                }
            }
        }
    }
}

impl App {
    fn show(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(INK))
            .show(ctx, |ui| {
                let area = ui.max_rect();
                let pad = 28.0;
                let logo = Rect::from_min_size(area.min + Vec2::splat(pad), Vec2::splat(42.0));
                ui.put(
                    logo,
                    egui::Image::new(egui::include_image!("../assets/avtosoft-mark.svg")),
                );
                let p = ui.painter();
                let avto = p.text(
                    logo.right_center() + Vec2::new(10.0, 0.0),
                    Align2::LEFT_CENTER,
                    "avto",
                    theme::display(26.0),
                    TEXT,
                );
                p.text(
                    avto.right_center() + Vec2::new(-1.0, 0.0),
                    Align2::LEFT_CENTER,
                    "soft",
                    theme::display(26.0),
                    MUTED,
                );

                let selector = Rect::from_min_size(
                    Pos2::new(area.right() - pad - 112.0, logo.top() + 1.0),
                    Vec2::new(112.0, 40.0),
                );
                ui.painter().rect_filled(selector, 12.0, SURFACE);
                for (index, language, caption, name) in [
                    (0, Language::English, "ENG", "English"),
                    (1, Language::Russian, "RUS", "Русский"),
                ] {
                    let rect = Rect::from_min_size(
                        selector.min + Vec2::new(index as f32 * 56.0, 0.0),
                        Vec2::new(56.0, 40.0),
                    );
                    let response =
                        ui.interact(rect, ui.id().with(("language", index)), Sense::click());
                    if response.clicked() {
                        self.language = language;
                    }
                    let selected = self.language == language;
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::RadioButton,
                            true,
                            selected,
                            name,
                        )
                    });
                    if selected || response.hovered() {
                        ui.painter().rect_filled(
                            rect.shrink(3.0),
                            9.0,
                            if selected { AMBER } else { theme::STEEL },
                        );
                    }
                    if response.has_focus() {
                        ui.painter().rect_stroke(
                            rect,
                            12.0,
                            Stroke::new(1.0_f32, AMBER),
                            egui::StrokeKind::Inside,
                        );
                    }
                    ui.painter().text(
                        rect.center(),
                        Align2::CENTER_CENTER,
                        caption,
                        theme::display(12.0),
                        if selected { INK } else { MUTED },
                    );
                    response
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(name);
                }
                let language = self.language;

                // The control remains centered as the native window is resized.
                let center = area.center() - Vec2::new(0.0, 32.0);
                let diameter = (area.height() - 300.0).clamp(160.0, 240.0);
                let button = Rect::from_center_size(center, Vec2::splat(diameter));
                let running = self.running;
                let label = if running {
                    language.text("DNS ON", "DNS ВКЛ")
                } else {
                    language.text("DNS OFF", "DNS ВЫКЛ")
                };
                let enabled = self.instance.is_some() && !self.stopping;
                let response = ui
                    .add_enabled_ui(enabled, |ui| {
                        ui.interact(button, ui.id().with("dns-toggle"), Sense::click())
                    })
                    .inner;
                response.widget_info(|| {
                    egui::WidgetInfo::selected(egui::WidgetType::Button, enabled, running, label)
                });
                let response = response
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(if self.task.is_some() && !running {
                        language.text("Cancel setup", "Отменить настройку")
                    } else if running {
                        language.text("Turn DNS off", "Выключить DNS")
                    } else {
                        language.text("Turn DNS on", "Включить DNS")
                    });
                let hovered = response.hovered() && enabled;
                let pressed = response.is_pointer_button_down_on();
                let p = ui.painter();
                let radius = diameter / 2.0 - if pressed { 3.0 } else { 0.0 };
                let accent = if running { AMBER } else { theme::STEEL };
                p.circle_stroke(center, radius + 8.0, Stroke::new(1.0_f32, accent));
                let fill = if running {
                    if hovered { theme::AMBER_HOVER } else { AMBER }
                } else if hovered {
                    theme::STEEL
                } else {
                    SURFACE
                };
                p.circle_filled(center, radius, fill);
                p.circle_stroke(
                    center,
                    radius,
                    Stroke::new(
                        1.0_f32,
                        if running || hovered {
                            AMBER
                        } else {
                            theme::BORDER
                        },
                    ),
                );
                if response.has_focus() {
                    p.circle_stroke(center, radius + 13.0, Stroke::new(2.0_f32, AMBER));
                }
                let foreground = if running {
                    INK
                } else if enabled {
                    TEXT
                } else {
                    MUTED
                };
                theme::power_icon(
                    p,
                    center - Vec2::new(0.0, diameter * 0.12),
                    diameter * 0.14,
                    if running { INK } else { AMBER },
                );
                let text_width = p
                    .layout_no_wrap(label.into(), theme::display(30.0), foreground)
                    .size()
                    .x;
                let font_size = 30.0 * ((diameter - 32.0) / text_width).min(1.0);
                p.text(
                    center + Vec2::new(0.0, diameter * 0.19),
                    Align2::CENTER_CENTER,
                    label,
                    theme::display(font_size),
                    foreground,
                );
                let helper = if self.task.is_some() && !self.running {
                    language.message(&self.status)
                } else if !enabled {
                    language
                        .text(
                            "Another window is using DNS",
                            "DNS используется другим окном",
                        )
                        .into()
                } else if running {
                    language
                        .text("Click to turn off", "Нажмите, чтобы выключить")
                        .into()
                } else {
                    language
                        .text("Click to turn on", "Нажмите, чтобы включить")
                        .into()
                };
                let helper = p.layout(
                    helper,
                    FontId::proportional(15.0),
                    MUTED,
                    area.width() - pad * 2.0,
                );
                p.galley(
                    Pos2::new(center.x - helper.size().x / 2.0, button.bottom() + 30.0),
                    helper,
                    MUTED,
                );
                if running {
                    let galley = ui.painter().layout(
                        language.network_info(&self.network_info),
                        FontId::proportional(13.0),
                        MUTED,
                        area.width() - 56.0,
                    );
                    ui.painter().galley(
                        Pos2::new(center.x - galley.size().x / 2.0, button.bottom() + 62.0),
                        galley,
                        MUTED,
                    );
                }

                if response.clicked() && enabled {
                    self.toggle();
                }

                // Telegram is the only footer action.
                let contact = Rect::from_min_size(
                    Pos2::new(area.right() - pad - 48.0, area.bottom() - 72.0),
                    Vec2::splat(48.0),
                );
                let link = ui.interact(contact, ui.id().with("telegram"), Sense::click());
                link.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Link, true, "Telegram: @inachee")
                });
                let link = link
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text("Telegram: @inachee");
                if link.hovered() || link.has_focus() {
                    ui.painter().rect_filled(contact, 14.0, SURFACE);
                    if link.has_focus() {
                        ui.painter().rect_stroke(
                            contact,
                            14.0,
                            Stroke::new(1.0_f32, AMBER),
                            egui::StrokeKind::Inside,
                        );
                    }
                }
                theme::telegram_icon(
                    ui.painter(),
                    contact.center(),
                    if link.hovered() { AMBER } else { MUTED },
                );
                if link.clicked() {
                    ctx.open_url(egui::OpenUrl::new_tab("https://t.me/inachee"));
                }
            });
        if let Some(error) = self.error.clone() {
            let modal = egui::Modal::new(egui::Id::new("dns-error")).show(ctx, |ui| {
                ui.set_width((ctx.screen_rect().width() - 80.0).min(380.0));
                ui.label(
                    RichText::new(self.language.text("DNS could not start", "Ошибка DNS"))
                        .font(theme::display(20.0)),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(self.language.message(&error))
                        .color(TEXT)
                        .size(15.0),
                );
                ui.add_space(16.0);
                if ui.button(self.language.text("Got it", "Понятно")).clicked() {
                    self.error = None;
                }
            });
            if modal.should_close() {
                self.error = None;
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll_session();
        self.show(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

pub fn run() -> eframe::Result {
    let (logger, error) = match Config::embedded().and_then(|config| Logger::for_config(&config)) {
        Ok(logger) => (logger, None),
        Err(error) => {
            eprintln!("{error}");
            (Logger::disabled(), Some(error))
        }
    };
    #[cfg(debug_assertions)]
    crate::logging::install_panic_hook(logger.clone());
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([600.0, 600.0])
        .with_min_inner_size([440.0, 460.0]);
    if let Ok(icon) =
        egui_extras::image::load_svg_bytes(include_bytes!("../assets/avtosoft-mark.svg"))
    {
        viewport = viewport.with_icon(egui::IconData {
            width: icon.size[0] as u32,
            height: icon.size[1] as u32,
            rgba: icon
                .pixels
                .iter()
                .flat_map(|pixel| pixel.to_array())
                .collect(),
        });
    }
    let app_logger = logger.clone();
    let result = eframe::run_native(
        "AvtoSoft DNS",
        eframe::NativeOptions {
            viewport,
            ..Default::default()
        },
        Box::new(move |cc| Ok(Box::new(App::new(cc, app_logger, error)))),
    );
    match &result {
        Ok(()) => logger.write("Application closed"),
        Err(error) => logger.write(&format!("GUI failed: {error}")),
    }
    logger.flush();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_selector_updates_rendered_text_without_changing_dns_state() {
        for size in [Vec2::new(600.0, 600.0), Vec2::new(440.0, 460.0)] {
            let ctx = egui::Context::default();
            theme::install(&ctx);
            let mut app = App {
                logger: Logger::disabled(),
                language: Language::English,
                task: None,
                running: false,
                stopping: false,
                status: String::new(),
                network_info: String::new(),
                error: None,
                instance: None,
            };
            let mut render = |events| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                        events,
                        ..Default::default()
                    },
                    |ctx| app.show(ctx),
                )
            };
            let button_text = |output: &egui::FullOutput, expected: &str| {
                output.shapes.iter().any(|shape| {
                    if let egui::Shape::Text(text) = &shape.shape
                        && text.galley.text() == expected
                    {
                        let bounds = Rect::from_min_size(text.pos, text.galley.size());
                        let center = Pos2::new(size.x / 2.0, size.y / 2.0 - 32.0);
                        let diameter = (size.y - 300.0).clamp(160.0, 240.0);
                        assert!(
                            Rect::from_center_size(center, Vec2::splat(diameter))
                                .contains_rect(bounds)
                        );
                        return true;
                    }
                    false
                })
            };
            assert!(button_text(&render(vec![]), "DNS OFF"));
            let mut click = |x| {
                let pos = Pos2::new(x, 49.0);
                render(vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ]);
                render(vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }])
            };
            assert!(button_text(&click(size.x - 56.0), "DNS ВЫКЛ"));
            assert!(button_text(&click(size.x - 112.0), "DNS OFF"));
            assert!(!app.running);
            assert!(!app.stopping);
            assert!(app.task.is_none());
            app.language = Language::Russian;
            app.running = true;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ctx| app.show(ctx),
            );
            assert!(button_text(&output, "DNS ВКЛ"));
        }
    }
}
