use crate::{
    config::Config,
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
    task: Option<Task>,
    running: bool,
    stopping: bool,
    status: String,
    network_info: String,
    error: Option<String>,
    instance: Option<File>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        let mut app = Self {
            task: None,
            running: false,
            stopping: false,
            status: String::new(),
            network_info: String::new(),
            error: None,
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
        app
    }

    fn toggle(&mut self) {
        if let Some(task) = &self.task {
            task.stop();
            self.stopping = true;
            self.running = false;
            self.status = "Stopping DNS and restoring network...".into();
            return;
        }
        self.error = None;
        let result = (|| {
            let config = Config::embedded()?;
            let logger = Logger::for_config(&config)?;
            Task::start(config, logger)
        })();
        match result {
            Ok(task) => {
                self.task = Some(task);
                self.running = false;
                self.stopping = false;
                self.status = "Preparing hotspot...".into();
            }
            Err(e) => {
                self.error = Some(e);
            }
        }
    }

    fn poll_session(&mut self) {
        loop {
            let Some(task) = &self.task else {
                break;
            };
            let event = match task.events.try_recv() {
                Ok(event) => event,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.task.take();
                    self.running = false;
                    self.stopping = false;
                    self.error = Some("The network worker stopped unexpectedly. Tap DNS again to recover its changes.".into());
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

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll_session();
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

                // The control remains centered as the native window is resized.
                let center = area.center() - Vec2::new(0.0, 32.0);
                let diameter = (area.height() - 300.0).clamp(160.0, 240.0);
                let button = Rect::from_center_size(center, Vec2::splat(diameter));
                let running = self.running;
                let label = if running { "DNS ON" } else { "DNS OFF" };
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
                        "Cancel setup"
                    } else if running {
                        "Turn DNS off"
                    } else {
                        "Turn DNS on"
                    });
                let hovered = response.hovered() && enabled;
                let pressed = response.is_pointer_button_down_on();
                let p = ui.painter();
                let radius = diameter / 2.0 - if pressed { 3.0 } else { 0.0 };
                let accent = if running { AMBER } else { theme::STEEL };
                p.circle_stroke(center, radius + 8.0, Stroke::new(1.0, accent));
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
                        1.0,
                        if running || hovered {
                            AMBER
                        } else {
                            theme::BORDER
                        },
                    ),
                );
                if response.has_focus() {
                    p.circle_stroke(center, radius + 13.0, Stroke::new(2.0, AMBER));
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
                p.text(
                    center + Vec2::new(0.0, diameter * 0.19),
                    Align2::CENTER_CENTER,
                    label,
                    theme::display(30.0),
                    foreground,
                );
                p.text(
                    Pos2::new(center.x, button.bottom() + 42.0),
                    Align2::CENTER_CENTER,
                    if self.task.is_some() && !self.running {
                        &self.status
                    } else if !enabled {
                        "Another window is using DNS"
                    } else if running {
                        "Click to turn off"
                    } else {
                        "Click to turn on"
                    },
                    FontId::proportional(15.0),
                    MUTED,
                );
                if running {
                    let galley = ui.painter().layout(
                        self.network_info.clone(),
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
                            Stroke::new(1.0, AMBER),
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
                ui.label(RichText::new("DNS could not start").font(theme::display(20.0)));
                ui.add_space(8.0);
                ui.label(RichText::new(error).color(TEXT).size(15.0));
                ui.add_space(16.0);
                if ui.button("Got it").clicked() {
                    self.error = None;
                }
            });
            if modal.should_close() {
                self.error = None;
            }
        }
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

pub fn run() -> eframe::Result {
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
    eframe::run_native(
        "AvtoSoft DNS",
        eframe::NativeOptions {
            viewport,
            ..Default::default()
        },
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
