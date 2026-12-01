//! Minimal local desktop workbench. No licensing, team, or update clients.
use crate::{engine, evidence, priority, model::*, service::AppService};
use anyhow::{Result, anyhow};
use eframe::egui;
use std::{path::PathBuf, sync::{Arc, mpsc::{self, Receiver, TryRecvError}}};
mod intel;

pub fn run(service: AppService, initial: Option<Review>) -> Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("assets/iocdesk.png"))
        .map_err(|e| anyhow!("Invalid application icon: {e}"))?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1100.0, 740.0])
            .with_min_inner_size([760.0, 480.0]).with_icon(Arc::new(icon)),
        ..Default::default()
    };
    eframe::run_native("IOC Desk · Free", options, Box::new(move |cc| {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        Ok(Box::new(Desk { service, review: initial, path: None, paste: String::new(),
            search: String::new(), reason: String::new(), selected: None, notice: String::new(),
            worker: None, dirty: false, intel: Default::default(), export_format: "csv".into(),
            all: false, profile: Profile::default(), confirm_replace: false, allow_close: false, confirm_exit: false }))
    })).map_err(|e| anyhow!("Could not open desktop: {e}"))
}

struct Desk {
    service: AppService,
    review: Option<Review>,
    path: Option<PathBuf>,
    paste: String,
    search: String,
    reason: String,
    selected: Option<usize>,
    notice: String,
    worker: Option<Receiver<Result<Review, String>>>,
    dirty: bool,
    intel: intel::IntelPanel,
    export_format: String,
    all: bool,
    profile: Profile,
    confirm_replace: bool,
    allow_close: bool,
    confirm_exit: bool,
}
impl Desk {
    fn can_replace(&mut self) -> bool {
        if self.dirty && !self.confirm_replace {
            self.notice = "Save your review first or enable Discard unsaved changes.".into();
            false
        } else { true }
    }
    fn analyze(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>, pasted: Option<String>) {
        if !self.can_replace() { return; }
        let profile = self.profile.clone();
        let (tx, rx) = mpsc::channel();
        self.worker = Some(rx);
        self.notice = "Analyzing evidence…".into();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<Review> {
                let sources = if let Some(text) = pasted {
                    vec![SourceInput::new("Pasted evidence", text, InputFormat::Text)]
                } else { evidence::load_paths(&paths, 0, 0)? };
                engine::analyze(sources, &profile, "IOC review")
            })().map_err(|e| format!("{e:#}"));
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }
    fn set_review(&mut self, review: Review, path: Option<PathBuf>, dirty: bool) {
        self.review = Some(review); self.path = path; self.dirty = dirty;
        self.selected = None; self.reason.clear(); self.confirm_replace = false;
        self.intel = Default::default();
    }
    fn save(&mut self) {
        let Some(review) = &self.review else { return; };
        let path = self.path.clone().or_else(|| rfd::FileDialog::new().set_file_name("review.json").add_filter("JSON", &["json"]).save_file());
        if let Some(path) = path {
            match self.service.save_review(review, &path) {
                Ok(()) => { self.path = Some(path); self.dirty = false; self.notice = "Review saved.".into(); }
                Err(e) => self.notice = format!("{e:#}"),
            }
        }
    }
    fn decide(&mut self, state: DecisionState) {
        if let (Some(review), Some(index)) = (&mut self.review, self.selected) {
            if review.indicators.get(index).is_some() {
                match AppService::decide_verified_indices(review, &[index], state, &self.reason) {
                    Ok(()) => { self.dirty = true; self.notice = "Decision saved in review.".into(); }
                    Err(e) => self.notice = format!("{e:#}"),
                }
            }
        }
    }
    fn exit_dialog(&mut self, ctx: &egui::Context) {
        if !self.confirm_exit {
            return;
        }

        egui::Modal::new(egui::Id::new("confirm_exit"))
            .show(ctx, |ui| {
                ui.heading("Exit IOC Desk?");

                if self.dirty {
                    ui.label("Your review contains unsaved changes.");
                }

                if self.worker.is_some() {
                    ui.label("Analysis is still in progress.");
                }

                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(
                        self.dirty,
                        egui::Button::new("Save and exit"),
                    ).clicked() {
                        self.save();

                        if !self.dirty {
                            self.allow_close = true;
                            self.confirm_exit = false;
                            ctx.send_viewport_cmd(
                                egui::ViewportCommand::Close
                            );
                        }
                    }

                    if ui.button("Exit without saving").clicked() {
                        self.allow_close = true;
                        self.confirm_exit = false;
                        ctx.send_viewport_cmd(
                            egui::ViewportCommand::Close
                        );
                    }

                    if ui.button("Cancel").clicked() {
                        self.confirm_exit = false;
                    }
                });
            });
    }
}
impl eframe::App for Desk {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(rx) = &self.worker {
            match rx.try_recv() {
                Ok(Ok(review)) => { self.worker = None; self.set_review(review, None, true); self.notice = "Analysis complete.".into(); }
                Ok(Err(e)) => { self.worker = None; self.notice = e; }
                Err(TryRecvError::Disconnected) => { self.worker = None; self.notice = "Analysis worker stopped.".into(); }
                Err(TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(100)),
            }
        }
        if ctx.input(|i| i.viewport().close_requested())
            && !self.allow_close
            && (self.dirty || self.worker.is_some())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_exit = true;
        }
        self.intel.poll(ctx);
        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.heading("IOC Desk / Mini");
            ui.add_enabled_ui(self.worker.is_none(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Import files").clicked() {
                        if let Some(paths) = rfd::FileDialog::new().pick_files() { self.analyze(ctx, paths, None); }
                    }
                    if ui.button("Import folder").clicked() {
                        if let Some(path) = rfd::FileDialog::new().pick_folder() { self.analyze(ctx, vec![path], None); }
                    }
                    if ui.button("Open review").clicked() && self.can_replace() {
                        if let Some(path) = rfd::FileDialog::new().add_filter("JSON", &["json"]).pick_file() {
                            match self.service.load_review(&path) { Ok(review) => self.set_review(review, Some(path), false), Err(e) => self.notice = format!("{e:#}") }
                        }
                    }
                    if ui.add_enabled(self.review.is_some(), egui::Button::new("Save review")).clicked() { self.save(); }
                    if ui.button("Load example").clicked() { self.analyze(ctx, vec![], Some("Observed hxxps://example[.]com/sample and 192.0.2.42".into())); }
                    if ui.button("Reputation / brief").clicked() { self.intel.open = true; }
                    if ui.button("Warning list").clicked() {
                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                            match engine::load_source(&path).and_then(|s| engine::parse_warning_list(&s.content)) {
                                Ok(list) => { self.profile.warning_lists.push(list); self.notice = "Warning list added for next analysis.".into(); }
                                Err(e) => self.notice = format!("{e:#}"),
                            }
                        }
                    }
                    ui.checkbox(&mut self.profile.export.defang, "Defang next review");
                    ui.checkbox(&mut self.confirm_replace, "Discard unsaved changes on replace");
                    if ui.button("Exit").clicked() {
                        if self.dirty || self.worker.is_some() {
                            self.confirm_exit = true;
                        } else {
                            self.allow_close = true;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    }
                });
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("export").selected_text(&self.export_format).show_ui(ui, |ui| {
                        for format in ["csv", "json", "txt", "html"] { ui.selectable_value(&mut self.export_format, format.to_owned(), format); }
                    });
                    ui.checkbox(&mut self.all, "Include all decisions");
                    if ui.add_enabled(self.review.is_some(), egui::Button::new("Export")).clicked() {
                        if let (Some(review), Some(path)) = (&self.review, rfd::FileDialog::new().set_file_name(format!("indicators.{}", self.export_format)).save_file()) {
                            self.notice = match self.service.export_basic(review, &path, &self.export_format, !self.all) { Ok(()) => "Export saved.".into(), Err(e) => format!("{e:#}") };
                        }
                    }
                    if self.dirty { ui.label("Unsaved changes"); }
                });
            });
            ui.label(&self.notice);
        });
        egui::TopBottomPanel::bottom("support_footer").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.small(concat!("IOC Desk Mini v", env!("CARGO_PKG_VERSION")));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.hyperlink_to(
                        "Buy me a Redbull",
                        "https://buy.polar.sh/polar_cl_W7vKVEfBeAzeG0BHH2T4TkrIW96Uu3o5boZsk3ZABZd",
                    )
                    .on_hover_text("Consider supporting us");
                });
            });
        });
        egui::SidePanel::right("details").default_width(360.0).resizable(true).show(ctx, |ui| {
            ui.heading("Evidence & decision");
            if let Some(indicator) = self.review.as_ref().and_then(|r| self.selected.and_then(|i| r.indicators.get(i))) {
                ui.label(format!("{} · {}", indicator.kind, indicator.value));
                ui.label(format!("Decision: {}", indicator.decision.state.as_str()));
                let priority = priority::evaluate(indicator, priority::PriorityRules::default());
                ui.label(format!("Review priority: {}", priority.level.label()));
                ui.label(format!("{} distinct evidence contents; {} repetition points; {} source points", priority.distinct_source_contents, priority.repeat_points, priority.source_points));
                ui.label("Priority is not a maliciousness verdict.");
                egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                    for f in &indicator.findings { ui.label(format!("{}: {}", f.code, f.message)); }
                    for o in &indicator.observations { ui.separator(); ui.label(format!("{} · {}", o.source_name, o.location)); ui.label(&o.raw); ui.label(&o.context); }
                });
                ui.label("Decision reason"); ui.text_edit_multiline(&mut self.reason);
                ui.add_enabled_ui(self.worker.is_none(), |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Keep").clicked() { self.decide(DecisionState::Keep); }
                        if ui.button("Exclude").clicked() { self.decide(DecisionState::Exclude); }
                        if ui.button("Pending").clicked() { self.decide(DecisionState::NeedsReview); }
                    });
                });
            } else { ui.label("Select an indicator to inspect its provenance."); }
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.collapsing("Paste evidence", |ui| {
                ui.add(egui::TextEdit::multiline(&mut self.paste).desired_rows(4).desired_width(f32::INFINITY));
                if ui.add_enabled(self.worker.is_none() && !self.paste.trim().is_empty(), egui::Button::new("Analyze text")).clicked() {
                    self.analyze(ctx, vec![], Some(self.paste.clone()));
                }
            });
            if self.worker.is_some() { ui.spinner(); }
            ui.horizontal(|ui| { ui.label("Search"); ui.text_edit_singleline(&mut self.search); });
            if let Some(review) = &self.review {
                let (kept, excluded, pending) = review.counts();
                ui.label(format!("{} indicators | {kept} kept | {excluded} excluded | {pending} pending | {} diagnostics", review.indicators.len(), review.issues.len()));
                ui.collapsing("Import diagnostics", |ui| {
                    egui::ScrollArea::vertical().max_height(120.0).show_rows(ui, 24.0, review.issues.len(), |ui, range| {
                        for i in range { let issue = &review.issues[i]; ui.label(format!("{} {}: {}", issue.source_name, issue.location, issue.message)); }
                    });
                });
                let search = self.search.to_lowercase();
                let visible: Vec<usize> = review.indicators.iter().enumerate().filter(|(_, i)| search.is_empty() || i.value.to_lowercase().contains(&search) || i.kind.as_str().contains(&search)).map(|(i, _)| i).collect();
                egui::ScrollArea::vertical().id_salt("indicators").show_rows(ui, 24.0, visible.len(), |ui, range| {
                    for row in range {
                        let index = visible[row]; let indicator = &review.indicators[index];
                        let text = format!("{} | {} | {}", indicator.kind, indicator.value, indicator.decision.state.as_str());
                        if ui.selectable_label(self.selected == Some(index), text).clicked() {
                            self.selected = Some(index); self.reason = indicator.decision.reason.clone();
                        }
                    }
                });
            } else { ui.label("Import files, a folder or pasted evidence to begin."); }
        });
        self.intel.dialog(ctx, self.review.as_ref());
        self.exit_dialog(ctx);
    }
}
