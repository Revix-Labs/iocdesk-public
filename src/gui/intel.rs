use crate::{
    brief,
    enrichment::{self, ReputationReport},
    model::Review,
    storage,
};
use eframe::egui::{self, RichText};
use std::sync::mpsc::{self, Receiver, TryRecvError};

pub(super) struct IntelPanel {
    pub open: bool,
    pub consent: bool,
    pub limit: usize,
    pub report: Option<ReputationReport>,
    worker: Option<Receiver<Result<ReputationReport, String>>>,
    error: Option<String>,
}
impl Default for IntelPanel {
    fn default() -> Self {
        Self {
            open: false,
            consent: false,
            limit: 25,
            report: None,
            worker: None,
            error: None,
        }
    }
}
impl IntelPanel {
    pub fn poll(&mut self, ctx: &egui::Context) {
        if let Some(receiver) = &self.worker {
            match receiver.try_recv() {
                Ok(Ok(report)) => {
                    self.report = Some(report);
                    self.worker = None;
                    self.error = None;
                }
                Ok(Err(error)) => {
                    self.worker = None;
                    self.error = Some(error);
                }
                Err(TryRecvError::Disconnected) => {
                    self.worker = None;
                    self.error = Some("Reputation worker terminated unexpectedly".into());
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(200))
                }
            }
        }
    }
    pub fn copy_brief(&self, ctx: &egui::Context, review: &Review) -> Result<(), String> {
        let relevant = self
            .report
            .as_ref()
            .filter(|report| report.review_id == review.id);
        let markdown = brief::markdown(review, relevant, true).map_err(|e| e.to_string())?;
        ctx.copy_text(markdown);
        Ok(())
    }
    pub fn dialog(&mut self, ctx: &egui::Context, review: Option<&Review>) {
        if !self.open {
            return;
        }
        let mut open = self.open;
        egui::Window::new("IOC Desk · Evidence-linked intelligence")
            .open(&mut open).default_width(730.0).resizable(true).show(ctx, |ui| {
                let Some(review) = review else {
                    ui.label("Open or import a review first.");
                    return;
                };
                ui.label("Optional external lookups via user-supplied API keys. Results are advisory; they never modify decisions or authorize deployment.");
                ui.label(RichText::new("Set IOCDESK_VT_API_KEY, IOCDESK_ABUSEIPDB_API_KEY or IOCDESK_URLHAUS_AUTH_KEY before starting IOC Desk.").small());
                ui.add(egui::Slider::new(&mut self.limit, 1..=100).text("Max indicators"));
                ui.checkbox(&mut self.consent, "I authorize sharing selected public indicators with external providers");
                ui.horizontal(|ui| {
                    if ui.add_enabled(self.consent && self.worker.is_none(), egui::Button::new("Check reputation")) .clicked() {
                        let review = review.clone();
                        let limit = self.limit;
                        let context = ctx.clone();
                        let (sender, receiver) = mpsc::channel();
                        self.worker = Some(receiver);
                        self.error = None;
                        self.report = None;
                        std::thread::spawn(move || {
                            let result = enrichment::analyze(&review, true, limit).map_err(|e| e.to_string());
                            let _ = sender.send(result);
                            context.request_repaint();
                        });
                    }
                    if self.worker.is_some() { ui.spinner(); ui.label("Checking providers…"); }
                    if ui.button("Copy evidence-cited agent brief").clicked()
                        && let Err(error) = self.copy_brief(ctx, review)
                    {
                        self.error = Some(error);
                    }
                    if let Some(report) = &self.report
                        && ui.button("Save reputation JSON…").clicked()
                        && let Some(path) = rfd::FileDialog::new().set_file_name("iocdesk-reputation.json")
                            .add_filter("JSON", &["json"]).save_file()
                        && let Err(error) = storage::write_json(&path, report)
                    {
                        self.error = Some(error.to_string());
                    }
                });
                if let Some(error) = &self.error {
                    ui.label(RichText::new(error).color(egui::Color32::LIGHT_RED));
                }
                if let Some(report) = &self.report {
                    ui.separator();
                    ui.label(format!("Checked {} indicators; {} provider lookups. No automatic decision changes.", report.indicators.len(), report.lookups));
                    egui::ScrollArea::vertical().max_height(350.0).show(ui, |ui| {
                        for intel in &report.indicators {
                            egui::CollapsingHeader::new(format!("{} · {}", intel.kind, intel.value))
                                .show(ui, |ui| {
                                    ui.label(&intel.caution);
                                    for signal in &intel.signals {
                                        ui.label(format!("{} — {}: {}", signal.provider, signal.status, signal.description));
                                        if !signal.source_url.is_empty() {
                                            ui.hyperlink_to("Provider evidence", &signal.source_url);
                                        }
                                    }
                                });
                        }
                    });
                }
            });
        self.open = open;
    }
}
