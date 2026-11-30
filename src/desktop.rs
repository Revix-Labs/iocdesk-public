#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use anyhow::{Context, Result};
use iocdesk::service::AppService;

fn run() -> Result<()> {
    let directory = directories::ProjectDirs::from("com", "iocdesk", "IOC Desk")
        .context("Cannot determine the user data directory")?
        .data_local_dir()
        .to_path_buf();
    let service = AppService::new(directory)?;
    iocdesk::gui::run(service, None)
}

fn main() {
    if let Err(error) = run() {
        rfd::MessageDialog::new()
            .set_title("IOC Desk could not open")
            .set_description(format!("{error:#}"))
            .set_level(rfd::MessageLevel::Error)
            .set_buttons(rfd::MessageButtons::Ok)
            .show();
    }
}
