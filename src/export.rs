use crate::{engine, model::*, storage};
use anyhow::{Result, bail, ensure};
use serde_json::json;
use std::path::Path;

pub const COLUMN_FIELDS: &[&str] = &[
    "type",
    "value",
    "decision",
    "reason",
    "sources",
    "locations",
    "warnings",
    "occurrences",
    "first_source",
    "id",
];

pub fn validate_columns(columns: &[ExportColumn]) -> Result<()> {
    ensure!(
        !columns.is_empty() && columns.len() <= 32,
        "Select between 1 and 32 output columns"
    );
    for col in columns {
        ensure!(
            COLUMN_FIELDS.contains(&col.field.as_str()),
            "Unknown output column {}",
            col.field
        );
        ensure!(
            !col.heading.trim().is_empty() && col.heading.len() <= 200,
            "Column headings must contain 1–200 bytes"
        );
    }
    Ok(())
}

/// Keep CSV cells inert when opened in spreadsheet software.
pub fn spreadsheet_safe(s: &str) -> String {
    if s.trim_start().starts_with(['=', '+', '-', '@']) || s.starts_with(['\t', '\r', '\n']) {
        format!("'{s}")
    } else {
        s.to_owned()
    }
}

fn display_value(i: &Indicator, settings: &ExportSettings) -> String {
    if settings.defang {
        engine::defang(&i.value, i.kind)
    } else {
        i.value.clone()
    }
}
fn field(i: &Indicator, name: &str, settings: &ExportSettings) -> String {
    match name {
        "type" => i.kind.to_string(),
        "value" => display_value(i, settings),
        "decision" => i.decision.state.as_str().into(),
        "reason" => i.decision.reason.clone(),
        "id" => i.id.clone(),
        "first_source" => i
            .observations
            .first()
            .map(|o| o.source_name.clone())
            .unwrap_or_default(),
        "sources" => {
            let mut s: Vec<_> = i
                .observations
                .iter()
                .map(|o| o.source_name.as_str())
                .collect();
            s.sort();
            s.dedup();
            s.join("; ")
        }
        "locations" => i
            .observations
            .iter()
            .map(|o| format!("{}: {}", o.source_name, o.location))
            .collect::<Vec<_>>()
            .join("; "),
        "warnings" => i
            .findings
            .iter()
            .map(|f| f.message.as_str())
            .collect::<Vec<_>>()
            .join("; "),
        "occurrences" => i.observations.len().to_string(),
        _ => String::new(),
    }
}

fn selected(review: &Review, kept_only: bool) -> Vec<&Indicator> {
    review
        .indicators
        .iter()
        .filter(|i| !kept_only || i.decision.state == DecisionState::Keep)
        .collect()
}

pub fn csv_bytes(review: &Review, settings: &ExportSettings, kept_only: bool) -> Result<Vec<u8>> {
    validate_columns(&settings.columns)?;
    let mut out = csv::Writer::from_writer(Vec::new());
    out.write_record(
        settings
            .columns
            .iter()
            .map(|c| spreadsheet_safe(&c.heading)),
    )?;
    for i in selected(review, kept_only) {
        out.write_record(
            settings
                .columns
                .iter()
                .map(|c| spreadsheet_safe(&field(i, &c.field, settings))),
        )?;
    }
    out.flush()?;
    Ok(out.into_inner()?)
}

pub fn text_bytes(review: &Review, settings: &ExportSettings, kept_only: bool) -> Vec<u8> {
    let mut result = selected(review, kept_only)
        .into_iter()
        .map(|i| display_value(i, settings))
        .collect::<Vec<_>>()
        .join("\n");
    if !result.is_empty() {
        result.push('\n');
    }
    result.into_bytes()
}

pub fn json_bytes(review: &Review, settings: &ExportSettings, kept_only: bool) -> Result<Vec<u8>> {
    let rows:Vec<_>=selected(review,kept_only).into_iter().map(|i|json!({"id":i.id,"type":i.kind,"value":display_value(i,settings),"decision":i.decision,"findings":i.findings,"observations":i.observations})).collect();
    let mut out = serde_json::to_vec_pretty(
        &json!({"schema_version":SCHEMA_VERSION,"tool":"iocdesk","tool_version":env!("CARGO_PKG_VERSION"),"engine_version":review.engine_version,"review_id":review.id,"title":review.title,"profile_sha256":review.profile_hash,"defanged":settings.defang,"kept_only":kept_only,"indicators":rows}),
    )?;
    out.push(b'\n');
    Ok(out)
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn html_bytes(review: &Review, settings: &ExportSettings, kept_only: bool) -> Vec<u8> {
    let (kept, excluded, pending) = review.counts();
    let mut html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>{}</title><style>body{{font:15px/1.5 system-ui,sans-serif;background:#f7f9fa;color:#14242d;margin:36px auto;max-width:1240px;padding:0 24px}}h1{{font-size:30px}}.muted{{color:#526671}}table{{border-collapse:collapse;width:100%;background:white}}th,td{{border:1px solid #d6dfe3;padding:10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#e8f0f0}}code{{white-space:pre-wrap}}.keep{{color:#12664e}}.exclude{{color:#a1443c}}.needs_review{{color:#8b5b09}}small{{display:block;margin-top:6px}}details{{margin:8px 0}}summary{{cursor:pointer}}@media print{{body{{margin:0;font-size:10pt}}}}</style><h1>{}</h1><p class="muted">IOC Desk {} · Local review report · {}</p><p><strong>{}</strong> kept · <strong>{}</strong> excluded · <strong>{}</strong> need review</p><p>These are extracted candidates and analyst decisions. Warning-list matches supply context; they are not reputation verdicts. {} Display values are {}.</p><table><thead><tr><th>Type / indicator</th><th>Decision</th><th>Evidence and context</th></tr></thead><tbody>"#,
        html_escape(&review.title),
        html_escape(&review.title),
        env!("CARGO_PKG_VERSION"),
        html_escape(&review.created_at),
        kept,
        excluded,
        pending,
        if kept_only {
            "This report shows kept entries only."
        } else {
            "This report includes the full review."
        },
        if settings.defang {
            "defanged"
        } else {
            "refanged"
        }
    );
    for i in selected(review, kept_only) {
        html.push_str(&format!("<tr><td><small>{}</small><code>{}</code></td><td class=\"{}\"><strong>{}</strong><p>{}</p></td><td>",i.kind,html_escape(&display_value(i,settings)),i.decision.state.as_str(),i.decision.state.as_str(),html_escape(&i.decision.reason)));
        for f in &i.findings {
            html.push_str(&format!(
                "<p><strong>{}</strong>: {}</p>",
                html_escape(&f.code),
                html_escape(&f.message)
            ));
        }
        for o in &i.observations {
            html.push_str(&format!("<details><summary>{} · {}</summary><p>Original: <code>{}</code></p><p><code>{}</code></p><small>Source SHA-256: {}</small></details>",html_escape(&o.source_name),html_escape(&o.location),html_escape(&o.raw),html_escape(&o.context),html_escape(&o.source_sha256)));
        }
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table>");
    if !review.issues.is_empty() {
        html.push_str("<h2>Import diagnostics</h2><ul>");
        for issue in &review.issues {
            html.push_str(&format!(
                "<li>{} · {}: {} <code>{}</code></li>",
                html_escape(&issue.source_name),
                html_escape(&issue.location),
                html_escape(&issue.message),
                html_escape(&issue.raw)
            ));
        }
        html.push_str("</ul>");
    }
    html.push_str(&format!(
        "<p class=\"muted\">Review {} · Profile SHA-256 {}</p></html>",
        html_escape(&review.id),
        html_escape(&review.profile_hash)
    ));
    html.into_bytes()
}

pub fn basic(review: &Review, path: &Path, format: &str, kept_only: bool) -> Result<()> {
    let settings = ExportSettings {
        defang: review.profile.export.defang,
        ..ExportSettings::default()
    };
    let data = match format.to_ascii_lowercase().as_str() {
        "csv" => csv_bytes(review, &settings, kept_only)?,
        "json" => json_bytes(review, &settings, kept_only)?,
        "txt" | "text" => text_bytes(review, &settings, kept_only),
        "html" => html_bytes(review, &settings, kept_only),
        _ => bail!("Choose csv, json, txt, or html"),
    };
    storage::atomic_write(path, &data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn csv_formula_cells_are_inert() {
        for s in ["=SUM(1,2)", " +cmd", "\tvalue", "@formula", "-42"] {
            assert!(spreadsheet_safe(s).starts_with('\''));
        }
        assert_eq!(spreadsheet_safe("192.0.2.1"), "192.0.2.1");
    }
    #[test]
    fn hostile_html_is_text() {
        assert_eq!(
            html_escape("<script>\"&'"),
            "&lt;script&gt;&quot;&amp;&#39;"
        );
    }
}
