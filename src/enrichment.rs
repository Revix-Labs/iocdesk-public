//! Opt-in, bounded reputation lookups. No service keys are written to reviews,
//! logs, or output; lookup results are advisory and never change review decisions.
use crate::model::{self, Indicator, IndicatorKind, Review};
use anyhow::{Context, Result, ensure};
use reqwest::{blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    env,
    io::Read,
    net::IpAddr,
    time::Duration,
};

const MAX_API_BYTES: u64 = 256 * 1024;
const MAX_LOOKUPS: usize = 100;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceSignal {
    pub provider: String,
    pub status: String,
    pub description: String,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub source_url: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndicatorReputation {
    pub indicator_id: String,
    pub kind: IndicatorKind,
    pub value: String,
    pub signals: Vec<EvidenceSignal>,
    pub caution: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReputationReport {
    pub schema_version: u32,
    pub review_id: String,
    pub review_sha256: String,
    pub checked_at: String,
    pub lookups: usize,
    pub indicators: Vec<IndicatorReputation>,
}

fn client() -> Result<Client> {
    Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(12))
        .build()
        .context("Could not initialize reputation HTTP client")
}

fn bounded_json(response: reqwest::blocking::Response) -> Result<Value> {
    ensure!(
        response.status().is_success(),
        "Provider returned a non-success status"
    );
    if let Some(size) = response.content_length() {
        ensure!(size <= MAX_API_BYTES, "Provider response too large");
    }
    let mut body = Vec::new();
    response.take(MAX_API_BYTES + 1).read_to_end(&mut body)?;
    ensure!(
        body.len() as u64 <= MAX_API_BYTES,
        "Provider response too large"
    );
    serde_json::from_slice(&body).context("Provider returned malformed JSON")
}

fn is_public(i: &Indicator) -> bool {
    match i.kind {
        IndicatorKind::Ipv4 | IndicatorKind::Ipv6 => {
            let Ok(ip) = i.value.parse::<IpAddr>() else {
                return false;
            };
            match ip {
                IpAddr::V4(ip) => {
                    let forbidden = [
                        "0.0.0.0/8",
                        "10.0.0.0/8",
                        "100.64.0.0/10",
                        "127.0.0.0/8",
                        "169.254.0.0/16",
                        "172.16.0.0/12",
                        "192.0.0.0/24",
                        "192.0.2.0/24",
                        "192.168.0.0/16",
                        "198.18.0.0/15",
                        "198.51.100.0/24",
                        "203.0.113.0/24",
                        "224.0.0.0/4",
                        "240.0.0.0/4",
                    ];
                    !forbidden.iter().any(|net| {
                        net.parse::<ipnet::Ipv4Net>()
                            .expect("valid embedded reserved network")
                            .contains(&ip)
                    })
                }
                IpAddr::V6(ip) => {
                    if let Some(mapped) = ip.to_ipv4_mapped() {
                        return is_public(&Indicator {
                            kind: IndicatorKind::Ipv4,
                            value: mapped.to_string(),
                            ..i.clone()
                        });
                    }
                    !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_unique_local()
                        && !ip.is_unicast_link_local()
                        && !"2001:db8::/32"
                            .parse::<ipnet::Ipv6Net>()
                            .expect("valid documentation address range")
                            .contains(&ip)
                }
            }
        }
        IndicatorKind::Domain | IndicatorKind::Email => {
            let domain = if i.kind == IndicatorKind::Email {
                i.value.rsplit('@').next().unwrap_or("")
            } else {
                &i.value
            };
            domain.contains('.')
                && ![
                    ".example",
                    ".invalid",
                    ".test",
                    ".localhost",
                    ".local",
                    ".lan",
                    ".internal",
                    ".corp",
                    ".home",
                    ".onion",
                    ".arpa",
                ]
                .iter()
                .any(|suffix| domain.to_ascii_lowercase().ends_with(suffix))
        }
        IndicatorKind::Url => {
            let Ok(url) = url::Url::parse(&i.value) else {
                return false;
            };
            if url.scheme() != "https" && url.scheme() != "http" {
                return false;
            }
            if !url.username().is_empty() || url.password().is_some() {
                return false;
            }
            let Some(host) = url.host_str() else {
                return false;
            };
            let stub = Indicator {
                value: host.to_string(),
                kind: if host.parse::<IpAddr>().is_ok() {
                    if host.contains(':') {
                        IndicatorKind::Ipv6
                    } else {
                        IndicatorKind::Ipv4
                    }
                } else {
                    IndicatorKind::Domain
                },
                ..i.clone()
            };
            is_public(&stub)
        }
        _ => true,
    }
}

fn vt_path(indicator: &Indicator) -> Option<(String, String)> {
    let (resource, path) = match indicator.kind {
        IndicatorKind::Ipv4 | IndicatorKind::Ipv6 => ("ip-address", "ip_addresses"),
        IndicatorKind::Domain => ("domain", "domains"),
        IndicatorKind::Md5 | IndicatorKind::Sha1 | IndicatorKind::Sha256 => ("file", "files"),
        _ => return None,
    };
    let escaped: String =
        url::form_urlencoded::byte_serialize(indicator.value.as_bytes()).collect();
    Some((
        format!("https://www.virustotal.com/gui/{resource}/{}", escaped),
        format!("https://www.virustotal.com/api/v3/{path}/{escaped}"),
    ))
}

fn vt_signal(client: &Client, indicator: &Indicator, key: &str) -> Result<Option<EvidenceSignal>> {
    let Some((source_url, api_url)) = vt_path(indicator) else {
        return Ok(None);
    };
    let data = bounded_json(client.get(api_url).header("x-apikey", key).send()?)?;
    let stats = &data["data"]["attributes"]["last_analysis_stats"];
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0);
    let malicious = stats["malicious"].as_u64().unwrap_or(0);
    let harmless = stats["harmless"].as_u64().unwrap_or(0);
    let undetected = stats["undetected"].as_u64().unwrap_or(0);
    Ok(Some(EvidenceSignal {
        provider: "VirusTotal".into(),
        status: if malicious + suspicious > 0 {
            "reported_suspicious"
        } else {
            "no_positive_reports"
        }
        .into(),
        description: format!(
            "Malicious {malicious}, suspicious {suspicious}, harmless {harmless}, undetected {undetected} engines. No-positive is not proof of safety."
        ),
        first_seen: data["data"]["attributes"]["first_submission_date"]
            .as_i64()
            .map(|v| v.to_string()),
        last_seen: data["data"]["attributes"]["last_analysis_date"]
            .as_i64()
            .map(|v| v.to_string()),
        source_url,
    }))
}

fn abuse_signal(
    client: &Client,
    indicator: &Indicator,
    key: &str,
) -> Result<Option<EvidenceSignal>> {
    if !matches!(indicator.kind, IndicatorKind::Ipv4 | IndicatorKind::Ipv6) {
        return Ok(None);
    }
    let data = bounded_json(
        client
            .get("https://api.abuseipdb.com/api/v2/check")
            .header("Key", key)
            .header("Accept", "application/json")
            .query(&[
                ("ipAddress", indicator.value.as_str()),
                ("maxAgeInDays", "90"),
            ])
            .send()?,
    )?;
    let score = data["data"]["abuseConfidenceScore"]
        .as_u64()
        .context("AbuseIPDB response missing score")?;
    let reports = data["data"]["totalReports"].as_u64().unwrap_or(0);
    Ok(Some(EvidenceSignal {
        provider: "AbuseIPDB".into(),
        status: if score > 0 {
            "reported_abuse"
        } else {
            "no_positive_reports"
        }
        .into(),
        description: format!(
            "Abuse confidence {score}/100, {reports} reports within the queried 90-day window. Scores are provider assessments, not IOC Desk verdicts."
        ),
        first_seen: None,
        last_seen: data["data"]["lastReportedAt"].as_str().map(str::to_string),
        source_url: format!("https://www.abuseipdb.com/check/{}", indicator.value),
    }))
}

fn urlhaus_signal(
    client: &Client,
    indicator: &Indicator,
    key: &str,
) -> Result<Option<EvidenceSignal>> {
    if indicator.kind != IndicatorKind::Url {
        return Ok(None);
    }
    let data = bounded_json(
        client
            .post("https://urlhaus-api.abuse.ch/v1/url/")
            .header("Auth-Key", key)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(format!(
                "url={}",
                url::form_urlencoded::byte_serialize(indicator.value.as_bytes())
                    .collect::<String>()
            ))
            .send()?,
    )?;
    let status = data["query_status"]
        .as_str()
        .context("URLhaus response missing query_status")?;
    ensure!(
        status == "ok" || status == "no_results",
        "URLhaus response returned an error"
    );
    let report_url = if let Some(id) = data["id"].as_u64() {
        format!("https://urlhaus.abuse.ch/url/{id}/")
    } else {
        "https://urlhaus.abuse.ch/".into()
    };
    Ok(Some(EvidenceSignal {
        provider: "URLhaus".into(),
        status: if status == "ok" {
            "reported_malware_distribution"
        } else {
            "no_record"
        }
        .into(),
        description: if status == "ok" {
            format!(
                "URLhaus record: {}",
                data["url_status"].as_str().unwrap_or("unknown status")
            )
        } else {
            "URL not found in queried provider records; not evidence of safety".into()
        },
        first_seen: data["date_added"].as_str().map(str::to_string),
        last_seen: data["last_online"].as_str().map(str::to_string),
        source_url: report_url,
    }))
}

/// Deliberate external submission of up to 100 public indicators. BYO keys are
/// read only from the process environment, not from exported JSON or CLI args.
pub fn configured_providers() -> Vec<&'static str> {
    let mut configured = Vec::new();
    for (name, key) in [
        ("VirusTotal", "IOCDESK_VT_API_KEY"),
        ("AbuseIPDB", "IOCDESK_ABUSEIPDB_API_KEY"),
        ("URLhaus", "IOCDESK_URLHAUS_AUTH_KEY"),
    ] {
        if env::var(key).is_ok_and(|value| !value.trim().is_empty()) {
            configured.push(name);
        }
    }
    configured
}

/// Resolve an explicit ID selection against the current review. Reject missing
/// or duplicate IDs rather than silently enriching a different indicator.
fn select_indicators<'a>(review: &'a Review, ids: &[String]) -> Result<Vec<&'a Indicator>> {
    ensure!(
        (1..=MAX_LOOKUPS).contains(&ids.len()),
        "Select 1..=100 indicators"
    );
    let unique: HashSet<&str> = ids.iter().map(String::as_str).collect();
    ensure!(
        unique.len() == ids.len(),
        "Indicator selection contains duplicates"
    );
    let present: HashMap<&str, &Indicator> = review
        .indicators
        .iter()
        .map(|indicator| (indicator.id.as_str(), indicator))
        .collect();
    ids.iter()
        .map(|id| {
            present
                .get(id.as_str())
                .copied()
                .ok_or_else(|| anyhow::anyhow!("Indicator does not exist in this review"))
        })
        .collect()
}

/// Opt-in provider lookups against exact indicator IDs; preserves the full
/// source review hash while returning only explicitly selected indicators.
pub fn analyze_selected(
    review: &Review,
    consent: bool,
    ids: &[String],
) -> Result<ReputationReport> {
    let selected = select_indicators(review, ids)?;
    analyze_indicators(review, consent, selected)
}

pub fn analyze(review: &Review, consent: bool, max: usize) -> Result<ReputationReport> {
    ensure!(
        (1..=MAX_LOOKUPS).contains(&max),
        "Maximum lookups must be 1..=100"
    );
    analyze_indicators(
        review,
        consent,
        review.indicators.iter().take(max).collect(),
    )
}

fn analyze_indicators(
    review: &Review,
    consent: bool,
    selected: Vec<&Indicator>,
) -> Result<ReputationReport> {
    ensure!(
        consent,
        "Explicit --consent-external is required before sharing indicators with reputation providers"
    );
    ensure!(
        !selected.is_empty(),
        "The review has no indicators to enrich"
    );
    let vt_key = env::var("IOCDESK_VT_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());
    let abuse_key = env::var("IOCDESK_ABUSEIPDB_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());
    let urlhaus_key = env::var("IOCDESK_URLHAUS_AUTH_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());
    ensure!(
        vt_key.is_some() || abuse_key.is_some() || urlhaus_key.is_some(),
        "Set IOCDESK_VT_API_KEY, IOCDESK_ABUSEIPDB_API_KEY, or IOCDESK_URLHAUS_AUTH_KEY"
    );
    let http = client()?;
    let mut indicators = Vec::new();
    let mut lookups = 0usize;
    for indicator in selected {
        let mut signals = Vec::new();
        if is_public(indicator) {
            let mut try_provider =
                |name: &str, attempt: &dyn Fn() -> Result<Option<EvidenceSignal>>| match attempt() {
                    Ok(Some(signal)) => {
                        lookups += 1;
                        signals.push(signal);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        lookups += 1;
                        signals.push(EvidenceSignal {
                            provider: name.into(),
                            status: "unavailable".into(),
                            description: "Lookup failed or was rate limited; no verdict inferred"
                                .into(),
                            first_seen: None,
                            last_seen: None,
                            source_url: String::new(),
                        });
                    }
                };
            if let Some(key) = &vt_key {
                try_provider("VirusTotal", &|| vt_signal(&http, indicator, key));
            }
            if let Some(key) = &abuse_key {
                try_provider("AbuseIPDB", &|| abuse_signal(&http, indicator, key));
            }
            if let Some(key) = &urlhaus_key {
                try_provider("URLhaus", &|| urlhaus_signal(&http, indicator, key));
            }
        }
        indicators.push(IndicatorReputation {
            indicator_id: indicator.id.clone(), kind: indicator.kind,
            value: indicator.value.clone(), signals,
            caution: if is_public(indicator) { "Reputation is advisory; missing records or zero detections do not imply safe." }
                else { "Private, reserved, or otherwise unsafe-to-disclose indicator was not sent externally." }.into(),
        });
    }
    Ok(ReputationReport {
        schema_version: 1,
        review_id: review.id.clone(),
        review_sha256: model::digest(serde_json::to_vec(review)?),
        checked_at: model::now(),
        lookups,
        indicators,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Observation, ReviewDecision};
    fn indicator(value: &str, kind: IndicatorKind) -> Indicator {
        Indicator {
            id: "x".into(),
            kind,
            value: value.into(),
            observations: Vec::<Observation>::new(),
            findings: vec![],
            decision: ReviewDecision::default(),
        }
    }
    #[test]
    fn never_submit_reserved_or_local_indicators() {
        for (value, kind) in [
            ("127.0.0.1", IndicatorKind::Ipv4),
            ("10.1.2.3", IndicatorKind::Ipv4),
            ("192.0.2.25", IndicatorKind::Ipv4),
            ("fc00::1", IndicatorKind::Ipv6),
            ("localhost", IndicatorKind::Domain),
            ("myhost.internal", IndicatorKind::Domain),
            ("https://127.0.0.1/private", IndicatorKind::Url),
            ("https://example.test/path", IndicatorKind::Url),
        ] {
            assert!(
                !is_public(&indicator(value, kind)),
                "{value} should be local"
            );
        }
        assert!(is_public(&indicator("8.8.8.8", IndicatorKind::Ipv4)));
    }
    #[test]
    fn fixed_vendor_paths_exclude_custom_hosts() {
        let (gui, api) = vt_path(&indicator("bad.example.org", IndicatorKind::Domain)).unwrap();
        assert!(gui.starts_with("https://www.virustotal.com/gui/"));
        assert!(api.starts_with("https://www.virustotal.com/api/v3/domains/"));
    }
}

#[cfg(test)]
mod team_selection_tests {
    use super::*;
    #[test]
    fn configured_provider_names_never_include_secret_values() {
        for provider in configured_providers() {
            assert!(matches!(provider, "VirusTotal" | "AbuseIPDB" | "URLhaus"));
        }
    }
}
