//! Deterministic, offline IOC candidate extraction. Syntax is not a verdict.
//!
//! Limits are identical in Free and Pro. Imports retain complete source content;
//! observations retain their exact matched text plus a bounded context excerpt.
use crate::model::*;
use aho_corasick::AhoCorasick;
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::LazyLock;

pub const MAX_TOTAL_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_SOURCES: usize = 200;
pub const MAX_INDICATORS: usize = 100_000;
pub const MAX_OBSERVATIONS: usize = 250_000;
pub const MAX_WARNING_ENTRIES: usize = 100_000;
pub const MAX_CANDIDATE_BYTES: usize = 8_192;
const MAX_CONTEXT_CHARS: usize = 640;
const MAX_JSON_DEPTH: usize = 64;

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:https?|hxxps?|ftp)(?::|\[:\])//[^\s<>\"'`]+"#).unwrap());
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[a-z0-9.!#$%&'*+/=?^_`{|}~-]+(?:@|\[@\]|\(at\))[\p{L}\p{N}][\p{L}\p{N}-]*(?:(?:\.|\[\.\]|\(\.\)|\{\.\})[\p{L}\p{N}][\p{L}\p{N}-]*)+").unwrap()
});
static IPV6_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:[0-9a-f:.]|\[:\])+").unwrap());
static IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9]+(?:(?:\.|\[\.\]|\(\.\)|\{\.\})[0-9]+){3}").unwrap());
static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)[\p{L}\p{N}][\p{L}\p{N}-]*(?:(?:\.|\[\.\]|\(\.\)|\{\.\})[\p{L}\p{N}][\p{L}\p{N}-]*)+\.?").unwrap()
});
static HASH_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)[0-9a-f]{32,}").unwrap());

/// Reads UTF-8 text; format is selected by .csv/.json extension, otherwise text.
pub fn load_source(path: &Path) -> Result<SourceInput> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("Cannot read {}", path.display()))?;
    ensure!(metadata.is_file(), "Source must be a regular file");
    ensure!(
        metadata.len() <= MAX_TOTAL_BYTES as u64,
        "Source exceeds 20 MiB input limit"
    );
    // A bounded read also covers a file that grows after the metadata check.
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_TOTAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_TOTAL_BYTES,
        "Source exceeds 20 MiB input limit"
    );
    let content = String::from_utf8(bytes)
        .context("Source must be valid UTF-8 text; binary files are not imported")?;
    let format = match path
        .extension()
        .and_then(|x| x.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "csv" => InputFormat::Csv,
        "json" => InputFormat::Json,
        _ => InputFormat::Text,
    };
    Ok(SourceInput::new(
        path.file_name().unwrap_or_default().to_string_lossy(),
        content,
        format,
    ))
}

pub fn parse_warning_list(json: &str) -> Result<WarningList> {
    ensure!(
        json.len() <= MAX_TOTAL_BYTES,
        "Warninglist exceeds 20 MiB limit"
    );
    let raw: Value = serde_json::from_str(json).context("Invalid warninglist JSON")?;
    if let Some(t) = raw.get("type").and_then(Value::as_str) {
        ensure!(
            ["string", "hostname", "cidr", "substring"].contains(&t),
            "Unsupported warninglist type '{t}'; supported types: string, hostname, cidr, substring"
        );
    }
    ensure!(
        raw.get("list").is_some_and(Value::is_array),
        "Warninglist must contain a 'list' array of strings"
    );
    let list: WarningList = serde_json::from_value(raw).context("Invalid warninglist structure")?;
    validate_warning_list(&list)?;
    Ok(list)
}

pub fn validate_profile(profile: &Profile) -> Result<()> {
    ensure!(
        profile.schema_version == SCHEMA_VERSION,
        "Unsupported profile schema version {}",
        profile.schema_version
    );
    ensure!(
        !profile.name.trim().is_empty(),
        "Profile name cannot be empty"
    );
    ensure!(
        profile.name.len() <= 256 && profile.id.len() <= 256,
        "Profile name/id exceeds 256 bytes"
    );
    ensure!(
        !profile.allowed_types.is_empty(),
        "Choose at least one indicator type"
    );
    ensure!(
        profile
            .allowed_types
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len()
            == profile.allowed_types.len(),
        "Profile contains duplicate indicator types"
    );
    ensure!(
        profile.warning_lists.len() <= 100,
        "At most 100 warninglists are supported per profile"
    );
    ensure!(
        profile
            .warning_lists
            .iter()
            .map(|l| l.list.len())
            .sum::<usize>()
            <= MAX_WARNING_ENTRIES,
        "Profile exceeds 100,000 warninglist entries"
    );
    ensure!(
        profile
            .warning_lists
            .iter()
            .flat_map(|l| &l.list)
            .map(String::len)
            .sum::<usize>()
            <= MAX_TOTAL_BYTES,
        "Warninglist entries exceed 20 MiB combined limit"
    );
    for list in &profile.warning_lists {
        validate_warning_list(list)?;
    }
    ensure!(
        !profile.export.columns.is_empty() && profile.export.columns.len() <= 32,
        "Choose between 1 and 32 export columns"
    );
    let fields = crate::export::COLUMN_FIELDS;
    for column in &profile.export.columns {
        ensure!(
            fields.contains(&column.field.as_str()),
            "Unknown export field '{}'; supported fields: {}",
            column.field,
            fields.join(", ")
        );
        ensure!(
            !column.heading.trim().is_empty() && column.heading.len() <= 256,
            "Export headings must be 1–256 bytes"
        );
    }
    Ok(())
}

fn validate_warning_list(list: &WarningList) -> Result<()> {
    ensure!(
        !list.name.trim().is_empty() && list.name.len() <= 256,
        "Warninglist name must be 1–256 bytes"
    );
    ensure!(
        list.list.len() <= MAX_WARNING_ENTRIES,
        "Warninglist exceeds 100,000 entries"
    );
    ensure!(
        list.description.len() <= 65536,
        "Warninglist description exceeds 64 KiB"
    );
    for entry in &list.list {
        ensure!(
            !entry.trim().is_empty() && entry.len() <= 4096,
            "Warninglist '{}' contains an empty or oversized entry",
            list.name
        );
        match list.kind {
            ListKind::Cidr => {
                entry.trim().parse::<IpNet>().with_context(|| {
                    format!("Invalid CIDR '{entry}' in warninglist '{}'", list.name)
                })?;
            }
            ListKind::Hostname => {
                normalize_hostname(entry.trim().trim_start_matches("*."), false).with_context(
                    || format!("Invalid hostname '{entry}' in warninglist '{}'", list.name),
                )?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn analyze(sources: Vec<SourceInput>, profile: &Profile, title: &str) -> Result<Review> {
    analyze_internal(sources, profile, title, None)
}

/// Workflow import: structured sources require explicit mappings keyed by
/// source ID. Text remains conservative candidate extraction.
pub fn analyze_mapped(
    sources: Vec<SourceInput>,
    profile: &Profile,
    title: &str,
    mappings: &BTreeMap<String, FieldMapping>,
) -> Result<Review> {
    for source in &sources {
        if source.format != InputFormat::Text {
            let mapping = mappings.get(&source.id).with_context(|| {
                format!(
                    "Structured source '{}' requires a field mapping",
                    source.name
                )
            })?;
            validate_mapping(mapping)?;
        }
    }
    analyze_internal(sources, profile, title, Some(mappings))
}

pub fn validate_mapping(mapping: &FieldMapping) -> Result<()> {
    ensure!(
        !mapping.value_field.trim().is_empty() && mapping.value_field.len() <= 256,
        "Value field must contain 1–256 bytes"
    );
    ensure!(
        mapping.type_field.is_some() != mapping.fixed_kind.is_some(),
        "Choose exactly one type_field or fixed_kind"
    );
    if let Some(field) = &mapping.type_field {
        ensure!(
            !field.trim().is_empty() && field.len() <= 256 && field != &mapping.value_field,
            "Type field must be a different, nonempty field of at most 256 bytes"
        );
    }
    Ok(())
}

fn analyze_internal(
    sources: Vec<SourceInput>,
    profile: &Profile,
    title: &str,
    mappings: Option<&BTreeMap<String, FieldMapping>>,
) -> Result<Review> {
    validate_profile(profile)?;
    ensure!(!sources.is_empty(), "Import at least one source");
    ensure!(
        sources.len() <= MAX_SOURCES,
        "At most 200 sources are supported per review"
    );
    let total = sources
        .iter()
        .try_fold(0usize, |n, s| n.checked_add(s.content.len()))
        .context("Input size overflow")?;
    ensure!(
        total <= MAX_TOTAL_BYTES,
        "Combined input exceeds 20 MiB limit"
    );
    let mut ids = BTreeSet::new();
    for source in &sources {
        ensure!(
            !source.id.is_empty() && source.id.len() <= 256 && ids.insert(&source.id),
            "Source IDs must be nonempty, unique, and at most 256 bytes"
        );
        ensure!(source.name.len() <= 4096, "Source name exceeds 4,096 bytes");
        ensure!(
            source.sha256 == digest(&source.content),
            "Source '{}' hash does not match its content",
            source.name
        );
        ensure!(
            !source.content.contains('\0'),
            "Source '{}' contains NUL bytes and appears to be binary",
            source.name
        );
    }
    let mut collector = Collector {
        profile,
        indicators: BTreeMap::new(),
        issues: Vec::new(),
        observations: 0,
        decision_context_hash: String::new(),
        center_context: mappings.is_none(),
    };
    for source in &sources {
        match source.format {
            InputFormat::Text => {
                for (number, line) in source.content.lines().enumerate() {
                    collector.scan(source, line, &format!("line {}", number + 1), line)?;
                }
            }
            InputFormat::Csv => {
                if let Some(mapping) = mappings.and_then(|m| m.get(&source.id)) {
                    collector.mapped_csv(source, mapping)?;
                } else {
                    collector.csv(source)?;
                }
            }
            InputFormat::Json => {
                let text = source.content.trim_start_matches('\u{feff}');
                let value: Value = if mappings.is_some() {
                    parse_mapped_json(text)
                } else {
                    serde_json::from_str(text).map_err(Into::into)
                }
                .with_context(|| format!("Invalid JSON in '{}'", source.name))?;
                if let Some(mapping) = mappings.and_then(|m| m.get(&source.id)) {
                    collector.mapped_json(source, &value, mapping)?;
                } else {
                    collector.json(source, &value, "", 0)?;
                }
            }
        }
    }
    let profile_hash = profile.fingerprint();
    let mut indicators: Vec<_> = collector.indicators.into_values().collect();
    let compiled_lists = compile_lists(&profile.warning_lists)?;
    for indicator in &mut indicators {
        add_context_findings(indicator);
        apply_warning_lists(indicator, &compiled_lists);
        indicator.decision.context_fingerprint = indicator.fingerprint(&profile_hash);
    }
    Ok(Review {
        schema_version: SCHEMA_VERSION,
        engine_version: env!("CARGO_PKG_VERSION").into(),
        id: new_id(),
        title: title.to_string(),
        created_at: now(),
        profile: profile.clone(),
        profile_hash,
        sources,
        indicators,
        issues: collector.issues,
    })
}

// Mapped records are authoritative decision evidence: duplicate keys must not
// silently discard a value or context field before hashing the complete row.
fn parse_mapped_json(text: &str) -> Result<Value> {
    use serde::de::DeserializeSeed;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let value = StrictJson { depth: 0 }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

struct StrictJson {
    depth: usize,
}
impl<'de> serde::de::DeserializeSeed<'de> for StrictJson {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(serde::de::Error::custom(
                "Mapped JSON exceeds maximum nesting depth",
            ));
        }
        deserializer.deserialize_any(self)
    }
}
impl<'de> serde::de::Visitor<'de> for StrictJson {
    type Value = Value;
    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("JSON with unique object keys and bounded nesting")
    }
    fn visit_bool<E: serde::de::Error>(self, value: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: serde::de::Error>(self, value: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E: serde::de::Error>(self, value: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, value: f64) -> std::result::Result<Value, E> {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("JSON number is not finite"))
    }
    fn visit_str<E: serde::de::Error>(self, value: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(value.into()))
    }
    fn visit_string<E: serde::de::Error>(self, value: String) -> std::result::Result<Value, E> {
        Ok(Value::String(value))
    }
    fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut sequence: A,
    ) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(StrictJson {
            depth: self.depth + 1,
        })? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "Duplicate JSON object key '{key}'"
                )));
            }
            values.insert(
                key,
                map.next_value_seed(StrictJson {
                    depth: self.depth + 1,
                })?,
            );
        }
        Ok(Value::Object(values))
    }
}

struct Collector<'a> {
    profile: &'a Profile,
    indicators: BTreeMap<(IndicatorKind, String), Indicator>,
    issues: Vec<ImportIssue>,
    observations: usize,
    decision_context_hash: String,
    // Keep the stable mapped workflow analysis format unchanged.
    center_context: bool,
}

impl Collector<'_> {
    fn issue(
        &mut self,
        source: &SourceInput,
        location: &str,
        raw: &str,
        message: impl Into<String>,
    ) -> Result<()> {
        ensure!(
            self.issues.len() < MAX_OBSERVATIONS,
            "Too many import issues (limit 250,000)"
        );
        self.issues.push(ImportIssue {
            source_name: source.name.clone(),
            location: location.to_string(),
            raw: excerpt(raw, 512),
            message: message.into(),
        });
        Ok(())
    }
    // The separate source, raw text, location and context preserve provenance
    // without a temporary record allocation for every candidate.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        source: &SourceInput,
        kind: IndicatorKind,
        value: String,
        raw: &str,
        location: &str,
        context: &str,
        punctuation: bool,
    ) -> Result<()> {
        if !self.profile.allowed_types.contains(&kind) {
            return Ok(());
        }
        ensure!(
            self.observations < MAX_OBSERVATIONS,
            "Review exceeds 250,000 observations"
        );
        let key = (kind, value.clone());
        if !self.indicators.contains_key(&key) {
            ensure!(
                self.indicators.len() < MAX_INDICATORS,
                "Review exceeds 100,000 unique indicators"
            );
        }
        let indicator = self.indicators.entry(key).or_insert_with(|| Indicator {
            id: digest(format!("{}:{}", kind.as_str(), value)),
            kind,
            value,
            observations: Vec::new(),
            findings: Vec::new(),
            decision: ReviewDecision::default(),
        });
        indicator.observations.push(Observation {
            source_id: source.id.clone(),
            source_name: source.name.clone(),
            source_sha256: source.sha256.clone(),
            location: location.to_string(),
            raw: raw.to_string(),
            context: excerpt(context, MAX_CONTEXT_CHARS),
            decision_evidence_sha256: self.decision_context_hash.clone(),
        });
        self.observations += 1;
        if punctuation
            && !indicator
                .findings
                .iter()
                .any(|f| f.code == "prose_punctuation")
        {
            indicator.findings.push(finding("prose_punctuation", Severity::Warning, "Probable trailing prose punctuation was removed from a URL. Check the exact original before keeping it."));
        }
        Ok(())
    }
    fn typed(
        &mut self,
        source: &SourceInput,
        kind: IndicatorKind,
        raw: &str,
        location: &str,
        context: &str,
    ) -> Result<()> {
        self.decision_context_hash = digest(context);
        if raw.trim().is_empty() {
            return Ok(());
        }
        match normalize(raw.trim(), kind) {
            Ok(value) => self.add(source, kind, value, raw, location, context, false),
            Err(error) => self.issue(
                source,
                location,
                raw,
                format!("Invalid {}: {error}", kind.as_str()),
            ),
        }
    }
    fn scan(
        &mut self,
        source: &SourceInput,
        text: &str,
        location: &str,
        context: &str,
    ) -> Result<()> {
        // A long report line may contain thousands of candidates. Hash its
        // complete context once per scan, not once for every observation.
        self.decision_context_hash = digest(context);
        let center = self.center_context && std::ptr::eq(text, context);
        let mut occupied: BTreeMap<usize, usize> = BTreeMap::new();
        let mut positions = CharacterCursor::default();
        for m in URL_RE.find_iter(text) {
            if !left_boundary(text, m.start()) {
                continue;
            }
            let loc = positions.location(location, text, m.start());
            if m.len() > MAX_CANDIDATE_BYTES {
                self.issue(
                    source,
                    &loc,
                    m.as_str(),
                    "URL candidate exceeds the 8,192-byte limit; its complete original remains in the source",
                )?;
                occupied.insert(m.start(), m.end());
                continue;
            }
            let cleaned = trim_url_prose(m.as_str());
            match normalize(&cleaned, IndicatorKind::Url) {
                Ok(value) => self.add(
                    source,
                    IndicatorKind::Url,
                    value,
                    m.as_str(),
                    &loc,
                    &candidate_context(context, m.start(), center),
                    cleaned != m.as_str(),
                )?,
                Err(e) => self.issue(
                    source,
                    &loc,
                    m.as_str(),
                    format!("Invalid URL candidate: {e}"),
                )?,
            }
            occupied.insert(m.start(), m.end());
        }
        for m in EMAIL_RE.find_iter(text) {
            if overlaps(&occupied, m.start(), m.end()) || !word_boundaries(text, m.start(), m.end())
            {
                continue;
            }
            let loc = positions.location(location, text, m.start());
            match normalize(m.as_str(), IndicatorKind::Email) {
                Ok(value) => self.add(
                    source,
                    IndicatorKind::Email,
                    value,
                    m.as_str(),
                    &loc,
                    &candidate_context(context, m.start(), center),
                    false,
                )?,
                Err(e) => self.issue(
                    source,
                    &loc,
                    m.as_str(),
                    format!("Invalid email candidate: {e}"),
                )?,
            }
            occupied.insert(m.start(), m.end());
        }
        for m in IPV6_RE.find_iter(text) {
            if overlaps(&occupied, m.start(), m.end()) || !word_boundaries(text, m.start(), m.end())
            {
                continue;
            }
            let ipv6_raw = m.as_str().trim_end_matches('.');
            let expanded = refang(ipv6_raw, IndicatorKind::Ipv6);
            if !expanded.contains("::") && expanded.matches(':').count() < 7 {
                continue;
            }
            let loc = positions.location(location, text, m.start());
            match normalize(ipv6_raw, IndicatorKind::Ipv6) {
                Ok(value) => self.add(
                    source,
                    IndicatorKind::Ipv6,
                    value,
                    ipv6_raw,
                    &loc,
                    &candidate_context(context, m.start(), center),
                    false,
                )?,
                Err(e) => self.issue(
                    source,
                    &loc,
                    m.as_str(),
                    format!("Invalid IPv6 candidate: {e}"),
                )?,
            }
            occupied.insert(m.start(), m.end());
        }
        for m in IPV4_RE.find_iter(text) {
            if overlaps(&occupied, m.start(), m.end())
                || !network_boundaries(text, m.start(), m.end())
            {
                continue;
            }
            let loc = positions.location(location, text, m.start());
            match normalize(m.as_str(), IndicatorKind::Ipv4) {
                Ok(value) => self.add(
                    source,
                    IndicatorKind::Ipv4,
                    value,
                    m.as_str(),
                    &loc,
                    &candidate_context(context, m.start(), center),
                    false,
                )?,
                Err(e) => self.issue(
                    source,
                    &loc,
                    m.as_str(),
                    format!("Invalid IPv4 candidate: {e}"),
                )?,
            }
            occupied.insert(m.start(), m.end());
        }
        for m in DOMAIN_RE.find_iter(text) {
            if overlaps(&occupied, m.start(), m.end())
                || !network_boundaries(text, m.start(), m.end())
            {
                continue;
            }
            if let Ok(value) = normalize(m.as_str(), IndicatorKind::Domain) {
                self.add(
                    source,
                    IndicatorKind::Domain,
                    value,
                    m.as_str(),
                    &positions.location(location, text, m.start()),
                    &candidate_context(context, m.start(), center),
                    false,
                )?;
                occupied.insert(m.start(), m.end());
            }
        }
        for m in HASH_RE.find_iter(text) {
            if overlaps(&occupied, m.start(), m.end()) || !word_boundaries(text, m.start(), m.end())
            {
                continue;
            }
            let loc = positions.location(location, text, m.start());
            if let Some(kind) = hash_kind(m.as_str().len()) {
                self.add(
                    source,
                    kind,
                    m.as_str().to_ascii_lowercase(),
                    m.as_str(),
                    &loc,
                    &candidate_context(context, m.start(), center),
                    false,
                )?;
            } else {
                self.issue(source,&loc,m.as_str(),format!("Hexadecimal candidate has {} characters; supported hashes are MD5 (32), SHA-1 (40), SHA-256 (64), and SHA-512 (128)",m.as_str().len()))?;
            }
        }
        Ok(())
    }
    fn mapped_record(
        &mut self,
        source: &SourceInput,
        record: &serde_json::Map<String, Value>,
        mapping: &FieldMapping,
        location: &str,
    ) -> Result<()> {
        // Canonical object serialization includes every field, including long
        // comments and nested metadata. Only the designated value is extracted.
        let context = serde_json::to_string(record)?;
        let Some(raw) = record.get(&mapping.value_field).and_then(Value::as_str) else {
            return self.issue(
                source,
                location,
                &context,
                format!(
                    "Mapped value field '{}' must be present and a string",
                    mapping.value_field
                ),
            );
        };
        if raw.trim().is_empty() {
            return self.issue(source, location, raw, "Mapped indicator value is empty");
        }
        let kind = if let Some(kind) = mapping.fixed_kind {
            kind
        } else {
            let field = mapping.type_field.as_deref().expect("validated mapping");
            let Some(label) = record.get(field).and_then(Value::as_str) else {
                return self.issue(
                    source,
                    location,
                    &context,
                    format!("Mapped type field '{field}' must be present and a string"),
                );
            };
            let Some(kind) = hinted_kind(label, raw) else {
                return self.issue(
                    source,
                    location,
                    label,
                    "Unrecognized mapped indicator type; this row was not scanned as free text",
                );
            };
            kind
        };
        if !self.profile.allowed_types.contains(&kind) {
            return self.issue(
                source,
                location,
                raw,
                format!("Mapped type '{kind}' is not allowed by the analysis policy"),
            );
        }
        self.typed(source, kind, raw, location, &context)
    }

    fn mapped_csv(&mut self, source: &SourceInput, mapping: &FieldMapping) -> Result<()> {
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(true)
            .flexible(true)
            .from_reader(source.content.trim_start_matches('\u{feff}').as_bytes());
        let headers = reader
            .headers()
            .context("Invalid mapped CSV header")?
            .clone();
        ensure!(
            !headers.is_empty(),
            "Mapped CSV '{}' requires headers",
            source.name
        );
        let mut seen = BTreeSet::new();
        for header in &headers {
            ensure!(
                !header.is_empty() && seen.insert(header.to_string()),
                "Mapped CSV '{}' has an empty or duplicate header",
                source.name
            );
        }
        ensure!(
            seen.contains(&mapping.value_field),
            "Mapped CSV '{}' is missing value column '{}'",
            source.name,
            mapping.value_field
        );
        if let Some(field) = &mapping.type_field {
            ensure!(
                seen.contains(field),
                "Mapped CSV '{}' is missing type column '{}'",
                source.name,
                field
            );
        }
        for (index, row) in reader.records().enumerate() {
            let location = format!("row {}", index + 2);
            let row = match row {
                Ok(row) => row,
                Err(error) => {
                    self.issue(
                        source,
                        &location,
                        "",
                        format!("Invalid CSV record: {error}"),
                    )?;
                    continue;
                }
            };
            if row.len() != headers.len() {
                self.issue(
                    source,
                    &location,
                    &row.iter().collect::<Vec<_>>().join(" | "),
                    format!(
                        "CSV row has {} columns; header has {}",
                        row.len(),
                        headers.len()
                    ),
                )?;
                continue;
            }
            let record = headers
                .iter()
                .zip(row.iter())
                .map(|(key, value)| (key.to_string(), Value::String(value.to_string())))
                .collect();
            self.mapped_record(source, &record, mapping, &location)?;
        }
        Ok(())
    }

    fn mapped_json(
        &mut self,
        source: &SourceInput,
        value: &Value,
        mapping: &FieldMapping,
    ) -> Result<()> {
        let rows = value
            .as_array()
            .context("Mapped JSON must be a top-level array of records")?;
        ensure!(
            rows.len() <= MAX_OBSERVATIONS,
            "Mapped JSON exceeds 250,000 records"
        );
        for (index, row) in rows.iter().enumerate() {
            let location = format!("/{index}");
            let Some(record) = row.as_object() else {
                self.issue(
                    source,
                    &location,
                    &row.to_string(),
                    "Mapped JSON record must be an object",
                )?;
                continue;
            };
            self.mapped_record(source, record, mapping, &location)?;
        }
        Ok(())
    }

    fn csv(&mut self, source: &SourceInput) -> Result<()> {
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .from_reader(source.content.trim_start_matches('\u{feff}').as_bytes());
        let mut headers: Option<Vec<String>> = None;
        for (index, row) in reader.records().enumerate() {
            let record =
                row.with_context(|| format!("Invalid CSV row {} in '{}'", index + 1, source.name))?;
            if index == 0 && record.iter().any(is_header) {
                headers = Some(
                    record
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect(),
                );
                continue;
            }
            let context = record.iter().collect::<Vec<_>>().join(" | ");
            let type_col = headers.as_ref().and_then(|h| {
                h.iter().position(|s| {
                    matches!(s.as_str(), "type" | "kind" | "ioc_type" | "indicator_type")
                })
            });
            let row_label = type_col.and_then(|c| record.get(c));
            if let Some(label) = row_label.filter(|s| !s.trim().is_empty())
                && !is_kind_label(label)
            {
                self.issue(
                    source,
                    &format!("row {}", index + 1),
                    label,
                    "Unrecognized indicator type; values will be treated as untyped candidates",
                )?;
            }
            if let Some(h) = &headers
                && record.len() != h.len()
            {
                self.issue(
                    source,
                    &format!("row {}", index + 1),
                    &context,
                    format!(
                        "CSV row has {} columns; header has {}",
                        record.len(),
                        h.len()
                    ),
                )?;
            }
            for (column, raw) in record.iter().enumerate() {
                if Some(column) == type_col {
                    continue;
                }
                let header = headers.as_ref().and_then(|h| h.get(column));
                let location = format!(
                    "row {}, column {}{}",
                    index + 1,
                    column + 1,
                    header.map(|h| format!(" ({h})")).unwrap_or_default()
                );
                let hint = header.and_then(|h| hinted_kind(h, raw)).or_else(|| {
                    header
                        .filter(|h| is_value_key(h))
                        .and(row_label)
                        .and_then(|label| hinted_kind(label, raw))
                });
                if let Some(kind) = hint {
                    self.typed(source, kind, raw, &location, &context)?;
                } else {
                    self.scan(source, raw, &location, &context)?;
                }
            }
        }
        Ok(())
    }
    fn json(
        &mut self,
        source: &SourceInput,
        value: &Value,
        pointer: &str,
        depth: usize,
    ) -> Result<()> {
        ensure!(depth <= MAX_JSON_DEPTH, "JSON nesting exceeds 64 levels");
        match value {
            Value::String(s) => self.scan(
                source,
                s,
                &format!("JSON {}", if pointer.is_empty() { "/" } else { pointer }),
                s,
            )?,
            Value::Array(a) => {
                for (index, v) in a.iter().enumerate() {
                    self.json(source, v, &format!("{pointer}/{index}"), depth + 1)?;
                }
            }
            Value::Object(object) => {
                let type_key = ["type", "kind", "ioc_type", "indicator_type"]
                    .into_iter()
                    .find(|key| object.get(*key).is_some_and(Value::is_string));
                let type_label = type_key.and_then(|key| object[key].as_str());
                if let Some(label) = type_label.filter(|s| !s.trim().is_empty())
                    && !is_kind_label(label)
                    && object.keys().any(|key| is_value_key(key))
                {
                    self.issue(
                        source,
                        &format!("JSON {pointer}"),
                        label,
                        "Unrecognized indicator type; values will be treated as untyped candidates",
                    )?;
                }
                let context = excerpt(&value.to_string(), MAX_CONTEXT_CHARS);
                for (key, v) in object {
                    if Some(key.as_str()) == type_key {
                        continue;
                    }
                    let next = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                    let field_label = if is_kind_label(key) {
                        Some(key.as_str())
                    } else if is_value_key(key) {
                        type_label.filter(|label| is_kind_label(label))
                    } else {
                        None
                    };
                    if let Some(label) = field_label {
                        self.json_typed(source, label, v, &next, &context, depth + 1)?;
                    } else {
                        self.json(source, v, &next, depth + 1)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
    fn json_typed(
        &mut self,
        source: &SourceInput,
        label: &str,
        value: &Value,
        pointer: &str,
        context: &str,
        depth: usize,
    ) -> Result<()> {
        ensure!(depth <= MAX_JSON_DEPTH, "JSON nesting exceeds 64 levels");
        match value {
            Value::String(raw) => self.typed(
                source,
                hinted_kind(label, raw).context("Unknown typed field")?,
                raw,
                &format!("JSON {pointer}"),
                context,
            ),
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    self.json_typed(
                        source,
                        label,
                        value,
                        &format!("{pointer}/{index}"),
                        context,
                        depth + 1,
                    )?;
                }
                Ok(())
            }
            _ => self.issue(
                source,
                &format!("JSON {pointer}"),
                &value.to_string(),
                format!("Typed {label} field must contain a string or an array of strings"),
            ),
        }
    }
}

fn is_value_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "value" | "indicator" | "ioc" | "observable"
    )
}
fn is_header(s: &str) -> bool {
    let s = s.trim().to_ascii_lowercase();
    is_value_key(&s)
        || is_kind_label(&s)
        || matches!(
            s.as_str(),
            "type"
                | "kind"
                | "ioc_type"
                | "indicator_type"
                | "description"
                | "source"
                | "sources"
                | "tags"
        )
}
fn is_generic_ip(label: &str) -> bool {
    matches!(
        label.trim().to_ascii_lowercase().as_str(),
        "ip" | "ip_address" | "ip-address"
    )
}
fn is_kind_label(label: &str) -> bool {
    is_generic_ip(label) || kind_hint(label).is_some()
}
fn hinted_kind(label: &str, value: &str) -> Option<IndicatorKind> {
    if is_generic_ip(label) {
        Some(if refang(value, IndicatorKind::Ipv6).contains(':') {
            IndicatorKind::Ipv6
        } else {
            IndicatorKind::Ipv4
        })
    } else {
        kind_hint(label)
    }
}
fn kind_hint(s: &str) -> Option<IndicatorKind> {
    Some(
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "ipv4" | "ipv4_addr" | "ip_dst" | "ip_src" => IndicatorKind::Ipv4,
            "ipv6" | "ipv6_addr" => IndicatorKind::Ipv6,
            "domain" | "domain_name" | "hostname" => IndicatorKind::Domain,
            "url" | "uri" => IndicatorKind::Url,
            "email" | "email_addr" | "email_address" => IndicatorKind::Email,
            "md5" => IndicatorKind::Md5,
            "sha1" | "sha_1" => IndicatorKind::Sha1,
            "sha256" | "sha_256" => IndicatorKind::Sha256,
            "sha512" | "sha_512" => IndicatorKind::Sha512,
            _ => return None,
        },
    )
}
fn hash_kind(len: usize) -> Option<IndicatorKind> {
    match len {
        32 => Some(IndicatorKind::Md5),
        40 => Some(IndicatorKind::Sha1),
        64 => Some(IndicatorKind::Sha256),
        128 => Some(IndicatorKind::Sha512),
        _ => None,
    }
}
pub(crate) fn normalize(value: &str, kind: IndicatorKind) -> Result<String> {
    ensure!(
        value.len() <= MAX_CANDIDATE_BYTES,
        "Candidate exceeds the 8,192-byte limit; its complete original remains in the source"
    );
    let value = refang(value, kind);
    ensure!(
        !value.chars().any(char::is_control),
        "Control characters are not allowed"
    );
    match kind {
        IndicatorKind::Ipv4=>Ok(value.parse::<Ipv4Addr>().context("Expected four decimal octets, each 0–255; ambiguous leading-zero forms are not accepted")?.to_string()),
        IndicatorKind::Ipv6=>Ok(value.trim_start_matches('[').trim_end_matches(']').parse::<Ipv6Addr>().context("Expected an IPv6 address without a zone ID or port")?.to_string()),
        IndicatorKind::Domain=>normalize_domain(&value),
        IndicatorKind::Url=>normalize_url(&value),
        IndicatorKind::Email=>{
            let(local,domain)=value.rsplit_once('@').context("Missing @ separator")?;
            ensure!(!local.is_empty()&&local.len()<=64&&!local.starts_with('.')&&!local.ends_with('.')&&!local.contains(".."),"Invalid email local part");
            ensure!(local.chars().all(|c|c.is_ascii_alphanumeric()||".!#$%&'*+/=?^_`{|}~-".contains(c)),"Only unquoted ASCII email local parts are supported");
            Ok(format!("{local}@{}",normalize_domain(domain)?))
        },
        kind=>{
            let wanted=match kind {IndicatorKind::Md5=>32,IndicatorKind::Sha1=>40,IndicatorKind::Sha256=>64,IndicatorKind::Sha512=>128,_=>unreachable!()};
            ensure!(value.len()==wanted&&value.bytes().all(|b|b.is_ascii_hexdigit()),"Expected exactly {wanted} hexadecimal characters");
            Ok(value.to_ascii_lowercase())
        }
    }
}
fn normalize_domain(value: &str) -> Result<String> {
    normalize_hostname(value, true)
}
fn normalize_hostname(value: &str, require_dot: bool) -> Result<String> {
    let value = replace_dots(value).trim_end_matches('.').to_string();
    ensure!(
        !value.is_empty() && !value.contains(['/', ':', '@', ' ', '\t', '\r', '\n']),
        "Expected a hostname without protocol, path, port, or spaces"
    );
    let domain = match url::Host::parse(&value).context("Invalid hostname")? {
        url::Host::Domain(d) => d,
        _ => bail!("An IP address is not a domain name"),
    };
    ensure!(domain.len() <= 253, "Domain exceeds 253 bytes");
    let labels: Vec<_> = domain.split('.').collect();
    ensure!(
        !require_dot || labels.len() >= 2,
        "A domain must contain at least two labels"
    );
    ensure!(
        labels.iter().all(|l| !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "Invalid domain label"
    );
    ensure!(
        labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic())),
        "Numeric top-level labels are not domains"
    );
    Ok(domain.to_ascii_lowercase())
}
fn normalize_url(value: &str) -> Result<String> {
    ensure!(
        !value.chars().any(char::is_whitespace),
        "Whitespace is not allowed in a URL"
    );
    let (scheme, rest) = value.split_once("://").context("Expected scheme://host")?;
    let scheme = scheme.to_ascii_lowercase();
    ensure!(
        ["http", "https", "ftp"].contains(&scheme.as_str()),
        "Supported URL schemes are http, https, and ftp"
    );
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    ensure!(
        !authority.is_empty() && !authority.contains('\\'),
        "Missing or invalid URL authority"
    );
    ensure!(
        !value.contains('\\'),
        "Backslashes in a URL are ambiguous; encode them explicitly"
    );
    let parsed = url::Url::parse(value).context("Invalid URL")?;
    let host = match parsed.host().context("URL requires a host")? {
        url::Host::Domain(d) => {
            ensure!(!d.is_empty(), "URL requires a host");
            d.trim_end_matches('.').to_ascii_lowercase()
        }
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => format!("[{ip}]"),
    };
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .map(|(u, h)| (format!("{u}@"), h))
        .unwrap_or((String::new(), authority));
    let port = if hostport.starts_with('[') {
        hostport
            .split_once(']')
            .and_then(|(_, rest)| rest.strip_prefix(':'))
    } else {
        hostport.rsplit_once(':').map(|(_, p)| p)
    };
    let port = match port {
        Some(p) => {
            let number = p.parse::<u16>().context("Invalid URL port")?;
            format!(":{number}")
        }
        None => String::new(),
    };
    // Never use Url::to_string(): its dot-segment normalization would rewrite
    // paths such as /a/../b and /%2e%2e/, which are valuable investigation evidence.
    Ok(format!("{scheme}://{userinfo}{host}{port}{tail}"))
}
fn replace_dots(value: &str) -> String {
    value
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("{.}", ".")
}
fn transform_authority_dots(authority: &str, defanged: bool) -> String {
    let (userinfo, hostport) = authority
        .rsplit_once('@')
        .map(|(u, h)| (format!("{u}@"), h))
        .unwrap_or((String::new(), authority));
    let hostport = if defanged {
        hostport.replace('.', "[.]")
    } else {
        replace_dots(hostport)
    };
    format!("{userinfo}{hostport}")
}

/// Reverses only this app's documented obfuscation forms; URL paths/queries and
/// email local parts are deliberately left intact.
pub fn refang(value: &str, kind: IndicatorKind) -> String {
    match kind {
        IndicatorKind::Url => {
            let mut value = value.to_string();
            if let Some(i) = value.find("//") {
                let prefix = value[..i].replace("[:]", ":");
                let prefix = match prefix.to_ascii_lowercase().as_str() {
                    "hxxp:" => "http:".to_string(),
                    "hxxps:" => "https:".to_string(),
                    _ => prefix,
                };
                value = format!("{prefix}{}", &value[i..]);
            }
            if let Some((prefix, rest)) = value.split_once("://") {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                format!(
                    "{prefix}://{}{}",
                    transform_authority_dots(&rest[..end], false),
                    &rest[end..]
                )
            } else {
                value
            }
        }
        IndicatorKind::Email => {
            let value = value.replace("[@]", "@").replace("(at)", "@");
            if let Some((local, domain)) = value.rsplit_once('@') {
                format!("{local}@{}", replace_dots(domain))
            } else {
                value
            }
        }
        IndicatorKind::Ipv6 => value.replace("[:]", ":"),
        IndicatorKind::Domain | IndicatorKind::Ipv4 => replace_dots(value),
        _ => value.to_string(),
    }
}
pub fn defang(value: &str, kind: IndicatorKind) -> String {
    match kind {
        IndicatorKind::Url => {
            if let Some((scheme, rest)) = value.split_once("://") {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                let scheme = match scheme.to_ascii_lowercase().as_str() {
                    "http" => "hxxp",
                    "https" => "hxxps",
                    _ => scheme,
                };
                format!(
                    "{scheme}[:]//{}{}",
                    transform_authority_dots(&rest[..end], true),
                    &rest[end..]
                )
            } else {
                value.to_string()
            }
        }
        IndicatorKind::Email => {
            if let Some((local, domain)) = value.rsplit_once('@') {
                format!("{local}[@]{}", domain.replace('.', "[.]"))
            } else {
                value.to_string()
            }
        }
        IndicatorKind::Ipv6 => value.replace(':', "[:]"),
        IndicatorKind::Domain | IndicatorKind::Ipv4 => value.replace('.', "[.]"),
        _ => value.to_string(),
    }
}

struct CompiledList<'a> {
    source: &'a WarningList,
    strings: BTreeSet<String>,
    ipv4: BTreeMap<u8, BTreeSet<u32>>,
    ipv6: BTreeMap<u8, BTreeSet<u128>>,
    substring: Option<AhoCorasick>,
}
fn compile_lists(lists: &[WarningList]) -> Result<Vec<CompiledList<'_>>> {
    lists
        .iter()
        .map(|source| {
            let mut strings = BTreeSet::new();
            let mut ipv4: BTreeMap<u8, BTreeSet<u32>> = BTreeMap::new();
            let mut ipv6: BTreeMap<u8, BTreeSet<u128>> = BTreeMap::new();
            for entry in &source.list {
                match source.kind {
                    ListKind::Cidr => match entry.trim().parse::<IpNet>()? {
                        IpNet::V4(net) => {
                            ipv4.entry(net.prefix_len())
                                .or_default()
                                .insert(u32::from(net.network()));
                        }
                        IpNet::V6(net) => {
                            ipv6.entry(net.prefix_len())
                                .or_default()
                                .insert(u128::from(net.network()));
                        }
                    },
                    ListKind::Hostname => {
                        strings.insert(normalize_hostname(
                            entry.trim().trim_start_matches("*."),
                            false,
                        )?);
                    }
                    _ => {
                        strings.insert(entry.trim().to_string());
                    }
                }
            }
            let substring = if source.kind == ListKind::Substring && !strings.is_empty() {
                Some(AhoCorasick::new(&strings).context("Substring warninglist is too complex")?)
            } else {
                None
            };
            Ok(CompiledList {
                source,
                strings,
                ipv4,
                ipv6,
                substring,
            })
        })
        .collect()
}
fn cidr_match(list: &CompiledList<'_>, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => list.ipv4.iter().any(|(prefix, networks)| {
            let mask = if *prefix == 0 {
                0
            } else {
                u32::MAX << (32 - *prefix)
            };
            networks.contains(&(u32::from(ip) & mask))
        }),
        IpAddr::V6(ip) => list.ipv6.iter().any(|(prefix, networks)| {
            let mask = if *prefix == 0 {
                0
            } else {
                u128::MAX << (128 - *prefix)
            };
            networks.contains(&(u128::from(ip) & mask))
        }),
    }
}
fn hostname(indicator: &Indicator) -> Option<String> {
    match indicator.kind {
        IndicatorKind::Domain => Some(indicator.value.clone()),
        IndicatorKind::Email => indicator.value.rsplit_once('@').map(|(_, d)| d.to_string()),
        IndicatorKind::Url => url::Url::parse(&indicator.value).ok().and_then(|u| {
            u.host_str()
                .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
        }),
        IndicatorKind::Ipv4 | IndicatorKind::Ipv6 => Some(indicator.value.clone()),
        _ => None,
    }
}
fn apply_warning_lists(indicator: &mut Indicator, lists: &[CompiledList<'_>]) {
    let host = hostname(indicator);
    let ip = host.as_ref().and_then(|h| h.parse::<IpAddr>().ok());
    for list in lists {
        let matched = match list.source.kind {
            ListKind::String => list.strings.contains(&indicator.value),
            ListKind::Hostname => host.as_ref().is_some_and(|h| {
                let mut suffix = h.as_str();
                loop {
                    if list.strings.contains(suffix) {
                        break true;
                    }
                    if let Some((_, rest)) = suffix.split_once('.') {
                        suffix = rest;
                    } else {
                        break false;
                    }
                }
            }),
            ListKind::Cidr => ip.is_some_and(|ip| cidr_match(list, ip)),
            ListKind::Substring => list
                .substring
                .as_ref()
                .is_some_and(|matcher| matcher.is_match(&indicator.value)),
        };
        if matched {
            indicator.findings.push(Finding{code:"warninglist_match".to_string(),severity:Severity::Warning,message:format!("Matches local warninglist '{}' ({:?}). This is review context, not a benign or malicious verdict.",list.source.name,list.source.kind),list:Some(list.source.name.clone())});
        }
    }
}
fn finding(code: &str, severity: Severity, message: &str) -> Finding {
    Finding {
        code: code.into(),
        severity,
        message: message.into(),
        list: None,
    }
}
fn add_context_findings(indicator: &mut Indicator) {
    if let Some(host) = hostname(indicator) {
        if let Ok(ip) = host.parse::<IpAddr>() {
            let category = match ip {
                IpAddr::V4(ip) => {
                    let n = u32::from(ip);
                    if ip.is_loopback() {
                        Some("loopback")
                    } else if ip.is_private() {
                        Some("private-use")
                    } else if ip.is_link_local() {
                        Some("link-local")
                    } else if ip.is_unspecified() {
                        Some("unspecified")
                    } else if ip.is_multicast() {
                        Some("multicast")
                    } else if ip.is_documentation() {
                        Some("documentation/example")
                    } else if n >= u32::from(Ipv4Addr::new(240, 0, 0, 0)) {
                        Some("reserved/broadcast")
                    } else if n >> 24 == 0 {
                        Some("this-network")
                    } else if (n & 0xffc00000) == u32::from(Ipv4Addr::new(100, 64, 0, 0)) {
                        Some("shared-address/CGNAT")
                    } else if (n & 0xfffe0000) == u32::from(Ipv4Addr::new(198, 18, 0, 0)) {
                        Some("benchmarking")
                    } else {
                        None
                    }
                }
                IpAddr::V6(ip) => {
                    let s = ip.segments();
                    if ip.is_loopback() {
                        Some("loopback")
                    } else if ip.is_unspecified() {
                        Some("unspecified")
                    } else if ip.is_multicast() {
                        Some("multicast")
                    } else if (s[0] & 0xfe00) == 0xfc00 {
                        Some("unique-local")
                    } else if (s[0] & 0xffc0) == 0xfe80 {
                        Some("link-local")
                    } else if s[0] == 0x2001 && s[1] == 0x0db8 {
                        Some("documentation/example")
                    } else {
                        None
                    }
                }
            };
            if let Some(category) = category {
                indicator.findings.push(finding(
                    "special_use_ip",
                    Severity::Warning,
                    &format!(
                        "Host is in a {category} address range. Check relevance before publication."
                    ),
                ));
            }
        } else {
            let example = [
                "example.com",
                "example.net",
                "example.org",
                "example",
                "test",
                "invalid",
                "localhost",
                "local",
            ]
            .iter()
            .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")));
            if example {
                indicator.findings.push(finding("special_use_domain",Severity::Warning,"Host uses an example, local, or special-use name. Check relevance before publication."));
            }
            if host.split('.').any(|label| label.starts_with("xn--")) {
                indicator.findings.push(finding("internationalized_hostname",Severity::Info,"Internationalized hostname normalized to its ASCII (punycode) form. Inspect the original spelling for context."));
            }
            if indicator.kind == IndicatorKind::Domain
                && [
                    "exe", "dll", "pdf", "txt", "doc", "docx", "xls", "xlsx", "zip", "js", "py",
                    "rs", "json", "html",
                ]
                .contains(&host.rsplit('.').next().unwrap_or(""))
            {
                indicator.findings.push(finding(
                    "possible_filename",
                    Severity::Warning,
                    "This domain-shaped string may be a filename. Verify its source context.",
                ));
            }
        }
    }
    if indicator.kind == IndicatorKind::Url
        && let Ok(url) = url::Url::parse(&indicator.value)
        && (!url.username().is_empty() || url.password().is_some())
    {
        indicator.findings.push(finding(
            "url_credentials",
            Severity::Warning,
            "URL contains user information or credentials; review before sharing.",
        ));
    }
}
fn overlaps(spans: &BTreeMap<usize, usize>, start: usize, end: usize) -> bool {
    spans
        .range(..end)
        .next_back()
        .is_some_and(|(_, b)| *b > start)
}
fn left_boundary(s: &str, start: usize) -> bool {
    s[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_alphanumeric() && c != '_' && c != '-')
}
fn word_boundaries(s: &str, start: usize, end: usize) -> bool {
    left_boundary(s, start)
        && s[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric() && c != '_' && c != '-')
}
fn network_boundaries(s: &str, start: usize, end: usize) -> bool {
    let trailing = &s[end..];
    let attached_label = trailing
        .strip_prefix('.')
        .and_then(|s| s.chars().next())
        .is_some_and(|c| c.is_alphanumeric() || c == '-');
    word_boundaries(s, start, end) && !s[..start].ends_with('.') && !attached_label
}
/// Regex matches advance within each pass. Count only the new gap rather than
/// rescanning an ever-longer prefix for every candidate on a long source line.
/// A later regex pass may move backwards, in which case the cursor restarts.
#[derive(Default)]
struct CharacterCursor {
    byte: usize,
    characters: usize,
}
impl CharacterCursor {
    fn location(&mut self, base: &str, text: &str, start: usize) -> String {
        if start < self.byte {
            self.byte = 0;
            self.characters = 0;
        }
        self.characters += text[self.byte..start].chars().count();
        self.byte = start;
        format!("{base}, character {}", self.characters + 1)
    }
}
/// For local free-text evidence, center a bounded UTF-8 excerpt on the match.
/// The complete original source and full decision-context hash remain intact.
fn candidate_context(context: &str, start: usize, center: bool) -> std::borrow::Cow<'_, str> {
    if !center || context.len() <= MAX_CONTEXT_CHARS {
        return std::borrow::Cow::Borrowed(context);
    }
    let left = context[..start].char_indices().rev().nth(159).map_or(0, |(i, _)| i);
    let right = context[start..].char_indices().nth(478).map_or(context.len(), |(i, _)| start + i);
    if left == 0 && right == context.len() {
        return std::borrow::Cow::Borrowed(context);
    }
    let mut out = String::new();
    if left > 0 { out.push('…'); }
    out.push_str(&context[left..right]);
    if right < context.len() { out.push('…'); }
    std::borrow::Cow::Owned(out)
}

fn excerpt(s: &str, limit: usize) -> String {
    let mut chars = s.chars();
    let mut result: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}
fn trim_url_prose(raw: &str) -> String {
    let mut value = raw.to_string();
    let parentheses = raw.matches('(').count();
    let brackets = raw.matches('[').count();
    let braces = raw.matches('{').count();
    let mut close_parentheses = raw.matches(')').count();
    let mut close_brackets = raw.matches(']').count();
    let mut close_braces = raw.matches('}').count();
    loop {
        let last = value.chars().next_back();
        let remove = match last {
            Some('.' | ',' | ';' | '!') => true,
            Some(')') if close_parentheses > parentheses => {
                close_parentheses -= 1;
                true
            }
            Some(']') if close_brackets > brackets => {
                close_brackets -= 1;
                true
            }
            Some('}') if close_braces > braces => {
                close_braces -= 1;
                true
            }
            _ => false,
        };
        if remove {
            value.pop();
        } else {
            break;
        }
    }
    value
}

#[cfg(test)]
mod tests;
