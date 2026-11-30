use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: u32 = 1;
fn legacy_engine_version() -> String {
    "0.1.0".into()
}
pub fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
pub fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorKind {
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Email,
    Md5,
    Sha1,
    Sha256,
    Sha512,
}
impl IndicatorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Email => "email",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
    pub fn all() -> Vec<Self> {
        vec![
            Self::Ipv4,
            Self::Ipv6,
            Self::Domain,
            Self::Url,
            Self::Email,
            Self::Md5,
            Self::Sha1,
            Self::Sha256,
            Self::Sha512,
        ]
    }
}
impl std::fmt::Display for IndicatorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum InputFormat {
    #[default]
    Text,
    Csv,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceInput {
    pub id: String,
    pub name: String,
    pub sha256: String,
    pub format: InputFormat,
    pub content: String,
}
impl SourceInput {
    pub fn new(name: impl Into<String>, content: impl Into<String>, format: InputFormat) -> Self {
        let content = content.into();
        Self {
            id: new_id(),
            name: name.into(),
            sha256: digest(&content),
            format,
            content,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Observation {
    pub source_id: String,
    pub source_name: String,
    pub source_sha256: String,
    pub location: String,
    pub raw: String,
    pub context: String,
    /// Hash of the complete decision context, before display excerpts are made.
    /// Empty on legacy reviews; the original source content remains available.
    #[serde(default)]
    pub decision_evidence_sha256: String,
}

/// Explicit field selection for structured workflow inputs. No other field is
/// scanned for candidates; the entire record is retained as decision evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldMapping {
    pub value_field: String,
    #[serde(default)]
    pub type_field: Option<String>,
    #[serde(default)]
    pub fixed_kind: Option<IndicatorKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    #[serde(default)]
    pub list: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DecisionState {
    #[default]
    NeedsReview,
    Keep,
    Exclude,
}
impl DecisionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NeedsReview => "needs_review",
            Self::Keep => "keep",
            Self::Exclude => "exclude",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewDecision {
    pub state: DecisionState,
    pub reason: String,
    pub updated_at: String,
    pub context_fingerprint: String,
    #[serde(default)]
    pub inherited_from: Option<String>,
}
impl Default for ReviewDecision {
    fn default() -> Self {
        Self {
            state: DecisionState::NeedsReview,
            reason: String::new(),
            updated_at: now(),
            context_fingerprint: String::new(),
            inherited_from: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Indicator {
    pub id: String,
    pub kind: IndicatorKind,
    pub value: String,
    pub observations: Vec<Observation>,
    pub findings: Vec<Finding>,
    pub decision: ReviewDecision,
}
impl Indicator {
    pub fn fingerprint(&self, profile_hash: &str) -> String {
        let mut evidence: Vec<_> = self
            .observations
            .iter()
            .map(|o| (&o.source_sha256, &o.location, &o.raw, &o.context))
            .collect();
        evidence.sort();
        digest(
            serde_json::to_vec(&(
                self.kind,
                &self.value,
                &self.findings,
                evidence,
                profile_hash,
            ))
            .expect("serializable evidence"),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportIssue {
    pub source_name: String,
    pub location: String,
    pub raw: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    #[default]
    String,
    Hostname,
    Cidr,
    Substring,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarningList {
    pub name: String,
    #[serde(default)]
    pub version: serde_json::Value,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "type", default)]
    pub kind: ListKind,
    #[serde(default)]
    pub list: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExportColumn {
    pub field: String,
    pub heading: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportSettings {
    pub defang: bool,
    pub columns: Vec<ExportColumn>,
}
impl Default for ExportSettings {
    fn default() -> Self {
        Self {
            defang: true,
            columns: vec![
                ExportColumn {
                    field: "type".into(),
                    heading: "type".into(),
                },
                ExportColumn {
                    field: "value".into(),
                    heading: "indicator".into(),
                },
                ExportColumn {
                    field: "decision".into(),
                    heading: "decision".into(),
                },
                ExportColumn {
                    field: "reason".into(),
                    heading: "reason".into(),
                },
                ExportColumn {
                    field: "sources".into(),
                    heading: "sources".into(),
                },
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub allowed_types: Vec<IndicatorKind>,
    pub warning_lists: Vec<WarningList>,
    pub require_reason_for_warnings: bool,
    pub require_all_reviewed: bool,
    pub export: ExportSettings,
}
impl Default for Profile {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            id: "default".into(),
            name: "Standard review".into(),
            allowed_types: IndicatorKind::all(),
            warning_lists: vec![],
            require_reason_for_warnings: true,
            require_all_reviewed: true,
            export: ExportSettings::default(),
        }
    }
}
impl Profile {
    pub fn fingerprint(&self) -> String {
        digest(serde_json::to_vec(self).expect("serializable profile"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Review {
    pub schema_version: u32,
    #[serde(default = "legacy_engine_version")]
    pub engine_version: String,
    pub id: String,
    pub title: String,
    pub created_at: String,
    pub profile: Profile,
    pub profile_hash: String,
    pub sources: Vec<SourceInput>,
    pub indicators: Vec<Indicator>,
    pub issues: Vec<ImportIssue>,
}
impl Review {
    pub fn counts(&self) -> (usize, usize, usize) {
        (
            self.indicators
                .iter()
                .filter(|i| i.decision.state == DecisionState::Keep)
                .count(),
            self.indicators
                .iter()
                .filter(|i| i.decision.state == DecisionState::Exclude)
                .count(),
            self.indicators
                .iter()
                .filter(|i| i.decision.state == DecisionState::NeedsReview)
                .count(),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRecord {
    pub id: String,
    pub created_at: String,
    pub review_id: String,
    pub snapshot: Review,
    pub sha256: String,
    pub bundle_name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Case {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    pub profile: Profile,
    pub reviews: Vec<Review>,
    pub releases: Vec<ReleaseRecord>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseSummary {
    pub id: String,
    pub name: String,
    pub updated_at: String,
    pub reviews: usize,
    pub releases: usize,
}
