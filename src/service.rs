use crate::{
    engine, export,
    model::*,
    storage::{self, Storage},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub struct AppService {
    storage: Storage,
}

impl AppService {
    pub fn new(data_dir: PathBuf) -> Result<Self> {
        let storage = Storage::open(data_dir)?;
        Ok(Self { storage })
    }
    pub fn data_dir(&self) -> &Path {
        &self.storage.root
    }

    pub fn analyze(
        &self,
        sources: Vec<SourceInput>,
        profile: &Profile,
        title: &str,
    ) -> Result<Review> {
        engine::validate_profile(profile)?;
        export::validate_columns(&profile.export.columns)?;
        engine::analyze(sources, profile, title)
    }
    pub fn save_review(&self, review: &Review, path: &Path) -> Result<()> {
        validate_review(review, false)?;
        storage::write_json(path, review)
    }
    pub fn load_review(&self, path: &Path) -> Result<Review> {
        let review: Review = storage::read_json(path)?;
        validate_review(&review, true)?;
        Ok(review)
    }

    pub fn decide(
        &self,
        review: &mut Review,
        ids: &[String],
        state: DecisionState,
        reason: &str,
    ) -> Result<()> {
        validate_review(review, false)?;
        ensure!(!ids.is_empty(), "Select at least one indicator");
        ensure!(
            reason.len() <= 8000,
            "Decision reasons are limited to 8,000 bytes"
        );
        let ids: BTreeSet<_> = ids.iter().collect();
        let selected: Vec<_> = review
            .indicators
            .iter()
            .enumerate()
            .filter_map(|(index, indicator)| ids.contains(&indicator.id).then_some(index))
            .collect();
        ensure!(
            selected.len() == ids.len(),
            "The selected indicator is no longer in this review"
        );
        Self::decide_verified_indices(review, &selected, state, reason)
    }

    /// Internal fast path for the desktop's already validated, private in-memory
    /// review. External documents still pass through the full validation above.
    /// The selection is resolved against the current review's immutable index.
    pub(crate) fn decide_verified_indices(
        review: &mut Review,
        indices: &[usize],
        state: DecisionState,
        reason: &str,
    ) -> Result<()> {
        ensure!(!indices.is_empty(), "Select at least one indicator");
        ensure!(reason.len() <= 8000, "Decision reasons are limited to 8,000 bytes");
        let selected: BTreeSet<_> = indices.iter().copied().collect();
        for &index in &selected {
            let i = review.indicators.get(index).context("Selected indicator no longer exists")?;
            ensure!(i.decision.context_fingerprint == i.fingerprint(&review.profile_hash),
                "Selected evidence changed; rescan the source");
            validate_decision_reason(i, &review.profile, state, reason)?;
        }
        for index in selected {
            let i = &mut review.indicators[index];
            i.decision = ReviewDecision {
                state,
                reason: reason.trim().to_owned(),
                updated_at: now(),
                context_fingerprint: i.decision.context_fingerprint.clone(),
                inherited_from: None,
            };
        }
        Ok(())
    }

    pub fn export_basic(
        &self,
        review: &Review,
        path: &Path,
        format: &str,
        kept_only: bool,
    ) -> Result<()> {
        validate_review(review, false)?;
        export::basic(review, path, format, kept_only)
    }
    pub fn list_cases(&self) -> Result<Vec<CaseSummary>> {
        let mut out = Vec::new();
        for path in self.storage.paths("cases")? {
            let c: Case = storage::read_json(&path)?;
            ensure!(
                c.schema_version == SCHEMA_VERSION,
                "Unsupported case schema in {}",
                path.display()
            );
            out.push(CaseSummary {
                id: c.id,
                name: c.name,
                updated_at: c.updated_at,
                reviews: c.reviews.len(),
                releases: c.releases.len(),
            });
        }
        out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(out)
    }
    pub fn load_case(&self, id: &str) -> Result<Case> {
        let c: Case = storage::read_json(&self.storage.case_path(id)?)?;
        ensure!(c.id == id, "Case identity does not match its filename");
        validate_case(&c, true)?;
        Ok(c)
    }
    pub fn list_profiles(&self) -> Result<Vec<Profile>> {
        let standard = Profile::default();
        let mut profiles = BTreeMap::from([(standard.id.clone(), standard)]);
        for path in self.storage.paths("profiles")? {
            let profile: Profile = storage::read_json(&path)?;
            engine::validate_profile(&profile)?;
            export::validate_columns(&profile.export.columns)?;
            profiles.insert(profile.id.clone(), profile);
        }
        Ok(profiles.into_values().collect())
    }
    pub fn load_profile(&self, id: &str) -> Result<Profile> {
        self.list_profiles()?
            .into_iter()
            .find(|p| p.id == id)
            .context("Profile not found")
    }
}

fn validate_decision_reason(
    i: &Indicator,
    profile: &Profile,
    state: DecisionState,
    reason: &str,
) -> Result<()> {
    if state == DecisionState::Keep
        && profile.require_reason_for_warnings
        && i.findings
            .iter()
            .any(|f| matches!(f.severity, Severity::Warning | Severity::Error))
    {
        ensure!(
            !reason.trim().is_empty(),
            "{} has review warnings. Add a reason before keeping it.",
            i.value
        );
    }
    Ok(())
}

pub fn validate_review(review: &Review, deep: bool) -> Result<()> {
    ensure!(
        review.schema_version == SCHEMA_VERSION,
        "Unsupported review schema {}; expected {}",
        review.schema_version,
        SCHEMA_VERSION
    );
    storage::validate_id(&review.id)?;
    engine::validate_profile(&review.profile)?;
    export::validate_columns(&review.profile.export.columns)?;
    ensure!(
        review.profile_hash == review.profile.fingerprint(),
        "The review profile was changed. Rescan its sources to review under the new profile."
    );
    ensure!(
        review.sources.len() <= 200 && review.indicators.len() <= 100_000,
        "Review exceeds the supported source/indicator limits"
    );
    let mut bytes = 0usize;
    let mut sources = BTreeMap::new();
    for s in &review.sources {
        storage::validate_id(&s.id)?;
        bytes = bytes.saturating_add(s.content.len());
        ensure!(sources.insert(&s.id, s).is_none(), "Duplicate source ID");
        ensure!(
            s.sha256 == digest(&s.content),
            "Source {} changed since its review; rescan it",
            s.name
        );
    }
    ensure!(
        bytes <= 20 * 1024 * 1024,
        "Source content exceeds the 20 MiB limit"
    );
    let mut ids = BTreeSet::new();
    let mut observations = 0usize;
    for i in &review.indicators {
        ensure!(ids.insert(&i.id), "Duplicate indicator ID");
        ensure!(
            i.id == digest(format!("{}:{}", i.kind.as_str(), i.value)),
            "Indicator identity does not match its value"
        );
        ensure!(
            !i.observations.is_empty(),
            "Indicator {} is missing its provenance",
            i.value
        );
        observations = observations.saturating_add(i.observations.len());
        for o in &i.observations {
            let s = sources
                .get(&o.source_id)
                .context("An observation references an unknown source")?;
            ensure!(
                o.source_name == s.name && o.source_sha256 == s.sha256,
                "An observation does not match its source"
            );
        }
        ensure!(
            i.decision.context_fingerprint == i.fingerprint(&review.profile_hash),
            "Evidence for {} changed since its decision; rescan the source",
            i.value
        );
    }
    ensure!(
        observations <= 250_000,
        "Review exceeds 250,000 observations"
    );
    // Old snapshots remain readable after an engine update. Their recorded
    // source/profile/evidence hashes are still checked above; they must not be
    // reinterpreted as though a newer parser produced the original decisions.
    if deep && review.engine_version == env!("CARGO_PKG_VERSION") {
        let fresh = engine::analyze(review.sources.clone(), &review.profile, &review.title)?;
        ensure!(
            fresh.indicators.len() == review.indicators.len(),
            "Review candidates differ from the original sources; rescan them"
        );
        let expected: BTreeMap<_, _> = fresh.indicators.iter().map(|i| (&i.id, i)).collect();
        for i in &review.indicators {
            let original = expected
                .get(&i.id)
                .context("An indicator was not extracted from its source")?;
            ensure!(
                i.fingerprint(&review.profile_hash) == original.fingerprint(&fresh.profile_hash),
                "Stored evidence differs from extracted source evidence; rescan the source"
            );
        }
        ensure!(
            serde_json::to_vec(&fresh.issues)? == serde_json::to_vec(&review.issues)?,
            "Import diagnostics differ from the source; rescan it"
        );
    }
    Ok(())
}

fn validate_case(case: &Case, deep: bool) -> Result<()> {
    ensure!(
        case.schema_version == SCHEMA_VERSION,
        "Unsupported case schema"
    );
    storage::validate_id(&case.id)?;
    ensure!(
        !case.name.trim().is_empty() && case.name.len() <= 200,
        "Case names must contain 1–200 bytes"
    );
    engine::validate_profile(&case.profile)?;
    export::validate_columns(&case.profile.export.columns)?;
    ensure!(
        case.reviews.len() <= 500 && case.releases.len() <= 500,
        "A case supports up to 500 reviews and 500 publications; start a new case"
    );
    let mut ids = BTreeSet::new();
    for review in &case.reviews {
        ensure!(ids.insert(&review.id), "Duplicate review identity in case");
        validate_review(review, deep)?;
    }
    let mut release_ids = BTreeSet::new();
    for release in &case.releases {
        ensure!(
            release_ids.insert(&release.id),
            "Duplicate publication identity"
        );
        ensure!(
            release.review_id == release.snapshot.id,
            "Publication review identity mismatch"
        );
        ensure!(
            release.sha256.len() == 64 && release.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid publication hash"
        );
        validate_review(&release.snapshot, deep)?;
    }
    Ok(())
}

