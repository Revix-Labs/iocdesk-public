//! Offline review ordering, not a reputation or maliciousness model.
//! Exact copies of normalized source content cannot increase the score.
use crate::model::{Indicator, Review};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PriorityRules {
    pub repeated_observation_weight: u32,
    pub distinct_source_weight: u32,
    pub repeat_cap: u32,
    pub source_cap: u32,
    pub medium_threshold: u32,
    pub high_threshold: u32,
}

impl Default for PriorityRules {
    fn default() -> Self {
        Self {
            repeated_observation_weight: 1,
            distinct_source_weight: 3,
            repeat_cap: 4,
            source_cap: 4,
            medium_threshold: 3,
            high_threshold: 8,
        }
    }
}

impl PriorityRules {
    pub fn validate(self) -> Result<()> {
        ensure!(self.repeated_observation_weight <= 100 && self.distinct_source_weight <= 100
            && self.repeat_cap <= 100 && self.source_cap <= 100,
            "Priority weights and caps must be between 0 and 100");
        ensure!(self.medium_threshold > 0 && self.medium_threshold < self.high_threshold
            && self.high_threshold <= 20_000, "Invalid priority thresholds");
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorityLevel { Low, Medium, High }
impl PriorityLevel {
    pub fn label(self) -> &'static str {
        match self { Self::Low => "Low", Self::Medium => "Medium", Self::High => "High" }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewPriority {
    pub score: u32,
    pub level: PriorityLevel,
    pub recorded_observations: usize,
    pub distinct_source_ids: usize,
    pub distinct_source_contents: usize,
    pub deduplicated_observations: usize,
    pub repeat_points: u32,
    pub source_points: u32,
}

pub fn evaluate(indicator: &Indicator, rules: PriorityRules) -> ReviewPriority {
    if indicator.observations.len() == 1 {
        return ReviewPriority {
            score: 0, level: PriorityLevel::Low, recorded_observations: 1,
            distinct_source_ids: 1, distinct_source_contents: 1,
            deduplicated_observations: 1, repeat_points: 0, source_points: 0,
        };
    }
    let mut sources = BTreeSet::new();
    let mut contents = BTreeSet::new();
    let mut occurrences = BTreeMap::new();
    for observation in &indicator.observations {
        sources.insert(observation.source_id.as_str());
        contents.insert(observation.source_sha256.as_str());
        occurrences.entry((observation.source_sha256.as_str(), observation.source_id.as_str()))
            .or_insert_with(BTreeSet::new)
            .insert((observation.location.as_str(), observation.raw.as_str()));
    }
    // Use the largest unique count per content hash, not the sum across
    // copied files or alternate interpretations of the same bytes.
    let mut per_content: BTreeMap<&str, usize> = BTreeMap::new();
    for ((content, _), positions) in occurrences {
        let count = per_content.entry(content).or_default();
        *count = (*count).max(positions.len());
    }
    let unique_count: usize = per_content.values().sum();
    let repeat_points = (unique_count.saturating_sub(contents.len()) as u32)
        .min(rules.repeat_cap).saturating_mul(rules.repeated_observation_weight);
    let source_points = (contents.len().saturating_sub(1) as u32)
        .min(rules.source_cap).saturating_mul(rules.distinct_source_weight);
    let score = repeat_points.saturating_add(source_points);
    let level = if score >= rules.high_threshold { PriorityLevel::High }
        else if score >= rules.medium_threshold { PriorityLevel::Medium }
        else { PriorityLevel::Low };
    ReviewPriority {
        score, level, recorded_observations: indicator.observations.len(),
        distinct_source_ids: sources.len(), distinct_source_contents: contents.len(),
        deduplicated_observations: unique_count, repeat_points, source_points,
    }
}

#[derive(Debug, Serialize)]
pub struct PriorityEntry<'a> {
    pub indicator_id: &'a str,
    pub indicator: String,
    pub kind: crate::model::IndicatorKind,
    pub decision: crate::model::DecisionState,
    pub priority: ReviewPriority,
}

#[derive(Debug, Serialize)]
pub struct PriorityReport<'a> {
    pub review_id: &'a str,
    pub interpretation: &'static str,
    pub rules: PriorityRules,
    pub total_indicators: usize,
    pub entries: Vec<PriorityEntry<'a>>,
}

pub fn report(review: &Review, rules: PriorityRules, limit: usize) -> Result<PriorityReport<'_>> {
    rules.validate()?;
    ensure!((1..=crate::engine::MAX_INDICATORS).contains(&limit), "Invalid priority report limit");
    let mut entries: Vec<_> = review.indicators.iter().map(|i| PriorityEntry {
        indicator_id: &i.id, indicator: crate::engine::defang(&i.value, i.kind),
        kind: i.kind, decision: i.decision.state, priority: evaluate(i, rules),
    }).collect();
    entries.sort_by(|a,b| b.priority.score.cmp(&a.priority.score).then_with(|| a.indicator_id.cmp(b.indicator_id)));
    entries.truncate(limit);
    Ok(PriorityReport { review_id: &review.id,
        interpretation: "Review order only. Identical normalized content is deduplicated; distinct content is not proof of independent corroboration or maliciousness. No decisions are changed.",
        rules, total_indicators: review.indicators.len(), entries })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{engine, model::{InputFormat, Profile, SourceInput, DecisionState}};
    fn review(texts: &[&str]) -> Review {
        engine::analyze(texts.iter().enumerate().map(|(i,s)| SourceInput::new(format!("source-{i}"), *s, InputFormat::Text)).collect(), &Profile::default(), "test").unwrap()
    }
    #[test]
    fn copied_files_cannot_inflate_priority() {
        let single = review(&["example.net\nexample.net"]);
        let copied = review(&["example.net\nexample.net", "example.net\nexample.net"]);
        let a = evaluate(&single.indicators[0], PriorityRules::default());
        let b = evaluate(&copied.indicators[0], PriorityRules::default());
        assert_eq!(a.score, b.score);
        assert_eq!(b.distinct_source_contents, 1);
        assert_eq!(b.distinct_source_ids, 2);
        assert_eq!(b.recorded_observations, 4);
        assert_eq!(b.deduplicated_observations, 2);
    }
    #[test]
    fn diverse_content_is_explainable_and_does_not_change_decisions() {
        let review = review(&["first example.net", "second example.net", "third example.net", "fourth example.net"]);
        let result = report(&review, PriorityRules::default(), 10).unwrap();
        let p = &result.entries[0].priority;
        assert_eq!(p.source_points, 9);
        assert_eq!(p.repeat_points, 0);
        assert_eq!(p.level, PriorityLevel::High);
        assert_eq!(review.indicators[0].decision.state, DecisionState::NeedsReview);
        assert!(result.entries[0].indicator.contains("[.]"));
    }
    #[test]
    fn invalid_rules_are_rejected() {
        let rules = PriorityRules { high_threshold: 0, ..Default::default() };
        assert!(rules.validate().is_err());
    }
}
