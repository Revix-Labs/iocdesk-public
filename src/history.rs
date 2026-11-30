//! Explicit, local investigation index. It stores review references and latest
//! indexed decisions, not source contents. It never changes a review decision.
use crate::{engine, model::{self, IndicatorKind, Review}, priority, service, storage};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{io::{self, Write}, path::Path};

const APPLICATION_ID: i64 = 0x494f4348; // IOCH
const MAX_REVIEWS: i64 = 10_000;
const MAX_SIGHTINGS: i64 = 1_000_000;
const MAX_DB_BYTES: i64 = 1024 * 1024 * 1024;
pub const MAX_QUERY_RESULTS: usize = 500;
const SCHEMA: &str = r#"
CREATE TABLE reviews (
    review_id TEXT PRIMARY KEY,
    investigation TEXT NOT NULL,
    title TEXT NOT NULL,
    review_at TEXT NOT NULL,
    indexed_at TEXT NOT NULL,
    review_path TEXT NOT NULL,
    review_sha256 TEXT NOT NULL,
    indicator_count INTEGER NOT NULL CHECK(indicator_count >= 0)
) WITHOUT ROWID;
CREATE TABLE sightings (
    indicator_id TEXT NOT NULL,
    review_id TEXT NOT NULL REFERENCES reviews(review_id) ON DELETE CASCADE,
    observations INTEGER NOT NULL CHECK(observations > 0),
    distinct_contents INTEGER NOT NULL CHECK(distinct_contents > 0),
    decision TEXT NOT NULL CHECK(decision IN ('keep','exclude','needs_review')),
    reason TEXT NOT NULL,
    decision_at TEXT NOT NULL,
    PRIMARY KEY(indicator_id, review_id)
) WITHOUT ROWID;
CREATE INDEX sightings_review ON sightings(review_id);
CREATE INDEX reviews_date ON reviews(review_at DESC, review_id);
"#;
const FIND_ROWS: &str = r#"
SELECT r.review_id,r.investigation,r.title,r.review_at,r.indexed_at,r.review_path,
       r.review_sha256,s.observations,s.distinct_contents,s.decision,s.reason,s.decision_at
FROM sightings s JOIN reviews r ON r.review_id=s.review_id
WHERE s.indicator_id=?1 ORDER BY r.review_at DESC,r.review_id LIMIT ?2
"#;
const FIND_STATS: &str = r#"
SELECT COUNT(*),COUNT(DISTINCT r.investigation),MIN(r.review_at),MAX(r.review_at)
FROM sightings s JOIN reviews r ON r.review_id=s.review_id WHERE s.indicator_id=?1
"#;

pub struct History { db: Connection }

#[derive(Debug, Serialize)]
pub struct IndexedReview {
    pub review_id: String,
    pub investigation: String,
    pub title: String,
    pub review_at: String,
    pub indexed_at: String,
    pub review_path: String,
    pub review_sha256: String,
    pub indicator_count: i64,
}
#[derive(Debug, Serialize)]
pub struct Sighting {
    pub review_id: String,
    pub investigation: String,
    pub title: String,
    pub review_at: String,
    pub indexed_at: String,
    pub review_path: String,
    pub review_sha256: String,
    pub observations: i64,
    pub distinct_source_contents: i64,
    pub decision: String,
    pub reason: String,
    pub decision_at: String,
}
#[derive(Debug, Serialize)]
pub struct HistoryResult {
    pub indicator: String,
    pub kind: IndicatorKind,
    pub matching_reviews: i64,
    pub matching_investigations: i64,
    pub earliest_review_at: Option<String>,
    pub latest_review_at: Option<String>,
    pub truncated: bool,
    pub interpretation: &'static str,
    pub sightings: Vec<Sighting>,
}

fn timestamp(value: &str) -> Result<String> {
    Ok(chrono::DateTime::parse_from_rfc3339(value)
        .context("Review timestamp is not RFC3339")?
        .with_timezone(&chrono::Utc).to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

// Hash the compact serialized review without allocating an extra review-sized
// buffer. This is the indexed snapshot hash, not the byte hash of a JSON file.
struct HashWriter(Sha256);
impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn review_hash(review: &Review) -> Result<String> {
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, review)?;
    Ok(hex::encode(writer.0.finalize()))
}

impl History {
    /// Only the trusted, operator-owned data directory is supported. Do not
    /// import arbitrary databases or WAL/journal files as evidence.
    pub fn open(data_dir: &Path) -> Result<Self> {
        let mut db = Connection::open(data_dir.join("history.sqlite3"))?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.pragma_update(None, "trusted_schema", "OFF")?;
        db.pragma_update(None, "secure_delete", "ON")?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        let page_size: i64 = db.pragma_query_value(None, "page_size", |r| r.get(0))?;
        let page_count: i64 = db.pragma_query_value(None, "page_count", |r| r.get(0))?;
        let max_pages = MAX_DB_BYTES / page_size;
        ensure!(page_count <= max_pages, "Local history exceeds the 1 GiB database limit");
        db.pragma_update(None, "max_page_count", max_pages)?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let app: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        if version == 0 && app == 0 {
            let objects: i64 = db.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'", [], |r| r.get(0))?;
            ensure!(objects == 0, "Refusing to initialize an unrelated history database");
            let tx = db.transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", 1)?;
            tx.commit()?;
        } else {
            ensure!(version == 1 && app == APPLICATION_ID, "Unsupported IOC Desk history database");
        }
        Ok(Self { db })
    }

    /// Re-indexing the same review replaces its index atomically. Earlier
    /// decisions are not silently applied to any review or counted twice.
    pub fn record(&mut self, review: &Review, path: &Path, investigation: Option<&str>) -> Result<IndexedReview> {
        service::validate_review(review, false)?;
        let investigation = investigation.unwrap_or(&review.id).trim();
        ensure!(!investigation.is_empty() && investigation.len() <= 200 && !investigation.chars().any(char::is_control),
            "Investigation label must contain 1–200 bytes without control characters");
        ensure!(review.title.len() <= 4096, "Review title exceeds the history limit");
        let path = path.canonicalize().context("Resolve the saved review path")?;
        ensure!(path.is_file(), "History references must be saved review files");
        let path = path.to_str().context("Review path is not Unicode")?;
        ensure!(path.len() <= 32_768, "Review path exceeds the history limit");
        let item = IndexedReview {
            review_id: review.id.clone(), investigation: investigation.to_owned(), title: review.title.clone(),
            review_at: timestamp(&review.created_at)?, indexed_at: timestamp(&model::now())?,
            review_path: path.to_owned(), review_sha256: review_hash(review)?,
            indicator_count: review.indicators.len() as i64,
        };
        let tx = self.db.transaction()?;
        // The deletion and replacement share one transaction: failures keep
        // the prior index, including its decision references, unchanged.
        tx.execute("DELETE FROM reviews WHERE review_id=?1", [&review.id])?;
        let reviews: i64 = tx.query_row("SELECT COUNT(*) FROM reviews", [], |r| r.get(0))?;
        let sightings: i64 = tx.query_row("SELECT COUNT(*) FROM sightings", [], |r| r.get(0))?;
        ensure!(reviews < MAX_REVIEWS && sightings + item.indicator_count <= MAX_SIGHTINGS,
            "Local history is full; forget an indexed review before recording more");
        tx.execute("INSERT INTO reviews VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![item.review_id,item.investigation,item.title,item.review_at,item.indexed_at,item.review_path,item.review_sha256,item.indicator_count])?;
        {
            let mut insert = tx.prepare("INSERT INTO sightings VALUES (?1,?2,?3,?4,?5,?6,?7)")?;
            for indicator in &review.indicators {
                ensure!(indicator.decision.reason.len() <= 8000, "Decision reason exceeds history limit");
                let p = priority::evaluate(indicator, priority::PriorityRules::default());
                insert.execute(params![indicator.id, review.id, indicator.observations.len() as i64,
                    p.distinct_source_contents as i64, indicator.decision.state.as_str(), indicator.decision.reason,
                    timestamp(&indicator.decision.updated_at)?])?;
            }
        }
        tx.commit()?;
        Ok(item)
    }

    pub fn find(&self, kind: IndicatorKind, value: &str, limit: usize) -> Result<HistoryResult> {
        ensure!((1..=MAX_QUERY_RESULTS).contains(&limit), "History limit must be 1–500");
        let canonical = engine::normalize(value.trim(), kind)?;
        let id = model::digest(format!("{}:{}", kind.as_str(), canonical));
        let (matching_reviews, matching_investigations, earliest_review_at, latest_review_at): (i64,i64,Option<String>,Option<String>) =
            self.db.query_row(FIND_STATS, [&id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        let mut stmt = self.db.prepare(FIND_ROWS)?;
        let sightings = stmt.query_map(params![id, limit as i64], |r| Ok(Sighting {
            review_id: r.get(0)?, investigation: r.get(1)?, title: r.get(2)?, review_at: r.get(3)?,
            indexed_at: r.get(4)?, review_path: r.get(5)?, review_sha256: r.get(6)?, observations: r.get(7)?,
            distinct_source_contents: r.get(8)?, decision: r.get(9)?, reason: r.get(10)?, decision_at: r.get(11)?,
        }))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(HistoryResult { indicator: engine::defang(&canonical, kind), kind, matching_reviews,
            matching_investigations, earliest_review_at, latest_review_at, truncated: matching_reviews > sightings.len() as i64,
            interpretation: "Indexed review creation times, not network-event timestamps. Prior decisions are contextual only; review files may have changed since indexing.", sightings })
    }

    pub fn list(&self, limit: usize) -> Result<Vec<IndexedReview>> {
        ensure!((1..=MAX_QUERY_RESULTS).contains(&limit), "History limit must be 1–500");
        let mut stmt = self.db.prepare("SELECT review_id,investigation,title,review_at,indexed_at,review_path,review_sha256,indicator_count FROM reviews ORDER BY review_at DESC,review_id LIMIT ?1")?;
        let rows = stmt.query_map([limit as i64], |r| Ok(IndexedReview {
            review_id: r.get(0)?, investigation: r.get(1)?, title: r.get(2)?, review_at: r.get(3)?, indexed_at: r.get(4)?,
            review_path: r.get(5)?, review_sha256: r.get(6)?, indicator_count: r.get(7)?,
        }))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Delete only the local index entry; original review files are untouched.
    pub fn forget(&mut self, review_id: &str) -> Result<bool> {
        storage::validate_id(review_id)?;
        Ok(self.db.execute("DELETE FROM reviews WHERE review_id=?1", [review_id])? == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{InputFormat, Profile, SourceInput, DecisionState};
    fn review(title: &str) -> Review {
        engine::analyze(vec![SourceInput::new("report.txt", "example.net\n192.0.2.1", InputFormat::Text)], &Profile::default(), title).unwrap()
    }
    #[test]
    fn persistence_correlation_replacement_and_forget() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("review.json");
        let a = review("First");
        let mut b = review("Second");
        let mut index = History::open(dir.path()).unwrap();
        storage::write_json(&path, &a).unwrap();
        index.record(&a, &path, Some("case-a")).unwrap();
        storage::write_json(&path, &b).unwrap();
        index.record(&b, &path, Some("case-b")).unwrap();
        let i = b.indicators.iter_mut().find(|i| i.kind == IndicatorKind::Domain).unwrap();
        i.decision.state = DecisionState::Exclude;
        i.decision.reason = "Shared service".into();
        storage::write_json(&path, &b).unwrap();
        index.record(&b, &path, Some("case-b")).unwrap();
        drop(index);
        let mut index = History::open(dir.path()).unwrap();
        let found = index.find(IndicatorKind::Domain, "EXAMPLE[.]NET", 10).unwrap();
        assert_eq!(found.matching_reviews, 2);
        assert_eq!(found.matching_investigations, 2);
        assert!(found.sightings.iter().any(|s| s.decision == "exclude" && s.reason == "Shared service"));
        assert_eq!(index.find(IndicatorKind::Domain, "unseen.example", 10).unwrap().matching_reviews, 0);
        assert!(index.forget(&b.id).unwrap());
        assert!(path.is_file());
        assert_eq!(index.find(IndicatorKind::Domain, "example.net", 10).unwrap().matching_reviews, 1);
    }
    #[test]
    fn failed_replacement_rolls_back_and_queries_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("review.json");
        let mut a = review("First");
        storage::write_json(&path, &a).unwrap();
        let mut index = History::open(dir.path()).unwrap();
        index.record(&a, &path, None).unwrap();
        a.indicators[0].decision.updated_at = "invalid".into();
        assert!(index.record(&a, &path, None).is_err());
        assert_eq!(index.list(10).unwrap().len(), 1);
        assert_eq!(index.find(IndicatorKind::Domain, "example.net", 10).unwrap().matching_reviews, 1);
        assert!(index.list(501).is_err());
        assert!(index.find(IndicatorKind::Domain, "not a domain", 10).is_err());
    }
}
