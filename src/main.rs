use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use iocdesk::{brief, history, priority, engine, enrichment, evidence, model::*, service::AppService, storage};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "iocdesk",
    version,
    about = "Local IOC review. Launch without a command for the desktop app."
)]
struct Cli {
    /// Override the per-user data directory. Only one process may open it at once.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Open the native desktop application.
    Gui {
        #[arg(long)]
        review: Option<PathBuf>,
    },
    /// Extract and inspect a single review (Free). All candidates initially need review.
    Scan {
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "IOC review")]
        title: String,
        #[arg(long)]
        warning_list: Vec<PathBuf>,
        /// Show refanged values in exports; originals are always retained.
        #[arg(long)]
        refang: bool,
    },
    /// Mark selected entries Keep, Exclude, or Needs review in a saved review (Free).
    Decide {
        review: PathBuf,
        #[arg(long)]
        id: Vec<String>,
        #[arg(long)]
        value: Vec<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, value_enum)]
        decision: DecisionArg,
        #[arg(long, default_value = "")]
        reason: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Export a saved review (standard layouts).
    Export {
        review: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, value_enum, default_value = "csv")]
        format: Format,
        /// Include excluded and unreviewed entries as well as kept entries.
        #[arg(long)]
        all: bool,
    },
    /// Work with persistent cases. Existing cases can be read/exported in Free.
    Case {
        #[command(subcommand)]
        command: CaseCommand,
    },
    /// Read existing reusable profiles.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Opt-in advisory reputation lookups with user-supplied provider API keys (Free).
    Enrich {
        review: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        consent_external: bool,
        #[arg(long, default_value_t = 25)]
        max: usize,
    },
    /// Evidence-cited review summary and optional restricted agent prompt (Free).
    Brief {
        review: PathBuf,
        #[arg(long)]
        reputation: Option<PathBuf>,
        #[arg(long)]
        agent_prompt: bool,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Explain offline review priority without changing decisions (Free).
    Priority {
        review: PathBuf,
        /// Optional local JSON weights and thresholds.
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Explicitly index and query local saved investigations (Free).
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    /// Show the active data directory.
    DataDir,
}

#[derive(Clone, Copy, ValueEnum)]
enum DecisionArg {
    Keep,
    Exclude,
    NeedsReview,
}
impl From<DecisionArg> for DecisionState {
    fn from(d: DecisionArg) -> Self {
        match d {
            DecisionArg::Keep => Self::Keep,
            DecisionArg::Exclude => Self::Exclude,
            DecisionArg::NeedsReview => Self::NeedsReview,
        }
    }
}
#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Csv,
    Json,
    Txt,
    Html,
}
impl Format {
    fn as_str(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Txt => "txt",
            Self::Html => "html",
        }
    }
}

#[derive(Subcommand)]
enum CaseCommand {
    List,
    Show { id: String },
    Export {
        id: String,
        #[arg(long)] review_id: Option<String>,
        #[arg(short, long)] output: PathBuf,
        #[arg(long, value_enum, default_value = "csv")] format: Format,
        #[arg(long)] all: bool,
    },
}
#[derive(Subcommand)]
enum ProfileCommand {
    List,
    Export { id: String, #[arg(short, long)] output: PathBuf },
}
#[derive(Subcommand)]
enum HistoryCommand {
    /// Record or replace the index of a saved review; does not copy its evidence.
    Record {
        review: PathBuf,
        #[arg(long)]
        investigation: Option<String>,
    },
    /// Find earlier reviews of a typed indicator (canonical or defanged).
    Find {
        kind: String,
        value: String,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// List recently indexed reviews by review creation time (bounded).
    List {
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Remove only the index entry and its sightings, not the review file.
    Forget { review_id: String },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("IOC Desk: {error:#}");
        std::process::exit(1);
    }
}
fn read_sources(paths: &[PathBuf]) -> Result<Vec<SourceInput>> {
    evidence::load_paths(paths, 0, 0)
}
fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
fn summary(review: &Review) {
    let (k, e, n) = review.counts();
    eprintln!(
        "{} candidates · {} kept · {} excluded · {} need review · {} import diagnostics",
        review.indicators.len(),
        k,
        e,
        n,
        review.issues.len()
    );
}
fn find_review<'a>(case: &'a Case, id: Option<&str>) -> Result<&'a Review> {
    match id {
        Some(id) => case
            .reviews
            .iter()
            .find(|r| r.id == id)
            .context("Review ID not found in this case"),
        None => case.reviews.last().context("The case has no reviews yet"),
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = match cli.data_dir {
        Some(path) => path,
        None => directories::ProjectDirs::from("com", "iocdesk", "IOC Desk")
            .context("Cannot determine the user data directory")?.data_local_dir().to_path_buf(),
    };
    let service = AppService::new(data_dir)?;
    match cli.command.unwrap_or(Command::Gui { review: None }) {
        Command::Priority { review, rules, limit, output } => {
            let review = service.load_review(&review)?;
            let rules = rules.as_ref().map(|path| storage::read_json::<priority::PriorityRules>(path)).transpose()?.unwrap_or_default();
            let report = priority::report(&review, rules, limit)?;
            if let Some(path) = output {
                let mut bytes = serde_json::to_vec_pretty(&report)?;
                bytes.push(b'\n');
                ensure!(bytes.len() as u64 <= storage::MAX_DOCUMENT_BYTES, "Priority report exceeds the document limit");
                storage::atomic_create(&path, &bytes)?;
            } else {
                print_json(&report)?;
            }
        }
        Command::History { command } => {
            let mut index = history::History::open(service.data_dir())?;
            match command {
                HistoryCommand::Record { review, investigation } => {
                    let saved = service.load_review(&review)?;
                    print_json(&index.record(&saved, &review, investigation.as_deref())?)?;
                }
                HistoryCommand::Find { kind, value, limit } => {
                    let kind = IndicatorKind::all().into_iter().find(|item| item.as_str() == kind.as_str())
                        .context("Use ipv4, ipv6, domain, url, email, md5, sha1, sha256 or sha512")?;
                    print_json(&index.find(kind, &value, limit)?)?;
                }
                HistoryCommand::List { limit } => print_json(&index.list(limit)?)?,
                HistoryCommand::Forget { review_id } => print_json(&serde_json::json!({"removed": index.forget(&review_id)?}))?,
            }
        }
        Command::DataDir => println!("{}", service.data_dir().display()),
        Command::Gui { review } => {
            #[cfg(feature = "gui")]
            {
                let initial = review.map(|p| service.load_review(&p)).transpose()?;
                iocdesk::gui::run(service, initial)?;
            }
            #[cfg(not(feature = "gui"))]
            {
                let _ = review;
                anyhow::bail!("Desktop support is disabled; build with default features or use --help.");
            }
        }
        Command::Scan {
            inputs,
            output,
            title,
            warning_list,
            refang,
        } => {
            let mut profile = Profile::default();
            profile.export.defang = !refang;
            for path in warning_list {
                let source = engine::load_source(&path)?;
                profile
                    .warning_lists
                    .push(engine::parse_warning_list(&source.content)?);
            }
            let review = service.analyze(read_sources(&inputs)?, &profile, &title)?;
            summary(&review);
            if let Some(path) = output {
                service.save_review(&review, &path)?;
                eprintln!("Saved {}", path.display());
            } else {
                print_json(&review)?;
            }
        }
        Command::Decide {
            review,
            id,
            value,
            all,
            decision,
            reason,
            output,
        } => {
            ensure!(
                all || !id.is_empty() || !value.is_empty(),
                "Choose --all, --id, or --value"
            );
            let mut document = service.load_review(&review)?;
            for requested in &id {
                ensure!(
                    document.indicators.iter().any(|i| &i.id == requested),
                    "Unknown indicator ID: {requested}"
                );
            }
            for requested in &value {
                ensure!(
                    document.indicators.iter().any(|i| &i.value == requested),
                    "Unknown normalized indicator: {requested}"
                );
            }
            let selected = document
                .indicators
                .iter()
                .filter(|i| all || id.contains(&i.id) || value.contains(&i.value))
                .map(|i| i.id.clone())
                .collect::<Vec<_>>();
            service.decide(&mut document, &selected, decision.into(), &reason)?;
            let output = output.unwrap_or(review);
            service.save_review(&document, &output)?;
            summary(&document);
        }
        Command::Export { review, output, format, all } => {
            let document = service.load_review(&review)?;
            service.export_basic(&document, &output, format.as_str(), !all)?;
            eprintln!("Exported {}", output.display());
        }
        Command::Case { command } => match command {
            CaseCommand::List => print_json(&service.list_cases()?)?,
            CaseCommand::Show { id } => {
                let case = service.load_case(&id)?;
                let reviews: Vec<_> = case.reviews.iter().map(|r| serde_json::json!({"id": r.id, "title": r.title, "created_at": r.created_at, "candidates": r.indicators.len()})).collect();
                print_json(&serde_json::json!({"id": case.id, "name": case.name, "reviews": reviews}))?;
            }
            CaseCommand::Export { id, review_id, output, format, all } => {
                let case = service.load_case(&id)?;
                service.export_basic(find_review(&case, review_id.as_deref())?, &output, format.as_str(), !all)?;
            }
        },
        Command::Profile { command } => match command {
            ProfileCommand::List => print_json(&service.list_profiles()?)?,
            ProfileCommand::Export { id, output } => storage::write_json(&output, &service.load_profile(&id)?)?,
        },
        Command::Enrich {
            review,
            output,
            consent_external,
            max,
        } => {
            let review = service.load_review(&review)?;
            let report = enrichment::analyze(&review, consent_external, max)?;
            storage::write_json(&output, &report)?;
            eprintln!(
                "Saved advisory reputation report to {} ({} lookups)",
                output.display(),
                report.lookups
            );
        }
        Command::Brief {
            review,
            reputation,
            agent_prompt,
            output,
        } => {
            let review = service.load_review(&review)?;
            let intelligence = reputation
                .as_ref()
                .map(|path| storage::read_json::<enrichment::ReputationReport>(path))
                .transpose()?;
            let markdown = brief::markdown(&review, intelligence.as_ref(), agent_prompt)?;
            storage::atomic_write(&output, markdown.as_bytes())?;
            eprintln!("Saved evidence-linked brief to {}", output.display());
        }
    }
    Ok(())
}
