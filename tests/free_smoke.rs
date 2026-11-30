use iocdesk::{model::{DecisionState, InputFormat, Profile, SourceInput}, service::AppService};
use std::process::Command;

#[test]
fn local_review_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let service = AppService::new(temp.path().join("data")).unwrap();
    let mut review = service.analyze(vec![SourceInput::new("synthetic.txt", "192.0.2.42", InputFormat::Text)], &Profile::default(), "Smoke").unwrap();
    assert_eq!(review.indicators.len(), 1);
    let id = review.indicators[0].id.clone();
    service.decide(&mut review, &[id], DecisionState::Keep, "Synthetic fixture").unwrap();
    let saved = temp.path().join("review.json");
    service.save_review(&review, &saved).unwrap();
    let loaded = service.load_review(&saved).unwrap();
    assert_eq!(loaded.counts(), (1, 0, 0));
    let output = temp.path().join("indicators.csv");
    service.export_basic(&loaded, &output, "csv", true).unwrap();
    assert!(std::fs::read_to_string(output).unwrap().contains("192[.]0[.]2[.]42"));
}

#[test]
fn cli_only_exposes_local_commands() {
    let output = Command::new(env!("CARGO_BIN_EXE_iocdesk")).arg("--help").output().unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    for name in ["scan", "decide", "export", "enrich", "brief", "priority", "history"] {
        assert!(help.lines().any(|line| line.split_whitespace().next() == Some(name)), "Missing {name}");
    }
    for name in ["serve", "license", "workflow", "batch", "feed", "deploy", "collect", "server-backup"] {
        assert!(!help.lines().any(|line| line.split_whitespace().next() == Some(name)), "Unexpected {name}");
    }
}
