use super::*;
fn text(s: &str) -> Review {
    analyze(
        vec![SourceInput::new("report.txt", s, InputFormat::Text)],
        &Profile::default(),
        "Test",
    )
    .unwrap()
}
fn values(review: &Review, kind: IndicatorKind) -> Vec<&str> {
    review
        .indicators
        .iter()
        .filter(|i| i.kind == kind)
        .map(|i| i.value.as_str())
        .collect()
}

#[test]
fn extracts_and_preserves_all_occurrences() {
    let review = text("Seen 192[.]0[.]2[.]10 and EXAMPLE[.]COM\nagain example.com 192.0.2.10");
    assert_eq!(review.indicators.len(), 2);
    assert_eq!(values(&review, IndicatorKind::Domain), ["example.com"]);
    assert_eq!(review.indicators[0].observations.len(), 2);
    assert_eq!(review.indicators[1].observations.len(), 2);
    assert!(
        review
            .indicators
            .iter()
            .all(|i| i.decision.state == DecisionState::NeedsReview)
    );
    assert_eq!(review.indicators[1].observations[0].raw, "EXAMPLE[.]COM");
    assert!(
        review.indicators[1].observations[0]
            .location
            .starts_with("line 1")
    );
}
#[test]
fn url_preserves_path_query_fragment_and_userinfo() {
    let value = "hxxps[:]//User[.]:SeCreT@EXAMPLE[.]COM:443/A/../B/%2e%2e/X?q=hxxp://x[.]y#MiXeD";
    let canonical = normalize(value, IndicatorKind::Url).unwrap();
    assert_eq!(
        canonical,
        "https://User[.]:SeCreT@example.com:443/A/../B/%2e%2e/X?q=hxxp://x[.]y#MiXeD"
    );
    assert_eq!(
        refang(&defang(&canonical, IndicatorKind::Url), IndicatorKind::Url),
        canonical
    );
}
#[test]
fn url_is_not_split_into_nested_indicators() {
    let review = text(
        "https://192.0.2.1/a@example.com?next=https://other.example/\nEmail: User@example.com",
    );
    assert_eq!(values(&review, IndicatorKind::Url).len(), 1);
    assert_eq!(values(&review, IndicatorKind::Ipv4).len(), 0);
    assert_eq!(values(&review, IndicatorKind::Domain).len(), 0);
    assert_eq!(values(&review, IndicatorKind::Email), ["User@example.com"]);
}
#[test]
fn ipv6_mapped_ipv4_and_defanged_are_not_split() {
    let review = text("2001:0DB8::1 ::ffff:192.0.2.1 2001[:]db8[:][:]2.");
    assert_eq!(
        values(&review, IndicatorKind::Ipv6),
        ["2001:db8::1", "2001:db8::2", "::ffff:192.0.2.1"]
    );
    assert!(values(&review, IndicatorKind::Ipv4).is_empty());
}
#[test]
fn extraction_respects_boundaries() {
    let review = text("x192.0.2.1 192.0.2.1x 192.0.2.1.2 192.0.2.10. 999.0.0.1 01.2.3.4");
    assert_eq!(values(&review, IndicatorKind::Ipv4), ["192.0.2.10"]);
    assert_eq!(review.issues.len(), 2);
}
#[test]
fn hashes_validate_length_and_case() {
    let review = text(&format!(
        "{} {} {}",
        "A".repeat(32),
        "b".repeat(40),
        "c".repeat(33)
    ));
    assert_eq!(
        values(&review, IndicatorKind::Md5),
        ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
    );
    assert_eq!(
        values(&review, IndicatorKind::Sha1),
        ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
    );
    assert_eq!(review.issues.len(), 1);
}
#[test]
fn typed_csv_rejects_bad_hash_without_partial_extraction() {
    let input = SourceInput::new(
        "iocs.csv",
        format!(
            "type,value,note\nsha256,{}g,invalid\ndomain,EXAMPLE[.]COM,confirmed\n",
            "a".repeat(63)
        ),
        InputFormat::Csv,
    );
    let review = analyze(vec![input], &Profile::default(), "Test").unwrap();
    assert_eq!(review.indicators.len(), 1);
    assert_eq!(review.issues.len(), 1);
    assert!(review.issues[0].message.contains("Invalid sha256"));
    assert!(
        review.indicators[0].observations[0]
            .location
            .contains("row 3, column 2")
    );
}
#[test]
fn headerless_csv_and_json_pointer() {
    let csv = SourceInput::new(
        "iocs.csv",
        "example.com,192.0.2.1\nexample.net,192.0.2.2",
        InputFormat::Csv,
    );
    let json = SourceInput::new(
        "iocs.json",
        r#"{"a/b~": [{"type":"sha256","value":"bad"}, {"kind":"domain","value":"EXAMPLE.ORG"}]}"#,
        InputFormat::Json,
    );
    let review = analyze(vec![csv, json], &Profile::default(), "Test").unwrap();
    assert_eq!(review.indicators.len(), 5);
    assert_eq!(review.issues.len(), 1);
    assert_eq!(review.issues[0].location, "JSON /a~1b~0/0/value");
}
#[test]
fn warninglist_hostname_has_label_boundaries() {
    let list = parse_warning_list(
        r#"{"name":"Examples","type":"hostname","list":["example.com"],"version":1}"#,
    )
    .unwrap();
    let mut profile = Profile::default();
    profile.warning_lists.push(list);
    let review = analyze(
        vec![SourceInput::new(
            "text",
            "example.com a.example.com badexample.com example.com.evil",
            InputFormat::Text,
        )],
        &profile,
        "Test",
    )
    .unwrap();
    for i in &review.indicators {
        assert_eq!(
            i.findings.iter().any(|f| f.code == "warninglist_match"),
            matches!(i.value.as_str(), "example.com" | "a.example.com")
        );
    }
}
#[test]
fn warninglists_cidr_substring_and_string_work() {
    let mut profile = Profile::default();
    for json in [
        r#"{"name":"Private","type":"cidr","list":["10.0.0.0/8","2001:db8::/32"]}"#,
        r#"{"name":"Path","type":"substring","list":["/Admin"]}"#,
        r#"{"name":"Exact","type":"string","list":["example.com"]}"#,
    ] {
        profile
            .warning_lists
            .push(parse_warning_list(json).unwrap());
    }
    let review = analyze(
        vec![SourceInput::new(
            "test",
            "https://10.1.2.3/Admin https://10.2.3.4/admin 2001:db8::1 example.com example.net",
            InputFormat::Text,
        )],
        &profile,
        "Test",
    )
    .unwrap();
    let find = |v: &str| review.indicators.iter().find(|i| i.value == v).unwrap();
    assert_eq!(
        find("https://10.1.2.3/Admin")
            .findings
            .iter()
            .filter(|f| f.code == "warninglist_match")
            .count(),
        2
    );
    assert_eq!(
        find("https://10.2.3.4/admin")
            .findings
            .iter()
            .filter(|f| f.code == "warninglist_match")
            .count(),
        1
    );
    assert!(
        find("2001:db8::1")
            .findings
            .iter()
            .any(|f| f.list.as_deref() == Some("Private"))
    );
    assert!(
        find("example.com")
            .findings
            .iter()
            .any(|f| f.list.as_deref() == Some("Exact"))
    );
    assert!(
        !find("example.net")
            .findings
            .iter()
            .any(|f| f.list.as_deref() == Some("Exact"))
    );
}
#[test]
fn unsupported_and_malformed_warninglists_fail() {
    assert!(
        parse_warning_list(r#"{"name":"x","type":"regex","list":[".*"]}"#)
            .unwrap_err()
            .to_string()
            .contains("Unsupported")
    );
    assert!(parse_warning_list(r#"{"name":"x","type":"cidr","list":["10.0.0.0/99"]}"#).is_err());
    assert!(parse_warning_list(r#"{"name":"x"}"#).is_err());
}
#[test]
fn deterministic_fingerprints_ignore_review_identity() {
    let sources = vec![
        SourceInput::new("a", "EXAMPLE.com 192.0.2.1", InputFormat::Text),
        SourceInput::new("b", "example.com", InputFormat::Text),
    ];
    let a = analyze(sources.clone(), &Profile::default(), "a").unwrap();
    let b = analyze(sources, &Profile::default(), "b").unwrap();
    assert_ne!(a.id, b.id);
    for (x, y) in a.indicators.iter().zip(&b.indicators) {
        assert_eq!(x.id, y.id);
        assert_eq!(
            x.fingerprint(&a.profile_hash),
            y.fingerprint(&b.profile_hash)
        );
        assert_eq!(
            x.decision.context_fingerprint,
            x.fingerprint(&a.profile_hash)
        );
    }
}
#[test]
fn inputs_are_verified_before_analysis() {
    let mut source = SourceInput::new("a", "example.com", InputFormat::Text);
    source.sha256 = "wrong".into();
    assert!(analyze(vec![source], &Profile::default(), "x").is_err());
    let source = SourceInput::new("a", "example.com", InputFormat::Text);
    assert!(analyze(vec![source.clone(), source], &Profile::default(), "x").is_err());
    assert!(analyze(vec![], &Profile::default(), "x").is_err());
}
#[test]
fn defang_roundtrips_preserve_case_sensitive_components() {
    for (kind, value) in [
        (IndicatorKind::Domain, "example.com"),
        (IndicatorKind::Ipv4, "192.0.2.1"),
        (IndicatorKind::Ipv6, "2001:db8::1"),
        (IndicatorKind::Email, "A.B@example.com"),
        (IndicatorKind::Url, "https://example.com/PATH?q=x.y#Foo"),
    ] {
        assert_eq!(refang(&defang(value, kind), kind), value);
    }
}
#[test]
fn url_prose_trimming_is_visible_and_typed_url_is_exact() {
    let review = text("(https://example.com/Path). ");
    assert_eq!(
        values(&review, IndicatorKind::Url),
        ["https://example.com/Path"]
    );
    assert!(
        review.indicators[0]
            .findings
            .iter()
            .any(|f| f.code == "prose_punctuation")
    );
    assert_eq!(
        review.indicators[0].observations[0].raw,
        "https://example.com/Path)."
    );
    let source = SourceInput::new(
        "urls.json",
        r#"{"type":"url","value":"https://example.com/Path."}"#,
        InputFormat::Json,
    );
    assert_eq!(
        values(
            &analyze(vec![source], &Profile::default(), "Test").unwrap(),
            IndicatorKind::Url
        ),
        ["https://example.com/Path."]
    );
}
#[test]
fn unicode_domains_normalize_idna_without_changing_raw() {
    let review = text("BÜCHER.example");
    assert_eq!(
        values(&review, IndicatorKind::Domain),
        ["xn--bcher-kva.example"]
    );
    assert_eq!(review.indicators[0].observations[0].raw, "BÜCHER.example");
}
#[test]
fn profile_filters_extraction() {
    let profile = Profile {
        allowed_types: vec![IndicatorKind::Ipv4],
        ..Profile::default()
    };
    let review = analyze(
        vec![SourceInput::new(
            "test",
            "example.com 192.0.2.1",
            InputFormat::Text,
        )],
        &profile,
        "Test",
    )
    .unwrap();
    assert_eq!(review.indicators.len(), 1);
    assert_eq!(review.indicators[0].kind, IndicatorKind::Ipv4);
}

#[test]
fn typed_ip_handles_both_families_and_reports_invalid_values() {
    let source = SourceInput::new(
        "iocs.csv",
        "type,value\nip,192.0.2.1\nip,2001:db8::1\nip,invalid\n",
        InputFormat::Csv,
    );
    let review = analyze(vec![source], &Profile::default(), "Test").unwrap();
    assert_eq!(review.indicators.len(), 2);
    assert_eq!(review.issues.len(), 1);
    assert!(review.issues[0].message.starts_with("Invalid ipv4"));
}

#[test]
fn typed_json_arrays_validate_each_value_and_reject_numbers() {
    let source = SourceInput::new(
        "iocs.json",
        r#"{"ipv4":["192.0.2.1","999.1.2.3",1234],"type":"sha25","value":"nonsense"}"#,
        InputFormat::Json,
    );
    let review = analyze(vec![source], &Profile::default(), "Test").unwrap();
    assert_eq!(review.indicators.len(), 1);
    assert_eq!(review.issues.len(), 3);
    assert!(
        review
            .issues
            .iter()
            .any(|i| i.location == "JSON /ipv4/2" && i.message.contains("must contain a string"))
    );
}

#[test]
fn warninglist_hostname_accepts_single_label_suffixes() {
    let list = parse_warning_list(
        r#"{"name":"Local names","type":"hostname","list":["localhost","local"]}"#,
    )
    .unwrap();
    let mut profile = Profile::default();
    profile.warning_lists.push(list);
    let review = analyze(
        vec![SourceInput::new(
            "test",
            "http://localhost/debug host.local public.example",
            InputFormat::Text,
        )],
        &profile,
        "Test",
    )
    .unwrap();
    for i in &review.indicators {
        assert_eq!(
            i.findings.iter().any(|f| f.code == "warninglist_match"),
            i.value != "public.example"
        );
    }
}

#[test]
fn long_unicode_line_locations_remain_exact_across_all_regex_passes() {
    let hash = "a".repeat(32);
    let segment = format!(
        "λ🙂 https://example.com/A User@example.net 2001:db8::1 192.0.2.1 sample.example {hash} "
    );
    let repeats = 2_048;
    let input = segment.repeat(repeats);
    let review = text(&input);
    assert!(review.issues.is_empty());
    assert_eq!(review.indicators.len(), 6);
    let segment_characters = segment.chars().count();
    for indicator in &review.indicators {
        assert_eq!(indicator.observations.len(), repeats);
        let byte_offset = segment.find(&indicator.value).unwrap();
        let offset = segment[..byte_offset].chars().count();
        for index in [0, repeats / 2, repeats - 1] {
            assert_eq!(
                indicator.observations[index].location,
                format!(
                    "line 1, character {}",
                    index * segment_characters + offset + 1
                )
            );
        }
    }
}

#[test]
fn oversized_urls_are_diagnosed_without_truncating_the_saved_source() {
    let oversized = format!("https://example.com/{}", "a".repeat(MAX_CANDIDATE_BYTES));
    let source_text = format!("{oversized} valid.example");
    let source_json = serde_json::json!({"type":"url","value":oversized}).to_string();
    let review = analyze(
        vec![
            SourceInput::new("text", source_text.clone(), InputFormat::Text),
            SourceInput::new("json", source_json.clone(), InputFormat::Json),
        ],
        &Profile::default(),
        "Test",
    )
    .unwrap();
    assert_eq!(values(&review, IndicatorKind::Domain), ["valid.example"]);
    assert!(values(&review, IndicatorKind::Url).is_empty());
    assert_eq!(review.issues.len(), 2);
    assert!(
        review
            .issues
            .iter()
            .all(|i| i.message.contains("8,192-byte limit"))
    );
    assert_eq!(review.sources[0].content, source_text);
    assert_eq!(review.sources[1].content, source_json);
}

#[test]
fn prose_trimming_preserves_balanced_delimiters_after_many_unmatched_closers() {
    let expected = "https://[2001:db8::1]/a(b)";
    let original = format!("{expected}{}]}}.,;", ")".repeat(2_048));
    assert_eq!(trim_url_prose(&original), expected);
}

#[test]
fn mapped_imports_require_explicit_fields_and_never_scan_comments() {
    let source = SourceInput::new(
        "feed",
        "kind,observable,note\ndomain,alpha.example,beta.example\nunknown,gamma.example,delta.example\n",
        InputFormat::Csv,
    );
    let mappings = BTreeMap::from([(
        source.id.clone(),
        FieldMapping {
            value_field: "observable".into(),
            type_field: Some("kind".into()),
            fixed_kind: None,
        },
    )]);
    let review = analyze_mapped(
        vec![source.clone()],
        &Profile::default(),
        "Mapped",
        &mappings,
    )
    .unwrap();
    assert_eq!(values(&review, IndicatorKind::Domain), ["alpha.example"]);
    assert_eq!(review.issues.len(), 1);
    assert!(
        analyze_mapped(
            vec![source],
            &Profile::default(),
            "Mapped",
            &BTreeMap::new()
        )
        .is_err()
    );
}

#[test]
fn mapped_context_hash_covers_full_record_and_legacy_observations_load() {
    let comment = "long context ".repeat(100);
    let content = serde_json::json!([{"value":"alpha.example","note":comment}]);
    let source = SourceInput::new("feed", content.to_string(), InputFormat::Json);
    let mappings = BTreeMap::from([(
        source.id.clone(),
        FieldMapping {
            value_field: "value".into(),
            type_field: None,
            fixed_kind: Some(IndicatorKind::Domain),
        },
    )]);
    let review = analyze_mapped(vec![source], &Profile::default(), "Mapped", &mappings).unwrap();
    let observation = &review.indicators[0].observations[0];
    assert_eq!(
        observation.decision_evidence_sha256,
        digest(content[0].to_string())
    );
    assert_ne!(
        observation.decision_evidence_sha256,
        digest(&observation.context)
    );
    let mut legacy = serde_json::to_value(observation).unwrap();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("decision_evidence_sha256");
    assert!(
        serde_json::from_value::<Observation>(legacy)
            .unwrap()
            .decision_evidence_sha256
            .is_empty()
    );
}

#[test]
fn mapped_json_duplicate_fields_and_excessive_nesting_are_rejected() {
    assert!(
        parse_mapped_json(
            r#"[{"type":"domain","value":"first.example","value":"second.example"}]"#
        )
        .is_err()
    );
    assert!(
        parse_mapped_json(
            r#"[{"value":"alpha.example","context":{"confidence":1,"confidence":2}}]"#
        )
        .is_err()
    );
    let nested = format!(
        "{}0{}",
        "[".repeat(MAX_JSON_DEPTH + 2),
        "]".repeat(MAX_JSON_DEPTH + 2)
    );
    assert!(parse_mapped_json(&nested).is_err());
}

#[test]
fn long_text_context_contains_the_actual_late_observation() {
    let line = format!("{} marker observed.example.net tail {}", "λ".repeat(900), "x".repeat(900));
    let review = text(&line);
    let observation = &review.indicators[0].observations[0];
    assert_eq!(observation.raw, "observed.example.net");
    assert!(observation.context.contains("marker observed.example.net tail"));
    assert!(observation.context.chars().count() <= MAX_CONTEXT_CHARS);
    assert_eq!(observation.decision_evidence_sha256, digest(&line));
    assert_eq!(review.sources[0].content, line);
}
