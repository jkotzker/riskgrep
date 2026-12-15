use riskgrep_core::meta::{MetaError, PostSpec, RuleMeta};

fn parse(meta: &str) -> Result<RuleMeta, MetaError> {
    let src = format!("rule r1 {{ meta:\n{meta}\n strings: $a = \"abc\" condition: $a }}");
    let rules = yara_x::compile(src.as_str()).unwrap();
    let rule = rules.iter().next().unwrap();
    RuleMeta::from_yara(&rule)
}

#[test]
fn meta_parses_all_keys() {
    let m = parse(
        r#"category = "secrets"
weight = 42
tiers = "1:10,3:30"
family = "aws"
family_cap = 80
post = "span, entropy, stopwords, allow_regex, npy_header, npz_members, safetensors_header"
span_regex = "k=(.+)"
secret_group = 1
min_entropy = 3.5
stopwords = "common"
allow_regex = "^x"
min_dim = 128
name_regex = "weight$""#,
    )
    .unwrap();
    assert_eq!(m.category.0, "secrets");
    assert_eq!(m.weight, 42.0);
    assert!(m.tiers.is_some());
    assert_eq!(m.family.as_deref(), Some("aws"));
    assert_eq!(m.family_cap, Some(80.0));
    assert_eq!(
        m.post,
        vec![
            PostSpec::Span {
                regex: "k=(.+)".into(),
                group: 1
            },
            PostSpec::Entropy { min: 3.5 },
            PostSpec::Stopwords {
                list: "common".into(),
                hex_min_len: None
            },
            PostSpec::AllowRegex { regex: "^x".into() },
            PostSpec::NpyHeader {
                min_dim: 128,
                embedding_dims: None
            },
            PostSpec::NpzMembers {
                min_dim: 128,
                embedding_dims: None,
                exclude_name_regex: None,
                min_bank: None,
                min_bank_share: None,
            },
            PostSpec::SafetensorsHeader {
                min_dim: 128,
                name_regex: Some("weight$".into()),
                embedding_dims: None,
                exclude_name_regex: None,
                min_bank: None,
                min_bank_share: None,
            },
        ]
    );
}

#[test]
fn meta_embedding_keys() {
    let m = parse(
        r#"category = "biometric"
weight = 70
post = "npy_header, npz_members, safetensors_header, float_array"
min_dim = 64
embedding_dims = "128, 192,256"
exclude_name_regex = "bias$"
min_bank = 3
min_bank_share = 50"#,
    )
    .unwrap();
    let dims = Some(vec![128, 192, 256]);
    assert_eq!(
        m.post,
        vec![
            PostSpec::NpyHeader {
                min_dim: 64,
                embedding_dims: dims.clone()
            },
            PostSpec::NpzMembers {
                min_dim: 64,
                embedding_dims: dims.clone(),
                exclude_name_regex: Some("bias$".into()),
                min_bank: Some(3),
                min_bank_share: Some(50),
            },
            PostSpec::SafetensorsHeader {
                min_dim: 64,
                name_regex: None,
                embedding_dims: dims,
                exclude_name_regex: Some("bias$".into()),
                min_bank: Some(3),
                min_bank_share: Some(50),
            },
            PostSpec::FloatArray {
                embedding_dims: vec![128, 192, 256]
            },
        ]
    );
    for bad in ["\"128,x\"", "\"\"", "\" , \"", "5"] {
        let e = parse(&format!(
            "category = \"b\"\nweight = 1\npost = \"npy_header\"\nmin_dim = 1\nembedding_dims = {bad}"
        ))
        .unwrap_err();
        assert!(e.0.contains("embedding_dims"), "{bad}: {e}");
    }
    let e = parse("category = \"b\"\nweight = 1\npost = \"float_array\"").unwrap_err();
    assert!(e.0.contains("embedding_dims"), "{e}");
}

#[test]
fn meta_rejects_bad_bank_keys() {
    let base = "category = \"b\"\nweight = 1\npost = \"safetensors_header\"\nmin_dim = 1";
    for (keys, needle) in [
        ("min_bank = 0", "min_bank"),
        ("min_bank = 1", "min_bank"),
        ("min_bank = 3\nmin_bank_share = 0", "min_bank_share"),
        ("min_bank = 3\nmin_bank_share = 100", "min_bank_share"),
        ("min_bank_share = 50", "min_bank_share"),
    ] {
        let e = parse(&format!("{base}\n{keys}")).unwrap_err();
        assert!(e.0.contains(needle), "{keys}: {e}");
    }
    let m = parse(&format!("{base}\nmin_bank = 2\nmin_bank_share = 99")).unwrap();
    assert!(matches!(
        m.post[0],
        PostSpec::SafetensorsHeader {
            min_bank: Some(2),
            min_bank_share: Some(99),
            ..
        }
    ));
}

#[test]
fn meta_float_weight_and_defaults() {
    let m =
        parse("category = \"pii\"\nweight = -12.5\npost = \"span\"\nspan_regex = \"a\"").unwrap();
    assert_eq!(m.weight, -12.5);
    assert_eq!(
        m.post,
        vec![PostSpec::Span {
            regex: "a".into(),
            group: 0
        }]
    );
    assert!(m.tiers.is_none() && m.family.is_none() && m.family_cap.is_none());
}

#[test]
fn meta_rejects_missing_category() {
    let e = parse("weight = 5").unwrap_err();
    assert!(
        e.to_string().contains("r1") && e.to_string().contains("category"),
        "{e}"
    );
}

#[test]
fn meta_rejects_weight_101() {
    let e = parse("category = \"x\"\nweight = 101").unwrap_err();
    assert!(e.to_string().contains("weight"), "{e}");
}

#[test]
fn meta_rejects_unknown_post() {
    let e = parse("category = \"x\"\nweight = 1\npost = \"bogus\"").unwrap_err();
    assert!(e.to_string().contains("bogus"), "{e}");
}

#[test]
fn meta_rejects_missing_processor_argument() {
    let e = parse("category = \"x\"\nweight = 1\npost = \"entropy\"").unwrap_err();
    assert!(
        e.to_string().contains("min_entropy") && e.to_string().contains("r1"),
        "{e}"
    );
}

#[test]
fn meta_rejects_bad_family_cap_and_tiers() {
    assert!(parse("category = \"x\"\nweight = 1\nfamily_cap = 101").is_err());
    assert!(parse("category = \"x\"\nweight = 1\ntiers = \"nope\"").is_err());
}

#[test]
fn meta_string_with_escapes_is_accepted() {
    // YARA-X stores a string literal containing escapes as bytes.
    let m = parse(
        r#"category = "secret"
weight = 50
post = "span,allow_regex"
span_regex = "\\bk=\"(\\w+)\""
allow_regex = "^\\d+$""#,
    )
    .unwrap();
    assert_eq!(
        m.post,
        vec![
            PostSpec::Span {
                regex: r#"\bk="(\w+)""#.into(),
                group: 0
            },
            PostSpec::AllowRegex {
                regex: r"^\d+$".into()
            },
        ]
    );
}

#[test]
fn meta_rejects_non_utf8_string() {
    let e = parse("category = \"secret\"\nweight = 50\nfamily = \"\\xff\"").unwrap_err();
    assert!(e.0.contains("`family` must be a string"), "{e}");
}

#[test]
fn stopwords_hex_min_len_is_an_optional_number_that_needs_stopwords() {
    let with = |post: &str, extra: &str| {
        parse(&format!(
            "category = \"secrets\"\nweight = 1\npost = \"{post}\"\nstopwords = \"common\"\nmin_entropy = 3.0\n{extra}"
        ))
    };
    let min_len = |m: RuleMeta| match &m.post[..] {
        [PostSpec::Stopwords { hex_min_len, .. }] => *hex_min_len,
        other => panic!("unexpected post {other:?}"),
    };
    assert_eq!(
        min_len(with("stopwords", "stopwords_hex_min_len = 8").unwrap()),
        Some(8)
    );
    assert_eq!(min_len(with("stopwords", "").unwrap()), None);
    assert!(with("stopwords", "stopwords_hex_min_len = \"yes\"").is_err());
    let e = with("entropy", "stopwords_hex_min_len = 8").unwrap_err();
    assert!(e.to_string().contains("stopwords_hex_min_len"), "{e}");
}

/// The hook parses the metadata beside the compiled rules on every cached
/// call, so `unmaskable` is written only where it is set. Metadata written
/// without it, as by earlier builds, reads as false.
#[test]
fn unmaskable_is_stored_only_when_set() {
    let without = r#"{"category":"secret","weight":50.0,"tiers":null,"family":null,"family_cap":null,"post":[],"line_complete":false,"path_allowlist":false,"low_entropy":false}"#;
    let mut meta: RuleMeta = serde_json::from_str(without).unwrap();
    assert!(!meta.unmaskable);
    assert_eq!(serde_json::to_string(&meta).unwrap(), without);
    meta.unmaskable = true;
    let with = serde_json::to_string(&meta).unwrap();
    assert!(with.contains(r#""unmaskable":true"#), "{with}");
    assert!(serde_json::from_str::<RuleMeta>(&with).unwrap().unmaskable);
}
