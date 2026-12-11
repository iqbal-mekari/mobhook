mod common;
use mobhook::core::config::{HookConfig, HookEntry, HookMode, MobhookConfig};
use mobhook::core::validate::SUPPORTED_HOOK_TYPES;

#[test]
fn test_parse_minimal_config() {
    let yaml = "mode: blocking\n";
    let config = MobhookConfig::parse(yaml).unwrap();
    assert_eq!(config.mode, HookMode::Blocking);
    assert!(config.hooks.is_empty());
    assert!(config.remote.is_none());
}

#[test]
fn test_parse_warning_mode() {
    let yaml = "mode: warning\n";
    let config = MobhookConfig::parse(yaml).unwrap();
    assert_eq!(config.mode, HookMode::Warning);
}

#[test]
fn test_parse_remote_config() {
    let yaml = r#"
mode: blocking
remote:
  url: "https://github.com/org/rules.git"
  ref: develop
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let remote = config.remote.unwrap();
    assert_eq!(remote.url, "https://github.com/org/rules.git");
    assert_eq!(remote.ref_, "develop");
}

#[test]
fn test_parse_remote_default_ref() {
    let yaml = r#"
mode: blocking
remote:
  url: "https://github.com/org/rules.git"
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let remote = config.remote.unwrap();
    assert_eq!(remote.ref_, "main");
}

#[test]
fn test_parse_hooks_with_short_form() {
    let yaml = r#"
mode: warning
hooks:
  pre-push:
    order:
      - security
      - flutter-test
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let hook = config.hooks.get("pre-push").unwrap();
    assert_eq!(hook.order.len(), 2);
    assert_eq!(hook.order[0].name, "security");
    assert_eq!(hook.order[0].mode, None);
    assert_eq!(hook.order[1].name, "flutter-test");
}

#[test]
fn test_parse_hooks_with_long_form() {
    let yaml = r#"
mode: warning
hooks:
  pre-push:
    order:
      - name: security
        mode: blocking
      - flutter-test
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let hook = config.hooks.get("pre-push").unwrap();
    assert_eq!(hook.order[0].name, "security");
    assert_eq!(hook.order[0].mode, Some(HookMode::Blocking));
    assert_eq!(hook.order[1].name, "flutter-test");
    assert_eq!(hook.order[1].mode, None);
}

#[test]
fn test_parse_empty_order() {
    let yaml = r#"
mode: blocking
hooks:
  pre-commit:
    order: []
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let hook = config.hooks.get("pre-commit").unwrap();
    assert!(hook.order.is_empty());
}

#[test]
fn test_installed_presets() {
    let yaml = r#"
mode: warning
hooks:
  pre-push:
    order:
      - security
      - flutter-test
  pre-commit:
    order:
      - security
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let installed = config.installed_presets();
    assert!(installed.contains("security"));
    assert!(installed.contains("flutter-test"));
    assert_eq!(installed.len(), 2);
}

#[test]
fn test_invalid_yaml_returns_error() {
    let yaml = "this: {is: invalid: yaml: [[[";
    let result = MobhookConfig::parse(yaml);
    assert!(result.is_err());
}

#[test]
fn test_default_yaml_is_valid() {
    let default = MobhookConfig::default_yaml();
    let result = MobhookConfig::parse(&default);
    assert!(
        result.is_ok(),
        "Default template failed to parse: {:?}",
        result.err()
    );
}

fn hooks_yaml(hook_type: &str, step: &str) -> String {
    format!("mode: blocking\nhooks:\n  {hook_type}:\n    order:\n      - {step}\n")
}

#[test]
fn test_rejects_path_like_hook_types() {
    for key in [
        "/tmp/evil",
        "'../x'",
        "'../../.bashrc'",
        "'a/b'",
        "'..'",
        "'pre-commit/../../x'",
        "'a\\b'",
    ] {
        let err = MobhookConfig::parse(&hooks_yaml(key, "security")).unwrap_err();
        assert!(
            format!("{err:#}").contains("Unsupported hook type"),
            "{key}: {err:#}"
        );
    }
}

#[test]
fn test_rejects_unknown_hook_types() {
    for key in ["post-receive", "Pre-Commit", "precommit", "''"] {
        assert!(
            MobhookConfig::parse(&hooks_yaml(key, "security")).is_err(),
            "{key}"
        );
    }
}

#[test]
fn test_accepts_all_supported_hook_types() {
    for hook_type in SUPPORTED_HOOK_TYPES {
        let config = MobhookConfig::parse(&hooks_yaml(hook_type, "security")).unwrap();
        assert!(config.hooks.contains_key(*hook_type));
    }
}

#[test]
fn test_rejects_invalid_step_names() {
    for name in [
        "''",
        "Security",
        "'x$(touch pwned)'",
        "'x`touch pwned`'",
        "\"a'b\"",
        "'a\"b'",
        "'has space'",
        "\"line\\nbreak\"",
        "'../x'",
        "'-lead'",
    ] {
        let short = MobhookConfig::parse(&hooks_yaml("pre-push", name));
        assert!(short.is_err(), "short form accepted {name}");
        let long = MobhookConfig::parse(&hooks_yaml(
            "pre-push",
            &format!("name: {name}\n        mode: warning"),
        ));
        let err = long.expect_err(name);
        assert!(format!("{err:#}").contains("Invalid step name"), "{err:#}");
    }
}

#[test]
fn test_rejects_invalid_entry_mode() {
    let yaml = r#"
mode: warning
hooks:
  pre-push:
    order:
      - name: security
        mode: blokcing
"#;
    let err = MobhookConfig::parse(yaml).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("Invalid mode"), "{msg}");
    assert!(msg.contains("blokcing"), "{msg}");
}

#[test]
fn test_entry_mode_aliases_still_accepted() {
    let yaml = r#"
mode: blocking
hooks:
  pre-push:
    order:
      - name: security
        mode: warn
      - name: flutter-test
        mode: BLOCK
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let order = &config.hooks["pre-push"].order;
    assert_eq!(order[0].mode, Some(HookMode::Warning));
    assert_eq!(order[1].mode, Some(HookMode::Blocking));
}

fn remote_yaml(url: &str) -> String {
    format!("mode: blocking\nremote:\n  url: \"{url}\"\n")
}

#[test]
fn test_rejects_insecure_remote_urls() {
    for url in [
        "http://github.com/org/rules.git",
        "git://github.com/org/rules.git",
        "file:///etc",
        "/home/user/rules",
        "ftp://example.com/rules.tar.gz",
    ] {
        let err = MobhookConfig::parse(&remote_yaml(url)).unwrap_err();
        assert!(format!("{err:#}").contains("remote.url"), "{url}: {err:#}");
    }
}

#[test]
fn test_rejects_remote_url_with_credentials_without_echoing_them() {
    let err = MobhookConfig::parse(&remote_yaml(
        "https://ghp_du****my@github.com/org/rules.git",
    ))
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("embeds credentials"), "{msg}");
    assert!(!msg.contains("ghp_du"), "{msg}");
}

#[test]
fn test_accepts_https_and_ssh_remote_urls() {
    for url in [
        "https://github.com/org/rules.git",
        "ssh://git@github.com/org/rules.git",
        "git@github.com:org/rules.git",
    ] {
        let config = MobhookConfig::parse(&remote_yaml(url)).unwrap();
        assert_eq!(config.remote.unwrap().url, url);
    }
}

#[test]
fn test_validate_catches_config_built_in_code() {
    let mut config = MobhookConfig::parse("mode: blocking\n").unwrap();
    config.hooks.insert(
        "../escape".to_string(),
        HookConfig {
            order: vec![HookEntry {
                name: "security".to_string(),
                mode: None,
            }],
        },
    );
    assert!(config.validate().is_err());

    let mut config = MobhookConfig::parse("mode: blocking\n").unwrap();
    config.hooks.insert(
        "pre-push".to_string(),
        HookConfig {
            order: vec![HookEntry {
                name: "$(id)".to_string(),
                mode: None,
            }],
        },
    );
    assert!(config.validate().is_err());
}

// --- Security regression tests (F5, F6, F10, F11, F12) ---

fn remote_yaml_full(url: &str, extra: &str) -> String {
    format!("mode: blocking\nremote:\n  url: \"{url}\"\n{extra}")
}

/// Obviously fake token-shaped strings, built at runtime so no literal
/// secret-like value lives in the source.
fn fake_token(prefix: &str) -> String {
    format!("{prefix}{}", "0".repeat(36))
}

#[test]
fn test_f10_rejects_query_and_fragment_in_remote_url() {
    let query = format!(
        "https://example.com/org/rules.git?access_token={}",
        "0".repeat(20)
    );
    for url in [
        query.as_str(),
        "https://example.com/org/rules.git?ref=main",
        "https://example.com/org/rules.git#frag",
        "ssh://git@example.com/org/rules.git?x=1",
        "git@example.com:org/rules.git?x=1",
        "git@example.com:org/rules.git#x",
    ] {
        let err = MobhookConfig::parse(&remote_yaml(url)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("remote.url"), "{url}: {msg}");
        assert!(!msg.contains(&"0".repeat(20)), "token echoed: {msg}");
    }
}

#[test]
fn test_f10_rejects_token_like_ssh_usernames() {
    let mut users = vec![
        fake_token("ghp_"),
        fake_token("gho_"),
        fake_token("ghs_"),
        fake_token("ghu_"),
        fake_token("github_pat_"),
        fake_token("glpat-"),
        fake_token("ATBB"),
        // Short but carrying a known token prefix.
        "ghp_x".to_string(),
        "glpat-x".to_string(),
        // Long high-entropy string without a known prefix.
        "q8z3k1m9x7v2c5b4n6".to_string(),
        "Admin".to_string(),
    ];
    users.push("a".repeat(40));
    for user in users {
        for url in [
            format!("{user}@github.com:org/rules.git"),
            format!("ssh://{user}@github.com/org/rules.git"),
        ] {
            let err = MobhookConfig::parse(&remote_yaml(&url)).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("remote.url"), "{url}: {msg}");
            if user.len() > 8 {
                assert!(!msg.contains(&user), "user name echoed: {msg}");
            }
        }
    }
}

#[test]
fn test_f10_accepts_conventional_ssh_users() {
    for url in [
        "git@github.com:org/rules.git",
        "ssh://git@github.com/org/rules.git",
        "deploy@git.example.com:org/rules.git",
        "ci-bot@git.example.com:org/rules.git",
        "ssh://gitlab-runner@git.example.com:2222/org/rules.git",
        "https://github.com/org/rules.git",
    ] {
        assert!(MobhookConfig::parse(&remote_yaml(url)).is_ok(), "{url}");
    }
}

#[test]
fn test_f11_rejects_unsafe_remote_refs() {
    for r in [
        "main:refs/heads/x",
        "refs/heads/*",
        "HEAD^",
        "HEAD~1",
        "main@{1}",
        "@",
        "a..b",
        "-x",
        "--upload-pack=x",
        "a b",
        "a\\tb",
        "a\\u0001b",
        "''",
        "refs/heads/",
        "/main",
        ".hidden",
        "a/.hidden",
        "x.lock",
        "a//b",
        "a\\\\b",
        "a?b",
        "a[b",
        "main.",
    ] {
        let yaml = remote_yaml_full(
            "https://github.com/org/rules.git",
            &format!("  ref: \"{r}\"\n").replace("\"''\"", "''"),
        );
        let err = MobhookConfig::parse(&yaml);
        assert!(err.is_err(), "accepted ref {r:?}");
        assert!(
            format!("{:#}", err.unwrap_err()).contains("remote.ref"),
            "{r:?}"
        );
    }
}

#[test]
fn test_f11_accepts_safe_refs_and_full_shas() {
    let sha1 = "0123456789abcdef0123456789abcdef01234567".to_string();
    let sha256 = "a".repeat(64);
    for r in [
        "main",
        "v1.2.3",
        "release/1.0",
        "feature/x-y_z",
        "refs/tags/v1",
        sha1.as_str(),
        sha256.as_str(),
    ] {
        let yaml = remote_yaml_full(
            "https://github.com/org/rules.git",
            &format!("  ref: \"{r}\"\n"),
        );
        let config = MobhookConfig::parse(&yaml).unwrap();
        assert_eq!(config.remote.unwrap().ref_, r);
    }
}

#[test]
fn test_f12_archive_remote_requires_valid_sha256() {
    let url = "https://example.com/rules.tar.gz";
    let err = MobhookConfig::parse(&remote_yaml(url)).unwrap_err();
    assert!(format!("{err:#}").contains("remote.sha256"), "{err:#}");

    for bad in ["abc", &"g".repeat(64), &"a".repeat(63)] {
        let yaml = remote_yaml_full(url, &format!("  sha256: \"{bad}\"\n"));
        let err = MobhookConfig::parse(&yaml).unwrap_err();
        assert!(format!("{err:#}").contains("remote.sha256"), "{err:#}");
    }

    let good = "b".repeat(64);
    let yaml = remote_yaml_full(url, &format!("  sha256: \"{good}\"\n"));
    let config = MobhookConfig::parse(&yaml).unwrap();
    assert_eq!(
        config.remote.unwrap().sha256.as_deref(),
        Some(good.as_str())
    );

    let yaml = remote_yaml_full(
        "https://example.com/rules.tgz",
        &format!("  sha256: \"{good}\"\n"),
    );
    assert!(MobhookConfig::parse(&yaml).is_ok());
}

#[test]
fn test_f12_zip_archive_remote_is_rejected() {
    let good = "b".repeat(64);
    let yaml = remote_yaml_full(
        "https://example.com/rules.zip",
        &format!("  sha256: \"{good}\"\n"),
    );
    let err = MobhookConfig::parse(&yaml).unwrap_err();
    assert!(format!("{err:#}").contains(".zip"), "{err:#}");
}

#[test]
fn test_f6_default_template_mode_is_blocking() {
    let config = MobhookConfig::parse(&MobhookConfig::default_yaml()).unwrap();
    assert_eq!(config.mode, HookMode::Blocking);
    assert!(MobhookConfig::default_yaml().contains("\nmode: blocking\n"));
}

#[test]
fn test_f5_rejects_step_names_equal_to_hook_types() {
    for name in ["pre-commit", "pre-push", "commit-msg", "post-checkout"] {
        let err = MobhookConfig::parse(&hooks_yaml("pre-push", name)).unwrap_err();
        assert!(format!("{err:#}").contains("hook type"), "{name}: {err:#}");
    }
}
