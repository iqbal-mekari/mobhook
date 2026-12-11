mod common;
use mobhook::core::config::{HookConfig, HookEntry, HookMode, MobhookConfig};
use mobhook::core::hook_manager::HookManager;
use mobhook::presets;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

#[test]
fn test_generate_hook_script_single_step() {
    let yaml = r#"
mode: blocking
hooks:
  pre-push:
    order:
      - security
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());

    let script = mgr.generate_hook_script("pre-push", &config.hooks["pre-push"].order, config.mode);

    assert!(script.contains("#!/bin/bash"));
    assert!(script.contains("[1/1] pre-push"));
    assert!(script.contains("security/script.sh"));
    assert!(script.contains("exit $EXIT_CODE"));
}

#[test]
fn test_generate_hook_script_multiple_steps() {
    let yaml = r#"
mode: blocking
hooks:
  pre-push:
    order:
      - flutter-test
      - security
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());

    let script = mgr.generate_hook_script("pre-push", &config.hooks["pre-push"].order, config.mode);

    assert!(script.contains("[1/2] pre-push"));
    assert!(script.contains("[2/2] pre-push"));
    assert!(script.contains("flutter-test/script.sh"));
    assert!(script.contains("security/script.sh"));
}

#[test]
fn test_generate_hook_script_warning_mode() {
    let yaml = r#"
mode: warning
hooks:
  pre-push:
    order:
      - security
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());

    let script = mgr.generate_hook_script("pre-push", &config.hooks["pre-push"].order, config.mode);

    assert!(script.contains("WARN_COUNT"));
    assert!(script.contains("warning mode"));
}

#[test]
fn test_generate_hook_script_per_entry_override() {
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
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());

    let script = mgr.generate_hook_script("pre-push", &config.hooks["pre-push"].order, config.mode);

    // security is blocking -- should have exit
    assert!(script.contains("exit $EXIT_CODE"));
    // flutter-test inherits warning -- should have WARN_COUNT
    assert!(script.contains("WARN_COUNT"));
}

#[test]
fn test_b1_setup_uses_default_git_hooks_dir() {
    let (_dir, root) = common::create_temp_git_repo();
    let mgr = HookManager::new(&root);
    mgr.setup().unwrap();
    // B1: git runs hooks from <git-common-dir>/hooks (survives moving the
    // checkout), never from the tracked .mobhook/ directory.
    let expected = root.join(".git/hooks").canonicalize().unwrap();
    assert_eq!(mgr.effective_hooks_dir().unwrap(), expected);
}

#[test]
fn test_setup_adds_gitignore_entry() {
    let (_dir, root) = common::create_temp_git_repo();
    fs::write(root.join(".gitignore"), "node_modules/\n").unwrap();

    let mgr = HookManager::new(&root);
    mgr.setup().unwrap();

    let gitignore = fs::read_to_string(root.join(".gitignore")).unwrap();
    assert!(gitignore.contains(".hook-reports/"));
}

#[test]
fn test_uninstall_removes_mobhook_dir() {
    let (_dir, root) = common::create_temp_git_repo();
    let mobhook_dir = root.join(".mobhook");
    fs::create_dir_all(&mobhook_dir).unwrap();
    fs::write(mobhook_dir.join("pre-push"), "#!/bin/bash\n").unwrap();

    let mgr = HookManager::new(&root);
    mgr.uninstall().unwrap();

    assert!(!mobhook_dir.exists());
}

fn entry(name: &str, mode: Option<HookMode>) -> HookEntry {
    HookEntry {
        name: name.to_string(),
        mode,
    }
}

/// Git repo in a subdirectory, so a path escape would still land in the tempdir.
fn nested_repo() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    Command::new("git")
        .arg("init")
        .current_dir(&root)
        .output()
        .unwrap();
    (dir, root)
}

fn write_script(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/bash\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Write `script` as `.mobhook/<hook_type>` in `dir` and run it with bash from `dir`.
fn run_hook(dir: &Path, hook_type: &str, script: &str, mobhook_env: Option<&str>) -> Output {
    let hooks = dir.join(".mobhook");
    fs::create_dir_all(&hooks).unwrap();
    let hook = hooks.join(hook_type);
    fs::write(&hook, script).unwrap();
    let mut cmd = Command::new("bash");
    cmd.arg(&hook).arg("arg-from-git").current_dir(dir);
    cmd.env_remove("MOBHOOK");
    if let Some(v) = mobhook_env {
        cmd.env("MOBHOOK", v);
    }
    cmd.output().unwrap()
}

#[test]
fn test_generated_script_does_not_evaluate_malicious_names() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    // Built in code to bypass parse-time validation: quoting alone must hold.
    let steps = vec![
        entry("$(touch pwned1)", None),
        entry("`touch pwned2`", None),
        entry("'; touch pwned3; '", None),
        entry("\"; touch pwned4; \"", None),
        entry("x\ntouch pwned5", None),
        entry("${IFS}touch${IFS}pwned6", None),
    ];
    let script = mgr.generate_hook_script("pre-push", &steps, HookMode::Warning);

    let syntax = Command::new("bash")
        .arg("-n")
        .arg("-c")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        syntax.status.success(),
        "{}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    let out = run_hook(dir.path(), "pre-push", &script, None);
    // The (nonexistent) step scripts exit 127, which blocks even in warning mode.
    assert_eq!(
        out.status.code(),
        Some(127),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for i in 1..=6 {
        assert!(
            !dir.path().join(format!("pwned{i}")).exists(),
            "payload {i} executed"
        );
        assert!(!dir
            .path()
            .join(".mobhook")
            .join(format!("pwned{i}"))
            .exists());
    }
}

#[test]
fn test_generated_script_runs_legitimate_steps() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    write_script(
        &dir.path().join(".mobhook/lint-check/script.sh"),
        "echo \"$1\" > ran-lint-check",
    );
    let steps = vec![entry("lint-check", None)];
    let script = mgr.generate_hook_script("pre-commit", &steps, HookMode::Blocking);

    let out = run_hook(dir.path(), "pre-commit", &script, None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ran = fs::read_to_string(dir.path().join("ran-lint-check")).unwrap();
    assert_eq!(ran.trim(), "arg-from-git");
    assert!(String::from_utf8_lossy(&out.stderr).contains("[1/1] pre-commit -> lint-check"));
}

#[test]
fn test_generated_script_blocking_failure_aborts() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    write_script(&dir.path().join(".mobhook/failing/script.sh"), "exit 3");
    let script =
        mgr.generate_hook_script("pre-push", &[entry("failing", None)], HookMode::Blocking);

    let out = run_hook(dir.path(), "pre-push", &script, None);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn test_generated_script_honors_mobhook_kill_switch() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    write_script(
        &dir.path().join(".mobhook/failing/script.sh"),
        "touch ran-failing; exit 1",
    );
    let script =
        mgr.generate_hook_script("pre-push", &[entry("failing", None)], HookMode::Blocking);

    let out = run_hook(dir.path(), "pre-push", &script, Some("0"));
    assert!(out.status.success());
    assert!(!dir.path().join("ran-failing").exists());
    // F8: skipping is announced with exactly one stderr line, nothing on stdout.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("MOBHOOK=0"), "{stderr}");
    assert!(out.stdout.is_empty());

    // Any other value keeps hooks active.
    let out = run_hook(dir.path(), "pre-push", &script, Some("1"));
    assert!(!out.status.success());
    assert!(dir.path().join("ran-failing").exists());
}

#[test]
fn test_run_rejects_path_escaping_hook_types() {
    let (dir, root) = nested_repo();
    let absolute = dir.path().join("abs-target");
    for key in [
        "../escaped".to_string(),
        absolute.to_string_lossy().to_string(),
    ] {
        let mut config = MobhookConfig::parse("mode: blocking\n").unwrap();
        config.hooks.insert(
            key.clone(),
            HookConfig {
                order: vec![entry("security", None)],
            },
        );
        let mgr = HookManager::new(&root);
        assert!(
            mgr.run(&config, &presets::builtin_presets()).is_err(),
            "{key}"
        );
    }
    assert!(!dir.path().join("escaped").exists());
    assert!(!absolute.exists());
}

#[test]
fn test_run_rejects_invalid_names_before_touching_hooks_dir() {
    let (_dir, root) = nested_repo();
    let existing = root.join(".mobhook/pre-push");
    fs::create_dir_all(existing.parent().unwrap()).unwrap();
    fs::write(&existing, "keep me").unwrap();

    let mut config = MobhookConfig::parse("mode: blocking\n").unwrap();
    config.hooks.insert(
        "pre-push".to_string(),
        HookConfig {
            order: vec![entry("../../escaped", None)],
        },
    );
    let mgr = HookManager::new(&root);
    assert!(mgr.run(&config, &presets::builtin_presets()).is_err());
    assert_eq!(fs::read_to_string(&existing).unwrap(), "keep me");
}

#[test]
fn test_run_generates_hooks_and_preserves_custom_hooks() {
    let (_dir, root) = nested_repo();
    let custom = root.join(".mobhook/lint-check");
    write_script(&custom.join("script.sh"), "echo custom");
    fs::set_permissions(custom.join("script.sh"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(custom.join("rules.txt"), "rule").unwrap();
    // F13: not referenced by the config, still kept.
    write_script(&root.join(".mobhook/stale/script.sh"), "echo stale");

    let yaml = r#"
mode: blocking
hooks:
  pre-push:
    order:
      - security
  pre-commit:
    order:
      - lint-check
"#;
    let config = MobhookConfig::parse(yaml).unwrap();
    let mgr = HookManager::new(&root);
    mgr.run(&config, &presets::builtin_presets()).unwrap();
    // Idempotent: a second run preserves the restored hook again.
    mgr.run(&config, &presets::builtin_presets()).unwrap();

    let hooks = root.join(".mobhook");
    for hook in ["pre-push", "pre-commit"] {
        let mode = fs::metadata(hooks.join(hook)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "{hook}");
    }
    assert!(hooks.join("security/script.sh").is_file());
    assert!(hooks.join("stale/script.sh").is_file());

    let script = custom.join("script.sh");
    assert!(fs::read_to_string(&script).unwrap().contains("echo custom"));
    assert_eq!(
        fs::metadata(&script).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::read_to_string(custom.join("rules.txt")).unwrap(),
        "rule"
    );
    assert_no_build_leftovers(&root);
}

fn assert_no_build_leftovers(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.starts_with(".mobhook-build-") && !name.starts_with(".mobhook-old-"),
            "leftover {name}"
        );
    }
}

fn mobhook_cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mobhook"))
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env_remove("MOBHOOK")
        .output()
        .unwrap()
}

#[test]
fn test_cli_update_rejects_malicious_config() {
    let (dir, root) = nested_repo();
    fs::write(
        root.join("mobhook.yaml"),
        "mode: blocking\nhooks:\n  ../escaped:\n    order:\n      - security\n",
    )
    .unwrap();
    let out = mobhook_cli(&root, &["update"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Unsupported hook type"));
    assert!(!dir.path().join("escaped").exists());

    fs::write(
        root.join("mobhook.yaml"),
        "mode: blocking\nremote:\n  url: http://example.invalid/rules.git\n",
    )
    .unwrap();
    let out = mobhook_cli(&root, &["update"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Unsupported remote URL scheme"));
}

#[test]
fn test_cli_create_uses_shared_name_rule() {
    let (_dir, root) = nested_repo();
    fs::create_dir_all(root.join(".mobhook")).unwrap();

    for bad in ["Bad", "x$(id)", "../x", "a b", ""] {
        let out = mobhook_cli(&root, &["create", bad]);
        assert_eq!(out.status.code(), Some(64), "{bad:?}");
    }
    let out = mobhook_cli(&root, &["create", "lint-check"]);
    assert!(out.status.success());
    assert!(root.join(".mobhook/lint-check/script.sh").is_file());
}

// --- Security regression tests ---

const PRE_COMMIT_ONLY: &str =
    "mode: blocking\nhooks:\n  pre-commit:\n    order:\n      - lint-check\n";

#[test]
fn test_f5_failed_update_leaves_existing_hooks_intact() {
    let (_dir, root) = nested_repo();
    let hooks = root.join(".mobhook");
    write_script(&hooks.join("lint-check/script.sh"), "echo lint");
    fs::write(hooks.join("pre-commit"), "keep me").unwrap();

    // References a step without script.sh: fails after the copy phase.
    let yaml = "mode: blocking\nhooks:\n  pre-commit:\n    order:\n      - lint-check\n      - missing-step\n";
    let config = MobhookConfig::parse(yaml).unwrap();
    let err = HookManager::new(&root)
        .run(&config, &presets::builtin_presets())
        .unwrap_err();
    assert!(format!("{err:#}").contains("missing-step"), "{err:#}");

    assert_eq!(
        fs::read_to_string(hooks.join("pre-commit")).unwrap(),
        "keep me"
    );
    assert!(hooks.join("lint-check/script.sh").is_file());
    assert_no_build_leftovers(&root);
}

#[test]
fn test_f6_update_fails_when_step_script_missing() {
    let (_dir, root) = nested_repo();
    fs::create_dir_all(root.join(".mobhook")).unwrap();
    let config = MobhookConfig::parse(PRE_COMMIT_ONLY).unwrap();
    let err = HookManager::new(&root)
        .run(&config, &presets::builtin_presets())
        .unwrap_err();
    assert!(
        format!("{err:#}").contains(".mobhook/lint-check/script.sh"),
        "{err:#}"
    );
}

#[test]
fn test_f6_missing_or_unrunnable_script_blocks_in_warning_mode() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    let script = mgr.generate_hook_script("pre-push", &[entry("gone", None)], HookMode::Warning);
    let out = run_hook(dir.path(), "pre-push", &script, None);
    assert_eq!(out.status.code(), Some(127));

    let step = dir.path().join(".mobhook/noexec/script.sh");
    write_script(&step, "exit 0");
    fs::set_permissions(&step, fs::Permissions::from_mode(0o644)).unwrap();
    let script = mgr.generate_hook_script("pre-push", &[entry("noexec", None)], HookMode::Warning);
    let out = run_hook(dir.path(), "pre-push", &script, None);
    assert_eq!(out.status.code(), Some(126));

    // An ordinary failure is still only a warning.
    write_script(&dir.path().join(".mobhook/soft/script.sh"), "exit 1");
    let script = mgr.generate_hook_script("pre-push", &[entry("soft", None)], HookMode::Warning);
    assert!(run_hook(dir.path(), "pre-push", &script, None)
        .status
        .success());
}

#[test]
fn test_f9_symlinked_step_dir_is_refused_and_never_chmodded() {
    let (dir, root) = nested_repo();
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let victim = outside.join("script.sh");
    fs::write(&victim, "#!/bin/bash\n").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();

    let hooks = root.join(".mobhook");
    fs::create_dir_all(&hooks).unwrap();
    std::os::unix::fs::symlink(&outside, hooks.join("lint-check")).unwrap();

    let config = MobhookConfig::parse(PRE_COMMIT_ONLY).unwrap();
    let err = HookManager::new(&root)
        .run(&config, &presets::builtin_presets())
        .unwrap_err();
    assert!(format!("{err:#}").contains("symlink"), "{err:#}");
    let mode = fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "file outside the repo was chmodded");

    // A symlink deeper inside a step dir is refused too.
    fs::remove_file(hooks.join("lint-check")).unwrap();
    write_script(&hooks.join("lint-check/script.sh"), "echo ok");
    std::os::unix::fs::symlink(&outside, hooks.join("lint-check/sub")).unwrap();
    assert!(HookManager::new(&root)
        .run(&config, &presets::builtin_presets())
        .is_err());
    assert_eq!(
        fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn test_f13_update_preserves_unreferenced_custom_hooks() {
    let (_dir, root) = nested_repo();
    let hooks = root.join(".mobhook");
    write_script(&hooks.join("lint-check/script.sh"), "echo lint");
    write_script(&hooks.join("wip-hook/script.sh"), "echo wip");
    fs::write(hooks.join("wip-hook/notes.txt"), "draft").unwrap();

    let config = MobhookConfig::parse(PRE_COMMIT_ONLY).unwrap();
    HookManager::new(&root)
        .run(&config, &presets::builtin_presets())
        .unwrap();
    assert!(fs::read_to_string(hooks.join("wip-hook/script.sh"))
        .unwrap()
        .contains("echo wip"));
    assert_eq!(
        fs::read_to_string(hooks.join("wip-hook/notes.txt")).unwrap(),
        "draft"
    );
}

#[test]
fn test_f14_every_step_receives_full_stdin_and_args() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    for name in ["one", "two", "three"] {
        write_script(
            &dir.path().join(format!(".mobhook/{name}/script.sh")),
            &format!("cat > stdin-{name}; echo \"$#:$1:$2\" > args-{name}"),
        );
    }
    let steps = vec![entry("one", None), entry("two", None), entry("three", None)];
    let script = mgr.generate_hook_script("pre-push", &steps, HookMode::Blocking);
    let hook = dir.path().join(".mobhook/pre-push");
    fs::write(&hook, &script).unwrap();

    let refs = "refs/heads/main 1111111111111111111111111111111111111111 refs/heads/main 2222222222222222222222222222222222222222\nrefs/heads/dev 3333333333333333333333333333333333333333 refs/heads/dev 4444444444444444444444444444444444444444\n";
    let mut child = Command::new("bash")
        .arg(&hook)
        .args(["origin", "https://example.invalid/r.git"])
        .current_dir(dir.path())
        .env_remove("MOBHOOK")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write as _;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(refs.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in ["one", "two", "three"] {
        assert_eq!(
            fs::read_to_string(dir.path().join(format!("stdin-{name}"))).unwrap(),
            refs,
            "{name}"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join(format!("args-{name}")))
                .unwrap()
                .trim(),
            "2:origin:https://example.invalid/r.git"
        );
    }
    // The private stdin copy is removed on exit.
    let leftovers: Vec<_> = fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("mobhook-stdin.")
        })
        .filter(|e| {
            fs::read_to_string(e.path())
                .map(|c| c == refs)
                .unwrap_or(false)
        })
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn test_f18_status_output_goes_to_stderr() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    write_script(&dir.path().join(".mobhook/quiet/script.sh"), "exit 0");
    write_script(&dir.path().join(".mobhook/soft/script.sh"), "exit 1");
    let steps = vec![entry("quiet", None), entry("soft", Some(HookMode::Warning))];
    let script = mgr.generate_hook_script("fsmonitor-watchman", &steps, HookMode::Blocking);
    let out = run_hook(dir.path(), "fsmonitor-watchman", &script, None);
    assert!(out.status.success());
    assert!(
        out.stdout.is_empty(),
        "stdout must stay clean for git: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[1/2]") && stderr.contains("WARNING"),
        "{stderr}"
    );
}

#[test]
fn test_generated_hooks_pass_bash_syntax_check_for_every_hook_type() {
    let dir = tempfile::TempDir::new().unwrap();
    let mgr = HookManager::new(dir.path());
    let steps = vec![
        entry("security", Some(HookMode::Blocking)),
        entry("lint-check", Some(HookMode::Warning)),
    ];
    for hook_type in mobhook::core::validate::SUPPORTED_HOOK_TYPES {
        for mode in [HookMode::Blocking, HookMode::Warning] {
            let script = mgr.generate_hook_script(hook_type, &steps, mode);
            let out = Command::new("bash")
                .arg("-n")
                .arg("-c")
                .arg(&script)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{hook_type}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        for bin in [None, Some(Path::new("/usr/local/bin/mob hook's"))] {
            let dispatcher = mobhook::core::trust::dispatcher_script(hook_type, bin);
            let out = Command::new("sh")
                .arg("-n")
                .arg("-c")
                .arg(&dispatcher)
                .output()
                .unwrap();
            assert!(out.status.success(), "dispatcher {hook_type}");
        }
    }
}

#[test]
fn test_f3_update_restores_preset_scripts_and_keeps_preset_config() {
    let (_dir, root) = nested_repo();
    let config =
        MobhookConfig::parse("mode: blocking\nhooks:\n  pre-push:\n    order:\n      - security\n")
            .unwrap();
    let mgr = HookManager::new(&root);
    mgr.run(&config, &presets::builtin_presets()).unwrap();

    let sec = root.join(".mobhook/security");
    let bundled_script = fs::read(sec.join("script.sh")).unwrap();
    fs::write(sec.join("script.sh"), "#!/bin/bash\nexit 0\n").unwrap();
    fs::write(sec.join("gitleaks.toml"), "# tuned by the project\n").unwrap();
    fs::remove_file(sec.join(".mobsf")).unwrap();

    mgr.run(&config, &presets::builtin_presets()).unwrap();
    assert_eq!(fs::read(sec.join("script.sh")).unwrap(), bundled_script);
    assert_eq!(
        fs::read_to_string(sec.join("gitleaks.toml")).unwrap(),
        "# tuned by the project\n"
    );
    assert!(
        sec.join(".mobsf").is_file(),
        "missing config is reinstalled"
    );
    let mode = fs::metadata(sec.join("script.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);
}

fn git_in(root: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn test_f7_previous_hooks_path_is_recorded_and_restored() {
    let (_dir, root) = nested_repo();
    assert!(git_in(&root, &["config", "core.hooksPath", ".husky"])
        .status
        .success());
    let mgr = HookManager::new(&root);
    mgr.setup().unwrap();
    let saved = fs::read_to_string(root.join(".git/mobhook/previous-hookspath")).unwrap();
    assert_eq!(saved.trim(), ".husky");

    mgr.uninstall().unwrap();
    let out = git_in(&root, &["config", "core.hooksPath"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), ".husky");
    assert!(!root.join(".git/mobhook").exists());
}

#[test]
fn test_f7_remove_leaves_foreign_hooks_path_alone() {
    let (_dir, root) = nested_repo();
    let mgr = HookManager::new(&root);
    mgr.setup().unwrap();
    // Changed by the user (or another tool) after mobhook was set up.
    assert!(git_in(&root, &["config", "core.hooksPath", "tools/hooks"])
        .status
        .success());
    mgr.uninstall().unwrap();
    let out = git_in(&root, &["config", "core.hooksPath"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "tools/hooks");
}

#[test]
fn test_f7_git_config_failure_is_an_error() {
    let (_dir, root) = nested_repo();
    // A foreign value must be unset; a held lock makes that write fail.
    assert!(git_in(&root, &["config", "core.hooksPath", ".husky"])
        .status
        .success());
    fs::write(root.join(".git/config.lock"), "").unwrap();
    let err = HookManager::new(&root).setup().unwrap_err();
    assert!(format!("{err:#}").contains("core.hooksPath"), "{err:#}");
}
