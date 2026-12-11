//! CLI-level security regressions (F2, F1, F3, F8, F15, F17). No network:
//! remotes point at 127.0.0.1:9, where nothing listens.

mod common;
use common::{stderr, stdout, Sandbox};
use std::fs;
use std::path::Path;
use std::process::Output;

const BIN: &str = env!("CARGO_BIN_EXE_mobhook");
const PINNED: &str = "0123456789abcdef0123456789abcdef01234567";

fn mobhook(sb: &Sandbox, cwd: &Path, args: &[&str]) -> Output {
    sb.cmd(BIN, cwd).args(args).output().unwrap()
}

fn ok(out: Output) -> Output {
    assert!(out.status.success(), "{}\n{}", stdout(&out), stderr(&out));
    out
}

fn with_remote(root: &Path, url: &str, ref_: &str) {
    let base = fs::read_to_string(root.join("mobhook.yaml")).unwrap();
    fs::write(
        root.join("mobhook.yaml"),
        format!("{base}\nremote:\n  url: {url}\n  ref: {ref_}\n"),
    )
    .unwrap();
}

#[test]
fn f2_fetch_fails_when_remote_sync_fails() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    ok(mobhook(&sb, &root, &["init"]));
    fs::remove_dir_all(root.join(".mobhook/security")).unwrap();
    with_remote(&root, "https://127.0.0.1:9/org/rules.git", PINNED);

    let out = mobhook(&sb, &root, &["fetch", "security"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("--allow-bundled-fallback"),
        "{}",
        stderr(&out)
    );
    assert!(
        !root.join(".mobhook/security").exists(),
        "nothing may be installed"
    );

    let out = ok(mobhook(
        &sb,
        &root,
        &["fetch", "security", "--allow-bundled-fallback"],
    ));
    assert!(
        stdout(&out).contains("Remote sync failed"),
        "{}",
        stdout(&out)
    );
    assert!(root.join(".mobhook/security/script.sh").is_file());
}

#[test]
fn f1_fetch_surfaces_mutable_ref_warning() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    ok(mobhook(&sb, &root, &["init"]));
    with_remote(&root, "https://127.0.0.1:9/org/rules.git", "main");
    let out = mobhook(&sb, &root, &["fetch", "security"]);
    assert!(!out.status.success());
    assert!(stdout(&out).contains("can move"), "{}", stdout(&out));
}

#[test]
fn f3_fetch_and_update_restore_preset_scripts_keep_config() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    ok(mobhook(&sb, &root, &["init"]));
    let sec = root.join(".mobhook/security");
    let bundled = fs::read(sec.join("script.sh")).unwrap();

    for cmd in [&["fetch", "security"][..], &["update"][..]] {
        fs::write(sec.join("script.sh"), "#!/bin/bash\nexit 0\n").unwrap();
        fs::write(sec.join("gitleaks.toml"), "# project tuning\n").unwrap();
        let out = ok(mobhook(&sb, &root, cmd));
        assert_eq!(fs::read(sec.join("script.sh")).unwrap(), bundled, "{cmd:?}");
        assert_eq!(
            fs::read_to_string(sec.join("gitleaks.toml")).unwrap(),
            "# project tuning\n",
            "{cmd:?}"
        );
        // The restored script is mobhook's own content, so it is trusted again;
        // the project's config edit is left for the user to review.
        assert!(
            stdout(&out).contains("changed: .mobhook/security/gitleaks.toml"),
            "{cmd:?}: {}",
            stdout(&out)
        );
        assert!(!stdout(&out).contains("changed: .mobhook/security/script.sh"));
    }

    // doctor: an unreviewed customised config is an issue, with a way to see the diff.
    ok(mobhook(&sb, &root, &["trust", "--yes"]));
    let out = mobhook(&sb, &root, &["doctor"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("mobhook diff-preset security"),
        "{}",
        stdout(&out)
    );
    let out = ok(mobhook(&sb, &root, &["diff-preset", "security"]));
    assert!(
        stdout(&out).contains("+# project tuning"),
        "{}",
        stdout(&out)
    );

    // Acknowledged with the reviewed-against marker: only a note.
    let marker = format!(
        "# mobhook: reviewed-against {}\n",
        env!("CARGO_PKG_VERSION")
    );
    fs::write(
        sec.join("gitleaks.toml"),
        format!("{marker}# project tuning\n"),
    )
    .unwrap();
    ok(mobhook(&sb, &root, &["trust", "--yes"]));
    let out = ok(mobhook(&sb, &root, &["doctor"]));
    assert!(
        stdout(&out).contains("marked as reviewed"),
        "{}",
        stdout(&out)
    );
    // A marker for another version does not count.
    fs::write(
        sec.join("gitleaks.toml"),
        "# mobhook: reviewed-against 0.0.1\n# x\n",
    )
    .unwrap();
    ok(mobhook(&sb, &root, &["trust", "--yes"]));
    assert!(!mobhook(&sb, &root, &["doctor"]).status.success());
    fs::write(
        sec.join("gitleaks.toml"),
        format!("{marker}# project tuning\n"),
    )
    .unwrap();
    ok(mobhook(&sb, &root, &["trust", "--yes"]));

    // doctor: a tampered preset script is an issue.
    fs::write(sec.join("script.sh"), "#!/bin/bash\nexit 0\n").unwrap();
    let out = mobhook(&sb, &root, &["doctor"]);
    assert!(!out.status.success());
    assert!(
        stdout(&out).contains("script.sh differs from its source"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn f8_mobhook_zero_does_not_disable_the_cli() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let out = sb
        .cmd(BIN, &root)
        .env("MOBHOOK", "0")
        .arg("init")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(root.join("mobhook.yaml").is_file());
    assert!(root.join(".mobhook/pre-push").is_file());

    let out = sb
        .cmd(BIN, &root)
        .env("MOBHOOK", "0")
        .arg("doctor")
        .output()
        .unwrap();
    assert!(stdout(&out).contains("mobhook doctor"), "{}", stdout(&out));
}

#[test]
fn f8_doctor_exit_code_reflects_issues() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let out = mobhook(&sb, &root, &["doctor"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));

    ok(mobhook(&sb, &root, &["init"]));
    ok(mobhook(&sb, &root, &["doctor"]));

    fs::remove_file(root.join(".git/hooks/pre-push")).unwrap();
    let out = mobhook(&sb, &root, &["doctor"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout(&out).contains(".git/hooks/pre-push: mobhook dispatcher missing"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn f15_init_outside_a_git_repo_writes_nothing() {
    let sb = Sandbox::new(BIN);
    let plain = sb.path().join("not-a-repo");
    fs::create_dir_all(&plain).unwrap();
    let out = mobhook(&sb, &plain, &["init"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Not a git repository"),
        "{}",
        stderr(&out)
    );
    assert!(!plain.join("mobhook.yaml").exists());
    assert!(!plain.join(".mobhook").exists());

    let out = mobhook(&sb, sb.path(), &["init", plain.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(!plain.join("mobhook.yaml").exists());
}

#[test]
fn f17_init_does_not_promise_auto_install() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let out = ok(sb
        .cmd(BIN, &root)
        .args(["init", "--verbose"])
        .env(
            "PATH",
            format!(
                "{}:/usr/bin:/bin",
                Path::new(BIN).parent().unwrap().display()
            ),
        )
        .output()
        .unwrap());
    let text = stdout(&out);
    assert!(!text.contains("auto-"), "{text}");
    assert!(!text.contains("on first use"), "{text}");
}

#[test]
fn f6_init_template_is_blocking() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    ok(mobhook(&sb, &root, &["init"]));
    let yaml = fs::read_to_string(root.join("mobhook.yaml")).unwrap();
    assert!(yaml.contains("\nmode: blocking\n"), "{yaml}");
}

#[test]
fn readme_promise_init_and_update_use_no_network() {
    // A remote that would hang or fail if contacted: init/update must not try.
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    ok(mobhook(&sb, &root, &["init"]));
    with_remote(&root, "https://127.0.0.1:9/org/rules.git", PINNED);
    let out = ok(mobhook(&sb, &root, &["update"]));
    assert!(stdout(&out).contains("not cached"), "{}", stdout(&out));
    assert!(!sb.home.join(".mobhook/cache").exists());
}

/// Old bundled gitleaks.toml from git history, if tags are available
/// (shallow CI clones have none).
fn old_bundled(path: &str) -> Option<Vec<u8>> {
    let out = std::process::Command::new("git")
        .args([
            "-C",
            env!("CARGO_MANIFEST_DIR"),
            "show",
            &format!("v0.4.2:{path}"),
        ])
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

#[test]
fn preset_config_old_bundled_default_is_upgraded_customised_is_kept() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    ok(mobhook(&sb, &root, &["init"]));
    let sec = root.join(".mobhook/security");
    let current = fs::read(sec.join("gitleaks.toml")).unwrap();

    match old_bundled("presets/security/gitleaks.toml") {
        Some(old) => {
            fs::write(sec.join("gitleaks.toml"), &old).unwrap();
            let doctor = mobhook(&sb, &root, &["doctor"]);
            assert!(
                stdout(&doctor).contains("outdated bundled default"),
                "{}",
                stdout(&doctor)
            );
            let out = ok(mobhook(&sb, &root, &["update"]));
            assert!(
                stdout(&out).contains("Replaced outdated bundled"),
                "{}",
                stdout(&out)
            );
            assert_eq!(fs::read(sec.join("gitleaks.toml")).unwrap(), current);
            // Upgraded content is the bundle's own: trusted without a prompt.
            assert!(!stdout(&out).contains("will not run"), "{}", stdout(&out));
        }
        None => eprintln!("skipping old-default upgrade check: no v0.4.2 tag in this clone"),
    }

    fs::write(sec.join("gitleaks.toml"), "# customised\n").unwrap();
    ok(mobhook(&sb, &root, &["update"]));
    assert_eq!(
        fs::read_to_string(sec.join("gitleaks.toml")).unwrap(),
        "# customised\n"
    );
}

#[test]
fn info_c_doctor_finds_tools_where_the_hook_looks() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    ok(mobhook(&sb, &root, &["init"]));
    let extra = sb.home.join(".local/bin");
    fs::create_dir_all(&extra).unwrap();
    let tool = extra.join("semgrep");
    fs::write(&tool, "#!/bin/sh\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let out = sb
        .cmd(BIN, &root)
        .env(
            "PATH",
            format!(
                "{}:/usr/bin:/bin",
                Path::new(BIN).parent().unwrap().display()
            ),
        )
        .env("MOBHOOK_EXTRA_TOOL_DIRS", extra.to_str().unwrap())
        .arg("doctor")
        .output()
        .unwrap();
    let text = stdout(&out);
    assert!(
        text.contains(&format!("semgrep: {}", tool.display())),
        "{text}"
    );
    assert!(text.contains("not on PATH"), "{text}");
}
