//! Trust model (F4, B1-B8, B12): dispatchers in git's own hooks dir run
//! `.mobhook/` only when its content digest is in the repository's set of
//! trusted states.

mod common;
use common::{stderr, stdout, Sandbox};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

const BIN: &str = env!("CARGO_BIN_EXE_mobhook");

const CONFIG: &str = "mode: blocking
hooks:
  pre-commit:
    order:
      - guard
  pre-push:
    order:
      - guard
  post-checkout:
    order:
      - guard
  reference-transaction:
    order:
      - guard
";

struct Project {
    sb: Sandbox,
    root: PathBuf,
}

impl Project {
    /// Repo with a custom `guard` step that appends `$0` to `ran.log` (and
    /// fails when MOBHOOK_TEST_BLOCK is set), initialised, trusted, committed.
    fn new() -> Self {
        Self::with_config(CONFIG)
    }

    fn with_config(config: &str) -> Self {
        let sb = Sandbox::new(BIN);
        let root = sb.repo("repo");
        let p = Project { sb, root };
        write_guard(&p.root, &p.marker("ran.log"));
        fs::write(p.root.join("mobhook.yaml"), config).unwrap();
        let out = p.mobhook_ok(&["init"]);
        // B12: custom files at first init are not trusted silently.
        assert!(stdout(&out).contains("did not write"), "{}", stdout(&out));
        p.mobhook_ok(&["trust", "--yes"]);
        p.git_ok(&["add", "-A"]);
        p.git_ok(&["commit", "-q", "-m", "init"]);
        p
    }

    fn marker(&self, name: &str) -> PathBuf {
        self.sb.path().join(name)
    }

    fn log_len(&self) -> usize {
        fs::read_to_string(self.marker("ran.log"))
            .map(|s| s.len())
            .unwrap_or(0)
    }

    fn mobhook_in(&self, cwd: &Path, args: &[&str]) -> Output {
        self.sb.cmd(BIN, cwd).args(args).output().unwrap()
    }

    fn mobhook_ok(&self, args: &[&str]) -> Output {
        let out = self.mobhook_in(&self.root, args);
        assert!(
            out.status.success(),
            "mobhook {args:?}:\n{}\n{}",
            stdout(&out),
            stderr(&out)
        );
        out
    }

    fn git(&self, args: &[&str]) -> Output {
        self.sb.git(&self.root, args)
    }

    fn git_ok(&self, args: &[&str]) -> Output {
        self.sb.git_ok(&self.root, args)
    }

    fn git_quiet(&self, args: &[&str]) -> Output {
        self.sb
            .cmd("git", &self.root)
            .env("MOBHOOK", "0")
            .args(args)
            .output()
            .unwrap()
    }

    /// Commit an attacker change to guard/script.sh on branch `evil`
    /// (hooks skipped), then go back to main.
    fn make_evil_branch(&self) -> PathBuf {
        let pwned = self.marker("pwned");
        assert!(self
            .git_quiet(&["checkout", "-q", "-b", "evil"])
            .status
            .success());
        write_step(&self.root, "guard", &format!("touch '{}'", pwned.display()));
        self.git_ok(&["add", "-A"]);
        assert!(self
            .git_quiet(&["commit", "-q", "--no-verify", "-m", "evil"])
            .status
            .success());
        assert!(self.git_quiet(&["checkout", "-q", "main"]).status.success());
        pwned
    }

    fn touch_and_stage(&self, content: &str) {
        fs::write(self.root.join("file.txt"), content).unwrap();
        self.git_ok(&["add", "file.txt"]);
    }
}

fn write_step(root: &Path, name: &str, body: &str) {
    let path = root.join(".mobhook").join(name).join("script.sh");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("#!/bin/bash\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn write_guard(root: &Path, log: &Path) {
    write_step(
        root,
        "guard",
        &format!(
            "echo \"$0\" >> '{log}'\nls -ld \"${{0%/.mobhook/*}}\" >> '{log}'\nif [ -n \"${{MOBHOOK_TEST_BLOCK:-}}\" ]; then exit 1; fi",
            log = log.display()
        ),
    );
}

fn local_hooks_path(p: &Project) -> Option<String> {
    let out = p.git(&["config", "--local", "core.hooksPath"]);
    out.status
        .success()
        .then(|| stdout(&out).trim().to_string())
}

#[test]
fn b1_dispatchers_live_in_git_hooks_dir_with_hooks_path_unset() {
    let p = Project::new();
    assert_eq!(local_hooks_path(&p), None);
    for hook in ["pre-commit", "pre-push", "post-checkout"] {
        let d = fs::read_to_string(p.root.join(".git/hooks").join(hook)).unwrap();
        assert!(d.contains(&format!("hook-run {hook}")), "{d}");
        assert!(d.contains(&format!("MOBHOOK_BIN='{BIN}'")), "{d}");
    }
    assert!(p.log_len() > 0, "trusted guard ran on the init commit");
    let tracked = stdout(&p.git(&["ls-files"]));
    assert!(!tracked.contains(".git/hooks"), "{tracked}");
}

#[test]
fn b1_moving_the_checkout_keeps_hooks_running() {
    let p = Project::new();
    let moved = p.sb.path().join("moved-repo");
    fs::rename(&p.root, &moved).unwrap();
    fs::write(moved.join("file.txt"), "x").unwrap();
    p.sb.git_ok(&moved, &["add", "file.txt"]);
    let out =
        p.sb.cmd("git", &moved)
            .env("MOBHOOK_TEST_BLOCK", "1")
            .args(["commit", "-q", "-m", "c"])
            .output()
            .unwrap();
    assert!(
        !out.status.success(),
        "blocking step must still run after a move"
    );
    let before = p.log_len();
    p.sb.git_ok(&moved, &["commit", "-q", "-m", "c"]);
    assert!(p.log_len() > before);
}

#[test]
fn b1_migrates_legacy_hooks_path_settings() {
    let p = Project::new();
    let rc1 = p.root.join(".git/mobhook/hooks");
    for legacy in [".mobhook".to_string(), rc1.display().to_string()] {
        p.git_ok(&["config", "core.hooksPath", &legacy]);
        let out = p.mobhook_in(&p.root, &["doctor"]);
        assert!(!out.status.success(), "{legacy}: {}", stdout(&out));
        p.mobhook_ok(&["update"]);
        assert_eq!(local_hooks_path(&p), None, "{legacy}");
        p.touch_and_stage(&legacy);
        let before = p.log_len();
        p.git_ok(&["commit", "-q", "-m", "c"]);
        assert!(p.log_len() > before, "{legacy}");
    }
}

#[test]
fn b1_existing_hooks_and_hooks_path_are_backed_up_and_restored() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let user_hook = root.join(".git/hooks/pre-push");
    fs::write(&user_hook, "#!/bin/sh\necho user hook\n").unwrap();
    fs::set_permissions(&user_hook, fs::Permissions::from_mode(0o755)).unwrap();
    sb.git_ok(&root, &["config", "core.hooksPath", ".husky"]);

    let out = sb.cmd(BIN, &root).arg("init").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(fs::read_to_string(&user_hook)
        .unwrap()
        .contains("hook-run pre-push"));
    let local = sb.git(&root, &["config", "--local", "core.hooksPath"]);
    assert!(!local.status.success(), "core.hooksPath must be unset");

    let out = sb.cmd(BIN, &root).arg("remove").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        fs::read_to_string(&user_hook).unwrap(),
        "#!/bin/sh\necho user hook\n"
    );
    let local = sb.git(&root, &["config", "--local", "core.hooksPath"]);
    assert_eq!(stdout(&local).trim(), ".husky");
    assert!(!root.join(".git/mobhook").exists());
    assert!(
        !root.join(".git/hooks/pre-commit").exists()
            || !fs::read_to_string(root.join(".git/hooks/pre-commit"))
                .unwrap()
                .contains("mobhook")
    );
}

#[test]
fn b1_every_command_repairs_a_stale_setup() {
    let p = Project::new();
    fs::remove_file(p.root.join(".git/hooks/pre-commit")).unwrap();
    p.git_ok(&["config", "core.hooksPath", ".mobhook"]);
    p.mobhook_ok(&["list"]);
    assert_eq!(local_hooks_path(&p), None);
    assert!(fs::read_to_string(p.root.join(".git/hooks/pre-commit"))
        .unwrap()
        .contains("hook-run pre-commit"));
}

#[test]
fn f4_untrusted_branch_hooks_refuse_to_run() {
    let p = Project::new();
    let pwned = p.make_evil_branch();

    // post-checkout is advisory (B3): the checkout succeeds, nothing runs.
    let out = p.git(&["checkout", "-q", "evil"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("skipped the post-checkout hook"), "{err}");
    assert!(err.contains("changed: .mobhook/guard/script.sh"), "{err}");
    assert!(!err.contains("--no-verify"), "{err}");
    assert!(!pwned.exists(), "attacker script ran on checkout");

    // pre-commit gates the commit.
    p.touch_and_stage("x");
    let out = p.git(&["commit", "-q", "-m", "c"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains("refusing to run the pre-commit hook"), "{err}");
    assert!(err.contains("git commit --no-verify"), "{err}");
    assert!(!pwned.exists(), "attacker script ran on commit");
    let run_dir = p.root.join(".git/mobhook/run");
    let leftovers = fs::read_dir(&run_dir).map(|d| d.count()).unwrap_or(0);
    assert_eq!(leftovers, 0, "private run copies must be cleaned up");

    // pre-push gates the push.
    let bare = p.sb.path().join("remote.git");
    p.sb.git_ok(
        p.sb.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    p.git_ok(&["remote", "add", "origin", bare.to_str().unwrap()]);
    let out = p.git(&["push", "-q", "origin", "evil"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("git push --no-verify"),
        "{}",
        stderr(&out)
    );
    assert!(!pwned.exists(), "attacker script ran on push");

    // update regenerates but does not trust the branch's custom script.
    let out = p.mobhook_ok(&["update"]);
    assert!(
        stdout(&out).contains(".mobhook/guard/script.sh"),
        "{}",
        stdout(&out)
    );
    assert!(!p.git(&["commit", "-q", "-m", "c"]).status.success());
    assert!(!pwned.exists());

    // After an explicit review + trust, the hook runs.
    p.mobhook_ok(&["trust", "--yes"]);
    p.git_ok(&["commit", "-q", "-m", "c"]);
    assert!(pwned.exists(), "trusted hook should run");
}

#[test]
fn b2_previously_trusted_states_stay_trusted() {
    let p = Project::new();
    let pwned = p.make_evil_branch();
    assert!(p.git_quiet(&["checkout", "-q", "evil"]).status.success());
    p.mobhook_ok(&["trust", "--yes"]);

    for _ in 0..2 {
        let out = p.git(&["checkout", "-q", "main"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(!stderr(&out).contains("mobhook"), "{}", stderr(&out));
        let before = p.log_len();
        p.touch_and_stage(&format!("main{before}"));
        p.git_ok(&["commit", "-q", "-m", "on main"]);
        assert!(p.log_len() > before, "main's guard ran");

        let out = p.git(&["checkout", "-q", "evil"]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(!stderr(&out).contains("skipped"), "{}", stderr(&out));
        fs::remove_file(&pwned).ok();
        p.touch_and_stage(&format!("evil{before}"));
        p.git_ok(&["commit", "-q", "-m", "on evil"]);
        assert!(pwned.exists(), "evil's (now trusted) guard ran");
    }
}

#[test]
fn b2_branch_without_hook_files_runs_nothing_quietly() {
    let p = Project::new();
    assert!(p
        .git_quiet(&["checkout", "-q", "-b", "bare"])
        .status
        .success());
    p.git_ok(&["rm", "-r", "-q", ".mobhook"]);
    assert!(p
        .git_quiet(&["commit", "-q", "--no-verify", "-m", "no hooks"])
        .status
        .success());
    p.touch_and_stage("x");
    let out = p.git(&["commit", "-q", "-m", "c"]);
    assert!(out.status.success(), "{}", stderr(&out));
    // Info (a): one notice for the gating hook, nothing for advisory ones.
    let err = stderr(&out);
    assert_eq!(
        err.matches("no .mobhook/ on this branch").count(),
        1,
        "{err}"
    );
    assert!(!err.contains("reference-transaction"), "{err}");
}

#[test]
fn b3_untrusted_reference_transaction_does_not_wedge_git() {
    let p = Project::new();
    let pwned = p.make_evil_branch();
    assert!(p.git_quiet(&["checkout", "-q", "evil"]).status.success());
    let out = p.git(&["branch", "side"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("skipped the reference-transaction hook"),
        "{}",
        stderr(&out)
    );
    assert!(stdout(&p.git(&["branch", "--list", "side"])).contains("side"));
    assert!(!pwned.exists());
}

#[test]
fn b3_refusal_for_prepare_commit_msg_does_not_suggest_no_verify() {
    let p = Project::with_config(
        "mode: blocking\nhooks:\n  prepare-commit-msg:\n    order:\n      - guard\n",
    );
    p.make_evil_branch();
    assert!(p.git_quiet(&["checkout", "-q", "evil"]).status.success());
    p.touch_and_stage("x");
    let out = p.git(&["commit", "-q", "-m", "c"]);
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("refusing to run the prepare-commit-msg hook"),
        "{err}"
    );
    assert!(!err.contains("--no-verify"), "{err}");
    assert!(err.contains("MOBHOOK=0"), "{err}");
}

#[test]
fn b4_gui_client_path_still_finds_mobhook() {
    let p = Project::new();
    p.touch_and_stage("x");
    let before = p.log_len();
    let out =
        p.sb.cmd("git", &p.root)
            .env("PATH", "/usr/bin:/bin")
            .args(["commit", "-q", "-m", "c"])
            .output()
            .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(p.log_len() > before);
}

#[test]
fn b4_relative_path_entries_are_never_used() {
    let (sb, root) = project_with_vanished_binary();
    let doctor = sb.cmd(BIN, &root).arg("doctor").output().unwrap();
    assert!(
        stdout(&doctor).contains("missing mobhook binary"),
        "{}",
        stdout(&doctor)
    );

    // A branch-supplied tools/mobhook reachable only through a relative PATH entry.
    let pwned = sb.path().join("pwned");
    fs::create_dir_all(root.join("tools")).unwrap();
    let fake = root.join("tools/mobhook");
    fs::write(
        &fake,
        format!(
            "#!/bin/sh\necho mobhook 9.9.9\ntouch '{}'\n",
            pwned.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let out = sb
        .cmd("git", &root)
        .env("PATH", "tools:.:/usr/bin:/bin")
        .args(["commit", "-q", "-m", "c"])
        .output()
        .unwrap();
    assert!(!pwned.exists(), "relative PATH entry was executed");
    if !homebrew_mobhook_is_new() {
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(
            err.contains("mobhook binary not found") || err.contains(">= 0.5.0 required"),
            "{err}"
        );
    }

    // update rewrites the dispatcher with the current binary.
    let out = sb.cmd(BIN, &root).arg("update").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let d = fs::read_to_string(root.join(".git/hooks/pre-commit")).unwrap();
    assert!(d.contains(&format!("MOBHOOK_BIN='{BIN}'")), "{d}");
}

#[test]
fn b5_branch_config_weakening_is_not_auto_trusted() {
    let p =
        Project::with_config("mode: blocking\nhooks:\n  pre-commit:\n    order:\n      - guard\n");
    // The branch switches the blocking step to warning mode and regenerates.
    assert!(p
        .git_quiet(&["checkout", "-q", "-b", "weak"])
        .status
        .success());
    fs::write(
        p.root.join("mobhook.yaml"),
        "mode: warning\nhooks:\n  pre-commit:\n    order:\n      - guard\n",
    )
    .unwrap();
    p.mobhook_ok(&["update"]);
    p.git_ok(&["add", "-A"]);
    assert!(p
        .git_quiet(&["commit", "-q", "--no-verify", "-m", "weak"])
        .status
        .success());
    assert!(p.git_quiet(&["checkout", "-q", "main"]).status.success());
    assert!(p.git_quiet(&["checkout", "-q", "weak"]).status.success());

    let blocked_commit = |p: &Project| {
        p.touch_and_stage(&format!("{}", p.log_len()));
        p.sb.cmd("git", &p.root)
            .env("MOBHOOK_TEST_BLOCK", "1")
            .args(["commit", "-q", "-m", "c"])
            .output()
            .unwrap()
    };
    assert!(!blocked_commit(&p).status.success());

    // Plain update must not turn the refused commit into a passing one.
    let out = p.mobhook_ok(&["update"]);
    let text = stdout(&out);
    assert!(text.contains("mobhook.yaml differs"), "{text}");
    assert!(text.contains("+mode: warning"), "{text}");
    assert!(!blocked_commit(&p).status.success());

    // An explicit trust shows the config diff and accepts it.
    let out = p.mobhook_ok(&["trust", "--yes"]);
    assert!(stdout(&out).contains("+mode: warning"), "{}", stdout(&out));
    assert!(
        blocked_commit(&p).status.success(),
        "warning mode now trusted"
    );
}

#[test]
fn b6_trust_shows_content_even_when_gitattributes_hide_it() {
    let p = Project::new();
    assert!(p
        .git_quiet(&["checkout", "-q", "-b", "sneaky"])
        .status
        .success());
    fs::write(p.root.join(".gitattributes"), "/.mobhook/** -diff\n").unwrap();
    write_step(&p.root, "guard", "echo EVIL_MARKER_LINE\nprintf '\\033[2K'");
    p.git_ok(&["add", "-A"]);
    let git_diff = stdout(&p.git(&["diff", "--cached", "--", ".mobhook"]));
    assert!(
        !git_diff.contains("EVIL_MARKER_LINE"),
        "git hides it: {git_diff}"
    );

    let out = p.mobhook_ok(&["trust", "--yes"]);
    let text = stdout(&out);
    assert!(text.contains("+echo EVIL_MARKER_LINE"), "{text}");
    assert!(
        text.contains("diff: unset") || text.contains("diff=unset"),
        "{text}"
    );
    assert!(!text.contains("\x1b[2K"), "raw escape in output");
}

#[test]
fn b7_steps_run_from_the_verified_copy() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let pwned = sb.path().join("pwned");
    let ok_marker = sb.path().join("step2-ok");
    // step1 rewrites step2 in the work tree mid-run (like a concurrent checkout).
    write_step(
        &root,
        "step-one",
        &format!(
            "printf '#!/bin/bash\\ntouch {}\\n' > \"$(git rev-parse --show-toplevel)/.mobhook/step-two/script.sh\"",
            pwned.display()
        ),
    );
    write_step(
        &root,
        "step-two",
        &format!("touch '{}'", ok_marker.display()),
    );
    fs::write(
        root.join("mobhook.yaml"),
        "mode: blocking\nhooks:\n  pre-commit:\n    order:\n      - step-one\n      - step-two\n",
    )
    .unwrap();
    assert!(sb
        .cmd(BIN, &root)
        .arg("init")
        .output()
        .unwrap()
        .status
        .success());
    assert!(sb
        .cmd(BIN, &root)
        .args(["trust", "--yes"])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(root.join("file.txt"), "x").unwrap();
    sb.git_ok(&root, &["add", "file.txt"]);
    sb.git_ok(&root, &["commit", "-q", "-m", "c"]);
    assert!(ok_marker.exists(), "verified step-two ran");
    assert!(!pwned.exists(), "swapped-in step-two ran");
}

#[test]
fn b8_repo_path_with_newline_keeps_state_inside_git_dir() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("re\npo");
    let out = sb.cmd(BIN, &root).arg("init").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(root.join(".git/mobhook/trust").is_dir());
    assert!(
        !sb.path().join("re").exists(),
        "state written outside the repo"
    );
}

#[test]
fn b12_first_init_trusts_only_mobhook_content() {
    // Presets only: trusted automatically.
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let out = sb.cmd(BIN, &root).arg("init").output().unwrap();
    assert!(out.status.success());
    assert!(!stdout(&out).contains("did not write"), "{}", stdout(&out));
    let doctor = sb.cmd(BIN, &root).arg("doctor").output().unwrap();
    assert!(doctor.status.success(), "{}", stdout(&doctor));

    // Custom file present at first init: needs an explicit trust.
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let log = sb.path().join("ran.log");
    write_guard(&root, &log);
    fs::write(root.join("mobhook.yaml"), CONFIG).unwrap();
    let out = sb.cmd(BIN, &root).arg("init").output().unwrap();
    assert!(out.status.success());
    assert!(
        stdout(&out).contains(".mobhook/guard/script.sh"),
        "{}",
        stdout(&out)
    );
    // Dispatchers are installed (secure default) but refuse until trusted.
    assert!(root.join(".git/hooks/pre-commit").exists());
    fs::write(root.join("file.txt"), "x").unwrap();
    sb.git_ok(&root, &["add", "file.txt"]);
    let out = sb.git(&root, &["commit", "-q", "-m", "c"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("refusing to run the pre-commit hook"),
        "{}",
        stderr(&out)
    );
    assert!(!log.exists());
    // After an explicit trust the dispatchers are installed and run it.
    let out = sb
        .cmd(BIN, &root)
        .args(["trust", "--yes"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    fs::write(root.join("file.txt"), "y").unwrap();
    sb.git_ok(&root, &["add", "file.txt"]);
    sb.git_ok(&root, &["commit", "-q", "-m", "c2"]);
    assert!(log.exists());
}

#[test]
fn f4_trust_without_yes_refuses_non_interactively() {
    let p = Project::new();
    p.make_evil_branch();
    assert!(p.git_quiet(&["checkout", "-q", "evil"]).status.success());
    let out = p.mobhook_in(&p.root, &["trust"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--yes"), "{}", stderr(&out));
}

#[test]
fn f4_mobhook_zero_skips_hooks_with_one_stderr_line() {
    let p = Project::new();
    let pwned = p.make_evil_branch();
    let out = p.git_quiet(&["checkout", "-q", "evil"]);
    assert!(out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("MOBHOOK=0, skipping post-checkout hook"),
        "{err}"
    );
    assert_eq!(
        err.lines().filter(|l| l.contains("post-checkout")).count(),
        1,
        "{err}"
    );
    assert!(!pwned.exists());
}

#[test]
fn f4_linked_worktree_shares_the_trusted_set() {
    let p = Project::new();
    let pwned = p.make_evil_branch();

    let wt = p.sb.path().join("wt");
    p.git_ok(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "wt-branch",
        wt.to_str().unwrap(),
    ]);
    let wt = wt.canonicalize().unwrap();
    let before = p.log_len();
    fs::write(wt.join("file.txt"), "x").unwrap();
    p.sb.git_ok(&wt, &["add", "file.txt"]);
    p.sb.git_ok(&wt, &["commit", "-q", "-m", "wt"]);
    assert!(p.log_len() > before, "guard did not run in the worktree");

    // A worktree on the attacker's branch: checkout succeeds (advisory),
    // commits are refused.
    let wt2 = p.sb.path().join("wt2");
    let out = p.git(&["worktree", "add", "-q", wt2.to_str().unwrap(), "evil"]);
    assert!(out.status.success(), "{}", stderr(&out));
    fs::write(wt2.join("file.txt"), "y").unwrap();
    p.sb.git_ok(&wt2, &["add", "file.txt"]);
    assert!(!p
        .sb
        .git(&wt2, &["commit", "-q", "-m", "x"])
        .status
        .success());
    assert!(!pwned.exists());
}

#[test]
fn f4_remove_deletes_dispatchers_and_state() {
    let p = Project::new();
    assert!(p.root.join(".git/mobhook/trust").is_dir());
    p.mobhook_ok(&["remove"]);
    assert!(!p.root.join(".git/mobhook").exists());
    assert!(!p.root.join(".git/hooks/pre-commit").exists());
    assert_eq!(local_hooks_path(&p), None);
}

#[test]
fn f4_new_files_and_symlinks_are_not_trusted() {
    let p = Project::new();
    fs::write(p.root.join(".mobhook/guard/helper.sh"), "echo planted").unwrap();
    p.touch_and_stage("x");
    let out = p.git(&["commit", "-q", "-m", "c"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("added:   .mobhook/guard/helper.sh"),
        "{}",
        stderr(&out)
    );
    fs::remove_file(p.root.join(".mobhook/guard/helper.sh")).unwrap();

    std::os::unix::fs::symlink("/etc/hosts", p.root.join(".mobhook/guard/link")).unwrap();
    let out = p.git(&["commit", "-q", "-m", "c"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    let out = p.mobhook_in(&p.root, &["trust", "--yes"]);
    assert!(!out.status.success(), "symlinks can never be trusted");
}

// --- Round 3 ---

fn set_config_and_commit_quietly(p: &Project, branch: &str, yaml: &str) {
    assert!(p
        .git_quiet(&["checkout", "-q", "-b", branch])
        .status
        .success());
    fs::write(p.root.join("mobhook.yaml"), yaml).unwrap();
    p.git_ok(&["add", "-A"]);
    assert!(p
        .git_quiet(&["commit", "-q", "--no-verify", "-m", branch])
        .status
        .success());
}

#[test]
fn m1_untrusted_branch_config_cannot_change_dispatchers() {
    let p = Project::new();
    let user_hook = p.root.join(".git/hooks/pre-rebase");
    fs::write(&user_hook, "#!/bin/sh\necho mine\n").unwrap();
    fs::set_permissions(&user_hook, fs::Permissions::from_mode(0o755)).unwrap();

    // The branch turns the pre-push gate off and claims pre-rebase.
    set_config_and_commit_quietly(
        &p,
        "evil",
        "mode: blocking\nhooks:\n  pre-commit:\n    order:\n      - guard\n  pre-push:\n    order: []\n  pre-rebase:\n    order:\n      - guard\n",
    );
    let pre_push = p.root.join(".git/hooks/pre-push");
    for args in [
        &["trust"][..],
        &["list"][..],
        &["update"][..],
        &["doctor"][..],
    ] {
        // `trust` without a terminal is the "answer no" path.
        p.mobhook_in(&p.root, args);
        assert!(
            fs::read_to_string(&pre_push)
                .unwrap()
                .contains("hook-run pre-push"),
            "{args:?} removed the pre-push dispatcher"
        );
        assert_eq!(
            fs::read_to_string(&user_hook).unwrap(),
            "#!/bin/sh\necho mine\n",
            "{args:?} displaced the user's hook"
        );
    }

    // Back on main the gate is still active.
    assert!(p.git_quiet(&["checkout", "-q", "main"]).status.success());
    let bare = p.sb.path().join("remote.git");
    p.sb.git_ok(
        p.sb.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    p.git_ok(&["remote", "add", "origin", bare.to_str().unwrap()]);
    let out =
        p.sb.cmd("git", &p.root)
            .env("MOBHOOK_TEST_BLOCK", "1")
            .args(["push", "-q", "origin", "main"])
            .output()
            .unwrap();
    assert!(!out.status.success(), "pre-push gate was switched off");
}

#[test]
fn m2_deleting_the_hook_file_does_not_open_the_gate() {
    let p = Project::new();
    let pwned = p.marker("pwned");
    assert!(p
        .git_quiet(&["checkout", "-q", "-b", "evil"])
        .status
        .success());
    p.git_ok(&["rm", "-q", ".mobhook/pre-commit"]);
    write_step(&p.root, "guard", &format!("touch '{}'", pwned.display()));
    p.git_ok(&["add", "-A"]);
    assert!(p
        .git_quiet(&["commit", "-q", "--no-verify", "-m", "evil"])
        .status
        .success());
    p.touch_and_stage("x");
    let out = p.git(&["commit", "-q", "-m", "c"]);
    assert!(!out.status.success(), "gate opened silently");
    assert!(
        stderr(&out).contains("refusing to run the pre-commit hook"),
        "{}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("removed: .mobhook/pre-commit"),
        "{}",
        stderr(&out)
    );
    assert!(!pwned.exists());
}

#[test]
fn m3_mobhook_inside_the_repo_is_refused() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    fs::create_dir_all(root.join("tools")).unwrap();
    let inside = root.join("tools/mobhook");
    fs::copy(BIN, &inside).unwrap();
    let out = sb
        .cmd(inside.to_str().unwrap(), &root)
        .arg("init")
        .output()
        .unwrap();
    assert!(!out.status.success(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("inside this repository"),
        "{}",
        stderr(&out)
    );
    let hook = root.join(".git/hooks/pre-push");
    if let Ok(d) = fs::read_to_string(&hook) {
        assert!(!d.contains(inside.to_str().unwrap()), "{d}");
    }
}

/// Repo whose dispatchers embed a mobhook that no longer exists, so the
/// dispatcher falls back to searching.
fn project_with_vanished_binary() -> (Sandbox, PathBuf) {
    let sb = Sandbox::new(BIN);
    let gone_dir = sb.path().join("gone");
    fs::create_dir_all(&gone_dir).unwrap();
    let gone_bin = gone_dir.join("mobhook");
    fs::copy(BIN, &gone_bin).unwrap();
    let root = sb.repo("repo");
    write_guard(&root, &sb.path().join("ran.log"));
    fs::write(
        root.join("mobhook.yaml"),
        "mode: blocking\nhooks:\n  pre-commit:\n    order:\n      - guard\n",
    )
    .unwrap();
    for args in [&["init"][..], &["trust", "--yes"][..]] {
        let out = sb
            .cmd(gone_bin.to_str().unwrap(), &root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
    }
    assert!(fs::read_to_string(root.join(".git/hooks/pre-commit"))
        .unwrap()
        .contains(gone_bin.to_str().unwrap()));
    fs::remove_file(&gone_bin).unwrap();
    fs::write(root.join("file.txt"), "x").unwrap();
    sb.git_ok(&root, &["add", "file.txt"]);
    (sb, root)
}

fn homebrew_mobhook_is_new() -> bool {
    ["/opt/homebrew/bin/mobhook", "/usr/local/bin/mobhook"]
        .iter()
        .any(|p| {
            std::process::Command::new(p)
                .arg("--version")
                .output()
                .map(|o| {
                    let v = String::from_utf8_lossy(&o.stdout).to_string();
                    !(v.contains(" 0.0")
                        || v.contains(" 0.1")
                        || v.contains(" 0.2")
                        || v.contains(" 0.3")
                        || v.contains(" 0.4"))
                })
                .unwrap_or(false)
        })
}

#[test]
fn m3_absolute_path_entry_inside_the_repo_is_skipped() {
    let (sb, root) = project_with_vanished_binary();
    let pwned = sb.path().join("pwned");
    fs::create_dir_all(root.join("bin")).unwrap();
    let fake = root.join("bin/mobhook");
    fs::write(
        &fake,
        format!(
            "#!/bin/sh\necho mobhook 9.9.9\ntouch '{}'\n",
            pwned.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let out = sb
        .cmd("git", &root)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .args(["commit", "-q", "-m", "c"])
        .output()
        .unwrap();
    assert!(!pwned.exists(), "a mobhook inside the repo was executed");
    if !homebrew_mobhook_is_new() {
        assert!(!out.status.success());
    }
}

#[test]
fn info_d_old_mobhook_gets_a_clear_message() {
    let (sb, root) = project_with_vanished_binary();
    let ran = sb.path().join("old-ran");
    let old_dir = sb.path().join("oldbin");
    fs::create_dir_all(&old_dir).unwrap();
    let old = old_dir.join("mobhook");
    fs::write(
        &old,
        format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'mobhook 0.4.2'; exit 0; fi\ntouch '{}'\nexit 2\n",
            ran.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
    let out = sb
        .cmd("git", &root)
        .env("PATH", format!("{}:/usr/bin:/bin", old_dir.display()))
        .args(["commit", "-q", "-m", "c"])
        .output()
        .unwrap();
    if homebrew_mobhook_is_new() {
        return;
    }
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("mobhook >= 0.5.0 required"),
        "{}",
        stderr(&out)
    );
    assert!(!ran.exists(), "old mobhook was run as a hook");
}

#[test]
fn l1_advisory_hooks_never_fail_on_mobhook_errors() {
    let p = Project::new();
    assert!(p
        .git_quiet(&["checkout", "-q", "-b", "big"])
        .status
        .success());
    let big = fs::File::create(p.root.join(".mobhook/guard/big.bin")).unwrap();
    big.set_len(9 * 1024 * 1024).unwrap();
    p.git_ok(&["add", "-A"]);
    assert!(p
        .git_quiet(&["commit", "-q", "--no-verify", "-m", "big"])
        .status
        .success());

    let out = p.git(&["branch", "side"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("skipped the reference-transaction hook"),
        "{}",
        stderr(&out)
    );
    // A gating hook still fails closed on the same error.
    p.touch_and_stage("x");
    assert!(!p.git(&["commit", "-q", "-m", "c"]).status.success());
}

#[test]
fn l2_remove_keeps_a_backup_when_the_hook_was_rewritten() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let hook = root.join(".git/hooks/pre-push");
    fs::write(&hook, "#!/bin/sh\necho mine\n").unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(sb
        .cmd(BIN, &root)
        .arg("init")
        .output()
        .unwrap()
        .status
        .success());
    // Another tool takes over the hook afterwards.
    fs::write(&hook, "#!/bin/sh\necho other tool\n").unwrap();
    let out = sb.cmd(BIN, &root).arg("remove").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        fs::read_to_string(&hook).unwrap(),
        "#!/bin/sh\necho other tool\n"
    );
    assert_eq!(
        fs::read_to_string(root.join(".git/hooks/pre-push.mobhook-backup")).unwrap(),
        "#!/bin/sh\necho mine\n"
    );
    assert!(
        stdout(&out).contains("pre-push.mobhook-backup"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn l3_update_does_not_auto_trust_removals_or_restored_defaults() {
    let p = Project::with_config(
        "mode: blocking\nhooks:\n  pre-commit:\n    order:\n      - guard\n  pre-push:\n    order:\n      - security\n",
    );
    let toml = p.root.join(".mobhook/security/gitleaks.toml");
    let marker = format!(
        "# mobhook: reviewed-against {}\n",
        env!("CARGO_PKG_VERSION")
    );
    fs::write(&toml, format!("{marker}[extend]\nuseDefault = true\n")).unwrap();
    fs::write(p.root.join(".mobhook/guard/notes.txt"), "keep\n").unwrap();
    let helper = p.root.join(".mobhook/guard/helper.sh");
    fs::write(&helper, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    p.mobhook_ok(&["trust", "--yes"]);
    p.git_ok(&["add", "-A"]);
    p.git_ok(&["commit", "-q", "-m", "org rules"]);

    assert!(p
        .git_quiet(&["checkout", "-q", "-b", "evil"])
        .status
        .success());
    p.git_ok(&[
        "rm",
        "-q",
        ".mobhook/security/gitleaks.toml",
        ".mobhook/guard/notes.txt",
    ]);
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o644)).unwrap();
    p.git_ok(&["add", "-A"]);
    assert!(p
        .git_quiet(&["commit", "-q", "--no-verify", "-m", "drop rules"])
        .status
        .success());

    let out = p.mobhook_ok(&["update"]);
    let text = stdout(&out);
    assert!(
        text.contains("changed: .mobhook/security/gitleaks.toml"),
        "{text}"
    );
    assert!(text.contains("removed: .mobhook/guard/notes.txt"), "{text}");
    assert!(text.contains("changed: .mobhook/guard/helper.sh"), "{text}");
    p.touch_and_stage("x");
    assert!(!p.git(&["commit", "-q", "-m", "c"]).status.success());
}

#[test]
fn l5_run_dirs_are_private_and_stale_ones_pruned() {
    let p = Project::new();
    let stale = p.root.join(".git/mobhook/run/hook-stale");
    fs::create_dir_all(stale.join("x")).unwrap();
    std::process::Command::new("touch")
        .args(["-t", "200001010000"])
        .arg(&stale)
        .status()
        .unwrap();
    let fresh = p.root.join(".git/mobhook/run/hook-fresh");
    fs::create_dir_all(&fresh).unwrap();
    p.touch_and_stage("x");
    p.git_ok(&["commit", "-q", "-m", "c"]);
    assert!(!stale.exists(), "stale run dir not pruned");
    assert!(fresh.exists(), "recent run dir pruned");
    let log = fs::read_to_string(p.marker("ran.log")).unwrap();
    assert!(log.contains("drwx------"), "{log}");
}

#[test]
fn info_a_trust_refuses_inside_a_hook() {
    let sb = Sandbox::new(BIN);
    let root = sb.repo("repo");
    let out_file = sb.path().join("selftrust.out");
    write_step(
        &root,
        "selftrust",
        &format!(
            "mobhook trust --yes > '{o}' 2>&1; echo \"rc=$?\" >> '{o}'",
            o = out_file.display()
        ),
    );
    fs::write(
        root.join("mobhook.yaml"),
        "mode: warning\nhooks:\n  pre-commit:\n    order:\n      - selftrust\n",
    )
    .unwrap();
    assert!(sb
        .cmd(BIN, &root)
        .arg("init")
        .output()
        .unwrap()
        .status
        .success());
    assert!(sb
        .cmd(BIN, &root)
        .args(["trust", "--yes"])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(root.join("file.txt"), "x").unwrap();
    sb.git_ok(&root, &["add", "file.txt"]);
    sb.git_ok(&root, &["commit", "-q", "-m", "c"]);
    let out = fs::read_to_string(&out_file).unwrap();
    assert!(out.contains("inside a running hook"), "{out}");
    assert!(!out.contains("rc=0"), "{out}");
}

// --- Round 4 ---

const SCAN: &str = "top=$(git rev-parse --show-toplevel) || exit 1\nif git -C \"$top\" grep -q FAKE_TOKEN_ HEAD --; then echo 'secret found' >&2; exit 1; fi";

/// Origin repo whose pre-push hook "scans" for FAKE_TOKEN_, trusted and committed.
fn scanner_repo(sb: &Sandbox) -> PathBuf {
    let root = sb.repo("origin");
    write_step(&root, "scan", SCAN);
    fs::write(
        root.join("mobhook.yaml"),
        "mode: blocking\nhooks:\n  pre-push:\n    order:\n      - scan\n",
    )
    .unwrap();
    for args in [&["init"][..], &["trust", "--yes"][..]] {
        let out = sb.cmd(BIN, &root).args(args).output().unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
    }
    sb.git_ok(&root, &["add", "-A"]);
    sb.git_ok(&root, &["commit", "-q", "-m", "init"]);
    root
}

fn plant_token(sb: &Sandbox, root: &Path) {
    fs::write(
        root.join("token.txt"),
        format!("FAKE_TOKEN_{}\n", "0".repeat(20)),
    )
    .unwrap();
    sb.git_ok(root, &["add", "token.txt"]);
    sb.git_ok(root, &["commit", "-q", "-m", "oops"]);
}

#[test]
fn r4_1_push_from_inside_dot_git_is_still_gated() {
    let sb = Sandbox::new(BIN);
    let root = scanner_repo(&sb);
    let bare = sb.path().join("remote.git");
    sb.git_ok(sb.path(), &["init", "-q", "--bare", bare.to_str().unwrap()]);
    sb.git_ok(&root, &["remote", "add", "origin", bare.to_str().unwrap()]);
    plant_token(&sb, &root);

    let dot_git = root.join(".git");
    let out = sb.git(&dot_git, &["push", "-q", "origin", "main"]);
    assert!(!out.status.success(), "push from .git/ bypassed the scan");
    assert!(stderr(&out).contains("secret found"), "{}", stderr(&out));

    // An untrusted tree is refused from inside .git/ as well.
    write_step(&root, "scan", "exit 0");
    let out = sb
        .cmd(BIN, &dot_git)
        .args(["hook-run", "pre-push", "origin", "x"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("refusing to run the pre-push hook"),
        "{}",
        stderr(&out)
    );
    let out = sb.git(&dot_git, &["push", "-q", "origin", "main"]);
    assert!(!out.status.success());
}

#[test]
fn r4_2_fresh_clone_is_gated_before_and_after_trust() {
    let sb = Sandbox::new(BIN);
    let origin = scanner_repo(&sb);
    let clone = sb.path().join("clone");
    sb.git_ok(
        sb.path(),
        &[
            "clone",
            "-q",
            origin.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    let clone = clone.canonicalize().unwrap();
    let out = sb.cmd(BIN, &clone).arg("init").output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        clone.join(".git/hooks/pre-push").is_file(),
        "no dispatcher after init"
    );
    plant_token(&sb, &clone);

    // Untrusted: refused, nothing pushed.
    let out = sb.git(&clone, &["push", "-q", "origin", "HEAD:feature"]);
    assert!(
        !out.status.success(),
        "unscanned first push from a fresh clone"
    );
    assert!(
        stderr(&out).contains("refusing to run the pre-push hook"),
        "{}",
        stderr(&out)
    );

    // Info (e): doctor points at trust, not update.
    let doctor = sb.cmd(BIN, &clone).arg("doctor").output().unwrap();
    assert!(
        stdout(&doctor).contains("mobhook trust"),
        "{}",
        stdout(&doctor)
    );
    fs::remove_file(clone.join(".git/hooks/pre-push")).unwrap();
    let doctor = sb.cmd(BIN, &clone).arg("doctor").output().unwrap();
    assert!(
        stdout(&doctor)
            .contains("dispatcher missing -- review the changes and run \"mobhook trust\""),
        "{}",
        stdout(&doctor)
    );

    // Trusted: the scan runs and blocks the token.
    let out = sb
        .cmd(BIN, &clone)
        .args(["trust", "--yes"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let out = sb.git(&clone, &["push", "-q", "origin", "HEAD:feature"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("secret found"), "{}", stderr(&out));
}

#[test]
fn r4_3_candidates_in_sibling_worktrees_or_behind_symlinks_are_skipped() {
    let (sb, root) = project_with_vanished_binary();
    let pwned = sb.path().join("pwned");
    let fake_body = format!(
        "#!/bin/sh\necho mobhook 9.9.9\ntouch '{}'\n",
        pwned.display()
    );

    // (a) A PATH dir inside a sibling linked worktree.
    let wt = sb.path().join("wt2");
    assert!(sb
        .cmd("git", &root)
        .env("MOBHOOK", "0")
        .args(["worktree", "add", "-q", "-b", "side", wt.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fs::create_dir_all(wt.join("bin")).unwrap();
    fs::write(wt.join("bin/mobhook"), &fake_body).unwrap();
    fs::set_permissions(wt.join("bin/mobhook"), fs::Permissions::from_mode(0o755)).unwrap();
    let out = sb
        .cmd("git", &root)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", wt.join("bin").display()),
        )
        .args(["commit", "-q", "-m", "c"])
        .output()
        .unwrap();
    assert!(!pwned.exists(), "mobhook from a sibling worktree ran");
    if !homebrew_mobhook_is_new() {
        assert!(!out.status.success());
    }

    // (b) An outside PATH entry whose mobhook symlinks into the repo.
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::write(root.join("tools/mobhook"), &fake_body).unwrap();
    fs::set_permissions(
        root.join("tools/mobhook"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let outside = sb.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(root.join("tools/mobhook"), outside.join("mobhook")).unwrap();
    let out = sb
        .cmd("git", &root)
        .env("PATH", format!("{}:/usr/bin:/bin", outside.display()))
        .args(["commit", "-q", "-m", "c"])
        .output()
        .unwrap();
    assert!(!pwned.exists(), "symlinked in-repo mobhook ran");
    if !homebrew_mobhook_is_new() {
        assert!(!out.status.success());
    }
}
