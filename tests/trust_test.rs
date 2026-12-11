//! F4 trust model: hooks run through untracked dispatchers that verify
//! .mobhook/ against a per-worktree trusted manifest before running anything.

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
";

struct Project {
    sb: Sandbox,
    root: PathBuf,
}

impl Project {
    /// Repo with a trusted custom `guard` step that appends to `ran.log`, initialised and committed.
    fn new() -> Self {
        let sb = Sandbox::new(BIN);
        let root = sb.repo("repo");
        let p = Project { sb, root };
        let log = p.marker("ran.log");
        write_step(
            &p.root,
            "guard",
            &format!("echo \"$0\" >> '{}'", log.display()),
        );
        fs::write(p.root.join("mobhook.yaml"), CONFIG).unwrap();
        p.mobhook_ok(&["init"]);
        p.git_ok(&["add", "-A"]);
        p.git_ok(&["commit", "-q", "-m", "init"]);
        p
    }

    fn marker(&self, name: &str) -> PathBuf {
        self.sb.path().join(name)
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

    /// Commit an attacker change to guard/script.sh on branch `evil`
    /// (hooks skipped), then go back to main.
    fn make_evil_branch(&self) -> PathBuf {
        let pwned = self.marker("pwned");
        self.git_ok(&["checkout", "-q", "-b", "evil"]);
        write_step(&self.root, "guard", &format!("touch '{}'", pwned.display()));
        self.git_ok(&["add", "-A"]);
        self.git_ok(&["commit", "-q", "--no-verify", "-m", "evil"]);
        let out = self
            .sb
            .cmd("git", &self.root)
            .env("MOBHOOK", "0")
            .args(["checkout", "-q", "main"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        pwned
    }
}

fn write_step(root: &Path, name: &str, body: &str) {
    let path = root.join(".mobhook").join(name).join("script.sh");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("#!/bin/bash\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn hooks_path(p: &Project) -> String {
    stdout(&p.git(&["config", "core.hooksPath"]))
        .trim()
        .to_string()
}

#[test]
fn f4_hooks_path_points_at_untracked_dispatchers() {
    let p = Project::new();
    let expected = p.root.join(".git/mobhook/hooks");
    assert_eq!(Path::new(&hooks_path(&p)), expected);
    for hook in ["pre-commit", "pre-push", "post-checkout"] {
        let d = fs::read_to_string(expected.join(hook)).unwrap();
        assert!(d.contains(&format!("mobhook hook-run {hook}")), "{d}");
    }
    assert!(
        p.marker("ran.log").exists(),
        "trusted guard ran on the init commit"
    );
    // The dispatchers are not part of the tracked tree.
    let tracked = stdout(&p.git(&["ls-files"]));
    assert!(!tracked.contains("mobhook/hooks"), "{tracked}");
}

#[test]
fn f4_untrusted_branch_hooks_refuse_to_run() {
    let p = Project::new();
    let pwned = p.make_evil_branch();

    // post-checkout runs right after switching to the attacker's branch.
    let out = p.git(&["checkout", "-q", "evil"]);
    assert!(!out.status.success(), "post-checkout must fail closed");
    let err = stderr(&out);
    assert!(
        err.contains("refusing to run the post-checkout hook"),
        "{err}"
    );
    assert!(err.contains("changed: .mobhook/guard/script.sh"), "{err}");
    assert!(err.contains("mobhook trust"), "{err}");
    assert!(!pwned.exists(), "attacker script ran on checkout");

    // pre-commit
    fs::write(p.root.join("file.txt"), "x").unwrap();
    p.git_ok(&["add", "file.txt"]);
    let out = p.git(&["commit", "-q", "-m", "c"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("refusing to run the pre-commit hook"));
    assert!(!pwned.exists(), "attacker script ran on commit");

    // pre-push
    let bare = p.sb.path().join("remote.git");
    p.sb.git_ok(
        p.sb.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    p.git_ok(&["remote", "add", "origin", bare.to_str().unwrap()]);
    let out = p.git(&["push", "-q", "origin", "evil"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("refusing to run the pre-push hook"));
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
    let out = p.mobhook_ok(&["trust", "--yes"]);
    assert!(stdout(&out).contains(".mobhook/guard/script.sh"));
    p.git_ok(&["commit", "-q", "-m", "c"]);
    assert!(pwned.exists(), "trusted hook should run");
}

#[test]
fn f4_trust_without_yes_refuses_non_interactively() {
    let p = Project::new();
    p.make_evil_branch();
    p.sb.cmd("git", &p.root)
        .env("MOBHOOK", "0")
        .args(["checkout", "-q", "evil"])
        .output()
        .unwrap();
    let out = p.mobhook_in(&p.root, &["trust"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--yes"), "{}", stderr(&out));
}

#[test]
fn f4_mobhook_zero_skips_hooks_with_one_stderr_line() {
    let p = Project::new();
    let pwned = p.make_evil_branch();
    let out =
        p.sb.cmd("git", &p.root)
            .env("MOBHOOK", "0")
            .args(["checkout", "-q", "evil"])
            .output()
            .unwrap();
    assert!(out.status.success());
    let err = stderr(&out);
    assert_eq!(
        err.lines().filter(|l| l.contains("mobhook")).count(),
        1,
        "{err}"
    );
    assert!(
        err.contains("MOBHOOK=0, skipping post-checkout hook"),
        "{err}"
    );
    assert!(!pwned.exists());
}

#[test]
fn f4_missing_mobhook_binary_fails_closed() {
    let p = Project::new();
    let before = fs::read_to_string(p.marker("ran.log")).unwrap();
    fs::write(p.root.join("file.txt"), "x").unwrap();
    p.git_ok(&["add", "file.txt"]);
    let out =
        p.sb.cmd("git", &p.root)
            .env("PATH", "/usr/bin:/bin")
            .args(["commit", "-q", "-m", "c"])
            .output()
            .unwrap();
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not on PATH"), "{}", stderr(&out));
    assert_eq!(fs::read_to_string(p.marker("ran.log")).unwrap(), before);
}

#[test]
fn f4_linked_worktree_adopts_identical_trust_and_verifies_changes() {
    let p = Project::new();
    let pwned = p.make_evil_branch();

    // Same .mobhook/ content as the trusted main worktree: hooks just run.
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
    let before = fs::read_to_string(p.marker("ran.log")).unwrap();
    fs::write(wt.join("file.txt"), "x").unwrap();
    p.sb.git_ok(&wt, &["add", "file.txt"]);
    p.sb.git_ok(&wt, &["commit", "-q", "-m", "wt"]);
    let after = fs::read_to_string(p.marker("ran.log")).unwrap();
    assert!(
        after.len() > before.len(),
        "guard did not run in the worktree"
    );
    assert!(after.contains(wt.to_str().unwrap()), "{after}");

    // A local edit in the worktree needs its own trust.
    write_step(&wt, "guard", &format!("touch '{}'", pwned.display()));
    fs::write(wt.join("file.txt"), "y").unwrap();
    p.sb.git_ok(&wt, &["add", "file.txt"]);
    let out = p.sb.git(&wt, &["commit", "-q", "-m", "wt2"]);
    assert!(!out.status.success());
    assert!(!pwned.exists());
    let out = p.mobhook_in(&wt, &["trust", "--yes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    p.sb.git_ok(&wt, &["commit", "-q", "-m", "wt2"]);
    assert!(pwned.exists());
    fs::remove_file(&pwned).unwrap();

    // The main worktree's trust is unaffected by the worktree's trust.
    fs::write(p.root.join("file.txt"), "z").unwrap();
    p.git_ok(&["add", "file.txt"]);
    p.git_ok(&["commit", "-q", "-m", "main"]);
    assert!(!pwned.exists());

    // A worktree created on the attacker's branch fails closed.
    let wt2 = p.sb.path().join("wt2");
    let out = p.git(&["worktree", "add", "-q", wt2.to_str().unwrap(), "evil"]);
    assert!(!out.status.success(), "post-checkout must refuse");
    assert!(
        stderr(&out).contains("no trusted manifest"),
        "{}",
        stderr(&out)
    );
    assert!(!pwned.exists());
}

#[test]
fn f4_legacy_hooks_path_is_migrated_by_update() {
    let p = Project::new();
    p.git_ok(&["config", "core.hooksPath", ".mobhook"]);
    let out = p.mobhook_in(&p.root, &["doctor"]);
    assert!(!out.status.success());
    assert!(stdout(&out).contains("legacy setup"), "{}", stdout(&out));

    p.mobhook_ok(&["update"]);
    assert_eq!(
        Path::new(&hooks_path(&p)),
        p.root.join(".git/mobhook/hooks")
    );
}

#[test]
fn f4_remove_deletes_dispatchers_and_manifest() {
    let p = Project::new();
    assert!(p.root.join(".git/mobhook/trusted.manifest").is_file());
    p.mobhook_ok(&["remove"]);
    assert!(!p.root.join(".git/mobhook").exists());
    assert!(!p.git(&["config", "core.hooksPath"]).status.success());
}

#[test]
fn f4_new_files_and_symlinks_are_not_trusted() {
    let p = Project::new();
    // A new, unreviewed file anywhere in .mobhook/ blocks the hooks.
    fs::write(p.root.join(".mobhook/guard/helper.sh"), "echo planted").unwrap();
    fs::write(p.root.join("file.txt"), "x").unwrap();
    p.git_ok(&["add", "file.txt"]);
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
