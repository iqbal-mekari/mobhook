// Shared by several test crates; not every crate uses every helper.
#![allow(dead_code)]

use std::path::PathBuf;
use tempfile::TempDir;

pub fn create_temp_git_repo() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_path_buf();
    std::process::Command::new("git")
        .args(["init"])
        .current_dir(&root)
        .output()
        .unwrap();
    std::process::Command::new("git")
        .args(["config", "user.email", "test@test.com"])
        .current_dir(&root)
        .output()
        .unwrap();
    std::process::Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(&root)
        .output()
        .unwrap();
    (dir, root)
}

/// Isolated environment for driving the real `mobhook` binary and `git`:
/// private HOME (no user/global git config or hooksPath), no system config,
/// and the freshly built mobhook first on PATH so dispatchers can find it.
pub struct Sandbox {
    pub dir: TempDir,
    pub home: PathBuf,
    pub path_env: String,
}

impl Sandbox {
    pub fn new(mobhook_bin: &str) -> Self {
        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let bin_dir = std::path::Path::new(mobhook_bin).parent().unwrap();
        // Stand-ins for the scanners the presets need, so `doctor` can pass.
        let stubs = dir.path().join("stubs");
        std::fs::create_dir_all(&stubs).unwrap();
        for tool in ["gitleaks", "mobsfscan", "semgrep", "jq", "perl", "flutter"] {
            let p = stubs.join(tool);
            std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path_env = format!(
            "{}:{}:{}",
            bin_dir.display(),
            stubs.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Sandbox {
            dir,
            home,
            path_env,
        }
    }

    pub fn path(&self) -> &std::path::Path {
        self.dir.path()
    }

    /// A command with the sandbox environment applied.
    pub fn cmd(&self, program: &str, cwd: &std::path::Path) -> std::process::Command {
        let mut c = std::process::Command::new(program);
        c.current_dir(cwd)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .env("PATH", &self.path_env)
            .env_remove("MOBHOOK")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE");
        c
    }

    pub fn git(&self, cwd: &std::path::Path, args: &[&str]) -> std::process::Output {
        self.cmd("git", cwd).args(args).output().unwrap()
    }

    /// Run git and panic with its output if it fails.
    pub fn git_ok(&self, cwd: &std::path::Path, args: &[&str]) -> std::process::Output {
        let out = self.git(cwd, args);
        assert!(
            out.status.success(),
            "git {args:?} failed:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    /// `git init` a repo on branch main at `<sandbox>/<name>`.
    pub fn repo(&self, name: &str) -> PathBuf {
        let root = self.path().join(name);
        std::fs::create_dir_all(&root).unwrap();
        self.git_ok(&root, &["init", "-q", "-b", "main"]);
        root.canonicalize().unwrap()
    }
}

pub fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}
