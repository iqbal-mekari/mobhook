use anyhow::{Context, Result};
use std::path::PathBuf;
use std::process::Command;

/// Tools a bundled preset needs on PATH: (tool, preset, install hint).
/// mobhook never installs them, and neither does the preset: the security
/// hook blocks the push and prints the install command when one is missing.
pub const PRESET_TOOLS: &[(&str, &str, &str)] = &[
    ("gitleaks", "security", "brew install gitleaks"),
    ("mobsfscan", "security", "pipx install mobsfscan"),
    (
        "semgrep",
        "security",
        "pipx install semgrep (mobsfscan runs it)",
    ),
    (
        "jq",
        "security",
        "brew install jq (the hook and the CI scan read reports with it)",
    ),
    (
        "flutter",
        "flutter-test",
        "https://flutter.dev/docs/get-started/install",
    ),
];

/// Where a tool was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolLocation {
    /// On PATH, at this absolute path: the hooks will find it.
    OnPath(PathBuf),
    /// Only in ~/.mobhook/bin (written by mobhook <= 0.4): NOT on PATH, so
    /// the hooks will not find it.
    LegacyBinOnly(PathBuf),
    Missing,
}

pub fn locate_tool(name: &str) -> ToolLocation {
    if let Some(p) = which(name) {
        return ToolLocation::OnPath(p);
    }
    if let Ok(bin_dir) = mobhook_bin_dir() {
        let cached = bin_dir.join(name);
        if cached.is_file() {
            return ToolLocation::LegacyBinOnly(cached);
        }
    }
    ToolLocation::Missing
}

/// ~/.mobhook for the given home dir. Without a home dir we fail closed rather
/// than fall back to a shared, world-writable location such as /tmp.
pub fn mobhook_home_from(home: Option<PathBuf>) -> Result<PathBuf> {
    let home = home.context(
        "Cannot determine your home directory (set $HOME); refusing to fall back to a shared temp dir",
    )?;
    Ok(home.join(".mobhook"))
}

/// Directory where earlier mobhook versions cached downloaded tool binaries.
pub fn mobhook_bin_dir() -> Result<PathBuf> {
    Ok(mobhook_home_from(dirs::home_dir())?.join("bin"))
}

/// The tool's absolute path on PATH, if any.
pub fn find_tool(name: &str) -> Option<PathBuf> {
    which(name)
}

/// Find a binary on PATH.
fn which(name: &str) -> Option<PathBuf> {
    Command::new("which")
        .arg(name)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_home_dir_fails_closed() {
        let err = mobhook_home_from(None).unwrap_err().to_string();
        assert!(err.contains("home directory"));
        assert!(!err.contains("/tmp"));
        assert_eq!(
            mobhook_home_from(Some(PathBuf::from("/home/u"))).unwrap(),
            PathBuf::from("/home/u/.mobhook")
        );
    }

    #[test]
    fn f17_hints_do_not_promise_any_install() {
        for (name, _, hint) in PRESET_TOOLS {
            for bad in ["auto-", "on first use", "offers", "interactive"] {
                assert!(!hint.contains(bad), "{name}: {hint}");
            }
        }
        let names: Vec<&str> = PRESET_TOOLS.iter().map(|t| t.0).collect();
        for required in ["gitleaks", "mobsfscan", "semgrep", "jq"] {
            assert!(names.contains(&required), "{required}");
        }
    }

    #[test]
    fn f17_legacy_bin_is_not_reported_as_available() {
        // `which` runs against the real PATH; a name that cannot exist.
        assert_eq!(
            locate_tool("mobhook-no-such-tool-xyz"),
            ToolLocation::Missing
        );
    }
}
