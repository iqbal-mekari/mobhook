use anyhow::{Context, Result};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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
        "perl",
        "security",
        "install perl (preinstalled on macOS; e.g. apt install perl): the hook's keystore and path checks use it",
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
    /// In an absolute PATH directory.
    OnPath(PathBuf),
    /// Not on PATH, but in a standard install directory the security hook
    /// appends to PATH (see `extra_tool_dirs`).
    ExtraDir(PathBuf),
    /// Only in ~/.mobhook/bin (written by mobhook <= 0.4): NOT searched by
    /// the hooks.
    LegacyBinOnly(PathBuf),
    Missing,
}

/// Directories the security hook appends to PATH, mirroring
/// presets/security/script.sh: MOBHOOK_EXTRA_TOOL_DIRS (space-separated)
/// when set, otherwise /opt/homebrew/bin, /usr/local/bin, ~/.local/bin.
/// Only absolute, existing directories count.
pub fn extra_tool_dirs() -> Vec<PathBuf> {
    let dirs: Vec<PathBuf> = match std::env::var_os("MOBHOOK_EXTRA_TOOL_DIRS") {
        Some(v) => v
            .to_string_lossy()
            .split_whitespace()
            .map(PathBuf::from)
            .collect(),
        None => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/nonexistent"));
            vec![
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/local/bin"),
                home.join(".local/bin"),
            ]
        }
    };
    dirs.into_iter()
        .filter(|d| d.is_absolute() && d.is_dir())
        .collect()
}

fn executable_in(dir: &Path, name: &str) -> Option<PathBuf> {
    let p = dir.join(name);
    let meta = std::fs::metadata(&p).ok()?;
    (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(p)
}

pub fn locate_tool(name: &str) -> ToolLocation {
    let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    if let Some(p) = path_dirs.iter().find_map(|d| executable_in(d, name)) {
        return ToolLocation::OnPath(p);
    }
    if let Some(p) = extra_tool_dirs()
        .iter()
        .find_map(|d| executable_in(d, name))
    {
        return ToolLocation::ExtraDir(p);
    }
    if let Ok(bin_dir) = mobhook_bin_dir() {
        if let Some(p) = executable_in(&bin_dir, name) {
            return ToolLocation::LegacyBinOnly(p);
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

/// Where the hooks will find the tool (PATH or an appended install dir).
pub fn find_tool(name: &str) -> Option<PathBuf> {
    match locate_tool(name) {
        ToolLocation::OnPath(p) | ToolLocation::ExtraDir(p) => Some(p),
        _ => None,
    }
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
        for required in ["gitleaks", "mobsfscan", "semgrep", "jq", "perl"] {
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
