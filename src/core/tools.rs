use anyhow::{Context, Result};
use std::path::PathBuf;
use std::process::Command;

/// Scanners used by the bundled presets, with an accurate install hint.
/// mobhook itself never installs them: the security preset script offers an
/// interactive install the first time it runs without them.
pub const TOOL_HINTS: &[(&str, &str)] = &[
    (
        "gitleaks",
        "install it (e.g. `brew install gitleaks`); the security preset offers to install it interactively when it runs",
    ),
    (
        "mobsfscan",
        "install it (e.g. `pipx install mobsfscan`); the security preset offers to install it interactively when it runs",
    ),
    (
        "flutter",
        "needed by the flutter-test preset: https://flutter.dev/docs/get-started/install",
    ),
];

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

/// Check if a tool is available on PATH or in ~/.mobhook/bin/.
pub fn find_tool(name: &str) -> Option<PathBuf> {
    if let Ok(bin_dir) = mobhook_bin_dir() {
        let cached = bin_dir.join(name);
        if cached.exists() {
            return Some(cached);
        }
    }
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
    fn f17_hints_do_not_promise_auto_install() {
        for (name, hint) in TOOL_HINTS {
            assert!(!hint.contains("auto-"), "{name}: {hint}");
            assert!(!hint.contains("on first use"), "{name}: {hint}");
        }
    }
}
