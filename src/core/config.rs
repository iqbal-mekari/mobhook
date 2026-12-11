use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use super::net::{archive_kind, validate_remote_url};
use super::validate::{
    is_sha256_hex, is_supported_hook_type, is_valid_hook_name, validate_remote_ref,
    SUPPORTED_HOOK_TYPES,
};

/// Hook execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookMode {
    Blocking,
    Warning,
}

/// Top-level mobhook.yaml configuration.
#[derive(Debug, Clone)]
pub struct MobhookConfig {
    pub mode: HookMode,
    pub remote: Option<RemoteConfig>,
    pub hooks: BTreeMap<String, HookConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RemoteConfig {
    pub url: String,
    #[serde(rename = "ref", default = "default_ref")]
    pub ref_: String,
    /// SHA-256 of the archive, required for .tar.gz / .tgz remotes.
    #[serde(default)]
    pub sha256: Option<String>,
}

impl RemoteConfig {
    /// URL scheme and credentials, ref syntax, and the archive checksum.
    pub fn validate(&self) -> Result<()> {
        validate_remote_url(&self.url).context("Invalid remote.url in mobhook.yaml")?;
        validate_remote_ref(&self.ref_).context("Invalid remote.ref in mobhook.yaml")?;
        if let Some(sha) = &self.sha256 {
            if !is_sha256_hex(sha) {
                anyhow::bail!("Invalid remote.sha256 in mobhook.yaml: expected 64 hex characters");
            }
        }
        let is_archive = archive_kind(&self.url).context("Invalid remote.url in mobhook.yaml")?;
        if is_archive.is_some() && self.sha256.is_none() {
            anyhow::bail!(
                "remote.sha256 is required for archive remotes (.tar.gz/.tgz) in mobhook.yaml: \
                 set it to the SHA-256 of the archive (e.g. `shasum -a 256 rules.tar.gz`)"
            );
        }
        Ok(())
    }

    pub fn is_archive(&self) -> bool {
        matches!(archive_kind(&self.url), Ok(Some(_)))
    }
}

fn default_ref() -> String {
    "main".to_string()
}

#[derive(Debug, Clone)]
pub struct HookConfig {
    pub order: Vec<HookEntry>,
}

/// A single entry in a hook's order list.
#[derive(Debug, Clone, PartialEq)]
pub struct HookEntry {
    pub name: String,
    pub mode: Option<HookMode>,
}

impl HookEntry {
    pub fn effective_mode(&self, global: HookMode) -> HookMode {
        self.mode.unwrap_or(global)
    }
}

// --- Serde deserialization helpers ---

#[derive(Deserialize)]
#[serde(untagged)]
enum RawOrderEntry {
    Short(String),
    Long { name: String, mode: Option<String> },
}

#[derive(Deserialize)]
struct RawHookConfig {
    order: Vec<RawOrderEntry>,
}

#[derive(Deserialize)]
struct RawConfig {
    #[serde(default = "default_mode")]
    mode: String,
    remote: Option<RemoteConfig>,
    #[serde(default)]
    hooks: BTreeMap<String, RawHookConfig>,
}

fn default_mode() -> String {
    "blocking".to_string()
}

fn parse_hook_mode(s: &str) -> Option<HookMode> {
    match s.trim().to_lowercase().as_str() {
        "warning" | "warn" => Some(HookMode::Warning),
        "blocking" | "block" => Some(HookMode::Blocking),
        _ => None,
    }
}

impl MobhookConfig {
    /// Parse from a YAML string.
    pub fn parse(yaml_str: &str) -> Result<Self> {
        let raw: RawConfig =
            serde_yaml::from_str(yaml_str).context("Failed to parse mobhook.yaml")?;

        let mode = parse_hook_mode(&raw.mode).unwrap_or(HookMode::Blocking);

        let mut hooks = BTreeMap::new();
        for (hook_type, raw_hook) in raw.hooks {
            let mut order = Vec::new();
            for entry in raw_hook.order {
                match entry {
                    RawOrderEntry::Short(name) => {
                        order.push(HookEntry { name, mode: None });
                    }
                    RawOrderEntry::Long { name, mode } => {
                        let entry_mode = match mode.as_deref() {
                            None => None,
                            Some(m) => Some(parse_hook_mode(m).with_context(|| {
                                format!(
                                    "Invalid mode {m:?} for step {name:?} under {hook_type:?}: \
                                     use \"blocking\" or \"warning\""
                                )
                            })?),
                        };
                        order.push(HookEntry {
                            name,
                            mode: entry_mode,
                        });
                    }
                }
            }
            hooks.insert(hook_type, HookConfig { order });
        }

        let config = MobhookConfig {
            mode,
            remote: raw.remote,
            hooks,
        };
        config.validate()?;
        Ok(config)
    }

    /// Reject anything that would be unsafe to turn into files or shell code:
    /// unknown hook types, malformed step names and insecure remote URLs.
    pub fn validate(&self) -> Result<()> {
        for (hook_type, hook) in &self.hooks {
            if !is_supported_hook_type(hook_type) {
                anyhow::bail!(
                    "Unsupported hook type {hook_type:?} in mobhook.yaml. Supported: {}",
                    SUPPORTED_HOOK_TYPES.join(", ")
                );
            }
            for entry in &hook.order {
                if !is_valid_hook_name(&entry.name) {
                    anyhow::bail!(
                        "Invalid step name {:?} under '{hook_type}'. Use lowercase alphanumeric characters and hyphens only (e.g. lint-check, run-tests).",
                        entry.name
                    );
                }
                // .mobhook/<hook-type> is the generated hook file, so a step
                // directory with the same name would collide with it.
                if is_supported_hook_type(&entry.name) {
                    anyhow::bail!(
                        "Invalid step name {:?} under '{hook_type}': it is a git hook type name; choose another name",
                        entry.name
                    );
                }
            }
        }

        if let Some(remote) = &self.remote {
            remote.validate()?;
        }

        Ok(())
    }

    /// Load from a file path.
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        Self::parse(&content)
    }

    /// All preset names referenced in any hook's order list.
    pub fn installed_presets(&self) -> HashSet<String> {
        self.hooks
            .values()
            .flat_map(|h| h.order.iter().map(|e| e.name.clone()))
            .collect()
    }

    /// Generate the default mobhook.yaml template.
    pub fn default_yaml() -> String {
        r#"# mobhook.yaml - Git hooks configuration
# Docs: https://github.com/iqbal-mekari/mobhook
#
# Hooks directory: .mobhook/ (committed to git, shared with your team)
# Run `mobhook update` to regenerate hooks after editing this file.

# Global hook execution mode: "blocking" (default) or "warning"
# - blocking: exit 1 and abort the git operation on any hook failure
# - warning: print a warning and continue (non-blocking); a missing or
#   non-executable step script (exit 126/127) still blocks
# Per-entry mode can override this globally (see hooks section below).
mode: blocking

# Optional: sync preset rules from a remote git repo (used by `mobhook fetch`).
# Pin ref to a full commit SHA; branch and tag names can move.
# remote:
#   url: https://github.com/your-org/mobhook-rules.git
#   ref: 0123456789abcdef0123456789abcdef01234567
# Archive remotes (.tar.gz/.tgz) must also pin the archive checksum:
#   sha256: <64 hex characters>

# Hook definitions - each key is a git hook type.
# Short form (string, inherits global mode) or long form (mapping with per-entry mode).
hooks:
  pre-commit:
    order: []
    # Example long form:
    # order:
    #   - name: security
    #     mode: warning
    #   - custom-hook-script

  commit-msg:
    order: []

  pre-push:
    order:
      - name: security
        mode: blocking
"#
        .to_string()
    }
}
