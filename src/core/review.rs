//! Content diffs shown before the user trusts something. They are produced
//! by mobhook itself (git's diff engine on private temp files, with
//! attributes, textconv and external diff drivers disabled), so a branch
//! cannot hide a change with `.gitattributes` such as `/.mobhook/** -diff`.

use anyhow::{Context, Result};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Lines shown per file before truncating.
pub const MAX_LINES_PER_FILE: usize = 200;

/// Unified diff of `old` -> `new` (None = file absent), with terminal control
/// characters escaped. Returns only hunk lines, truncated to `max_lines`.
pub fn content_diff(
    old: Option<&[u8]>,
    new: Option<&[u8]>,
    max_lines: usize,
) -> Result<Vec<String>> {
    let tmp = tempfile::Builder::new()
        .prefix("mobhook-review-")
        .tempdir()
        .context("Failed to create temp dir for diff")?;
    let side = |name: &str, data: Option<&[u8]>| -> Result<String> {
        match data {
            Some(d) => {
                fs::write(tmp.path().join(name), d)?;
                Ok(name.to_string())
            }
            None => Ok("/dev/null".to_string()),
        }
    };
    let a = side("trusted", old)?;
    let b = side("current", new)?;
    let out = Command::new("git")
        .current_dir(tmp.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_EXTERNAL_DIFF")
        .args([
            "-c",
            "core.attributesFile=/dev/null",
            "diff",
            "--no-index",
            "--text",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--unified=3",
            "--",
        ])
        .arg(&a)
        .arg(&b)
        .output()
        .context("Failed to run git diff")?;
    // --no-index exits 1 when the files differ.
    if !matches!(out.status.code(), Some(0) | Some(1)) {
        anyhow::bail!(
            "git diff failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let hunks: Vec<String> = text
        .lines()
        .skip_while(|l| !l.starts_with("@@"))
        .map(sanitize)
        .collect();
    Ok(truncate(hunks, max_lines))
}

fn truncate(mut lines: Vec<String>, max: usize) -> Vec<String> {
    if lines.len() > max {
        let more = lines.len() - max;
        lines.truncate(max);
        lines.push(format!("... ({more} more line(s) not shown)"));
    }
    lines
}

/// Escape control characters (ANSI escapes, carriage returns) and invisible
/// Unicode format characters (bidi overrides/isolates, zero-width chars) so
/// reviewed content cannot rewrite or reorder what the terminal shows.
pub fn sanitize(line: &str) -> String {
    let mut s = String::with_capacity(line.len());
    for c in line.chars() {
        if c != '\t' && c.is_control() {
            s.push_str(&c.escape_default().to_string());
        } else if is_format_char(c) {
            s.push_str(&format!("<U+{:04X}>", c as u32));
        } else {
            s.push(c);
        }
    }
    s
}

/// Unicode general category Cf (format), which includes the bidi controls
/// used in "Trojan Source" attacks, plus line/paragraph separators.
pub fn is_format_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// git attributes that apply to `paths` (e.g. `diff: unset` from a
/// `.gitattributes` line `/.mobhook/** -diff`), as warning lines.
pub fn attribute_warnings(project_root: &Path, paths: &[String]) -> Vec<String> {
    if paths.is_empty() {
        return Vec::new();
    }
    let mut input = Vec::new();
    for p in paths {
        input.extend_from_slice(p.as_bytes());
        input.push(0);
    }
    let child = Command::new("git")
        .arg("-C")
        .arg(project_root)
        .args(["check-attr", "-a", "-z", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return Vec::new();
    };
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(&input);
    }
    let Ok(out) = child.wait_with_output() else {
        return Vec::new();
    };
    let fields: Vec<String> = out
        .stdout
        .split(|b| *b == 0)
        .map(|f| sanitize(&String::from_utf8_lossy(f)))
        .collect();
    fields
        .as_chunks::<3>()
        .0
        .iter()
        .map(|[path, attr, value]| format!("  {path}: {attr}={value}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_shows_changes_and_escapes_control_chars() {
        let lines = content_diff(Some(b"echo safe\n"), Some(b"echo \x1b[2Kevil\n"), 50).unwrap();
        assert!(lines.iter().any(|l| l == "-echo safe"), "{lines:?}");
        assert!(
            lines.iter().any(|l| l.contains("\\u{1b}[2Kevil")),
            "{lines:?}"
        );
        assert!(lines.iter().all(|l| !l.contains('\x1b')));
    }

    #[test]
    fn l4_bidi_and_zero_width_chars_are_shown_escaped() {
        let s = sanitize("a\u{2066}b\u{202E}c\u{200B}d\u{FEFF}e");
        assert_eq!(s, "a<U+2066>b<U+202E>c<U+200B>d<U+FEFF>e");
        let lines = content_diff(Some(b"x\n"), Some("if admin \u{2067}\n".as_bytes()), 20).unwrap();
        assert!(lines.iter().any(|l| l.contains("<U+2067>")), "{lines:?}");
        assert!(lines.iter().all(|l| !l.contains('\u{2067}')));
    }

    #[test]
    fn diff_handles_added_files_and_truncates() {
        let body: String = (0..50).map(|i| format!("line {i}\n")).collect();
        let lines = content_diff(None, Some(body.as_bytes()), 10).unwrap();
        assert_eq!(lines.len(), 11);
        assert!(lines.last().unwrap().contains("more line"));
    }
}
