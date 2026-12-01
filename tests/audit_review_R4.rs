use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-r4-{}-{}-{nanos}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, body: &str) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `line` of every finding of `rule` in `file`, sorted.
fn lines_of(dir: &TempDir, rule: &str) -> Vec<u64> {
    let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .args([
            "--offline",
            "--include-tests",
            "--fail-on",
            "never",
            "--json",
        ])
        .arg(dir.path())
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let mut lines: Vec<u64> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == rule)
        .map(|f| f["line"].as_u64().unwrap())
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn k8s_flags_in_a_trailing_yaml_comment_are_not_reported() {
    let dir = TempDir::new();
    dir.write(
        "a.yaml",
        concat!(
            "spec:\n",
            "  securityContext: {} # {privileged: true}\n",
            "  other: {} # x, privileged: true\n",
            "  securityContext: {privileged: true} # note\n",
            "  name: \"a # b\", x: {privileged: true}\n",
            "  note: x # {hostNetwork: true}\n",
            "  y: {hostNetwork: true} # note\n",
            "  z: {} #{hostPID: true}\n",
            "  w: {hostIPC: true}# not a comment\n",
        ),
    );
    assert_eq!(lines_of(&dir, "config.privileged-container"), [4, 5]);
    assert_eq!(lines_of(&dir, "config.k8s-host-access"), [7, 9]);
}

fn node() -> Option<&'static str> {
    Command::new("node")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| "node")
}

#[test]
fn npm_packages_refuses_to_delete_a_repo_whose_name_starts_with_two_dots() {
    let Some(node) = node() else { return };
    let base = TempDir::new();
    let script = include_str!("../scripts/npm-packages.mjs");
    base.write("..checkout/scripts/npm-packages.mjs", script);
    base.write("..checkout/Cargo.toml", "version = \"1.0.0\"\n");
    base.write("..checkout/README.md", "r\n");
    base.write("..checkout/LICENSE", "l\n");
    base.write("..checkout/npm/safe-anything/package.json", "{}\n");
    for key in [
        "darwin-arm64",
        "darwin-x64",
        "linux-arm64",
        "linux-x64",
        "win32-x64",
    ] {
        let exe = if key.starts_with("win32") {
            "safe-anything.exe"
        } else {
            "safe-anything"
        };
        base.write(&format!("..checkout/bin/npm-{key}/{exe}"), "x");
    }
    let repo = base.path().join("..checkout");
    let out = Command::new(node)
        .arg(repo.join("scripts/npm-packages.mjs"))
        .arg("1.0.0")
        .arg(repo.join("bin"))
        .arg(base.path())
        .current_dir(&repo)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(repo.join("Cargo.toml").exists());
    assert!(repo.join("bin").exists());
}
