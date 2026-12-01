use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicUsize = AtomicUsize::new(0);

const KEYS: [&str; 5] = [
    "darwin-arm64",
    "darwin-x64",
    "linux-arm64",
    "linux-x64",
    "win32-x64",
];

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-s4-{}-{}-{nanos}",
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

fn has_node() -> bool {
    Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn exe_of(key: &str) -> &'static str {
    if key.starts_with("win32") {
        "safe-anything.exe"
    } else {
        "safe-anything"
    }
}

fn make_repo(base: &TempDir, name: &str) {
    let script = include_str!("../scripts/npm-packages.mjs");
    base.write(&format!("{name}/scripts/npm-packages.mjs"), script);
    base.write(&format!("{name}/Cargo.toml"), "version = \"1.0.0\"\n");
    base.write(&format!("{name}/README.md"), "r\n");
    base.write(&format!("{name}/LICENSE"), "l\n");
    base.write(&format!("{name}/npm/safe-anything/package.json"), "{}\n");
    for key in KEYS {
        base.write(&format!("{name}/bin/npm-{key}/{}", exe_of(key)), "x");
    }
}

fn run(repo: &Path, bin: &Path, out: &Path) -> Output {
    Command::new("node")
        .arg(repo.join("scripts/npm-packages.mjs"))
        .arg("1.0.0")
        .arg(bin)
        .arg(out)
        .current_dir(repo)
        .output()
        .unwrap()
}

#[test]
fn npm_packages_refuses_an_out_dir_that_holds_the_package_template() {
    if !has_node() {
        return;
    }
    let base = TempDir::new();
    make_repo(&base, "checkout");
    let repo = base.path().join("checkout");
    for out_dir in [repo.join("npm"), repo.join("npm/safe-anything")] {
        let out = run(&repo, &repo.join("bin"), &out_dir);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(repo.join("npm/safe-anything/package.json").exists());
    }
}

#[test]
fn npm_packages_still_builds_beside_the_package_template() {
    if !has_node() {
        return;
    }
    let base = TempDir::new();
    make_repo(&base, "checkout");
    let repo = base.path().join("checkout");
    for out_dir in [
        repo.join("npm-out"),
        repo.join("target/npm/missing/out"),
        base.path().join("elsewhere"),
    ] {
        let out = run(&repo, &repo.join("bin"), &out_dir);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(out_dir.join("safe-anything/package.json").exists());
    }
    assert!(repo.join("npm/safe-anything/package.json").exists());
}
