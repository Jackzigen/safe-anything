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
            "safe-anything-s3-{}-{}-{nanos}",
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
fn npm_packages_refuses_an_out_dir_that_contains_a_platform_binary() {
    if !has_node() {
        return;
    }
    let base = TempDir::new();
    make_repo(&base, "checkout");
    let repo = base.path().join("checkout");
    let out_dir = repo.join("bin/npm-linux-x64");
    let out = run(&repo, &repo.join("bin"), &out_dir);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out_dir.join("safe-anything").exists());
}

#[test]
fn npm_packages_builds_into_an_out_dir_that_does_not_exist_yet() {
    if !has_node() {
        return;
    }
    let base = TempDir::new();
    make_repo(&base, "checkout");
    let repo = base.path().join("checkout");
    let out_dir = base.path().join("fresh/nested/out");
    let out = run(&repo, &repo.join("bin"), &out_dir);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out_dir.join("safe-anything/package.json").exists());
}

#[cfg(unix)]
#[test]
fn npm_packages_refuses_an_out_dir_reached_through_a_symlinked_parent() {
    if !has_node() {
        return;
    }
    let base = TempDir::new();
    make_repo(&base, "home/checkout");
    let home = base.path().join("home");
    let alias = base.path().join("alias");
    std::os::unix::fs::symlink(&home, &alias).unwrap();
    let repo = home.join("checkout");
    let out = run(&repo, &repo.join("bin"), &alias.join("checkout"));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(repo.join("Cargo.toml").exists());
    let out = run(
        &repo,
        &repo.join("bin"),
        &alias.join("checkout/missing/out"),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}
