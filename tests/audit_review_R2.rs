use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_safe-anything");

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-review-r2-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, contents: impl AsRef<[u8]>) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = Command::new("chmod")
            .args(["-R", "u+rwx"])
            .arg(&self.0)
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cmd() -> Command {
    let mut c = Command::new(BIN);
    c.env("NO_COLOR", "1");
    c
}

fn dead_proxy(c: &mut Command) -> &mut Command {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        c.env(key, "http://127.0.0.1:9");
    }
    c.env_remove("NO_PROXY").env_remove("no_proxy")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", stdout(out)))
}

#[test]
fn a_binary_lockfile_is_not_a_clean_dependency_check() {
    let dir = Tmp::new();
    dir.write("package-lock.json", b"{\"lockfileVersion\":3}\0\0\0");
    let out = dead_proxy(&mut cmd())
        .arg(dir.path())
        .arg("--json")
        .output()
        .unwrap();
    let report = json_out(&out);
    assert_eq!(
        report["lockfiles_binary"],
        json!(["package-lock.json"]),
        "{report}"
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("lockfile"), "{}", stderr(&out));
    assert_eq!(
        report["incomplete"],
        json!(["1 lockfile was not checked for vulnerable dependencies: package-lock.json"]),
        "{report}"
    );
    let offline = cmd()
        .arg(dir.path())
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    assert_eq!(offline.status.code(), Some(0), "{}", stderr(&offline));
    assert!(json_out(&offline).get("incomplete").is_none());
}

#[cfg(unix)]
fn as_unprivileged(args: &[&std::ffi::OsStr], envs: &[(&str, &str)]) -> Option<Output> {
    let bindir = Tmp::new();
    let bin = bindir.path().join("sa-bin");
    std::fs::copy(BIN, &bin).unwrap();
    let root = Command::new("id").arg("-u").output().unwrap().stdout == b"0\n";
    for _ in 0..20 {
        let mut c = if root {
            if Command::new("setpriv").arg("--help").output().is_err() {
                return None;
            }
            let mut c = Command::new("setpriv");
            c.args(["--reuid=65534", "--regid=65534", "--clear-groups"])
                .arg(&bin);
            c
        } else {
            Command::new(&bin)
        };
        let out = c
            .args(args)
            .envs(envs.iter().copied())
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        if !String::from_utf8_lossy(&out.stderr).contains("Text file busy") {
            return Some(out);
        }
    }
    None
}

#[cfg(unix)]
fn chmod(mode: &str, path: &Path) {
    assert!(
        Command::new("chmod")
            .arg(mode)
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

#[cfg(unix)]
#[test]
fn a_tracked_ignored_file_that_cannot_be_statted_is_unreadable_not_skipped() {
    let git = |dir: &Path, args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    let dir = Tmp::new();
    dir.write(".gitignore", "ignored/\n");
    dir.write("ignored/x.js", "eval(x)\n");
    dir.write("ok.js", "var a = 1;\n");
    if !git(dir.path(), &["init", "-q"]) || !git(dir.path(), &["add", "-f", "."]) {
        eprintln!("skipped: no git");
        return;
    }
    chmod("000", &dir.path().join("ignored"));
    chmod("755", dir.path());
    let Some(out) = as_unprivileged(
        &[
            dir.path().as_os_str(),
            "--offline".as_ref(),
            "--json".as_ref(),
        ],
        &[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "safe.directory"),
            ("GIT_CONFIG_VALUE_0", "*"),
        ],
    ) else {
        eprintln!("skipped: root without setpriv");
        return;
    };
    let report = json_out(&out);
    assert_eq!(report["unreadable"], json!(["ignored/x.js"]), "{report}");
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn a_tracked_ignored_file_deleted_from_the_tree_is_not_reported() {
    let dir = Tmp::new();
    dir.write(".gitignore", "ignored/\n");
    dir.write("ignored/x.js", "eval(x)\n");
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    if !git(&["init", "-q"]) || !git(&["add", "-f", "."]) {
        eprintln!("skipped: no git");
        return;
    }
    std::fs::remove_dir_all(dir.path().join("ignored")).unwrap();
    let out = cmd()
        .arg(dir.path())
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    let report = json_out(&out);
    assert!(report["unreadable"].is_null(), "{report}");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[cfg(unix)]
fn with_fake_git(script: &str) -> (Tmp, std::ffi::OsString) {
    use std::os::unix::fs::PermissionsExt;
    let bin = Tmp::new();
    bin.write("git", script);
    let file = bin.path().join("git");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut paths = vec![bin.path().to_path_buf()];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let path = std::env::join_paths(paths).unwrap();
    (bin, path)
}

#[cfg(unix)]
#[test]
fn a_git_failure_inside_a_repository_makes_the_scan_incomplete() {
    let dir = Tmp::new();
    dir.write("a.js", "var a = 1;\n");
    let (_bin, path) = with_fake_git("#!/bin/sh\necho 'fatal: index file corrupt' >&2\nexit 128\n");
    let run = |extra: &[&str]| {
        cmd()
            .env("PATH", &path)
            .arg(dir.path())
            .args(["--offline", "--json"])
            .args(extra)
            .output()
            .unwrap()
    };
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(stderr(&out).contains("git"), "{}", stderr(&out));
    assert!(stdout(&out).contains("tracked"), "{}", stdout(&out));
    assert_eq!(run(&["--fail-on", "never"]).status.code(), Some(0));
    let base = dir.path().join("baseline.json");
    let out = cmd()
        .env("PATH", &path)
        .arg(dir.path())
        .arg("--offline")
        .arg("--write-baseline")
        .arg(&base)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(!base.exists());
}

#[cfg(unix)]
#[test]
fn git_saying_it_is_not_a_repository_stays_silent() {
    let dir = Tmp::new();
    dir.write("a.js", "var a = 1;\n");
    let (_bin, path) = with_fake_git(
        "#!/bin/sh\necho 'fatal: not a git repository (or any of the parent directories): .git' >&2\nexit 128\n",
    );
    let out = cmd()
        .env("PATH", &path)
        .arg(dir.path())
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn a_plain_folder_is_a_complete_scan() {
    let dir = Tmp::new();
    dir.write("a.js", "var a = 1;\n");
    let out = cmd()
        .arg(dir.path())
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[cfg(unix)]
#[test]
fn a_missing_git_binary_stays_silent() {
    let dir = Tmp::new();
    dir.write("a.js", "var a = 1;\n");
    let empty = Tmp::new();
    let out = cmd()
        .env("PATH", empty.path())
        .arg(dir.path())
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn the_baseline_refusal_names_the_lockfile_that_blocked_it() {
    let dir = Tmp::new();
    dir.write("web/package-lock.json", b"{\"lockfileVersion\":3}\0\0\0");
    let base = dir.path().join("baseline.json");
    let out = dead_proxy(&mut cmd())
        .arg(dir.path())
        .arg("--write-baseline")
        .arg(&base)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("web/package-lock.json"),
        "{}",
        stderr(&out)
    );
    assert!(!stderr(&out).contains("named below"), "{}", stderr(&out));
    assert!(!base.exists());
}

#[test]
fn the_bun_hint_is_only_for_the_bun_lockfile() {
    let dir = Tmp::new();
    dir.write("package-lock.json", b"{\"lockfileVersion\":3}\0\0\0");
    let out = dead_proxy(&mut cmd()).arg(dir.path()).output().unwrap();
    assert!(!stdout(&out).contains("bun install"), "{}", stdout(&out));
    let dir = Tmp::new();
    dir.write("bun.lockb", b"\0\0");
    let out = dead_proxy(&mut cmd()).arg(dir.path()).output().unwrap();
    assert!(stdout(&out).contains("bun install"), "{}", stdout(&out));
}

fn sha256(s: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn a_baseline_from_the_previous_release_still_hides_value_masked_findings() {
    let sql = ["CREATE USER app IDENTIFIED BY '", "hunter2", "';"].concat();
    let docker = ["ENV DB_PASS", "WORD=", "Xk9fQ2mZp4Lr7TnV8wYb3"].concat();
    let dir = Tmp::new();
    dir.write("a.sql", format!("{sql}\n"));
    dir.write("Dockerfile", format!("FROM alpine\n{docker}\n"));
    let scan = |extra: &[&std::ffi::OsStr]| {
        cmd()
            .arg(dir.path())
            .args(["--offline", "--json"])
            .args(extra)
            .output()
            .unwrap()
    };
    let before = json_out(&scan(&[]));
    let rules: Vec<(&str, &str)> = before["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["rule"].as_str().unwrap()))
        .collect();
    assert!(
        rules.contains(&("a.sql", "code.sql-plaintext-password")),
        "{rules:?}"
    );
    let old = |path: &str, rule: &str, line: &str| json!({"path": path, "rule": rule, "sha256": sha256(line)});
    let mut entries = vec![old("a.sql", "code.sql-plaintext-password", &sql)];
    if rules.contains(&("Dockerfile", "config.docker-secret-env")) {
        entries.push(old("Dockerfile", "config.docker-secret-env", &docker));
    }
    let kept = Tmp::new();
    kept.write(
        "old-baseline.json",
        json!({"version": 1, "findings": entries}).to_string(),
    );
    let file = kept.path().join("old-baseline.json");
    let out = scan(&["--baseline".as_ref(), file.as_os_str()]);
    let after = json_out(&out);
    let left: Vec<&str> = after["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .filter(|r| *r != "config.docker-unpinned-image")
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[cfg(unix)]
#[test]
fn the_offline_hint_is_only_for_dependency_reasons() {
    let dir = Tmp::new();
    dir.write("a.js", "var a = 1;\n");
    let (_bin, path) = with_fake_git("#!/bin/sh\necho 'fatal: index file corrupt' >&2\nexit 128\n");
    let base = dir.path().join("baseline.json");
    let out = dead_proxy(&mut cmd())
        .env("PATH", &path)
        .arg(dir.path())
        .arg("--write-baseline")
        .arg(&base)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("not writing"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("--offline"), "{}", stderr(&out));
    let lock = Tmp::new();
    lock.write("package-lock.json", b"{\"lockfileVersion\":3}\0\0\0");
    let out = dead_proxy(&mut cmd())
        .arg(lock.path())
        .arg("--write-baseline")
        .arg(lock.path().join("baseline.json"))
        .output()
        .unwrap();
    assert!(stderr(&out).contains("--offline"), "{}", stderr(&out));
}

fn mcp(lines: &[&str]) -> Vec<Value> {
    let mut child = cmd()
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for line in lines {
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn mcp_checks_the_envelope_and_keeps_valid_notifications_silent() {
    let replies = mcp(&[
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0"}"#,
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        r#"{"jsonrpc":"1.0","id":3,"method":"ping"}"#,
        r#"{"id":4,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#,
    ]);
    assert_eq!(replies.len(), 5, "{replies:?}");
    assert_eq!(replies[0]["id"], Value::Null);
    assert_eq!(replies[0]["error"]["code"], -32600);
    assert_eq!(replies[1]["id"], Value::Null);
    assert_eq!(replies[1]["error"]["code"], -32600);
    assert_eq!(replies[2]["id"], 3);
    assert_eq!(replies[2]["error"]["code"], -32600);
    assert_eq!(replies[3]["id"], 4);
    assert_eq!(replies[3]["error"]["code"], -32600);
    assert_eq!(replies[4]["id"], 5);
    assert_eq!(replies[4]["result"], json!({}));
}

#[test]
fn mcp_names_the_unknown_severity() {
    let dir = Tmp::new();
    for severity in [json!("critcal"), json!(3)] {
        let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan", "arguments": {"path": dir.path(), "offline": true, "severity": severity}}}).to_string();
        let replies = mcp(&[&request]);
        assert_eq!(replies[0]["result"]["isError"], true, "{}", replies[0]);
        let text = replies[0]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("unknown severity"), "{text}");
    }
}
