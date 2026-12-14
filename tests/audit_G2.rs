use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use safe_anything::{Advisories, Advisory, Options, Package, Severity};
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
            "safe-anything-g2-{}-{}-{nanos}",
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

fn lockfile_dir() -> Tmp {
    let dir = Tmp::new();
    dir.write(
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.20"}}}"#,
    );
    dir
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn paths(dir: &Path, extra: &[&str]) -> Vec<String> {
    let out = cmd()
        .arg(dir)
        .args(["--offline", "--json", "--fail-on", "never"])
        .args(extra)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut found: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    found.sort();
    found.dedup();
    found
}

#[test]
fn failed_dependency_check_is_not_a_clean_scan() {
    let dir = lockfile_dir();
    let out = dead_proxy(&mut cmd()).arg(dir.path()).output().unwrap();
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(!text.contains("No problems found."), "{text}");
    assert!(text.contains("dependency check did not complete"), "{text}");
}

#[test]
fn failed_dependency_check_json_still_names_the_failure() {
    let dir = lockfile_dir();
    let out = dead_proxy(&mut cmd())
        .arg(dir.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["dependency_check"]["status"], "failed");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("did not complete"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fail_on_never_keeps_exit_zero_when_the_dependency_check_failed() {
    let dir = lockfile_dir();
    let out = dead_proxy(&mut cmd())
        .arg(dir.path())
        .args(["--fail-on", "never"])
        .output()
        .unwrap();
    let text = stdout(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(!text.contains("No problems found."), "{text}");
    assert!(text.contains("dependency check did not complete"), "{text}");
}

#[test]
fn offline_scan_of_a_lockfile_is_unaffected() {
    let dir = lockfile_dir();
    let out = dead_proxy(&mut cmd())
        .arg(dir.path())
        .arg("--offline")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("No problems found."));
}

#[test]
fn write_baseline_refuses_after_a_failed_dependency_check() {
    let dir = lockfile_dir();
    let file = dir.path().join("baseline.json");
    let out = dead_proxy(&mut cmd())
        .arg(dir.path())
        .arg("--write-baseline")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!file.exists(), "a baseline of a half scan was written");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not writing"), "{err}");
    assert!(err.contains("dependency check did not complete"), "{err}");
}

#[test]
fn write_baseline_refuses_even_with_fail_on_never() {
    let dir = lockfile_dir();
    let file = dir.path().join("baseline.json");
    let out = dead_proxy(&mut cmd())
        .arg(dir.path())
        .args(["--fail-on", "never", "--write-baseline"])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!file.exists());
}

#[test]
fn mcp_scan_marks_a_failed_dependency_check_as_an_error() {
    let dir = lockfile_dir();
    let (replies, _) = mcp(
        dead_proxy(&mut cmd()).arg("mcp"),
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan", "arguments": {"path": dir.path()}}})
            .to_string()
            .into_bytes()],
    );
    assert_eq!(replies[0]["result"]["isError"], true, "{}", replies[0]);
    let text = replies[0]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("\"failed\""), "{text}");
}

#[test]
fn mcp_scan_offline_is_not_an_error() {
    let dir = lockfile_dir();
    let (replies, _) = mcp(
        cmd().arg("mcp"),
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan", "arguments": {"path": dir.path(), "offline": true}}})
            .to_string()
            .into_bytes()],
    );
    assert!(replies[0]["result"]["isError"].is_null(), "{}", replies[0]);
}

#[test]
fn mcp_started_offline_never_checks_dependencies_online() {
    let dir = lockfile_dir();
    let scan = |id: u32, arguments: Value| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "scan", "arguments": arguments}})
            .to_string()
            .into_bytes()
    };
    let (replies, code) = mcp(
        dead_proxy(&mut cmd()).args(["mcp", "--offline"]),
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                .to_string()
                .into_bytes(),
            scan(2, json!({"path": dir.path()})),
            scan(3, json!({"path": dir.path(), "offline": false})),
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(replies.len(), 3, "{replies:?}");
    let schema = &replies[0]["result"]["tools"][0]["inputSchema"]["properties"];
    assert!(schema["offline"].is_null(), "{schema}");
    for reply in &replies[1..] {
        assert!(reply["result"]["isError"].is_null(), "{reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        let report: Value = serde_json::from_str(text).unwrap();
        assert_eq!(report["dependency_check"]["status"], "skipped", "{text}");
    }
}

#[test]
fn mcp_severity_typo_is_an_error_like_the_cli() {
    let dir = Tmp::new();
    let (replies, _) = mcp(
        cmd().arg("mcp"),
        &[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "scan", "arguments": {"path": dir.path(), "offline": true, "severity": "critcal"}}})
            .to_string()
            .into_bytes()],
    );
    assert_eq!(replies[0]["result"]["isError"], true, "{}", replies[0]);
    let text = replies[0]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("critcal"), "{text}");
}

fn mcp(c: &mut Command, lines: &[Vec<u8>]) -> (Vec<Value>, i32) {
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for line in lines {
        stdin.write_all(line).unwrap();
        stdin.write_all(b"\n").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let replies = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (replies, out.status.code().unwrap_or(-1))
}

#[test]
fn mcp_session_survives_bad_bytes_and_answers_every_request() {
    let ping = |id: u32| json!({"jsonrpc": "2.0", "id": id, "method": "ping"}).to_string();
    let mut bad = br#"{"jsonrpc":"2.0","id":2,"method":"pi"#.to_vec();
    bad.extend_from_slice(b"\xffng\"}");
    let (replies, code) = mcp(
        cmd().arg("mcp"),
        &[
            ping(1).into_bytes(),
            bad,
            ping(3).into_bytes(),
            format!("[{}]", ping(7)).into_bytes(),
            b"5".to_vec(),
            br#"{"jsonrpc":"2.0","id":4}"#.to_vec(),
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_vec(),
            ping(5).into_bytes(),
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(replies.len(), 7, "{replies:?}");
    assert_eq!(replies[0]["id"], 1);
    assert!(replies[0]["result"].is_object());
    assert_eq!(replies[1]["id"], Value::Null);
    assert_eq!(replies[1]["error"]["code"], -32700);
    assert_eq!(replies[2]["id"], 3);
    assert!(replies[2]["result"].is_object());
    for batch_or_number in [&replies[3], &replies[4]] {
        assert_eq!(batch_or_number["id"], Value::Null);
        assert_eq!(batch_or_number["error"]["code"], -32600);
    }
    assert_eq!(replies[5]["id"], 4);
    assert_eq!(replies[5]["error"]["code"], -32600);
    assert_eq!(replies[6]["id"], 5);
    assert!(replies[6]["result"].is_object());
}

#[test]
fn sarif_uri_is_percent_encoded_per_segment() {
    let dir = Tmp::new();
    dir.write("sp ace/100%#a b.js", "eval(x)\n");
    let out = cmd()
        .current_dir(dir.path())
        .args([".", "--offline", "--sarif", "--fail-on", "never"])
        .output()
        .unwrap();
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    let uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        ["uri"]
        .as_str()
        .unwrap();
    assert_eq!(uri, "sp%20ace/100%25%23a%20b.js");
}

#[test]
fn sarif_uri_encodes_non_ascii() {
    let dir = Tmp::new();
    dir.write("d\u{e9}j\u{e0}/what.js", "eval(x)\n");
    let out = cmd()
        .current_dir(dir.path())
        .args([".", "--offline", "--sarif", "--fail-on", "never"])
        .output()
        .unwrap();
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    let uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        ["uri"]
        .as_str()
        .unwrap();
    assert_eq!(uri, "d%C3%A9j%C3%A0/what.js");
}

#[test]
fn dot_ignore_files_do_not_hide_files() {
    let dir = Tmp::new();
    for f in ["a", "b", "c"] {
        dir.write(&format!("proj/{f}.js"), "eval(x)\n");
    }
    dir.write("proj/.ignore", "a.js\n");
    assert_eq!(
        paths(&dir.path().join("proj"), &[]),
        ["a.js", "b.js", "c.js"]
    );
}

#[test]
fn a_gitignore_above_the_scanned_folder_does_not_hide_files() {
    let dir = Tmp::new();
    for f in ["a", "b", "c"] {
        dir.write(&format!("proj/{f}.js"), "eval(x)\n");
    }
    dir.write(".gitignore", "b.js\n");
    assert_eq!(
        paths(&dir.path().join("proj"), &[]),
        ["a.js", "b.js", "c.js"]
    );
}

#[test]
fn git_info_exclude_does_not_hide_files() {
    let dir = Tmp::new();
    dir.write("a.js", "eval(x)\n");
    dir.write("b.js", "eval(x)\n");
    dir.write(".git/info/exclude", "a.js\n");
    assert_eq!(paths(dir.path(), &[]), ["a.js", "b.js"]);
}

#[test]
fn safe_anything_ignore_cannot_bring_back_a_gitignored_file() {
    let dir = Tmp::new();
    for f in ["secret", "other", "plain"] {
        dir.write(&format!("{f}.js"), "eval(x)\n");
    }
    dir.write(".gitignore", "secret.js\n");
    dir.write(".safe-anything-ignore", "!secret.js\nother.js\n");
    assert_eq!(paths(dir.path(), &[]), ["plain.js"]);
}

#[test]
fn nested_safe_anything_ignore_and_gitignore_files_work() {
    let dir = Tmp::new();
    for f in ["sub/keep.js", "sub/git.js", "sub/sa.js", "sub/deeper/sa.js"] {
        dir.write(f, "eval(x)\n");
    }
    dir.write("sub/.gitignore", "git.js\n");
    dir.write("sub/.safe-anything-ignore", "sa.js\n");
    assert_eq!(paths(dir.path(), &[]), ["sub/keep.js"]);
}

#[test]
fn a_deeper_gitignore_can_bring_a_file_back() {
    let dir = Tmp::new();
    for f in ["a.js", "sub/keep.js", "sub/b.js"] {
        dir.write(f, "eval(x)\n");
    }
    dir.write(".gitignore", "*.js\n");
    dir.write("sub/.gitignore", "!keep.js\n");
    assert_eq!(paths(dir.path(), &[]), ["sub/keep.js"]);
}

#[cfg(unix)]
#[test]
fn a_gitignore_that_is_a_symlink_is_not_read() {
    // A link to /dev/zero made the walker read without end until it ran out of memory.
    let dir = Tmp::new();
    dir.write("a.js", "eval(x)\n");
    dir.write("sub/b.js", "eval(x)\n");
    std::os::unix::fs::symlink("/dev/zero", dir.path().join(".gitignore")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", dir.path().join("sub/.gitignore")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", dir.path().join("sub/.safe-anything-ignore")).unwrap();
    dir.write(".env", "TOKEN=x\n");
    assert_eq!(paths(dir.path(), &[]), [".env", "a.js", "sub/b.js"]);
}

#[test]
fn a_gitignore_too_large_to_read_is_not_called_missing_env() {
    let dir = Tmp::new();
    dir.write("a.js", "eval(x)\n");
    dir.write(".env", "TOKEN=x\n");
    let padding = "# padding line\n".repeat(150_000);
    dir.write(".gitignore", format!(".env\n{padding}"));
    assert_eq!(paths(dir.path(), &[]), ["a.js"]);
}

#[test]
fn a_global_gitignore_does_not_apply() {
    let dir = Tmp::new();
    dir.write("a.js", "eval(x)\n");
    let home = Tmp::new();
    home.write(".config/git/ignore", "*.js\n");
    home.write(".gitignore_global", "*.js\n");
    home.write(
        ".gitconfig",
        "[core]\n\texcludesFile = ~/.gitignore_global\n",
    );
    let out = cmd()
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .arg(dir.path())
        .args(["--offline", "--json", "--fail-on", "never"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
}

struct All;

impl Advisories for All {
    fn lookup(&self, p: &[Package]) -> Result<HashMap<usize, Vec<Advisory>>, String> {
        Ok((0..p.len())
            .map(|i| {
                (
                    i,
                    vec![Advisory {
                        id: "GHSA-x".into(),
                        summary: String::new(),
                        severity: Severity::High,
                        fixed: None,
                    }],
                )
            })
            .collect())
    }
}

#[test]
fn finding_order_is_the_same_for_identical_scans() {
    let dir = Tmp::new();
    let pk: Vec<String> = (0..8)
        .map(|i| format!(r#""node_modules/p{i}":{{"version":"1.0.{i}"}}"#))
        .collect();
    dir.write(
        "package-lock.json",
        format!(
            r#"{{"lockfileVersion":3,"packages":{{"":{{}},{}}}}}"#,
            pk.join(",")
        ),
    );
    let order = || {
        let options = Options {
            advisories: Some(Box::new(All)),
            include_tests: false,
        };
        safe_anything::scan(dir.path(), &options)
            .unwrap()
            .findings
            .iter()
            .map(|f| f.snippet.clone())
            .collect::<Vec<_>>()
    };
    let first = order();
    assert_eq!(first.len(), 8);
    for _ in 0..30 {
        assert_eq!(first, order());
    }
    let mut sorted = first.clone();
    sorted.sort();
    assert_eq!(first, sorted);
}

#[test]
fn mcp_help_shows_help_and_does_not_start_the_server() {
    let out = cmd()
        .args(["mcp", "--help"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = stdout(&out);
    assert!(text.contains("Usage:"), "{text}");
    assert!(text.to_lowercase().contains("mcp"), "{text}");
}

#[test]
fn a_folder_named_mcp_can_be_scanned() {
    let dir = Tmp::new();
    dir.write("mcp/a.js", "eval(x)\n");
    let out = cmd()
        .current_dir(dir.path())
        .args(["./mcp", "--offline", "--json", "--fail-on", "never"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["findings"][0]["path"], "a.js");
}

#[test]
fn mcp_subcommand_still_starts_the_server() {
    let (replies, code) = mcp(
        cmd().arg("mcp"),
        &[br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec()],
    );
    assert_eq!(code, 0);
    assert_eq!(replies[0]["id"], 1);
}

#[cfg(unix)]
fn replaced_not_truncated(args: impl FnOnce(&Path) -> Vec<std::ffi::OsString>, name: &str) {
    use std::os::unix::fs::MetadataExt;
    let dir = Tmp::new();
    dir.write("a.js", "eval(x)\n");
    let file = dir.path().join(name);
    std::fs::write(&file, "old").unwrap();
    let before = std::fs::metadata(&file).unwrap().ino();
    let scan = dir.path().join("scan");
    std::fs::create_dir(&scan).unwrap();
    std::fs::rename(dir.path().join("a.js"), scan.join("a.js")).unwrap();
    let out = cmd()
        .arg(&scan)
        .args(["--offline", "--fail-on", "never"])
        .args(args(&file))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_ne!(std::fs::metadata(&file).unwrap().ino(), before);
    assert_ne!(std::fs::read_to_string(&file).unwrap(), "old");
    let stray: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != name && n != "scan")
        .collect();
    assert!(stray.is_empty(), "left behind: {stray:?}");
}

#[cfg(unix)]
#[test]
fn write_baseline_is_atomic() {
    replaced_not_truncated(
        |f| vec!["--write-baseline".into(), f.into()],
        "baseline.json",
    );
}

#[cfg(unix)]
#[test]
fn sarif_file_is_atomic() {
    replaced_not_truncated(|f| vec!["--sarif-file".into(), f.into()], "out.sarif");
}

#[test]
fn utf8_bom_does_not_hide_the_first_line() {
    let dir = Tmp::new();
    dir.write(
        ".env",
        concat!("\u{feff}DB_PASS", "WORD=Xk9fQ2mZp4", "Lr7TnV8wYb3\n").as_bytes(),
    );
    let out = cmd()
        .arg(dir.path())
        .args(["--offline", "--json", "--fail-on", "never"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "secret.env-file" && f["line"] == 1),
        "{report}"
    );
}

fn utf16(text: &str, le: bool) -> Vec<u8> {
    let mut bytes = if le {
        vec![0xFF, 0xFE]
    } else {
        vec![0xFE, 0xFF]
    };
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&if le {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        });
    }
    bytes
}

#[test]
fn utf16_files_with_a_bom_are_scanned() {
    for le in [true, false] {
        let dir = Tmp::new();
        dir.write("a.js", utf16("var a = 1;\neval(x)\n", le));
        let out = cmd()
            .arg(dir.path())
            .args(["--offline", "--json", "--fail-on", "never"])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["files_scanned"], 1, "le={le}");
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "code.eval" && f["line"] == 2),
            "le={le}: {report}"
        );
    }
}

#[test]
fn a_binary_file_with_zero_bytes_is_still_skipped() {
    let dir = Tmp::new();
    dir.write("a.dat", b"eval(x)\0\0\0");
    let out = cmd()
        .arg(dir.path())
        .args(["--offline", "--json", "--fail-on", "never"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["files_scanned"], 0);
}

#[test]
fn list_rules_into_a_closed_pipe_does_not_panic() {
    let mut child = cmd()
        .arg("--list-rules")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");
}

#[test]
fn report_into_a_closed_pipe_does_not_panic() {
    let dir = Tmp::new();
    dir.write("a.js", "eval(x)\n");
    let mut child = cmd()
        .arg(dir.path())
        .arg("--offline")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("panicked"), "{err}");
}

#[cfg(unix)]
mod unreadable {
    use super::*;

    fn run_unreadable(dir: &Tmp, args: &[&str]) -> Option<Output> {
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
                .arg(dir.path())
                .args(args)
                .env("NO_COLOR", "1")
                .output()
                .unwrap();
            // Another test's fork can still hold the fresh copy open for writing.
            if !String::from_utf8_lossy(&out.stderr).contains("Text file busy") {
                return Some(out);
            }
        }
        None
    }

    fn setup() -> Tmp {
        let dir = Tmp::new();
        dir.write("secret_dir/a.js", "eval(x)\n");
        dir.write("b.js", "eval(x)\n");
        dir.write("ok.js", "var a = 1;\n");
        let chmod = |mode: &str, rel: &str| {
            assert!(
                Command::new("chmod")
                    .arg(mode)
                    .arg(dir.path().join(rel))
                    .status()
                    .unwrap()
                    .success()
            );
        };
        chmod("000", "secret_dir");
        chmod("000", "b.js");
        chmod("777", ".");
        dir
    }

    #[test]
    fn unreadable_files_make_the_scan_incomplete() {
        let dir = setup();
        let Some(out) = run_unreadable(&dir, &["--offline"]) else {
            eprintln!("skipped: root without setpriv");
            return;
        };
        let text = stdout(&out);
        assert_eq!(out.status.code(), Some(2), "{text}");
        assert!(!text.contains("No problems found."), "{text}");
        assert!(text.contains("could not be read"), "{text}");
        assert!(text.contains("b.js"), "{text}");
        assert!(text.contains("secret_dir"), "{text}");
    }

    #[test]
    fn unreadable_files_are_in_the_json_report() {
        let dir = setup();
        let Some(out) = run_unreadable(&dir, &["--offline", "--json"]) else {
            return;
        };
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let named: Vec<&str> = report["unreadable"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        assert_eq!(named, ["b.js", "secret_dir"]);
        let incomplete = report["incomplete"].as_array().unwrap();
        assert_eq!(incomplete.len(), 1, "{incomplete:?}");
        assert!(
            incomplete[0].as_str().unwrap().contains("b.js"),
            "{incomplete:?}"
        );
    }

    #[test]
    fn fail_on_never_keeps_exit_zero_but_still_says_so() {
        let dir = setup();
        let Some(out) = run_unreadable(&dir, &["--offline", "--fail-on", "never"]) else {
            return;
        };
        let text = stdout(&out);
        assert_eq!(out.status.code(), Some(0), "{text}");
        assert!(text.contains("could not be read"), "{text}");
    }

    #[test]
    fn write_baseline_refuses_when_files_could_not_be_read() {
        let dir = setup();
        let file = dir.path().join("baseline.json");
        let file = file.to_str().unwrap();
        let Some(out) = run_unreadable(&dir, &["--offline", "--write-baseline", file]) else {
            return;
        };
        assert_eq!(out.status.code(), Some(2));
        assert!(!Path::new(file).exists());
    }
}

fn git(dir: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn a_tracked_file_that_gitignore_lists_is_still_scanned() {
    let dir = Tmp::new();
    if !git(dir.path(), &["init", "-q"]) {
        eprintln!("skipped: no git");
        return;
    }
    dir.write(".gitignore", ".env\nignored.js\n");
    dir.write(
        ".env",
        concat!("DB_PASS", "WORD=Xk9fQ2mZp4", "Lr7TnV8wYb3\n"),
    );
    dir.write("ignored.js", "eval(x)\n");
    dir.write("sub/node_modules/pkg/tracked.js", "eval(x)\n");
    assert!(git(
        dir.path(),
        &["add", "-f", ".env", "sub/node_modules/pkg/tracked.js"]
    ));
    let found = paths(dir.path(), &[]);
    assert_eq!(found, [".env"]);
}

#[test]
fn an_untracked_ignored_env_stays_hidden() {
    let dir = Tmp::new();
    if !git(dir.path(), &["init", "-q"]) {
        eprintln!("skipped: no git");
        return;
    }
    dir.write(".gitignore", ".env\n");
    dir.write(
        ".env",
        concat!("DB_PASS", "WORD=Xk9fQ2mZp4", "Lr7TnV8wYb3\n"),
    );
    assert!(paths(dir.path(), &[]).is_empty());
}

#[test]
fn a_tracked_ignored_file_is_not_counted_twice() {
    let dir = Tmp::new();
    if !git(dir.path(), &["init", "-q"]) {
        eprintln!("skipped: no git");
        return;
    }
    dir.write(".gitignore", "ignored.js\n");
    dir.write("ignored.js", "eval(x)\n");
    dir.write("seen.js", "eval(x)\n");
    assert!(git(dir.path(), &["add", "-f", "ignored.js", "seen.js"]));
    let out = cmd()
        .arg(dir.path())
        .args(["--offline", "--json", "--fail-on", "never"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["files_scanned"], 3);
    assert_eq!(report["findings"].as_array().unwrap().len(), 2);
}

#[test]
fn an_explicit_root_named_like_a_skipped_folder_is_scanned() {
    let dir = Tmp::new();
    dir.write("node_modules/a.js", "eval(x)\n");
    let out = cmd()
        .arg(dir.path().join("node_modules"))
        .args(["--offline", "--json", "--fail-on", "never"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["files_scanned"], 1);
}
