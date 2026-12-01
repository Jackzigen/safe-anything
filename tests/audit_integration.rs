use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-audit-int-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, content: &str) {
        let path = self.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .arg(dir)
        .arg("--offline")
        .args(args)
        .output()
        .unwrap()
}

fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).into_owned()
}

fn sha256(s: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, s.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn long_line(tail: &str) -> String {
    format!("eval(input); // {}{tail}\n", "x".repeat(200))
}

const OLD_BASELINE: &str = r#"{
  "version": 1,
  "findings": [
    {
      "path": "a.js",
      "rule": "code.eval",
      "sha256": "2ee3f09458fe2316384bf54806db66a43acc1135a237c98b9f5c423a6605a3ed"
    },
    {
      "path": "a.js",
      "rule": "code.eval",
      "sha256": "32a50832ba5e49cc2c5d38b85176b011376e9bfbb805b3deb86fd469ea171f76"
    }
  ]
}
"#;

#[test]
fn baseline_notices_an_edit_after_column_160() {
    let dir = TempDir::new();
    dir.write("a.js", &long_line("TAIL"));
    let file = dir.path().join("baseline.json");
    let written = run(dir.path(), &["--write-baseline", file.to_str().unwrap()]);
    assert!(written.status.success(), "{}", text(&written.stderr));
    let hidden = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(hidden.status.code(), Some(0), "{}", text(&hidden.stdout));
    dir.write("a.js", &long_line("TAIL; steal(secrets)"));
    let shown = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(shown.status.code(), Some(1), "{}", text(&shown.stdout));
    assert!(text(&shown.stdout).contains("code.eval"));
}

#[test]
fn baseline_from_the_previous_release_still_hides_its_findings() {
    let dir = TempDir::new();
    dir.write("a.js", &format!("eval(x);\n{}", long_line("TAIL")));
    let file = dir.path().join("old.json");
    std::fs::write(&file, OLD_BASELINE).unwrap();
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    assert!(
        text(&out.stderr).contains("2 findings are in the baseline"),
        "{}",
        text(&out.stderr)
    );
    dir.write("a.js", "eval(x);\neval(y);\n");
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
    assert!(
        text(&out.stderr).contains("1 finding is in the baseline"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn duplicate_lines_count_against_the_baseline() {
    let dir = TempDir::new();
    dir.write("a.js", "eval(x);\neval(x);\n");
    let file = dir.path().join("baseline.json");
    run(dir.path(), &["--write-baseline", file.to_str().unwrap()]);
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    dir.write("a.js", "eval(x);\neval(x);\neval(x);\n");
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
    assert!(text(&out.stdout).contains("1 finding: 1 high"));
}

#[test]
fn baseline_never_holds_a_hash_of_the_raw_secret_line() {
    let dir = TempDir::new();
    let line = "password = \"correct-horse-9\"";
    dir.write("a.py", &format!("{line}\n"));
    let file = dir.path().join("baseline.json");
    let written = run(dir.path(), &["--write-baseline", file.to_str().unwrap()]);
    assert!(written.status.success(), "{}", text(&written.stderr));
    let baseline = std::fs::read_to_string(&file).unwrap();
    assert!(baseline.contains("secret.hardcoded-password"), "{baseline}");
    assert!(!baseline.contains(&sha256(line)), "{baseline}");
    assert!(!baseline.contains("correct-horse"), "{baseline}");
}

#[test]
fn baseline_hides_a_line_with_a_secret_and_notices_edits_elsewhere_on_it() {
    let dir = TempDir::new();
    let pad = "y".repeat(200);
    dir.write(
        "a.py",
        &format!("password = \"correct-horse-9\"  # {pad}end\n"),
    );
    let file = dir.path().join("baseline.json");
    run(dir.path(), &["--write-baseline", file.to_str().unwrap()]);
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    dir.write(
        "a.py",
        &format!("password = \"correct-horse-9\"  # {pad}edited\n"),
    );
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
}

#[test]
fn a_rotated_secret_with_the_same_visible_prefix_stays_hidden() {
    let dir = TempDir::new();
    dir.write("a.py", "password = \"correct-horse-9\"\n");
    let file = dir.path().join("baseline.json");
    run(dir.path(), &["--write-baseline", file.to_str().unwrap()]);
    dir.write("a.py", "password = \"correct-donkey-7\"\n");
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    dir.write("a.py", "password = \"wrong-horse-9\"\n");
    let out = run(dir.path(), &["--baseline", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
}

fn outputs(dir: &Path) -> Vec<(String, String)> {
    ["", "--json", "--sarif"]
        .iter()
        .map(|mode| {
            let args: Vec<&str> = if mode.is_empty() { vec![] } else { vec![mode] };
            let out = run(dir, &args);
            (mode.to_string(), text(&out.stdout))
        })
        .collect()
}

#[test]
fn secrets_echoed_by_non_secret_rules_are_masked_in_every_output() {
    let dir = TempDir::new();
    dir.write(
        "Dockerfile",
        concat!(
            "FROM node:18\nENV DB_PASS",
            "WORD=Sup3rS3cret",
            "Passw0rd\nARG NPM_TO",
            "KEN=\"quoted Sup3rQuoted",
            "TokenValue\"\nENV API_SEC",
            "RET spaced Sup3rSpaced",
            "SecretValue\n"
        ),
    );
    dir.write(
        "q.sql",
        "CREATE USER app IDENTIFIED BY 'MyPlainSqlPassw0rd';\nALTER ROLE r WITH PASSWORD 'AnotherSqlPassw0rd';\n",
    );
    dir.write(
        "a.js",
        "localStorage.setItem('token', 'RealTokenValueabcdef123456');\n",
    );
    dir.write(
        "b.kt",
        "prefs.edit().putString(\"auth_token\", \"KotlinTokenValue987654321\").apply()\n",
    );
    dir.write(
        "c.swift",
        "UserDefaults.standard.set(\"SwiftTokenValue123456789\", forKey: \"token\")\n",
    );
    dir.write(
        "d.dart",
        "prefs.setString('password', 'DartPasswordValue12345678');\n",
    );
    let secrets = [
        "Sup3rS3cretPassw0rd",
        "Sup3rQuotedTokenValue",
        "Sup3rSpacedSecretValue",
        "MyPlainSqlPassw0rd",
        "AnotherSqlPassw0rd",
        "RealTokenValueabcdef123456",
        "KotlinTokenValue987654321",
        "SwiftTokenValue123456789",
        "DartPasswordValue12345678",
    ];
    for (mode, out) in outputs(dir.path()) {
        for rule in [
            "config.docker-secret-env",
            "code.sql-plaintext-password",
            "mobile.insecure-storage",
        ] {
            assert!(out.contains(rule), "{mode}: {rule} missing\n{out}");
        }
        for secret in secrets {
            assert!(
                !out.contains(&secret[secret.len() - 10..]),
                "{mode}: {secret} leaked\n{out}"
            );
            assert!(
                !out.contains(&secret[secret.len() / 2..]),
                "{mode}: {secret} leaked\n{out}"
            );
        }
    }
}

#[test]
fn a_storage_call_with_a_variable_value_keeps_its_snippet() {
    let dir = TempDir::new();
    dir.write("a.js", "localStorage.setItem('token', response.token);\n");
    let out = run(dir.path(), &[]);
    let out = text(&out.stdout);
    assert!(out.contains("mobile.insecure-storage"), "{out}");
    assert!(
        out.contains("localStorage.setItem('token', response.token);"),
        "{out}"
    );
}

#[test]
fn unparseable_config_rule_has_its_own_references() {
    let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .args(["--list-rules", "--json"])
        .output()
        .unwrap();
    let rules: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let rule = rules
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "agent.unparseable-config")
        .expect("rule is listed");
    assert_eq!(rule["severity"], "low");
    assert_eq!(rule["family"], "agent");
    assert_eq!(rule["cwe"], "CWE-755");
    assert!(!rule["owasp"].as_str().unwrap().is_empty(), "{rule}");
    assert!(
        rule["learn_more"]
            .as_str()
            .unwrap()
            .starts_with("https://owasp.org/"),
        "{rule}"
    );
}

fn mobile_rules(files: &[(&str, &str)]) -> Vec<(String, String)> {
    let dir = TempDir::new();
    for (name, content) in files {
        dir.write(name, content);
    }
    let out = run(dir.path(), &["--json", "--fail-on", "never"]);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["family"] == "mobile")
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_string(),
                f["rule"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn commented_out_mobile_settings_are_not_reported() {
    let found = mobile_rules(&[
        (
            "app/src/main/AndroidManifest.xml",
            "<manifest>\n<application>\n<!-- android:debuggable=\"true\" -->\n<!--\n  android:allowBackup=\"true\"\n  android:usesCleartextTraffic=\"true\"\n-->\n</application>\n</manifest>\n",
        ),
        (
            "app/src/main/java/A.java",
            "class A {\n  // webView.addJavascriptInterface(new Bridge(), \"b\");\n  /* webView.addJavascriptInterface(new Bridge(), \"c\"); */\n  /**\n   * webView.addJavascriptInterface(new Bridge(), \"d\");\n   */\n}\n",
        ),
    ]);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn uncommented_mobile_settings_are_still_reported() {
    let found = mobile_rules(&[
        (
            "app/src/main/AndroidManifest.xml",
            "<manifest>\n<!-- release build -->\n<application android:debuggable=\"true\" android:allowBackup=\"true\">\n<!-- end --> <activity android:name=\".A\"/>\n</application>\n</manifest>\n",
        ),
        (
            "app/src/main/java/A.java",
            "class A {\n  /* old */ webView.addJavascriptInterface(new Bridge(), \"b\");\n}\n",
        ),
    ]);
    let rules: Vec<_> = found.iter().map(|(_, r)| r.as_str()).collect();
    assert!(rules.contains(&"mobile.android-debuggable"), "{found:?}");
    assert!(rules.contains(&"mobile.android-allow-backup"), "{found:?}");
    assert!(rules.contains(&"mobile.webview-js-bridge"), "{found:?}");
}

#[test]
fn a_long_line_with_many_secrets_is_fingerprinted_in_linear_time() {
    let dir = TempDir::new();
    let mut line = String::from("{");
    for i in 0..16000 {
        if i > 0 {
            line.push(',');
        }
        line.push_str(&format!("\"password\":\"Zq{i:06}xK9wRt4\""));
    }
    line.push('}');
    dir.write("p.json", &line);
    let started = std::time::Instant::now();
    let out = run(dir.path(), &["--fail-on", "never"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("secret.hardcoded-password"));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}
