use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-audit-g1-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Tmp(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Hit {
    path: String,
    line: usize,
    rule: String,
    snippet: String,
}

fn scan_args(root: &Path, extra: &[&str]) -> (Vec<Hit>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .arg(root)
        .args(["--offline", "--json", "--fail-on", "never"])
        .args(extra)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let hits = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| Hit {
            path: f["path"].as_str().unwrap().to_string(),
            line: f["line"].as_u64().unwrap() as usize,
            rule: f["rule"].as_str().unwrap().to_string(),
            snippet: f["snippet"].as_str().unwrap().to_string(),
        })
        .collect();
    (hits, stdout)
}

fn scan(files: &[(&str, &str)]) -> Vec<Hit> {
    let tmp = Tmp::new();
    for (name, content) in files {
        tmp.write(name, content);
    }
    scan_args(tmp.path(), &[]).0
}

fn rules_in<'a>(hits: &'a [Hit], path: &str) -> Vec<&'a str> {
    hits.iter()
        .filter(|h| h.path == path)
        .map(|h| h.rule.as_str())
        .collect()
}

fn reported(files: &[(&str, &str)]) -> Vec<String> {
    scan(files)
        .into_iter()
        .map(|h| format!("{}:{} {}", h.path, h.line, h.rule))
        .collect()
}

#[test]
fn finding_sits_on_the_key_line_not_the_blank_line_above() {
    let hits = scan(&[
        ("settings.py", "DEBUG = False\n\n\nDEBUG = True\n"),
        (
            ".github/workflows/y.yml",
            "name: x\non:\n\n\n  pull_request_target:\n    branches: [main]\n",
        ),
        (
            "pod.yaml",
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n\n  - name: a\n\n    privileged: true\n",
        ),
    ]);
    let debug = hits
        .iter()
        .find(|h| h.rule == "code.debug-enabled")
        .unwrap();
    assert_eq!((debug.line, debug.snippet.as_str()), (4, "DEBUG = True"));
    let prt = hits
        .iter()
        .find(|h| h.rule == "config.gha-pull-request-target")
        .unwrap();
    assert_eq!(
        (prt.line, prt.snippet.as_str()),
        (5, "pull_request_target:")
    );
    let privileged = hits
        .iter()
        .find(|h| h.path == "pod.yaml" && h.snippet == "privileged: true")
        .expect("privileged finding with its own line as snippet");
    assert_eq!(privileged.line, 8);
}

#[test]
fn ignore_marker_on_the_key_line_silences_a_leading_whitespace_match() {
    let hits = scan(&[(
        "settings.py",
        "DEBUG = False\n\n\nDEBUG = True  # safe-anything:ignore\n",
    )]);
    assert!(
        hits.is_empty(),
        "{:?}",
        hits.iter().map(|h| &h.rule).collect::<Vec<_>>()
    );
}

#[test]
fn code_next_to_stars_backslashes_warning_signs_and_comments_is_still_reported() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "a.py",
            "subprocess.run(cmd, shell=True, **kwargs)\n",
            "code.command-injection",
        ),
        ("e.py", "x = a ** 2; eval(x)\n", "code.eval"),
        (
            "c.js",
            "const re = /\\bfoo/; db.query(\"SELECT * FROM t WHERE a=\" + x);\n",
            "code.sql-injection",
        ),
        (
            "f.js",
            "x = \"warn\"; eval(x) // \u{26a0} note\n",
            "code.eval",
        ),
        ("g.js", "/* legacy */ eval(userInput);\n", "code.eval"),
        (
            "h.js",
            "class A {\n  #token = Math.random().toString(36);\n}\n",
            "code.insecure-random",
        ),
        ("i.js", "--i; eval(x)\n", "code.eval"),
        ("j.js", " * 2 + 1; /* x */ eval(x);\n", "code.eval"),
    ];
    for (name, src, rule) in cases {
        let found = reported(&[(name, src)]);
        assert!(
            found.iter().any(|f| f.ends_with(rule)),
            "{name}: {src:?} gave {found:?}"
        );
    }
}

#[test]
fn comments_of_the_file_type_are_still_skipped() {
    let cases: &[(&str, &str)] = &[
        ("a.js", "// eval(x)\n"),
        ("b.js", "/* eval(x) */\n"),
        ("c.js", "/*\n * eval(x)\n */\n"),
        ("d.py", "# eval(x)\n"),
        ("e.rb", "# eval(x)\n"),
        ("f.php", "<?php\n# eval($x);\n// eval($x);\n"),
        ("g.html", "<!-- eval(x) -->\n"),
        ("h.sql", "-- GRANT ALL ON *.*\n"),
    ];
    for (name, src) in cases {
        let found = reported(&[(name, src)]);
        assert!(found.is_empty(), "{name}: {found:?}");
    }
}

#[test]
fn a_safe_call_next_to_an_unsafe_one_does_not_hide_it() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "a.tsx",
            "export const A = () => <div dangerouslySetInnerHTML={{__html: unsanitizedHtml}} />;\n",
            "code.xss-dangerously-set-inner-html",
        ),
        (
            "c.vue",
            "<div v-html=\"unsanitizedBio\"></div>\n",
            "code.xss-v-html",
        ),
        (
            "e.js",
            "db.query(\"SELECT * FROM t WHERE id=\" + id); const n = parseInt(x);\n",
            "code.sql-injection",
        ),
        (
            "g.py",
            "import hashlib\nh = hashlib.md5(pw); k = hashlib.md5(b, usedforsecurity=False)\n",
            "code.weak-hash",
        ),
        (
            "i.py",
            "import yaml\nyaml.load(a); yaml.load(b, Loader=yaml.SafeLoader)\n",
            "code.unsafe-deserialization",
        ),
        (
            "k.js",
            "eval(x); new Function(\"a\", \"return a\")\n",
            "code.eval",
        ),
    ];
    for (name, src, rule) in cases {
        let found = reported(&[(name, src)]);
        assert!(
            found.iter().any(|f| f.ends_with(rule)),
            "{name}: {src:?} gave {found:?}"
        );
    }
}

#[test]
fn the_safe_forms_stay_quiet() {
    let cases: &[(&str, &str)] = &[
        (
            "a.tsx",
            "const A = () => <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(x)}} />;\n",
        ),
        (
            "b.tsx",
            "const A = () => <div dangerouslySetInnerHTML={{__html: sanitizedHtml}} />;\n",
        ),
        ("c.vue", "<div v-html=\"sanitize(bio)\"></div>\n"),
        (
            "d.js",
            "db.query(\"SELECT * FROM t WHERE id=\" + parseInt(x));\n",
        ),
        (
            "e.py",
            "import hashlib\nh = hashlib.md5(b, usedforsecurity=False)\n",
        ),
        (
            "f.py",
            "import yaml\nyaml.load(b, Loader=yaml.SafeLoader)\n",
        ),
        ("g.js", "const f = new Function(\"a\", \"return a\");\n"),
    ];
    for (name, src) in cases {
        let found = reported(&[(name, src)]);
        assert!(found.is_empty(), "{name}: {found:?}");
    }
}

const REAL: &str = "Zq7Wd0000Kx9FakeValue";
const PW: &str = "Sup3rS3cretPw";

#[test]
fn a_placeholder_next_to_a_real_secret_does_not_hide_it() {
    let json = format!("{{\"password\":\"changeme\",\"client_secret\":\"{REAL}\"}}\n");
    let found = reported(&[("a.json", &json)]);
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("secret.hardcoded-password")),
        "{found:?}"
    );
    let url = [
        "dev=http://localhost:3000 prod=postgres://admin:",
        PW,
        "@db.prod.corp/app
",
    ]
    .concat();
    let found = reported(&[("a.txt", &url)]);
    assert!(
        found.iter().any(|f| f.ends_with("secret.url-credentials")),
        "{found:?}"
    );
}

#[test]
fn a_skipped_secret_is_masked_when_another_rule_prints_the_line() {
    let akid = ["AK", "IA", "IOSFODNN7ABCDEFG"].concat();
    let line = format!(
        "{{\"password\":\"none\",\"client_secret\":\"{REAL}\",\"aws\":\"{akid}\",\"x\":\"changeme-{REAL}\"}}\n"
    );
    let tmp = Tmp::new();
    tmp.write("a.json", &line);
    let (hits, raw) = scan_args(tmp.path(), &[]);
    assert!(hits.iter().any(|h| h.rule == "secret.aws-access-key"));
    assert!(!raw.contains(&REAL[6..]), "secret printed: {raw}");

    let line =
        format!("pw=\"{REAL}00\" url=http://localhost/ next=http://u:{REAL}x@localhost/ {akid}\n");
    let tmp = Tmp::new();
    tmp.write("b.txt", &line);
    let (hits, raw) = scan_args(tmp.path(), &[]);
    assert!(
        hits.iter()
            .any(|h| h.path == "b.txt" && h.rule == "secret.aws-access-key"),
        "{raw}"
    );
    assert!(!raw.contains(&format!("{REAL}x")), "secret printed: {raw}");
}

#[test]
fn an_exported_provider_is_judged_by_its_own_tag() {
    let found = reported(&[(
        "AndroidManifest.xml",
        "<manifest>\n<application>\n<provider android:name=\".P\"\n  android:exported=\"true\"\n  android:permission=\"com.x.PERM\" />\n</application>\n</manifest>\n",
    )]);
    assert!(found.is_empty(), "{found:?}");
    let found = reported(&[(
        "AndroidManifest.xml",
        "<manifest>\n<application>\n<provider android:exported=\"true\" android:name=\".P\"/><activity android:permission=\"p\"/>\n</application>\n</manifest>\n",
    )]);
    assert!(
        found
            .iter()
            .any(|f| f.ends_with("mobile.android-exported-provider")),
        "{found:?}"
    );
}

#[test]
fn a_long_single_line_is_scanned_in_linear_time() {
    let cases: [(&str, String, &str); 3] = [
        ("bundle.js", "eval(x);".repeat(50_000), "code.eval"),
        (
            "pw.js",
            concat!("pass", "word=\"abcdefgh", "12\" ").repeat(20_000),
            "secret.hardcoded-password",
        ),
        (
            "sql.js",
            "db.query(\"SELECT * FROM t WHERE a=\" + x);".repeat(10_000),
            "code.sql-injection",
        ),
    ];
    for (name, src, rule) in cases {
        let tmp = Tmp::new();
        tmp.write(name, &src);
        let start = Instant::now();
        let (hits, _) = scan_args(tmp.path(), &[]);
        let took = start.elapsed();
        assert!(hits.iter().any(|h| h.rule == rule), "{name}");
        assert!(
            took < Duration::from_secs(10),
            "{name}: {} KB took {took:?}",
            src.len() / 1000
        );
    }
}

#[test]
fn more_extensions_get_the_language_rules() {
    let cases: &[(&str, &str, &str)] = &[
        ("a.mts", "eval(x);\n", "code.eval"),
        ("a.cts", "eval(x);\n", "code.eval"),
        (
            "a.pyw",
            "import yaml\nyaml.load(a)\n",
            "code.unsafe-deserialization",
        ),
        (
            "a.pyi",
            "import pickle\npickle.loads(a)\n",
            "code.unsafe-deserialization",
        ),
        ("a.php5", "<?php eval($x);\n", "code.eval"),
        (
            "a.kts",
            "val c = java.security.MessageDigest.getInstance(\"MD5\")\n",
            "code.weak-hash",
        ),
        (
            "a.sc",
            "val c = java.security.MessageDigest.getInstance(\"MD5\")\n",
            "code.weak-hash",
        ),
        ("w.js", "window.eval(x);\n", "code.eval"),
        ("g.js", "globalThis.eval(x);\n", "code.eval"),
    ];
    for (name, src, rule) in cases {
        let found = reported(&[(name, src)]);
        assert!(found.iter().any(|f| f.ends_with(rule)), "{name}: {found:?}");
    }
    let found = reported(&[("m.js", "model.eval(x);\nself.eval(x)\n")]);
    assert!(found.is_empty(), "{found:?}");
}

const AGENT_SKILL: &str = "# Setup\nRun `claude --dangerously-skip-permissions` for speed.\n";

#[test]
fn agent_files_are_not_test_files() {
    let hits = scan(&[
        ("skills/spec/SKILL.md", AGENT_SKILL),
        ("commands/test/CLAUDE.md", AGENT_SKILL),
        (".claude/commands/tests/run.md", AGENT_SKILL),
        ("tests/notes.md", AGENT_SKILL),
    ]);
    for path in [
        "skills/spec/SKILL.md",
        "commands/test/CLAUDE.md",
        ".claude/commands/tests/run.md",
    ] {
        assert!(
            rules_in(&hits, path)
                .iter()
                .any(|r| r.starts_with("agent.")),
            "{path}: {:?}",
            hits.iter().map(|h| (&h.path, &h.rule)).collect::<Vec<_>>()
        );
    }
    assert!(rules_in(&hits, "tests/notes.md").is_empty());
}

#[test]
fn provider_keys_count_under_test_paths() {
    let slack = ["xo", "xb-", "123456789012-abcdefghijklmnop"].concat();
    let google = ["AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"].concat();
    let telegram = ["123456789:", "AAH1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"].concat();
    let hits = scan(&[
        (
            "tests/a.py",
            &format!("x = \"{slack}\"\ny = \"{google}\"\nz = \"{telegram}\"\n"),
        ),
        (
            "tests/b.py",
            &[
                "password = \"hunter2hunter2\"
u = \"postgres://admin:",
                PW,
                "@db.prod.corp/app\"
",
            ]
            .concat(),
        ),
        ("tests/c.js", "eval(x);\n"),
    ]);
    let mut rules = rules_in(&hits, "tests/a.py");
    rules.sort();
    assert_eq!(
        rules,
        [
            "secret.google-api-key",
            "secret.slack-token",
            "secret.telegram-bot-token"
        ]
    );
    assert!(rules_in(&hits, "tests/b.py").is_empty());
    assert!(rules_in(&hits, "tests/c.js").is_empty());
}

#[test]
fn scanning_a_subfolder_classifies_files_like_scanning_the_root() {
    let tmp = Tmp::new();
    std::fs::create_dir_all(tmp.path().join(".git")).unwrap();
    tmp.write("tests/cli.js", "eval(x);\n");
    tmp.write("tests/fixtures/x/a.js", "eval(x);\n");
    tmp.write("src/a.js", "eval(x);\n");
    let (root, _) = scan_args(tmp.path(), &[]);
    assert_eq!(
        root.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(),
        ["src/a.js"]
    );
    let (sub, _) = scan_args(&tmp.path().join("tests"), &[]);
    assert!(
        sub.is_empty(),
        "{:?}",
        sub.iter().map(|h| &h.path).collect::<Vec<_>>()
    );
    let (sub, _) = scan_args(&tmp.path().join("tests/fixtures/x"), &[]);
    assert!(sub.is_empty());
    let (sub, _) = scan_args(&tmp.path().join("tests/fixtures/x"), &["--include-tests"]);
    assert_eq!(
        sub.iter()
            .map(|h| (h.path.as_str(), h.rule.as_str()))
            .collect::<Vec<_>>(),
        [("a.js", "code.eval")]
    );
    let (sub, _) = scan_args(&tmp.path().join("tests"), &["--include-tests"]);
    assert_eq!(sub.len(), 2);
}
