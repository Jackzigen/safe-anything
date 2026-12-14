mod common;

use std::collections::BTreeSet;

fn check(family: &str) {
    check_with(family, safe_anything::Options::offline(), None);
}

fn check_with(family: &str, options: safe_anything::Options, packages: Option<usize>) {
    let root = common::fixtures().join(family);
    let expected: BTreeSet<String> = std::fs::read_to_string(root.join("EXPECTED"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.trim().to_string())
        .collect();
    let report = safe_anything::scan(&root, &options).unwrap();
    assert!(
        report.files_scanned > 0,
        "no file of {} was scanned: an ignore file above the temp dir may hide them",
        root.display()
    );
    if let Some(n) = packages {
        assert_eq!(report.packages_checked, n, "packages read from lockfiles");
    }
    let found: BTreeSet<String> = report
        .findings
        .iter()
        .map(|f| format!("{}:{} {}", f.path, f.line, f.rule))
        .collect();
    let missing: Vec<_> = expected.difference(&found).collect();
    let extra: Vec<_> = found.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "missing (not found): {missing:#?}\nextra (false positives): {extra:#?}"
    );
}

#[test]
fn secrets() {
    check("secrets");
}

/// A PuTTY key written inline, with the given `Encryption:` value.
fn putty_key(encryption: &str) -> String {
    format!(
        "PuTTY-User-Key-File-3: ssh-ed25519\n\
         Encryption: {encryption}\n\
         Comment: deploy@example\n\
         Public-Lines: 2\n\
         AAAAC3NzaC1lZDI1NTE5AAAAIQ7mZ2xK9pL4vR8tN3wB6yH1cF5jD0sGkLx9PqRt\n\
         Yw2Mn8Ab5Cd3Ef7Gh1Jk\n\
         Private-Lines: 1\n\
         AAAAIHq7mZ2xK9pL4vR8tN3wB6yH1cF5jD0sGkLx9PqRtYw2Mn8Ab5Cd3Ef7Gh1Jk\n\
         Private-MAC: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    )
}

/// The `path:line rule` findings of a scan of one file written inline.
fn scan_inline(label: &str, name: &str, body: &str) -> BTreeSet<String> {
    let dir = common::TempDir::new(label);
    std::fs::write(dir.path().join(name), body).unwrap();
    let report = safe_anything::scan(dir.path(), &safe_anything::Options::offline()).unwrap();
    report
        .findings
        .iter()
        .map(|f| format!("{}:{} {}", f.path, f.line, f.rule))
        .collect()
}

#[test]
fn putty_key_is_reported() {
    // Self-contained: the keys are written inline, so this test runs on a tree
    // that has the fixture but not the `putty-key` fake value.
    for (label, encryption) in [("putty-plain", "none"), ("putty-encrypted", "aes256-cbc")] {
        let found = scan_inline(label, "deploy.ppk", &putty_key(encryption));
        let expected = BTreeSet::from(["deploy.ppk:1 secret.private-key".to_string()]);
        let missing: Vec<_> = expected.difference(&found).collect();
        assert!(
            missing.is_empty(),
            "{label}: missing (not found): {missing:#?}\nfound: {found:#?}"
        );
    }

    let line = "Q7mZ2xK9pL4vR8tN".repeat(4);
    let rsa = [
        "PuTTY-User-Key-File-3: ssh-rsa\nEncryption: aes256-cbc\nComment: rsa-key\nPublic-Lines: 6\n",
        &format!("{line}\n").repeat(6),
        "Key-Derivation: Argon2id\nArgon2-Memory: 8192\nArgon2-Passes: 13\n",
        "Argon2-Parallelism: 1\nArgon2-Salt: 0123456789abcdef\nPrivate-Lines: 14\n",
        &format!("{line}\n").repeat(14),
    ]
    .concat();
    let found = scan_inline("putty-rsa", "deploy.ppk", &rsa);
    assert!(
        found.contains("deploy.ppk:1 secret.private-key"),
        "RSA PuTTY key with Argon2 header lines missed: {found:#?}"
    );

    // A PuTTY header with no `Private-Lines:` has no private part, so it stays quiet.
    let public_only = concat!(
        "PuTTY-User-Key-File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Comment: deploy@example\n",
        "Public-Lines: 2\n",
        "AAAAC3NzaC1lZDI1NTE5AAAAIQ7mZ2xK9pL4vR8tN3wB6yH1cF5jD0sGkLx9PqRt\n",
        "Yw2Mn8Ab5Cd3Ef7Gh1Jk\n",
    );
    let found = scan_inline("putty-public-only", "deploy.ppk", public_only);
    assert!(
        !found.iter().any(|f| f.ends_with("secret.private-key")),
        "public-only PuTTY header reported (not quiet): {found:#?}"
    );
}

#[test]
fn secrets_without_gitignore() {
    // Self-contained: the project is built in a temp dir so the test does not
    // depend on a fixture folder that must exist alongside it.
    let dir = common::TempDir::new("no-gitignore");
    let root = dir.path();
    std::fs::write(root.join(".env"), "SETTING=example-value\n").unwrap();
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule == "secret.env-not-ignored")
        .expect("expected an unignored .env finding");
    assert_eq!(finding.path, ".env");
    assert_eq!(finding.line, 1);
    assert!(
        finding.snippet.is_empty(),
        "secret leaked in snippet: {}",
        finding.snippet
    );
    assert!(!format!("{finding:?}").contains("example-value"));
}

#[test]
fn azure_storage_container_access_type() {
    let dir = common::TempDir::new("azure-container-access");
    let root = dir.path();
    std::fs::write(
        root.join("main.tf"),
        "resource \"azurerm_storage_container\" \"uploads\" {\n  name = \"uploads\"\n  container_access_type = \"blob\"\n}\n\
         resource \"azurerm_storage_container\" \"backups\" {\n  name = \"backups\"\n  container_access_type = \"container\"\n}\n\
         resource \"azurerm_storage_container\" \"logs\" {\n  name = \"logs\"\n  container_access_type = \"private\"\n}\n",
    )
    .unwrap();
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    let mut found: Vec<usize> = report
        .findings
        .iter()
        .filter(|f| f.rule == "config.tf-public-bucket")
        .map(|f| f.line)
        .collect();
    found.sort();
    let missing: Vec<usize> = [3, 7].into_iter().filter(|l| !found.contains(l)).collect();
    assert!(
        missing.is_empty() && found == [3, 7],
        "missing (not found): {missing:?}; found lines: {found:?}"
    );
}

#[test]
fn env_example_without_gitignore() {
    let dir = common::TempDir::new("example-no-gitignore");
    let root = dir.path();
    std::fs::write(root.join(".env.example"), "SETTING=\n").unwrap();
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule == "secret.env-not-ignored"),
        "a lone .env.example should not be reported"
    );
}

#[test]
fn env_not_ignored_marker_with_rule_ids() {
    let dir = common::TempDir::new("ignore-ids");
    let root = dir.path();
    std::fs::write(root.join(".env"), "SETTING=example-value\n").unwrap();
    let reported = |gitignore: &str| {
        std::fs::write(root.join(".gitignore"), gitignore).unwrap();
        let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
        report
            .findings
            .iter()
            .any(|f| f.rule == "secret.env-not-ignored")
    };
    let other = reported("# safe-anything:ignore code.eval\nnode_modules\n");
    let this = reported("# safe-anything:ignore secret.env-not-ignored\nnode_modules\n");
    let bare = reported("# safe-anything:ignore\nnode_modules\n");
    assert!(other, "a marker for another rule keeps the finding");
    assert!(!this, "a marker for this rule drops it");
    assert!(!bare, "a bare marker drops it");
}

#[test]
fn file_kinds_scanned_and_skipped() {
    let dir = common::TempDir::new("file-kinds");
    let root = dir.path();
    let line = format!("aws_access_key_id = {}\n", common::fake("aws"));
    let filler = "x".repeat(10_000);
    let files: &[(&str, Vec<u8>)] = &[
        // Scanned: text, whatever the extension, and the key may come after 8 KB.
        ("notes.weird", line.clone().into_bytes()),
        ("long.txt", format!("{filler}\n{line}").into_bytes()),
        ("late-zero.weird", format!("{line}{filler}\0").into_bytes()),
        (
            "exact-8k.txt",
            format!("{}\n{line}", "x".repeat(8191 - line.len())).into_bytes(),
        ),
        ("report.pdf", line.clone().into_bytes()),
        // Skipped: a zero byte in the first 8 KB means binary.
        ("blob.weird", format!("\0{line}").into_bytes()),
        (
            "zero-at-8191.weird",
            format!("{line}{}\0", "x".repeat(8191 - line.len())).into_bytes(),
        ),
        // Skipped by name, without being read.
        ("app.min.js", line.clone().into_bytes()),
        ("app.js.map", line.clone().into_bytes()),
        ("server.log", line.clone().into_bytes()),
        ("rows.jsonl", line.clone().into_bytes()),
        ("logo.png", line.clone().into_bytes()),
        ("font.woff2", line.clone().into_bytes()),
        ("bundle.zip", line.clone().into_bytes()),
    ];
    for (name, bytes) in files {
        std::fs::write(root.join(name), bytes).unwrap();
    }
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    let found: BTreeSet<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule == "secret.aws-access-key")
        .map(|f| f.path.as_str())
        .collect();
    let expected = BTreeSet::from([
        "exact-8k.txt",
        "late-zero.weird",
        "long.txt",
        "notes.weird",
        "report.pdf",
    ]);
    assert_eq!(found, expected);
    assert_eq!(report.files_scanned, 5);
}

#[test]
fn credential_dirs_are_skipped_when_walking() {
    let dir = common::TempDir::new("credential-dirs");
    let root = dir.path();
    let line = format!("aws_access_key_id = {}\n", common::fake("aws"));
    for name in [".ssh", ".gnupg", ".aws", ".azure", ".kube"] {
        let sub = root.join(name);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("probe.txt"), &line).unwrap();
    }
    let control = root.join("src");
    std::fs::create_dir_all(&control).unwrap();
    std::fs::write(control.join("control.txt"), &line).unwrap();
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    let found: BTreeSet<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule == "secret.aws-access-key")
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(found, BTreeSet::from(["src/control.txt"]));
    assert_eq!(report.files_scanned, 1);
}

#[test]
fn credential_dir_look_alikes_are_still_walked() {
    let dir = common::TempDir::new("credential-look-alikes");
    let root = dir.path().join(".aws").join("project");
    let line = format!("aws_access_key_id = {}\n", common::fake("aws"));
    let dirs = [
        "aws",
        "ssh",
        "kube",
        ".ssh-backup",
        ".awsx",
        ".azure-pipelines",
        ".gnupg2",
        "src/.kube.d",
    ];
    for name in dirs {
        let sub = root.join(name);
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("probe.txt"), &line).unwrap();
    }
    std::fs::write(root.join(".kube"), &line).unwrap();
    let report = safe_anything::scan(&root, &safe_anything::Options::offline()).unwrap();
    let found: BTreeSet<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule == "secret.aws-access-key")
        .map(|f| f.path.as_str())
        .collect();
    let mut expected: BTreeSet<String> = dirs.iter().map(|d| format!("{d}/probe.txt")).collect();
    expected.insert(".kube".to_string());
    assert_eq!(
        found,
        expected.iter().map(String::as_str).collect::<BTreeSet<_>>()
    );
}

#[test]
fn file_in_a_credential_dir_named_explicitly_is_scanned() {
    let dir = common::TempDir::new("credential-dir-named-file");
    let sub = dir.path().join(".ssh");
    std::fs::create_dir_all(&sub).unwrap();
    let file = sub.join("probe.txt");
    std::fs::write(
        &file,
        format!("aws_access_key_id = {}\n", common::fake("aws")),
    )
    .unwrap();
    let report = safe_anything::scan(&file, &safe_anything::Options::offline()).unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "secret.aws-access-key"),
        "a file named explicitly is scanned, even inside .ssh"
    );
    assert_eq!(report.files_scanned, 1);
}

#[test]
fn gitignore_must_really_match_env() {
    // (.gitignore contents, env file in the project, expect the finding)
    let cases = [
        (".envrc\n", ".env", true),
        (".env.local\n", ".env", true),
        (".env.example\n", ".env", true),
        (".env.*\n", ".env", true),
        ("# .env\n", ".env", true),
        (".env/\n", ".env", true),
        ("config/.env\n", ".env", true),
        (".env*\n!.env\n", ".env", true),
        ("node_modules\n", ".env", true),
        (".env\n", ".env.production", false),
        ("/.env\n", ".env.production", false),
        ("**/.env\n", ".env.production", false),
        ("*.env\n", ".env.production", false),
        (".env   \n", ".env.production", false),
        (".env\r\n", ".env.production", false),
        ("\u{feff}.env\n", ".env.production", false),
        (".env*\n!.env.production\n", ".env.production", false),
        (".env\n!.env.example\n", ".env.production", false),
    ];
    let mut wrong = Vec::new();
    for (gitignore, env, expected) in cases {
        let dir = common::TempDir::new("env-patterns");
        let root = dir.path();
        std::fs::write(root.join(".gitignore"), gitignore).unwrap();
        std::fs::write(root.join(env), "DEBUG=1\n").unwrap();
        let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
        let found = report
            .findings
            .iter()
            .any(|f| f.rule == "secret.env-not-ignored");
        if found != expected {
            wrong.push((gitignore, env, expected));
        }
    }
    assert!(
        wrong.is_empty(),
        "(gitignore, env file, expected finding): {wrong:#?}"
    );
}

#[test]
fn code() {
    check("code");
    // PHP TLS switches that the fixture also covers. Checked inline so this test
    // fails on a rule that misses them, whatever the fixture files contain.
    let dir = common::TempDir::new("php-tls");
    let root = dir.path();
    std::fs::create_dir_all(root.join("api")).unwrap();
    // Lines 2 to 19 are filler so the switches start on line 20. Lines 22, 25, 26 and 27 must stay quiet.
    let mut php = String::from("<?php\n");
    php.push_str(&"// filler\n".repeat(18));
    php.push_str("curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);\n");
    php.push_str("$ctx = stream_context_create(['ssl' => ['verify_peer' => false]]);\n");
    php.push_str("curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);\n");
    php.push_str("$ctx = stream_context_create(['ssl' => ['verify_peer_name' => false]]);\n");
    php.push_str("$client = new GuzzleHttp\\Client(['verify' => false]);\n");
    php.push_str("$ctx = stream_context_create(['ssl' => ['verify_peer' => true]]);\n");
    php.push_str("$client = new GuzzleHttp\\Client(['verify' => '/etc/ssl/private-ca.pem']);\n");
    php.push_str("$form = ['verify' => false];\n");
    std::fs::write(root.join("api/index.php"), php).unwrap();
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    let found: BTreeSet<String> = report
        .findings
        .iter()
        .filter(|f| f.rule == "code.tls-verify-off")
        .map(|f| format!("{}:{} {}", f.path, f.line, f.rule))
        .collect();
    let expected: BTreeSet<String> = [
        "api/index.php:20 code.tls-verify-off".to_string(),
        "api/index.php:21 code.tls-verify-off".to_string(),
        "api/index.php:23 code.tls-verify-off".to_string(),
        "api/index.php:24 code.tls-verify-off".to_string(),
    ]
    .into_iter()
    .collect();
    assert_eq!(found, expected, "PHP TLS verification switched off");
}

#[test]
fn agent() {
    check("agent");
}

#[test]
fn mobile() {
    check("mobile");
}

#[test]
fn config() {
    check("config");
}

#[test]
fn config_privileged_container_in_gha_options() {
    // A job `container:` and a service with `options: --privileged` run `docker run --privileged`.
    // The flag is only a whole word in `options:`. The line numbers below are asserted on purpose.
    let dir = common::TempDir::new("gha-privileged");
    let mut lines: Vec<String> = vec!["on: push".into(), "jobs:".into()];
    while lines.len() < 269 {
        lines.push("  # filler".into());
    }
    lines.extend([
        "  privileged-container:".into(), // 270
        "    container: { image: node:20, options: --privileged }".into(), // 271
        "    services:".into(),           // 272
        "      dind:".into(),             // 273
        "        image: docker:27-dind".into(), // 274
        "        options: --name dind --privileged".into(), // 275
        "  quiet:".into(),                // 276
        "    container: { image: node:20, options: --cpus 2 --privileged-mode }".into(), // 277
        "  quoted:".into(),               // 278
        "    container:".into(),          // 279
        "      image: node:20".into(),    // 280
        "      options: \"--privileged\"".into(), // 281
        "  in-quotes:".into(),            // 282
        "    note: \"echo {options: --privileged}\"".into(), // 283
    ]);
    let workflows = dir.path().join(".github/workflows");
    std::fs::create_dir_all(&workflows).unwrap();
    std::fs::write(workflows.join("ci.yml"), lines.join("\n") + "\n").unwrap();
    // Outside a workflow, `options:` is not a GitHub Actions container: stays quiet.
    let deploy = dir.path().join("deploy");
    std::fs::create_dir_all(&deploy).unwrap();
    std::fs::write(
        deploy.join("job.yml"),
        "jobs:\n  run:\n    options: --privileged\n",
    )
    .unwrap();
    let report = safe_anything::scan(dir.path(), &safe_anything::Options::offline()).unwrap();
    let found: BTreeSet<String> = report
        .findings
        .iter()
        .filter(|f| f.rule == "config.privileged-container")
        .map(|f| format!("{}:{} {}", f.path, f.line, f.rule))
        .collect();
    let expected = BTreeSet::from([
        ".github/workflows/ci.yml:271 config.privileged-container".to_string(),
        ".github/workflows/ci.yml:275 config.privileged-container".to_string(),
        ".github/workflows/ci.yml:281 config.privileged-container".to_string(),
    ]);
    assert_eq!(found, expected, "GitHub Actions options: --privileged");
}

struct Known(&'static [(&'static str, &'static str, &'static str)]);

impl safe_anything::Advisories for Known {
    fn lookup(
        &self,
        packages: &[safe_anything::Package],
    ) -> Result<std::collections::HashMap<usize, Vec<safe_anything::Advisory>>, String> {
        let mut out = std::collections::HashMap::new();
        for (i, p) in packages.iter().enumerate() {
            if self
                .0
                .contains(&(p.ecosystem.as_str(), p.name.as_str(), p.version.as_str()))
            {
                out.insert(
                    i,
                    vec![safe_anything::Advisory {
                        id: "GHSA-test-0001".into(),
                        summary: "Test advisory".into(),
                        severity: safe_anything::Severity::High,
                        fixed: Some("9.9.9".into()),
                    }],
                );
            }
        }
        Ok(out)
    }
}

#[test]
fn deps() {
    let known = Known(&[
        ("npm", "lodash", "4.17.20"),
        ("PyPI", "requests", "2.19.0"),
        ("Go", "github.com/gin-gonic/gin", "1.6.0"),
        ("RubyGems", "rack", "2.0.0"),
        ("crates.io", "smallvec", "1.0.0"),
        ("Packagist", "guzzlehttp/guzzle", "6.5.0"),
        ("Pub", "http", "0.13.2"),
        ("SwiftURL", "github.com/vapor/vapor", "4.0.0"),
    ]);
    let options = safe_anything::Options {
        advisories: Some(Box::new(known)),
        include_tests: false,
    };
    // Entries that are not fetched from a registry must be skipped (not counted
    // as a dependency): the `my-app@workspace:.` entry in web/yarn.lock, and the
    // gems in the `GIT` and `PATH` sections of rb/Gemfile.lock, and the editable
    // git checkout of `requests` in pipenv/Pipfile.lock. Only the gems in its two
    // `GEM` sections count. In bun/bun.lock the `ui@workspace:` and `debug@github:`
    // entries are skipped the same way. In swift/Package.resolved only `vapor` counts:
    // the branch and bare-revision pins have no version, and the other two are local.
    check_with("deps", options, Some(32));
}

/// Writes a package-lock.json listing `n` packages, padded with a long
/// `resolved` URL so a few thousand entries pass the size of an ordinary file.
/// Sorted, the keys are in byte order as npm writes them; otherwise `pkg-{i}`
/// sits in numeric order, and its version is on line `7 + 5 * i`.
fn big_lockfile(dir: &std::path::Path, n: usize, sorted: bool) -> u64 {
    let mut text = String::from(
        "{\n  \"name\": \"app\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": { \"name\": \"app\" }",
    );
    let mut ids: Vec<usize> = (0..n).collect();
    if sorted {
        ids.sort_by_key(|i| format!("pkg-{i}"));
    }
    for i in ids {
        text.push_str(&format!(
            ",\n    \"node_modules/pkg-{i}\": {{\n      \"version\": \"1.0.{i}\",\n      \"resolved\": \"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.0.{i}.tgz\",\n      \"integrity\": \"sha512-{}\"\n    }}",
            "a".repeat(88)
        ));
    }
    text.push_str("\n  }\n}\n");
    std::fs::write(dir.join("package-lock.json"), &text).unwrap();
    text.len() as u64
}

#[test]
fn large_lockfile_is_still_read() {
    let dir = common::TempDir::new("big-lock");
    let size = big_lockfile(dir.path(), 12_000, true);
    let report = safe_anything::scan(dir.path(), &safe_anything::Options::offline()).unwrap();
    assert!(
        size > 2 * 1024 * 1024,
        "the lockfile should be over 2 MB, it is {size} bytes"
    );
    assert_eq!(
        report.packages_checked, 12_000,
        "packages read from a {size}-byte lockfile"
    );
}

#[test]
fn large_lockfile_out_of_byte_order_keeps_its_lines() {
    let dir = common::TempDir::new("big-lock-unsorted");
    big_lockfile(dir.path(), 12_000, false);
    let options = safe_anything::Options {
        advisories: Some(Box::new(Known(&[
            ("npm", "pkg-9", "1.0.9"),
            ("npm", "pkg-10", "1.0.10"),
            ("npm", "pkg-11999", "1.0.11999"),
        ]))),
        include_tests: false,
    };
    let report = safe_anything::scan(dir.path(), &options).unwrap();
    let mut lines: Vec<usize> = report.findings.iter().map(|f| f.line).collect();
    lines.sort_unstable();
    assert_eq!(report.packages_checked, 12_000);
    assert_eq!(lines, [7 + 5 * 9, 7 + 5 * 10, 7 + 5 * 11_999]);
}

#[test]
fn binary_bun_lockfile_is_named() {
    let dir = common::TempDir::new("bun-lockb");
    let root = dir.path();
    std::fs::create_dir_all(root.join("web")).unwrap();
    for name in ["bun.lockb", "web/bun.lockb"] {
        std::fs::write(root.join(name), b"\0bun-lockfile").unwrap();
    }
    // Another binary file, and a text lockfile, are not named.
    std::fs::write(root.join("logo.bin"), b"\0\0\0").unwrap();
    std::fs::write(root.join("web/yarn.lock"), "").unwrap();
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    assert_eq!(report.lockfiles_binary, ["bun.lockb", "web/bun.lockb"]);
    assert!(report.lockfiles_too_large.is_empty());
    assert_eq!(report.packages_checked, 0);
}

#[test]
fn binary_bun_lockfile_is_omitted_when_a_text_lockfile_sits_next_to_it() {
    let dir = common::TempDir::new("bun-both");
    let root = dir.path();
    std::fs::create_dir_all(root.join("a")).unwrap();
    std::fs::create_dir_all(root.join("b")).unwrap();
    for name in ["bun.lock", "a/bun.lock"] {
        std::fs::write(
            root.join(name),
            r#"{"lockfileVersion":1,"workspaces":{},"packages":{}}"#,
        )
        .unwrap();
    }
    for name in ["bun.lockb", "a/bun.lockb", "b/bun.lockb"] {
        std::fs::write(root.join(name), b"\0bun-lockfile").unwrap();
    }
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    // Only the lone binary lockfile is named; the one beside bun.lock is not.
    assert_eq!(report.lockfiles_binary, ["b/bun.lockb"]);
    assert_eq!(report.packages_checked, 0);
}

#[test]
fn lockfile_over_the_limit_is_named() {
    let dir = common::TempDir::new("huge-lock");
    let root = dir.path();
    std::fs::create_dir_all(root.join("web")).unwrap();
    // Sized from the metadata, so these are never read.
    let over = 64 * 1024 * 1024 + 1;
    for name in ["web/yarn.lock", "notes.txt"] {
        std::fs::File::create(root.join(name))
            .unwrap()
            .set_len(over)
            .unwrap();
    }
    let report = safe_anything::scan(root, &safe_anything::Options::offline()).unwrap();
    assert_eq!(report.lockfiles_too_large, ["web/yarn.lock"]);
    assert_eq!(report.packages_checked, 0);
}

#[test]
fn crlf_lockfiles_keep_their_line_endings() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/deps");
    for name in ["py/poetry.lock", "yarn/yarn.lock"] {
        for root in [source.as_path(), common::fixtures().join("deps").as_path()] {
            let bytes = std::fs::read(root.join(name)).unwrap();
            let text = String::from_utf8(bytes).unwrap();
            assert!(
                text.contains("\r\n"),
                "{name} in {} lost its CRLF line endings",
                root.display()
            );
            assert!(
                !text.replace("\r\n", "").contains('\n'),
                "{name} in {} mixes line endings",
                root.display()
            );
        }
    }
}
