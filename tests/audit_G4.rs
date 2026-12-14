use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const PK: &str = concat!("PRIVATE ", "KEY");

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-audit-g4-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Found {
    rule: String,
    line: u64,
    snippet: String,
}

struct Scan {
    found: Vec<Found>,
    raw: String,
}

impl Scan {
    fn has(&self, rule: &str) -> bool {
        self.found.iter().any(|f| f.rule == rule)
    }

    fn lines(&self, rule: &str) -> Vec<u64> {
        self.found
            .iter()
            .filter(|f| f.rule == rule)
            .map(|f| f.line)
            .collect()
    }

    fn snippets(&self, rule: &str) -> Vec<&str> {
        self.found
            .iter()
            .filter(|f| f.rule == rule)
            .map(|f| f.snippet.as_str())
            .collect()
    }
}

fn scan(files: &[(&str, &str)]) -> Scan {
    let dir = TempDir::new();
    for (name, content) in files {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .arg(dir.path())
        .args(["--json", "--offline", "--fail-on", "never"])
        .output()
        .unwrap();
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!(
            "not json: {e}\n{raw}\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let found = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| Found {
            rule: f["rule"].as_str().unwrap().to_string(),
            line: f["line"].as_u64().unwrap(),
            snippet: f["snippet"].as_str().unwrap_or("").to_string(),
        })
        .collect();
    Scan { found, raw }
}

fn rules_of(files: &[(&str, &str)]) -> Vec<(String, u64)> {
    let mut v: Vec<_> = scan(files)
        .found
        .into_iter()
        .filter(|f| f.rule != "secret.env-not-ignored")
        .map(|f| (f.rule, f.line))
        .collect();
    v.sort();
    v
}

const REAL: &str = "Zq7Wd0000Kx9FakeValueQ7mZ";
const B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";

#[test]
fn gitlab_token_tail_is_masked() {
    let gl = "glpat-";
    let long = format!("{gl}Ab3dEf6hIj9lMn2pQr5tUvWxYz0123456789");
    let routable = format!("{gl}Ab3dEf6hIj9lMn2pQr5t.01.1abcdefgh");
    let deploy = format!("gldt-{}", "Ab3dEf6hIj9lMn2pQr5tUvWxYz0123456789");
    for tok in [long.as_str(), routable.as_str(), deploy.as_str()] {
        let src = format!("token: \"{tok}\"\n");
        let s = scan(&[("a.yml", &src)]);
        assert!(s.has("secret.gitlab-token"), "{tok}: {}", s.raw);
        let tail = &tok[tok.len() - 12..];
        assert!(!s.raw.contains(tail), "tail of {tok} leaked: {}", s.raw);
    }
}

#[test]
fn private_key_embeddings_are_detected() {
    let hdr = format!("-----BEGIN RSA {PK}-----");
    let cases: Vec<(&str, String)> = vec![
        ("ci.yml", format!("key: |\n  {hdr}\n  {B64}\n  abc\n")),
        ("a.sh", format!("# {hdr}\n# {B64}\n")),
        ("a.js", format!("// {hdr}\n// {B64}\n")),
        ("a.java", format!("/*\n * {hdr}\n * {B64}\n */\n")),
        (
            "k.asc",
            format!("-----BEGIN PGP {PK} BLOCK-----\n\nlQVYBGJ{B64}\n"),
        ),
        (
            "k.pem",
            format!("{hdr}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCDEF\n\n{B64}\n"),
        ),
        (
            "sa.json",
            format!("{{\"k\":\"{hdr}\\r\\n{B64}\\r\\nabc\\r\\n\"}}"),
        ),
        ("k.pem", format!("{hdr} \n{B64}\n")),
        ("k.pem", format!("{hdr}\r\n{B64}\r\n")),
        (
            "k.json",
            format!("{{\"k\":\"{hdr}\\n\\n{B64}\\n-----END RSA {PK}-----\\n\"}}"),
        ),
    ];
    for (name, src) in &cases {
        let s = scan(&[(name, src)]);
        assert!(s.has("secret.private-key"), "{name} {src:?}: {}", s.raw);
        assert!(
            !s.raw.contains(&B64[8..]),
            "{name} {src:?} leaked the key body: {}",
            s.raw
        );
    }
}

#[test]
fn private_key_mentions_in_prose_are_not_keys() {
    for (name, src) in [
        (
            "README.md",
            format!("It starts with -----BEGIN OPENSSH {PK}----- in the file.\n"),
        ),
        (
            "d.json",
            format!("{{\"k\": \"-----BEGIN {PK}-----\\nYOUR_KEY_HERE\\n-----END {PK}-----\\n\"}}"),
        ),
        (
            "d.json",
            format!("{{\"k\": \"-----BEGIN {PK}-----\\n and ends with -----END {PK}-----\\n\"}}"),
        ),
        (
            "d.md",
            format!("-----BEGIN {PK}-----\n<paste the key here>\n-----END {PK}-----\n"),
        ),
    ] {
        let s = scan(&[(name, &src)]);
        assert!(!s.has("secret.private-key"), "{name} {src:?}: {}", s.raw);
    }
}

#[test]
fn json_private_key_is_masked_through_mixed_escapes() {
    let body2 = "SECONDLINEBODYSECONDLINEBODYSECONDLINEBODY12";
    let hdr = format!("-----BEGIN {PK}-----");
    let end = format!("-----END {PK}-----");
    for sep in ["\\r\\n", "\\n\\n", "\\n\\r\\n"] {
        let src = format!("{{\"private_key\":\"{hdr}\\n{B64}{sep}{body2}\\n{end}\\n\"}}");
        let s = scan(&[("sa.json", &src)]);
        assert!(s.has("secret.private-key"), "{sep}: {}", s.raw);
        assert!(
            !s.raw.contains(body2),
            "{sep} leaked second line: {}",
            s.raw
        );
        assert!(!s.raw.contains(&B64[8..]), "{sep} leaked: {}", s.raw);
    }
    let all_crlf =
        format!("{{\"private_key\":\"{hdr}\\r\\n{B64}\\r\\n{body2}\\r\\n{end}\\r\\n\"}}");
    let s = scan(&[("sa.json", &all_crlf)]);
    assert!(s.has("secret.private-key"), "{}", s.raw);
    assert!(!s.raw.contains(body2), "{}", s.raw);
}

#[test]
fn env_file_reads_past_a_byte_order_mark() {
    let src = format!("\u{feff}API_KEY={REAL}\n");
    let s = scan(&[(".env", &src)]);
    assert_eq!(s.lines("secret.env-file"), vec![1], "{}", s.raw);
    let src = "\u{feff}API_KEY=your-api-key-here\n";
    let s = scan(&[(".env.example", src)]);
    assert!(!s.has("secret.env-example-value"), "{}", s.raw);
}

#[test]
fn env_values_with_punctuation_and_spaces_are_reported() {
    for value in [
        "Zq7Wd0000K?x9FakeValueQ7mZ",
        "Zq7Wd0000K:x9FakeValueQ7mZ",
        "Zq7Wd0000K~x9FakeValueQ7mZ",
        "Zq7Wd0000K,x9FakeValueQ7mZ",
        "Zq7Wd0000K;x9FakeValueQ7mZ",
        "Zq7Wd0000K(x)9FakeValueQ7mZ",
    ] {
        let src = format!("DB_PASSWORD={value}\n");
        let s = scan(&[(".env", &src)]);
        assert_eq!(s.lines("secret.env-file"), vec![1], "{value}: {}", s.raw);
        let tail = &value[value.len() - 10..];
        assert!(!s.raw.contains(tail), "{value} leaked: {}", s.raw);
    }
    for src in [
        concat!("DB_PASS", "WORD=\"Zq7Wd0000K x9Fake", "ValueQ7mZ\"\n").to_string(),
        concat!("DB_PASS", "WORD='Zq7Wd0000K x9Fake", "ValueQ7mZ'\n").to_string(),
        concat!("DB_PASS", "WORD=\"Zq7Wd0000K\\\"x9Fake", "ValueQ7mZ\"\n").to_string(),
    ] {
        let s = scan(&[(".env", &src)]);
        assert_eq!(s.lines("secret.env-file"), vec![1], "{src}: {}", s.raw);
        assert!(!s.raw.contains("x9FakeValue"), "{src} leaked: {}", s.raw);
    }
}

#[test]
fn env_short_real_passwords_are_reported() {
    let s = scan(&[(
        ".env",
        concat!(
            "DB_PASS",
            "WORD=Xk9fQ2",
            "mZ7pLwRr\nSMTP_PASS=hunter2",
            "hunter2\nJWT_SEC",
            "RET=Aa1Bb2Cc3\n"
        ),
    )]);
    assert_eq!(s.lines("secret.env-file"), vec![1, 2, 3], "{}", s.raw);
    assert!(!s.raw.contains("hunter2hunter2"), "{}", s.raw);
    let s = scan(&[(
        ".env.example",
        concat!("DB_PASS", "WORD=Xk9fQ2", "mZ7pLwRr\n"),
    )]);
    assert_eq!(s.lines("secret.env-example-value"), vec![1], "{}", s.raw);
}

#[test]
fn env_short_values_that_are_not_secrets_stay_quiet() {
    let src = concat!(
        concat!("DB_PASS", "WORD=postgres\n"),
        "SECRET_KEY=secret_key_here\n",
        "API_KEY=insert-key-here\n",
        "PASSWORD=12345678\n",
        "SESSION_SECRET_TTL=31536000\n",
        "API_TOKEN=<token>\n",
        "AUTH_TOKEN_HEADER=Authorization\n",
        "TOKEN_ENDPOINT=https://auth.example.org/oauth/token\n",
        "DB_PASSWORD=${DB_PASSWORD}\n",
        "DB_PASSWORD=\"\"\n",
        "AUTHOR_NAME=\"Jane Q. Public Esq\"\n",
        "PASSWORD_POLICY=strict_policy\n",
        "SMTP_PASS=\n",
        "REDIS_PASSWORD=redis\n",
    );
    assert_eq!(rules_of(&[(".env", src)]), vec![], "{src}");
}

#[test]
fn env_public_prefixed_secrets_are_reported() {
    let s = scan(&[(
        ".env",
        &format!(
            "NEXT_PUBLIC_API_TOKEN={REAL}\nVITE_ADMIN_PASS={REAL}\nNEXT_PUBLIC_DB_PASSWORD={REAL}\nEXPO_PUBLIC_CLIENT_SECRET={REAL}\n"
        ),
    )]);
    assert_eq!(s.lines("secret.env-file"), vec![1, 2, 3, 4], "{}", s.raw);
    assert!(!s.raw.contains("FakeValue"), "{}", s.raw);
    let quiet = concat!(
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6\n",
        "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_51Habcdefghijklmnop\n",
        "NEXT_PUBLIC_MAPBOX_TOKEN=pk.eyJ1IjoiYWNtZSIsImEiOiJjbGZvbyJ9\n",
        "NEXT_PUBLIC_POSTHOG_TOKEN=phc_abcdefghijklmnopqrstuvwxyz0123\n",
        concat!("NEXT_PUBLIC_SEARCH_API_", "KEY=a63d9f0c2b", "7e4d18a5f3\n"),
        "VITE_API_TOKEN=your-token-here\n",
    );
    assert_eq!(rules_of(&[(".env", quiet)]), vec![], "{quiet}");
}

#[test]
fn env_like_file_names_are_checked() {
    for name in ["prod.env", "staging.env", ".envrc", "config/prod.env"] {
        let src = format!("export DB_PASSWORD={REAL}\n");
        let s = scan(&[(name, &src)]);
        assert!(s.has("secret.env-file"), "{name} not checked: {}", s.raw);
        assert!(!s.raw.contains("FakeValue"), "{name} leaked: {}", s.raw);
    }
    let s = scan(&[("prod.env.example", &format!("DB_PASSWORD={REAL}\n"))]);
    assert!(s.has("secret.env-example-value"), "{}", s.raw);
    let s = scan(&[("environment.py", &format!("DB_PASSWORD={REAL}\n"))]);
    assert!(!s.has("secret.env-file"), "{}", s.raw);
}

#[test]
fn hardcoded_password_variants() {
    let v = "Zq7Wd0000Kx9FakeValue";
    let cases: Vec<(&str, String)> = vec![
        ("a.go", format!("password := \"{v}\"\n")),
        ("a.go", format!("var dbPassword = \"{v}\"\n")),
        ("a.js", format!("const dbPassword = \"{v}\"\n")),
        ("a.js", format!("const jwtSecret = '{v}'\n")),
        ("a.js", format!("const myAPIKey = \"{v}\"\n")),
        ("a.json", format!("{{\"dbPassword\": \"{v}\"}}\n")),
        ("a.js", format!("const password = `{v}`\n")),
        ("a.py", format!("password = b'{v}'\n")),
        ("a.py", format!("password = r\"{v}\"\n")),
        ("a.yml", format!("db:\n  password: {v}\n")),
        ("a.yaml", format!("db:\n  clientSecret: {v}\n")),
        ("a.properties", format!("db.password={v}\n")),
        ("a.sh", format!("export DB_PASSWORD={v}\n")),
        (
            "docker-compose.yml",
            format!("services:\n a:\n  environment:\n   - DB_PASSWORD={v}\n"),
        ),
        ("a.ini", format!("[db]\nclient_secret = {v}\n")),
    ];
    for (name, src) in &cases {
        let s = scan(&[(name, src)]);
        assert!(
            s.has("secret.hardcoded-password"),
            "{name} {src:?} not found: {}",
            s.raw
        );
        assert!(
            !s.raw.contains("x9Fake"),
            "{name} {src:?} leaked: {}",
            s.raw
        );
    }
}

#[test]
fn hardcoded_password_false_positive_guards() {
    let quiet: Vec<(&str, &str)> = vec![
        ("a.yml", "db:\n  password: ${DB_PASSWORD}\n"),
        ("a.yml", "db:\n  password: !secret db_password\n"),
        ("a.yml", "db:\n  password: {{ vault_password }}\n"),
        ("a.yml", "db:\n  password: changeme\n"),
        ("a.yml", "db:\n  password: some-secret-name\n"),
        ("a.yml", "db:\n  password: |\n    abc\n"),
        ("a.yml", "env:\n  - name: DB_PASSWORD\n    value: x\n"),
        ("a.properties", "db.password=${DB_PASSWORD}\n"),
        ("a.properties", "db.password=\n"),
        ("a.sh", "export DB_PASSWORD=$(cat /run/secrets/db)\n"),
        ("a.sh", "export DB_PASSWORD=\"${DB_PASSWORD}\"\n"),
        ("a.sh", "pwd=/home/user/project\n"),
        ("a.go", "password := os.Getenv(\"DB_PASSWORD\")\n"),
        ("a.js", "const dbPassword = process.env.DB_PASSWORD\n"),
        ("a.js", "const dbPassword = `${process.env.DB_PASSWORD}`\n"),
        ("a.py", "password = request.form['password_confirmation']\n"),
        ("a.py", "password_hash = \"Zq7Wd0000Kx9FakeValue\"\n"),
        (
            "a.rs",
            "ClientEarlyTrafficSecret => \"CLIENT_EARLY_TRAFFIC_SECRET\",\n",
        ),
        ("a.rs", "let secret = b\"\\xb0\\x12\\x34\\x56\\x78\";\n"),
    ];
    for (name, src) in quiet {
        let s = scan(&[(name, src)]);
        assert!(
            !s.has("secret.hardcoded-password"),
            "{name} {src:?}: {}",
            s.raw
        );
    }
}

#[test]
fn mobile_gaps_are_detected() {
    let manifest = "AndroidManifest.xml";
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "A.kt",
            "getSharedPreferences(\"p\", MODE_PRIVATE).edit().putString(\"auth_token\", t).apply()\n",
            "mobile.insecure-storage",
        ),
        (
            "A.java",
            "prefs.edit().putString(\"access_token\", t).apply();\n",
            "mobile.insecure-storage",
        ),
        (
            "A.java",
            "SharedPreferences.Editor editor = p.edit();\neditor.putString(\"password\", pw);\n",
            "mobile.insecure-storage",
        ),
        (
            "A.kt",
            "webView.settings.allowFileAccessFromFileURLs = true\n",
            "mobile.webview-file-access",
        ),
        (
            "Viewer.tsx",
            "<WebView allowUniversalAccessFromFileURLs={true} />\n",
            "mobile.webview-file-access",
        ),
        (
            "Viewer.tsx",
            "<WebView\n  allowFileAccessFromFileURLs\n/>\n",
            "mobile.webview-file-access",
        ),
        (
            "A.kt",
            "settings.allowUniversalAccessFromFileURLs = true\n",
            "mobile.webview-file-access",
        ),
        (
            manifest,
            "<application android:debuggable='true'>\n",
            "mobile.android-debuggable",
        ),
        (
            manifest,
            "<application android:allowBackup='true'>\n",
            "mobile.android-allow-backup",
        ),
        (
            manifest,
            "<application android:usesCleartextTraffic='true'>\n",
            "mobile.android-cleartext",
        ),
        (
            manifest,
            "<provider android:name='x' android:exported='true'/>\n",
            "mobile.android-exported-provider",
        ),
        (
            "Info.plist",
            "<key>NSAllowsArbitraryLoads</key>\n<true></true>\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "Info.plist",
            "<key>NSAllowsArbitraryLoadsInWebContent</key>\n<true/>\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "Info.plist",
            "<key>NSExceptionAllowsInsecureHTTPLoads</key>\n<true/>\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "app.json",
            "{\"expo\":{\"ios\":{\"infoPlist\":{\"NSAppTransportSecurity\":{\n\"NSAllowsArbitraryLoads\": true}}}}}\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "app.config.js",
            "export default { ios: { infoPlist: { NSAppTransportSecurity: { NSAllowsArbitraryLoadsInWebContent: true } } } };\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "app.config.ts",
            "const c = { ios: { infoPlist: { NSAppTransportSecurity: { 'NSAllowsArbitraryLoadsForMedia': true } } } };\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "res/xml/config.xml",
            "<base-config cleartextTrafficPermitted=\"true\"/>\n",
            "mobile.android-cleartext",
        ),
        (
            "res/xml/netsec.xml",
            "<base-config cleartextTrafficPermitted='true'/>\n",
            "mobile.android-cleartext",
        ),
        (
            "build.gradle",
            "android {\n    buildTypes {\n        release {\n            debuggable true\n        }\n    }\n}\n",
            "mobile.android-debuggable",
        ),
        (
            "build.gradle.kts",
            "android {\n    buildTypes {\n        getByName(\"release\") {\n            isDebuggable = true\n        }\n    }\n}\n",
            "mobile.android-debuggable",
        ),
    ];
    for (name, src, rule) in cases {
        let s = scan(&[(name, src)]);
        assert!(s.has(rule), "{name} {src:?} want {rule}: {}", s.raw);
    }
}

#[test]
fn mobile_false_positive_guards() {
    for (name, src, rule) in [
        (
            "app/src/debug/AndroidManifest.xml",
            "<application android:usesCleartextTraffic=\"true\" android:debuggable=\"true\">\n",
            "mobile.android-cleartext",
        ),
        (
            "app/src/debug/AndroidManifest.xml",
            "<application android:usesCleartextTraffic=\"true\" android:debuggable=\"true\">\n",
            "mobile.android-debuggable",
        ),
        (
            "app/src/debug/res/xml/network_security_config.xml",
            "<base-config cleartextTrafficPermitted=\"true\"/>\n",
            "mobile.android-cleartext",
        ),
        (
            "A.kt",
            "bundle.putString(\"token\", t)\nintent.putString(\"auth_token\", t)\n",
            "mobile.insecure-storage",
        ),
        (
            "Info.plist",
            "<key>NSAllowsArbitraryLoads</key>\n<false/>\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "Viewer.kt",
            "webView.settings.javaScriptEnabled = true // allowFileAccessFromFileURLs stays off\n",
            "mobile.webview-file-access",
        ),
        (
            "Viewer.kt",
            "val fileAccess = webView.settings.allowFileAccessFromFileURLs\n",
            "mobile.webview-file-access",
        ),
        (
            "Viewer.kt",
            "Log.d(TAG, \"allowUniversalAccessFromFileURLs is off\")\n",
            "mobile.webview-file-access",
        ),
        (
            "app.json",
            "{\"expo\":{\"ios\":{\"infoPlist\":{\"NSAppTransportSecurity\":{\n\"NSAllowsArbitraryLoads\": false}}}}}\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "app.config.js",
            "export default { ios: { infoPlist: { NSAppTransportSecurity: { NSAllowsArbitraryLoads: false } } } };\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "app.config.js",
            "// NSAllowsArbitraryLoads: true\nexport default {};\n",
            "mobile.ios-ats-disabled",
        ),
        (
            "build.gradle",
            "android {\n    buildTypes {\n        debug {\n            debuggable true\n        }\n    }\n}\n",
            "mobile.android-debuggable",
        ),
        (
            "build.gradle.kts",
            "android {\n    buildTypes {\n        getByName(\"debug\") {\n            isDebuggable = true\n        }\n    }\n}\n",
            "mobile.android-debuggable",
        ),
    ] {
        let s = scan(&[(name, src)]);
        assert!(!s.has(rule), "{name} {src:?}: {}", s.raw);
    }
    let s = scan(&[(
        "AndroidManifest.xml",
        "<provider android:name=\"x\" android:exported=\"true\"/>\n",
    )]);
    assert_eq!(s.snippets("mobile.android-exported-provider").len(), 1);
    let s = scan(&[(
        "AndroidManifest.xml",
        "<provider android:name=\"x\" android:exported=\"true\" android:permission=\"p\"/>\n",
    )]);
    assert!(!s.has("mobile.android-exported-provider"), "{}", s.raw);
}
