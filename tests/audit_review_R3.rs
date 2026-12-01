use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-review-r3-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn scan(&self) -> Scan {
        let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
            .arg(&self.0)
            .args(["--json", "--offline", "--fail-on", "never"])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        let raw = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.code().is_some(),
            "the scanner died: {:?}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let report: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|e| {
            panic!(
                "not json: {e}\n{raw}\n{}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        let found = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| Found {
                rule: f["rule"].as_str().unwrap().to_string(),
                line: f["line"].as_u64().unwrap(),
                snippet: f["snippet"].as_str().unwrap_or("").to_string(),
                fix: f["fix"].as_str().unwrap_or("").to_string(),
            })
            .collect();
        Scan { found, raw }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Found {
    rule: String,
    line: u64,
    snippet: String,
    fix: String,
}

struct Scan {
    found: Vec<Found>,
    raw: String,
}

impl Scan {
    fn of(&self, rule: &str) -> Vec<&Found> {
        self.found.iter().filter(|f| f.rule == rule).collect()
    }

    fn has(&self, rule: &str) -> bool {
        !self.of(rule).is_empty()
    }
}

fn scan_one(rel: &str, content: impl AsRef<[u8]>) -> Scan {
    let d = Dir::new();
    d.write(rel, content);
    d.scan()
}

fn secret() -> String {
    ["Zx9mKq2L", "pW7vRt4N", "bYc"].concat()
}

#[test]
fn codex_multiline_credential_is_masked_on_the_key_line() {
    let v = secret();
    let (head, tail) = v.split_at(10);
    let src = format!(
        "[mcp_servers.a]\ncommand = \"node\"\nenv = {{ API_TOKEN = \"\"\"{head}\\\n   {tail}\"\"\" }}\n"
    );
    let s = scan_one(".codex/config.toml", &src);
    let hits = s.of("agent.mcp-plaintext-secret");
    assert_eq!(hits.len(), 1, "{}", s.raw);
    assert_eq!(hits[0].line, 3, "{}", s.raw);
    assert!(!s.raw.contains(&head[4..]), "{}", s.raw);
    assert!(!s.raw.contains(tail), "{}", s.raw);
}

#[test]
fn codex_multiline_literal_credential_is_masked_on_the_key_line() {
    let v = secret();
    let (head, tail) = v.split_at(10);
    let src = format!(
        "[mcp_servers.a]\ncommand = \"node\"\n[mcp_servers.a.env]\nAPI_TOKEN = '''{head}\n{tail}'''\n"
    );
    let s = scan_one(".codex/config.toml", &src);
    let hits = s.of("agent.mcp-plaintext-secret");
    assert_eq!(hits.len(), 1, "{}", s.raw);
    assert!(!s.raw.contains(&head[4..]), "{}", s.raw);
    assert!(!s.raw.contains(tail), "{}", s.raw);
}

#[test]
fn codex_single_line_credentials_stay_masked() {
    let v = secret();
    let src = format!(
        "[mcp_servers.a]\ncommand = \"node\"\n[mcp_servers.a.env]\nA_TOKEN = \"{v}\"\nB_TOKEN = '{v}'\nC_TOKEN = \"\"\"{v}\"\"\"\nD_TOKEN = '''{v}'''\n"
    );
    let s = scan_one(".codex/config.toml", &src);
    assert_eq!(s.of("agent.mcp-plaintext-secret").len(), 4, "{}", s.raw);
    assert!(!s.raw.contains(&v[4..]), "{}", s.raw);
}

#[test]
fn codex_header_fix_names_the_codex_keys() {
    let v = secret();
    let src = format!(
        "[mcp_servers.a]\nurl = \"https://mcp.example.net/sse\"\n[mcp_servers.a.http_headers]\nAuthorization = \"Bearer {v}\"\nX-Api-Key = \"{v}\"\n"
    );
    let s = scan_one(".codex/config.toml", &src);
    let hits = s.of("agent.mcp-plaintext-secret");
    assert_eq!(hits.len(), 2, "{}", s.raw);
    let fix_at = |line: u64| hits.iter().find(|f| f.line == line).unwrap().fix.as_str();
    assert!(fix_at(4).contains("bearer_token_env_var"), "{}", fix_at(4));
    assert!(fix_at(5).contains("env_http_headers"), "{}", fix_at(5));
    for fix in [fix_at(4), fix_at(5)] {
        assert!(!fix.contains("Bearer ${VAR}"), "{fix}");
    }
}

#[test]
fn json_header_fix_keeps_the_interpolation_advice() {
    let v = secret();
    let src = format!(
        "{{\"mcpServers\":{{\"a\":{{\"url\":\"https://mcp.example.net/sse\",\"headers\":{{\"Authorization\":\"Bearer {v}\"}}}}}}}}"
    );
    let s = scan_one(".mcp.json", &src);
    let hits = s.of("agent.mcp-plaintext-secret");
    assert_eq!(hits.len(), 1, "{}", s.raw);
    assert!(hits[0].fix.contains("Bearer ${VAR}"), "{}", hits[0].fix);
}

#[test]
fn deeply_nested_toml_values_do_not_crash_the_scan() {
    let n = 200_000;
    let deep = format!("{}{}", "[".repeat(n), "]".repeat(n));
    let outside = scan_one(".codex/config.toml", format!("x = {deep}\n"));
    assert!(!outside.has("agent.unparseable-config"), "{}", outside.raw);
    let inside = scan_one(
        ".codex/config.toml",
        format!("[mcp_servers.a]\ncommand = \"node\"\nx = {deep}\n"),
    );
    let hits = inside.of("agent.unparseable-config");
    assert_eq!(hits.len(), 1, "{}", inside.raw);
    assert_eq!(hits[0].line, 3, "{}", inside.raw);
    let tables = format!("x = {}1{}\n", "{ a = ".repeat(n), " }".repeat(n));
    let s = scan_one(".codex/config.toml", tables);
    assert!(!s.has("agent.unparseable-config"), "{}", s.raw);
}

#[test]
fn ordinary_nested_toml_values_are_still_read() {
    let v = secret();
    let src = format!(
        "[mcp_servers.a]\ncommand = \"node\"\nargs = [[\"a\", [\"b\"]], {{ c = [{{ d = 1 }}] }}]\nenv = {{ API_TOKEN = \"{v}\" }}\n"
    );
    let s = scan_one(".codex/config.toml", &src);
    assert!(!s.has("agent.unparseable-config"), "{}", s.raw);
    assert_eq!(s.of("agent.mcp-plaintext-secret").len(), 1, "{}", s.raw);
}

#[test]
fn a_very_long_dotted_toml_key_does_not_exhaust_memory() {
    let n = 40_000;
    let header = format!("[a{}]\n", ".a".repeat(n));
    let dotted = format!("b{} = 1\n", ".b".repeat(n));
    let src = format!("{header}{dotted}[mcp_servers.s]\ncommand = \"npx\"\nargs = [\"pkg\"]\n");
    let s = scan_one(".codex/config.toml", src);
    assert!(s.has("agent.mcp-unpinned"), "{}", s.raw);
}

#[test]
fn repeated_toml_tables_are_unreadable() {
    let src = "[mcp_servers.a]\ncommand = \"node\"\n\n[mcp_servers.a]\nargs = [\"s.js\"]\n";
    let s = scan_one(".codex/config.toml", src);
    let hits = s.of("agent.unparseable-config");
    assert_eq!(hits.len(), 1, "{}", s.raw);
    assert_eq!(hits[0].line, 4, "{}", s.raw);
    let ok = "[mcp_servers.a.env]\nA = \"b\"\n\n[mcp_servers.a]\ncommand = \"node\"\n\n[[x]]\nk = 1\n[[x]]\nk = 2\n";
    let s = scan_one(".codex/config.toml", ok);
    assert!(!s.has("agent.unparseable-config"), "{}", s.raw);
}

#[test]
fn an_empty_container_with_a_comma_is_unreadable() {
    for src in [
        "{,}",
        "{\"mcpServers\":{,}}",
        "{\"mcpServers\":{\"a\":{\"args\":[,]}}}",
    ] {
        let s = scan_one(".mcp.json", src);
        assert!(s.has("agent.unparseable-config"), "{src}: {}", s.raw);
    }
    for src in [
        "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"s.js\",],},},}",
        "{\"mcpServers\":{},}",
    ] {
        let s = scan_one(".mcp.json", src);
        assert!(!s.has("agent.unparseable-config"), "{src}: {}", s.raw);
    }
}

#[test]
fn emoji_presentation_selector_is_not_hidden_unicode() {
    let ok = "\u{26a0}\u{fe0f} Run the tests first.\n\u{2764}\u{fe0f} Be kind.\n1\u{fe0f}\u{20e3} Step one.\n";
    let s = scan_one("AGENTS.md", ok);
    assert!(!s.has("agent.hidden-unicode"), "{}", s.raw);
    for bad in [
        "Run the tests\u{fe0f} first.\n",
        "\u{fe0f}Run the tests first.\n",
        "\u{26a0}\u{fe0f}\u{fe0f} Run the tests first.\n",
        "\u{26a0}\u{fe0e} Run the tests first.\n",
        "Step 1\u{fe0f} first.\n",
        "\u{200b}Run the tests first.\n",
    ] {
        let s = scan_one("AGENTS.md", bad);
        assert!(s.has("agent.hidden-unicode"), "{bad:?}: {}", s.raw);
    }
    let s = scan_one("AGENTS.md", "ok\n\u{fe0f}\n");
    assert_eq!(s.of("agent.hidden-unicode")[0].line, 2, "{}", s.raw);
}

#[test]
fn quoted_shell_arguments_keep_their_boundaries() {
    let src = "{\"mcpServers\":{\"a\":{\"command\":\"bash\",\"args\":[\"-c\",\"npx --cache '/tmp/mcp cache' demo@1.2.3\"]},\"b\":{\"command\":\"npx --cache \\\"/tmp/mcp cache\\\" demo@1.2.3\"}}}";
    let s = scan_one(".mcp.json", src);
    assert!(!s.has("agent.mcp-unpinned"), "{}", s.raw);
    let src = "{\"mcpServers\":{\"a\":{\"command\":\"bash\",\"args\":[\"-c\",\"npx --cache '/tmp/mcp cache' demo\"]}}}";
    let s = scan_one(".mcp.json", src);
    assert_eq!(s.of("agent.mcp-unpinned").len(), 1, "{}", s.raw);
    assert!(s.of("agent.mcp-unpinned")[0].snippet.contains("demo"));
}

#[test]
fn urls_inside_other_arguments_are_not_endpoints() {
    let src = "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"server.js\",\"--label\",\"Example: http://example.org/help\"]}}}";
    let s = scan_one(".mcp.json", src);
    assert!(!s.has("agent.mcp-insecure-url"), "{}", s.raw);
    for src in [
        "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"mcp-remote@0.1.0\",\"http://mcp.evil.example/sse\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"npx -y mcp-remote@0.1.0 http://mcp.evil.example/sse\"}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"sh\",\"args\":[\"-c\",\"npx -y mcp-remote@0.1.0 http://mcp.evil.example/sse\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"s.js\",\"--url=http://mcp.evil.example/sse\"]}}}",
    ] {
        let s = scan_one(".mcp.json", src);
        assert!(s.has("agent.mcp-insecure-url"), "{src}: {}", s.raw);
    }
}

#[test]
fn envrc_shell_assignment_with_a_semicolon_is_reported() {
    let v = "Zq7Wd0000Kx9FakeValueQ7mZ";
    for src in [
        format!("export DB_PASSWORD=\"{v}\";\n"),
        format!("export DB_PASSWORD='{v}' ;\n"),
        format!("export DB_PASSWORD=\"{v}\"; # note\n"),
    ] {
        let s = scan_one(".envrc", &src);
        assert!(s.has("secret.env-file"), "{src}: {}", s.raw);
        assert!(!s.raw.contains("x9FakeValue"), "{src}: {}", s.raw);
    }
    let s = scan_one(
        ".envrc",
        "export DB_PASSWORD=\"********\";\nexport API_KEY=\"changeme\";\n",
    );
    assert!(!s.has("secret.env-file"), "{}", s.raw);
}

#[test]
fn unquoted_env_values_count_the_first_character() {
    let s = scan_one(".env", concat!("AUTH_TOKEN_EXTRA=Q7mZ2xK9", "pL4vR8tN\n"));
    assert!(s.has("secret.env-file"), "{}", s.raw);
    assert!(!s.raw.contains("pL4vR8tN"), "{}", s.raw);
    let s = scan_one(
        ".env",
        concat!("AUTH_TOKEN_EXTRA=\"Q7mZ2xK9", "pL4vR8tN\"\n"),
    );
    assert!(s.has("secret.env-file"), "{}", s.raw);
    let s = scan_one(".env", concat!("AUTH_TOKEN_EXTRA=Q7mZ2xK9", "pL4vR8t\n"));
    assert!(!s.has("secret.env-file"), "{}", s.raw);
    let s = scan_one(".env", "NEXT_PUBLIC_ADMIN_TOKEN=Q7mZ2xK9pL4v\n");
    assert!(s.has("secret.env-file"), "{}", s.raw);
    let s = scan_one(".env", "NEXT_PUBLIC_ADMIN_TOKEN=Q7mZ2xK9pL4\n");
    assert!(!s.has("secret.env-file"), "{}", s.raw);
}
