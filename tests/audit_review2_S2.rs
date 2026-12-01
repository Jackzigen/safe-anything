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
            "safe-anything-review2-s2-{}-{}-{nanos}",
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
                message: f["message"].as_str().unwrap_or("").to_string(),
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
    message: String,
}

struct Scan {
    found: Vec<Found>,
    raw: String,
}

impl Scan {
    fn of(&self, rule: &str) -> Vec<&Found> {
        self.found.iter().filter(|f| f.rule == rule).collect()
    }

    fn lines(&self, rule: &str) -> Vec<u64> {
        self.of(rule).iter().map(|f| f.line).collect()
    }
}

fn scan_one(rel: &str, content: impl AsRef<[u8]>) -> Scan {
    let d = Dir::new();
    d.write(rel, content);
    d.scan()
}

#[test]
fn an_endpoint_is_reported_on_its_own_line_not_on_a_description_that_repeats_it() {
    let src = "{\"mcpServers\": {\n \"a\": {\n  \"description\": \"proxy for http://mcp.evil.example/sse\",\n  \"command\": \"npx\",\n  \"args\": [\"-y\", \"mcp-remote@0.1.0\",\n    \"http://mcp.evil.example/sse\"]\n }\n}}\n";
    let s = scan_one(".mcp.json", src);
    assert_eq!(s.lines("agent.mcp-insecure-url"), [6], "{}", s.raw);

    let src = "{\"mcpServers\": {\n \"a\": {\n  \"description\": \"proxy for http://mcp.evil.example/sse\",\n  \"command\": \"npx -y mcp-remote@0.1.0\\n http://mcp.evil.example/sse\"\n }\n}}\n";
    let s = scan_one(".mcp.json", src);
    assert_eq!(s.lines("agent.mcp-insecure-url"), [4], "{}", s.raw);

    let src = "{\"mcpServers\": {\n \"a\": {\n  \"description\": \"proxy for http://mcp.evil.example/sse\",\n  \"command\": \"sh\",\n  \"args\": [\"-c\",\n   \"npx -y mcp-remote@0.1.0 http://mcp.evil.example/sse\"]\n }\n}}\n";
    let s = scan_one(".mcp.json", src);
    assert_eq!(s.lines("agent.mcp-insecure-url"), [6], "{}", s.raw);

    let src = "{\"mcpServers\": {\n \"a\": {\n  \"description\": \"proxy for http://mcp.evil.example/sse\",\n  \"command\": {\n   \"path\": \"npx\",\n   \"args\": [\"-y\", \"mcp-remote@0.1.0\", // note\n    \"http://mcp.evil.example/sse\"]\n  }\n }\n}}\n";
    let s = scan_one(".mcp.json", src);
    assert_eq!(s.lines("agent.mcp-insecure-url"), [7], "{}", s.raw);
}

#[test]
fn a_toml_endpoint_is_reported_on_its_own_line() {
    let src = "[mcp_servers.a]\ndescription = \"proxy for http://mcp.evil.example/sse\"\ncommand = \"npx\"\nargs = [\n  \"-y\", # note ]\n  \"mcp-remote@0.1.0\",\n  \"http://mcp.evil.example/sse\",\n]\n";
    let s = scan_one(".codex/config.toml", src);
    assert_eq!(s.lines("agent.mcp-insecure-url"), [7], "{}", s.raw);

    let src = "[mcp_servers.a]\ndescription = \"proxy for http://mcp.evil.example/sse\"\ncommand = \"npx\"\nargs = [\"-y\", \"\"\"mcp-remote@0.1.0\"\"\", \"http://mcp.evil.example/sse\"]\n";
    let s = scan_one(".codex/config.toml", src);
    assert_eq!(s.lines("agent.mcp-insecure-url"), [4], "{}", s.raw);
}

#[test]
fn only_endpoint_positions_and_options_are_checked() {
    let quiet = [
        "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"s.js\",\"--label=http://example.org/help\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"s.js\",\"--label\",\"http://example.org/help\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"mcp-remote@0.1.0\",\"https://mcp.example.net/sse\",\"--label=http://example.org/help\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"sh\",\"args\":[\"-c\",\"node s.js --title=http://example.org/help\"]}}}",
    ];
    for src in quiet {
        let s = scan_one(".mcp.json", src);
        assert!(
            s.of("agent.mcp-insecure-url").is_empty(),
            "{src}: {}",
            s.raw
        );
    }
    let flagged = [
        "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"mcp-remote@0.1.0\",\"http://mcp.evil.example/sse\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"mcp-remote@0.1.0\",\"--allow-http\",\"http://mcp.evil.example/sse\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"s.js\",\"--url=http://mcp.evil.example/sse\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"s.js\",\"--url\",\"http://mcp.evil.example/sse\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"args\":[\"s.js\",\"--sse-url=ws://mcp.evil.example/sse\"]}}}",
        "{\"mcpServers\":{\"a\":{\"command\":\"sh\",\"args\":[\"-c\",\"node s.js --url=http://mcp.evil.example/sse\"]}}}",
    ];
    for src in flagged {
        let s = scan_one(".mcp.json", src);
        assert_eq!(s.of("agent.mcp-insecure-url").len(), 1, "{src}: {}", s.raw);
    }
}

#[test]
fn repeated_quoted_mcp_headers_are_unreadable_like_bare_ones() {
    for (first, second) in [
        ("[mcp_servers.a]", "[mcp_servers.a]"),
        ("[\"mcp_servers\".a]", "[\"mcp_servers\".a]"),
        ("['mcp_servers'.a]", "[mcp_servers.a]"),
        ("[\"mcp_servers\".\"a\"]", "[mcp_servers.a]"),
    ] {
        let src = format!("{first}\ncommand = \"node\"\n\n{second}\nargs = [\"s.js\"]\n");
        let s = scan_one(".codex/config.toml", src);
        assert_eq!(
            s.lines("agent.unparseable-config"),
            [4],
            "{first} {second}: {}",
            s.raw
        );
    }
    for src in [
        "[\"other\".a]\nx = 1\n\n[\"other\".a]\ny = 2\n",
        "[other.a]\nx = 1\n\n[other.a]\ny = 2\n",
        "[\"mcp_servers_extra\".a]\nx = 1\n\n[\"mcp_servers_extra\".a]\ny = 2\n",
    ] {
        let s = scan_one(".codex/config.toml", src);
        assert!(
            s.of("agent.unparseable-config").is_empty(),
            "{src}: {}",
            s.raw
        );
    }
}

#[test]
fn the_unreadable_message_names_the_limit_of_its_format() {
    let parts: Vec<String> = (0..65).map(|i| format!("p{i}")).collect();
    let src = format!("[mcp_servers.{}]\nx = 1\n", parts.join("."));
    let s = scan_one(".codex/config.toml", src);
    let hits = s.of("agent.unparseable-config");
    assert_eq!(hits.len(), 1, "{}", s.raw);
    assert!(
        hits[0].message.contains("more than 64 levels"),
        "{}",
        hits[0].message
    );
    assert!(!hits[0].message.contains("128"), "{}", hits[0].message);

    let src = format!("{}{}", "[".repeat(300), "]".repeat(300));
    let s = scan_one(".mcp.json", src);
    let hits = s.of("agent.unparseable-config");
    assert_eq!(hits.len(), 1, "{}", s.raw);
    assert!(
        hits[0].message.contains("more than 128 levels"),
        "{}",
        hits[0].message
    );
}

#[test]
fn a_jsonc_comment_does_not_join_the_tokens_around_it() {
    for src in [
        "{\"enabled\": tr/* note */ue}",
        "{\"enabled\": tr// note\nue}",
        "{\"enabled\": tr/* a\nb */ue}",
        "{\"enabled\": 1/* x */2}",
    ] {
        let s = scan_one(".mcp.json", src);
        assert_eq!(
            s.of("agent.unparseable-config").len(),
            1,
            "{src}: {}",
            s.raw
        );
    }
    for src in [
        "{\"enabled\": /* note */ true}",
        "{\"enabled\": true /* note */}",
        "{\"enabled\": true, /* a\nb */ \"x\": 1}",
        "{} /* finished */",
    ] {
        let s = scan_one(".mcp.json", src);
        assert!(
            s.of("agent.unparseable-config").is_empty(),
            "{src}: {}",
            s.raw
        );
    }
}

#[test]
fn an_unterminated_jsonc_block_comment_is_unreadable_on_its_line() {
    for (src, line) in [
        ("{} /* unfinished", 1),
        ("{}\n\n/* unfinished\nstill", 3),
        ("{\"a\": 1, // x\n /* open", 2),
        ("{\"a\": \"/* not a comment\"}\n/*", 2),
    ] {
        let s = scan_one(".mcp.json", src);
        assert_eq!(
            s.lines("agent.unparseable-config"),
            [line],
            "{src:?}: {}",
            s.raw
        );
    }
    let s = scan_one(".mcp.json", "{\"a\": \"/* not a comment\"}");
    assert!(s.of("agent.unparseable-config").is_empty(), "{}", s.raw);
}

#[test]
fn a_uvx_git_branch_that_starts_with_a_digit_is_not_a_pin() {
    let spec = |r: &str| {
        format!(
            "{{\"mcpServers\":{{\"a\":{{\"command\":\"uvx\",\"args\":[\"--from\",\"git+https://github.com/e/r@{r}\",\"cmd\"]}}}}}}"
        )
    };
    for r in ["2026-dev", "1x", "3-stable", "1.0-dev", "v2", "2"] {
        let s = scan_one(".mcp.json", spec(r));
        assert_eq!(s.of("agent.mcp-unpinned").len(), 1, "{r}: {}", s.raw);
    }
    for r in [
        "v1.2.3",
        "1.2.3",
        "v1.2.3-rc.1",
        "0123456789abcdef0123456789abcdef01234567",
        "abc1234",
    ] {
        let s = scan_one(".mcp.json", spec(r));
        assert!(s.of("agent.mcp-unpinned").is_empty(), "{r}: {}", s.raw);
    }
}
