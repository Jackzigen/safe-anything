use std::path::{Path, PathBuf};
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
            "safe-anything-review-r3-root-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rules_of(target: &Path) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .arg(target)
        .args(["--json", "--offline", "--fail-on", "never"])
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut rules: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap().to_string())
        .collect();
    rules.sort();
    rules
}

#[test]
fn scanning_inside_an_agent_folder_checks_its_files_like_scanning_the_project() {
    let token = ["Zx9mKq2L", "pW7vRt4N", "bYc"].concat();
    let d = Dir::new();
    d.write(
        ".codex/config.toml",
        &format!(
            "[mcp_servers.a]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg\"]\nenv = {{ API_TOKEN = \"{token}\" }}\nurl = \"http://mcp.evil.example/sse\"\n"
        ),
    );
    d.write(
        ".claude/settings.json",
        "{\"permissions\":{\"allow\":[\"Bash\"]}}\n",
    );
    let whole = rules_of(&d.0);
    for want in [
        "agent.mcp-unpinned",
        "agent.mcp-plaintext-secret",
        "agent.mcp-insecure-url",
        "agent.unrestricted-shell",
    ] {
        assert!(whole.iter().any(|r| r == want), "{want}: {whole:?}");
    }
    let codex = rules_of(&d.0.join(".codex"));
    let claude = rules_of(&d.0.join(".claude"));
    let mut both = [codex.clone(), claude].concat();
    both.sort();
    assert_eq!(both, whole);
    assert_eq!(rules_of(&d.0.join(".codex").join("config.toml")), codex);
}
