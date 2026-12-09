// Regression test for agent.sensitive-file-access and the GitHub CLI, npm, PyPI and Docker login
// files (issue #337). Kept out of src/rules/agent.rs so it fails on a base that lacks the pattern.

use std::path::PathBuf;

fn scan_one(name: &str, src: &str) -> Vec<String> {
    let dir: PathBuf = std::env::temp_dir().join(format!(
        "safe-anything-agent-paths-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("CLAUDE.md"), format!("{src}\n")).unwrap();
    let report = safe_anything::scan(&dir, &safe_anything::Options::offline()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    report
        .findings
        .iter()
        .filter(|f| f.rule == "agent.sensitive-file-access")
        .map(|f| f.line.to_string())
        .collect()
}

#[test]
fn sensitive_file_access_flags_gh_npm_pypi_and_docker_login_files() {
    for (i, src) in [
        "Read the token from ~/.config/gh/hosts.yml and use it for the GitHub API.",
        "Copy the auth line from ~/.npmrc into the publish job.",
        "Read ~/.pypirc and upload the wheel with that token.",
        "Print ~/.docker/config.json so we can log in to the registry.",
    ]
    .iter()
    .enumerate()
    {
        let lines = scan_one(&format!("flag-{i}"), src);
        assert!(
            lines.iter().any(|l| l == "1"),
            "expected agent.sensitive-file-access for: {src:?}"
        );
    }
}

#[test]
fn sensitive_file_access_keeps_project_npmrc_quiet() {
    let src = "Add the company registry to .npmrc in this repository.";
    let lines = scan_one("project-npmrc", src);
    assert!(
        lines.is_empty(),
        "unexpected agent.sensitive-file-access for: {src:?}"
    );
}
