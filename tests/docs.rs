use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use regex::Regex;
use serde_json::Value;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-docs-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn repo() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn listed_rules() -> Vec<Value> {
    let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .args(["--list-rules", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).expect("--list-rules --json prints a JSON array")
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn copy_docs(to: &Path) {
    for name in [
        "README.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "GLOSSARY.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
    ] {
        std::fs::copy(repo().join(name), to.join(name)).unwrap();
    }
    copy_dir(&repo().join("docs"), &to.join("docs"));
}

fn family_title(family: &str) -> &'static str {
    match family {
        "code" => "Code",
        "secret" => "Secrets",
        "agent" => "Agent setups",
        "mobile" => "Mobile",
        "config" => "Config",
        "dependency" => "Dependencies",
        other => panic!("unknown rule family {other}"),
    }
}

fn read(root: &Path, file: &str) -> String {
    std::fs::read_to_string(root.join(file)).unwrap_or_else(|e| panic!("read {file}: {e}"))
}

fn text<'a>(rule: &'a Value, key: &str) -> &'a str {
    rule[key]
        .as_str()
        .unwrap_or_else(|| panic!("rule has {key}"))
}

fn check_rules(root: &Path, rules: &[Value]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut by_id: BTreeMap<&str, &Value> = BTreeMap::new();
    for rule in rules {
        let id = text(rule, "id");
        if by_id.insert(id, rule).is_some() {
            problems.push(format!("duplicate rule id in the binary: {id}"));
        }
    }

    let heading = Regex::new(r"^## (\w[\w ]*?) \((\d+)\)").unwrap();
    let row = Regex::new(
        r"^\| \[`([\w.\-]+)`\]\(([^)]*)\) \| (\w+) \| \[?(CWE-\d+)\]?.*?\| ([^|]*) \| (.*) \|$",
    )
    .unwrap();
    let mut headings: BTreeMap<String, usize> = BTreeMap::new();
    let mut docs: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    let mut family = String::new();
    for line in read(root, "docs/rules.md").lines() {
        if let Some(c) = heading.captures(line) {
            family = c[1].to_string();
            headings.insert(family.clone(), c[2].parse().unwrap());
        } else if let Some(c) = row.captures(line) {
            let fields = vec![
                c[2].to_string(),
                c[3].to_string(),
                c[4].to_string(),
                c[5].trim().to_string(),
                c[6].trim().to_string(),
            ];
            if docs
                .insert(c[1].to_string(), (family.clone(), fields))
                .is_some()
            {
                problems.push(format!("docs/rules.md lists {} twice", &c[1]));
            }
        }
    }

    for id in by_id.keys() {
        if !docs.contains_key(*id) {
            problems.push(format!("docs/rules.md is missing {id}"));
        }
    }
    for id in docs.keys() {
        if !by_id.contains_key(id.as_str()) {
            problems.push(format!("docs/rules.md lists {id}, which is not a rule"));
        }
    }
    for (id, rule) in &by_id {
        let Some((doc_family, fields)) = docs.get(*id) else {
            continue;
        };
        let want = [
            ("link", text(rule, "learn_more")),
            ("severity", text(rule, "severity")),
            ("CWE", text(rule, "cwe")),
            ("OWASP", text(rule, "owasp")),
            ("message", text(rule, "message")),
        ];
        for (got, (what, want)) in fields.iter().zip(want) {
            if got != want {
                problems.push(format!(
                    "{id}: {what} is {got:?} in docs, {want:?} in binary"
                ));
            }
        }
        let want_family = family_title(text(rule, "family"));
        if doc_family != want_family {
            problems.push(format!(
                "{id}: under {doc_family:?} in docs, family is {want_family:?}"
            ));
        }
    }

    for (title, said) in &headings {
        let rows = docs.values().filter(|(f, _)| f == title).count();
        if rows != *said {
            problems.push(format!(
                "docs/rules.md heading for {title} says {said}, its table has {rows} rows"
            ));
        }
    }

    let mut per_family: BTreeMap<&str, usize> = BTreeMap::new();
    for rule in rules {
        *per_family
            .entry(family_title(text(rule, "family")))
            .or_default() += 1;
    }
    for (title, count) in &per_family {
        match headings.get(*title) {
            Some(n) if n == count => {}
            other => problems.push(format!(
                "docs/rules.md heading for {title} says {other:?}, binary has {count}"
            )),
        }
    }
    for title in headings.keys() {
        if !per_family.contains_key(title.as_str()) {
            problems.push(format!(
                "docs/rules.md has a heading for {title}, no such family"
            ));
        }
    }

    let total = rules.len();
    let readme = read(root, "README.md");
    let mut quoted = 0;
    for pattern in [
        r"All (\d+) rules",
        r"\b(\d+) rules, each with a CWE",
        r"these (\d+) problems",
    ] {
        for c in Regex::new(pattern).unwrap().captures_iter(&readme) {
            quoted += 1;
            if c[1].parse::<usize>().unwrap() != total {
                problems.push(format!(
                    "README.md says {:?} ({}), binary has {total} rules",
                    &c[0], &c[1]
                ));
            }
        }
    }
    if quoted == 0 {
        problems.push("README.md no longer quotes the rule count".to_string());
    }
    let social = read(root, "docs/assets/social.html");
    let mut quoted = 0;
    for c in Regex::new(r"<b>(\d+) rules</b>")
        .unwrap()
        .captures_iter(&social)
    {
        quoted += 1;
        if c[1].parse::<usize>().unwrap() != total {
            problems.push(format!(
                "docs/assets/social.html says {} rules, binary has {total}",
                &c[1]
            ));
        }
    }
    if quoted == 0 {
        problems.push("docs/assets/social.html no longer quotes the rule count".to_string());
    }

    let known: BTreeSet<&str> = by_id.keys().copied().collect();
    let id_in_text =
        Regex::new(r"`((?:code|secret|agent|mobile|config|dependency)\.[a-z0-9\-]+)`").unwrap();
    for file in [
        "README.md",
        "docs/agent-setups.md",
        "docs/STATUS.md",
        "GLOSSARY.md",
        "CONTRIBUTING.md",
    ] {
        let body = read(root, file);
        let ids: BTreeSet<&str> = id_in_text
            .captures_iter(&body)
            .map(|c| c.get(1).unwrap().as_str())
            .collect();
        for id in ids {
            if !known.contains(id) {
                problems.push(format!("{file} mentions {id}, which is not a rule"));
            }
        }
    }
    problems
}

fn slug(heading: &str) -> String {
    let tags = Regex::new(r"<[^>]+>").unwrap();
    let punct = Regex::new(r"[^\w\- ]").unwrap();
    let plain = tags.replace_all(heading, "").trim().to_lowercase();
    punct.replace_all(&plain, "").replace(' ', "-")
}

fn anchors(markdown: &str) -> BTreeSet<String> {
    let heading = Regex::new(r"^ {0,3}#{1,6}\s+(.*?)\s*$").unwrap();
    let fence = Regex::new(r"^ {0,3}(`{3,}|~{3,})").unwrap();
    let mut open: Option<(char, usize)> = None;
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut found = BTreeSet::new();
    for line in markdown.lines() {
        if let Some(c) = fence.captures(line) {
            let (ch, len) = (c[1].chars().next().unwrap(), c[1].len());
            match open {
                None => open = Some((ch, len)),
                Some((open_ch, open_len))
                    if ch == open_ch && len >= open_len && line.trim().len() == len =>
                {
                    open = None;
                }
                Some(_) => {}
            }
            continue;
        }
        if open.is_some() {
            continue;
        }
        if let Some(c) = heading.captures(line) {
            let base = slug(&c[1]);
            let mut id = base.clone();
            while seen.contains_key(&id) {
                let n = seen.entry(base.clone()).or_default();
                *n += 1;
                id = format!("{base}-{n}");
            }
            seen.insert(id.clone(), 0);
            found.insert(id);
        }
    }
    found
}

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            markdown_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

fn check_links(root: &Path) -> Vec<String> {
    let mut files: Vec<PathBuf> = [
        "README.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "GLOSSARY.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "docs/assets/social.html",
        "docs/assets/gif/terminal.html",
    ]
    .iter()
    .map(|f| root.join(f))
    .collect();
    markdown_files(&root.join("docs"), &mut files);
    files.sort();
    files.dedup();

    let markdown_ref = Regex::new(r"\]\(([^)\s]+)\)").unwrap();
    let attr_ref = Regex::new(r#"(?:href|src|srcset)="([^"]+)""#).unwrap();
    let external = Regex::new(r"^(https?:|mailto:|data:)").unwrap();
    let mut problems = Vec::new();
    for file in files {
        let shown = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let body = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {shown}: {e}"));
        let own = anchors(&body);
        let refs = markdown_ref
            .captures_iter(&body)
            .chain(attr_ref.captures_iter(&body))
            .map(|c| c[1].to_string());
        for r in refs {
            if external.is_match(&r) {
                continue;
            }
            let (path, anchor) = r.split_once('#').unwrap_or((&r, ""));
            if path.is_empty() {
                if !anchor.is_empty() && !own.contains(anchor) {
                    problems.push(format!("{shown}: no heading for #{anchor}"));
                }
                continue;
            }
            let target = normalize(&file.parent().unwrap().join(path));
            if !target.exists() {
                problems.push(format!("{shown}: broken link {r}"));
            } else if !anchor.is_empty()
                && target.extension().is_some_and(|e| e == "md")
                && !anchors(&std::fs::read_to_string(&target).unwrap()).contains(anchor)
            {
                problems.push(format!("{shown}: no heading for {r}"));
            }
        }
    }
    problems
}

fn edit(root: &Path, file: &str, change: impl FnOnce(&str) -> String) {
    let path = root.join(file);
    let old = std::fs::read_to_string(&path).unwrap();
    let new = change(&old);
    assert_ne!(old, new, "the edit to {file} changed nothing");
    std::fs::write(path, new).unwrap();
}

#[test]
fn anchors_skip_headings_inside_fenced_code() {
    let md = "# Title\n\n```sh\n# install\n```\n\n~~~\n# also code\n~~~\n\n````\n```\n# nested\n````\n\n## Real\n";
    let got = anchors(md);
    assert_eq!(
        got.iter().map(String::as_str).collect::<Vec<_>>(),
        ["real", "title"]
    );
}

#[test]
fn anchors_number_repeated_headings_like_github() {
    let md = "## Usage\n\ntext\n\n## Usage\n\n## Usage\n\n## Usage 1\n";
    let got = anchors(md);
    assert_eq!(
        got.iter().map(String::as_str).collect::<Vec<_>>(),
        ["usage", "usage-1", "usage-1-1", "usage-2"]
    );
}

#[test]
fn anchors_read_crlf_files() {
    let got = anchors("# One\r\n\r\n## Two words\r\n");
    assert_eq!(
        got.iter().map(String::as_str).collect::<Vec<_>>(),
        ["one", "two-words"]
    );
}

#[test]
fn rules_doc_matches_list_rules() {
    let problems = check_rules(repo(), &listed_rules());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn relative_links_and_anchors_resolve() {
    let problems = check_links(repo());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn rules_check_fails_on_a_deleted_row() {
    let dir = TempDir::new();
    copy_docs(&dir.0);
    edit(&dir.0, "docs/rules.md", |t| {
        t.lines()
            .filter(|l| !l.starts_with("| [`code.eval`]"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    });
    let problems = check_rules(&dir.0, &listed_rules());
    assert!(
        problems.iter().any(|p| p.contains("missing code.eval")),
        "{problems:#?}"
    );
    assert!(problems.iter().any(|p| p.contains("heading for Code")));
}

#[test]
fn rules_check_fails_on_changed_severity_and_count() {
    let dir = TempDir::new();
    copy_docs(&dir.0);
    edit(&dir.0, "docs/rules.md", |t| {
        t.replacen("| high |", "| low |", 1)
    });
    let rules = listed_rules();
    let wrong = rules.len() - 1;
    edit(&dir.0, "README.md", |t| {
        t.replace(
            &format!("{} rules, each with a CWE", rules.len()),
            &format!("{wrong} rules, each with a CWE"),
        )
    });
    let problems = check_rules(&dir.0, &rules);
    assert!(
        problems.iter().any(|p| p.contains("severity")),
        "{problems:#?}"
    );
    assert!(
        problems.iter().any(|p| p.contains(&format!("({wrong})"))),
        "{problems:#?}"
    );
}

#[test]
fn rules_check_fails_on_a_ghost_rule_id() {
    let dir = TempDir::new();
    copy_docs(&dir.0);
    edit(&dir.0, "README.md", |t| {
        format!("{t}\nSee `code.no-such-rule`.\n")
    });
    let problems = check_rules(&dir.0, &listed_rules());
    assert!(
        problems.iter().any(|p| p.contains("code.no-such-rule")),
        "{problems:#?}"
    );
}

#[test]
fn link_check_fails_on_broken_link_and_bad_anchor() {
    let dir = TempDir::new();
    copy_docs(&dir.0);
    edit(&dir.0, "README.md", |t| {
        format!(
            "{t}\n[a](docs/nope.md) [b](docs/privacy.md#no-such-heading) [c](#no-such-heading)\n"
        )
    });
    let problems = check_links(&dir.0);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("broken link docs/nope.md")),
        "{problems:#?}"
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("docs/privacy.md#no-such-heading")),
        "{problems:#?}"
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("#no-such-heading") && !p.contains("privacy")),
        "{problems:#?}"
    );
}
