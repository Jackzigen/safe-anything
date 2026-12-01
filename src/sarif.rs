use std::collections::BTreeSet;
use std::fmt::Write;

use serde_json::{Value, json};

use crate::{Report, Severity};

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

fn score(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
    }
}

/// Fix texts are plain text; keep `*`, `_`, `<` and the like from turning into markdown or HTML.
fn escape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '&' | '#' | '|' | '!'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A path as a URI reference: each segment percent-encoded, `/` kept.
fn uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

pub fn render(report: &Report) -> Value {
    let used: BTreeSet<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    let rules: Vec<Value> = crate::rules()
        .into_iter()
        .filter(|r| used.contains(r.id))
        .map(|r| {
            let mut tags = vec!["security", r.family.as_str(), r.cwe];
            tags.extend(r.cwe_parent);
            tags.push(r.owasp);
            json!({
                "id": r.id,
                "name": r.id,
                "shortDescription": { "text": r.message },
                "fullDescription": { "text": r.message },
                "help": {
                    "text": format!(
                        "Fix: {}\n\n{}, OWASP {}\n\nLearn more: {}",
                        r.fix, r.cwe, r.owasp, r.learn_more
                    ),
                    "markdown": format!(
                        "**Fix:** {}\n\n{}, OWASP {}\n\n[Learn more]({})",
                        escape_markdown(r.fix), r.cwe, r.owasp, r.learn_more
                    ),
                },
                "helpUri": r.learn_more,
                "defaultConfiguration": { "level": level(r.severity) },
                "properties": {
                    "tags": tags,
                    "security-severity": score(r.severity),
                },
            })
        })
        .collect();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule,
                "level": level(f.severity),
                "message": { "text": format!("{} Fix: {}", f.message, f.fix) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri(&f.path) },
                        "region": { "startLine": f.line },
                    },
                }],
                "properties": { "security-severity": score(f.severity) },
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "safe-anything",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/erkamyaman/safe-anything",
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::uri;

    #[test]
    fn uri_encodes_each_segment_and_keeps_slashes() {
        assert_eq!(uri("src/app.js"), "src/app.js");
        assert_eq!(uri("../a-b_c~d.js"), "../a-b_c~d.js");
        assert_eq!(uri("sp ace/100%#a b.js"), "sp%20ace/100%25%23a%20b.js");
        assert_eq!(uri("what?.js"), "what%3F.js");
        assert_eq!(uri("d\u{e9}j\u{e0}.js"), "d%C3%A9j%C3%A0.js");
        assert_eq!(uri("a\\b"), "a%5Cb");
    }
}
