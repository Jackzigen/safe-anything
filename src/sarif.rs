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
    let mut run = json!({
        "tool": { "driver": {
            "name": "safe-anything",
            "version": env!("CARGO_PKG_VERSION"),
            "informationUri": "https://github.com/erkamyaman/safe-anything",
            "rules": rules,
        }},
        "results": results,
    });
    let incomplete = report.incomplete();
    if !incomplete.is_empty() {
        let notifications: Vec<Value> = incomplete
            .iter()
            .map(|reason| json!({ "level": "error", "message": { "text": reason } }))
            .collect();
        run["invocations"] = json!([{
            "executionSuccessful": false,
            "toolExecutionNotifications": notifications,
        }]);
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    })
}

#[cfg(test)]
mod tests {
    use super::{render, uri};
    use crate::{DependencyCheck, Family, Finding, Report, Severity};

    #[test]
    fn uri_encodes_each_segment_and_keeps_slashes() {
        assert_eq!(uri("src/app.js"), "src/app.js");
        assert_eq!(uri("../a-b_c~d.js"), "../a-b_c~d.js");
        assert_eq!(uri("sp ace/100%#a b.js"), "sp%20ace/100%25%23a%20b.js");
        assert_eq!(uri("what?.js"), "what%3F.js");
        assert_eq!(uri("d\u{e9}j\u{e0}.js"), "d%C3%A9j%C3%A0.js");
        assert_eq!(uri("a\\b"), "a%5Cb");
    }

    #[test]
    fn an_incomplete_scan_is_marked_in_the_run_and_a_complete_one_is_not() {
        let complete = render(&Report::default());
        assert!(complete["runs"][0].get("invocations").is_none());
        assert_eq!(complete["runs"][0]["results"], serde_json::json!([]));

        let report = Report {
            dependency_check: DependencyCheck::Failed("no network".into()),
            unreadable: vec!["secret/a.js".into()],
            ..Report::default()
        };
        let run = &render(&report)["runs"][0];
        assert_eq!(run["results"], serde_json::json!([]));
        let invocation = &run["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], false);
        let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
        assert_eq!(notes.len(), 2);
        assert!(
            notes[0]["message"]["text"]
                .as_str()
                .unwrap()
                .contains("no network")
        );
        assert!(
            notes[1]["message"]["text"]
                .as_str()
                .unwrap()
                .contains("secret/a.js")
        );
        assert_eq!(notes[0]["level"], "error");
    }

    #[test]
    fn the_uri_of_a_finding_encodes_question_marks_and_non_ascii() {
        let finding = Finding::new(
            "code.eval",
            Family::Code,
            Severity::High,
            "d\u{e9}j\u{e0}/what?.js".into(),
            1,
            "m".into(),
            "f".into(),
            "eval(x)".into(),
        );
        let report = Report {
            findings: vec![finding],
            ..Report::default()
        };
        let sarif = render(&report);
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "d%C3%A9j%C3%A0/what%3F.js"
        );
    }
}
