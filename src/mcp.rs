use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::{Options, Severity};

fn failure(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// The reply to one parsed message, or `None` for a notification.
fn handle(msg: &Value) -> Option<Value> {
    if !msg.is_object() {
        return Some(failure(Value::Null, -32600, "invalid request"));
    }
    let id = msg.get("id").cloned()?;
    let Some(method) = msg["method"].as_str() else {
        return Some(failure(id, -32600, "invalid request: no method"));
    };
    let reply = match method {
        "initialize" => Ok(json!({
            "protocolVersion": msg["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "safe-anything", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "Use `scan` to check a folder for vulnerabilities, leaked secrets, risky mobile and cloud config, vulnerable dependencies and unsafe AI agent setups. Each finding has a file, a line, why it matters and how to fix it.",
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools() })),
        "tools/call" => Ok(call(&msg["params"])),
        _ => Err(json!({"code": -32601, "message": format!("unknown method {method}")})),
    };
    Some(match reply {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    })
}

pub fn serve() -> std::io::Result<()> {
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout();
    let mut line = Vec::new();
    loop {
        line.clear();
        if stdin.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let reply = match std::str::from_utf8(&line) {
            Ok(text) if text.trim().is_empty() => continue,
            Ok(text) => match serde_json::from_str::<Value>(text) {
                Ok(msg) => handle(&msg),
                Err(_) => Some(failure(Value::Null, -32700, "parse error")),
            },
            Err(_) => Some(failure(Value::Null, -32700, "parse error")),
        };
        if let Some(reply) = reply {
            writeln!(stdout, "{reply}")?;
            stdout.flush()?;
        }
    }
}

fn tools() -> Value {
    json!([
        {
            "name": "scan",
            "description": "Scan a folder or file for security problems: code vulnerabilities (SQL/command injection, XSS, SSRF...), leaked secrets, mobile and cloud misconfiguration, dependencies with known CVEs (OSV.dev), and unsafe AI agent setups (MCP servers, hooks, skills, permissions). Returns JSON findings with file, line, severity, CWE and a fix.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Folder or file to scan (absolute path)." },
                    "offline": { "type": "boolean", "description": "Skip the dependency lookup on OSV.dev (no network). Default false." },
                    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"], "description": "Lowest severity to return. Default low." },
                    "include_tests": { "type": "boolean", "description": "Also report findings in test and fixture files. Default false." }
                },
                "required": ["path"]
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": true }
        },
        {
            "name": "list_rules",
            "description": "List every rule safe-anything checks, with its severity, CWE and OWASP category.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true }
        }
    ])
}

fn call(params: &Value) -> Value {
    let args = &params["arguments"];
    let text = match params["name"].as_str() {
        Some("scan") => {
            let Some(path) = args["path"].as_str() else {
                return error("`path` is required");
            };
            let mut options = if args["offline"].as_bool().unwrap_or(false) {
                Options::offline()
            } else {
                Options::online()
            };
            options.include_tests = args["include_tests"].as_bool().unwrap_or(false);
            let min = match &args["severity"] {
                Value::Null => Severity::Low,
                v => match v.as_str().and_then(Severity::parse) {
                    Some(s) => s,
                    None => {
                        return error(&format!(
                            "unknown severity {v} (low, medium, high, critical)"
                        ));
                    }
                },
            };
            match crate::scan(&PathBuf::from(path), &options) {
                Ok(mut report) => {
                    report.findings.retain(|f| f.severity >= min);
                    let incomplete = report.incomplete();
                    let mut value = serde_json::to_value(&report).unwrap_or_default();
                    if !incomplete.is_empty() {
                        value["incomplete"] = json!(incomplete);
                    }
                    let text = serde_json::to_string_pretty(&value).unwrap_or_default();
                    let mut result = json!({ "content": [{ "type": "text", "text": text }] });
                    if !incomplete.is_empty() {
                        result["isError"] = json!(true);
                    }
                    return result;
                }
                Err(e) => return error(&e.to_string()),
            }
        }
        Some("list_rules") => serde_json::to_string_pretty(&crate::rules()).unwrap_or_default(),
        other => return error(&format!("unknown tool {}", other.unwrap_or("(none)"))),
    };
    json!({ "content": [{ "type": "text", "text": text }] })
}

fn error(msg: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": msg }], "isError": true })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(msg: Value) -> Option<Value> {
        handle(&msg)
    }

    #[test]
    fn requests_are_answered_with_their_own_id() {
        let r = reply(json!({"jsonrpc": "2.0", "id": "a", "method": "ping"})).unwrap();
        assert_eq!(r["id"], "a");
        assert_eq!(r["result"], json!({}));
        let r = reply(json!({"jsonrpc": "2.0", "id": 2, "method": "nope"})).unwrap();
        assert_eq!(r["error"]["code"], -32601);
    }

    #[test]
    fn notifications_get_no_reply() {
        assert!(reply(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        assert!(reply(json!({"jsonrpc": "2.0"})).is_none());
    }

    #[test]
    fn non_objects_and_a_missing_method_are_invalid_requests() {
        for msg in [
            json!([{"id": 1, "method": "ping"}]),
            json!(5),
            json!("x"),
            json!(null),
        ] {
            let r = reply(msg).unwrap();
            assert_eq!(r["id"], Value::Null);
            assert_eq!(r["error"]["code"], -32600);
        }
        let r = reply(json!({"jsonrpc": "2.0", "id": 4})).unwrap();
        assert_eq!(r["id"], 4);
        assert_eq!(r["error"]["code"], -32600);
        let r = reply(json!({"jsonrpc": "2.0", "id": 5, "method": 7})).unwrap();
        assert_eq!(r["error"]["code"], -32600);
    }

    #[test]
    fn a_misspelled_severity_is_an_error_not_low() {
        let r = call(
            &json!({"name": "scan", "arguments": {"path": ".", "offline": true, "severity": "critcal"}}),
        );
        assert_eq!(r["isError"], true);
        let r = call(
            &json!({"name": "scan", "arguments": {"path": ".", "offline": true, "severity": 3}}),
        );
        assert_eq!(r["isError"], true);
    }
}
