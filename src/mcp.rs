use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::{Options, Severity};

const PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

fn failure(id: Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// The reply to one parsed message, or `None` for a notification.
fn handle(msg: &Value, offline: bool) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(failure(Value::Null, -32600, "invalid request"));
    };
    let id = match obj.get("id") {
        None => None,
        Some(id @ (Value::String(_) | Value::Number(_))) => Some(id.clone()),
        Some(_) => {
            return Some(failure(
                Value::Null,
                -32600,
                "invalid request: id must be a string or a number",
            ));
        }
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(failure(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request: jsonrpc must be \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(failure(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request: no method",
        ));
    };
    let id = id?;
    let reply = match method {
        "initialize" => Ok(json!({
            "protocolVersion": msg["params"]["protocolVersion"]
                .as_str()
                .filter(|v| PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(PROTOCOL_VERSIONS[0]),
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "safe-anything", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "Use `scan` to check a folder for vulnerabilities, leaked secrets, risky mobile and cloud config, vulnerable dependencies and unsafe AI agent setups. Each finding has a file, a line, why it matters and how to fix it.",
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools(offline) })),
        "tools/call" => match msg["params"]["name"].as_str() {
            Some("scan" | "list_rules") => Ok(call(&msg["params"], offline)),
            _ => Err(json!({
                "code": -32602,
                "message": format!(
                    "unknown tool {}",
                    msg["params"]["name"].as_str().unwrap_or("(none)")
                )
            })),
        },
        _ => Err(json!({"code": -32601, "message": format!("unknown method {method}")})),
    };
    Some(match reply {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    })
}

pub fn serve(offline: bool) -> std::io::Result<()> {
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
                Ok(msg) => handle(&msg, offline),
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

fn tools(offline: bool) -> Value {
    let mut tools = json!([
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
    ]);
    if offline {
        let scan = &mut tools[0];
        if let Some(properties) = scan["inputSchema"]["properties"].as_object_mut() {
            properties.remove("offline");
        }
        scan["description"] = json!(format!(
            "{} This server was started with --offline: the dependency lookup on OSV.dev is always skipped.",
            scan["description"].as_str().unwrap_or_default()
        ));
        scan["annotations"]["openWorldHint"] = json!(false);
    }
    tools
}

/// A boolean argument: absent is `false`, anything that is not a JSON boolean is refused.
/// `offline` fails safe, so a value we cannot read must not quietly turn the network on.
fn flag(args: &Value, name: &str) -> Result<bool, String> {
    match args.get(name) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(other) => Err(format!("`{name}` must be true or false, got {other}")),
    }
}

fn call(params: &Value, server_offline: bool) -> Value {
    let args = &params["arguments"];
    let text = match params["name"].as_str() {
        Some("scan") => {
            let Some(path) = args["path"].as_str().filter(|p| !p.trim().is_empty()) else {
                return error("`path` is required");
            };
            let offline = if server_offline {
                Ok(true)
            } else {
                flag(args, "offline")
            };
            let options = match (offline, flag(args, "include_tests")) {
                (Ok(offline), Ok(include_tests)) => {
                    let mut options = if offline {
                        Options::offline()
                    } else {
                        Options::online()
                    };
                    options.include_tests = include_tests;
                    options
                }
                (Err(message), _) | (_, Err(message)) => return error(&message),
            };
            let min = match args.get("severity") {
                None => Severity::Low,
                Some(v) => match v.as_str().and_then(Severity::parse) {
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
        handle(&msg, false)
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
    fn initialize_answers_with_a_supported_protocol_version() {
        for (params, expected) in [
            (json!({"protocolVersion": "2024-11-05"}), "2024-11-05"),
            (json!({"protocolVersion": "2025-03-26"}), "2025-03-26"),
            (json!({"protocolVersion": "1999-01-01"}), "2025-06-18"),
            (json!({"protocolVersion": "not-a-version"}), "2025-06-18"),
            (json!({"protocolVersion": 7}), "2025-06-18"),
            (json!({}), "2025-06-18"),
        ] {
            let r =
                reply(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}))
                    .unwrap();
            assert_eq!(r["result"]["protocolVersion"], expected, "{r}");
        }
        let r = reply(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})).unwrap();
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    }

    #[test]
    fn notifications_get_no_reply() {
        assert!(reply(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        assert!(reply(json!({"jsonrpc": "2.0", "method": "no/such/notification"})).is_none());
        assert!(
            reply(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}))
                .is_none()
        );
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
        assert_eq!(r["id"], 5);
        assert_eq!(r["error"]["code"], -32600);
        for msg in [
            json!({"jsonrpc": "2.0"}),
            json!({"jsonrpc": "2.0", "method": 7}),
        ] {
            let r = reply(msg).unwrap();
            assert_eq!(r["id"], Value::Null);
            assert_eq!(r["error"]["code"], -32600);
        }
    }

    #[test]
    fn the_version_and_the_id_are_checked_before_anything_is_dispatched() {
        for msg in [
            json!({"id": 1, "method": "ping"}),
            json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
            json!({"jsonrpc": 2, "id": 1, "method": "ping"}),
        ] {
            let r = reply(msg).unwrap();
            assert_eq!(r["id"], 1);
            assert_eq!(r["error"]["code"], -32600);
            assert!(r.get("result").is_none());
        }
        for msg in [
            json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": true, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": [1], "method": "ping"}),
        ] {
            let r = reply(msg).unwrap();
            assert_eq!(r["id"], Value::Null);
            assert_eq!(r["error"]["code"], -32600);
            assert!(r.get("result").is_none());
        }
        let r = reply(json!({"method": "notifications/initialized"})).unwrap();
        assert_eq!(r["id"], Value::Null);
        assert_eq!(r["error"]["code"], -32600);
        let r = reply(json!({"jsonrpc": "2.0", "id": 0, "method": "ping"})).unwrap();
        assert_eq!(r["result"], json!({}));
    }

    #[test]
    fn a_blank_path_is_a_missing_path() {
        for path in ["", " "] {
            let r = call(
                &json!({"name": "scan", "arguments": {"path": path, "offline": true}}),
                false,
            );
            assert_eq!(r["isError"], true);
            assert_eq!(r["content"][0]["text"], "`path` is required");
        }
    }

    #[test]
    fn a_misspelled_severity_is_an_error_not_low() {
        for severity in [json!("critcal"), json!(3), json!(null)] {
            let r = call(
                &json!({"name": "scan", "arguments": {"path": ".", "offline": true, "severity": severity}}),
                false,
            );
            assert_eq!(r["isError"], true);
            let text = r["content"][0]["text"].as_str().unwrap();
            assert!(text.starts_with("unknown severity"), "{text}");
            assert!(text.contains(&severity.to_string()), "{text}");
        }
        let dir =
            std::env::temp_dir().join(format!("safe-anything-mcp-severity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = call(
            &json!({"name": "scan", "arguments": {"path": dir.to_str().unwrap(), "offline": true}}),
            false,
        );
        assert!(r.get("isError").is_none(), "{r}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unknown_tool_name_is_a_jsonrpc_error_not_a_tool_result() {
        for (params, name) in [
            (json!({"name": "scna", "arguments": {"path": "."}}), "scna"),
            (json!({"arguments": {"path": "."}}), "(none)"),
            (json!({}), "(none)"),
            (json!({"name": 7}), "(none)"),
        ] {
            let r =
                reply(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}))
                    .unwrap();
            assert_eq!(r["id"], 1, "{r}");
            assert_eq!(r["error"]["code"], -32602, "{r}");
            assert!(r.get("result").is_none(), "{r}");
            let message = r["error"]["message"].as_str().unwrap();
            assert_eq!(message, format!("unknown tool {name}"), "{r}");
        }
    }

    #[test]
    fn errors_from_a_known_tool_stay_tool_results() {
        let r = call(
            &json!({"name": "scan", "arguments": {"offline": true}}),
            false,
        );
        assert_eq!(r["isError"], true);
        let r = call(
            &json!(
                {"name": "scan", "arguments": {"path": ".", "offline": true, "severity": "critcal"}}
            ),
            false,
        );
        assert_eq!(r["isError"], true);
        let r = call(&json!({"name": "list_rules", "arguments": {}}), false);
        assert!(r.get("isError").is_none(), "{r}");
    }

    #[test]
    fn a_non_boolean_flag_is_an_error_not_false() {
        for (argument, value) in [
            ("offline", json!("true")),
            ("offline", json!(1)),
            ("include_tests", json!("yes")),
        ] {
            let mut arguments = json!({"path": "."});
            arguments[argument] = value.clone();
            let r = call(&json!({"name": "scan", "arguments": arguments}), false);
            assert_eq!(r["isError"], true);
            let text = r["content"][0]["text"].as_str().unwrap();
            assert_eq!(
                text,
                format!("`{argument}` must be true or false, got {value}")
            );
        }
    }

    #[test]
    fn a_null_flag_is_an_error_not_an_omitted_flag() {
        for name in ["offline", "include_tests"] {
            assert_eq!(flag(&json!({}), name), Ok(false));
            let mut args = json!({});
            args[name] = Value::Null;
            assert_eq!(
                flag(&args, name),
                Err(format!("`{name}` must be true or false, got null"))
            );
        }
    }

    #[test]
    fn an_offline_server_leaves_offline_out_of_the_scan_schema() {
        let online = tools(false);
        assert!(online[0]["inputSchema"]["properties"]["offline"].is_object());
        assert_eq!(online[0]["annotations"]["openWorldHint"], true);
        let offline = tools(true);
        assert_eq!(offline[0]["name"], "scan");
        assert!(offline[0]["inputSchema"]["properties"]["offline"].is_null());
        assert!(offline[0]["inputSchema"]["properties"]["path"].is_object());
        assert_eq!(offline[0]["annotations"]["openWorldHint"], false);
        let description = offline[0]["description"].as_str().unwrap();
        assert!(description.contains("--offline"), "{description}");
        assert_eq!(offline[1], online[1]);
        let r = handle(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            true,
        )
        .unwrap();
        assert_eq!(r["result"]["tools"], offline);
    }

    #[test]
    fn an_offline_server_ignores_the_offline_argument() {
        let dir =
            std::env::temp_dir().join(format!("safe-anything-mcp-offline-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for value in [json!(false), json!("no"), Value::Null] {
            let mut arguments = json!({"path": dir.to_str().unwrap()});
            if !value.is_null() {
                arguments["offline"] = value.clone();
            }
            let r = call(&json!({"name": "scan", "arguments": arguments}), true);
            assert!(r.get("isError").is_none(), "{value}: {r}");
            let report: Value =
                serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(report["dependency_check"]["status"], "skipped", "{value}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
