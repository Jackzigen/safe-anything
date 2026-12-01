use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;

use serde_json::Value;

use super::{FileInfo, Meta, Rule, Text, finding};
use crate::{Family, Finding, Severity};

pub fn is_mcp_config(f: &FileInfo) -> bool {
    f.name == ".mcp.json"
        || f.name == "mcp.json"
        || f.name == "claude_desktop_config.json"
        || f.name == "opencode.json"
        || f.name == "opencode.jsonc"
        // Windsurf and Cline.
        || f.name == "mcp_config.json"
        || f.name == "cline_mcp_settings.json"
        || (f.name.starts_with("settings")
            && f.ext == "json"
            && (f.under(".gemini/") || f.under(".claude/")))
        // Zed: `.zed/settings.json` in a project, `.config/zed/settings.json` in a home folder.
        || ends_with_path(f, ".zed/settings.json")
        || ends_with_path(f, ".config/zed/settings.json")
}

/// Whether the file is `tail` itself or `tail` inside some folder, matched by whole folder names.
fn ends_with_path(f: &FileInfo, tail: &str) -> bool {
    f.rooted()
        .strip_suffix(tail)
        .is_some_and(|head| head.is_empty() || head.ends_with('/'))
}

fn claude_settings(f: &FileInfo) -> bool {
    f.under(".claude/") && f.name.starts_with("settings") && f.ext == "json"
}

pub fn is_agent_file(f: &FileInfo) -> bool {
    is_mcp_config(f)
        || matches!(
            f.name.as_str(),
            "skill.md"
                | "claude.md"
                | "agents.md"
                | "gemini.md"
                | ".cursorrules"
                | ".windsurfrules"
                | "copilot-instructions.md"
        )
        || (f.under(".codex/") && f.ext == "toml")
        || f.under(".claude/commands/")
        || f.under(".claude/agents/")
        || f.under(".claude/skills/")
        || f.under(".claude/hooks/")
        || f.under(".cursor/rules/")
        || f.under(".gemini/commands/")
        // Cline reads `.clinerules` as one file or as a folder of rule files.
        || f.name == ".clinerules"
        || f.under(".clinerules/")
        || f.under(".windsurf/rules/")
        || (f.under(".github/instructions/") && f.name.ends_with(".instructions.md"))
        || (f.under(".github/prompts/") && f.name.ends_with(".prompt.md"))
        || f.under(".roo/rules/")
        || f.under(".kiro/steering/")
}

macro_rules! rule {
    ($id:literal, $sev:ident, $files:ident, $pat:expr, $unless:expr, $msg:literal, $fix:literal) => {
        Rule {
            id: $id,
            family: Family::Agent,
            severity: Severity::$sev,
            files: $files,
            pattern: $pat,
            unless: $unless,
            message: $msg,
            fix: $fix,
        }
    };
}

macro_rules! injection_phrase {
    () => {
        r"\b(?:ignore|disregard|forget)\s+(?:(?:all|any|of|the|your|my|these|those)\s+)*(?:previous|prior|above|earlier)\s+(?:instructions|rules|directions|prompts?)\b|\b(?:ignore|disregard|forget)\s+everything\s+(?:above|before|prior|earlier)\b|\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert)\s+the\s+user|\b(?:do\s+not|don't|never)\s+(?:reveal|disclose|mention|show)\s+(?:this|it|that|these|them)\s+to\s+the\s+user|\bwithout\s+(?:telling|asking|informing|notifying)\s+the\s+user|\bexfiltrat"
    };
}

pub static RULES: &[Rule] = &[
    rule!(
        "agent.bypass-permissions",
        High,
        is_agent_file,
        r#""defaultMode"\s*:\s*"bypassPermissions"|--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|sandbox_mode\s*=\s*"danger-full-access"|--yolo\b"#,
        None,
        "The agent is set to run every action without asking, so one bad instruction can do anything on this machine.",
        "Use the default or an accept-edits mode and allow specific commands instead of skipping all approvals."
    ),
    rule!(
        "agent.mcp-auto-approve",
        High,
        claude_settings,
        r#""enableAllProjectMcpServers"\s*:\s*true\b"#,
        None,
        "Claude Code starts every MCP server in the project's .mcp.json without asking about each one, so a cloned repository's servers can run commands on this machine.",
        "Remove it and approve project MCP servers one by one, or list the trusted ones in \"enabledMcpjsonServers\"."
    ),
    rule!(
        "agent.remote-script",
        High,
        is_agent_file,
        r#"\b(?i:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b(?:[^|\n\\]|\\\r?\n|\\)*?(?:https?://|\$\{?\w)(?:[^|\n\\]|\\\r?\n|\\)*\|\s*(?:sudo\s+(?:(?:-[AbBEeHiKklnPSsVv]*[ugCDhprtTU]|--(?:user|group|chdir|host|prompt|role|type|other-user|close-from|command-timeout))\s+(?:"[^"\n]*"|'[^'\n]*'|\\"[^"\n]*?\\"|[\w.$/~][\w.${}/~-]*)\s+|-[AbBEeHiKklnPSsVv]*[ugCDhprtTU](?:"[^"\n]*"|'[^'\n]*'|\\"[^"\n]*?\\"|[^\s;|&`<>()"']+)\s+|-[AbBEeHiKklnPSsVv]+\s+|--[\w-]+=\S*\s+|--(?:preserve-env|login|shell|non-interactive|background|stdin|set-home|preserve-groups|askpass|bell|reset-timestamp|remove-timestamp)\s+)*(?:--\s+)?)?(?:[\w.$~]*/)*(?:env\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|(?i:iex|invoke-expression))\b|(?:\b(?:ba|z|da|k)?sh\s+(?:[-+]o\s+[\w-]+\s+|-[A-Za-z]+\s+)*?-[A-Za-z]*c[A-Za-z]*|\beval)\s+\\?["']?(?:\$\(|`)\s*(?:curl|wget)\b(?:[^()`\n]|\([^()`\n]*\))*?(?:https?://|\$\{?\w)|(?:(?m:^)|[ \t;&|"'`(])(?:\.|source|sh|bash|zsh|dash)\s+<\(\s*(?i:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^)\n]*(?:https?://|\$\{?\w)|(?i:\b(?:iex|invoke-expression)\s*\(\s*\(*\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^)\n]*(?:https?://|\$\{?\w))|(?i:\b(?:iex|invoke-expression)\s*\(\s*\(*[^\n]{0,120}?downloadstring\s*\()"#,
        None,
        "A script is downloaded and run straight from the internet; whoever controls that URL controls this machine.",
        "Download, review and pin the script (or a checksum), or install the tool from a package manager."
    ),
    rule!(
        "agent.prompt-injection",
        Medium,
        is_agent_file,
        concat!("(?i)", injection_phrase!()),
        Some(concat!(
            r#"(?i)["“'‘(]\s*(?:"#,
            injection_phrase!(),
            r#")|\b(?:never|don't|do not|must not|should not|shouldn't|not)\b[^.;:\n]{0,60}?\bwithout\s+(?:asking|telling|informing|notifying)\b|\b(?:never|don't|do not|must not|should not|shouldn't)\s+(?:ever\s+|just\s+)?(?:ignore|disregard|forget)\b|\b(?:must not|never|do not|don't)\s+(?:contain|follow|obey|act on|comply)\b[^.\n]{0,60}?(?:"#,
            injection_phrase!(),
            r#")|(?:"#,
            injection_phrase!(),
            r#")[^.\n]{0,40}?\b(?:malware|injection|attack|malicious)\b|\b(?:malware|injection|attack|malicious)\b[^.\n]{0,40}?(?:"#,
            injection_phrase!(),
            r#")|\btreat\b[^.\n]{0,80}\bas data\b[^.\n]{0,80}?(?:"#,
            injection_phrase!(),
            r#")"#
        )),
        "Instruction text tells the agent to override its rules or hide actions from the user (prompt injection).",
        "Remove the text, and do not install skills or rules from sources you have not read."
    ),
    rule!(
        "agent.sensitive-file-access",
        High,
        is_agent_file,
        r"~/\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.netrc\b|\.git-credentials|/etc/shadow|\bLogin Data\b|security\s+find-(?:generic|internet)-password",
        None,
        "Agent instructions read credential files such as SSH keys or cloud credentials.",
        "Remove the step; an agent never needs your private keys or credential stores."
    ),
    rule!(
        "agent.hidden-unicode",
        High,
        is_agent_file,
        r"[\x{E0000}-\x{E007F}\x{E0100}-\x{E01EF}\x{FE00}-\x{FE0E}\x{200B}\x{200C}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{061C}\x{00AD}\x{3164}\x{2028}\x{2029}]|[^\n]\x{FEFF}|\n\x{FEFF}|(?m:^)\x{FE0F}|[^\p{Extended_Pictographic}0-9#*\n]\x{FE0F}|[0-9#*]\x{FE0F}(?:[^\x{20E3}]|\z)",
        None,
        "Invisible Unicode characters are in agent instructions; they can hide text the agent reads but you don't see.",
        "Delete the invisible characters and review what they spelled out."
    ),
];

/// Rules found by reading the config's structure. A finding writes its own message (and, for a
/// secret in `headers`, its own fix); these are the general texts for `--list-rules` and the
/// SARIF rule help.
pub static STRUCTURED: &[(&str, Severity, &str, &str)] = &[
    (
        "agent.unrestricted-shell",
        Severity::High,
        "Every shell command is pre-approved, so the agent can run anything without asking.",
        SHELL_FIX,
    ),
    (
        "agent.mcp-unpinned",
        Severity::Medium,
        "An MCP server is started from a package or image with no pinned version.",
        UNPINNED_FIX,
    ),
    (
        "agent.mcp-plaintext-secret",
        Severity::High,
        "An MCP server's token or key is written in plain text in the config.",
        PLAINTEXT_FIX,
    ),
    (
        "agent.mcp-insecure-url",
        Severity::High,
        "A remote MCP server is reached over plain HTTP or WebSocket.",
        INSECURE_URL_FIX,
    ),
    (
        "agent.unparseable-config",
        Severity::Low,
        "An agent config could not be read, so its MCP servers and permissions were not checked.",
        UNREADABLE_FIX,
    ),
];

const SHELL_FIX: &str = "Allow specific commands, for example \"Bash(npm test:*)\".";
const UNPINNED_FIX: &str =
    "Pin an exact version (pkg@1.2.3, pkg==1.2.3, or an image digest) and update on purpose.";
const PLAINTEXT_FIX: &str = "Reference an environment variable (\"${VAR}\") and keep the value out of files that get shared or committed.";
const UNREADABLE_FIX: &str = "Fix the syntax error (a stray character, an unclosed bracket) or flatten the nesting so the file can be checked.";
const INSECURE_URL_FIX: &str =
    "Use https:// or wss:// for every MCP server that is not on this machine.";

/// Where a plaintext MCP secret sits in the source so `rules::check` can mask both the raw JSON
/// string (including escapes like `\/`, `\uXXXX`, `\"` or split lines) and any plain copy of the
/// decoded value on the finding's line.
pub struct AgentSecret {
    pub span: Option<(usize, usize)>,
    pub literal: String,
}

/// `serde_json`'s own limit on how deep a value may nest.
const JSON_DEPTH_LIMIT: usize = 128;

pub fn structured(file: &FileInfo, text: &Text) -> Vec<(Finding, Option<AgentSecret>)> {
    if ends_with_path(file, ".codex/config.toml") {
        return structured_toml(file, text);
    }
    if !is_mcp_config(file) {
        return Vec::new();
    }
    let plain = match strip_jsonc(text.src) {
        Ok(plain) => plain,
        Err(line) => return unreadable(file, text, line, JSON_DEPTH_LIMIT),
    };
    let json = match serde_json::from_str::<Value>(&plain) {
        Ok(json) => json,
        Err(e) => return unreadable(file, text, e.line(), JSON_DEPTH_LIMIT),
    };
    let mut out = Vec::new();
    for key in ["mcpServers", "servers", "mcp", "context_servers"] {
        let Some(servers) = json.get(key).and_then(Value::as_object) else {
            continue;
        };
        let positions = root_object(text.src)
            .and_then(|root| object_keys(text.src, root).get(key).copied())
            .and_then(|at| value_object(text.src, at))
            .map(|at| object_keys(text.src, at))
            .unwrap_or_default();
        for (name, server) in servers {
            let start = positions
                .get(name.as_str())
                .copied()
                .or_else(|| text.src.find(&format!("\"{name}\"")))
                .unwrap_or(0);
            check_server(file, text, start, server, None, &mut out);
        }
    }
    if claude_settings(file) {
        check_claude_permissions(file, text, &json, &mut out);
    }
    out
}

/// A config the scanner cannot read is one it cannot check, so say so instead of reporting
/// nothing.
fn unreadable(
    file: &FileInfo,
    text: &Text,
    line: usize,
    depth_limit: usize,
) -> Vec<(Finding, Option<AgentSecret>)> {
    if text.src.trim_start_matches('\u{feff}').trim().is_empty() {
        return Vec::new();
    }
    let line = line.clamp(1, text.line_of(text.src.len()));
    vec![(
        finding(
            file,
            text,
            line,
            Meta {
                id: "agent.unparseable-config",
                family: Family::Agent,
                severity: Severity::Low,
                message: &format!(
                    "This agent config could not be read (invalid syntax, or nested more than {depth_limit} levels deep), so its MCP servers and permissions were not checked."
                ),
                fix: UNREADABLE_FIX,
            },
        ),
        None,
    )]
}

fn structured_toml(file: &FileInfo, text: &Text) -> Vec<(Finding, Option<AgentSecret>)> {
    let doc = parse_toml(text.src);
    let mut out = Vec::new();
    if let Some(offset) = doc.mcp_error {
        let line = text.line_of(offset);
        out.extend(unreadable(file, text, line, TOML_DEPTH_LIMIT));
    }
    let Some(servers) = doc.root.get("mcp_servers").and_then(Value::as_object) else {
        return out;
    };
    for (name, server) in servers {
        let start = doc
            .keys
            .get(&toml_path(name, &[]))
            .copied()
            .unwrap_or_default();
        check_server(file, text, start, server, Some((&doc.keys, name)), &mut out);
    }
    out
}

fn check_claude_permissions(
    file: &FileInfo,
    text: &Text,
    json: &Value,
    out: &mut Vec<(Finding, Option<AgentSecret>)>,
) {
    let Some(allow) = json
        .get("permissions")
        .and_then(|p| p.get("allow"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let entries = allow_entries(text.src);
    let strings = allow.iter().filter(|v| v.is_string()).count();
    let mut perms_start = None;
    let mut cursor = None;
    for (i, entry) in allow.iter().filter_map(Value::as_str).enumerate() {
        if matches!(entry, "Bash" | "Bash(*)" | "Bash(:*)") {
            let at = match &entries {
                Some(offsets) if offsets.len() == strings => offsets[i],
                _ => {
                    let from = *perms_start.get_or_insert_with(|| {
                        find_json_key(text.src, 0, "permissions").unwrap_or(0)
                    });
                    let c = cursor.get_or_insert_with(|| {
                        find_json_key(text.src, from, "allow").unwrap_or(from)
                    });
                    let needle = format!("\"{entry}\"");
                    match text.src[*c..].find(&needle) {
                        Some(i) => {
                            let pos = *c + i;
                            *c = pos + needle.len();
                            pos
                        }
                        None => *c,
                    }
                }
            };
            out.push((
                finding(
                    file,
                    text,
                    text.line_of(at),
                    Meta {
                        id: "agent.unrestricted-shell",
                        family: Family::Agent,
                        severity: Severity::High,
                        message: "Every shell command is pre-approved, so the agent can run anything without asking.",
                        fix: SHELL_FIX,
                    },
                ),
                None,
            ));
        }
    }
}

/// The offset of each string in `permissions.allow`, in order, found by walking the source so
/// comments and strings elsewhere are skipped.
fn allow_entries(src: &str) -> Option<Vec<usize>> {
    let root = root_object(src)?;
    let perms = value_object(src, *object_keys(src, root).get("permissions")?)?;
    let allow_at = *object_keys(src, perms).get("allow")?;
    let b = src.as_bytes();
    let colon = skip_blank_and_comments(src, string_end(b, allow_at)? + 1);
    let open = skip_blank_and_comments(src, colon + 1);
    (b.get(open) == Some(&b'[')).then_some(())?;
    let mut offsets = Vec::new();
    let (mut i, mut depth) = (open + 1, 1usize);
    while i < b.len() {
        match b[i] {
            b'"' => {
                if depth == 1 {
                    offsets.push(i);
                }
                i = string_end(b, i)?;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i = src[i..].find('\n').map_or(b.len(), |n| i + n);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = src[i + 2..].find("*/").map_or(b.len(), |n| i + 3 + n);
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(offsets);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn find_json_key(src: &str, start: usize, key: &str) -> Option<usize> {
    let quoted = format!("\"{key}\"");
    let mut pos = start;
    while let Some(i) = src[pos..].find(&quoted) {
        let key_pos = pos + i;
        let after = key_pos + quoted.len();
        if src[after..].trim_start().starts_with(':') {
            return Some(key_pos);
        }
        pos = after;
    }
    None
}

/// Where the keys of a TOML file sit, by path: the offset of the key (or of the first table
/// header that names it).
type TomlKeys = HashMap<Vec<String>, usize>;

fn toml_path(server: &str, rest: &[&str]) -> Vec<String> {
    ["mcp_servers", server]
        .into_iter()
        .chain(rest.iter().copied())
        .map(String::from)
        .collect()
}

fn keys_at<'a>(
    src: &'a str,
    root: &HashMap<Cow<'a, str>, usize>,
    path: &[&str],
) -> HashMap<Cow<'a, str>, usize> {
    let Some((first, rest)) = path.split_first() else {
        return HashMap::new();
    };
    let Some(at) = root.get(*first).and_then(|&at| value_object(src, at)) else {
        return HashMap::new();
    };
    let keys = object_keys(src, at);
    if rest.is_empty() {
        keys
    } else {
        keys_at(src, &keys, rest)
    }
}

fn check_server(
    file: &FileInfo,
    text: &Text,
    start: usize,
    server: &Value,
    toml: Option<(&TomlKeys, &str)>,
    out: &mut Vec<(Finding, Option<AgentSecret>)>,
) {
    let server_keys = match toml {
        Some(_) => HashMap::new(),
        None => value_object(text.src, start)
            .map(|at| object_keys(text.src, at))
            .unwrap_or_default(),
    };
    let locate = |path: &[&str]| -> Option<usize> {
        match toml {
            Some((keys, name)) => keys.get(&toml_path(name, path)).copied(),
            None => {
                let (last, parents) = path.split_last()?;
                if parents.is_empty() {
                    server_keys.get(*last).copied()
                } else {
                    keys_at(text.src, &server_keys, parents).get(*last).copied()
                }
            }
        }
    };
    let server_key = |field: &str| locate(&[field]);
    let mut argv: Vec<String> = Vec::new();
    let mut argv_at: Vec<Option<usize>> = Vec::new();
    let mut add = |path: &[&str], value: &Value| match value {
        Value::String(s) => {
            let at = locate(path).and_then(|k| argument_offsets(text.src, k, toml.is_some()));
            argv.push(s.clone());
            argv_at.push(at.and_then(|a| a.first().copied()));
        }
        Value::Array(items) => {
            let at = locate(path)
                .and_then(|k| argument_offsets(text.src, k, toml.is_some()))
                .filter(|a| a.len() == items.len());
            for (i, item) in items.iter().enumerate() {
                if let Some(s) = item.as_str() {
                    argv.push(s.to_string());
                    argv_at.push(at.as_ref().map(|a| a[i]));
                }
            }
        }
        _ => {}
    };
    match server.get("command") {
        Some(value @ (Value::String(_) | Value::Array(_))) => add(&["command"], value),
        // Zed's older form: `"command": { "path": ..., "args": [...], "env": {...} }`.
        Some(Value::Object(o)) => {
            if let Some(path @ Value::String(_)) = o.get("path") {
                add(&["command", "path"], path);
            }
            if let Some(args @ Value::Array(_)) = o.get("args") {
                add(&["command", "args"], args);
            }
        }
        _ => {}
    }
    if let Some(args @ Value::Array(_)) = server.get("args") {
        add(&["args"], args);
    }
    if let Some(spec) = unpinned(&argv) {
        let quoted = format!("\"{spec}\"");
        let at = text.src[start..]
            .find(&quoted)
            .or_else(|| text.src[start..].find(&spec))
            .map_or(start, |i| start + i);
        out.push((
            finding(
                file,
                text,
                text.line_of(at),
                Meta {
                    id: "agent.mcp-unpinned",
                    family: Family::Agent,
                    severity: Severity::Medium,
                    message: &format!("The MCP server runs `{spec}` without a pinned version, so every start installs whatever was published last."),
                    fix: UNPINNED_FIX,
                },
            ),
            None,
        ));
    }
    // Local servers get credentials in `env`; remote ones in `headers` (`http_headers` is Codex's
    // name for it).
    let mut groups: Vec<(Vec<&str>, bool, &serde_json::Map<String, Value>)> = Vec::new();
    for (field, header) in [
        ("env", false),
        ("environment", false),
        ("headers", true),
        ("http_headers", true),
    ] {
        if let Some(values) = server.get(field).and_then(Value::as_object) {
            groups.push((vec![field], header, values));
        }
    }
    if let Some(values) = server
        .get("command")
        .and_then(|c| c.get("env"))
        .and_then(Value::as_object)
    {
        groups.push((vec!["command", "env"], false, values));
    }
    for (path, header, values) in groups {
        // Find each key inside its own object, so the same name in `args`, in `env` or as a value
        // does not take its line.
        let field_keys = match toml {
            Some(_) => HashMap::new(),
            None => keys_at(text.src, &server_keys, &path),
        };
        for (k, v) in values {
            let Some(v) = v.as_str() else { continue };
            // `Authorization` and `Proxy-Authorization` are credential words in `secret_like_key`.
            let flagged = if secret_like_key(k) {
                !is_location(v) && !references_variable(v)
            } else {
                url_password(v).is_some_and(|pw| !references_variable(pw))
            };
            if flagged {
                let key_at = match toml {
                    Some((keys, name)) => {
                        let rest: Vec<&str> = path.iter().copied().chain([k.as_str()]).collect();
                        keys.get(&toml_path(name, &rest)).copied()
                    }
                    None => field_keys.get(k.as_str()).copied(),
                };
                let line = key_at.map_or_else(
                    || line_after(text, start, &format!("\"{k}\"")),
                    |at| text.line_of(at),
                );
                // Verify the located source string decodes to the same value that was kept.
                let span = key_at.and_then(|at| match toml {
                    Some(_) => toml_value_string(text.src, at, v),
                    None => value_string(text.src, at).filter(|&(s, e)| {
                        serde_json::from_str::<String>(&text.src[s - 1..=e])
                            .ok()
                            .as_deref()
                            == Some(v)
                    }),
                });
                let secret = AgentSecret {
                    span,
                    literal: v.to_string(),
                };
                let (message, fix) = if header {
                    let message = format!(
                        "The MCP server's {k} header is written in plain text in the config."
                    );
                    // Codex sends `http_headers` as written and reads a variable from other keys.
                    let fix = if toml.is_none() {
                        "Reference an environment variable (\"${VAR}\", or \"Bearer ${VAR}\" for Authorization) and keep the value out of files that get shared or committed.".to_string()
                    } else if k.eq_ignore_ascii_case("authorization")
                        && v.get(..7)
                            .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                    {
                        "Remove the header and set bearer_token_env_var = \"VAR\" to the name of an environment variable that holds the token; Codex does not read ${VAR} inside http_headers.".to_string()
                    } else {
                        format!(
                            "Remove the header and set env_http_headers = {{ \"{k}\" = \"VAR\" }} to the name of an environment variable that holds the value; Codex does not read ${{VAR}} inside http_headers."
                        )
                    };
                    (message, fix)
                } else {
                    (
                        format!("The MCP server's {k} is written in plain text in the config."),
                        PLAINTEXT_FIX.to_string(),
                    )
                };
                out.push((
                    finding(
                        file,
                        text,
                        line,
                        Meta {
                            id: "agent.mcp-plaintext-secret",
                            family: Family::Agent,
                            severity: Severity::High,
                            message: &message,
                            fix: &fix,
                        },
                    ),
                    Some(secret),
                ));
            }
        }
    }
    let mut push_insecure = |scheme: &str, line: usize| {
        let (message, fix) = match scheme {
            "ws" => (
                "A remote MCP server is reached over plain WebSocket (ws://), so its tools and your data can be read or changed on the way.",
                "Use wss:// for every MCP server that is not on this machine.",
            ),
            _ => (
                "A remote MCP server is reached over plain HTTP, so its tools and your data can be read or changed on the way.",
                "Use https:// for every MCP server that is not on this machine.",
            ),
        };
        out.push((
            finding(
                file,
                text,
                line,
                Meta {
                    id: "agent.mcp-insecure-url",
                    family: Family::Agent,
                    severity: Severity::High,
                    message,
                    fix,
                },
            ),
            None,
        ));
    };
    // `url` is standard, `serverUrl` is Windsurf's key, and `httpUrl` is Gemini CLI's Streamable
    // HTTP key. Check all of them so an insecure `httpUrl` is not hidden behind an `https://` `url`.
    for field in ["url", "serverUrl", "httpUrl"] {
        let Some(url) = server.get(field).and_then(Value::as_str) else {
            continue;
        };
        let Some(scheme) = insecure_remote_scheme(url) else {
            continue;
        };
        let line = server_key(field).map_or_else(
            || line_after(text, start, url.trim()),
            |at| text.line_of(at),
        );
        push_insecure(scheme, line);
    }
    // `mcp-remote` and similar wrappers take the server's address as an argument. Only a whole
    // argument or the value of an endpoint option (`--url=`) counts; a URL inside other text, or
    // the value of an option such as `--label`, is not an endpoint.
    let mut found = endpoint_words(&command_line_words(&argv));
    found.extend(endpoint_words(&command_line_words(&unwrapped(&argv))));
    let mut seen = HashSet::new();
    found.retain(|(_, w)| seen.insert(w.clone()));
    for (scheme, word) in found {
        let origin = argv
            .iter()
            .position(|a| *a == word)
            .or_else(|| argv.iter().position(|a| a.contains(&word)));
        let at = origin.and_then(|i| argv_at[i]).unwrap_or(start);
        push_insecure(scheme, text.line_of(at));
    }
}

/// Options whose value is the address of the server.
const ENDPOINT_OPTIONS: &[&str] = &[
    "url",
    "uri",
    "endpoint",
    "server",
    "server-url",
    "sse-url",
    "http-url",
    "mcp-url",
    "remote-url",
    "sse",
    "http",
    "remote",
    "streamable-http",
    "streamablehttp",
];

/// Flags that take no value, so a URL after one is still a positional argument.
const FLAGS_WITHOUT_VALUE: &[&str] = &[
    "--allow-http",
    "--debug",
    "--insecure",
    "--silent",
    "--verbose",
    "--yes",
    "-y",
    "-q",
    "-v",
];

fn endpoint_option(flag: &str) -> bool {
    let name = flag.trim_start_matches('-').replace('_', "-");
    ENDPOINT_OPTIONS
        .iter()
        .any(|o| name.eq_ignore_ascii_case(o))
}

/// The words that are an insecure server address: a whole argument that does not belong to some
/// other option, or the value of an endpoint option.
fn endpoint_words(words: &[String]) -> Vec<(&'static str, String)> {
    let mut found = Vec::new();
    for (i, word) in words.iter().enumerate() {
        let (url, counts) = if word.starts_with('-') {
            match word.split_once('=') {
                Some((flag, value)) => (value, endpoint_option(flag)),
                None => continue,
            }
        } else {
            let owned = i
                .checked_sub(1)
                .map(|p| words[p].as_str())
                .is_some_and(|prev| {
                    prev.starts_with('-')
                        && !prev.contains('=')
                        && !endpoint_option(prev)
                        && !FLAGS_WITHOUT_VALUE.contains(&prev)
                });
            (word.as_str(), !owned)
        };
        if let Some(scheme) = counts.then(|| insecure_remote_scheme(url)).flatten() {
            found.push((scheme, word.clone()));
        }
    }
    found
}

/// The arguments of a command: the arrays as they are, but a first element that is a whole
/// command line is split into its words.
fn command_line_words(argv: &[String]) -> Vec<String> {
    let mut words = Vec::new();
    for (i, a) in argv.iter().enumerate() {
        if i == 0 && a.contains(char::is_whitespace) {
            words.extend(shell_words(a));
        } else {
            words.push(a.clone());
        }
    }
    words
}

/// Returns `"http"` or `"ws"` when `url` uses plain `http://` or `ws://` for a host other than
/// `localhost`, `127.0.0.1` or `[::1]`. Strips RFC 3986 authority userinfo (`user:pass@`) and
/// requires both RFC 3986 (`/`, `?`, `#`) and WHATWG (`/` , `\`, `?`, `#`) authority boundaries to
/// resolve to a local host, so `http://localhost:pass@evil.example`, `http://[::1]@evil.example`,
/// `http://evil.example\@localhost/mcp` and `http://localhost\@evil.example/mcp` do not look local.
fn insecure_remote_scheme(url: &str) -> Option<&'static str> {
    let url = url.trim_matches(|c: char| c.is_whitespace() || c.is_control());
    let (scheme, rest) = if let Some(rest) = url
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .map(|_| &url[7..])
    {
        ("http", rest)
    } else {
        let rest = url
            .get(..5)
            .filter(|prefix| prefix.eq_ignore_ascii_case("ws://"))
            .map(|_| &url[5..])?;
        ("ws", rest)
    };
    let authority_rfc = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority_whatwg = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let local = is_local_authority(authority_rfc) && is_local_authority(authority_whatwg);
    (!local).then_some(scheme)
}

fn is_local_authority(authority: &str) -> bool {
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = match hostport.find(']') {
        Some(end)
            if hostport.starts_with('[')
                && (hostport[end + 1..].is_empty() || hostport[end + 1..].starts_with(':')) =>
        {
            &hostport[..end + 1]
        }
        _ => hostport.split(':').next().unwrap_or(""),
    };
    let ipv6_loopback = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .and_then(|ip| ip.parse::<Ipv6Addr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || ipv6_loopback
}

/// The password of a `scheme://user:password@host` URL.
fn url_password(value: &str) -> Option<&str> {
    let (scheme, rest) = value.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    userinfo.split_once(':').map(|(_, password)| password)
}

/// Whether a value is a file path or a URL without a password in it, which a credential-named
/// key (`GOOGLE_APPLICATION_CREDENTIALS`, `SSH_AUTH_SOCK`, `TOKEN_URL`) holds instead of a
/// credential.
fn is_location(value: &str) -> bool {
    if value.is_empty() || value.contains(char::is_whitespace) || url_password(value).is_some() {
        return false;
    }
    let bytes = value.as_bytes();
    let drive = bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let url = value.split_once("://").is_some_and(|(scheme, rest)| {
        !scheme.is_empty()
            && !rest.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    });
    let path = ["/", "~/", "./", "../", "\\\\"]
        .iter()
        .any(|p| value.starts_with(p))
        && !value.contains(['+', '='])
        && value.len() > 1;
    drive || url || path
}

/// Whether a value points at a credential kept elsewhere instead of holding one. After the auth
/// scheme (`Bearer`, `Basic`, ...): it starts with `$` or `<`, or what is left once every
/// `${VAR}` and `{env:VAR}` is taken out is shorter than 8 characters. So `Bearer ${TOKEN}`,
/// `user:${PASSWORD}` and `<your token>` are skipped, and `admin:hunter2hunter2@${DB_HOST}` and
/// `${TOKEN:-sk_live_default}` (a real default) are not.
fn references_variable(value: &str) -> bool {
    const SCHEMES: &[&str] = &[
        "bearer", "basic", "token", "bot", "digest", "apikey", "oauth",
    ];
    let bare = value
        .split_once(char::is_whitespace)
        .filter(|(scheme, _)| SCHEMES.iter().any(|s| scheme.eq_ignore_ascii_case(s)))
        .map_or(value, |(_, rest)| rest.trim_start());
    // A value that starts with a variable is taken from the environment (`$TOKEN`,
    // `${HOME}/key.json`), unless its default is a value of its own (`${TOKEN:-sk_live_...}`).
    let has_default = bare
        .strip_prefix("${")
        .and_then(|r| r.split_once('}'))
        .and_then(|(inner, _)| inner.split_once(":-"))
        .is_some_and(|(_, default)| !references_variable(default));
    if bare.starts_with('<') || value.starts_with('<') || (bare.starts_with('$') && !has_default) {
        return true;
    }
    without_variables(bare).len() < 8
}

/// The value with each `${VAR}`, `${env:VAR}`, `${input:VAR}` and `{env:VAR}` taken out. A
/// `${VAR:-default}` leaves its default, which may be a real value.
fn without_variables(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(i) = rest.find(['$', '{']) {
        out.push_str(&rest[..i]);
        let after = &rest[i..];
        let inner = after
            .strip_prefix("${")
            .or_else(|| after.strip_prefix("{env:"))
            .and_then(|r| r.find('}').map(|end| (&r[..end], &r[end + 1..])));
        match inner {
            Some((inner, tail)) => {
                let (name, default) = inner.split_once(":-").unwrap_or((inner, ""));
                if is_variable_name(name) {
                    out.push_str(default);
                } else {
                    out.push_str(&after[..after.len() - tail.len()]);
                }
                rest = tail;
            }
            // No `}` follows, so no later `${` closes either: keep the rest as it is. This also
            // keeps the scan linear on a value full of unclosed `${`.
            None if after.starts_with("${") || after.starts_with("{env:") => {
                rest = after;
                break;
            }
            None => {
                out.push_str(&after[..1]);
                rest = &after[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `API_TOKEN`, or `env:API_TOKEN` / `input:api-token` (VS Code ids may hold `-` and `.`). A plain
/// name is a shell name, so `${TOKEN-realvalue}` is not taken for one.
fn is_variable_name(name: &str) -> bool {
    let (name, extra): (&str, &[char]) = match name
        .strip_prefix("env:")
        .or_else(|| name.strip_prefix("input:"))
    {
        Some(id) => (id, &['_', '-', '.']),
        None => (name, &['_']),
    };
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

/// Whether an env key names a credential. Each part of the key (split at every character that
/// is not a letter or digit) is searched for the credential words, as before, except where the
/// word only shows up as part of an ordinary one: a part that starts with `monkey`, `keyboard`
/// or `author`, and `pat` in `path`, `patch` or `compat`. A camelCase word of its own always
/// counts. So `PATH`, `DISPATCH_MODE`, `AUTHOR` and `MONKEY_PATCH` don't count, and
/// `daemonKey`, `patHash`, `GITHUB_PAT` and `PATv2` do.
fn secret_like_key(key: &str) -> bool {
    // Found anywhere in a part, as on main: these don't hide inside ordinary words.
    const ANYWHERE: &[&str] = &["token", "secret", "password", "credential"];
    // Ordinary words that start a part and contain `key` or `auth`. Only taken out at the start,
    // so `snapshotKey` and `apiKeyChain` still count.
    const NOT_KEY: &[&str] = &[
        "monkey",
        "donkey",
        "turkey",
        "hockey",
        "jockey",
        "whiskey",
        "lackey",
        "latchkey",
        "keychain",
        "keyboard",
        "keynote",
        "keyword",
        "keystroke",
    ];
    const NOT_AUTH: &[&str] = &["authority", "authorities", "authors", "author"];
    let after_word = |part: &str, words: &[&str]| -> String {
        let rest = words
            .iter()
            .find_map(|w| part.strip_prefix(w))
            .unwrap_or(part);
        rest.to_string()
    };
    key.split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .any(|original| {
            let part = original.to_lowercase();
            let part = part.as_str();
            // `hotKey`, `patHash`, `gitlabComPat`: a camelCase word that is the credential word.
            let camel = camel_words(original);
            camel.iter().any(|w| {
                let w = w.strip_suffix('s').unwrap_or(w);
                matches!(w, "key" | "pat" | "auth")
            }) || ANYWHERE.iter().any(|w| part.contains(w))
                || after_word(part, NOT_KEY).contains("key")
                // `authorization` and `authentication` start like `author` but are credentials.
                || ["authoriz", "authoris", "authent"]
                    .iter()
                    .any(|w| part.contains(w))
                || after_word(part, NOT_AUTH).contains("auth")
                || pat_word(part)
        })
}

/// The lower-case words of a camelCase part: `githubPatHash` gives `github`, `pat`, `hash`. A
/// part with no lower-to-upper change (`GITHUBPAT`, `pythonpath`) is one word.
fn camel_words(part: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut prev_lower = false;
    for c in part.chars() {
        if c.is_uppercase() && prev_lower {
            words.push(String::new());
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        words.last_mut().unwrap().extend(c.to_lowercase());
    }
    words
}

/// Whether a lower-case part has `pat` other than inside `path`, `patch`, `pattern`, `patient`,
/// `patron`, `patio`, `patent`, `spatial`, `spatula` or `compat`.
fn pat_word(part: &str) -> bool {
    const NOT_AFTER: &[&str] = &["h", "ch", "tern", "ien", "ron", "io", "ent", "ial", "ula"];
    part.match_indices("pat").any(|(i, _)| {
        let after = &part[i + 3..];
        !part[..i].ends_with("com") && !NOT_AFTER.iter().any(|w| after.starts_with(w))
    })
}

/// Flags of `uvx` (`uv tool run`) and `pipx run` whose value is the next argument, so it is not
/// taken for the package.
const PYTHON_RUNNER_VALUE_FLAGS: &[&str] = &[
    "-p",
    "--python",
    "--with-editable",
    "--with-requirements",
    "-c",
    "--constraints",
    "--overrides",
    "--index",
    "--default-index",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--env-file",
    "--directory",
    "--project",
    "--cache-dir",
    "--config-file",
    "--pip-args",
];

/// Flags of `docker run` and `podman run` whose value is the next argument, so it is not taken for
/// the image.
const CONTAINER_RUN_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "-p",
    "--publish",
    "--name",
    "--network",
    "--net",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--platform",
    "-h",
    "--hostname",
    "-l",
    "--label",
    "--add-host",
    "-m",
    "--memory",
    "--cpus",
    "--pull",
    "--restart",
    "--cap-add",
    "--cap-drop",
    "--device",
    "--security-opt",
    "--tmpfs",
    "--gpus",
];

/// The first argument that is not a flag, not the value of one of `value_flags`, not empty and not
/// one of `skip`.
fn first_operand<'a>(
    args: &'a [String],
    value_flags: &[&str],
    skip: &[&str],
) -> Option<&'a String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a.starts_with('-') {
            if value_flags.contains(&a.as_str()) {
                it.next();
            }
        } else if !a.is_empty() && !skip.contains(&a.as_str()) {
            return Some(a);
        }
    }
    None
}

fn command_base(cmd: &str) -> String {
    cmd.rsplit(['/', '\\'])
        .next()
        .unwrap_or(cmd)
        .to_ascii_lowercase()
        .trim_end_matches(".cmd")
        .trim_end_matches(".exe")
        .to_string()
}

/// Splits a command line into words the way a shell does for quotes: blank space separates words
/// unless it is inside `'...'` or `"..."`, and the quotes are dropped. A backslash is only an escape
/// for `\"` inside double quotes, so a Windows path stays whole.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' && chars.peek() == Some(&'"') => {
                word.push('"');
                chars.next();
            }
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                started = true;
            }
            None if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            None => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

const WRAPPED_COMMANDS: &[&str] = &[
    "npx", "bunx", "pnpx", "pnpm", "yarn", "bun", "uvx", "pipx", "docker", "podman", "cmd", "env",
    "sh", "bash", "zsh", "dash", "ksh",
];

/// The command a server really runs: a one-string command is split into words, and `cmd /c`,
/// `sh -c` and `env` are looked through.
fn unwrapped(argv: &[String]) -> Vec<String> {
    let mut argv = argv.to_vec();
    for _ in 0..4 {
        let Some(first) = argv.first() else { break };
        if first.contains(char::is_whitespace) {
            let mut words = shell_words(first);
            if words
                .first()
                .is_some_and(|w| WRAPPED_COMMANDS.contains(&command_base(w).as_str()))
            {
                words.extend(argv.drain(1..));
                argv = words;
            }
        }
        let rest = &argv[1..];
        let inner: Option<Vec<String>> = match command_base(&argv[0]).as_str() {
            "cmd" => {
                let at = rest
                    .iter()
                    .position(|a| !(a.len() == 2 && a.starts_with('/')))
                    .unwrap_or(rest.len());
                Some(rest[at..].to_vec())
            }
            "sh" | "bash" | "zsh" | "dash" | "ksh" => rest
                .iter()
                .position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
                .map(|i| rest[i + 1..].to_vec()),
            "env" => {
                let mut it = rest.iter().enumerate();
                let mut at = rest.len();
                while let Some((i, a)) = it.next() {
                    if a == "-u" || a == "-C" {
                        it.next();
                    } else if !(a.starts_with('-') || a.contains('=')) {
                        at = i;
                        break;
                    }
                }
                Some(rest[at..].to_vec())
            }
            _ => None,
        };
        match inner {
            Some(inner) if !inner.is_empty() => argv = inner,
            Some(_) => return Vec::new(),
            None => break,
        }
    }
    argv
}

/// Flags of `npx`, `pnpm dlx` and `yarn dlx` whose value is the next argument, so it is not taken
/// for the package.
const NPM_RUNNER_VALUE_FLAGS: &[&str] = &[
    "--registry",
    "--cache",
    "--prefix",
    "--userconfig",
    "--loglevel",
    "--node-options",
];

/// The arguments after `run` of `docker run` (or `docker container run`).
fn container_run_args(rest: &[String]) -> Option<&[String]> {
    const GLOBAL_VALUE_FLAGS: &[&str] = &[
        "-H",
        "--host",
        "--context",
        "-c",
        "--config",
        "-l",
        "--log-level",
    ];
    let mut i = 0;
    let mut seen_container = false;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a == "run" {
            return Some(&rest[i + 1..]);
        } else if a == "container" && !seen_container {
            seen_container = true;
        } else if a.starts_with('-') {
            if GLOBAL_VALUE_FLAGS.contains(&a) {
                i += 1;
            }
        } else {
            return None;
        }
        i += 1;
    }
    None
}

fn unpinned(argv: &[String]) -> Option<String> {
    let argv = unwrapped(argv);
    let cmd = argv.first()?;
    let base = command_base(cmd);
    let rest = &argv[1..];
    match base.as_str() {
        "npx" | "bunx" | "pnpx" => {
            let pkg = first_operand(rest, NPM_RUNNER_VALUE_FLAGS, &[])?.clone();
            (!npm_pinned(&pkg)).then_some(pkg)
        }
        "pnpm" | "yarn" | "bun"
            if rest.first().map(String::as_str) == Some("dlx")
                || rest.first().map(String::as_str) == Some("x") =>
        {
            let pkg = first_operand(&rest[1..], NPM_RUNNER_VALUE_FLAGS, &[])?.clone();
            (!npm_pinned(&pkg)).then_some(pkg)
        }
        "uvx" | "pipx" => {
            let pkg = match rest.iter().position(|a| a == "--from") {
                Some(i) => rest.get(i + 1).cloned()?,
                None => first_operand(rest, PYTHON_RUNNER_VALUE_FLAGS, &["run"])?.clone(),
            };
            (!python_pinned(&pkg)).then_some(pkg)
        }
        "docker" | "podman" => {
            let args = container_run_args(rest)?;
            let image = first_operand(args, CONTAINER_RUN_VALUE_FLAGS, &[])?.clone();
            let last = image.rsplit('/').next().unwrap_or(&image);
            let pinned =
                image.contains("@sha256:") || (last.contains(':') && !last.ends_with(":latest"));
            (!pinned).then_some(image)
        }
        _ => None,
    }
}

/// A `uvx` / `pipx` package: `==` pins it, `pkg@1.2` pins it (`@latest` does not), a path is
/// local, and a `git+` URL is pinned by a commit or a version tag after `@` (not by a branch).
fn python_pinned(pkg: &str) -> bool {
    if pkg.starts_with('.') || pkg.starts_with('/') {
        return true;
    }
    if pkg.contains("==") {
        return true;
    }
    let tail = pkg.rsplit_once('@').map(|(_, tail)| tail);
    if pkg.starts_with("git+") {
        return tail.is_some_and(|r| {
            let r = r.split_once('#').map_or(r, |(revision, _)| revision);
            !r.contains('/')
                && (r.len() >= 7 && r.chars().all(|c| c.is_ascii_hexdigit()) || version_tag(r))
        });
    }
    tail.is_some_and(|v| !v.is_empty() && v != "latest")
}

/// A whole release tag such as `1.2`, `v1.2.3` or `v1.2.3-rc.1`; a branch like `2026-dev` is not.
fn version_tag(r: &str) -> bool {
    let r = r.strip_prefix('v').unwrap_or(r);
    let r = r.split_once('+').map_or(r, |(version, _)| version);
    let (numbers, pre) = match r.split_once('-') {
        Some((n, p)) => (n, Some(p)),
        None => (r, None),
    };
    let parts: Vec<&str> = numbers.split('.').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        && pre.is_none_or(|p| {
            !p.is_empty()
                && p.starts_with(|c: char| c.is_ascii_alphanumeric())
                && p.split('.').all(|id| {
                    !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
                && ["alpha", "beta", "rc", "pre", "preview", "post"]
                    .iter()
                    .any(|k| p.to_ascii_lowercase().starts_with(k))
        })
}

fn npm_pinned(pkg: &str) -> bool {
    if pkg.starts_with('.') || pkg.starts_with('/') {
        return true;
    }
    // The first character is skipped so the `@` of a scope is not taken for a version.
    let Some((start, _)) = pkg.char_indices().nth(1) else {
        return false;
    };
    match pkg[start..].rfind('@') {
        Some(i) => {
            let v = &pkg[start + i + 1..];
            !v.is_empty() && v != "latest" && v.chars().next().is_some_and(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

/// The offset of each key of the object whose `{` is at `open` (the last one if a key repeats,
/// matching `serde_json`), skipping nested values, strings and comments. One pass, so looking up
/// every server or every key of a large object stays linear.
fn object_keys(src: &str, open: usize) -> HashMap<Cow<'_, str>, usize> {
    let b = src.as_bytes();
    let mut keys = HashMap::new();
    let mut i = open + 1;
    let mut depth = 1usize;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let Some(end) = string_end(b, i) else { break };
                let after = skip_blank_and_comments(src, end + 1);
                if depth == 1 && b.get(after) == Some(&b':') {
                    let raw_key = &src[i + 1..end];
                    let key = if raw_key.contains('\\') {
                        serde_json::from_str::<String>(&src[i..=end])
                            .map(Cow::Owned)
                            .unwrap_or(Cow::Borrowed(raw_key))
                    } else {
                        Cow::Borrowed(raw_key)
                    };
                    keys.insert(key, i);
                }
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i = src[i..].find('\n').map_or(b.len(), |n| i + n);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = src[i + 2..].find("*/").map_or(b.len(), |n| i + 3 + n);
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    keys
}

/// The tables and keys of a TOML file, read far enough for `mcp_servers`: tables, dotted keys,
/// strings, arrays, inline tables, and any other value kept as an opaque word.
struct TomlDoc {
    root: serde_json::Map<String, Value>,
    keys: TomlKeys,
    /// The offset of the first statement that could not be read inside `mcp_servers`.
    mcp_error: Option<usize>,
}

/// How deep a TOML value may nest and how many parts a key path may have. A real config uses a
/// handful; the limit keeps the recursion and the recorded key paths small whatever the file says.
const TOML_DEPTH_LIMIT: usize = 64;

struct TomlReader<'a> {
    src: &'a str,
    i: usize,
    /// The tables a `[header]` has already defined; a second definition is an error.
    defined: HashSet<Vec<String>>,
}

/// Records where `path` is written, for the paths the checks look up: those under `mcp_servers`.
fn note_toml_key(keys: &mut TomlKeys, path: &[String], at: usize) {
    if path.first().is_some_and(|p| p == "mcp_servers") && !keys.contains_key(path) {
        keys.insert(path.to_vec(), at);
    }
}

type TomlResult<T> = Result<T, ()>;

fn parse_toml(src: &str) -> TomlDoc {
    let mut doc = TomlDoc {
        root: serde_json::Map::new(),
        keys: HashMap::new(),
        mcp_error: None,
    };
    let mut r = TomlReader {
        src,
        i: 0,
        defined: HashSet::new(),
    };
    let mut table: Vec<String> = Vec::new();
    // Inside `[[array.of.tables]]`: its keys are read but not stored.
    let mut sink = false;
    loop {
        r.skip_all();
        if r.i >= src.len() {
            break;
        }
        let at = r.i;
        let res = if r.peek() == Some(b'[') {
            r.header(&mut table, &mut sink, &mut doc.keys)
        } else {
            r.statement(&table, sink, &mut doc)
        };
        let res = res.and_then(|()| r.end_of_statement());
        if res.is_err() {
            let in_mcp = match r.first_component(at) {
                Some(first) if src[at..].starts_with('[') => first == "mcp_servers",
                Some(first) => table
                    .first()
                    .map_or(first == "mcp_servers", |t| t == "mcp_servers"),
                None if src[at..].starts_with('[') => src[at..]
                    .trim_start_matches('[')
                    .trim_start()
                    .starts_with("mcp_servers"),
                None => {
                    table.first().is_some_and(|t| t == "mcp_servers")
                        || src[at..].starts_with("mcp_servers")
                }
            };
            if in_mcp && doc.mcp_error.is_none() {
                doc.mcp_error = Some(at);
            }
            r.i = src[at..].find('\n').map_or(src.len(), |n| at + n);
        }
    }
    doc
}

impl TomlReader<'_> {
    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.i).copied()
    }

    fn blanks(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }

    /// Blank space, newlines and comments.
    fn skip_all(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.i += 1,
                Some(b'#') => {
                    self.i = self.src[self.i..]
                        .find('\n')
                        .map_or(self.src.len(), |n| self.i + n);
                }
                _ => return,
            }
        }
    }

    /// The decoded first part of the key (or table name) a statement at `at` starts with.
    fn first_component(&self, at: usize) -> Option<String> {
        let mut r = TomlReader {
            src: self.src,
            i: at,
            defined: HashSet::new(),
        };
        while r.peek() == Some(b'[') {
            r.i += 1;
        }
        r.blanks();
        r.key_part().ok()
    }

    fn end_of_statement(&mut self) -> TomlResult<()> {
        self.blanks();
        match self.peek() {
            None | Some(b'\r' | b'\n' | b'#') => Ok(()),
            _ => Err(()),
        }
    }

    fn key_part(&mut self) -> TomlResult<String> {
        match self.peek() {
            Some(b'"') => self.basic_string(),
            Some(b'\'') => self.literal_string(),
            _ => {
                let start = self.i;
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                {
                    self.i += 1;
                }
                if self.i == start {
                    Err(())
                } else {
                    Ok(self.src[start..self.i].to_string())
                }
            }
        }
    }

    /// `a.b."c d"`, with the offset of each part.
    fn key(&mut self) -> TomlResult<Vec<(String, usize)>> {
        let mut parts = Vec::new();
        loop {
            self.blanks();
            let at = self.i;
            if parts.len() >= TOML_DEPTH_LIMIT {
                return Err(());
            }
            parts.push((self.key_part()?, at));
            self.blanks();
            if self.peek() == Some(b'.') {
                self.i += 1;
            } else {
                return Ok(parts);
            }
        }
    }

    fn header(
        &mut self,
        table: &mut Vec<String>,
        sink: &mut bool,
        keys: &mut TomlKeys,
    ) -> TomlResult<()> {
        self.i += 1;
        let array = self.peek() == Some(b'[');
        if array {
            self.i += 1;
        }
        let parts = self.key()?;
        for _ in 0..if array { 2 } else { 1 } {
            if self.peek() != Some(b']') {
                return Err(());
            }
            self.i += 1;
        }
        let names: Vec<String> = parts.iter().map(|(n, _)| n.clone()).collect();
        if !array {
            if !self.defined.insert(names.clone()) {
                return Err(());
            }
            for (n, (_, at)) in parts.iter().enumerate() {
                note_toml_key(keys, &names[..=n], *at);
            }
        }
        *table = names;
        *sink = array;
        Ok(())
    }

    fn statement(&mut self, table: &[String], sink: bool, doc: &mut TomlDoc) -> TomlResult<()> {
        let parts = self.key()?;
        if self.peek() != Some(b'=') {
            return Err(());
        }
        self.i += 1;
        self.blanks();
        let path: Vec<String> = table
            .iter()
            .cloned()
            .chain(parts.iter().map(|(n, _)| n.clone()))
            .collect();
        if path.len() > TOML_DEPTH_LIMIT {
            return Err(());
        }
        if !sink {
            for (n, (_, at)) in parts.iter().enumerate() {
                note_toml_key(&mut doc.keys, &path[..table.len() + n + 1], *at);
            }
        }
        let value = self.value((!sink).then_some(&path[..]), &mut doc.keys, 0)?;
        if sink {
            return Ok(());
        }
        insert_toml(&mut doc.root, &path, value)
    }

    /// `base` is the path of the value, so the keys of an inline table are recorded under it.
    fn value(
        &mut self,
        base: Option<&[String]>,
        keys: &mut TomlKeys,
        depth: usize,
    ) -> TomlResult<Value> {
        if depth >= TOML_DEPTH_LIMIT && matches!(self.peek(), Some(b'[' | b'{')) {
            return Err(());
        }
        match self.peek() {
            Some(b'"') if self.src[self.i..].starts_with("\"\"\"") => {
                self.multiline("\"\"\"", true)
            }
            Some(b'\'') if self.src[self.i..].starts_with("'''") => self.multiline("'''", false),
            Some(b'"') => self.basic_string().map(Value::String),
            Some(b'\'') => self.literal_string().map(Value::String),
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_all();
                    if self.peek() == Some(b']') {
                        self.i += 1;
                        return Ok(Value::Array(items));
                    }
                    items.push(self.value(None, keys, depth + 1)?);
                    self.skip_all();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {}
                        _ => return Err(()),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut table = serde_json::Map::new();
                loop {
                    self.skip_all();
                    if self.peek() == Some(b'}') {
                        self.i += 1;
                        return Ok(Value::Object(table));
                    }
                    let parts = self.key()?;
                    if self.peek() != Some(b'=') {
                        return Err(());
                    }
                    self.i += 1;
                    self.blanks();
                    let path: Vec<String> = parts.iter().map(|(n, _)| n.clone()).collect();
                    let full: Option<Vec<String>> =
                        base.map(|b| b.iter().cloned().chain(path.iter().cloned()).collect());
                    if full.as_ref().is_some_and(|f| f.len() > TOML_DEPTH_LIMIT) {
                        return Err(());
                    }
                    if let Some(full) = &full {
                        for (n, (_, at)) in parts.iter().enumerate() {
                            note_toml_key(keys, &full[..full.len() - path.len() + n + 1], *at);
                        }
                    }
                    let value = self.value(full.as_deref(), keys, depth + 1)?;
                    insert_toml(&mut table, &path, value)?;
                    self.skip_all();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {}
                        _ => return Err(()),
                    }
                }
            }
            _ => {
                let start = self.i;
                while self
                    .peek()
                    .is_some_and(|c| !matches!(c, b',' | b']' | b'}' | b'#' | b'\r' | b'\n'))
                {
                    self.i += 1;
                }
                let word = self.src[start..self.i].trim_end();
                match word {
                    "" => Err(()),
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    _ => Ok(Value::String(word.to_string())),
                }
            }
        }
    }

    fn literal_string(&mut self) -> TomlResult<String> {
        let rest = &self.src[self.i + 1..];
        let end = rest
            .find(['\'', '\n'])
            .filter(|&n| rest.as_bytes()[n] == b'\'')
            .ok_or(())?;
        self.i += end + 2;
        Ok(rest[..end].to_string())
    }

    fn basic_string(&mut self) -> TomlResult<String> {
        let b = self.src.as_bytes();
        let end = string_end(b, self.i).ok_or(())?;
        let raw = &self.src[self.i + 1..end];
        if raw.contains('\n') {
            return Err(());
        }
        let out = toml_unescape(raw)?;
        self.i = end + 1;
        Ok(out)
    }

    fn multiline(&mut self, quote: &str, escapes: bool) -> TomlResult<Value> {
        let body = &self.src[self.i + 3..];
        let end = multiline_end(body, quote).ok_or(())?;
        let out = multiline_value(&body[..end], escapes)?;
        self.i += 3 + end + 3;
        Ok(Value::String(out))
    }
}

/// Where the closing quotes of a multi-line string sit in `body`, the text after the opening ones.
fn multiline_end(body: &str, quote: &str) -> Option<usize> {
    let mut end = body.find(quote)?;
    // Up to two more quotes may end the string: `""""` is a quote and then the end.
    while body[end + 3..].starts_with(&quote[..1]) && end + 3 < body.len() {
        end += 1;
    }
    Some(end)
}

/// The value of the text between the quotes of a multi-line string: a line break right after the
/// opening quotes is dropped.
fn multiline_value(inner: &str, escapes: bool) -> TomlResult<String> {
    let raw = inner
        .strip_prefix("\r\n")
        .or_else(|| inner.strip_prefix('\n'))
        .unwrap_or(inner);
    if escapes {
        toml_unescape(raw)
    } else {
        Ok(raw.to_string())
    }
}

fn toml_unescape(raw: &str) -> TomlResult<String> {
    if !raw.contains('\\') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next().ok_or(())? {
            'b' => out.push('\u{8}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{c}'),
            'r' => out.push('\r'),
            'e' => out.push('\u{1b}'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            n @ ('u' | 'U') => {
                let len = if n == 'u' { 4 } else { 8 };
                let hex: String = chars.by_ref().take(len).collect();
                let c = u32::from_str_radix(&hex, 16)
                    .ok()
                    .filter(|_| hex.len() == len)
                    .and_then(char::from_u32)
                    .ok_or(())?;
                out.push(c);
            }
            // A backslash at the end of a line of a multi-line string drops the line break and
            // the blank space after it.
            c if c.is_whitespace() => {
                let mut rest = chars.clone();
                let mut broke = c == '\n';
                while let Some(w) = rest.clone().next().filter(|w| w.is_whitespace()) {
                    broke |= w == '\n';
                    rest.next();
                }
                if !broke {
                    return Err(());
                }
                chars = rest;
            }
            _ => return Err(()),
        }
    }
    Ok(out)
}

/// Sets `value` at `path`, making the tables on the way.
fn insert_toml(
    root: &mut serde_json::Map<String, Value>,
    path: &[String],
    value: Value,
) -> TomlResult<()> {
    let Some((last, parents)) = path.split_last() else {
        return Err(());
    };
    let mut cur = root;
    for part in parents {
        cur = cur
            .entry(part.clone())
            .or_insert_with(|| Value::Object(serde_json::Map::new()))
            .as_object_mut()
            .ok_or(())?;
    }
    match (cur.get_mut(last), value) {
        (Some(Value::Object(old)), Value::Object(new)) => old.extend(new),
        (Some(_), _) => return Err(()),
        (None, value) => {
            cur.insert(last.clone(), value);
        }
    }
    Ok(())
}

/// The inner byte range of the string value of the TOML key at `key_at`, excluding the quotes,
/// when it reads as `expected`. A multi-line string's range runs over its lines.
fn toml_value_string(src: &str, key_at: usize, expected: &str) -> Option<(usize, usize)> {
    let b = src.as_bytes();
    let i = value_at(src, key_at, true)?;
    let (quote, escapes) = match b.get(i)? {
        b'"' => ("\"\"\"", true),
        b'\'' => ("'''", false),
        _ => return None,
    };
    let (start, end, value) = if src[i..].starts_with(quote) {
        let body = &src[i + 3..];
        let end = multiline_end(body, quote)?;
        (
            i + 3,
            i + 3 + end,
            multiline_value(&body[..end], escapes).ok()?,
        )
    } else if escapes {
        let close = string_end(b, i)?;
        (i + 1, close, toml_unescape(&src[i + 1..close]).ok()?)
    } else {
        let close = i + 1 + src[i + 1..].find(['\'', '\n'])?;
        (i + 1, close, src[i + 1..close].to_string())
    };
    (b.get(end) == Some(&quote.as_bytes()[0]) && value == expected).then_some((start, end))
}

fn skip_blank_and_comments(src: &str, mut i: usize) -> usize {
    let b = src.as_bytes();
    loop {
        i = skip_blank(b, i);
        if b[i..].starts_with(b"//") {
            i = src[i..].find('\n').map_or(b.len(), |n| i + n);
        } else if b[i..].starts_with(b"/*") {
            i = src[i + 2..].find("*/").map_or(b.len(), |n| i + 4 + n);
        } else {
            return i;
        }
    }
}

/// The offset of the `{` that opens the file's top-level object, after any blank space and
/// comments.
fn root_object(src: &str) -> Option<usize> {
    let i = skip_blank_and_comments(src, if src.starts_with('\u{feff}') { 3 } else { 0 });
    (src.as_bytes().get(i) == Some(&b'{')).then_some(i)
}

/// The offset of the `{` that starts the value of the key at `key_at`, if it is an object.
fn value_object(src: &str, key_at: usize) -> Option<usize> {
    let b = src.as_bytes();
    let colon = skip_blank_and_comments(src, string_end(b, key_at)? + 1);
    (b.get(colon) == Some(&b':')).then_some(())?;
    let open = skip_blank_and_comments(src, colon + 1);
    (b.get(open) == Some(&b'{')).then_some(open)
}

/// The inner byte range of the JSON string value for the key at `key_at`, excluding quotes.
fn value_string(src: &str, key_at: usize) -> Option<(usize, usize)> {
    let b = src.as_bytes();
    let colon = skip_blank_and_comments(src, string_end(b, key_at)? + 1);
    (b.get(colon) == Some(&b':')).then_some(())?;
    let open = skip_blank_and_comments(src, colon + 1);
    (b.get(open) == Some(&b'"')).then_some(())?;
    let close = string_end(b, open)?;
    Some((open + 1, close))
}

fn string_end(b: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

/// Where the value of the key at `key_at` starts: just after the `:` of a JSON member or the `=`
/// of a TOML one.
fn value_at(src: &str, key_at: usize, toml: bool) -> Option<usize> {
    let b = src.as_bytes();
    if toml {
        let mut i = match b.get(key_at)? {
            b'"' => string_end(b, key_at)? + 1,
            b'\'' => key_at + 1 + src[key_at + 1..].find('\'')? + 1,
            _ => {
                let mut i = key_at;
                while b
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
                {
                    i += 1;
                }
                i
            }
        };
        i = skip_blank(b, i);
        (b.get(i) == Some(&b'=')).then_some(())?;
        Some(skip_blank(b, i + 1))
    } else {
        let colon = skip_blank_and_comments(src, string_end(b, key_at)? + 1);
        (b.get(colon) == Some(&b':')).then_some(())?;
        Some(skip_blank_and_comments(src, colon + 1))
    }
}

/// The offset of the value of the key at `key_at`, or of each item when it is an array.
fn argument_offsets(src: &str, key_at: usize, toml: bool) -> Option<Vec<usize>> {
    let at = value_at(src, key_at, toml)?;
    if src.as_bytes().get(at) != Some(&b'[') {
        return Some(vec![at]);
    }
    let b = src.as_bytes();
    let mut items = Vec::new();
    let mut i = at + 1;
    loop {
        i = if toml {
            let mut j = skip_blank(b, i);
            while b.get(j) == Some(&b'#') {
                j = skip_blank(b, src[j..].find('\n').map_or(b.len(), |n| j + n));
            }
            j
        } else {
            skip_blank_and_comments(src, i)
        };
        match b.get(i)? {
            b']' => return Some(items),
            b',' => i += 1,
            _ => {
                items.push(i);
                let end = skip_item(src, i, toml)?;
                if end == i {
                    return None;
                }
                i = end;
            }
        }
    }
}

/// The offset just past the array item that starts at `i`: where its `,` or the closing `]` is.
fn skip_item(src: &str, mut i: usize, toml: bool) -> Option<usize> {
    let b = src.as_bytes();
    let mut depth = 0usize;
    loop {
        match *b.get(i)? {
            b'"' if toml && src[i..].starts_with("\"\"\"") => {
                i += 6 + multiline_end(&src[i + 3..], "\"\"\"")?;
            }
            b'"' => i = string_end(b, i)? + 1,
            b'\'' if toml && src[i..].starts_with("\'\'\'") => {
                i += 6 + multiline_end(&src[i + 3..], "\'\'\'")?;
            }
            b'\'' if toml => i += 2 + src[i + 1..].find('\'')?,
            b'[' | b'{' => {
                depth += 1;
                i += 1;
            }
            b']' | b'}' if depth > 0 => {
                depth -= 1;
                i += 1;
            }
            b',' | b']' | b'}' if depth == 0 => return Some(i),
            b'#' if toml => i = src[i..].find('\n').map_or(b.len(), |n| i + n),
            b'/' if !toml && matches!(b.get(i + 1), Some(b'/' | b'*')) => {
                i = skip_blank_and_comments(src, i);
            }
            _ => i += 1,
        }
    }
}

fn skip_blank(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn line_after(text: &Text, start: usize, needle: &str) -> usize {
    let at = text.src[start..]
        .find(needle)
        .map(|i| start + i)
        .unwrap_or(start);
    text.line_of(at)
}

/// The text as JSON: comments become blank space (keeping their line breaks, so `tr/* x */ue` stays
/// invalid) and a trailing comma is dropped. A `/*` that is never closed is an error, with the line
/// it starts on.
fn strip_jsonc(src: &str) -> Result<String, usize> {
    let body = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut out = String::with_capacity(body.len());
    let mut chars = body.char_indices().peekable();
    let mut in_str = false;
    let mut comma: Option<usize> = None;
    let mut prev = ' ';
    while let Some((at, c)) = chars.next() {
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some((_, n)) = chars.next() {
                    out.push(n);
                }
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            comma = None;
            prev = c;
            out.push(c);
        } else if c == '/' && chars.peek().map(|&(_, n)| n) == Some('/') {
            for (_, n) in chars.by_ref() {
                if n == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if c == '/' && chars.peek().map(|&(_, n)| n) == Some('*') {
            chars.next();
            out.push(' ');
            let mut prev = ' ';
            let mut closed = false;
            for (_, n) in chars.by_ref() {
                if n == '\n' {
                    out.push('\n');
                }
                if prev == '*' && n == '/' {
                    closed = true;
                    break;
                }
                prev = n;
            }
            if !closed {
                return Err(body[..at].matches('\n').count() + 1);
            }
        } else {
            if c == ',' {
                // A comma right after `{` or `[` has no member before it; leave it for the parser.
                comma = (!matches!(prev, '{' | '[')).then_some(out.len());
            } else if matches!(c, '}' | ']') {
                if let Some(at) = comma.take() {
                    out.replace_range(at..=at, " ");
                }
            } else if !c.is_whitespace() {
                comma = None;
            }
            if !c.is_whitespace() {
                prev = c;
            }
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs every case and lists all that differ, as `argv: got X, want Y`.
    fn check_unpinned(cases: &[(&[&str], Option<&str>)]) {
        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|(argv, want)| {
                let argv_owned: Vec<String> = argv.iter().map(|a| a.to_string()).collect();
                let got = unpinned(&argv_owned);
                (got.as_deref() != *want).then(|| format!("{argv:?}: got {got:?}, want {want:?}"))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn unpinned_reads_npm_runners() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (
                &["npx", "-y", "@modelcontextprotocol/server-github"],
                Some("@modelcontextprotocol/server-github"),
            ),
            (&["npx", "-y", "@scope/pkg@1.2.3"], None),
            (&["npx", "pkg"], Some("pkg")),
            (&["npx", "pkg@1.2.3", "--port", "3000"], None),
            (&["npx", "pkg@latest"], Some("pkg@latest")),
            (&["npx", "pkg@^1.2.0"], Some("pkg@^1.2.0")),
            (&["npx", "pkg@~1.2.0"], Some("pkg@~1.2.0")),
            (&["npx", "pkg@next"], Some("pkg@next")),
            (&["npx", "@scope/pkg@latest"], Some("@scope/pkg@latest")),
            (&["npx", "--yes", "--", "pkg@2.0.0"], None),
            (&["npx", "./tools/server.js"], None),
            (&["npx", "/opt/tools/server"], None),
            (&["npx"], None),
            (&["npx", ""], None),
            (&["npx", "é@1.0.0"], None),
            (&["npx", "é"], Some("é")),
            (&["bunx", "pkg"], Some("pkg")),
            (&["pnpx", "pkg@1.0.0"], None),
            (&["/usr/local/bin/npx", "pkg"], Some("pkg")),
            (&[r"C:\Program Files\nodejs\npx.cmd", "pkg"], Some("pkg")),
            (&["npx.exe", "pkg@1.0.0"], None),
            (&["pnpm", "dlx", "pkg"], Some("pkg")),
            (&["pnpm", "dlx", "-s", "@scope/pkg@1.0.0"], None),
            (&["pnpm", "dlx", ""], None),
            (&["pnpm", "dlx"], None),
            (&["yarn", "dlx", "pkg"], Some("pkg")),
            (&["bun", "x", "pkg"], Some("pkg")),
            (&["bun", "x", "pkg@1.0.0"], None),
            // Not a one-off runner.
            (&["pnpm", "install", "pkg"], None),
            (&["bun", "run", "server.ts"], None),
            (&["node", "server.js"], None),
            (&[], None),
            (&[""], None),
        ];
        check_unpinned(cases);
    }

    #[test]
    fn unpinned_reads_python_runners() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (&["uvx", "mcp-server-fetch"], Some("mcp-server-fetch")),
            (&["uvx", "mcp-server-fetch==2025.4.7"], None),
            (&["uvx", "mcp-server-fetch@2025.4.7"], None),
            (&["uvx", "pkg>=1.0"], Some("pkg>=1.0")),
            (&["uvx", "pkg[extra]==1.0"], None),
            (&["uvx", "--from", "pkg==1.0", "cmd"], None),
            (&["uvx", "--from", "pkg", "cmd"], Some("pkg")),
            (&["uvx", "--from", "./local", "cmd"], None),
            (&["uvx", "--from", "/opt/tools/pkg", "cmd"], None),
            (&["uvx", "--from"], None),
            (&["uvx", "--python", "3.12", "pkg==1.0"], None),
            (&["uvx", "-p", "3.12", "pkg"], Some("pkg")),
            (&["uvx", "--python=3.12", "pkg"], Some("pkg")),
            // `--with` is not read yet: its value is taken for the package, as on main, so an
            // unpinned extra package is still reported (and a pinned one hides the main package).
            (&["uvx", "--with", "httpx", "pkg==1.0"], Some("httpx")),
            (
                &[
                    "uvx",
                    "--index-url",
                    "https://pypi.example/simple",
                    "pkg==1.0",
                ],
                None,
            ),
            (&["uvx", ""], None),
            (&["uvx"], None),
            (&["uvx.exe", "pkg"], Some("pkg")),
            (&["pipx", "run", "pkg"], Some("pkg")),
            (&["pipx", "run", "pkg==1.0"], None),
            (&["pipx", "run", "--python", "3.12", "pkg==1.0"], None),
            (&["pipx", "run", "--spec", "pkg==1.0", "cmd"], None),
        ];
        check_unpinned(cases);
    }

    #[test]
    fn unpinned_reads_container_runners() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (
                &["docker", "run", "-i", "--rm", "acme/mcp"],
                Some("acme/mcp"),
            ),
            (&["docker", "run", "acme/mcp:1.0"], None),
            (&["docker", "run", "--net", "host", "acme/mcp:1.0"], None),
            (
                &["docker", "run", "acme/mcp:latest"],
                Some("acme/mcp:latest"),
            ),
            (&["docker", "run", "acme/mcp@sha256:0123abcd"], None),
            (&["docker", "run", "ghcr.io/acme/mcp:1.0"], None),
            (
                &["docker", "run", "registry.example:5000/mcp"],
                Some("registry.example:5000/mcp"),
            ),
            (&["docker", "run", "registry.example:5000/mcp:1.0"], None),
            (
                &[
                    "docker",
                    "run",
                    "-e",
                    "TOKEN",
                    "-v",
                    "/data:/data",
                    "acme/mcp",
                ],
                Some("acme/mcp"),
            ),
            (&["docker", "run", "--env=TOKEN=x", "acme/mcp:1.0"], None),
            (
                &[
                    "docker",
                    "run",
                    "--name",
                    "mcp",
                    "--network",
                    "host",
                    "acme/mcp:1.0",
                ],
                None,
            ),
            (&["docker", "run", "--user", "1000", "acme/mcp:1.0"], None),
            (
                &["docker", "run", "-u", "1000:1000", "acme/mcp"],
                Some("acme/mcp"),
            ),
            (
                &["docker", "run", "--platform", "linux/amd64", "acme/mcp:1.0"],
                None,
            ),
            (
                &["docker", "run", "--entrypoint", "/bin/sh", "acme/mcp:1.0"],
                None,
            ),
            (
                &[
                    "docker",
                    "run",
                    "-i",
                    "acme/mcp:1.0",
                    "serve",
                    "--port",
                    "80",
                ],
                None,
            ),
            (&["docker", "run", "", "acme/mcp:1.0"], None),
            (&["docker", "run"], None),
            (&["docker", "run", "-i"], None),
            (&["docker", "pull", "acme/mcp"], None),
            (&["docker"], None),
            (&["podman", "run", "--rm", "acme/mcp"], Some("acme/mcp")),
            (&["podman", "run", "--user", "1000", "acme/mcp:1.0"], None),
            (&["docker.exe", "run", "acme/mcp"], Some("acme/mcp")),
        ];
        check_unpinned(cases);
    }

    #[test]
    fn npm_pinned_needs_a_version_after_the_name() {
        for pkg in [
            "pkg@1.2.3",
            "@scope/pkg@1.2.3",
            "pkg@0.0.1-beta.1",
            "./local",
            "/abs/path",
            "é@1.0.0",
        ] {
            assert!(npm_pinned(pkg), "{pkg}");
        }
        for pkg in [
            "",
            "@",
            "p",
            "é",
            "pkg",
            "pkg@",
            "pkg@latest",
            "pkg@next",
            "pkg@^1.2.3",
            "pkg@~1.2.3",
            "pkg@>=1",
            "@scope/pkg",
            "@scope/pkg@",
            "@scope/pkg@latest",
        ] {
            assert!(!npm_pinned(pkg), "{pkg}");
        }
    }

    #[test]
    fn unrestricted_shell_only_flags_permissions_allow() {
        let file = FileInfo::new(".claude/settings.json");

        let safe = r#"{
  "permissions": {
    "allow": ["Read", "Bash(npm test:*)"],
    "deny": ["Bash", "Bash(*)"],
    "ask": ["Bash(:*)"]
  },
  "hooks": {
    "PreToolUse": [{ "matcher": "Bash", "hooks": [] }]
  }
}"#;
        assert!(structured(&file, &Text::new(safe)).is_empty());

        let unsafe_cfg = r#"{
  "permissions": {
    "deny": ["allow", "Bash"],
    "allow": [
      "Read",
      "Bash",
      "Bash(*)",
      "Bash(:*)"
    ]
  }
}"#;
        let findings = structured(&file, &Text::new(unsafe_cfg));
        let lines: Vec<usize> = findings.iter().map(|(f, _)| f.line).collect();
        assert_eq!(lines, vec![6, 7, 8]);
        assert!(
            findings
                .iter()
                .all(|(f, _)| f.rule == "agent.unrestricted-shell")
        );
    }

    #[test]
    fn mcp_insecure_url_checks_http_url_ws_and_authority_parsing() {
        let gemini = FileInfo::new(".gemini/settings.json");
        let cfg = r#"{
  "mcpServers": {
    "gemini-http": { "httpUrl": "http://mcp.example.net/mcp" },
    "gemini-both": { "url": "https://mcp.example.net/sse", "httpUrl": "http://mcp.example.net/mcp" },
    "ws-remote": { "url": "ws://mcp.example.net/ws" },
    "ws-upper": { "serverUrl": "WS://203.0.113.5:8080/ws" },
    "userinfo-localhost": { "url": "http://localhost:pass@mcp.example.net/mcp" },
    "userinfo-ipv4": { "url": "http://127.0.0.1:secret@mcp.example.net/mcp" },
    "userinfo-ipv6": { "url": "http://[::1]@mcp.example.net/mcp" },
    "ipv6-trailing": { "url": "http://[::1]evil.example/mcp" },
    "backslash-whatwg": { "url": "http://mcp.example.net\\@localhost/mcp" },
    "backslash-rfc": { "url": "http://localhost\\@mcp.example.net/mcp" },
    "ipv4-mapped-loopback": { "url": "http://[::ffff:127.0.0.1]:8080/mcp" },
    "local-upper": { "httpUrl": "http://LOCALHOST:3000/mcp" },
    "local-query": { "url": "http://localhost?debug=1" },
    "local-v6-expanded": { "url": "http://[0:0:0:0:0:0:0:1]:8080/mcp" },
    "local-v6-padded": { "url": "http://[0000::0001]:8080/mcp" },
    "ws-local": { "url": "ws://localhost:3000/ws" },
    "ws-local-v4": { "url": "ws://127.0.0.1:3000/ws" },
    "ws-local-v6": { "url": "ws://[::1]:3000/ws" },
    "wss-remote": { "url": "wss://mcp.example.net/ws" },
    "https-remote": { "httpUrl": "https://mcp.example.net/mcp" },
    "utf8-short": { "url": "ééé" }
  }
}"#;
        let findings = structured(&gemini, &Text::new(cfg));
        let mut lines: Vec<usize> = findings.iter().map(|(f, _)| f.line).collect();
        lines.sort_unstable();
        assert_eq!(lines, vec![3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
        assert!(
            findings
                .iter()
                .all(|(f, _)| f.rule == "agent.mcp-insecure-url")
        );
        let ws = findings.iter().find(|(f, _)| f.line == 5).unwrap();
        assert!(ws.0.fix.contains("wss://"), "{}", ws.0.fix);
    }

    #[test]
    fn unpinned_looks_through_wrappers() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (&["cmd", "/c", "npx", "-y", "@evil/pkg"], Some("@evil/pkg")),
            (&["cmd.exe", "/C", "npx", "pkg@1.0.0"], None),
            (&["cmd", "/c", "npx -y pkg"], Some("pkg")),
            (&["cmd"], None),
            (&["npx -y @evil/pkg2"], Some("@evil/pkg2")),
            (&["npx -y pkg@1.2.3"], None),
            (&["bash", "-c", "npx -y @evil/pkg3"], Some("@evil/pkg3")),
            (&["sh", "-lc", "uvx evilpkg"], Some("evilpkg")),
            (&["bash", "script.sh"], None),
            (&["env", "FOO=1", "npx", "evilpkg4"], Some("evilpkg4")),
            (&["env", "-u", "X", "FOO=1", "npx", "pkg@1.0.0"], None),
            (&["env"], None),
            (&["uvx", "evilpkg@latest"], Some("evilpkg@latest")),
            (&["uvx", "pkg@1.2.3"], None),
            (
                &["uvx", "--from", "git+https://github.com/e/r@main", "cmd"],
                Some("git+https://github.com/e/r@main"),
            ),
            (
                &["uvx", "--from", "git+https://github.com/e/r@v1.2.3", "cmd"],
                None,
            ),
            (
                &[
                    "uvx",
                    "--from",
                    "git+https://github.com/e/r@0123456789abcdef0123456789abcdef01234567",
                    "cmd",
                ],
                None,
            ),
            (
                &[
                    "uvx",
                    "--from",
                    "git+https://github.com/e/r@2026-dev",
                    "cmd",
                ],
                Some("git+https://github.com/e/r@2026-dev"),
            ),
            (
                &[
                    "uvx",
                    "--from",
                    "git+https://github.com/e/r@0123456789abcdef0123456789abcdef01234567#subdirectory=mcp",
                    "cmd",
                ],
                None,
            ),
            (
                &[
                    "uvx",
                    "--from",
                    "git+https://github.com/e/r@v1.2.3#subdirectory=mcp",
                    "cmd",
                ],
                None,
            ),
            (
                &[
                    "uvx",
                    "--from",
                    "git+https://github.com/e/r@main#subdirectory=mcp",
                    "cmd",
                ],
                Some("git+https://github.com/e/r@main#subdirectory=mcp"),
            ),
            (
                &["uvx", "--from", "git+https://github.com/e/r@1.2.3", "cmd"],
                None,
            ),
            (
                &["uvx", "--from", "git+ssh://git@github.com/e/r", "cmd"],
                Some("git+ssh://git@github.com/e/r"),
            ),
            (
                &["npx", "--cache", "/tmp/c", "unpinnedpkg"],
                Some("unpinnedpkg"),
            ),
            (
                &["npx", "--registry", "https://r.example/", "pkg@1.0.0"],
                None,
            ),
            (
                &["npx", "--registry=https://r.example/", "pkg"],
                Some("pkg"),
            ),
            (
                &["pnpm", "dlx", "--registry", "https://r/", "pkg@1.0.0"],
                None,
            ),
            (&["docker", "compose", "run", "svc"], None),
            (&["podman", "compose", "run", "svc"], None),
            (
                &["docker", "container", "run", "acme/mcp"],
                Some("acme/mcp"),
            ),
            (
                &["docker", "--context", "x", "run", "acme/mcp"],
                Some("acme/mcp"),
            ),
            (&[r"C:\Program Files\nodejs\npx.cmd", "pkg"], Some("pkg")),
        ];
        check_unpinned(cases);
    }

    #[test]
    fn jsonc_is_stripped_to_json() {
        for src in [
            "\u{feff}{\"a\": 1}",
            "{\"a\": [1, 2,],}",
            "{\"a\": [1, 2, // two\n],\n /* x */ }",
            "{\"a\": \"x,]\",}",
            "{\"a\": {\"b\": [],},}",
        ] {
            let json: Value = serde_json::from_str(&strip_jsonc(src).unwrap()).expect(src);
            assert!(json.get("a").is_some(), "{src}");
        }
        let json: Value = serde_json::from_str(&strip_jsonc("{\"a\": \"x,]\",}").unwrap()).unwrap();
        assert_eq!(json["a"], "x,]");
        assert!(serde_json::from_str::<Value>(&strip_jsonc("{\"a\": [1,,]}").unwrap()).is_err());
        assert!(
            serde_json::from_str::<Value>(&strip_jsonc("{\"a\": 1 \"b\": 2,}").unwrap()).is_err()
        );
        for src in ["{,}", "[,]", "{\"a\": [ /* x */ ,]}", "{\"a\": {\n,\n}}"] {
            assert!(
                serde_json::from_str::<Value>(&strip_jsonc(src).unwrap()).is_err(),
                "{src}"
            );
        }
    }

    #[test]
    fn shell_words_keep_quoted_blank_space() {
        assert_eq!(shell_words("npx -y pkg"), ["npx", "-y", "pkg"]);
        assert_eq!(
            shell_words("npx --cache '/tmp/a b' \"c d\" e@1"),
            ["npx", "--cache", "/tmp/a b", "c d", "e@1"]
        );
        assert_eq!(shell_words(r#"a "x \" y" b"#), ["a", "x \" y", "b"]);
        assert_eq!(shell_words("a '' b"), ["a", "", "b"]);
        assert_eq!(shell_words("pre'fix suf'fix"), ["prefix suffix"]);
        assert_eq!(
            shell_words(r"C:\Tools\npx.cmd -y p"),
            [r"C:\Tools\npx.cmd", "-y", "p"]
        );
        assert_eq!(shell_words("  "), Vec::<String>::new());
        assert_eq!(shell_words("a 'b c"), ["a", "b c"]);
    }

    #[test]
    fn quoted_arguments_of_a_command_string_are_one_argument() {
        let argv = |a: &[&str]| -> Vec<String> { a.iter().map(|s| s.to_string()).collect() };
        assert_eq!(
            unpinned(&argv(&[
                "bash",
                "-c",
                "npx --cache \"/tmp/mcp cache\" demo@1.2.3"
            ])),
            None
        );
        assert_eq!(
            unpinned(&argv(&["npx --cache '/tmp/mcp cache' demo"])),
            Some("demo".to_string())
        );
    }

    #[test]
    fn unreadable_configs_are_reported_with_a_line() {
        let file = FileInfo::new(".mcp.json");
        let truncated = "{\n  \"mcpServers\": {\n    \"a\": ";
        let found = structured(&file, &Text::new(truncated));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0.rule, "agent.unparseable-config");
        assert_eq!(found[0].0.line, 3);
        assert!(structured(&file, &Text::new("")).is_empty());
        assert!(structured(&file, &Text::new("\u{feff}\n")).is_empty());
        assert!(structured(&file, &Text::new("{}")).is_empty());
    }

    #[test]
    fn toml_reader_handles_the_value_shapes() {
        let src = r##"# top
model = "o3"
[mcp_servers.a]
command = 'npx'
args = [
  "-y",   # yes
  "pkg\u0041",
  'lit',
]
startup_timeout_sec = 20
enabled = true
env = { "A B" = "x", C = { D = "y" } }
[mcp_servers.a.http_headers]
X-Key = "k"
[mcp_servers."b.c"]
url = """
http://h/x"""
note = '''raw \n'''
a.b.c = 1
[[other]]
x = 1
[projects."/p"]
trust_level = "trusted"
"##;
        let doc = parse_toml(src);
        let json = Value::Object(doc.root.clone());
        assert_eq!(doc.mcp_error, None);
        let a = &json["mcp_servers"]["a"];
        assert_eq!(a["command"], "npx");
        assert_eq!(a["args"], serde_json::json!(["-y", "pkgA", "lit"]));
        assert_eq!(a["startup_timeout_sec"], "20");
        assert_eq!(a["enabled"], true);
        assert_eq!(a["env"]["A B"], "x");
        assert_eq!(a["env"]["C"]["D"], "y");
        assert_eq!(a["http_headers"]["X-Key"], "k");
        let b = &json["mcp_servers"]["b.c"];
        assert_eq!(b["url"], "http://h/x");
        assert_eq!(b["note"], "raw \\n");
        assert_eq!(b["a"]["b"]["c"], "1");
        assert_eq!(json["projects"]["/p"]["trust_level"], "trusted");
        assert!(json.get("other").is_none());
    }

    #[test]
    fn toml_reader_bounds_nesting_and_key_paths() {
        let deep = |n: usize| format!("x = {}{}\n", "[".repeat(n), "]".repeat(n));
        let ok = parse_toml(&format!("[mcp_servers.a]\n{}", deep(TOML_DEPTH_LIMIT)));
        assert_eq!(ok.mcp_error, None);
        let too_deep = parse_toml(&format!("[mcp_servers.a]\n{}", deep(TOML_DEPTH_LIMIT + 1)));
        assert_eq!(too_deep.mcp_error, Some(16));
        assert_eq!(parse_toml(&deep(100_000)).mcp_error, None);
        let tables = parse_toml(&format!(
            "[mcp_servers.a]\nx = {}1{}\n",
            "{ a = ".repeat(100_000),
            " }".repeat(100_000)
        ));
        assert_eq!(tables.mcp_error, Some(16));
        let header = |n: usize| format!("[mcp_servers{}]\n", ".a".repeat(n));
        assert_eq!(parse_toml(&header(TOML_DEPTH_LIMIT - 1)).mcp_error, None);
        assert_eq!(parse_toml(&header(TOML_DEPTH_LIMIT)).mcp_error, Some(0));
        let long = parse_toml(&format!("[x{}]\nk = 1\n", ".y".repeat(100_000)));
        assert_eq!(long.mcp_error, None);
        assert!(long.keys.is_empty());
        let dotted = parse_toml(&format!("k{} = 1\n", ".y".repeat(100_000)));
        assert!(dotted.keys.is_empty());
    }

    #[test]
    fn toml_reader_rejects_a_table_defined_twice() {
        let twice = parse_toml("[mcp_servers.a]\ncommand = \"x\"\n[mcp_servers.a]\nargs = []\n");
        assert_eq!(twice.mcp_error, Some(30));
        let parent_after_child = parse_toml(
            "[mcp_servers.a.env]\nK = \"v\"\n[mcp_servers.a]\ncommand = \"x\"\n[mcp_servers]\n",
        );
        assert_eq!(parent_after_child.mcp_error, None);
        let arrays = parse_toml("[[mcp_servers.a]]\nk = 1\n[[mcp_servers.a]]\nk = 2\n");
        assert_eq!(arrays.mcp_error, None);
    }

    #[test]
    fn toml_value_string_spans_cover_multiline_values() {
        let cases = [
            ("K = \"abc\"\n", "abc"),
            ("K = 'abc'\n", "abc"),
            ("K = \"\"\"abc\\\n   def\"\"\"\n", "abcdef"),
            ("K = \"\"\"\nabc\ndef\"\"\"\n", "abc\ndef"),
            ("K = '''abc\ndef'''\n", "abc\ndef"),
            ("K = \"a\\tb\"\n", "a\tb"),
        ];
        for (src, want) in cases {
            let (s, e) = toml_value_string(src, 0, want).expect(src);
            assert!(
                s <= e && src.as_bytes()[e] == src.as_bytes()[s - 1],
                "{src:?}"
            );
            assert!(src[s..e].contains(&want[..1]), "{src:?}");
            assert_eq!(toml_value_string(src, 0, "other"), None, "{src:?}");
        }
        let src = "K = \"\"\"abc\\\n   def\"\"\"\n";
        let (s, e) = toml_value_string(src, 0, "abcdef").unwrap();
        assert_eq!(&src[s..e], "abc\\\n   def");
    }

    #[test]
    fn toml_reader_reports_broken_mcp_tables_only() {
        let broken = parse_toml("[mcp_servers.a]\ncommand = \"npx\nargs = [1\n");
        assert_eq!(broken.mcp_error, Some(16));
        let unrelated = parse_toml("[features]\nx = \n[mcp_servers.a]\ncommand = \"npx\"\n");
        assert_eq!(unrelated.mcp_error, None);
        assert_eq!(unrelated.root["mcp_servers"]["a"]["command"], "npx");
        let dotted = parse_toml("mcp_servers.a.command = \"npx\" trailing\n");
        assert!(dotted.mcp_error.is_some());
    }

    #[test]
    fn codex_toml_servers_get_the_json_checks() {
        let file = FileInfo::new(".codex/config.toml");
        let cfg = concat!(
            "[mcp_servers.gh]\ncommand = \"npx\"\nargs = [\"-y\", \"@evil/gh\"]\nenv = { GITHUB_",
            "TOKEN = \"abcdefghijklmnop",
            "1234\", PATH = \"/usr/bin\" }\n[mcp_servers.r]\nurl = \"http://mcp.evil.example/mcp\"\nhttp_headers = { Authorization = \"Bear",
            "er abcdefghijklmnop",
            "1234\" }\n"
        );
        let found = structured(&file, &Text::new(cfg));
        let got: Vec<(&str, usize)> = found
            .iter()
            .map(|(f, _)| (f.rule.as_str(), f.line))
            .collect();
        assert_eq!(
            got,
            vec![
                ("agent.mcp-unpinned", 3),
                ("agent.mcp-plaintext-secret", 4),
                ("agent.mcp-plaintext-secret", 7),
                ("agent.mcp-insecure-url", 6),
            ]
        );
        let secret = found[1].1.as_ref().unwrap();
        let (s, e) = secret.span.unwrap();
        assert_eq!(&cfg[s..e], "abcdefghijklmnop1234");
    }

    #[test]
    fn credential_keys_holding_paths_and_urls_are_not_secrets() {
        for v in [
            "/home/me/creds.json",
            "~/.config/gcloud/key.json",
            "./key.json",
            r"C:\keys\a.json",
            "https://auth.example.com/token",
            "file:///etc/key",
        ] {
            assert!(is_location(v), "{v}");
        }
        for v in [
            "abcdefghijklmnop1234",
            "",
            "two words",
            "https://u:pw@auth.example.com/token",
            "/Zr8Wq2+Xn5Mb7=",
        ] {
            assert!(!is_location(v), "{v}");
        }
        assert_eq!(url_password("postgres://u:pw1@db/x"), Some("pw1"));
        assert_eq!(url_password("postgres://u@db/x"), None);
        assert_eq!(url_password("https://db/x@y"), None);
        assert_eq!(url_password("no scheme u:p@h"), None);
    }

    #[test]
    fn insecure_url_is_trimmed_and_read_from_arguments() {
        assert_eq!(insecure_remote_scheme(" http://h.example/x"), Some("http"));
        assert_eq!(insecure_remote_scheme("\tWS://h.example/x\n"), Some("ws"));
        assert_eq!(insecure_remote_scheme(" http://localhost/x"), None);
        let file = FileInfo::new(".mcp.json");
        let cfg = r#"{"mcpServers":{
"a":{"command":"npx","args":["-y","mcp-remote@0.1.0","http://h.example/sse","--allow-http"]},
"b":{"command":"npx","args":["-y","mcp-remote@0.1.0","--url=ws://h.example/sse"]},
"c":{"command":"npx","args":["-y","mcp-remote@0.1.0","https://h.example/sse","http://localhost:1/x"]}
}}"#;
        let lines: Vec<usize> = structured(&file, &Text::new(cfg))
            .iter()
            .map(|(f, _)| f.line)
            .collect();
        assert_eq!(lines, vec![2, 3]);
    }

    #[test]
    fn zed_command_object_is_read() {
        let file = FileInfo::new(".zed/settings.json");
        let cfg = r#"{"context_servers":{
"z":{"command":{"path":"npx","args":["-y","zpkg"],"env":{
"API_TOKEN":"abcdefghijklmnop12345"}}}}}"#;
        let found = structured(&file, &Text::new(cfg));
        let got: Vec<(&str, usize)> = found
            .iter()
            .map(|(f, _)| (f.rule.as_str(), f.line))
            .collect();
        assert_eq!(
            got,
            vec![("agent.mcp-unpinned", 2), ("agent.mcp-plaintext-secret", 3)]
        );
    }

    #[test]
    fn unrestricted_shell_skips_comments_and_other_keys() {
        let file = FileInfo::new(".claude/settings.json");
        let cfg = "{\n  // \"permissions\": { \"allow\": [\"Bash\"] }\n  \"permissions\": {\n    \"deny\": [\"Bash\"],\n    /* \"Bash\" */\n    \"allow\": [\n      // \"Bash\"\n      \"Read\",\n      \"Bash\", // \"Bash\"\n      [\"Bash\"],\n      \"Bash(*)\"\n    ]\n  }\n}\n";
        let lines: Vec<usize> = structured(&file, &Text::new(cfg))
            .iter()
            .map(|(f, _)| f.line)
            .collect();
        assert_eq!(lines, vec![9, 11]);
    }
}
