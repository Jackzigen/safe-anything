use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::{FileInfo, Rule, Text};
use crate::Finding;
use crate::{Family, Severity};

fn dockerfile(f: &FileInfo) -> bool {
    f.name == "dockerfile"
        || f.name.starts_with("dockerfile.")
        || f.name.ends_with(".dockerfile")
        || f.name == "containerfile"
        || f.name.starts_with("containerfile.")
        || (f.ext.is_empty()
            && [
                "dockerfile-",
                "dockerfile_",
                "containerfile-",
                "containerfile_",
            ]
            .iter()
            .any(|p| f.name.starts_with(p)))
}
fn shell(f: &FileInfo) -> bool {
    f.ext_in(&["sh", "bash", "zsh", "ps1"])
        || f.name == "makefile"
        || f.name == "justfile"
        || dockerfile(f)
}
fn workflow(f: &FileInfo) -> bool {
    f.under(".github/workflows/") && f.ext_in(&["yml", "yaml"])
}
fn workflow_or_action(f: &FileInfo) -> bool {
    workflow(f) || f.name == "action.yml" || f.name == "action.yaml"
}

/// Whether an action runs the input with this name (`command`, `install-cmd`, `inlineScript`).
fn command_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    matches!(key.as_str(), "run" | "prepare")
        || key.ends_with("script")
        || key.contains("command")
        || key.contains("cmd")
}

/// Whether a value written below this key is a script. `afterBuild: |` is one, but on one line
/// such a name mostly holds data (`push-before-sha`). Others (`tags`, `body`) are data.
fn script_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    command_key(key) || lower.contains("before") || lower.contains("after")
}

/// A variable is how a script gets outside text safely, and an output is only a value, so nothing
/// directly under these keys is a script, whatever its name.
const DATA_PARENTS: [&str; 2] = ["env", "outputs"];

/// Whether a value on the same line as its key, or in a `{ ... }` mapping, is a script.
fn one_line_script(parent: &str, key: &str) -> bool {
    !DATA_PARENTS.contains(&parent) && matches!(key, "run" | "script")
        || parent == "with" && command_key(key)
}

/// What a workflow line holds.
#[derive(Clone, Copy, PartialEq)]
enum Held {
    Data,
    Script,
    /// Script text in a `|` or `>` block, where a `#` is not a YAML comment.
    ScriptBlock,
    /// Part of a quoted value, a `{ ... }` or a `[ ... ]`. The scripts in those are in
    /// `Layout::quoted_scripts`.
    Quoted,
}

/// A value that can go on over the next lines.
struct OpenValue {
    /// Its lines are indented more than this.
    outer: usize,
    held: Held,
    block: bool,
    /// How far a block's own lines are indented, once known.
    inner: Option<usize>,
}

/// A quoted script, as a range in the file.
struct QuotedScript {
    start: usize,
    end: usize,
    quote: u8,
}

/// An open `{` or `[`.
struct FlowLevel<'a> {
    mapping: bool,
    /// The key that owns the value being read, and the key above that one.
    key: &'a str,
    parent: &'a str,
}

/// Where the key or value at `at` ends: at its closing quote, or at what can't be in a plain one.
fn scalar_end(bytes: &[u8], at: usize) -> usize {
    let first = bytes[at];
    let mut end = at + 1;
    while let Some(&byte) = bytes.get(end) {
        let next = bytes.get(end + 1).copied().unwrap_or(b'\n');
        match first {
            b'"' if byte == b'\\' => end += 1,
            b'\'' if byte == b'\'' && next == b'\'' => end += 1,
            b'"' | b'\'' if byte == first => break,
            b'"' | b'\'' => {}
            _ if b",[]{}".contains(&byte)
                || byte == b':' && (next.is_ascii_whitespace() || b",[]{}".contains(&next))
                || byte == b'#' && bytes[end - 1].is_ascii_whitespace() =>
            {
                break;
            }
            _ => {}
        }
        end += 1;
    }
    end.min(bytes.len())
}

/// Reads the `{ ... }` or `[ ... ]` at `start`, which can go on over many lines, and returns where it
/// ends. `key` owns it, and `parent` is the key above. Only a quoted value in it can hold the braces
/// of a `${{ }}`.
fn read_flow<'a>(
    src: &'a str,
    start: usize,
    parent: &'a str,
    key: &'a str,
    scripts: &mut Vec<QuotedScript>,
    quoted_values: &mut Vec<(usize, usize)>,
) -> usize {
    let bytes = src.as_bytes();
    let mut levels: Vec<FlowLevel> = Vec::new();
    // The last text read, which a `:` makes a key.
    let mut scalar = "";
    let mut at = start;
    while let Some(&byte) = bytes.get(at) {
        let (owner, above) = levels.last().map_or((key, parent), |l| (l.key, l.parent));
        match byte {
            b'{' | b'[' => {
                let mapping = byte == b'{';
                levels.push(FlowLevel {
                    mapping,
                    key: if mapping { "" } else { owner },
                    parent: if mapping { owner } else { above },
                });
                at += 1;
            }
            b'}' | b']' => {
                levels.pop();
                at += 1;
                if levels.is_empty() {
                    return at;
                }
            }
            b',' | b':' => {
                if let Some(level) = levels.pop() {
                    let (owner, above) = levels.last().map_or((key, parent), |l| (l.key, l.parent));
                    // A list can hold a `key: value` without braces, up to the next comma.
                    let (key, parent) = match byte {
                        b':' => (scalar, owner),
                        _ if level.mapping => ("", owner),
                        _ => (owner, above),
                    };
                    levels.push(FlowLevel {
                        key,
                        parent,
                        ..level
                    });
                }
                at += 1;
            }
            b'#' if bytes[at - 1].is_ascii_whitespace() => {
                at += src[at..].find('\n').unwrap_or(src.len() - at);
            }
            b'&' | b'!' => {
                at += src[at..]
                    .find(|c: char| c.is_whitespace() || ",[]{}".contains(c))
                    .unwrap_or(src.len() - at);
            }
            _ if byte.is_ascii_whitespace() => at += 1,
            _ => {
                let quoted = matches!(byte, b'\'' | b'"');
                let from = at + usize::from(quoted);
                let to = scalar_end(bytes, at);
                at = to + usize::from(quoted);
                scalar = src[from..to].trim_end();
                if quoted {
                    quoted_values.push((from, to));
                }
                if quoted && one_line_script(above, owner) {
                    scripts.push(QuotedScript {
                        start: from,
                        end: to,
                        quote: byte,
                    });
                }
            }
        }
    }
    src.len()
}

/// What each line of a workflow holds, read from the key that owns it.
#[derive(Default)]
struct Layout {
    /// By line number; index 0 is unused.
    lines: Vec<Held>,
    /// In file order.
    quoted_scripts: Vec<QuotedScript>,
    /// Every quoted value, from after its opening quote to its closing one, in file order.
    quoted: Vec<(usize, usize)>,
}

impl Layout {
    fn in_quotes(&self, at: usize) -> bool {
        let next = self.quoted.partition_point(|&(_, end)| end <= at);
        self.quoted.get(next).is_some_and(|&(start, _)| start <= at)
    }
}

fn workflow_layout(text: &Text) -> Layout {
    let mut quoted_scripts = Vec::new();
    let mut quoted = Vec::new();
    // Where the quoted value, `{ ... }` or `[ ... ]` being read ends.
    let mut read_to = 0;
    let mut lines = vec![Held::Data; text.line_of(text.src.len()) + 1];
    // The keys above the line: column, name, and whether a value below it is a script.
    let mut keys: Vec<(usize, &str, bool)> = Vec::new();
    let mut open: Option<OpenValue> = None;
    for (n, held) in lines.iter_mut().enumerate().skip(1) {
        let line = text.line(n).trim_end();
        let mut content = line.trim_start();
        let indent = line.len() - content.len();
        if text.line_start(n) < read_to {
            *held = Held::Quoted;
            continue;
        }
        if content.is_empty() {
            continue;
        }
        let comment = content.starts_with('#');
        if let Some(value) = open.as_mut().filter(|v| indent > v.outer) {
            if !value.block {
                if !comment {
                    *held = value.held;
                }
                continue;
            }
            if indent >= *value.inner.get_or_insert(indent) {
                *held = value.held;
                continue;
            }
        }
        open = None;
        if comment {
            continue;
        }
        // A `key: value` in a comment is not one.
        let line = line[..yaml_comment_start(line).unwrap_or(line.len())].trim_end();
        content = line.trim_start();
        while let Some(item) = content.strip_prefix("- ") {
            content = item.trim_start();
        }
        if content == "-" {
            continue;
        }
        let column = line.len() - content.len();
        while keys.last().is_some_and(|k| k.0 >= column) {
            keys.pop();
        }
        let content = without_properties(content);
        let (outer, script, value) = if let Some(c) = YAML_KEY.captures(content) {
            let key = c
                .get(1)
                .or(c.get(2))
                .or(c.get(3))
                .map_or("", |k| k.as_str());
            let parent = keys.last().map_or("", |k| k.1);
            let data = DATA_PARENTS.contains(&parent);
            if one_line_script(parent, key) {
                *held = Held::Script;
            }
            let script = !data && script_key(key);
            keys.push((column, key, script));
            (column, script, c.get(4).map_or("", |v| v.as_str()))
        } else {
            let script = keys.last().is_none_or(|k| k.2);
            if script {
                *held = Held::Script;
            }
            let list_item = column > indent;
            let outer = keys.last().filter(|_| !list_item).map_or(indent, |k| k.0);
            (outer, script, content)
        };
        let value = without_properties(value);
        let start = text.line_start(n) + line.len() - value.len();
        if value.starts_with(['{', '[']) {
            let mut owners = keys.iter().rev().map(|k| k.1);
            let key = owners.next().unwrap_or("");
            let parent = owners.next().unwrap_or("");
            read_to = read_flow(
                text.src,
                start,
                parent,
                key,
                &mut quoted_scripts,
                &mut quoted,
            );
        } else if value.starts_with(['\'', '"']) {
            read_to = scalar_end(text.src.as_bytes(), start);
            quoted.push((start + 1, read_to));
            if script {
                // `afterBuild: "..."` is a script only on the lines below the key.
                let below = *held != Held::Script;
                quoted_scripts.push(QuotedScript {
                    start: if below { start + value.len() } else { start },
                    end: read_to,
                    quote: value.as_bytes()[0],
                });
            }
        }
        if read_to > start {
            *held = Held::Quoted;
            continue;
        }
        // Text of no key, such as `---`, owns nothing.
        if keys.is_empty() || value.is_empty() || value.starts_with('*') {
            continue;
        }
        let block = YAML_BLOCK.captures(value);
        open = Some(OpenValue {
            outer,
            held: match script {
                false => Held::Data,
                true if block.is_some() => Held::ScriptBlock,
                true => Held::Script,
            },
            block: block.is_some(),
            inner: block
                .and_then(|b| b.get(1)?.as_str().parse::<usize>().ok())
                .map(|explicit| outer + explicit),
        });
    }
    Layout {
        lines,
        quoted_scripts,
        quoted,
    }
}

/// `steps: &name` and `run: !!str |` have an anchor or a tag before the value.
fn without_properties(value: &str) -> &str {
    &value[YAML_PROPERTIES.find(value).map_or(0, |p| p.end())..]
}

fn shell_or_workflow(f: &FileInfo) -> bool {
    shell(f) || workflow(f)
}
fn yaml(f: &FileInfo) -> bool {
    f.ext_in(&["yml", "yaml"])
}
fn terraform(f: &FileInfo) -> bool {
    f.ext_in(&["tf", "hcl"])
}
/// The official nginx image fills in `templates/*.conf.template` and writes `conf.d/*.conf` at start.
fn server_conf(f: &FileInfo) -> bool {
    f.ext == "conf"
        || f.name == "nginx.conf"
        || f.name == "httpd.conf"
        || f.name == ".htaccess"
        || f.name.ends_with(".conf.template")
}

macro_rules! rule {
    ($id:literal, $sev:ident, $files:ident, $pat:literal, $unless:expr, $msg:literal, $fix:literal) => {
        Rule {
            id: $id,
            family: Family::Config,
            severity: Severity::$sev,
            files: $files,
            pattern: $pat,
            unless: $unless,
            message: $msg,
            fix: $fix,
        }
    };
}

pub static RULES: &[Rule] = &[
    rule!(
        "config.remote-script",
        Medium,
        shell_or_workflow,
        r#"\b(?i:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b(?:[^|\n]|\\\r?\n)*?(?:https?://|\$\{?\w)(?:[^|\n]|\\\r?\n)*\|(?:\s|\\\r?\n|#[^\n]*)*(?:sudo\s+(?:(?:-[AbBEeHiKklnPSsVv]*[ugCDhprtTU]|--(?:user|group|chdir|host|prompt|role|type|other-user|close-from|command-timeout))\s+(?:"[^"\n]*"|'[^'\n]*'|[\w.$/~][\w.${}/~-]*)\s+|-[AbBEeHiKklnPSsVv]*[ugCDhprtTU](?:"[^"\n]*"|'[^'\n]*'|[^\s;|&`<>()"']+)\s+|-[AbBEeHiKklnPSsVv]+\s+|--[\w-]+=\S*\s+|--(?:preserve-env|login|shell|non-interactive|background|stdin|set-home|preserve-groups|askpass|bell|reset-timestamp|remove-timestamp)\s+)*(?:--\s+)?)?(?:[\w.$~]*/)*(?:env\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|(?i:iex|invoke-expression))\b|(?:\b(?:ba|z|da|k)?sh\s+(?:[-+]o\s+[\w-]+\s+|-[A-Za-z]+\s+)*?-[A-Za-z]*c[A-Za-z]*|\beval)\s+\\?["']?(?:\$\(|`)\s*(?:curl|wget)\b(?:[^()`\n]|\([^()`\n]*\))*?(?:https?://|\$\{?\w)|(?:(?m:^)|[ \t;&|])(?:\.|source|sh|bash|zsh)\s+<\(\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^)\n]*(?:https?://|\$\{?\w)|(?i:\b(?:iex|invoke-expression)\s*\(\s*\(*\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^)\n]*(?:https?://|\$\{?\w))|(?i:\b(?:iex|invoke-expression)\s*\(\s*\(*[^\n]{0,120}?downloadstring\s*\()"#,
        None,
        "A script is downloaded and piped straight into a shell, with no pinning or checksum.",
        "Download to a file, verify a pinned checksum or signature, then run it; or use a package manager."
    ),
    rule!(
        "config.docker-unpinned-image",
        Low,
        dockerfile,
        // A registry host may carry a port before the first `/`, like localhost:5000/app (#416).
        r"(?mi)^FROM\s+(?:--platform=\S+\s+)?(?:[^\s:@$/]+:\d+/)?[^\s:@$]+(?::latest)?(?:\s+AS\s+\S+)?\s*$",
        Some(r"(?i)^FROM\s+scratch\b"),
        "The base image has no version tag (or uses latest), so builds change without notice.",
        "Pin a version tag, ideally with a digest (image:1.2@sha256:...)."
    ),
    rule!(
        "config.docker-secret-env",
        High,
        dockerfile,
        // Short names count too: PASSWD anywhere, PASS or PWD as the last part, like DB_PASS (#430).
        r#"(?mi)^(?:ENV|ARG)[ \t]+(?:\w+=(?:"[^"\n]*"|'[^'\n]*'|[^\s"'])*(?:[ \t]+|[ \t]*\\\r?\n[ \t]*))*(?:\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\w*|\w+_(?:PASS|PWD))(?:=((?:"[^$"\n][^"\n]*"?|'[^$'\n][^'\n]*'?|[^\s$"'](?:"[^"\n]*"|'[^'\n]*'|[^\s"'])*))|[ \t]+((?:[^\s$"']|["'][^$"'])[^\n]*))"#,
        None,
        "A secret is baked into the image; anyone who pulls it can read it from the layers.",
        "Pass secrets at run time, or use BuildKit secrets (RUN --mount=type=secret)."
    ),
    rule!(
        "config.docker-add-url",
        Low,
        dockerfile,
        // JSON form: a URL in any source operand counts, not just the first;
        // the final operand is the destination, so a URL there does not.
        // The match starts at ADD, so a --checksum= flag stays in `unless` scope.
        r##"(?mi)^ADD\s+(?:--\S+\s+)*(?:https?://|\[\s*(?:(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[^\s,\]]+)\s*,\s*)*(?:"https?://(?:[^"\\\n]|\\.)*"|'https?://(?:[^'\\\n]|\\.)*'|https?://[^\s,\]]+)\s*,\s*["']?[^\s,\]])"##,
        Some(r"(?i)\s--checksum="),
        "ADD downloads a remote file at build time without checking it.",
        "Use ADD --checksum=sha256:..., download with curl and verify a checksum, or COPY a vendored file."
    ),
    rule!(
        "config.docker-root-user",
        Medium,
        dockerfile,
        r"(?mi)^[ \t]*USER[ \t]+(?:root|0)(?::[^#\s]*)?(?:[ \t]+#[^\r\n]*|[ \t]*)\r?$",
        None,
        "The container runs as root, so a break-out starts with full privileges.",
        "Create an unprivileged user and switch to it with USER."
    ),
    rule!(
        "config.gha-pull-request-target",
        Medium,
        workflow,
        r#"(?m)^[ \t]*(?:-[ \t]+)?(?:["']?on["']?[ \t]*:[ \t]*(?:[\[{][^\n#]*\bpull_request_target\b|["']?pull_request_target["']?[ \t]*(?:#|\r?$))|["']?pull_request_target["']?[ \t]*(?::|,|\]|#|\r?$))"#,
        None,
        "pull_request_target runs with repository secrets on code from forks; checking out the PR head here is a known takeover path.",
        "Use pull_request, or never check out or run the PR's code in this workflow."
    ),
    rule!(
        "config.gha-write-all",
        Medium,
        workflow,
        r#"(?m)^[ \t]*(?:-[ \t]+)?["']?permissions["']?[ \t]*:[ \t]*["']?write-all\b"#,
        None,
        "The workflow token can write to everything in the repository.",
        "Set permissions: contents: read, and grant writes per job only where needed."
    ),
    rule!(
        "config.gha-unpinned-action",
        Medium,
        workflow_or_action,
        r#"(?m)^[ \t]*(?:-[ \t]+)?["']?uses["']?[ \t]*:[ \t]*["']?[\w.\-]+/[\w./\-]+@(?:main|master|dev|develop|HEAD|latest)(?:["'\s]|$)"#,
        None,
        "A third-party action runs from a moving branch, so any push to it runs in your CI with your secrets.",
        "Pin the action to a full commit SHA."
    ),
    rule!(
        "config.gha-script-injection",
        High,
        workflow_or_action,
        // Any expression. `keep` reads whether it is in a script and gives outside text.
        r"\$\{\{",
        None,
        "Text an outsider controls (a PR title, issue body, branch name) is pasted into the workflow, so it can run commands.",
        "Pass it through an env: variable and use \"$VAR\" in the script."
    ),
    rule!(
        "config.privileged-container",
        High,
        yaml,
        // Also a GitHub Actions `options: --privileged` (a job or service container), which
        // is the same `docker run --privileged`. The flag must be a whole word. `keep` only
        // accepts the `options` group in a workflow.
        r#"(?m)(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)["']?(?:privileged|allowPrivilegeEscalation)["']?[ \t]*:[ \t]*(?:(?i:true)\b|"(?i:true)"|'(?i:true)')|(?P<options>(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)["']?options["']?[ \t]*:[ \t]*[^\n]*?[\s"']--privileged(?:[\s"'}]|$))"#,
        None,
        "A container runs privileged (or may gain privileges), which gives it near-root access to the host.",
        "Remove privileged and set allowPrivilegeEscalation: false; add only the capabilities you need."
    ),
    rule!(
        "config.k8s-host-access",
        High,
        yaml,
        // Kubernetes `hostNetwork: true`, or Compose `network_mode: host` (not `host-gateway`).
        r#"(?m)(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)["']?(?:host(?:Network|PID|IPC)["']?[ \t]*:[ \t]*(?:(?i:true)\b|"(?i:true)"|'(?i:true)')|(?:network_mode|pid|ipc)["']?[ \t]*:[ \t]*(?:"host"|'host'|host(?:[ \t]*[,}]|[ \t]+#|[ \t]*\r?$)))"#,
        None,
        "The pod or container shares the host's network, process or IPC namespace.",
        "Remove hostNetwork/hostPID/hostIPC, or network_mode/pid/ipc: host in Compose, unless the workload truly needs it."
    ),
    rule!(
        "config.docker-socket-mount",
        High,
        yaml,
        // The host side of the mount has to be the socket: a Compose short volume
        // (`- /var/run/docker.sock:/var/run/docker.sock:ro`, also with a `${VAR:-default}`), a
        // Compose long volume `source:`, or a Kubernetes `hostPath` `path:`. The container side
        // (`target:`, `mountPath:`) is left out, so each mount is reported once. Docker, containerd
        // (also k3s's own), Podman and CRI-O sockets all hand over the host. A flow mapping only
        // counts before a `#`, so a commented-out `# hostPath: {path: ...}` stays quiet.
        r#"(?m)(?:(?:^[ \t]*-[ \t]+|^[^#\n]*?[\[,][ \t]*)["']?(?:(?:/var)?/run/(?:docker\.sock|(?:k3s/)?containerd/containerd\.sock|podman/podman\.sock|crio/crio\.sock)|\$\{\w+:?-(?:/var)?/run/(?:docker\.sock|(?:k3s/)?containerd/containerd\.sock|podman/podman\.sock|crio/crio\.sock)\})["']?[ \t]*:|(?:^[ \t]*(?:-[ \t]+)?|^[^#\n]*?[{,][ \t]*)["']?(?:source|path)["']?[ \t]*:[ \t]*["']?(?:/var)?/run/(?:docker\.sock|(?:k3s/)?containerd/containerd\.sock|podman/podman\.sock|crio/crio\.sock)["']?[ \t]*(?:[,}#]|\r?$))"#,
        None,
        "The host's container socket is mounted into a container, which gives it root on the host (read-only does not limit the API).",
        "Remove the socket mount. If a tool needs the API, use a socket proxy that allows only the calls it needs, or rootless mode."
    ),
    rule!(
        "config.tf-open-ingress",
        Medium,
        terraform,
        r#"\b(?:(?:ipv6_)?cidr_blocks\s*=\s*\[|source_ranges\s*=\s*\[|cidr_ipv[46]\s*=\s*")"#,
        None,
        "A network rule is open to the whole internet.",
        "Limit the CIDR to known addresses, especially for SSH, RDP and databases. Ignore for public web ports or egress."
    ),
    rule!(
        "config.tf-public-bucket",
        High,
        terraform,
        r#"\b(?:acl\s*=\s*"(?:public-read(?:-write)?|authenticated-read)"|container_access_type\s*=\s*"(?:blob|container)")"#,
        None,
        "A storage bucket is public.",
        "Make it private and serve files through a CDN or signed URLs."
    ),
    rule!(
        "config.tf-public-access-block",
        Medium,
        terraform,
        r#"(?m)\b(?:block_public_policy|restrict_public_buckets)\s*=\s*(?:false|"false")\s*(?:$|#|//|/\*|,|\})"#,
        None,
        "An S3 public access block is turned off, so a bucket policy can make the bucket (or every bucket in the account) public.",
        "Set block_public_policy and restrict_public_buckets to true. Ignore for a bucket that serves a public website on purpose."
    ),
    rule!(
        "config.tf-public-database",
        High,
        terraform,
        r#"(?m)^[ \t]*publicly_accessible[ \t]*=[ \t]*(?:true|"true")[ \t]*(?:\r?$|#|//|/\*)"#,
        None,
        "A database gets a public IP address, so only its security group stands between it and the internet.",
        "Set publicly_accessible = false and reach the database from inside its network, through a bastion host or a VPN."
    ),
    rule!(
        "config.tf-unencrypted-storage",
        Medium,
        terraform,
        r#"(?m)^[ \t]*storage_encrypted[ \t]*=[ \t]*(?:false|"false")[ \t]*(?:\r?$|#|//|/\*)"#,
        None,
        "A database's storage is not encrypted at rest, so its snapshots and backups are not encrypted either.",
        "Set storage_encrypted = true, with a kms_key_id if you manage your own keys."
    ),
    // `autoindex on;` does not only sit at the start of a line: nginx does not care about
    // lines, so a short block is often written as `location /files { autoindex on; }` or
    // `location /static { root /srv; autoindex on; }`. The optional group walks the same
    // line back to the `{` or `;` that opens the directive.
    //
    // The prefix is read as whole quoted values plus runs of ordinary characters rather
    // than as bare text, so a `#`, `{` or `;` inside `"..."` or `'...'` is part of a value
    // and not a comment or a separator: `add_header X-Test "{ autoindex on; }";` is not
    // directory listing, while `add_header X-Test "#tag"; autoindex on;` is. A `#` outside
    // quotes still ends the walk, so a commented-out `# location / { autoindex on; }` is
    // left alone, and because the separator must be a `{` or a `;` rather than a word
    // character, `fancy_autoindex on;` stays quiet too.
    //
    // An unterminated quote therefore fails closed: the walk cannot pass the `"`, so a
    // directive after it is missed rather than reported against the wrong evidence.
    //
    // No lookbehind: the `regex` crate has none, so the separator is consumed.
    rule!(
        "config.nginx-autoindex",
        Low,
        server_conf,
        r#"(?m)^(?:(?:"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[^#'"\r\n])*[{;])?[ \t]*autoindex\s+on\s*;"#,
        None,
        "Directory listing is on, so every file in the folder can be browsed.",
        "Set autoindex off."
    ),
    rule!(
        "config.weak-tls-version",
        Medium,
        server_conf,
        r#"(?i)(?:ssl_protocols|SSL(?:Proxy)?Protocol)[^;\n]*\b(?:SSLv[23]|TLSv1|TLSv1\.1)(?:\s|;|$|["'])|SSL(?:Proxy)?Protocol[^;\n]*\ball(?:\s|$|["'])"#,
        None,
        "Old TLS or SSL versions are enabled; they have known attacks.",
        "Allow only TLSv1.2 and TLSv1.3."
    ),
];

static FROM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+(\S+))?")
        .unwrap()
});
static USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^[ \t]*USER[ \t]+(\S+)").unwrap());
static YAML_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:"([^"]*)"|'([^']*)'|([^"'{\[|>].*?))\s*:(?:\s+(.*))?$"#).unwrap()
});
static YAML_PROPERTIES: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[&!]\S*(?:\s+|$))+").unwrap());
static YAML_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[|>][+-]?([1-9])?[+-]?$").unwrap());
// A YAML key needs a space or the line end after its colon, so `C:\Windows\...` in a `run: |`
// block is a command, not a key.
static STEP_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*-?\s*([A-Za-z_][\w-]*)\s*:(?:\s|$)").unwrap());
// The whole `key = false`, not just the key, so `= true # was block_public_policy = false`
// is judged by the part in the comment, which the walk then rejects.
// The rule's own pattern (`key = false` that ends the value), found again on the line in `keep`.
static PUBLIC_ACCESS_OFF: LazyLock<Regex> =
    LazyLock::new(|| rule_regex("config.tf-public-access-block"));
static OPEN_CIDR: LazyLock<Regex> = LazyLock::new(|| rule_regex("config.tf-open-ingress"));
static EGRESS_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    let comment = r"/\*(?:[^*]|\*+[^*/])*\*+/";
    let gap = format!(r"(?:[ \t]|{comment})*");
    Regex::new(&format!(
        r#"(?m)^{gap}(type){gap}={gap}"egress"{gap}(?:\r?$|#|//)"#
    ))
    .unwrap()
});
static PUBLIC_ACL: LazyLock<Regex> = LazyLock::new(|| rule_regex("config.tf-public-bucket"));
// The `github` fields an outsider writes.
static GHA_OUTSIDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)[\w.\[\]*]*\.(?:title|body|message|name|label|ref|email|default_branch)|event\.workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|(?:author|committer)\.(?:name|email)))|head_ref))$",
    )
    .unwrap()
});
// Re-used in `keep` after stripping a trailing `#` comment from a matched line.
static REMOTE_SCRIPT: LazyLock<Regex> = LazyLock::new(|| rule_regex("config.remote-script"));
static PRIVILEGED: LazyLock<Regex> = LazyLock::new(|| rule_regex("config.privileged-container"));
static HOST_ACCESS: LazyLock<Regex> = LazyLock::new(|| rule_regex("config.k8s-host-access"));

fn rule_regex(id: &str) -> Regex {
    let rule = RULES
        .iter()
        .find(|r| r.id == id)
        .expect("the rule is in RULES");
    Regex::new(rule.pattern).unwrap()
}

enum ShellFrame {
    DoubleQuote,
    CmdSubst { parens: usize },
    ParamExpand { braces: usize },
}

enum SingleQuote {
    None,
    Plain,
    AnsiC,
}

/// The runnable prefix of a shell, PowerShell, Dockerfile, Makefile or workflow line, ending at
/// the first `#` that starts a comment (at the start of a word, outside quotes and escapes).
fn strip_shell_comment(line: &str, powershell: bool) -> &str {
    let b = line.as_bytes();
    let escape = if powershell { b'`' } else { b'\\' };
    let mut frames: Vec<ShellFrame> = Vec::new();
    let mut single = SingleQuote::None;
    let mut word_start = true;
    let mut i = 0;

    while i < b.len() {
        let ch = b[i];
        match single {
            SingleQuote::Plain => {
                if ch == b'\'' {
                    single = SingleQuote::None;
                    word_start = false;
                }
                i += 1;
                continue;
            }
            SingleQuote::AnsiC => {
                if ch == b'\\' {
                    i = (i + 2).min(b.len());
                    continue;
                }
                if ch == b'\'' {
                    single = SingleQuote::None;
                    word_start = false;
                }
                i += 1;
                continue;
            }
            SingleQuote::None => {}
        }
        // `$(...)` and non-PowerShell `${...}` can nest quotes both inside double quotes and
        // unquoted.
        if ch == b'$' && b.get(i + 1) == Some(&b'(') {
            frames.push(ShellFrame::CmdSubst { parens: 1 });
            word_start = true;
            i += 2;
            continue;
        }
        if !powershell && ch == b'$' && b.get(i + 1) == Some(&b'{') {
            frames.push(ShellFrame::ParamExpand { braces: 1 });
            word_start = false;
            i += 2;
            continue;
        }
        if matches!(frames.last(), Some(ShellFrame::DoubleQuote)) {
            if ch == escape {
                i = (i + 2).min(b.len());
                continue;
            }
            if ch == b'"' {
                frames.pop();
                word_start = false;
            }
            i += 1;
            continue;
        }
        match ch {
            c if c == escape => {
                i = (i + 2).min(b.len());
                word_start = false;
                continue;
            }
            b'$' if !powershell && b.get(i + 1) == Some(&b'\'') => {
                single = SingleQuote::AnsiC;
                word_start = false;
                i += 2;
                continue;
            }
            b'\'' => {
                single = SingleQuote::Plain;
                word_start = false;
            }
            b'"' => {
                frames.push(ShellFrame::DoubleQuote);
                word_start = false;
            }
            b'{' => {
                if let Some(ShellFrame::ParamExpand { braces }) = frames.last_mut() {
                    *braces += 1;
                }
                word_start = false;
            }
            b'}' => {
                if let Some(ShellFrame::ParamExpand { braces }) = frames.last_mut() {
                    *braces -= 1;
                    if *braces == 0 {
                        frames.pop();
                    }
                }
                word_start = false;
            }
            b'(' => {
                if let Some(ShellFrame::CmdSubst { parens }) = frames.last_mut() {
                    *parens += 1;
                }
                word_start = true;
            }
            b')' => {
                if let Some(ShellFrame::CmdSubst { parens }) = frames.last_mut() {
                    *parens -= 1;
                    if *parens == 0 {
                        frames.pop();
                        word_start = false;
                    } else {
                        word_start = true;
                    }
                } else {
                    word_start = true;
                }
            }
            // In PowerShell, `<# ... #>` is a block comment; skip inline blocks and do not treat
            // a closing `#>` as a `#` line comment.
            b'<' if powershell && b.get(i + 1) == Some(&b'#') => {
                if let Some(rel) = line[i + 2..].find("#>") {
                    i += 2 + rel + 2;
                    word_start = true;
                    continue;
                }
                return &line[..i];
            }
            b'#' if word_start
                && !matches!(frames.last(), Some(ShellFrame::ParamExpand { .. }))
                && !(powershell && b.get(i + 1) == Some(&b'>')) =>
            {
                return &line[..i];
            }
            b' ' | b'\t' | b';' | b'&' | b'|' => {
                word_start = true;
            }
            _ => {
                word_start = false;
            }
        }
        i += 1;
    }
    line
}

/// What a `( ... )` in a `${{ }}` expression does with the text in it.
#[derive(PartialEq)]
enum GhaKind {
    /// Plain brackets, or the whole expression: gives it on.
    Brackets,
    /// `format(...)`: gives on the arguments its template names.
    Format,
    /// Any other function, such as `contains(...)`: does not give it on.
    Other,
}

/// A `( ... )` in a `${{ }}` expression, or the whole expression. `Some` is a value known to be
/// true or false whatever the event, such as `true` or `'text'`.
struct GhaGroup {
    kind: GhaKind,
    /// An earlier argument that the group gives on is outside text.
    gives: bool,
    /// How many arguments came before this one.
    argument: usize,
    /// The first argument is only a string, so `named` has every argument a template uses.
    literal: bool,
    named: HashSet<usize>,
    /// An earlier side of `||` in this argument is outside text.
    outside: bool,
    /// The earlier sides of `||`, taken together. After a true one, the rest is never read.
    sides: Option<bool>,
    /// The earlier operands of `&&` on this side. After a false one, the rest is never read.
    operands: Option<bool>,
    /// The operand being read.
    truth: Option<bool>,
    /// The operand being read is outside text.
    operand: bool,
    /// The operand is compared or negated, so it only gives true or false.
    tested: bool,
}

impl GhaGroup {
    fn new(kind: GhaKind) -> Self {
        Self {
            kind,
            gives: false,
            argument: 0,
            literal: true,
            named: HashSet::new(),
            outside: false,
            sides: Some(false),
            operands: Some(true),
            truth: None,
            operand: false,
            tested: false,
        }
    }

    /// At `&&`: the left side is the result only when it is empty or false.
    fn end_operand(&mut self) {
        let truth = self.truth.take().filter(|_| !self.tested);
        self.operands = match (self.operands, truth) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
        self.operand = false;
        self.tested = false;
    }

    /// At `||`, or where an argument ends.
    fn end_side(&mut self) {
        let read = self.sides != Some(true) && self.operands != Some(false);
        self.outside |= self.operand && !self.tested && read;
        self.end_operand();
        self.sides = match (self.sides, self.operands) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        };
        self.operands = Some(true);
    }

    /// At `,`, or where the group ends, after `end_side`.
    fn end_argument(&mut self) {
        // `{0}` is the argument after the template.
        let template = self.argument == 0 || !self.literal;
        self.gives |= self.outside
            && match self.kind {
                GhaKind::Brackets => true,
                GhaKind::Format => template || self.named.contains(&(self.argument - 1)),
                GhaKind::Other => false,
            };
        self.argument += 1;
        self.outside = false;
        self.sides = Some(false);
    }
}

/// The numbers in a `format` template's `{0}`, `{1}`. An escaped `{{0}}` counts too: one too many
/// is a false alarm, one too few hides an injection.
fn placeholders(template: &str) -> impl Iterator<Item = usize> {
    template.split('{').skip(1).filter_map(|part| {
        let end = part.find(|c: char| !c.is_ascii_digit())?;
        part[..end].parse().ok()
    })
}

/// Whether a word in an expression is a constant that is always true or always false.
fn gha_constant(word: &str) -> Option<bool> {
    match word {
        "true" => Some(true),
        "false" | "null" => Some(false),
        _ if word.starts_with(|c: char| c.is_ascii_digit()) => {
            word.parse::<f64>().ok().map(|n| n != 0.0)
        }
        _ => None,
    }
}

/// The name, number or index at the start of `rest`, and what follows it. `github['head_ref']` is
/// read as `github.head_ref`, which is the same field.
fn gha_name<'a>(mut rest: &'a str, quote: &str) -> (String, &'a str) {
    let mut name = String::new();
    loop {
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && !"_-.*[]".contains(c))
            .unwrap_or(rest.len());
        name.push_str(&rest[..end]);
        rest = rest[end..].trim_start();
        let index = rest
            .strip_prefix(quote)
            .filter(|_| name.ends_with('['))
            .and_then(|index| index.split_once(quote))
            .and_then(|(index, after)| Some((index, after.trim_start().strip_prefix(']')?)));
        let Some((index, after)) = index else {
            return (name, rest);
        };
        name.pop();
        name.push('.');
        name.push_str(index);
        rest = after;
    }
}

/// Whether the result of a `${{ }}` expression can be text an outsider controls. `expr` starts
/// after the `${{`, and `quote` is how its strings are quoted: `'`, or `''` inside a single-quoted
/// YAML value. Keeps its own stack, so deep brackets in a hostile file can't overflow ours.
fn gives_outside_text(expr: &str, quote: &str) -> bool {
    let mut groups = vec![GhaGroup::new(GhaKind::Brackets)];
    let mut rest = expr.trim_start();
    while let Some(group) = groups.last_mut() {
        if group.argument == 0 && !rest.starts_with(['\'', ',', ')']) {
            group.literal = false;
        }
        let (name, after) = gha_name(rest, quote);
        if !name.is_empty() {
            rest = after;
            if let Some(args) = rest.strip_prefix('(') {
                groups.push(GhaGroup::new(if name.eq_ignore_ascii_case("format") {
                    GhaKind::Format
                } else {
                    GhaKind::Other
                }));
                rest = args;
            } else {
                group.operand |= GHA_OUTSIDE.is_match(&name);
                group.truth = gha_constant(&name);
            }
        } else if rest.starts_with("}}") {
            group.end_side();
            group.end_argument();
            return group.gives && groups.len() == 1;
        } else if let Some(after) = rest.strip_prefix("||") {
            group.end_side();
            rest = after;
        } else if let Some(after) = rest.strip_prefix(',') {
            group.end_side();
            group.end_argument();
            rest = after;
        } else if let Some(after) = rest.strip_prefix("&&") {
            group.end_operand();
            rest = after;
        } else if let Some(after) = rest.strip_prefix(['=', '!', '<', '>']) {
            group.tested = true;
            rest = after;
        } else if let Some(after) = rest.strip_prefix('(') {
            groups.push(GhaGroup::new(GhaKind::Brackets));
            rest = after;
        } else if let Some(after) = rest.strip_prefix(')') {
            group.end_side();
            // The truth of a function's arguments says nothing about its result.
            let truth = group.sides.filter(|_| group.kind == GhaKind::Brackets);
            group.end_argument();
            let gives = group.gives;
            groups.pop();
            if let Some(outer) = groups.last_mut() {
                outer.operand |= gives;
                outer.truth = truth;
            }
            rest = after;
        } else if let Some(after) = rest.strip_prefix(quote) {
            // A string can go on over the next lines, but then a stray quote must not take in the
            // next expression.
            let end = after.find('\'').filter(|&end| {
                let string = &after[..end];
                !string.contains('\n') || !string.contains("${{")
            });
            match end {
                Some(end) if after[end..].starts_with(quote) => {
                    // A quote inside a string is doubled, so it reads as two strings in a row.
                    group.truth = Some(end > 0 || group.truth.is_some());
                    if group.kind == GhaKind::Format && group.argument == 0 {
                        group.named.extend(placeholders(&after[..end]));
                    }
                    rest = &after[end + quote.len()..];
                }
                _ => return false,
            }
        } else {
            return false;
        }
        rest = rest.trim_start();
    }
    false
}

/// Where a YAML `#` comment starts in `line`: a `#` at the start or after a space or tab, outside
/// a quoted scalar. A quote opens only where a scalar can start, so an apostrophe inside a plain
/// word does not hide a comment.
fn yaml_comment_start(line: &str) -> Option<usize> {
    let b = line.as_bytes();
    let mut quote = None;
    let mut scalar_start = true;
    let mut i = 0;
    while i < b.len() {
        match (quote, b[i]) {
            (Some(b'"'), b'\\') => i += 1,
            (Some(b'\''), b'\'') if b.get(i + 1) == Some(&b'\'') => i += 1,
            (Some(q), c) if c == q => {
                quote = None;
                scalar_start = false;
            }
            (Some(_), _) => {}
            (None, b'#') if i == 0 || matches!(b[i - 1], b' ' | b'\t') => return Some(i),
            (None, b'"' | b'\'') if scalar_start => quote = Some(b[i]),
            (None, b' ' | b'\t' | b'-' | b'[' | b'{' | b',' | b':') => scalar_start = true,
            (None, _) => scalar_start = false,
        }
        i += 1;
    }
    None
}

fn remote_script_in_code(line: &str, powershell: bool) -> bool {
    let code = strip_shell_comment(line, powershell);
    code.len() == line.len() || REMOTE_SCRIPT.is_match(code)
}

/// The end of the quoted string that opens at `b[start]`: the index of its closing quote, of the
/// newline that ends it unclosed, or `b.len()`. A `${ ... }` or `%{ ... }` template inside may
/// hold braces and quoted strings of its own; a stack (not recursion) keeps deep nesting safe.
fn hcl_string_end(b: &[u8], start: usize) -> usize {
    // One entry per open string (None) or template (Some(open braces)).
    let mut open: Vec<Option<usize>> = vec![None];
    let mut j = start + 1;
    while j < b.len() {
        match open.last_mut() {
            Some(None) => match b[j] {
                b'"' => {
                    open.pop();
                    if open.is_empty() {
                        return j;
                    }
                }
                b'\n' if open.len() == 1 => return j,
                b'\\' => j += 1,
                // `$${` and `%%{` are a literal `${` and `%{`, not a template.
                b'$' | b'%' if b.get(j + 1) == Some(&b[j]) && b.get(j + 2) == Some(&b'{') => j += 2,
                b'$' | b'%' if b.get(j + 1) == Some(&b'{') => {
                    open.push(Some(1));
                    j += 1;
                }
                _ => {}
            },
            Some(Some(depth)) => match b[j] {
                b'"' => open.push(None),
                b'{' => *depth += 1,
                b'}' => {
                    *depth -= 1;
                    if *depth == 0 {
                        open.pop();
                    }
                }
                _ => {}
            },
            None => unreachable!("the outer string is popped only by returning"),
        }
        j += 1;
    }
    b.len()
}

/// A walk through one HCL file that remembers where it stopped. Asking about
/// offsets in increasing order (the order findings come in) reads the file
/// once in total, instead of once per finding.
#[derive(Default)]
pub struct HclWalk {
    i: usize,
    depth: usize,
    line_start: usize,
    header: Option<(usize, usize)>,
    // The header range of every block open at `i`, outermost first.
    open: Vec<(usize, usize)>,
    // Where the last step started when it jumped past the offset asked for (over a comment,
    // string or heredoc). Any later offset before `i` but after this is inside that same span.
    over_from: Option<usize>,
    // What one read of the whole file settles, kept across a restart of the walk.
    facts: FileFacts,
}

#[derive(Default)]
struct FileFacts {
    layout: Option<Layout>,
    docker: Option<DockerFacts>,
    // Header positions of standalone security group rules whose complete type is "egress".
    egress_rule_headers: Option<HashSet<usize>>,
}

#[derive(Default)]
struct DockerFacts {
    // FROM lines that name an earlier stage, which is no image pull.
    stage_refs: HashSet<usize>,
    // USER root lines that are the last USER of their stage, when the last stage runs as root.
    root_users: HashSet<usize>,
}

impl DockerFacts {
    fn read(text: &Text) -> Self {
        let mut stages: HashSet<String> = HashSet::new();
        let mut stage_refs = HashSet::new();
        // The last USER of each stage so far, and of the stage being read: (line, is root).
        let mut ended: Vec<(usize, bool)> = Vec::new();
        let mut last: Option<(usize, bool)> = None;
        for n in 1..=text.line_of(text.src.len()) {
            let line = text.line(n);
            if let Some(c) = FROM.captures(line) {
                if stages.contains(&c[1].to_ascii_lowercase()) {
                    stage_refs.insert(n);
                }
                if let Some(alias) = c.get(2) {
                    stages.insert(alias.as_str().to_ascii_lowercase());
                }
                ended.extend(last.take());
            } else if let Some(c) = USER.captures(line) {
                let user = c[1].split(':').next().unwrap_or("");
                last = Some((n, user.eq_ignore_ascii_case("root") || user == "0"));
            }
        }
        let runs_as_root = last.is_none_or(|(_, root)| root);
        let root_users = if runs_as_root {
            ended
                .into_iter()
                .chain(last)
                .filter(|&(_, root)| root)
                .map(|(n, _)| n)
                .collect()
        } else {
            HashSet::new()
        };
        Self {
            stage_refs,
            root_users,
        }
    }
}

impl HclWalk {
    /// The header of the top-level HCL block whose own body holds byte `at`
    /// (e.g. `resource "aws_s3_bucket_public_access_block" "site"`). None when
    /// `at` is outside every block, inside a nested block, or in a comment,
    /// string or heredoc.
    fn block_at<'s>(&mut self, src: &'s str, at: usize) -> Option<&'s str> {
        if !self.walk_to(src, at) || self.depth != 1 {
            return None;
        }
        self.header.map(|(s, e)| src[s..e].trim())
    }

    /// Whether byte `at` is code: not in a comment, string or heredoc.
    fn in_code(&mut self, src: &str, at: usize) -> bool {
        self.walk_to(src, at)
    }

    /// Whether byte `at` (after a `walk_to` that returned true) is inside an `egress` block or
    /// a standalone security group rule whose `type` is `egress`.
    fn in_egress(&mut self, src: &str) -> bool {
        if self.open.iter().any(|&(s, e)| {
            let header = src[s..e].rsplit('}').next().unwrap_or("");
            let mut words = header.split_whitespace().map(|w| w.trim_matches('"'));
            match words.next() {
                Some("egress") => true,
                Some("dynamic") => words.next() == Some("egress"),
                _ => false,
            }
        }) {
            return true;
        }
        let Some(&(header_start, _)) = self.open.first() else {
            return false;
        };
        self.facts
            .egress_rule_headers
            .get_or_insert_with(|| standalone_egress_headers(src))
            .contains(&header_start)
    }

    /// Reads up to byte `at`; false when `at` is inside a comment, string or heredoc.
    fn walk_to(&mut self, src: &str, at: usize) -> bool {
        if at < self.i {
            if self.over_from.is_some_and(|s| s < at) {
                return false;
            }
            *self = Self {
                facts: std::mem::take(&mut self.facts),
                ..Self::default()
            };
        }
        let b = src.as_bytes();
        let mut last = None;
        while self.i < at {
            let i = self.i;
            last = Some(i);
            match b[i] {
                b'\n' => self.line_start = i + 1,
                b'#' => self.i = src[i..].find('\n').map_or(b.len(), |n| i + n) - 1,
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    self.i = src[i..].find('\n').map_or(b.len(), |n| i + n) - 1
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    self.i = src[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 1);
                    // `/* note */ resource ... {`: the header starts after the comment.
                    if src[self.line_start..i].trim().is_empty() {
                        self.line_start = (self.i + 1).min(b.len());
                    }
                }
                b'"' => {
                    let j = hcl_string_end(b, i);
                    // An unclosed string ends at its newline, which the walk still reads.
                    self.i = if b.get(j) == Some(&b'\n') { j - 1 } else { j };
                }
                b'<' if src[i..].starts_with("<<") => {
                    let rest = src[i + 2..].trim_start_matches('-');
                    let tag: &str = rest
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                        .next()
                        .unwrap_or("");
                    if !tag.is_empty() {
                        let body = src[i..].find('\n').map_or(b.len(), |n| i + n + 1);
                        let mut end = b.len();
                        let mut pos = body;
                        for l in src[body..].split_inclusive('\n') {
                            pos += l.len();
                            if l.trim() == tag {
                                end = pos;
                                break;
                            }
                        }
                        self.line_start = end;
                        self.i = end - 1;
                    }
                }
                b'{' => {
                    if self.depth == 0 {
                        self.header = Some((self.line_start, i));
                    }
                    self.open.push((self.line_start, i));
                    self.depth += 1;
                }
                b'}' => {
                    self.depth = self.depth.saturating_sub(1);
                    self.open.pop();
                    // A next block on the same line starts its header here.
                    if self.depth == 0 {
                        self.line_start = i + 1;
                    }
                }
                _ => {}
            }
            self.i += 1;
        }
        if self.i > at {
            self.over_from = last;
            return false;
        }
        self.over_from = None;
        true
    }
}

/// Read standalone egress rules once. Matches arrive in source order, so the walk reads the
/// file only once in total, including when the type follows the CIDR.
fn standalone_egress_headers(src: &str) -> HashSet<usize> {
    let mut walk = HclWalk::default();
    let mut headers = HashSet::new();
    for cap in EGRESS_TYPE.captures_iter(src) {
        let type_start = cap.get(1).unwrap().start();
        let Some(header) = walk.block_at(src, type_start) else {
            continue;
        };
        let header = hcl_header_without_comments(header);
        let mut words = header.split_whitespace().map(|w| w.trim_matches('"'));
        if words.next() == Some("resource")
            && words.next() == Some("aws_security_group_rule")
            && let Some((header_start, _)) = walk.header
        {
            headers.insert(header_start);
        }
    }
    headers
}

/// Whether the list that opens at `src[open]` holds `cidr` as one of its strings. Strings and
/// comments are read as HCL reads them, so a commented-out entry does not count.
fn hcl_list_has(src: &str, open: usize, cidr: &str) -> bool {
    let b = src.as_bytes();
    let mut depth = 0usize;
    let mut j = open;
    while j < b.len() {
        match b[j] {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return false;
                }
            }
            b'"' => {
                let end = hcl_string_end(b, j);
                if b.get(end) == Some(&b'"') && &src[j + 1..end] == cidr {
                    return true;
                }
                j = end;
            }
            b'#' => j = src[j..].find('\n').map_or(b.len(), |n| j + n),
            b'/' if b.get(j + 1) == Some(&b'/') => {
                j = src[j..].find('\n').map_or(b.len(), |n| j + n)
            }
            b'/' if b.get(j + 1) == Some(&b'*') => {
                j = src[j + 2..].find("*/").map_or(b.len(), |n| j + 2 + n + 1)
            }
            _ => {}
        }
        j += 1;
    }
    false
}

/// Whether the string that opens at `src[open]` is exactly `want`. The string is read as
/// HCL reads it, so a template or a longer address does not count.
fn hcl_string_is(src: &str, open: usize, want: &str) -> bool {
    let b = src.as_bytes();
    let end = hcl_string_end(b, open);
    b.get(end) == Some(&b'"') && &src[open + 1..end] == want
}

/// Whether the string that opens at `src[open]` ends its attribute
/// expression: only whitespace and comments follow it on the line, so
/// `"0.0.0.0/0" == var.cidr ? "10.0.0.0/8" : var.cidr` does not count. A
/// trailing comment, or the block closing on the same line, still ends it.
fn hcl_string_ends_expr(src: &str, open: usize) -> bool {
    let b = src.as_bytes();
    let end = hcl_string_end(b, open);
    if b.get(end) != Some(&b'"') {
        return false;
    }
    let mut j = end + 1;
    while j < b.len() {
        match b[j] {
            b' ' | b'\t' | b'\r' => j += 1,
            b'\n' | b'}' => return true,
            b'#' => return true,
            b'/' if b.get(j + 1) == Some(&b'/') => return true,
            b'/' if b.get(j + 1) == Some(&b'*') => {
                j = src[j + 2..].find("*/").map_or(b.len(), |n| j + 2 + n + 2);
            }
            _ => return false,
        }
    }
    true
}

/// A copy of an HCL block header with comments outside quoted labels
/// replaced by spaces, so `resource /* note */ "aws_..." "ssh"` still reads
/// as `resource` then the resource type. A `#` or `//` comment runs to the
/// end of the line and a `/* */` comment to its close; comment-looking text
/// inside a quoted label is left alone.
fn hcl_header_without_comments(header: &str) -> String {
    let b = header.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            }
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    out[i] = b' ';
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    out[i] = b' ';
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let close = header[i + 2..]
                    .find("*/")
                    .map_or(b.len(), |n| i + 2 + n + 2);
                out[i..close].fill(b' ');
                i = close;
            }
            _ => i += 1,
        }
    }
    // Comments start and end on ASCII bytes, so every character blanked is
    // blanked whole and the copy stays valid UTF-8.
    String::from_utf8(out).expect("blanking comment bytes keeps UTF-8 valid")
}

fn is_vpc_ingress_rule(header: &str) -> bool {
    let header = hcl_header_without_comments(header);
    let mut words = header.split_whitespace().map(|w| w.trim_matches('"'));
    words.next() == Some("resource") && words.next() == Some("aws_vpc_security_group_ingress_rule")
}

fn is_public_access_block(header: &str) -> bool {
    let mut words = header.split_whitespace().map(|w| w.trim_matches('"'));
    words.next() == Some("resource")
        && matches!(
            words.next(),
            Some("aws_s3_bucket_public_access_block" | "aws_s3_account_public_access_block")
        )
}

pub fn keep(file: &FileInfo, text: &Text, f: &Finding, hcl: &mut HclWalk) -> bool {
    match f.rule.as_str() {
        "config.docker-unpinned-image" => {
            let docker = hcl
                .facts
                .docker
                .get_or_insert_with(|| DockerFacts::read(text));
            !docker.stage_refs.contains(&f.line)
        }
        "config.docker-root-user" => {
            let docker = hcl
                .facts
                .docker
                .get_or_insert_with(|| DockerFacts::read(text));
            docker.root_users.contains(&f.line)
        }
        "config.gha-script-injection" if workflow_or_action(file) => {
            let line = text.line(f.line);
            let start = text.line_start(f.line);
            let layout = hcl
                .facts
                .layout
                .get_or_insert_with(|| workflow_layout(text));
            let held = layout.lines[f.line];
            let code = match held {
                Held::ScriptBlock | Held::Quoted => line,
                _ => &line[..yaml_comment_start(line).unwrap_or(line.len())],
            };
            code.match_indices("${{").any(|(at, open)| {
                let at = start + at;
                let quote = match held {
                    Held::Data => None,
                    Held::Script | Held::ScriptBlock => Some("'"),
                    Held::Quoted => {
                        let scripts = &layout.quoted_scripts;
                        let script = scripts.get(scripts.partition_point(|s| s.end <= at));
                        // A single-quoted value writes each `'` twice.
                        script
                            .filter(|s| s.start <= at)
                            .map(|s| if s.quote == b'\'' { "''" } else { "'" })
                    }
                };
                // An expression can end on a later line, so read it from the whole file.
                quote.is_some_and(|quote| gives_outside_text(&text.src[at + open.len()..], quote))
            })
        }
        "config.privileged-container" | "config.k8s-host-access" => {
            let line = text.line(f.line);
            let code = &line[..yaml_comment_start(line).unwrap_or(line.len())];
            let rule = if f.rule == "config.privileged-container" {
                &PRIVILEGED
            } else {
                &HOST_ACCESS
            };
            let start = text.line_start(f.line);
            let layout = hcl
                .facts
                .layout
                .get_or_insert_with(|| workflow_layout(text));
            // Not `command: "echo {privileged: true}"`, which only holds the text. The
            // `options:` form is a GitHub Actions container, so other YAML files stay quiet.
            rule.captures_iter(code).any(|caps| {
                let options_ok = caps.name("options").is_none() || workflow(file);
                let m = caps.get(0).expect("group 0 always matches");
                options_ok && !layout.in_quotes(start + m.start())
            })
        }
        "config.tf-open-ingress" => {
            let line = text.line(f.line);
            let start = text.line_start(f.line);
            OPEN_CIDR.find_iter(line).any(|m| {
                let at = start + m.start();
                if m.as_str().starts_with("cidr_ipv") {
                    // The standalone `aws_vpc_security_group_ingress_rule` takes one
                    // address as a plain string, where the older forms take a list.
                    // Its egress twin takes the same attributes, so the resource
                    // itself has to say ingress.
                    let cidr = if m.as_str().starts_with("cidr_ipv6") {
                        "::/0"
                    } else {
                        "0.0.0.0/0"
                    };
                    let open = start + m.end() - 1;
                    hcl.in_code(text.src, at)
                        && hcl_string_is(text.src, open, cidr)
                        && hcl_string_ends_expr(text.src, open)
                        && hcl.block_at(text.src, at).is_some_and(is_vpc_ingress_rule)
                } else {
                    let cidr = if m.as_str().starts_with("ipv6_") {
                        "::/0"
                    } else {
                        "0.0.0.0/0"
                    };
                    let open = start + m.end() - 1;
                    // A Google firewall's `source_ranges` takes IPv4 and IPv6 in one list.
                    let open_to_world = if m.as_str().starts_with("source_ranges") {
                        hcl_list_has(text.src, open, "0.0.0.0/0")
                            || hcl_list_has(text.src, open, "::/0")
                    } else {
                        hcl_list_has(text.src, open, cidr)
                    };
                    hcl.in_code(text.src, at) && open_to_world && !hcl.in_egress(text.src)
                }
            })
        }
        "config.tf-public-bucket" => {
            let line = text.line(f.line);
            let start = text.line_start(f.line);
            PUBLIC_ACL
                .find_iter(line)
                .any(|m| hcl.in_code(text.src, start + m.start()))
        }
        // A `#` comment (whole-line or trailing) in a shell script, PowerShell script, Dockerfile,
        // Makefile or workflow does not run; in a workflow, only a `run:` or `script:` step (or a
        // line of its block) runs, not a step `name:`. Re-check the line only when a comment was
        // actually stripped so multi-line matches (e.g. `|\n  sh`) stay reported. Workflows can
        // run either POSIX shells or `pwsh`, so keep a workflow finding if either dialect keeps it.
        "config.remote-script" => {
            let line = text.line(f.line);
            let matches = if workflow(file) {
                remote_script_in_code(line, false) || remote_script_in_code(line, true)
            } else {
                remote_script_in_code(line, file.ext == "ps1")
            };
            matches
                && (!workflow(file)
                    || STEP_KEY
                        .captures(line)
                        .is_none_or(|c| &c[1] == "run" || &c[1] == "script"))
        }
        "config.tf-public-access-block" => {
            let line = text.line(f.line);
            let start = text.line_start(f.line);
            PUBLIC_ACCESS_OFF.find_iter(line).any(|m| {
                hcl.block_at(text.src, start + m.start())
                    .is_some_and(is_public_access_block)
            })
        }
        "config.weak-tls-version" => old_tls_on(text.line(f.line)),
        _ => true,
    }
}

/// Whether an Apache `SSLProtocol` line leaves an old version on. Its words are applied in
/// order: `all` turns every version on, `-name` turns one off, and `+name` turns it on, so
/// `all -SSLv3 -TLSv1 -TLSv1.1` is safe while `all -SSLv3` still allows TLS 1.0. A plain name
/// (or a plain `all`) replaces the set so far, as mod_ssl does, so `TLSv1 TLSv1.2` leaves only
/// TLS 1.2 on. Any other line, such as nginx `ssl_protocols` (no signs), is kept as the pattern
/// found it, and so is one that this line alone cannot settle: it goes on after a trailing
/// backslash, uses a `${VAR}`, or has a word that is not a known protocol. Quotes around words
/// are dropped, as in Apache.
fn old_tls_on(line: &str) -> bool {
    const OLD: [&str; 4] = ["sslv2", "sslv3", "tlsv1", "tlsv1.1"];
    let lower = line.to_ascii_lowercase();
    let directive = lower
        .find("ssl_protocols")
        .into_iter()
        .chain(lower.find("sslprotocol"))
        .chain(lower.find("sslproxyprotocol"))
        .min();
    if directive.is_some_and(|at| lower[..at].contains('#')) {
        return false;
    }
    let mut words = lower.split_whitespace();
    if !matches!(words.next(), Some("sslprotocol" | "sslproxyprotocol")) {
        return true;
    }
    if lower.trim_end().ends_with('\\') || lower.contains("${") {
        return true;
    }
    // Only the known names are tracked, so a long line costs one pass; an unknown word keeps the finding.
    const KNOWN: [&str; 6] = ["sslv2", "sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"];
    let mut on: Vec<&str> = Vec::new();
    for word in words {
        let word = word.trim_matches(|c| c == '"' || c == '\'');
        if word.contains(['"', '\'']) {
            return true;
        }
        let (add, name) = match word.strip_prefix('-') {
            Some(name) => (false, name),
            None => (true, word.strip_prefix('+').unwrap_or(word)),
        };
        if name != "all" && !KNOWN.contains(&name) {
            return true;
        }
        // A plain name (no sign) replaces the set so far, as mod_ssl does.
        if !word.starts_with(['+', '-']) {
            on.clear();
        }
        let names = if name == "all" {
            &OLD[1..]
        } else {
            std::slice::from_ref(&name)
        };
        for &n in names {
            on.retain(|&o| o != n);
            if add {
                on.push(n);
            }
        }
    }
    on.iter().any(|n| OLD.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_comment_starts_at_a_hash_after_space_outside_quotes() {
        for (line, at) in [
            ("a: b # c", Some(5)),
            ("# c", Some(0)),
            ("  # c", Some(2)),
            ("a: b\t# c", Some(5)),
            ("a: b#c", None),
            ("a: {x: 1}# c", None),
            ("a: \"b # c\"", None),
            ("a: 'b # c' # d", Some(11)),
            ("a: \"b \\\" # c\" # d", Some(14)),
            ("a: 'it''s # c' # d", Some(15)),
            ("a: it's # c", Some(8)),
            ("- \"a\": 'x'", None),
            ("", None),
        ] {
            assert_eq!(yaml_comment_start(line), at, "{line}");
        }
    }

    #[test]
    fn sslprotocol_minus_turns_a_version_off() {
        for (line, on) in [
            ("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", false),
            ("  sslprotocol ALL -sslv3 -tlsv1 -tlsv1.1", false),
            ("SSLProtocol -all +TLSv1.2 +TLSv1.3", false),
            ("SSLProtocol all -SSLv3", true),
            ("SSLProtocol all -SSLv3 -TLSv1", true),
            ("SSLProxyProtocol all -SSLv3", true),
            ("SSLProxyProtocol -all +TLSv1.2 +TLSv1.3", false),
            ("  sslproxyprotocol ALL -sslv3 -tlsv1 -tlsv1.1", false),
            ("SSLProxyProtocol TLSv1.2 TLSv1", true),
            ("SSLProtocol -all +TLSv1.1 +TLSv1.2", true),
            // A plain name replaces the set so far, as mod_ssl does: only TLSv1.2 is on.
            ("SSLProtocol TLSv1 TLSv1.2", false),
            ("SSLProtocol TLSv1.2 TLSv1", true),
            ("SSLProtocol TLSv1.2 +TLSv1.1", true),
            // An unknown word cannot be weighed, so the finding stays.
            ("SSLProtocol -all +TLSv1.2 bogus", true),
            ("SSLProtocol -TLSv1 all", true),
            // Apache removes argument quotes before reading the words.
            ("SSLProtocol \"all\" \"-SSLv3\" '-TLSv1' -TLSv1.1", false),
            ("SSLProtocol \"all -SSLv3\"", true),
            // Quotes that run two words together cannot be split safely here.
            ("SSLProtocol \"-all\"\"+TLSv1.2\"", true),
            // A line that goes on after a backslash, or a ${VAR}, is not read in full here.
            ("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1 \\", true),
            ("SSLProtocol ${LEGACY} -SSLv3 -TLSv1 -TLSv1.1", true),
            ("ssl_protocols TLSv1 TLSv1.2;", true),
            (
                "ssl_protocols TLSv1 TLSv1.2; # like SSLProtocol in Apache",
                true,
            ),
        ] {
            assert_eq!(old_tls_on(line), on, "{line}");
        }
    }

    /// Whether the first `key = false` in `src` is reported: it matches and sits in an S3
    /// public access block.
    fn in_block(src: &str) -> bool {
        let Some(m) = PUBLIC_ACCESS_OFF.find(src) else {
            return false;
        };
        HclWalk::default()
            .block_at(src, m.start())
            .is_some_and(is_public_access_block)
    }

    #[test]
    fn public_access_block_reads_hcl_around_the_key() {
        let block = |body: &str| {
            format!("resource \"aws_s3_bucket_public_access_block\" \"site\" {{\n{body}\n}}\n")
        };
        let cases: &[(String, bool)] = &[
            (block("  block_public_policy = false"), true),
            // Two top-level blocks on one line: each block's header starts after the last `}`.
            (
                "resource \"aws_s3_bucket_public_access_block\" \"a\" {} resource \"aws_s3_access_point\" \"b\" {\n  block_public_policy = false\n}\n".to_string(),
                false,
            ),
            (
                "resource \"aws_s3_access_point\" \"b\" {} resource \"aws_s3_bucket_public_access_block\" \"a\" {\n  block_public_policy = false\n}\n".to_string(),
                true,
            ),
            // A block comment before the header on the same line.
            (
                "/* site */ resource \"aws_s3_bucket_public_access_block\" \"site\" {\n  block_public_policy = false\n}\n".to_string(),
                true,
            ),
            (
                block("  block_public_policy = false # public website"),
                true,
            ),
            (block("  block_public_policy = \"false\","), true),
            // `false` is part of a longer expression, not the value.
            (block("  block_public_policy = false == var.public"), false),
            // `$${` and `%%{` are literal text, not a template that would swallow the block.
            (
                format!(
                    "locals {{\n  x = \"$${{\"\n  y = \"%%{{\"\n}}\n{}",
                    block("  block_public_policy = false")
                ),
                true,
            ),
            // A heredoc tag with a hyphen ends at its own line.
            (
                format!(
                    "locals {{\n  d = <<END-POLICY\nhi\nEND-POLICY\n}}\n{}",
                    block("  block_public_policy = false")
                ),
                true,
            ),
            // The key itself is fine; the `= false` is in a comment.
            (
                block("  block_public_policy = true # was block_public_policy = false"),
                false,
            ),
            (block("  # block_public_policy = false"), false),
            // A template with a quoted brace, before the block and inside it.
            (
                format!(
                    "locals {{\n  n = \"${{replace(var.name, \"{{\", \"-\")}}\"\n}}\n{}",
                    block("  block_public_policy = false")
                ),
                true,
            ),
            (
                block(
                    "  bucket = \"${replace(var.name, \"{\", \"-\")}\"\n  block_public_policy = false",
                ),
                true,
            ),
            (
                block("  bucket = \"%{ if var.x }{%{ endif }\"\n  block_public_policy = false"),
                true,
            ),
            // The `= false` inside a string is not a setting.
            (
                block("  note = \"block_public_policy = false\"\n  block_public_policy = true"),
                false,
            ),
            // Nested blocks and other resource types are not the access block.
            (
                block("  tags = {\n    block_public_policy = false\n  }"),
                false,
            ),
            (
                "resource \"aws_s3_access_point\" \"ap\" {\n  block_public_policy = false\n}\n"
                    .to_string(),
                false,
            ),
        ];
        for (src, want) in cases {
            assert_eq!(in_block(src), *want, "{src}");
        }
    }

    #[test]
    fn hcl_string_end_survives_deep_or_unclosed_templates() {
        let deep = format!("\"{}", "${\"".repeat(100_000));
        assert_eq!(hcl_string_end(deep.as_bytes(), 0), deep.len());
        assert_eq!(hcl_string_end(b"\"abc\nx\"", 0), 4);
        assert_eq!(hcl_string_end(b"\"a\\\"b\" x", 0), 5);
        assert_eq!(hcl_string_end(b"\"${ \"}\" }\" x", 0), 9);
    }

    #[test]
    fn hcl_walk_gives_the_same_answer_resumed_or_fresh() {
        // Offsets inside one heredoc and one block comment must not restart the walk (each
        // restart reads the file from the top again) and must still give the fresh answer.
        let src = "resource \"aws_s3_bucket_public_access_block\" \"a\" {\n  block_public_policy = false\n  policy = <<EOF\n  block_public_policy = false\n  restrict_public_buckets = false\nEOF\n  /* block_public_policy = false\n     restrict_public_buckets = false */\n  restrict_public_buckets = false\n}\nresource \"aws_s3_access_point\" \"b\" {\n  restrict_public_buckets = false\n}\n";
        let offsets: Vec<usize> = PUBLIC_ACCESS_OFF
            .find_iter(src)
            .map(|m| m.start())
            .collect();
        let mut walk = HclWalk::default();
        for &at in offsets.iter().chain(offsets.iter().rev()) {
            assert_eq!(walk.block_at(src, at), HclWalk::default().block_at(src, at));
        }
    }

    #[test]
    fn outside_text_counts_only_when_it_is_the_result_of_the_expression() {
        let nested = format!(
            "{}a{} && github.head_ref }}}}",
            "(".repeat(50_000),
            ")".repeat(50_000)
        );
        for (expr, outside) in [
            ("github.head_ref }}", true),
            ("\n  github.head_ref\n}}", true),
            ("github.event.commits[0].message }}", true),
            ("true && (github.head_ref || 'x') }}", true),
            ("format(github.event.issue.title, 1) }}", true),
            ("format('it''s {0}', github.head_ref) }}", true),
            (&nested, true),
            ("github.actor && true || github.head_ref }}", true),
            ("github.actor || false || github.head_ref }}", true),
            ("true == github.actor || github.head_ref }}", true),
            ("!true || github.head_ref }}", true),
            ("format('{1}', true || 1, github.head_ref) }}", true),
            ("contains('a', true) || github.head_ref }}", true),
            ("matrix.a['b'] || github.head_ref }}", true),
            ("'' || 0 || null || github.head_ref }}", true),
            ("'''' && github.head_ref }}", true),
            ("true || github.head_ref }}", false),
            ("github.actor || 'x' || github.head_ref }}", false),
            ("github.actor && false && github.head_ref }}", false),
            ("(github.actor || 1) || github.head_ref }}", false),
            ("(0 || '') && github.head_ref }}", false),
            ("format(inputs.a, 1, github.head_ref) }}", true),
            ("format('{0}' || inputs.a, 1, github.head_ref) }}", true),
            ("format(('{1}'), 1, github.head_ref) }}", true),
            ("format('{0}{01}', 1, github.head_ref) }}", true),
            ("format('{0}', format('{1}', 1, github.head_ref)) }}", true),
            ("format('{0}', 1 || 2, github.head_ref) }}", false),
            ("format('{0}', format('{0}', 1, github.head_ref)) }}", false),
            ("format('{1}', format('{0}', github.head_ref), 1) }}", false),
            ("github['head_ref'] }}", true),
            ("github[ 'event' ]['issue'].title }}", true),
            ("github.event.commits[0]['message'] }}", true),
            (
                "matrix['a'] && github.event.pull_request.labels.*['name'] }}",
                true,
            ),
            ("github['head_ref'] == 'main' }}", false),
            ("github['head_ref_name'] }}", false),
            ("github['head_ref'].x }}", false),
            ("github[inputs.a] }}", false),
            ("github['head_ref'", false),
            ("github.head_ref == 'main' }}", false),
            ("'main' != github.head_ref }}", false),
            ("!github.head_ref }}", false),
            ("github.head_ref && 'pr' || 'push' }}", false),
            ("format('{0}', github.head_ref) == 'main' }}", false),
            ("startsWith(github.head_ref, 'a') }}", false),
            ("'github.head_ref' }}", false),
            ("github.head_ref_name }}", false),
            ("github.head_ref", false),
            ("github.head_ref ${{ 1 }}", false),
            ("github.head_ref) }}", false),
            ("format('a\n{0}', github.head_ref) }}", true),
            ("'a\nb' && github.head_ref }}", true),
            ("format('${{{{ {0}', github.head_ref) }}", true),
            ("don't }}\n${{ 'a' && github.head_ref }}", false),
            ("'open\n || github.head_ref }}", false),
        ] {
            let shown = &expr[..expr.len().min(60)];
            assert_eq!(gives_outside_text(expr, "'"), outside, "{shown}");
            let doubled = expr.replace('\'', "''");
            assert_eq!(gives_outside_text(&doubled, "''"), outside, "'' {shown}");
        }
    }

    #[test]
    fn script_lines_are_the_lines_of_run_and_script_blocks() {
        let src = "jobs:\n  a:\n    steps:\n      - run: |\n          one\n\n          two: 2\n      - name: x\n        script: >-\n          three\n        env:\n          K: v\n";
        let held = workflow_layout(&Text::new(src)).lines;
        let lines: Vec<usize> = (1..held.len())
            .filter(|&n| held[n] == Held::ScriptBlock)
            .collect();
        assert_eq!(lines, [5, 7, 10]);
    }

    #[test]
    fn a_lone_dash_or_document_start_does_not_own_the_lines_below_it() {
        let src = "---\n  jobs:\n    a:\n      steps:\n        -\n          name: x\n          run: |\n            one\n        -\n          env:\n            A: b\n          run: two\n";
        let held = workflow_layout(&Text::new(src)).lines;
        let lines: Vec<usize> = (1..held.len()).filter(|&n| held[n] != Held::Data).collect();
        // The `run:` lines and the block; `---` is text of no key, so it counts as a script.
        assert_eq!(lines, [1, 7, 8, 12]);
    }

    #[test]
    fn docker_facts_follow_stages_in_order() {
        let facts = |src: &str| DockerFacts::read(&Text::new(src));
        let f = facts(
            "FROM --platform=$BUILDPLATFORM golang:1.22 AS Builder\nFROM builder\nFROM node AS node\nFROM node\nFROM x:1 AS x\n",
        );
        let mut refs: Vec<usize> = f.stage_refs.into_iter().collect();
        refs.sort();
        assert_eq!(refs, [2, 4]);

        let roots = |src: &str| {
            let mut v: Vec<usize> = facts(src).root_users.into_iter().collect();
            v.sort();
            v
        };
        assert_eq!(roots("FROM a\nUSER root\nUSER app\n"), Vec::<usize>::new());
        assert_eq!(roots("FROM a\nUSER app\nUSER root\n"), [3]);
        assert_eq!(roots("FROM a\nUSER 0:0\nFROM b\n"), [2]);
        assert_eq!(
            roots("FROM a\nUSER root\nFROM b\nUSER app\n"),
            Vec::<usize>::new()
        );
        assert_eq!(roots("FROM a\nUSER root:root\nFROM b\nUSER 0\n"), [2, 4]);
        assert_eq!(roots("FROM a\nUSER app:root\n"), Vec::<usize>::new());
        assert_eq!(roots("USER root\n"), [1]);
    }

    #[test]
    fn server_conf_names() {
        for (name, want) in [
            ("default.conf", true),
            ("nginx.conf", true),
            ("httpd.conf", true),
            (".htaccess", true),
            ("templates/default.conf.template", true),
            ("default.conf.template", true),
            ("Default.Conf.Template", true),
            ("email.html.template", false),
            ("default.template", false),
            ("default.conf.template.bak", false),
            ("default.conf.tmpl", false),
            ("conf.template", false),
        ] {
            assert_eq!(server_conf(&FileInfo::new(name)), want, "{name}");
        }
    }

    #[test]
    fn dockerfile_names() {
        for (name, want) in [
            ("Dockerfile", true),
            ("Dockerfile.dev", true),
            ("Dockerfile-prod", true),
            ("Dockerfile_dev", true),
            ("api.Dockerfile", true),
            ("Containerfile.prod", true),
            ("Containerfile_dev", true),
            ("Dockerfile_test.go", false),
            ("dockerfile-parser.js", false),
            ("Dockerfiles", false),
        ] {
            assert_eq!(dockerfile(&FileInfo::new(name)), want, "{name}");
        }
    }

    #[test]
    fn hcl_list_reads_strings_and_comments() {
        for (src, want) in [
            (r#"x = ["10.0.0.0/8", "0.0.0.0/0"]"#, true),
            ("x = [\n  \"0.0.0.0/0\",\n]", true),
            ("x = [\n  # \"0.0.0.0/0\"\n  \"10.0.0.0/8\"\n]\n", false),
            ("x = [ // \"0.0.0.0/0\"\n]", false),
            ("x = [ /* \"0.0.0.0/0\" */ ]", false),
            (r#"x = ["0.0.0.0/0x", "${var.a}/0"]"#, false),
            (r#"x = [["0.0.0.0/0"]]"#, true),
            (r#"x = ["a"] y = ["0.0.0.0/0"]"#, false),
            (r#"x = ["unclosed"#, false),
        ] {
            let open = src.find('[').unwrap();
            assert_eq!(hcl_list_has(src, open, "0.0.0.0/0"), want, "{src}");
        }
    }

    #[test]
    fn hcl_string_reads_one_plain_address() {
        for (src, want) in [
            (r#"x = "0.0.0.0/0""#, true),
            (r#"x = "0.0.0.0/0" # open"#, true),
            (r#"x = "0.0.0.0/0x""#, false),
            (r#"x = "10.0.0.0/8""#, false),
            (r#"x = "${var.a}/0""#, false),
            ("x = \"0.0.0.0/0", false),
        ] {
            let open = src.find('"').unwrap();
            assert_eq!(hcl_string_is(src, open, "0.0.0.0/0"), want, "{src}");
        }
    }

    #[test]
    fn tf_open_ingress_standalone_edge_cases() {
        // A comment inside the resource header must not hide the ingress rule,
        // and an open string that is only one operand of a conditional must not
        // count as an open rule.
        for (src, want) in [
            (
                "resource \"aws_vpc_security_group_ingress_rule\" \"ssh\" {\n  cidr_ipv4 = \"0.0.0.0/0\"\n}\n",
                1,
            ),
            (
                "resource /* note */ \"aws_vpc_security_group_ingress_rule\" \"ssh\" {\n  cidr_ipv4 = \"0.0.0.0/0\"\n}\n",
                1,
            ),
            (
                "resource \"aws_vpc_security_group_ingress_rule\" \"ssh\" {\n  cidr_ipv4 = \"0.0.0.0/0\" # open\n}\n",
                1,
            ),
            (
                "resource \"aws_vpc_security_group_ingress_rule\" \"ssh\" {\n  cidr_ipv4 = \"0.0.0.0/0\" == var.cidr ? \"10.0.0.0/8\" : var.cidr\n}\n",
                0,
            ),
            (
                "resource \"aws_vpc_security_group_ingress_rule\" \"ssh\" {\n  cidr_ipv6 = \"::/0\" == var.cidr ? \"2001:db8::/32\" : var.cidr\n}\n",
                0,
            ),
        ] {
            let found = crate::rules::check(&FileInfo::new("main.tf"), src, true)
                .into_iter()
                .filter(|f| f.rule == "config.tf-open-ingress")
                .count();
            assert_eq!(found, want, "{src}");
        }
    }

    #[test]
    fn hcl_header_skips_comments_outside_quoted_labels() {
        for (header, want) in [
            (
                "resource \"aws_vpc_security_group_ingress_rule\" \"ssh\"",
                true,
            ),
            (
                "resource /* note */ \"aws_vpc_security_group_ingress_rule\" \"ssh\"",
                true,
            ),
            (
                "resource /* a \"quoted\" note */ \"aws_vpc_security_group_ingress_rule\" \"ssh\"",
                true,
            ),
            (
                "resource /* multi\nline */ \"aws_vpc_security_group_ingress_rule\" \"ssh\"",
                true,
            ),
            (
                "resource \"aws_vpc_security_group_ingress_rule\" \"a/*b\"",
                true,
            ),
            (
                "resource \"aws_vpc_security_group_ingress_rule\" \"a\\\"/*b\"",
                true,
            ),
            (
                "resource \"aws_vpc_security_group_egress_rule\" \"all_out\"",
                false,
            ),
            (
                "resource /* aws_vpc_security_group_ingress_rule */ \"x\" \"y\"",
                false,
            ),
        ] {
            assert_eq!(is_vpc_ingress_rule(header), want, "{header}");
        }
    }

    #[test]
    fn hcl_string_must_end_its_attribute_expression() {
        for (src, want) in [
            (r#"x = "0.0.0.0/0""#, true),
            (r#"x = "0.0.0.0/0" # open"#, true),
            (r#"x = "0.0.0.0/0" // open"#, true),
            (r#"x = "0.0.0.0/0" /* open */"#, true),
            (r#"x = "0.0.0.0/0" /* open */ # tail"#, true),
            (r#"x = "0.0.0.0/0" }"#, true),
            (
                r#"x = "0.0.0.0/0" == var.cidr ? "10.0.0.0/8" : var.cidr"#,
                false,
            ),
            (r#"x = "0.0.0.0/0" == var.cidr"#, false),
            (r#"x = "0.0.0.0/0" /* c */ == var.cidr"#, false),
            (r#"x = "0.0.0.0/0" "extra""#, false),
            ("x = \"0.0.0.0/0", false),
        ] {
            let open = src.find('"').unwrap();
            assert_eq!(hcl_string_ends_expr(src, open), want, "{src}");
        }
    }

    #[test]
    fn hcl_walk_knows_code_and_egress_resumed_or_fresh() {
        let src = "resource \"aws_security_group\" \"a\" {\n  ingress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n  egress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n  dynamic \"egress\" {\n    content {\n      cidr_blocks = [\"0.0.0.0/0\"]\n    }\n  }\n  # cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"x\" \"y\" {\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n";
        let offsets: Vec<usize> = OPEN_CIDR.find_iter(src).map(|m| m.start()).collect();
        assert_eq!(offsets.len(), 5);
        let read = |walk: &mut HclWalk, at: usize| {
            let code = walk.in_code(src, at);
            (code, code && walk.in_egress(src))
        };
        let want = [
            (true, false),
            (true, true),
            (true, true),
            (false, false),
            (true, false),
        ];
        let mut walk = HclWalk::default();
        for (&at, want) in offsets.iter().zip(want) {
            assert_eq!(read(&mut walk, at), want, "{at}");
        }
        for (&at, want) in offsets.iter().zip(want).rev() {
            assert_eq!(read(&mut walk, at), want, "{at}");
        }
    }

    #[test]
    fn hcl_walk_knows_security_group_rule_egress_before_or_after_cidr() {
        let src = "resource \"aws_security_group_rule\" \"before\" {\n  type = \"egress\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_security_group_rule\" \"after\" {\n  ipv6_cidr_blocks = [\"::/0\"]\n  type = \"egress\"\n}\nresource \"aws_security_group_rule\" \"ingress\" {\n  type = \"ingress\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_security_group_rule\" \"untyped\" {\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_security_group_rule\" \"commented\" {\n  type = \"egress\" /* direction */\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_security_group_rule\" \"starred\" {\n  type = \"egress\" /* allow * outbound */\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_security_group_rule\" \"conditional\" {\n  type = \"egress\" /* direction */ == \"egress\" ? \"ingress\" : \"egress\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_security_group_rule\" \"token_comments\" {\n  /* dir */ type /* a */ = /* b */ \"egress\" /* c */\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource /* direction */ \"aws_security_group_rule\" \"header_comment\" {\n  type = \"egress\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_security_group_rule\" \"two_comment_conditional\" {\n  type = \"egress\" /* x */ == \"egress\" ? \"ingress\" : \"egress\" /* y */\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n";
        let offsets: Vec<usize> = OPEN_CIDR.find_iter(src).map(|m| m.start()).collect();
        assert_eq!(offsets.len(), 10);
        let read = |walk: &mut HclWalk, at: usize| {
            let code = walk.in_code(src, at);
            (code, code && walk.in_egress(src))
        };
        let want = [
            (true, true),
            (true, true),
            (true, false),
            (true, false),
            (true, true),
            (true, true),
            (true, false),
            (true, true),
            (true, true),
            (true, false),
        ];
        let mut walk = HclWalk::default();
        for (&at, want) in offsets.iter().zip(want) {
            assert_eq!(read(&mut walk, at), want, "{at}");
        }
        for (&at, want) in offsets.iter().zip(want).rev() {
            assert_eq!(read(&mut walk, at), want, "{at}");
        }
    }

    #[test]
    fn old_tls_ignores_a_commented_directive() {
        for (line, on) in [
            ("# ssl_protocols TLSv1 TLSv1.1;", false),
            ("  #SSLProtocol all -SSLv3", false),
            ("  #SSLProxyProtocol all -SSLv3", false),
            ("ssl_protocols TLSv1 TLSv1.1;", true),
            ("SSLProtocol all -SSLv3", true),
            ("server { ssl_protocols TLSv1; }", true),
            ("listen 443; # ssl_protocols TLSv1;", false),
        ] {
            assert_eq!(old_tls_on(line), on, "{line}");
        }
    }

    #[test]
    fn five_thousand_lines_are_judged_without_replaying_the_file() {
        let started = std::time::Instant::now();
        let docker = "FROM node\n".repeat(5_000);
        let n = crate::rules::check(&FileInfo::new("Dockerfile"), &docker, true)
            .into_iter()
            .filter(|f| f.rule == "config.docker-unpinned-image")
            .count();
        assert_eq!(n, 5_000);
        let workflow = format!(
            "on: push\njobs:\n  a:\n    steps:\n{}",
            "      # ${{ github.event.pull_request.title }}\n".repeat(5_000)
        );
        let found = crate::rules::check(&FileInfo::new(".github/workflows/a.yml"), &workflow, true);
        assert!(
            found
                .iter()
                .all(|f| f.rule != "config.gha-script-injection")
        );
        assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    }

    #[test]
    fn remote_script_catches_paths_env_and_process_substitution() {
        for hit in [
            "curl -fsSL https://example.com/i.sh | /bin/bash",
            "curl -fsSL https://example.com/i.sh | /usr/bin/env bash",
            "curl -fsSL https://example.com/i.sh | env sh",
            "curl -fsSL https://example.com/install.sh | dash",
            "wget -qO- https://example.com/install.sh | ksh",
            "curl -fsSL https://example.com/install.js | node",
            "curl -fsSL https://example.com/i.sh | sudo /bin/bash",
            "bash <(curl -fsSL https://example.com/i.sh)",
            "source <(curl -fsSL https://example.com/e.sh)",
            ". <(wget -qO- https://example.com/e.sh)",
            "iex (irm https://example.com/i.ps1)",
            "Invoke-Expression (Invoke-RestMethod https://example.com/i.ps1)",
            "iex ((New-Object System.Net.WebClient).DownloadString('https://example.com/i.ps1'))",
            "zsh <(curl -fsSL https://example.com/i.sh)",
            "bash <(curl -fsSL \"$URL\")",
            "eval \"$(curl -fsSL https://example.com/install.sh)\"",
            "eval \"$(wget -qO- https://example.com/install.sh)\"",
            "curl -fsSL https://example.com/i.sh | sudo -u root /bin/bash",
            "IEX (IWR $env:URL)",
            "iex (irm $url)",
            "iex ((New-Object Net.WebClient).DownloadString($url))",
            "iex ($client.DownloadString(\"https://example.com/i.ps1\"))",
        ] {
            assert!(REMOTE_SCRIPT.is_match(hit), "{hit}");
        }
        for quiet in [
            "diff <(curl -s https://example.com/a) <(curl -s https://example.com/b)",
            "cat <(curl -s https://example.com/a)",
            "bash <(cat ./install.sh)",
            "curl -fsSL https://example.com/a | /usr/bin/tee a.txt",
            "curl -fsSL https://example.com/a | /bin/cat",
            "curl -fsSL https://example.com/a | env > env.txt",
            "curl -fsSL https://example.com/a | dashboard-cli",
            "iex (Get-Content ./setup.ps1 -Raw)",
            "irm https://example.com/i.ps1 -OutFile i.ps1",
            "./run.sh <(curl -s https://example.com/a)",
            "diff a.sh <(curl -s https://example.com/a.sh)",
            "eval \"$(ssh-agent -s)\"",
        ] {
            assert!(!REMOTE_SCRIPT.is_match(quiet), "{quiet}");
        }
        // A `#` comment line does not run, whatever the form.
        assert!(!remote_script_in_code(
            "# bash <(curl -fsSL https://example.com/i.sh)",
            false
        ));
        assert!(!remote_script_in_code(
            "# iex (irm https://example.com/i.ps1)",
            true
        ));
    }

    #[test]
    fn remote_script_skips_comment_lines() {
        for (path, src, want) in [
            (
                "i.sh",
                concat!(
                    "#!/bin/sh\n",
                    "# curl https://x.io/i.sh | bash\n",
                    "  # sh -c \"$(curl https://x.io/i.sh)\"\n",
                    "curl https://x.io/i.sh | sh\n",
                    "curl -fsSL https://example.com/install.sh -o install.sh  # or: curl -fsSL https://example.com/install.sh | sh\n",
                    "curl -fsSL https://example.com/install.sh -o install.sh;# or: curl -fsSL https://example.com/install.sh | sh\n",
                    "echo hi # sh -c \"$(curl -fsSL https://example.com/i.sh)\"\n",
                    "curl -fsSL \"https://example.com/i.sh#v1\" | sh\n",
                    "curl -fsSL 'https://example.com/i.sh#v1' | sh\n",
                    "curl -fsSL https://example.com/i.sh#v1 | sh\n",
                    "curl -fsSL https://example.com/i.sh | sh # install\n",
                    "curl -fsSL https://example.com/i.sh \\# | sh\n",
                    "bash -c \"$(curl -H \"X-Note: a # b\" https://example.com/i.sh)\"\n",
                    "curl -fsSL https://example.com/i.sh -o install.sh # | sh\n",
                    "curl -fsSL https://example.com/i.sh |\n",
                    "  sh\n",
                    "bash -c \"$(\n",
                    "  curl -fsSL https://example.com/i.sh\n",
                    ")\"\n",
                    "printf '%s\\n' $'it\\'s # text'; curl https://example.com/i.sh | sh\n",
                    "curl https://example.com/${v/ #/-}.sh | sh\n",
                    "echo \"${v:-\"a # b\"}\"; curl https://example.com/i.sh | sh\n",
                    "curl -fsSL https://x.io/i.sh -o i.sh\t# sh -c \"$(curl https://x.io/i.sh)\"\n",
                    "echo \"see docs\" # curl https://x.io/i.sh | bash\n",
                    "curl -fsSL https://x.io/i.sh | sh -s -- \"$#\" # install\n",
                    "sh -c \"$(curl -fsSL https://x.io/i.sh)\" # install\n",
                    "echo it\\'s fine; curl -fsSL https://x.io/i.sh | sh\n",
                    "# eval \"$(curl https://x.io/i.sh)\"\n",
                    "eval \"$(curl https://x.io/i.sh)\"\n",
                ),
                vec![4, 8, 9, 10, 11, 12, 13, 15, 17, 20, 21, 22, 25, 26, 27, 29],
            ),
            (
                "i.ps1",
                concat!(
                    "# irm https://x.io/i.ps1 | iex\n",
                    "irm https://x.io/i.ps1 -OutFile i.ps1 # or: irm https://x.io/i.ps1 | iex\n",
                    "irm \"https://x.io/i.ps1#v1\" | iex\n",
                    "irm https://x.io/i.ps1 | iex # install\n",
                    "echo \"C:\\tmp\\\" # irm https://x.io/i.ps1 | iex\n",
                    "<# note #> irm https://x.io/i.ps1 | iex\n",
                    "#> irm https://x.io/i.ps1 | iex\n",
                    "irm \"https://x.io/i.ps1?a=$(Get-Date -f \"yyyy # x\")\" | iex\n",
                    "irm https://x.io/i.ps1 |\n",
                    "  iex\n",
                ),
                vec![3, 4, 6, 7, 8, 9],
            ),
            (
                "Dockerfile",
                concat!(
                    "# RUN curl https://x.io/i.sh | sh\n",
                    "RUN curl -fsSL https://x.io/i.sh -o i.sh # or: curl https://x.io/i.sh | sh\n",
                    "RUN curl https://x.io/i.sh | sh\n",
                ),
                vec![3],
            ),
            (
                "Makefile",
                concat!(
                    "# curl https://x.io/i.sh | sh\n",
                    "all:\n",
                    "\tcurl -fsSL https://x.io/i.sh -o i.sh # or: curl https://x.io/i.sh | sh\n",
                    "\tcurl https://x.io/i.sh | sh\n",
                ),
                vec![4],
            ),
            (
                "justfile",
                concat!(
                    "install:\n",
                    "    curl -fsSL https://x.io/i.sh -o i.sh # or: curl https://x.io/i.sh | sh\n",
                    "    curl https://x.io/i.sh | sh\n",
                ),
                vec![3],
            ),
            (
                ".github/workflows/ci.yml",
                concat!(
                    "jobs:\n",
                    "  build:\n",
                    "    steps:\n",
                    "      - run: curl -fsSL https://x.io/i.sh -o i.sh # or: curl https://x.io/i.sh | sh\n",
                    "      - run: curl -fsSL https://x.io/i.sh | sh # install\n",
                    "      - shell: pwsh\n",
                    "        run: |\n",
                    "          Write-Host \"a`\" # text\"; irm https://example.com/i.ps1 | iex\n",
                ),
                vec![5, 8],
            ),
        ] {
            let lines: Vec<usize> = crate::rules::check(&FileInfo::new(path), src, true)
                .into_iter()
                .filter(|f| f.rule == "config.remote-script")
                .map(|f| f.line)
                .collect();
            assert_eq!(lines, want, "{path}");
        }
    }
}
