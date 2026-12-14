use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::{FileInfo, Rule};
use crate::{Family, Severity};

fn js(f: &FileInfo) -> bool {
    f.ext_in(&[
        "js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "vue", "svelte", "html", "htm",
        "astro",
    ])
}
fn py(f: &FileInfo) -> bool {
    f.ext_in(&["py", "pyw", "pyi"])
}
fn go(f: &FileInfo) -> bool {
    f.ext == "go"
}
fn rust(f: &FileInfo) -> bool {
    f.ext == "rs"
}
fn jvm(f: &FileInfo) -> bool {
    f.ext_in(&["java", "kt", "kts", "scala", "sc", "groovy"])
}
fn java(f: &FileInfo) -> bool {
    f.ext == "java"
}
fn kotlin(f: &FileInfo) -> bool {
    f.ext_in(&["kt", "kts"])
}
fn scala(f: &FileInfo) -> bool {
    f.ext_in(&["scala", "sc"])
}
fn php(f: &FileInfo) -> bool {
    f.ext_in(&["php", "phtml", "php5"])
}
fn rb(f: &FileInfo) -> bool {
    f.ext_in(&["rb", "erb", "haml"])
}
fn cs(f: &FileInfo) -> bool {
    f.ext_in(&["cs", "cshtml", "razor"])
}
fn sql(f: &FileInfo) -> bool {
    f.ext == "sql"
}
fn vue_svelte(f: &FileInfo) -> bool {
    f.ext_in(&["vue", "svelte", "html", "htm"])
}
fn django_settings(f: &FileInfo) -> bool {
    f.name == "settings.py"
}
fn code(f: &FileInfo) -> bool {
    js(f) || py(f) || go(f) || jvm(f) || php(f) || rb(f) || cs(f)
}
fn js_py(f: &FileInfo) -> bool {
    js(f) || py(f)
}

macro_rules! kw {
    () => {
        kw!(".", r"\s")
    };
    ($ch:expr, $ws:expr) => {
        concat!(
            r"(?i:select",
            $ws,
            $ch,
            "+?",
            $ws,
            r"from\b|insert",
            $ws,
            r"+into\b|update",
            $ws,
            r"+\w+(?:\.\w+)*(?:(?:",
            $ws,
            r"+as)?",
            $ws,
            r"+\w+)?",
            $ws,
            r"+set\b|delete",
            $ws,
            r"+from\b)"
        )
    };
}

macro_rules! go_verb {
    () => {
        r"%[+#\- 0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[svq]"
    };
}

macro_rules! go_sqli_body {
    ($ch:literal, $ws:literal) => {
        concat!(
            "(?:",
            kw!($ch, $ws),
            $ch,
            "*",
            go_verb!(),
            r"|(?i:select)",
            $ws,
            $ch,
            "*",
            go_verb!(),
            $ch,
            "*?",
            $ws,
            r"(?i:from\b)|(?i:update)",
            $ws,
            r"+(?:\w+\.)*",
            go_verb!(),
            r"(?:\.(?:\w+|",
            go_verb!(),
            r"))*(?:(?:",
            $ws,
            r"+(?i:as))?",
            $ws,
            r"+\w+)?",
            $ws,
            r"+(?i:set\b))"
        )
    };
}

macro_rules! dq {
    () => {
        r#"(?:[^"\\\n]|\\.)"#
    };
    (multiline) => {
        r#"(?:[^"\\]|\\.)"#
    };
}

macro_rules! sq {
    () => {
        r#"(?:[^'\\\n]|\\.)"#
    };
    (multiline) => {
        r#"(?:[^'\\]|\\.)"#
    };
}

// Body of a triple-quoted string (`"""..."""`): a `"` is fine inside as long as
// it is not the start of the closing `"""` — one `"` or `""` followed by any
// other character. The closing quotes stop the body because the next character
// is itself a quote. No look-around: the `regex` crate does not support it.
macro_rules! tq {
    () => {
        r#"(?:[^"]|"{1,2}(?:[^"]|$))"#
    };
}

// Like `kw!`, but for a triple-quoted body. Two slots differ:
// - Right after `select`, a real space is required (`$ws`), so a word that
//   merely starts with a keyword ("Selected ...") does not match.
// - Between the body and `from`, an optional closing quote plus a space is
//   required: `tq!` eats the character after an interior closing quote
//   (the space after `"id"`), so the body can end at the quote and this
//   slot supplies the space. A bare space is not enough on its own: with
//   the body allowed to end anywhere, `$from` or `$dateFrom` would match
//   (`from` preceded by `$` or a letter). The `*?` body also covers
//   `SELECT "" FROM`. Every other slot takes `\s`.
macro_rules! kw_tq {
    ($ch:expr, $ws:expr) => {
        concat!(
            r"(?i:select",
            $ws,
            $ch,
            "*?",
            r#""{0,2}"#,
            $ws,
            r"from\b|insert",
            r"\s",
            r"+into\b|update",
            r"\s",
            r"+\w+(?:\.\w+)*(?:(?:",
            r"\s",
            r"+as)?",
            r"\s",
            r"+\w+)?",
            r"\s",
            r"+set\b|delete",
            r"\s",
            r"+from\b)"
        )
    };
}

macro_rules! esc_ws {
    () => {
        r"(?:\s|\\[nrt])"
    };
}

macro_rules! sql_op {
    () => {
        r"(?:[=<>]|\b(?i:like|in)\b)"
    };
}

macro_rules! js_sql_clause {
    () => {
        r"\.(?:whereRaw|orWhereRaw|havingRaw|orHavingRaw|orderByRaw|groupByRaw|joinRaw|selectRaw|fromRaw|raw|literal|where|andWhere|orWhere|having|andHaving|orHaving)"
    };
}

macro_rules! sql_concat {
    ($dq:expr, $sq:expr, $join:expr, $value:expr) => {
        concat!(
            r#""\s*"#,
            kw!($dq, esc_ws!()),
            $dq,
            r#"*"\s*"#,
            $join,
            r"\s*",
            $value,
            r#"|'\s*"#,
            kw!($sq, esc_ws!()),
            $sq,
            r#"*'\s*"#,
            $join,
            r"\s*",
            $value
        )
    };
}

macro_rules! sql_clause_concat {
    ($methods:expr, $dq:expr, $sq:expr, $join:expr, $value:expr) => {
        concat!(
            $methods,
            r#"\(\s*(?:""#,
            $dq,
            "*?",
            sql_op!(),
            $dq,
            r#"*"|'"#,
            $sq,
            "*?",
            sql_op!(),
            $sq,
            r#"*')\s*"#,
            $join,
            r"\s*",
            $value
        )
    };
}

// A query split across two one-line literals joined by `+ ident +`:
// `"SELECT " + cols + " FROM users WHERE id = " + uid`. Each keyword stays
// inside one literal, so the match cannot wander across lines the way `(?s)`
// would let it. The joins use horizontal whitespace only: a `+` wrapped over
// a line break is a different shape, deliberately NOT matched here.
macro_rules! sql_join {
    ($q:expr, $body:expr, $join:expr, $value:expr) => {
        concat!(
            $q,
            r"\s*(?i:select)",
            esc_ws!(),
            $body,
            r"*",
            $q,
            r"[ \t]*",
            $join,
            r"[ \t]*",
            $value,
            r"\w*[ \t]*",
            $join,
            r"[ \t]*",
            $q,
            $body,
            r"*?(?i:from)\b",
            $body,
            r"*",
            $q,
            r"[ \t]*",
            $join,
            r"[ \t]*",
            $value
        )
    };
}

macro_rules! rule {
    ($id:literal, $sev:ident, $files:ident, $pat:expr, $unless:expr, $msg:expr, $fix:expr) => {
        Rule {
            id: $id,
            family: Family::Code,
            severity: Severity::$sev,
            files: $files,
            pattern: $pat,
            unless: $unless,
            message: $msg,
            fix: $fix,
        }
    };
}

const SQLI_MSG: &str = "A SQL query is built from variables by string formatting, so input can change the query (SQL injection).";
const SQLI_FIX: &str = "Use parameterized queries (placeholders like ?, $1 or %s passed separately) or the ORM's query builder.";
const SANITIZER: &str =
    r"(?i:purify|(?:\b|_)sanitiz|(?:\b|_)sanitis)|(?-i:[a-z0-9](?:Sanitiz|Sanitis))";
const SQLI_SAFE_JS: &str =
    r"\b(?:parseInt|parseFloat|Number|escapeIdentifier|escapeLiteral|escapeId)\s*\(|\.escape\s*\(";
const SQLI_SAFE_GO: &str = r#"\bstrconv\.(?:Itoa|FormatInt|FormatUint)\(|\bpq\.Quote(?:Identifier|Literal)\(|\bpgx\.Identifier\b|\bstrings\.ReplaceAll\([^,]+,\s*(?:`"`|"\\"")\s*,\s*(?:`""`|"\\"\\"")\s*\)"#;
const SQLI_SAFE_PHP: &str = r"->quote\s*\(|\bquote(?:Single)?Identifier\s*\(";
const SQLI_SAFE_RB: &str = r"\bquote(?:_column_name|_table_name|_identifier)?\s*\(|\.to_i\b|\bInteger\s*\(|\bsanitize_sql\w*\s*\(";
const CMD_MSG: &str =
    "A shell command is built from variables, so input can run other commands (command injection).";
const CMD_FIX: &str = "Call the program directly with an argument list (no shell), and validate the input against an allow list.";
const DESER_MSG: &str =
    "Untrusted data is deserialized with a format that can run code or build arbitrary objects.";
const DESER_FIX: &str = "Use a data-only format such as JSON, or a safe loader, and never deserialize input from users or the network.";

pub static RULES: &[Rule] = &[
    rule!(
        "code.xss-inner-html",
        Medium,
        js,
        r"\.(?:(?:inner|outer)HTML\s*\+?=[^=]|insertAdjacentHTML\s*\()",
        Some(
            r#"(?:^\.(?:inner|outer)HTML\s*\+?=\s*(?:(?:''|""|``|'(?:\\.|[^'\\$+])*'|"(?:\\.|[^"\\$+])*"|`(?:\\.|[^`\\$]|\$+(?:\\.|[^`${\\]))*\$*`)|(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)*(?:[A-Za-z0-9_$]*_)?(?i:purify|sanitize|dompurify)[\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\s*\((?:[^()'"`]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|\((?:[^()'"`]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)*\))*\))?)\s*(?:;|$|//)|^\.insertAdjacentHTML\s*\(\s*(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)\s*,\s*(?:(?:''|""|``|'(?:\\.|[^'\\$+])*'|"(?:\\.|[^"\\$+])*"|`(?:\\.|[^`\\$]|\$+(?:\\.|[^`${\\]))*\$*`)|(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)*(?:[A-Za-z0-9_$]*_)?(?i:purify|sanitize|dompurify)[\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\s*\((?:[^()'"`]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|\((?:[^()'"`]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)*\))*\))?)\s*\)\s*(?:;|$|//))"#,
        ),
        "HTML is written from a variable; if it holds user input, scripts run in the page (XSS).",
        "Use textContent for text, or sanitize the HTML with a library such as DOMPurify first."
    ),
    rule!(
        "code.xss-document-write",
        Medium,
        js,
        r"\bdocument\.write(?:ln)?\s*\(",
        None,
        "document.write puts raw HTML into the page; with user input this is XSS.",
        "Build elements with the DOM API and set textContent instead."
    ),
    rule!(
        "code.xss-dangerously-set-inner-html",
        Medium,
        js,
        r"dangerouslySetInnerHTML\s*=",
        Some(SANITIZER),
        "dangerouslySetInnerHTML renders raw HTML; with user content this is XSS.",
        "Render the text as children, or sanitize the HTML (DOMPurify) right where it is set."
    ),
    rule!(
        "code.xss-v-html",
        Medium,
        vue_svelte,
        r#"\bv-html\s*=|\{@html\s"#,
        Some(SANITIZER),
        "Raw HTML is rendered from a variable; with user content this is XSS.",
        "Use text interpolation, or sanitize the HTML before rendering it."
    ),
    rule!(
        "code.xss-reflected",
        Medium,
        php,
        r"(?:\b(?:echo|print)\s*\(?\s*|<\?=\s*)\$_(?:GET|POST|REQUEST|COOKIE)\b",
        None,
        "Request input is printed into the page without escaping (reflected XSS).",
        "Escape output with htmlspecialchars($value, ENT_QUOTES, 'UTF-8')."
    ),
    rule!(
        "code.xss-reflected",
        Medium,
        js,
        // Express: `res.send`, `res.write` or `res.end` (also on `response`, and after a call like
        // `.status(200)`) with a template literal that has a `${req.query|params|body...}` hole,
        // or a string joined to one with `+`. The request value has to open the hole or follow
        // the `+`, so `${escapeHtml(req.query.q)}` and `+ escape(req.query.q) +` stay quiet.
        r#"\b(?:res|response)\s*\.\s*(?:\w+\s*\([^()\n]*\)\s*\.\s*)*(?:send|write|end)\s*\(\s*(?:`(?:[^`\\]|\\.)*?\$\{\s*(?:req|request)\s*\.\s*(?:query|params|body)\b|(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")\s*\+\s*(?:(?:[^;\n,'"()]|'[^'\n]*'|"[^"\n]*"|\([^()\n]*\))*?\+\s*)?(?:req|request)\s*\.\s*(?:query|params|body)\b)"#,
        None,
        "Request input is sent in the page without escaping (reflected XSS).",
        "Render the page with a template engine that escapes output, or escape the value before sending it."
    ),
    rule!(
        "code.xss-reflected",
        Medium,
        java,
        r"\b[A-Za-z_$][\w$]*\s*\.\s*getWriter\s*\(\s*\)\s*\.\s*(?:print|println|printf|format|write|append)\s*\(|\b[a-z_$][\w$]*\s*\.\s*(?:print|println|printf|format|write|append)\s*\(",
        None,
        "Request input is printed into the page without escaping (reflected XSS).",
        "Encode the value for HTML before writing it (OWASP Java Encoder Encode.forHtml, Spring HtmlUtils.htmlEscape), or render it through a template that escapes by default."
    ),
    // PHP: request input joined into an `echo` or `print` with `.`, or interpolated into a
    // double-quoted string it prints. A value passed through `htmlspecialchars` first stays quiet.
    rule!(
        "code.xss-reflected",
        Medium,
        php,
        r#"\b(?:echo|print)\b[^;\n]*?\.\s*\$_(?:GET|POST|REQUEST|COOKIE)\b|\b(?:echo|print)\s*\(?\s*"[^"\n]*\{?\$_(?:GET|POST|REQUEST|COOKIE)\b"#,
        None,
        "Request input is printed into the page without escaping (reflected XSS).",
        "Escape output with htmlspecialchars($value, ENT_QUOTES, 'UTF-8')."
    ),
    // Go: request input written straight to the response writer with `fmt.Fprint*`,
    // `io.WriteString` or `w.Write([]byte(...))`. `html/template` escapes, so it is the safe form,
    // and a value passed through `html.EscapeString` stays quiet.
    rule!(
        "code.xss-reflected",
        Medium,
        go,
        r"\b(?:fmt\.Fprint(?:f|ln)?|io\.WriteString)\(\s*(?:w|rw|res|resp|writer)\s*,[^;\n]*?\b\w+\.(?:FormValue|PostFormValue|URL\.Query\(\)\.Get)\(|\b(?:w|rw|res|resp|writer)\.Write\(\s*\[\]byte\(\s*\w+\.(?:FormValue|PostFormValue|URL\.Query\(\)\.Get)\(",
        Some(r"\b(?:html\.EscapeString|template\.HTMLEscapeString)\("),
        "Request input is printed into the page without escaping (reflected XSS).",
        "Render HTML with html/template, which escapes values, or escape with html.EscapeString."
    ),
    // Python: a Django `HttpResponse`, or a Flask `make_response` / `Response`, whose body joins
    // request input to a literal with `+` or puts it in an f-string. A Flask view can also
    // return the string directly, so a bare `return` of the same forms counts too.
    rule!(
        "code.xss-reflected",
        Medium,
        py,
        r#"\b(?:HttpResponse|make_response|Response)\(\s*(?:['"][^'"\n]*['"]\s*\+\s*|f['"][^'"\n]*\{\s*)request\.(?:GET|POST|args|form|values)\b|\breturn\s+(?:f['"][^'"\n]*\{\s*|['"][^'"\n]*['"]\s*\+\s*)request\.(?:args|form|values)\b"#,
        None,
        "Request input is printed into the page without escaping (reflected XSS).",
        "Render the page with a template, which escapes values, or escape with django.utils.html.escape / markupsafe.escape."
    ),
    rule!(
        "code.xss-raw-html",
        Medium,
        rb,
        r"\braw\s*\(?\s*@|\.html_safe\b|<%==\s*\(?\s*@",
        None,
        "A value is marked as safe HTML, so Rails will not escape it (XSS if it holds user input).",
        "Let Rails escape it, or sanitize it with the sanitize helper."
    ),
    rule!(
        "code.eval",
        High,
        code,
        r"(?m)(?:^|[^\w.$\n])eval\s*\(|\b(?:window|globalThis|global)\.eval\s*\(|\bnew\s+Function\s*\(",
        Some(r#"^new\s+Function\s*\(\s*(?:(?:'[^']*'|"[^"]*")\s*,?\s*)+\)"#),
        "Code is evaluated from a string at run time; if any part comes from input, an attacker can run code.",
        "Remove eval. Parse data with JSON.parse / json.loads, or map allowed inputs to functions."
    ),
    // Ruby: `eval` without parentheses (`eval params[:expr]`) and the string forms of
    // `instance_eval` / `class_eval` / `module_eval` run a string as code the way `eval(...)`
    // does. The block forms (`instance_eval { ... }`, `class_eval do ... end`) run no string
    // and stay quiet, as does `eval(...)` here (the rule above already reports it).
    rule!(
        "code.eval",
        High,
        rb,
        r"(?:(?m:^)|[^\w.$\n])eval[ \t]+[^\s({#]|\b(?:instance|class|module)_eval\s*\(\s*[^)\s]",
        None,
        "Code is evaluated from a string at run time; if any part comes from input, an attacker can run code.",
        "Remove eval. Parse data with JSON.parse / json.loads, or map allowed inputs to functions."
    ),
    // Node's `vm` module runs a string as JavaScript the way `eval` does, and the Node docs say it
    // is not a security mechanism. `vm.createContext` and `vm.isContext` run no code and stay quiet.
    rule!(
        "code.eval",
        High,
        js,
        r"\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(",
        None,
        "Code is evaluated from a string at run time; if any part comes from input, an attacker can run code.",
        "Do not run input with the vm module. Parse data with JSON.parse, or map allowed inputs to functions."
    ),
    // A string first argument to `setTimeout` / `setInterval` is compiled and run like `eval`.
    // Only a string that is built (`"show(" + id + ")"`, a template with `${...}`) counts; a
    // function, or a fixed string, stays quiet.
    rule!(
        "code.eval",
        High,
        js,
        r#"(?:^|[^\w.$]|\b(?:window|globalThis|global|self)\.)(?:setTimeout|setInterval)\s*\(\s*(?:["'][^"'\n]*["']\s*\+|`[^`\n]*\$\{)"#,
        None,
        "Code is evaluated from a string at run time; if any part comes from input, an attacker can run code.",
        "Pass a function instead of a string: setTimeout(() => show(id), 100)."
    ),
    // Python's `exec` runs a whole block of code from a string, the way `eval` runs one
    // expression. Only Python: in JavaScript and Ruby a bare `exec(` is a process call, which
    // `code.command-injection` already covers.
    //
    // The line is read from its start so the text before the call says whether it is code: a
    // quoted span is consumed whole, so `exec(` inside one (`s = "exec("`, `compile(src, "x",
    // "exec")`, `hint = "use exec(code)"`) is never a candidate. The spans are escape-aware, or
    // an escaped quote (`print("a\"b")`) would end the span early and hide a real call after it.
    // A `unless` cannot do this job, because `code.eval` is a LINE_TAIL rule: its scope starts at
    // the match, so the opening quote is already gone, and a `"exec(` further along the line
    // would silence a real call before it. The guard still keeps a method named `exec`
    // (`runner.exec(...)`) quiet.
    rule!(
        "code.eval",
        High,
        py,
        r#"(?m)^(?:[^"'\\\n]*|\\.|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')*?(?:^|[^\w.$"'\\\n])exec\s*\("#,
        // `def exec(self, cmd):` declares a method; the space before `exec` would otherwise
        // satisfy the guard and the declaration would be reported as a call. The exception names
        // `exec` itself, so a real call elsewhere on a `def` line (`def handler(): exec(code)`)
        // and one in a default argument are still reported.
        Some(r"^(?:async\s+)?def\s+exec\s*\("),
        "Code is evaluated from a string at run time; if any part comes from input, an attacker can run code.",
        "Remove exec. Parse data with JSON.parse / json.loads, or map allowed inputs to functions."
    ),
    rule!(
        "code.command-injection",
        High,
        js,
        r#"(?m)(?:^|[^.\w\n]|\b(?:child_process|childProcess|cp)\.)(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)"#,
        None,
        CMD_MSG,
        CMD_FIX
    ),
    // `spawn`, `spawnSync`, `execFile` and `execFileSync` hand the whole command to a shell
    // when `{ shell: true }` is passed, so a request value in it can run other commands the
    // way `exec` already does. The option has to sit on the same line as the call, and the
    // search for it stops at the call's own closing parenthesis: without that, a
    // `spawn(..., { shell: false });` on the same line as an unrelated `{ shell: true }` was
    // reported. Quoted strings are consumed as units first, so a `)` inside one
    // (`["--format=%h)"]`) does not end the call; without that the case was missed. The regex
    // crate cannot match balanced parentheses, so a call inside the argument list
    // (`spawn(getCmd(), {shell: true})`) is read as one non-nested pair, and an unbalanced `)`
    // or a `;` ends the search. The key may be quoted, which enables the shell exactly as the
    // bare key does.
    rule!(
        "code.command-injection",
        High,
        js,
        r#"(?m)(?:^|[^.\w\n]|\b(?:child_process|childProcess|cp)\.)(?:spawn|spawnSync|execFile|execFileSync)\s*\((?:[^()"'\\\n]|\\.|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`|\((?:[^()"'\\\n]|\\.|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`|\((?:[^()"'\\\n]|\\.|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`)*\))*\))*?["']?shell["']?\s*:\s*true\b"#,
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        High,
        py,
        r#"\bshell\s*=\s*True|\b(?:os\.(?:system|popen)|subprocess\.(?:getoutput|getstatusoutput)|asyncio\.create_subprocess_shell)\s*\(\s*(?:f["']|[A-Za-z_]|["'][^"']*["']\s*[+%]|(?:"""(?:[^"]|"[^"]|""[^"])*"""|'''(?:[^']|'[^']|''[^'])*''')\s*[+%])"#,
        Some(r#"^\w+\.\w+\s*\(\s*(?i:rb|br|r|b|u)(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*\)"#),
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        High,
        go,
        r#"exec\.Command(?:Context)?\((?:\s*\w+\s*,)?\s*"(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe)"\s*,\s*"(?:-c|/c|/C)""#,
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        High,
        rust,
        r#"\bCommand::new\(\s*"(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe)"\s*\)[^\n;]*?\.args?\(\s*(?:&?\[\s*|vec!\[\s*)?"(?:-c|/c|/C)""#,
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        High,
        jvm,
        concat!(
            r#"(?:Runtime\.getRuntime\(\)|\b[a-z_]\w*)\.exec\(\s*(?:"(?:[^"\\]|\\.)*"\s*\+|[a-z_]\w*\s*[,)+]|new\s+String\s*\[\s*\]\s*\{\s*"(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe)"\s*,\s*"(?:-c|/c|/C)")"#,
            r#"|(?:(?:\bnew\s+)?ProcessBuilder|\.command)\s*\(\s*(?:(?:(?:java\.util\.)?Arrays\.asList|(?:java\.util\.)?List\.of|listOf)\s*\(\s*|new\s+String\s*\[\s*\]\s*\{\s*)?"(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe)"\s*,\s*"(?:-c|/c|/C)""#,
            r#"|\b[a-z_]\w*\.add\s*\(\s*"(?:-c|/c|/C)"\s*\)"#,
        ),
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        High,
        java,
        r"\bnew\s+(?:java\.lang\.)?ProcessBuilder\s*\(\s*[a-z_]\w*\s*\)|\.\s*command\s*\(\s*[a-z_]\w*\s*\)",
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        Critical,
        php,
        r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        High,
        php,
        r#"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(?:['"][^'"]*['"]\s*\.\s*\$|"[^"]*\$[A-Za-z_{])"#,
        None,
        CMD_MSG,
        CMD_FIX
    ),
    // PHP's backtick operator is `shell_exec` under another name: `` $out = `ls $dir`; `` runs
    // the string as a shell command. Only a backtick where an expression starts (after `=`, `(`,
    // `,`, `return`, `echo` or `print`) counts, so backticks quoting names in a SQL string stay
    // quiet.
    rule!(
        "code.command-injection",
        High,
        php,
        r"(?:[=(,.]|\b(?:return|echo|print))\s*`[^`\n]*\$[A-Za-z_{]",
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.command-injection",
        High,
        rb,
        r#"\b(?:system|exec|spawn|IO\.popen|Open3\.(?:capture2e|capture2|capture3|popen2|popen3|pipeline))\s*\(?\s*"[^"]*#\{|`[^`]*#\{|%x\([^)]*#\{"#,
        None,
        CMD_MSG,
        CMD_FIX
    ),
    // C#: `Process.Start` and `ProcessStartInfo` with a shell (`cmd.exe /c`, `sh -c`,
    // PowerShell) and arguments built by `+` or an interpolated string run whatever the value
    // holds as a command line.
    rule!(
        "code.command-injection",
        High,
        cs,
        r#"(?:\bProcess\.Start|\bnew\s+(?:System\.Diagnostics\.)?ProcessStartInfo)\s*\(\s*@?"(?i:cmd|cmd\.exe|sh|bash|/bin/sh|/bin/bash|powershell|powershell\.exe|pwsh)"\s*,\s*(?:\$@?"(?:[^"\\\n]|\\.)*?\{|@?"(?:[^"\\\n]|\\.)*"\s*\+)"#,
        None,
        CMD_MSG,
        CMD_FIX
    ),
    rule!(
        "code.sql-injection",
        High,
        js,
        // A template literal right after an identifier is a tagged template (sql`...`,
        // Prisma.sql`...`, sql<Row[]>`...`): the tag gets the values apart from the text and
        // binds them, so only an untagged literal or a raw tag (String.raw, sql.raw) counts.
        concat!(
            r#"(?:(?m:^)|[^\w$>\n]|=>|\.(?:raw|unsafe))`\s*"#,
            // A backslash-newline is a line continuation (deleted), so it only
            // separates keywords when real whitespace sits next to it: `id \`
            // + newline + `FROM` is `id FROM`, but `id\` + newline + `FROM`
            // is `idFROM` and must stay quiet.
            kw!(r#"(?:[^`\\]|\\[\s\S])"#, r"(?:\s(?:\\\r?\n)?|\\\r?\n\s)"),
            // Greedy: the match must end at the LAST interpolation, so a
            // sanitizer in an earlier one cannot hide a later raw one (and
            // vice versa); `unless_scope` checks every interpolation in
            // the match and only suppresses when all are sanitized.
            r#"(?:[^`\\]|\\[\s\S])*\$\{|"#,
            sql_concat!(dq!(), sq!(), r"\+", r"[A-Za-z_$]"),
            "|",
            sql_clause_concat!(js_sql_clause!(), dq!(), sq!(), r"\+", r"[A-Za-z_$]"),
            "|",
            js_sql_clause!(),
            r"\(\s*`[^`]*?(?:",
            sql_op!(),
            r"[^`]*\$\{|\$\{[^`]*?",
            sql_op!(),
            ")"
        ),
        Some(SQLI_SAFE_JS),
        SQLI_MSG,
        SQLI_FIX
    ),
    rule!(
        "code.sql-injection",
        High,
        py,
        concat!(
            r#"\bf"\s*"#,
            kw!(r#"(?:[^"\\]|\\(?:\r?\n|.))"#, r"(?:\s|\\[nrt])"),
            r#"(?:[^"\\]|\\(?:\r?\n|.))*\{|\bf'\s*"#,
            kw!(r#"(?:[^'\\]|\\(?:\r?\n|.))"#, r"(?:\s|\\[nrt])"),
            r#"(?:[^'\\]|\\(?:\r?\n|.))*\{|"\s*"#,
            kw!(r#"(?:[^"\\]|\\(?:\r?\n|.))"#, r"(?:\s|\\[nrt])"),
            r#"(?:[^"\\]|\\(?:\r?\n|.))*"\s*(?:%\s*[\w(]|\+\s*[A-Za-z_]|\.format\()|'\s*"#,
            kw!(r#"(?:[^'\\]|\\(?:\r?\n|.))"#, r"(?:\s|\\[nrt])"),
            r#"(?:[^'\\]|\\(?:\r?\n|.))*'\s*(?:%\s*[\w(]|\+\s*[A-Za-z_]|\.format\()|"#,
            sql_join!(r#"""#, dq!(), r"\+", r"[A-Za-z_]"),
            r#"|"#,
            sql_join!(r"'", sq!(), r"\+", r"[A-Za-z_]")
        ),
        None,
        SQLI_MSG,
        SQLI_FIX
    ),
    rule!(
        "code.sql-injection",
        High,
        go,
        concat!(
            r#"fmt\.Sprintf\(\s*(?:"\s*"#,
            go_sqli_body!(r#"(?:[^"\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r"|`\s*",
            go_sqli_body!("[^`]", r"\s"),
            ")"
        ),
        Some(SQLI_SAFE_GO),
        SQLI_MSG,
        SQLI_FIX
    ),
    rule!(
        "code.sql-injection",
        High,
        go,
        concat!(
            r#""\s*"#,
            kw!(dq!(), esc_ws!()),
            dq!(),
            r#"*"\s*\+\s*[A-Za-z_]|`\s*"#,
            kw!("[^`]", r"\s"),
            r#"[^`]*`\s*\+\s*[A-Za-z_]|"#,
            r#"\.(?:Where|Or|Not|Having|Joins|Raw|Exec|Order|Group)\(\s*""#,
            dq!(),
            "*?",
            sql_op!(),
            dq!(),
            r#"*"\s*\+\s*[A-Za-z_]"#
        ),
        Some(SQLI_SAFE_GO),
        SQLI_MSG,
        SQLI_FIX
    ),
    // `format!` builds the query text before the driver sees it. The `query!` macros of sqlx
    // check and bind at compile time, and do not match `query\s*\(`.
    rule!(
        "code.sql-injection",
        High,
        rust,
        concat!(
            r#"\b(?:query|query_as|query_scalar|execute|prepare)\s*(?:::<[^>]*>\s*)?\(\s*&?\s*format!\(\s*r?#*"\s*"#,
            kw!(dq!(multiline), esc_ws!())
        ),
        None,
        SQLI_MSG,
        SQLI_FIX
    ),
    rule!(
        "code.sql-injection",
        High,
        jvm,
        concat!(
            r#""\s*"#,
            kw!(dq!(), r"(?:\s|\\[nrt])"),
            dq!(),
            r#"*"\s*\+\s*[A-Za-z_]"#
        ),
        None,
        SQLI_MSG,
        SQLI_FIX
    ),
    // Kotlin string templates (`$id`, `${id}`). Kotlin files only: in Java a
    // `$` inside a string is just a character. An escaped `\$` is skipped.
    // Triple-quoted strings (`"""..."""`) allow interior `"` characters, so
    // they get their own body: `tq!` stops at the closing `"""`.
    rule!(
        "code.sql-injection",
        High,
        kotlin,
        concat!(
            r#""\s*"#,
            kw!(r#"(?:[^"\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"(?:[^"\\]|\\.)*?\$\{?[A-Za-z_]|"""\s*"#,
            kw_tq!(tq!(), r"\s"),
            tq!(),
            r#"*?"{0,2}\$\{?[A-Za-z_]"#
        ),
        None,
        SQLI_MSG,
        SQLI_FIX
    ),
    // Scala `s` and `f` interpolations (`s"... $id"`, `s"... ${id}"`), also
    // triple-quoted (`s"""..."""`). Scala files only: in Java and Groovy a `$`
    // inside a string is just a character. The word boundary keeps the
    // `sql"..."` interpolator (Slick, doobie), which binds its holes as
    // parameters, quiet, and an escaped `\$` is skipped. Triple-quoted strings
    // allow interior `"` characters, so they get their own body (`tq!`).
    rule!(
        "code.sql-injection",
        High,
        scala,
        concat!(
            r#"\b[sf]"(?:"")?\s*"#,
            kw!(r#"(?:[^"\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"(?:[^"\\]|\\.)*?\$\{?[A-Za-z_]|\b[sf]"""\s*"#,
            kw_tq!(tq!(), esc_ws!()),
            tq!(),
            r#"*?"{0,2}\$\{?[A-Za-z_]"#
        ),
        None,
        SQLI_MSG,
        SQLI_FIX
    ),
    rule!(
        "code.sql-injection",
        High,
        php,
        concat!(
            sql_concat!(
                dq!(multiline),
                sq!(multiline),
                r"\.",
                r"(?:\(\s*string\s*\)\s*)?\$"
            ),
            "|",
            sql_clause_concat!(
                r"(?:->|::)(?:whereRaw|orWhereRaw|havingRaw|orHavingRaw|orderByRaw|groupByRaw|selectRaw|raw|where|andWhere|orWhere|having|andHaving|orHaving)",
                dq!(multiline),
                sq!(multiline),
                r"\.",
                r"(?:\(\s*string\s*\)\s*)?\$"
            ),
            r#"|"\s*"#,
            kw!(dq!(multiline), esc_ws!()),
            dq!(multiline),
            r"*?\$[A-Za-z_{]"
        ),
        Some(SQLI_SAFE_PHP),
        SQLI_MSG,
        SQLI_FIX
    ),
    rule!(
        "code.sql-injection",
        High,
        rb,
        concat!(
            // Greedy `[^"]*`: the match must end at the LAST interpolation,
            // so a sanitizer in an earlier one cannot hide a later raw one
            // (and vice versa); `unless_scope` checks every interpolation
            // in the match and only suppresses when all are sanitized.
            r#"\.(?:where|find_by_sql|order|group|having|joins|select|pluck|exists\?)\(\s*"[^"]*#\{|"\s*"#,
            kw!(dq!(multiline), esc_ws!()),
            dq!(multiline),
            r"*#\{|",
            sql_concat!(dq!(multiline), sq!(multiline), r"\+", r"[A-Za-z_@]"),
            "|",
            sql_clause_concat!(
                r"\.(?:where|not|or|having|order|group|joins)",
                dq!(multiline),
                sq!(multiline),
                r"\+",
                r"[A-Za-z_@]"
            )
        ),
        Some(SQLI_SAFE_RB),
        SQLI_MSG,
        SQLI_FIX
    ),
    // Verbatim strings (`$@"..."`, also `@$"...") escape a quote by doubling
    // it (`""`), so they get their own body: `(?:[^"]|"")` stops at the lone
    // closing `"`.
    rule!(
        "code.sql-injection",
        High,
        cs,
        concat!(
            r#"@"\s*"#,
            kw!(r#"(?:[^"]|"")"#, r"\s"),
            r#"(?:[^"]|"")*"\s*\+\s*[A-Za-z_]|"\s*"#,
            kw!(r#"(?:[^"\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"(?:[^"\\]|\\.)*"\s*\+\s*[A-Za-z_]|"#,
            sql_join!(r#"""#, dq!(), r"\+", r"[A-Za-z_]"),
            r#"|\$"\s*"#,
            // Single-line body. There is no `[^@]` guard before the `$"`:
            // the character it consumed could be the final `/` of a
            // `/* ... */` comment, which made `check` place the match
            // inside the comment and skip a real finding. `$@"..."` still
            // cannot match here (the keyword body needs a SQL keyword right
            // after `$"`, and the `@` blocks it), but `@$"..."` can, so
            // the trailing pattern consumes literal `{{` pairs like the
            // verbatim alternative does: a doubled brace is not an
            // interpolation opener.
            kw!(dq!(), esc_ws!()),
            r#"(?:[^"\n{]|\{\{)*\{[^{]|(?:\$@|@\$)"\s*"#,
            kw!(r#"(?:[^"]|"")"#, r"\s"),
            // Doubled braces are literal text in an interpolated string, not an
            // interpolation opener: `{{` is consumed as a unit and the opener
            // must not be followed by `{` (the `regex` crate has no look-around).
            r#"(?:[^"{]|""|\{\{)*\{[^{]"#
        ),
        None,
        SQLI_MSG,
        SQLI_FIX
    ),
    // The request value may come first, or inside a `path.join(...)` or `path.resolve(...)`
    // that is the first argument: both follow `../`, so the path still leaves the folder. The
    // `[^()]*` keeps to that one call, so a value passed through `path.basename(...)` first, or
    // a request value in a later argument after the join is closed, does not match.
    rule!(
        "code.path-traversal",
        High,
        js,
        r"\b(?:sendFile|readFile|readFileSync|createReadStream|download|unlink|unlinkSync)\s*\(\s*(?:path\.(?:join|resolve)\s*\([^()]*?)?req\.(?:query|params|body)",
        Some(r"\broot\s*:"),
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Resolve the path against a fixed base directory and reject results outside it, or map ids to known files."
    ),
    rule!(
        "code.path-traversal",
        High,
        py,
        r"\b(?:open|send_file|send_from_directory)\s*\(\s*(?:os\.path\.join\s*\([^()]*?)?request\.(?:args|form|values|GET|POST|files|json)",
        None,
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Resolve the path against a fixed base directory and reject results outside it, or map ids to known files."
    ),
    rule!(
        "code.path-traversal",
        High,
        java,
        r"\bnew\s+(?:java\s*\.\s*io\s*\.\s*)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|\b(?:java\s*\.\s*nio\s*\.\s*file\s*\.\s*)?(?:Paths\s*\.\s*get|Path\s*\.\s*of)\s*\(",
        None,
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Resolve the path against a fixed base directory and reject results outside it, or map ids to known files."
    ),
    // PHP: file functions given request input, alone or after a fixed directory joined with `.`.
    // `file_get_contents` counts only after such a prefix: a bare request value there is a URL fetch,
    // which `code.ssrf` reports.
    rule!(
        "code.path-traversal",
        High,
        php,
        r#"\b(?:readfile|fopen|file|unlink|file_put_contents|fpassthru|show_source|highlight_file)\s*\(\s*(?:['"][^'"\n]*['"]\s*\.\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b|\bfile_get_contents\s*\(\s*['"][^'"\n]*['"]\s*\.\s*\$_(?:GET|POST|REQUEST|COOKIE)\b"#,
        None,
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Pass the name through basename() and check the resolved path (realpath) stays inside the base directory."
    ),
    // Go: `os` file functions and `http.ServeFile` given request input, alone, joined with
    // `filepath.Join` / `path.Join`, or after a fixed prefix with `+`.
    rule!(
        "code.path-traversal",
        High,
        go,
        r#"\b(?:os\.(?:Open|OpenFile|ReadFile|Remove|RemoveAll|Create|WriteFile)\(|ioutil\.ReadFile\(|http\.ServeFile\(\s*\w+\s*,\s*\w+\s*,)\s*(?:(?:filepath|path)\.Join\([^()\n]*|"[^"\n]*"\s*\+\s*)?\w+\.(?:FormValue|PostFormValue|URL\.Query\(\)\.Get|PathValue)\("#,
        None,
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Resolve the path against a fixed base directory and reject results outside it, or map ids to known files."
    ),
    // Ruby: `send_file`, `File.read` / `open` / `delete` / `readlines` and `IO.read` given
    // `params[...]`, alone or interpolated into a path string.
    rule!(
        "code.path-traversal",
        High,
        rb,
        r#"\b(?:send_file|File\.(?:read|open|delete|readlines|binread)|IO\.read)\s*\(?\s*(?:"[^"\n]*#\{\s*)?params\s*(?:\[|\.fetch\s*\()"#,
        None,
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Pass the name through File.basename and check the expanded path stays inside the base directory."
    ),
    rule!(
        "code.ssrf",
        High,
        js,
        r"\b(?:fetch|axios(?:\.(?:get|post|put|request))?|got|needle|http\.get|https\.get|request)\s*\(\s*req\.(?:query|params|body)",
        None,
        "The server fetches a URL taken from the request, so users can reach internal services (SSRF).",
        "Allow only known hosts, block private and link-local addresses, and never pass the raw URL through."
    ),
    rule!(
        "code.ssrf",
        High,
        py,
        r"\b(?:requests\.(?:get|post|put|patch|delete|head|options|request)|urlopen|httpx\.(?:get|post|put|patch|delete|head|options))\s*\(\s*request\.(?:args|form|values|GET|POST|json)",
        None,
        "The server fetches a URL taken from the request, so users can reach internal services (SSRF).",
        "Allow only known hosts, block private and link-local addresses, and never pass the raw URL through."
    ),
    rule!(
        "code.ssrf",
        High,
        go,
        r"\bhttp\.(?:Get|Head|Post)\(\s*(?:r|req)\.(?:FormValue\(|URL\.Query\(\)\.Get\()",
        None,
        "The server fetches a URL taken from the request, so users can reach internal services (SSRF).",
        "Allow only known hosts, block private and link-local addresses, and never pass the raw URL through."
    ),
    rule!(
        "code.ssrf",
        High,
        php,
        r"\b(?:file_get_contents|curl_init|fopen)\s*\(\s*\$_(?:GET|POST|REQUEST)\b",
        None,
        "The server fetches a URL taken from the request, so users can reach internal services (SSRF).",
        "Allow only known hosts, block private and link-local addresses, and never pass the raw URL through."
    ),
    rule!(
        "code.open-redirect",
        Medium,
        js,
        r"\b(?:res|response|reply)\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?req\.(?:query|params|body)",
        None,
        "The redirect target is taken from the request, so a crafted link can send users to any site from your domain (open redirect).",
        "Redirect only to a fixed path or a URL on an allow list; never pass request input straight to redirect."
    ),
    rule!(
        "code.open-redirect",
        Medium,
        py,
        r"\b(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)\s*\(\s*(?:(?:[^()\n]*,\s*)?(?:url|redirect_to)\s*=\s*)?request\.(?:args|form|values|GET|POST|query_params)",
        None,
        "The redirect target is taken from the request, so a crafted link can send users to any site from your domain (open redirect).",
        "Redirect only to a fixed path or a URL on an allow list; never pass request input straight to redirect."
    ),
    // PHP sends a redirect with a Location header. The request value has to follow
    // `Location:` directly (joined with `.` or interpolated), so a fixed host or path in front
    // of it stays quiet.
    rule!(
        "code.open-redirect",
        Medium,
        php,
        r#"\bheader\s*\(\s*(?:(?:'\s*(?i:location)\s*:\s*'|"\s*(?i:location)\s*:\s*")\s*\.\s*|"\s*(?i:location)\s*:\s*\{?)\$_(?:GET|POST|REQUEST|COOKIE)\b"#,
        None,
        "The redirect target is taken from the request, so a crafted link can send users to any site from your domain (open redirect).",
        "Redirect only to a fixed path or a URL on an allow list; never pass request input straight to redirect."
    ),
    // Go: `http.Redirect(w, r, url, code)` with the url read from the request (the writer and
    // request may be fields, like `h.w` and `h.req`), and the
    // `c.Redirect(code, url)` form of Gin and Echo with `c.Query(...)` and the like.
    rule!(
        "code.open-redirect",
        Medium,
        go,
        r"\bhttp\.Redirect\(\s*[\w.]+\s*,\s*[\w.]+\s*,\s*[\w.]+\.(?:FormValue\(|PostFormValue\(|URL\.Query\(\)\.Get\()|\b\w+\.Redirect\(\s*[\w.]+\s*,\s*\w+\.(?:Query|DefaultQuery|PostForm|DefaultPostForm|QueryParam|FormValue)\(",
        None,
        "The redirect target is taken from the request, so a crafted link can send users to any site from your domain (open redirect).",
        "Redirect only to a fixed path or a URL on an allow list; never pass request input straight to redirect."
    ),
    // Java and Kotlin servlets: `response.sendRedirect(request.getParameter(...))`, and a Spring
    // view name built as `"redirect:" + request.getParameter(...)`. The request may be reached
    // through fields or getters (`this.request`, `ctx.getRequest()`). In Java a match inside a
    // string or comment is dropped in `rules.rs`.
    rule!(
        "code.open-redirect",
        Medium,
        jvm,
        r#"\.\s*sendRedirect\s*\(\s*\w+(?:\(\s*\))?(?:\s*\.\s*\w+(?:\(\s*\))?)*\s*\.\s*getParameter\s*\(|"redirect:"\s*\+\s*\w+(?:\(\s*\))?(?:\s*\.\s*\w+(?:\(\s*\))?)*\s*\.\s*getParameter\s*\("#,
        None,
        "The redirect target is taken from the request, so a crafted link can send users to any site from your domain (open redirect).",
        "Redirect only to a fixed path or a URL on an allow list; never pass request input straight to redirect."
    ),
    // Rails: `redirect_to params[...]`. With `allow_other_host: false` Rails refuses another host
    // itself, so that form stays quiet: `rails_redirect_own_host_only` reads the whole call for
    // it, across lines, outside strings and comments.
    rule!(
        "code.open-redirect",
        Medium,
        rb,
        r"\bredirect_to\s*\(?\s*params\s*(?:\[|\.fetch\s*\(|\.require\s*\()",
        None,
        "The redirect target is taken from the request, so a crafted link can send users to any site from your domain (open redirect).",
        "Redirect only to a fixed path or a URL on an allow list; never pass request input straight to redirect."
    ),
    rule!(
        "code.tls-verify-off",
        Medium,
        code,
        r#"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|\bverify\s*=\s*False\b|InsecureSkipVerify\s*[:=]\s*true\b|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b|['"](?:verify_peer|verify_peer_name)['"]\s*=>\s*false\b|\bClient\s*\(\s*\[[^\]]*['"]verify['"]\s*=>\s*false\b|ServerCertificate(?:Custom)?ValidationCallback\s*=[^;]*=>\s*true|\bDangerousAcceptAnyServerCertificateValidator\b|(?:[^=!<>]=|=>|[\w"']:)\s*(?:::)?(?:OpenSSL::SSL::VERIFY_NONE|ssl\.CERT_NONE)\b|ssl\._create_unverified_context\s*\(|\bcheck_hostname\s*=\s*False\b|\bNoopHostnameVerifier\s*(?:\.\s*INSTANCE\b|\()|\bALLOW_ALL_HOSTNAME_VERIFIER\b"#,
        None,
        "TLS certificate checks are turned off, so anyone on the network can read or change the traffic.",
        "Keep verification on; for a private CA, pass its certificate (ca / verify=path) instead of disabling checks."
    ),
    // aiohttp turns certificate checks off with `ssl=False` on a request or a `TCPConnector`
    // (and the older `verify_ssl=False`), urllib3 with `cert_reqs="CERT_NONE"`. A bare
    // `ssl=False` elsewhere (a database driver's switch for TLS itself) stays quiet.
    rule!(
        "code.tls-verify-off",
        Medium,
        py,
        r#"\bverify_ssl\s*=\s*False\b|\b(?:TCPConnector|\.(?:get|post|put|patch|delete|head|options|request|ws_connect))\s*\([^)\n]*\bssl\s*=\s*False\b|\bcert_reqs\s*=\s*['"](?:CERT_NONE|none)['"]"#,
        None,
        "TLS certificate checks are turned off, so anyone on the network can read or change the traffic.",
        "Keep verification on; for a private CA, pass an ssl.SSLContext loaded with its certificate instead of disabling checks."
    ),
    rule!(
        "code.tls-verify-off",
        Medium,
        rust,
        r"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)",
        None,
        "TLS certificate checks are turned off, so anyone on the network can read or change the traffic.",
        "Keep verification on; for a private CA, add its certificate to the client (add_root_certificate) instead of disabling checks."
    ),
    rule!(
        "code.weak-hash",
        Low,
        code,
        r#"createHash\(\s*['"](?i:md5|sha-?1)['"]|hashlib\.(?:md5|sha1)\(|hashlib\.new\s*\(\s*['"](?i:md5|sha1)['"]|\b(?:md5|sha1)\.New\(\)|MessageDigest\.getInstance\(\s*"(?i:md5|sha-?1)"|\b(?:md5|sha1)\s*\(\s*\$\w*(?:pass|pwd)|\b(?:md5|sha1)\.Sum\s*\(|\b(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)?\.Create\s*\(|new\s+(?:[\w.]+\.)?(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)\s*\(|\bDigest::(?:MD5|SHA1)\b"#,
        Some(r"usedforsecurity\s*=\s*False\b"),
        "MD5 and SHA-1 are broken for security use (collisions; too fast for passwords).",
        "Use SHA-256 or better for integrity, and bcrypt, scrypt or Argon2 for passwords. Ignore if this is a non-security checksum."
    ),
    // Rust: the `md5` crate's one-shot `md5::compute` and the RustCrypto `Md5` / `Sha1`
    // types. `Sha256::digest` and the `use` lines stay quiet.
    rule!(
        "code.weak-hash",
        Low,
        rust,
        r"\bmd5\s*::\s*compute\s*\(|\b(?:Md5|Sha1)\s*::\s*(?:new|digest)\s*\(",
        None,
        "MD5 and SHA-1 are broken for security use (collisions; too fast for passwords).",
        "Use SHA-256 or better for integrity, and bcrypt, scrypt or Argon2 for passwords. Ignore if this is a non-security checksum."
    ),
    rule!(
        "code.weak-cipher",
        Medium,
        code,
        r#"Cipher\.getInstance\(\s*"(?:DES|RC4|DESede|AES"|[^"]*/ECB/)|\b(?:DES|DES3|ARC2|ARC4|Blowfish)\.new\(|\balgorithms\.(?:TripleDES|ARC4|Blowfish)\s*\(|\bMODE_ECB\b|\bmodes\.ECB\s*\(|createCipheriv\(\s*['"](?:des|rc4|aes-\d+-ecb)"#,
        None,
        "A weak cipher or ECB mode is used; ECB leaks patterns and DES/RC4 are broken.",
        "Use AES-GCM or ChaCha20-Poly1305 with a random nonce."
    ),
    // Go: the standard library's DES, triple DES and RC4 (`crypto/des`, `crypto/rc4`).
    rule!(
        "code.weak-cipher",
        Medium,
        go,
        r"\b(?:des\s*\.\s*(?:NewCipher|NewTripleDESCipher)|rc4\s*\.\s*NewCipher)\s*\(",
        None,
        "A weak cipher or ECB mode is used; ECB leaks patterns and DES/RC4 are broken.",
        "Use AES-GCM (crypto/cipher.NewGCM) or golang.org/x/crypto/chacha20poly1305."
    ),
    // C#: DES, triple DES and RC2 from System.Security.Cryptography (the `Create()` factories and
    // the older `CryptoServiceProvider` classes), and ECB mode set on any symmetric algorithm.
    rule!(
        "code.weak-cipher",
        Medium,
        cs,
        r"\b(?:DES|TripleDES|RC2)\s*\.\s*Create\s*\(|\bnew\s+(?:[\w.]+\.)?(?:DES|TripleDES|RC2)CryptoServiceProvider\s*\(|\bCipherMode\s*\.\s*ECB\b",
        None,
        "A weak cipher or ECB mode is used; ECB leaks patterns and DES/RC4 are broken.",
        "Use AesGcm (or Aes with CBC and an HMAC) with a random nonce or IV."
    ),
    // PHP: `openssl_encrypt` / `openssl_decrypt` (any case) with a DES, RC2 or RC4 method or any ECB
    // method, when the method is a literal: the second argument (the first one read as a unit, through
    // strings and one level of parentheses) or a named `cipher_algo:` argument.
    rule!(
        "code.weak-cipher",
        Medium,
        php,
        r#"(?i:\bopenssl_(?:en|de)crypt)\s*\((?:(?:'[^'\n]*'|"[^"\n]*"|[^,;()'"\n]|\([^()\n]*\))*,\s*(?:cipher_algo\s*:\s*)?|\s*cipher_algo\s*:\s*)['"](?i:des[^'"]*|rc[24][^'"]*|[^'"]*-ecb)['"]"#,
        None,
        "A weak cipher or ECB mode is used; ECB leaks patterns and DES/RC4 are broken.",
        "Use aes-256-gcm with a random IV and keep the tag openssl_encrypt returns."
    ),
    rule!(
        "code.insecure-cookie",
        Low,
        js_py,
        r"\b(?:httpOnly|httponly)\s*[:=]\s*(?:false|False)\b|(?i:cookie|session)[^;\n]{0,200}?\bsecure\s*[:=]\s*(?:false|False)\b",
        None,
        "A cookie is set without HttpOnly or Secure, so scripts or plain HTTP can read it.",
        "Set httpOnly: true and secure: true (and sameSite) on session cookies."
    ),
    rule!(
        "code.insecure-cookie",
        Low,
        py,
        r#"\b(?:SESSION_COOKIE_(?:SECURE|HTTPONLY)|CSRF_COOKIE_SECURE)['"]?\]?\s*(?::\s*bool\s*)?[:=]\s*False\b"#,
        None,
        "A cookie is set without HttpOnly or Secure, so scripts or plain HTTP can read it.",
        "Set SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY and CSRF_COOKIE_SECURE to True outside local development."
    ),
    rule!(
        "code.insecure-cookie",
        Low,
        java,
        r"\.\s*(?:setSecure|setHttpOnly|secure|httpOnly)\s*\(\s*false\s*\)",
        None,
        "A cookie is set without HttpOnly or Secure, so scripts or plain HTTP can read it.",
        "Call setSecure(true), setHttpOnly(true) and setSameSite before adding the cookie to the response."
    ),
    // Go: an `http.Cookie` literal with `Secure: false` / `HttpOnly: false`, or the same
    // fields assigned after the cookie is made.
    rule!(
        "code.insecure-cookie",
        Low,
        go,
        r"\bhttp\.Cookie\s*\{[^}\n]*\b(?:Secure|HttpOnly)\s*:\s*false\b|\.\s*(?:Secure|HttpOnly)\s*=\s*false\b",
        None,
        "A cookie is set without HttpOnly or Secure, so scripts or plain HTTP can read it.",
        "Set Secure: true and HttpOnly: true (and SameSite) on session cookies."
    ),
    // C#: ASP.NET Core `CookieOptions` / `HttpCookie` with `HttpOnly = false` or
    // `Secure = false`, and `CookieSecurePolicy.None`. `Secure = false` counts only after a
    // cookie on the same line, so another object's `Secure` stays quiet.
    rule!(
        "code.insecure-cookie",
        Low,
        cs,
        r"\bHttpOnly\s*=\s*false\b|(?i:cookie)[^;\n]{0,200}?\bSecure\s*=\s*false\b|\bCookieSecurePolicy\.None\b",
        None,
        "A cookie is set without HttpOnly or Secure, so scripts or plain HTTP can read it.",
        "Set HttpOnly = true and Secure = true (and SameSite) on session cookies."
    ),
    rule!(
        "code.jwt-none",
        High,
        js_py,
        // `none` can sit anywhere in the allow list; `[^\]]*` stays inside the list's own brackets.
        r#"algorithms\s*[:=]\s*\[[^\]]*['"](?i:none)['"]|['"]verify_signature['"]\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False"#,
        None,
        "JWT signatures are not checked, so anyone can forge a token.",
        "Verify tokens with a fixed list of real algorithms (e.g. RS256 or HS256) and the right key."
    ),
    // Go (golang-jwt): the `none` algorithm, allowed with `UnsafeAllowNoneSignatureType` or used to
    // sign with `SigningMethodNone`.
    rule!(
        "code.jwt-none",
        High,
        go,
        r"\bjwt\.(?:UnsafeAllowNoneSignatureType|SigningMethodNone)\b",
        None,
        "JWT signatures are not checked, so anyone can forge a token.",
        "Return the real key from the key function and pass jwt.WithValidMethods with the algorithms you sign with."
    ),
    // Java and Kotlin (jjwt): parsing a JWT with no signature, `parseClaimsJwt` and
    // `parsePlaintextJwt` before 0.12, `parseUnsecuredClaims` and `parseUnsecuredContent` after.
    rule!(
        "code.jwt-none",
        High,
        jvm,
        r"\.\s*(?:parseClaimsJwt|parsePlaintextJwt|parseUnsecuredClaims|parseUnsecuredContent)\s*\(",
        None,
        "JWT signatures are not checked, so anyone can forge a token.",
        "Parse with parseClaimsJws / parseSignedClaims and a verification key, so an unsigned token is refused."
    ),
    // Ruby (jwt gem): the third argument to `JWT.decode(token, key, verify)` turns signature
    // checks off when it is `false`, so anyone can forge the token. A third argument of `true`
    // and the two-argument form stay quiet.
    rule!(
        "code.jwt-none",
        High,
        rb,
        r"\bJWT\.decode(?:\s*\(\s*|[ \t]+)(?:[^,(){}]|\([^)]*\)|\{[^}]*\})+,(?:[^,(){}]|\([^)]*\)|\{[^}]*\})+,\s*false\b",
        None,
        "JWT signatures are not checked, so anyone can forge a token.",
        "Pass `true` as the verify argument to `JWT.decode` with the right key and a fixed algorithm."
    ),
    rule!(
        "code.cors-wildcard",
        Low,
        code,
        // The header name and the `*` are written three ways: as a call with two arguments
        // (`setHeader("Access-Control-Allow-Origin", "*")`), as one string where the `*` has no
        // quote of its own (PHP's `header("Access-Control-Allow-Origin: *")`), and as an
        // assignment (`response.headers["Access-Control-Allow-Origin"] = "*"`). A fixed origin
        // has something other than `*` after the separator, so it stays quiet.
        r#"Access-Control-Allow-Origin['"]?\s*(?:[,:]\s*['"]\*['"]|['"]?\s*[,:]\s*\*\s*['"]|['"]?\s*\]?\s*=\s*['"]\*['"])"#,
        None,
        "CORS allows every origin. Fine for public data; risky for anything behind a login.",
        "List the origins that may call the API instead of *."
    ),
    // The same wildcard set through CORS middleware. Only an `origin` setting counts: a `*` in
    // `allow_methods` or `allow_headers` is about something else.
    rule!(
        "code.cors-wildcard",
        Low,
        js,
        // Express `cors({ origin: "*" })`, Socket.IO `cors: { origin: "*" }` or an options object
        // named `corsOptions`. `[^}]*?` stays inside the object, across lines.
        r#"\bcors\w*['"]?\s*[:=(]\s*\{[^}]*?['"]?\borigin['"]?\s*:\s*['"]\*['"]"#,
        None,
        "CORS allows every origin. Fine for public data; risky for anything behind a login.",
        "List the origins that may call the API instead of *."
    ),
    rule!(
        "code.cors-wildcard",
        Low,
        py,
        // FastAPI / Starlette `allow_origins=["*"]` (the `*` may sit anywhere in the list),
        // Flask-CORS `CORS(app, origins="*")` or `resources={r"/api/*": {"origins": "*"}}`, and
        // django-cors-headers' `CORS_ALLOW_ALL_ORIGINS = True` with its older name.
        r#"\ballow_origins\s*=\s*\[[^\]]*['"]\*['"]|\bCORS\s*\((?:[^()'"]|'[^'\n]*'|"[^"\n]*"|\([^()\n]*\))*?['"]?\borigins['"]?\s*[:=]\s*(?:['"]\*['"]|\[[^\]]*['"]\*['"])|\bCORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True\b"#,
        None,
        "CORS allows every origin. Fine for public data; risky for anything behind a login.",
        "List the origins that may call the API instead of *."
    ),
    // PHP: `rand()`, `mt_rand()`, `uniqid()`, `lcg_value()` and `str_shuffle()` are not made for
    // secrets (`$resetToken = mt_rand(100000, 999999)`, `'otp' => rand()`,
    // `$config['csrf_token'] = rand()`); `random_int()` and `random_bytes()` are, and `array_rand`
    // is another name. PHP function names ignore case. The call must sit in the same statement as
    // the name and before the next `=>`, so `$token = random_bytes(32); $n = rand();` and
    // `['token' => random_bytes(32), 'count' => rand()]` stay quiet.
    rule!(
        "code.insecure-random",
        Medium,
        php,
        r#"(?:(?:\b|_)(?i:token|secret|password|nonce|salt|session|otp|api_?key)|[a-z](?:Token|Secret|Password|Nonce|Salt|Session|Otp|Key))\w*['"]?\]?\s*(?:=>?|:)(?:[^;=\n]|=[^>\n])*\b(?i:mt_rand|rand|uniqid|lcg_value|str_shuffle)\s*\("#,
        Some(
            r#"^\w*?(?:_(?i:count|len|length|size|timeout|delay|ttl|interval|retries|attempts|limit|index|idx|expiry|expires|lifetime|duration|seconds|secs|minutes|hours|days)|[a-z](?:Count|Len|Length|Size|Timeout|Delay|Ttl|TTL|Interval|Retries|Attempts|Limit|Index|Idx|Expiry|Expires|Lifetime|Duration|Seconds|Secs|Minutes|Hours|Days))['"]?\]?\s*[:=]"#
        ),
        "A secret value is made with a non-cryptographic random generator, which can be predicted.",
        "Use random_int() or random_bytes() for tokens, keys and session values."
    ),
    rule!(
        "code.insecure-random",
        Medium,
        js_py,
        r"(?:(?:\b|_)(?i:token|secret|password|nonce|salt|session|otp|api_?key)|[a-z](?:Token|Secret|Password|Nonce|Salt|Session|Otp|Key))\w*\s*[:=][^\n]*(?:Math\.random\(\)|random\.(?:random|randint|choice|choices|sample|randrange|getrandbits)\s*\()",
        Some(
            r"^\w*?(?:_(?i:count|len|length|size|timeout|delay|ttl|interval|retries|attempts|limit|index|idx|expiry|expires|lifetime|duration|seconds|secs|minutes|hours|days)|[a-z](?:Count|Len|Length|Size|Timeout|Delay|Ttl|TTL|Interval|Retries|Attempts|Limit|Index|Idx|Expiry|Expires|Lifetime|Duration|Seconds|Secs|Minutes|Hours|Days))\s*[:=]"
        ),
        "A secret value is made with a non-cryptographic random generator, which can be predicted.",
        "Use crypto.randomUUID() / crypto.getRandomValues() in JS, or the secrets module in Python."
    ),
    // Ruby: `rand`, `Kernel.rand` and `Random.rand` / `Random.new` are not made for secrets
    // (`reset_token = rand(36**8).to_s(36)`, `otp: Random.rand(1_000_000)`); `SecureRandom` is,
    // and a method named `rand` on another object (`gen.rand`) is not Kernel's.
    rule!(
        "code.insecure-random",
        Medium,
        rb,
        r#"(?:(?:\b|_)(?i:token|secret|password|nonce|salt|session|otp|api_?key)|[a-z](?:Token|Secret|Password|Nonce|Salt|Session|Otp|Key))\w*\s*[:=][^\n]*(?:(?:^|[^.:\w])rand\b|\b(?:Kernel\.rand|Random\.(?:rand|new))\b)"#,
        Some(
            r#"^\w*?(?:_(?i:count|len|length|size|timeout|delay|ttl|interval|retries|attempts|limit|index|idx|expiry|expires|lifetime|duration|seconds|secs|minutes|hours|days)|[a-z](?:Count|Len|Length|Size|Timeout|Delay|Ttl|TTL|Interval|Retries|Attempts|Limit|Index|Idx|Expiry|Expires|Lifetime|Duration|Seconds|Secs|Minutes|Hours|Days))\s*[:=]"#
        ),
        "A secret value is made with a non-cryptographic random generator, which can be predicted.",
        "Use SecureRandom (SecureRandom.hex, SecureRandom.urlsafe_base64) for tokens, keys and session values."
    ),
    // Java: the value is often made on one line and named on the next
    // (`float r = new Random().nextFloat(); String rememberMeKey = ...`), so a secret-like name
    // within the next 200 characters counts.
    rule!(
        "code.insecure-random",
        Medium,
        jvm,
        r"(?:\bnew\s+(?:java\.util\.)?Random\s*\([^)]*\)|\bMath\.random\s*\(\s*\)|\b(?:java\.util\.concurrent\.)?ThreadLocalRandom\.current\s*\(\s*\))[\s\S]{0,200}?(?:(?:\b|_)(?i:token|secret|password|passwd|nonce|salt|session|otp|csrf|api_?key|remember)|[a-z](?:Token|Secret|Password|Nonce|Salt|Session|Otp|Key|Csrf))",
        None,
        "A secret value is made with a non-cryptographic random generator, which can be predicted.",
        "Use java.security.SecureRandom for tokens, keys and session values."
    ),
    // C#: `System.Random` (and `Random.Shared`) is not made for secrets either; as in Java the
    // value is often made on one line and named on the next, so a secret-like name assigned within
    // the next 200 characters counts, or one assigned on the same line. `RandomNumberGenerator` is
    // the safe one.
    rule!(
        "code.insecure-random",
        Medium,
        cs,
        r"(?:\bnew\s+(?:System\.)?Random\s*\([^)]*\)|\bRandom\.Shared\b)[\s\S]{0,200}?(?:(?:\b|_)(?i:token|secret|password|passwd|nonce|salt|session|otp|csrf|api_?key)|[a-z](?:Token|Secret|Password|Nonce|Salt|Session|Otp|Key|Csrf))\w*\s*=[^=>]|(?:(?:\b|_)(?i:token|secret|password|passwd|nonce|salt|session|otp|csrf|api_?key)|[a-z](?:Token|Secret|Password|Nonce|Salt|Session|Otp|Key|Csrf))\w*\s*=[^=>;\n][^;\n]*(?:\bnew\s+(?:System\.)?Random\s*\(|\bRandom\.Shared\b)",
        None,
        "A secret value is made with a non-cryptographic random generator, which can be predicted.",
        "Use System.Security.Cryptography.RandomNumberGenerator for tokens, keys and session values."
    ),
    // Go: the `math/rand` helpers (`rand.Intn`, `rand.Int63`, `rand.Uint64`, v2's `rand.IntN`...)
    // are not made for secrets (`resetToken := rand.Intn(1000000)`). `crypto/rand` has only
    // `Int`, `Read`, `Prime` and `Text`, so those names are left out.
    rule!(
        "code.insecure-random",
        Medium,
        go,
        r#"(?:(?:\b|_)(?i:token|secret|password|nonce|salt|session|otp|api_?key)|[a-z](?:Token|Secret|Password|Nonce|Salt|Session|Otp|Key))\w*\s*(?:[:=]|\b(?:string|int|int64|uint64)\s*=)[^\n]*\brand\.(?:Intn|IntN|Int31n?|Int32N?|Int63n?|Int64N?|Uint32|Uint64|UintN|Float32|Float64|Perm|N)\s*\("#,
        Some(
            r#"^\w*?(?:_(?i:count|len|length|size|timeout|delay|ttl|interval|retries|attempts|limit|index|idx|expiry|expires|lifetime|duration|seconds|secs|minutes|hours|days)|[a-z](?:Count|Len|Length|Size|Timeout|Delay|Ttl|TTL|Interval|Retries|Attempts|Limit|Index|Idx|Expiry|Expires|Lifetime|Duration|Seconds|Secs|Minutes|Hours|Days))\s*[:=]"#
        ),
        "A secret value is made with a non-cryptographic random generator, which can be predicted.",
        "Use crypto/rand (rand.Read, rand.Text) for tokens, keys and session values."
    ),
    rule!(
        "code.debug-enabled",
        Medium,
        py,
        r"\.run\([^)]*\bdebug\s*=\s*True",
        None,
        "The app runs in debug mode; the debugger can run code and leaks internals.",
        "Turn debug off outside local development (read it from the environment)."
    ),
    // Flask turns the debugger on outside `.run(...)` too: `app.debug = True` and
    // `app.config["DEBUG"] = True` (also `app.config.update(DEBUG=True)`). A False value or a
    // non-constant one stays quiet, and a `debug` attribute on another object (self.debug) is
    // not Flask's switch.
    rule!(
        "code.debug-enabled",
        Medium,
        py,
        r#"(?m)^\s*app\.(?:debug\s*=\s*True\b|config\[["']DEBUG["']\]\s*=\s*True\b|config\.update\([^)]*\bDEBUG\s*=\s*True\b)"#,
        None,
        "The app runs in debug mode; the debugger can run code and leaks internals.",
        "Turn debug off outside local development (read it from the environment)."
    ),
    // FastAPI and Starlette take the same switch in the constructor: `debug=True` sends the
    // full traceback to the client on any error. A False value or a call without `debug`
    // stays quiet.
    rule!(
        "code.debug-enabled",
        Medium,
        py,
        r#"\b(?:FastAPI|Starlette)\s*\([^)]*\bdebug\s*=\s*True\b"#,
        None,
        "The app runs in debug mode; the debugger can run code and leaks internals.",
        "Turn debug off outside local development (read it from the environment)."
    ),
    rule!(
        "code.debug-enabled",
        Medium,
        django_settings,
        r"(?m)^\s*DEBUG(?:\s*:\s*bool)?\s*=\s*True\b",
        None,
        "Django DEBUG is on; error pages leak settings and code.",
        "Set DEBUG from the environment and keep it False in production."
    ),
    // PHP: `ini_set('display_errors', ...)` turned on in code, which shows errors to visitors.
    rule!(
        "code.debug-enabled",
        Medium,
        php,
        r#"\bini_set\s*\(\s*['"]display_errors['"]\s*,\s*(?:['"](?i:1|on|true|stdout|stderr)['"]|1|true)\s*\)"#,
        None,
        "PHP shows errors to visitors; they leak file paths, queries and code.",
        "Keep display_errors off outside local development and log errors instead (log_errors)."
    ),
    rule!(
        "code.template-injection",
        High,
        py,
        // The template text itself must hold request input: as the whole first argument, or as a
        // string that is f-interpolated, joined with `+`, %-formatted or `.format()`ed with it.
        // A fixed template with the input passed as a variable has a plain string first, then a
        // comma, so it stays quiet.
        r#"\b(?:render_template_string|Template|from_string)\s*\(\s*(?:request\.|f(?:"[^"\n]*\{\s*request\.|'[^'\n]*\{\s*request\.)|(?:"[^"\n]*"|'[^'\n]*')\s*(?:\+\s*(?:[^,)\n]*?\+\s*)?request\.|%\s*(?:request\.|\((?:[^()\n]|\([^()\n]*\))*?\brequest\.)|\.\s*format\s*\([^)\n]*\brequest\.))"#,
        None,
        "A template is built from request input, so users can run code in the template engine (SSTI).",
        "Render fixed template files and pass user input only as variables."
    ),
    rule!(
        "code.template-injection",
        High,
        js,
        // `ejs`, `pug`, Handlebars, lodash, Nunjucks and Mustache compile the first argument as a
        // template. Request input has to be that argument, or inside a template literal or a
        // string joined with `+`; the same input passed as data in a second argument stays quiet.
        r#"\b(?:ejs\s*\.\s*(?:render|compile)|pug\s*\.\s*(?:render|compile)|(?i:handlebars)\s*\.\s*compile|(?:_|lodash)\s*\.\s*template|nunjucks\s*\.\s*renderString|Mustache\s*\.\s*render)\s*\(\s*(?:(?:req|request)\s*\.\s*(?:query|params|body)\b|`(?:[^`\\]|\\.)*?\$\{\s*(?:req|request)\s*\.\s*(?:query|params|body)\b|(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")\s*\+\s*(?:(?:[^;\n,'"()]|'[^'\n]*'|"[^"\n]*"|\([^()\n]*\))*?\+\s*)?(?:req|request)\s*\.\s*(?:query|params|body)\b)"#,
        None,
        "A template is built from request input, so users can run code in the template engine (SSTI).",
        "Render fixed template files and pass user input only as variables."
    ),
    rule!(
        "code.template-injection",
        High,
        rb,
        // `ERB.new(params[...])` and `render inline: params[...]`, or a double-quoted string with
        // a `#{params...}` hole. `render inline: "...<%= name %>", locals: {...}` stays quiet.
        r#"\bERB\s*\.\s*new\s*\(\s*(?:params\b|"(?:[^"\\\n]|\\.)*?#\{\s*params\b)|\brender\s*\(?\s*inline\s*:\s*(?:params\b|"(?:[^"\\\n]|\\.)*?#\{\s*params\b)"#,
        None,
        "A template is built from request input, so users can run code in the template engine (SSTI).",
        "Render fixed template files and pass user input only as variables."
    ),
    // `dill` and `cloudpickle` read the pickle format (cloudpickle's `loads` is `pickle.loads`),
    // `pickle.Unpickler(f).load()` is what `pickle.load` does under the hood, and
    // `jsonpickle.decode` rebuilds any object the JSON names: all of them run code from the
    // data. `\bpickle` does not match inside `cloudpickle` or `jsonpickle`, so they are named.
    // `dumps` and `encode` write data and stay quiet.
    //
    // Split from yaml.load/load_all below: `unless` is matched against the
    // whole line, so a SafeLoader call on the same line would otherwise hide
    // an unsafe call (e.g. `yaml.unsafe_load(x); yaml.load(y,
    // Loader=yaml.SafeLoader)`). These calls have no safe-loader form, so
    // they need no exception.
    rule!(
        "code.unsafe-deserialization",
        High,
        py,
        r"\b(?:pickle|dill|cloudpickle)\.loads?\s*\(|\bpickle\.Unpickler\s*\(|\bjsonpickle\.decode\s*\(|\byaml\.unsafe_load\s*\(|\bmarshal\.loads?\s*\(",
        None,
        DESER_MSG,
        DESER_FIX
    ),
    // `node-serialize`'s `unserialize` turns `_$$ND_FUNC$$_` values back into functions with
    // `eval`, and a value ending in `()` runs at once (CVE-2017-5941), so a cookie or request
    // body lets the sender run code on the server. The import can carry any name, so both
    // `serialize.unserialize(` and a bare `unserialize(` match; the word boundary before it
    // keeps `deunserialize(` quiet, and `JSON.parse(` is a different name entirely.
    //
    // The line is read from its start and quoted spans are consumed whole, so `unserialize(`
    // inside one is never a candidate. The spans are escape-aware, or an escaped quote
    // (`print("a\"b")`) would end the span early and hide a real call after it. A `unless` cannot
    // do this job: the scope starts at the match, so the opening quote is already gone and
    // `const hint = "use unserialize(x)"` was reported, while a `"unserialize(` after a real
    // call suppressed it.
    rule!(
        "code.unsafe-deserialization",
        High,
        js,
        r#"(?m)^(?:[^"'`\\\n]*|\\.|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`)*?(?:^|[^\w$"'`\\\n])(?:\w+\.)?unserialize\s*\("#,
        None,
        DESER_MSG,
        DESER_FIX
    ),
    rule!(
        "code.unsafe-deserialization",
        High,
        py,
        r"\byaml\.load\s*\(|\byaml\.load_all\s*\(",
        Some(r"Loader\s*=\s*(?:yaml\.)?C?SafeLoader"),
        DESER_MSG,
        DESER_FIX
    ),
    rule!(
        "code.unsafe-deserialization",
        High,
        jvm,
        r"\bnew\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(",
        None,
        DESER_MSG,
        DESER_FIX
    ),
    rule!(
        "code.unsafe-deserialization",
        Critical,
        php,
        r"\bunserialize\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*\(\s*)*\$_(?:GET|POST|REQUEST|COOKIE)\b",
        None,
        DESER_MSG,
        DESER_FIX
    ),
    rule!(
        "code.unsafe-deserialization",
        High,
        rb,
        r"\bMarshal\.load\s*\(|\bMarshal\.restore\s*\(|\bYAML\.load\s*\(|\bYAML\.unsafe_load\s*\(",
        // No safe_load exception: the pattern never matches YAML.safe_load,
        // so keeping it here only let a safe call on the same line hide an
        // unsafe one. permitted_classes stays: YAML.load with an allow list
        // is the safe form.
        Some(r"permitted_classes"),
        DESER_MSG,
        DESER_FIX
    ),
    rule!(
        "code.unsafe-deserialization",
        High,
        cs,
        r"\bBinaryFormatter\b|\bNetDataContractSerializer\b|TypeNameHandling\.(?:All|Auto|Objects)",
        None,
        DESER_MSG,
        DESER_FIX
    ),
    rule!(
        "code.file-inclusion",
        Critical,
        php,
        r"\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)\b",
        None,
        "A file to include comes from the request, so attackers can load other files or remote code.",
        "Map allowed page names to fixed files instead of including request input."
    ),
    rule!(
        "code.sql-grant-all",
        Medium,
        sql,
        r"(?i)\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+\*\.\*|\b(?:CREATE|ALTER)\s+(?:USER|ROLE)\b[^;]*\bSUPERUSER\b",
        None,
        "A database user gets every privilege on every database.",
        "Grant only the privileges the app needs on its own database."
    ),
    rule!(
        "code.sql-plaintext-password",
        Medium,
        sql,
        r#"(?i)\bIDENTIFIED\s+(?:WITH\s+(?:'[^']*'|"[^"]*"|\w+)\s+)?BY\s+(?:'([^']+)'|"([^"]+)")|\bWITH\s+PASSWORD\s+'([^']+)'|\b(?:CREATE|ALTER)\s+(?:USER|ROLE)\b[^;]*\bPASSWORD\s+'([^']+)'|\bSET\s+PASSWORD\b[^;]*=\s*'([^']+)'"#,
        None,
        "A database password is written in a SQL file.",
        "Create users with passwords passed in at deploy time, not stored in migrations."
    ),
];

const JVM_SHELLS: &[&str] = &["sh", "bash", "/bin/sh", "/bin/bash", "cmd", "cmd.exe"];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn preceded_by_non_this_dot(src: &str, at: usize) -> bool {
    let before = src[..at].trim_end();
    let Some(before_dot) = before.strip_suffix('.') else {
        return false;
    };
    let before_dot = before_dot.trim_end();
    if let Some(stem) = before_dot.strip_suffix("this") {
        stem.as_bytes().last().is_some_and(|&b| is_ident_byte(b))
    } else {
        true
    }
}

/// Returns the slice of `prefix` in scopes still open at the end of `prefix`, with comments
/// replaced by spaces and closed sibling `{ ... }` blocks removed.
fn visible_enclosing_code(prefix: &str) -> String {
    let bytes = prefix.as_bytes();
    let mut out = String::with_capacity(prefix.len());
    let mut brace_stack: Vec<usize> = Vec::new();
    let mut i = 0;
    let mut seg_start = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                out.push_str(&prefix[seg_start..i]);
                out.push(' ');
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                seg_start = i;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                out.push_str(&prefix[seg_start..i]);
                out.push(' ');
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                seg_start = i;
            }
            b'"' => {
                if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    i += 3;
                    while i < bytes.len() {
                        if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                            i += 3;
                            break;
                        }
                        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii() {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                } else {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii() {
                            i += 2;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                }
            }
            b'\'' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii() {
                        i += 2;
                    } else if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'{' => {
                out.push_str(&prefix[seg_start..i]);
                brace_stack.push(out.len());
                out.push('{');
                i += 1;
                seg_start = i;
            }
            b'}' => {
                out.push_str(&prefix[seg_start..i]);
                if let Some(open_pos) = brace_stack.pop() {
                    out.truncate(open_pos);
                }
                out.push(' ');
                i += 1;
                seg_start = i;
            }
            _ => {
                i += 1;
            }
        }
    }
    out.push_str(&prefix[seg_start..]);
    out
}

fn is_local_runtime(visible: &str, receiver: &str) -> bool {
    let bytes = visible.as_bytes();
    let mut bound = false;
    for (idx, _) in visible.match_indices(receiver) {
        if idx > 0 && is_ident_byte(bytes[idx - 1]) {
            continue;
        }
        let end = idx + receiver.len();
        if end < bytes.len() && is_ident_byte(bytes[end]) {
            continue;
        }
        if preceded_by_non_this_dot(visible, idx) {
            continue;
        }
        let mut rest = visible[end..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let Some(eq_pos) = after_colon.find(['=', ';', '\n']) else {
                continue;
            };
            if after_colon.as_bytes()[eq_pos] != b'=' {
                continue;
            }
            rest = &after_colon[eq_pos..];
        }
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        if after_eq.starts_with('=') {
            continue;
        }
        let rhs = after_eq.trim_start();
        let rhs_after_pkg = rhs.strip_prefix("java.lang.").unwrap_or(rhs);
        bound = if let Some(after_get) = rhs_after_pkg.strip_prefix("Runtime.getRuntime") {
            let after_get = after_get.trim_start();
            after_get.starts_with('(')
                || after_get
                    .as_bytes()
                    .first()
                    .is_none_or(|&b| !is_ident_byte(b))
        } else {
            false
        };
    }
    bound
}

fn has_shell_list_add(visible: &str, list: &str) -> bool {
    let bytes = visible.as_bytes();
    let mut has_shell = false;
    for (idx, _) in visible.match_indices(list) {
        if idx > 0 && is_ident_byte(bytes[idx - 1]) {
            continue;
        }
        let end = idx + list.len();
        if end < bytes.len() && is_ident_byte(bytes[end]) {
            continue;
        }
        if preceded_by_non_this_dot(visible, idx) {
            continue;
        }
        let rest = visible[end..].trim_start();
        if let Some(after_dot) = rest.strip_prefix('.') {
            let after_dot = after_dot.trim_start();
            if let Some(after_add) = after_dot.strip_prefix("add")
                && after_add
                    .as_bytes()
                    .first()
                    .is_some_and(|&b| !is_ident_byte(b))
                && let Some(after_paren) = after_add.trim_start().strip_prefix('(')
                && let Some(after_quote) = after_paren.trim_start().strip_prefix('"')
                && let Some((lit, after_lit)) = after_quote.split_once('"')
                && JVM_SHELLS.contains(&lit)
                && after_lit.trim_start().starts_with(')')
            {
                has_shell = true;
            } else if let Some(after_clear) = after_dot.strip_prefix("clear")
                && after_clear
                    .as_bytes()
                    .first()
                    .is_some_and(|&b| !is_ident_byte(b))
                && after_clear.trim_start().starts_with('(')
            {
                has_shell = false;
            }
            continue;
        }
        let mut assign_rest = rest;
        if let Some(after_colon) = assign_rest.strip_prefix(':')
            && let Some(eq_pos) = after_colon.find(['=', ';', '\n'])
            && after_colon.as_bytes()[eq_pos] == b'='
        {
            assign_rest = &after_colon[eq_pos..];
        }
        if let Some(after_eq) = assign_rest.strip_prefix('=')
            && !after_eq.starts_with('=')
        {
            has_shell = false;
        }
    }
    has_shell
}

/// Verifies receiver-bound JVM `code.command-injection` matches (`r.exec(...)` and
/// `args.add("-c")`) against the enclosing scope so findings anchor at the sink line without
/// cross-variable or cross-method false positives.
static RAILS_OWN_HOST_ONLY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r",\s*allow_other_host:\s*false\b").unwrap());

/// Whether the Rails `redirect_to` call whose match is `matched`, ending at `end` in `src`, passes
/// `allow_other_host: false`. The call is read to its end: on to the next line while a bracket
/// is open or the line ends with a comma, at most 2048 bytes. Strings and `#` comments are
/// blanked first, so the option named in a comment or a string does not count.
pub(crate) fn rails_redirect_own_host_only(src: &str, matched: &str, end: usize) -> bool {
    let mut depth: i32 = 0;
    for c in matched.chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    let rest = &src[end..];
    let cut = (0..=rest.len().min(2048))
        .rev()
        .find(|&i| rest.is_char_boundary(i))
        .unwrap_or(0);
    let rest = &rest[..cut];
    let mut code = String::with_capacity(rest.len());
    let mut quote: Option<char> = None;
    let mut comment = false;
    let mut last = ',';
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        if c == '\n' {
            comment = false;
            if quote.is_none() && depth <= 0 && last != ',' {
                break;
            }
            code.push(' ');
            continue;
        }
        if comment {
            continue;
        }
        if let Some(q) = quote {
            if c == '\\' {
                chars.next();
            } else if c == q {
                quote = None;
            }
            code.push(' ');
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                code.push(' ');
                continue;
            }
            '#' => {
                comment = true;
                continue;
            }
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        if !c.is_whitespace() {
            last = c;
        }
        code.push(c);
    }
    RAILS_OWN_HOST_ONLY.is_match(&code)
}

/// Whether the ERB `<%==` tag at `at` in `src` is only text inside an ERB comment, `<%# ... %>`:
/// the nearest `<%` before it opens a comment that no `%>` has closed yet.
pub(crate) fn inside_erb_comment(src: &str, at: usize) -> bool {
    let before = &src[..at];
    match before.rfind("<%") {
        Some(open) => before[open..].starts_with("<%#") && !before[open..].contains("%>"),
        None => false,
    }
}

pub(crate) fn keep_jvm_command_injection(
    file: &FileInfo,
    src: &str,
    at: usize,
    matched: &str,
) -> bool {
    if !jvm(file) {
        return true;
    }
    if matched.starts_with("Runtime.getRuntime().exec(")
        || matched.starts_with("new ")
        || matched.starts_with("ProcessBuilder")
        || matched.starts_with(".command")
    {
        return true;
    }
    if let Some((receiver, _)) = matched.split_once(".exec(") {
        if preceded_by_non_this_dot(src, at) {
            return false;
        }
        let prefix = &src[..at];
        if !prefix.contains("Runtime.getRuntime") {
            return false;
        }
        return is_local_runtime(&visible_enclosing_code(prefix), receiver);
    }
    if let Some((list, _)) = matched.split_once(".add") {
        if preceded_by_non_this_dot(src, at) {
            return false;
        }
        let prefix = &src[..at];
        if !prefix.contains(list) {
            return false;
        }
        return has_shell_list_add(&visible_enclosing_code(prefix), list);
    }
    true
}

static JAVA_METHOD_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)(?:^|([\w$]+|[>\]])\s+)([A-Za-z_$][\w$]*)\s*\(((?:[^()]|\([^()]*\))*)\)\s*(?:throws\s+[\w$.,\s]+?)?\s*$",
    )
    .expect("method header regex")
});
static JAVA_SOURCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\.\s*get(?:Parameter(?:Values|Map|Names)?|Headers?|HeaderNames|QueryString|Cookies|PathInfo|RequestURI|RequestURL|Parts?)\s*\(",
    )
    .expect("source regex")
});
static JAVA_REQUEST_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:Http)?ServletRequest(?:Wrapper)?|MultipartHttpServletRequest|(?:Native)?WebRequest)\b",
    )
    .expect("request type regex")
});
static JAVA_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$]*)\s*(?:\[[^\]\n]*\]\s*)*(?:[-+*/%&|^]|<<|>>>?)?=")
        .expect("assign regex")
});
static JAVA_FOREACH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfor\s*\(\s*(?:final\s+)?[\w$.<>\[\],?\s]+?\s+([A-Za-z_$][\w$]*)\s*:")
        .expect("foreach regex")
});
static JAVA_MUTATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"([A-Za-z_$][\w$]*)\s*\.\s*(?:add|addAll|put|putAll|putIfAbsent|append|insert|set|push|offer|addFirst|addLast|addElement|setProperty)\s*\(",
    )
    .expect("mutate regex")
});
static JAVA_SANITIZER_XSS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:encodeFor(?:HTML|HTMLAttribute|JavaScript|XML|XMLAttribute|CSS)|htmlEscape\w*|escapeHtml\w*|escapeXml\w*|escapeEcmaScript|escapeJavaScript|for(?:Html|Xml|JavaScript)\w*|(?:Integer\s*\.\s*(?:parseInt|valueOf)|Long\s*\.\s*(?:parseLong|valueOf)|Boolean\s*\.\s*parseBoolean|UUID\s*\.\s*fromString))\s*\(",
    )
    .expect("xss sanitizer regex")
});
static JAVA_SANITIZER_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:FilenameUtils\s*\.\s*get(?:Name|BaseName)|Integer\s*\.\s*(?:parseInt|valueOf)|Long\s*\.\s*(?:parseLong|valueOf)|UUID\s*\.\s*fromString)\s*\(",
    )
    .expect("path sanitizer regex")
});
static JAVA_SANITIZER_CMD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:encodeForOS|Integer\s*\.\s*(?:parseInt|valueOf)|Long\s*\.\s*(?:parseLong|valueOf))\s*\(",
    )
    .expect("command sanitizer regex")
});
static JAVA_CMD_SINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\bexec|\bProcessBuilder|\.\s*command)\s*\(").expect("command sink regex")
});
static JAVA_COMMAND_VAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:new\s+(?:java\.lang\.)?ProcessBuilder|\.\s*command)\s*\(\s*([a-z_]\w*)\s*\)$")
        .expect("command variable regex")
});
static JAVA_SHELL_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe)""#).expect("shell name regex")
});
static JAVA_SHELL_FLAG_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[=,{]\s*"(?:-c|/c|/C)""#).expect("shell flag value regex"));
static JAVA_LIST_SHELL_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([a-z_]\w*)\.add\s*\(\s*"(?:-c|/c|/C)"\s*\)$"#).expect("shell flag regex")
});

const JAVA_NOT_A_METHOD: &[&str] = &[
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "synchronized",
    "try",
    "return",
    "new",
    "else",
    "do",
    "throw",
    "case",
    "assert",
];
const JAVA_REQUEST_ANNOTATIONS: &[&str] = &[
    "RequestParam",
    "PathVariable",
    "RequestHeader",
    "CookieValue",
    "RequestBody",
    "RequestPart",
    "MatrixVariable",
    "ModelAttribute",
    "QueryParam",
    "PathParam",
    "FormParam",
    "HeaderParam",
    "CookieParam",
    "MatrixParam",
    "BeanParam",
];
const JAVA_WORDS: &[&str] = &[
    "new",
    "null",
    "true",
    "false",
    "this",
    "super",
    "instanceof",
    "int",
    "long",
    "short",
    "byte",
    "char",
    "boolean",
    "float",
    "double",
    "void",
    "var",
    "final",
    "class",
    "return",
    "case",
    "default",
    "throw",
    "throws",
    "else",
    "if",
    "for",
    "while",
    "do",
    "switch",
    "try",
    "catch",
    "finally",
    "break",
    "continue",
    "assert",
];

fn is_java_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn java_masked(src: &str) -> Option<String> {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let start = i;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                blank(&mut out, start, i);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i = (i + 2).min(b.len());
                blank(&mut out, start, i);
            }
            b'"' if b[i..].starts_with(b"\"\"\"") => {
                i += 3;
                let start = i;
                while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i = i.min(b.len());
                blank(&mut out, start, i);
                i = (i + 3).min(b.len());
            }
            quote @ (b'"' | b'\'') => {
                i += 1;
                let start = i;
                while i < b.len() && b[i] != quote && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i = i.min(b.len());
                blank(&mut out, start, i);
                i += 1;
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).ok()
}

fn java_close(code: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, &c) in code.iter().enumerate().skip(open) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    code.len()
}

fn java_expr_end(code: &[u8], from: usize) -> usize {
    let mut depth = 0usize;
    for (i, &c) in code.iter().enumerate().skip(from) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
            }
            b';' if depth == 0 => return i,
            _ => {}
        }
    }
    code.len()
}

fn prev_non_space(code: &[u8], at: usize) -> Option<u8> {
    code[..at]
        .iter()
        .rev()
        .find(|c| !c.is_ascii_whitespace())
        .copied()
}

fn next_non_space(code: &[u8], at: usize) -> Option<u8> {
    code[at..]
        .iter()
        .find(|c| !c.is_ascii_whitespace())
        .copied()
}

fn java_method_at(code: &str, open: usize) -> Option<(&str, (usize, usize))> {
    let start = code[..open].rfind([';', '{', '}']).map_or(0, |p| p + 1);
    let caps = JAVA_METHOD_HEADER.captures(&code[start..open])?;
    let name = caps.get(2)?;
    let before = caps.get(1).map_or("", |m| m.as_str());
    if JAVA_NOT_A_METHOD.contains(&name.as_str()) || before == "new" {
        return None;
    }
    let params = caps.get(3)?;
    Some((
        &code[start + name.start()..start + name.end()],
        (start + params.start(), start + params.end()),
    ))
}

fn java_enclosing_method(code: &str, at: usize) -> (Option<(usize, usize)>, (usize, usize)) {
    let bytes = code.as_bytes();
    let mut opens = Vec::new();
    for (i, &c) in bytes[..at].iter().enumerate() {
        match c {
            b'{' => opens.push(i),
            b'}' => {
                opens.pop();
            }
            _ => {}
        }
    }
    for &open in opens.iter().rev() {
        if let Some((_, params)) = java_method_at(code, open) {
            return (Some(params), (open + 1, java_close(bytes, open)));
        }
    }
    (None, (0, code.len()))
}

fn java_clean_methods(code: &str, sanitizer: &'static Regex) -> HashSet<String> {
    let bytes = code.as_bytes();
    let reader = JavaReader {
        code,
        sanitizer,
        clean_calls: None,
    };
    let mut clean: HashSet<&str> = HashSet::new();
    let mut dirty: HashSet<&str> = HashSet::new();
    for (open, _) in code.match_indices('{') {
        let Some((name, params)) = java_method_at(code, open) else {
            continue;
        };
        let body = (open + 1, java_close(bytes, open));
        let flow = JavaFlow::build(&reader, Some(params), body, true, false);
        let mut returns = 0;
        let mut carries = false;
        for (at, _) in code[body.0..body.1].match_indices("return") {
            let at = body.0 + at;
            let after = at + "return".len();
            if (at > 0 && is_java_ident_byte(bytes[at - 1]))
                || bytes.get(after).is_some_and(|&b| is_java_ident_byte(b))
            {
                continue;
            }
            returns += 1;
            carries |= flow.carries_input(&reader, after, java_expr_end(bytes, after));
        }
        if returns > 0 && !carries {
            clean.insert(name);
        } else {
            dirty.insert(name);
        }
    }
    clean
        .into_iter()
        .filter(|name| !dirty.contains(name))
        .map(str::to_string)
        .collect()
}

struct JavaReader<'a> {
    code: &'a str,
    sanitizer: &'static Regex,
    clean_calls: Option<&'a HashSet<String>>,
}

struct JavaFlow {
    tainted: HashSet<String>,
    requests: HashSet<String>,
    known: HashSet<String>,
    unknown_is_input: bool,
}

impl JavaFlow {
    fn build(
        reader: &JavaReader,
        params: Option<(usize, usize)>,
        scope: (usize, usize),
        params_are_input: bool,
        unknown_is_input: bool,
    ) -> Self {
        let code = reader.code;
        let bytes = code.as_bytes();
        let mut flow = Self {
            tainted: HashSet::new(),
            requests: HashSet::new(),
            known: HashSet::new(),
            unknown_is_input,
        };
        if let Some((from, to)) = params {
            for param in java_split_params(&code[from..to]) {
                let Some(name) = param
                    .trim_end()
                    .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                    .next()
                    .filter(|n| !n.is_empty())
                else {
                    continue;
                };
                flow.known.insert(name.to_string());
                let annotated = param.split('@').skip(1).any(|a| {
                    let a = a.trim_start();
                    let end = a
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                        .unwrap_or(a.len());
                    let last = a[..end].rsplit('.').next().unwrap_or("");
                    JAVA_REQUEST_ANNOTATIONS.contains(&last)
                });
                if JAVA_REQUEST_TYPE.is_match(param) {
                    flow.requests.insert(name.to_string());
                } else if annotated || params_are_input {
                    flow.tainted.insert(name.to_string());
                }
            }
        }
        let (from, to) = (scope.0.min(code.len()), scope.1.min(code.len()));
        let body = &code[from..to];
        let mut assigns: Vec<(&str, usize, usize)> = Vec::new();
        for caps in JAVA_ASSIGN.captures_iter(body) {
            let whole = caps.get(0).expect("whole match");
            let target = caps.get(1).expect("target");
            let start = from + target.start();
            if start > 0 && is_java_ident_byte(bytes[start - 1]) {
                continue;
            }
            let after = from + whole.end();
            if bytes.get(after) == Some(&b'=') {
                continue;
            }
            assigns.push((target.as_str(), after, java_expr_end(bytes, after)));
            flow.known.insert(target.as_str().to_string());
        }
        for caps in JAVA_FOREACH.captures_iter(body) {
            let var = caps.get(1).expect("loop variable");
            let after = from + caps.get(0).expect("whole match").end();
            assigns.push((var.as_str(), after, java_expr_end(bytes, after)));
            flow.known.insert(var.as_str().to_string());
        }
        for caps in JAVA_MUTATE.captures_iter(body) {
            let target = caps.get(1).expect("receiver");
            let start = from + target.start();
            if (start > 0 && is_java_ident_byte(bytes[start - 1]))
                || prev_non_space(bytes, start) == Some(b'.')
            {
                continue;
            }
            let open = from + caps.get(0).expect("whole match").end() - 1;
            assigns.push((target.as_str(), open + 1, java_close(bytes, open)));
        }
        for _ in 0..32 {
            let mut changed = false;
            for &(target, from, to) in &assigns {
                if !flow.tainted.contains(target) && flow.carries_input(reader, from, to) {
                    flow.tainted.insert(target.to_string());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        flow
    }

    fn var_carries_input(&self, name: &str) -> bool {
        self.tainted.contains(name)
            || (self.unknown_is_input
                && !self.known.contains(name)
                && !JAVA_WORDS.contains(&name)
                && name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_'))
    }

    fn carries_input(&self, reader: &JavaReader, from: usize, to: usize) -> bool {
        let to = to.min(reader.code.len());
        if from >= to {
            return false;
        }
        let mut text = reader.code.as_bytes()[from..to].to_vec();
        let found: Vec<(usize, usize)> = reader
            .sanitizer
            .find_iter(&reader.code[from..to])
            .map(|m| (m.start(), m.end() - 1))
            .collect();
        for (start, open) in found {
            let close = java_close(&text, open).min(text.len() - 1);
            for c in &mut text[start..=close] {
                *c = b' ';
            }
        }
        if let Some(clean_calls) = reader.clean_calls.filter(|c| !c.is_empty()) {
            let mut i = 0;
            while i < text.len() {
                if !(text[i].is_ascii_alphabetic() || text[i] == b'_' || text[i] == b'$')
                    || (i > 0 && is_java_ident_byte(text[i - 1]))
                {
                    i += 1;
                    continue;
                }
                let start = i;
                while i < text.len() && is_java_ident_byte(text[i]) {
                    i += 1;
                }
                let Ok(name) = std::str::from_utf8(&text[start..i]) else {
                    continue;
                };
                if !clean_calls.contains(name) {
                    continue;
                }
                let Some(open) = (i..text.len()).find(|&k| !text[k].is_ascii_whitespace()) else {
                    continue;
                };
                if text[open] != b'(' {
                    continue;
                }
                let own = match prev_non_space(&text, start) {
                    Some(b'.') => {
                        let dot = text[..start].iter().rposition(|&c| c == b'.').unwrap_or(0);
                        let before = text[..dot].trim_ascii_end();
                        before.ends_with(b")") || before.ends_with(b"this")
                    }
                    _ => true,
                };
                if own {
                    let close = java_close(&text, open).min(text.len() - 1);
                    for c in &mut text[start..=close] {
                        *c = b' ';
                    }
                    i = close + 1;
                }
            }
        }
        let Ok(text) = std::str::from_utf8(&text) else {
            return true;
        };
        if JAVA_SOURCE.is_match(text) {
            return true;
        }
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] == b'$')
                || (i > 0 && is_java_ident_byte(bytes[i - 1]))
            {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && is_java_ident_byte(bytes[i]) {
                i += 1;
            }
            if prev_non_space(bytes, start) == Some(b'.') {
                continue;
            }
            let name = &text[start..i];
            let next = next_non_space(bytes, i);
            if self.tainted.contains(name) {
                return true;
            }
            if self.requests.contains(name) {
                if next != Some(b'.') {
                    return true;
                }
                let rest = text[i..].trim_start()[1..].trim_start();
                if rest.starts_with("getInputStream") || rest.starts_with("getReader") {
                    return true;
                }
                continue;
            }
            if next != Some(b'.') && next != Some(b'(') && self.var_carries_input(name) {
                return true;
            }
        }
        false
    }
}

pub(crate) fn java_match_masked(
    file: &FileInfo,
    src: &str,
    at: usize,
    cache: &mut JavaFile,
) -> bool {
    if !java(file) {
        return false;
    }
    let Some(code) = cache
        .masked
        .get_or_insert_with(|| java_masked(src))
        .as_deref()
    else {
        return false;
    };
    code.as_bytes().get(at).is_some_and(|&b| b == b' ')
}

pub(crate) fn keep_java_input_flow(
    file: &FileInfo,
    src: &str,
    start: usize,
    matched: &str,
    rule: &str,
    cache: &mut JavaFile,
) -> bool {
    if !java(file) {
        return true;
    }
    if rule == "code.xss-reflected" && !src.contains("getWriter") {
        return false;
    }
    let (kind, sanitizer): (usize, &'static Regex) = match rule {
        "code.xss-reflected" => (0, &JAVA_SANITIZER_XSS),
        "code.path-traversal" => (1, &JAVA_SANITIZER_PATH),
        "code.command-injection" => (2, &JAVA_SANITIZER_CMD),
        _ => return true,
    };
    let Some(code) = cache
        .masked
        .get_or_insert_with(|| java_masked(src))
        .as_deref()
    else {
        return true;
    };
    let bytes = code.as_bytes();
    let lead = matched.len() - matched.trim_start().len();
    if bytes.get(start + lead).is_none_or(|&b| b == b' ') {
        return false;
    }
    if kind == 0 && !matched.contains("getWriter") {
        let receiver_end = matched
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .unwrap_or(matched.len());
        if prev_non_space(bytes, start) == Some(b'.')
            || !writer_of_response(code, &matched[..receiver_end])
        {
            return false;
        }
    }
    let clean = cache.clean[kind].get_or_insert_with(|| java_clean_methods(code, sanitizer));
    let reader = JavaReader {
        code,
        sanitizer,
        clean_calls: Some(clean),
    };
    let (params, scope) = java_enclosing_method(code, start);
    let flow = cache
        .flows
        .entry((kind, scope.0))
        .or_insert_with(|| JavaFlow::build(&reader, params, scope, kind == 2, kind == 2));
    if kind == 2 {
        if let Some(caps) = JAVA_LIST_SHELL_FLAG.captures(matched.trim()) {
            return flow.var_carries_input(caps.get(1).map_or("", |m| m.as_str()));
        }
        if let Some(caps) = JAVA_COMMAND_VAR.captures(matched.trim()) {
            let method = &src[scope.0.min(src.len())..scope.1.min(src.len())];
            return JAVA_SHELL_NAME.is_match(method)
                && JAVA_SHELL_FLAG_VALUE.is_match(method)
                && flow.var_carries_input(caps.get(1).map_or("", |m| m.as_str()));
        }
        let Some(sink) = JAVA_CMD_SINK.find(matched) else {
            return true;
        };
        let open = start + sink.end() - 1;
        return flow.carries_input(&reader, open + 1, java_close(bytes, open));
    }
    let open = start + matched.len() - 1;
    flow.carries_input(&reader, open + 1, java_close(bytes, open))
}

#[derive(Default)]
pub(crate) struct JavaFile {
    masked: Option<Option<String>>,
    clean: [Option<HashSet<String>>; 3],
    flows: HashMap<(usize, usize), JavaFlow>,
}

fn java_split_params(params: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in params.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&params[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&params[start..]);
    out
}

fn writer_of_response(code: &str, receiver: &str) -> bool {
    let bytes = code.as_bytes();
    code.match_indices(receiver).any(|(i, _)| {
        let end = i + receiver.len();
        if (i > 0 && is_java_ident_byte(bytes[i - 1]))
            || bytes.get(end).is_some_and(|&b| is_java_ident_byte(b))
        {
            return false;
        }
        let rest = code[end..].trim_start();
        let Some(rhs) = rest.strip_prefix('=') else {
            return false;
        };
        if rhs.starts_with('=') {
            return false;
        }
        let stop = rhs.find(';').unwrap_or(rhs.len());
        rhs[..stop].contains("getWriter")
    })
}

#[cfg(test)]
mod tests {
    use crate::rules::{FileInfo, check};

    #[test]
    fn go_sprintf_sql_injection_requires_sql_clause_keywords() {
        let f = FileInfo::new("handler.go");
        let sqli = |s| {
            check(&f, s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for s in [
            r#"q := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)"#,
            r#"q := fmt.Sprintf(`SELECT * FROM users WHERE name = '%s'`, name)"#,
            r#"q := fmt.Sprintf("INSERT INTO logs (msg) VALUES (%q)", msg)"#,
            r#"q := fmt.Sprintf("UPDATE users SET role = '%s' WHERE id = %d", role, id)"#,
            r#"q := fmt.Sprintf("UPDATE public.users SET name = '%s'", name)"#,
            r#"q := fmt.Sprintf("UPDATE users AS u SET name = '%s'", name)"#,
            r#"q := fmt.Sprintf("UPDATE users u SET name = '%s'", name)"#,
            r#"q := fmt.Sprintf("UPDATE %s SET active = true", table)"#,
            r#"q := fmt.Sprintf("UPDATE %s.%s SET active = true", schema, table)"#,
            r#"q := fmt.Sprintf("UPDATE %s AS u SET active = true", table)"#,
            r#"q := fmt.Sprintf(`UPDATE %s SET active = true`, table)"#,
            r#"q := fmt.Sprintf("DELETE FROM sessions WHERE token = %v", tok)"#,
            r#"q := fmt.Sprintf("SELECT * FROM \"users\" WHERE id = %s", id)"#,
            r#"q := fmt.Sprintf("SELECT 'active', id FROM users WHERE id = %s", id)"#,
            r#"q := fmt.Sprintf("SELECT '%s' FROM users", name)"#,
            r#"q := fmt.Sprintf(`SELECT %s FROM users`, col)"#,
            r#"q := fmt.Sprintf(`SELECT "id" FROM users WHERE name = '%s'`, name)"#,
            r#"q := fmt.Sprintf("SELECT id\nFROM users\nWHERE id = %s", id)"#,
            r#"q := fmt.Sprintf("UPDATE users\n\tSET role = '%s'\nWHERE id = %d", role, id)"#,
            r#"q := fmt.Sprintf("DELETE\nFROM sessions WHERE token = '%s'", tok)"#,
            r#"q := fmt.Sprintf("SELECT name FROM users WHERE email = '%s' AND active = 1", email)"#,
        ] {
            assert!(sqli(s), "expected code.sql-injection for: {s}");
        }
        for s in [
            r#"msg := fmt.Sprintf("updated: %d nodes", n)"#,
            r#"msg := fmt.Sprintf("selection is larger than %d bytes", n)"#,
            r#"msg := fmt.Sprintf("Deletes %s", name)"#,
            r#"msg := fmt.Sprintf("update check returned %d", code)"#,
            r#"msg := fmt.Sprintf("update Helm release Secret %q", s)"#,
            r#"msg := fmt.Sprintf("selected\n%d files from %s", n, dir)"#,
            r#"msg := fmt.Sprintf("inserted %d rows\ninto %s", n, table)"#,
            r#"q := fmt.Sprintf("SELECT * FROM users WHERE id = 1") + fmt.Sprintf(" -- %s", note)"#,
        ] {
            assert!(!sqli(s), "unexpected code.sql-injection for: {s}");
        }
    }

    #[test]
    fn go_query_concat_sql_injection_matches_escaped_whitespace() {
        let f = FileInfo::new("handler.go");
        let sqli = |s| {
            check(&f, s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for s in [
            r#"rows, _ := db.Query("SELECT id\nFROM users WHERE id = " + id)"#,
            r#"rows, _ := db.Query("SELECT id\tFROM users WHERE id = " + id)"#,
            r#"rows, _ := db.Query("SELECT id\r\nFROM users WHERE id = " + id)"#,
            r#"row := db.QueryRow("SELECT name\nFROM users WHERE id = " + id)"#,
            r#"_, err := db.Exec("UPDATE users\nSET role = " + role)"#,
            r#"_, err := db.Exec("DELETE\nFROM sessions WHERE id = " + id)"#,
            r#"row := db.QueryRowContext(ctx, "SELECT name\nFROM users WHERE id = " + id)"#,
            // A raw string has no escapes; a real line break still counts.
            "rows, _ := db.Query(`SELECT id\nFROM users WHERE id = ` + id)",
        ] {
            assert!(sqli(s), "expected code.sql-injection for: {s}");
        }
        for s in [
            r#"rows, _ := db.Query("selected\n" + n)"#,
            r#"rows, _ := db.Query("selected\n" + n + " files from " + dir)"#,
            r#"_, err := db.Exec("updated\n" + n + " rows")"#,
            r#"rows, _ := db.Query("SELECT id\nFROM users WHERE id = ?", id)"#,
            // In a raw string `\n` is a backslash and an `n`, not whitespace.
            r#"rows, _ := db.Query(`SELECT id\nFROM users WHERE id = ` + id)"#,
        ] {
            assert!(!sqli(s), "unexpected code.sql-injection for: {s}");
        }
    }

    #[test]
    fn sql_injection_concat_reads_whole_string_literals() {
        let sqli = |name: &str, s: &str| {
            check(&FileInfo::new(name), s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for (name, s) in [
            (
                "db.js",
                r#"db.query("SELECT * FROM users WHERE name = '" + name + "'");"#,
            ),
            (
                "db.js",
                r"db.query('SELECT * FROM users WHERE name = \'' + name + '\'');",
            ),
            (
                "db.ts",
                r#"db.query("SELECT * FROM users WHERE kind = \"a\" AND name = '" + name + "'");"#,
            ),
            (
                "db.php",
                r"$sql = 'SELECT * FROM users WHERE id = \'' . $id . '\'';",
            ),
            (
                "db.php",
                "$sql = \"SELECT * FROM users\n    WHERE id = '\" . $id . \"'\";",
            ),
            ("db.rb", r"sql = 'SELECT * FROM users WHERE id = ' + @id"),
            (
                "db.go",
                "q := `SELECT * FROM users WHERE name = '` + name + \"'\"",
            ),
        ] {
            assert!(sqli(name, s), "expected code.sql-injection in {name}: {s}");
        }
        for (name, s) in [
            (
                "db.js",
                r#"db.query("SELECT * FROM users WHERE name = '" + "admin" + "'");"#,
            ),
            ("db.js", r#"const sel = "a[name='" + key + "']";"#),
            (
                "db.php",
                r"$sql = 'SELECT * FROM users WHERE id = ' . (int)$id;",
            ),
            (
                "db.php",
                r"$sql = 'SELECT * FROM users WHERE id = ' . intval($id);",
            ),
            (
                "db.rb",
                r#"sql = "SELECT * FROM users WHERE id = " + id.to_i.to_s"#,
            ),
            (
                "db.go",
                r#"q := fmt.Sprintf("SELECT * FROM users LIMIT %d OFFSET %d", limit, offset)"#,
            ),
            (
                "db.go",
                r#"q := "SELECT * FROM users WHERE id = " + strconv.FormatInt(id, 10)"#,
            ),
        ] {
            assert!(
                !sqli(name, s),
                "unexpected code.sql-injection in {name}: {s}"
            );
        }
    }

    #[test]
    fn js_sql_injection_skips_tagged_templates() {
        let sqli = |name: &str, s: &str| {
            check(&FileInfo::new(name), s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for name in ["db.js", "db.ts"] {
            for s in [
                "const rows = await sql`SELECT * FROM users WHERE id = ${id}`;",
                "const rows = await db.execute(sql`SELECT * FROM users WHERE id = ${id}`);",
                "const rows = await sql<User[]>`SELECT * FROM users WHERE id = ${id}`;",
                "const rows = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;",
                "const q = Prisma.sql`SELECT * FROM users WHERE id = ${id}`;",
                "const q = SQL`UPDATE users SET name = ${name} WHERE id = ${id}`;",
            ] {
                assert!(
                    !sqli(name, s),
                    "unexpected code.sql-injection in {name}: {s}"
                );
            }
            for s in [
                "db.query(`SELECT * FROM users WHERE id = ${id}`);",
                "const q = `SELECT * FROM users WHERE id = ${id}`;",
                "const q =`SELECT * FROM users WHERE id = ${id}`;",
                "const f = (id) =>`SELECT * FROM users WHERE id = ${id}`;",
                "`DELETE FROM sessions WHERE id = ${id}`",
                "db.query(String.raw`SELECT * FROM users WHERE id = ${id}`);",
                "db.execute(sql.raw`SELECT * FROM users WHERE id = ${id}`);",
                "await sql.unsafe`SELECT * FROM users WHERE id = ${id}`;",
            ] {
                assert!(sqli(name, s), "expected code.sql-injection in {name}: {s}");
            }
        }
        // An untagged literal on its own line is reported on that line, not the one above.
        let src = "db.query(\n`SELECT * FROM users WHERE id = ${id}`\n);\n";
        let lines: Vec<_> = check(&FileInfo::new("db.js"), src, false)
            .iter()
            .filter(|x| x.rule == "code.sql-injection")
            .map(|x| x.line)
            .collect();
        assert_eq!(lines, vec![2]);
    }

    #[test]
    fn js_and_python_sql_injection_match_escaped_whitespace() {
        let js_file = FileInfo::new("app.js");
        let py_file = FileInfo::new("views.py");
        let sqli = |f: &FileInfo, s: &str| {
            check(f, s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for s in [
            r#"db.query("SELECT id\nFROM users WHERE id = " + id);"#,
            r#"db.query('SELECT id\tFROM users WHERE id = ' + id);"#,
            r#"db.query("UPDATE users\nSET role = " + role);"#,
            r#"db.query("DELETE\nFROM sessions WHERE id = " + id);"#,
            r#"db.query("INSERT\nINTO logs VALUES (" + msg);"#,
        ] {
            assert!(sqli(&js_file, s), "expected JS code.sql-injection for: {s}");
        }
        for s in [
            r#"const msg = "selected\n" + n + " files";"#,
            r#"const msg = "selected\n" + n + " files from " + dir;"#,
            r#"const msg = "inserted\n" + n + " rows";"#,
        ] {
            assert!(
                !sqli(&js_file, s),
                "unexpected JS code.sql-injection for: {s}"
            );
        }
        for s in [
            r#"cur.execute("SELECT id\nFROM users WHERE id = %s" % uid)"#,
            r#"cur.execute('SELECT id\tFROM users WHERE id = %s' % uid)"#,
            r#"cur.execute(f"SELECT id\nFROM users WHERE id = {uid}")"#,
            r#"cur.execute(f'SELECT id\r\nFROM users WHERE id = {uid}')"#,
            r#"cur.execute("UPDATE users\nSET name = '{}'".format(name))"#,
            r#"cur.execute("DELETE\nFROM sessions WHERE token = " + tok)"#,
            r#"cur.execute("INSERT\nINTO logs VALUES (%s)" % msg)"#,
        ] {
            assert!(
                sqli(&py_file, s),
                "expected Python code.sql-injection for: {s}"
            );
        }
        for s in [
            r#"msg = "selected\n%d files" % n"#,
            r#"msg = "selected\n%d files from %s" % (n, dir)"#,
            r#"msg = f"selected\n{n} files""#,
            r#"msg = "inserted %d rows\ninto %s" % (n, table)"#,
        ] {
            assert!(
                !sqli(&py_file, s),
                "unexpected Python code.sql-injection for: {s}"
            );
        }
    }

    #[test]
    fn kotlin_sql_injection_matches_string_templates() {
        let sqli = |name: &str, s: &str| {
            check(&FileInfo::new(name), s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        let templates = [
            r#"val q = "SELECT id FROM users WHERE id = $id""#,
            r#"val q = "SELECT id FROM users WHERE id = ${id}""#,
            r#"val q = "SELECT id FROM users WHERE name = '${user.name}'""#,
            r#"val q = "SELECT id\nFROM users WHERE id = $id""#,
            r#"val q = "UPDATE users SET role = '$role' WHERE id = 1""#,
            r#"val q = "DELETE FROM sessions WHERE id = $id""#,
            r#"val q = "INSERT INTO logs VALUES ('$msg')""#,
            // A positional placeholder first, then a template.
            r#"val q = "SELECT id FROM users WHERE a = $1 AND b = $name""#,
            // A raw string.
            r#"val q = """SELECT id FROM users WHERE id = $id""""#,
            // A quoted identifier right before the interpolation.
            r#"val u = """SELECT id FROM "$table" WHERE id = 1""""#,
        ];
        for name in ["Repo.kt", "build.gradle.kts"] {
            for s in templates {
                assert!(sqli(name, s), "expected code.sql-injection in {name}: {s}");
            }
            for s in [
                r#"val msg = "Selected $n users from the list""#,
                // A raw string starting with a word that begins with a keyword.
                r#"val msg = """Selected $n rows from $table""""#,
                // "from" inside an interpolated name is not the SQL keyword.
                r#"val m = """Select a date range: $from - $to""""#,
                r#"val n = """Select between ${from} and ${to}""""#,
                r#"val o = """Select rows between $dateFrom and $dateTo""""#,
                r#"val msg = "updated $n rows""#,
                r#"val q = "SELECT id FROM users WHERE id = ?""#,
                r#"val q = "SELECT id FROM users WHERE id = $1""#,
                r#"val q = "SELECT id FROM prices WHERE currency = '\$'""#,
                r#"val q = "SELECT id FROM users WHERE name = '\$name'""#,
                r#"val q = "SELECT id FROM users"; val label = "$name""#,
            ] {
                assert!(
                    !sqli(name, s),
                    "unexpected code.sql-injection in {name}: {s}"
                );
            }
        }
        // In Java, Scala and Groovy sources the rule does not run.
        for name in ["Repo.java", "Repo.scala", "Repo.groovy"] {
            for s in templates {
                assert!(
                    !sqli(name, s),
                    "unexpected code.sql-injection in {name}: {s}"
                );
            }
        }
    }

    #[test]
    fn scala_sql_injection_matches_interpolators() {
        let sqli = |name: &str, s: &str| {
            check(&FileInfo::new(name), s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for name in ["Repo.scala", "Main.sc"] {
            for s in [
                r#"val q = s"SELECT id FROM users WHERE id = $id""#,
                r#"val q = s"SELECT id FROM users WHERE id = ${user.id}""#,
                r#"val q = s"SELECT id FROM users WHERE name = '${user.name}'""#,
                r#"val q = s"SELECT id\nFROM users WHERE id = $id""#,
                r#"val q = s"UPDATE users SET role = '$role' WHERE id = 1""#,
                r#"val q = s"DELETE FROM sessions WHERE id = $id""#,
                r#"val q = s"INSERT INTO logs VALUES ('$msg')""#,
                // The f interpolator formats its holes the same way.
                r#"val q = f"SELECT id FROM users WHERE id = $id%d""#,
                // A positional placeholder first, then a hole.
                r#"val q = s"SELECT id FROM users WHERE a = $1 AND b = $name""#,
                // Triple-quoted strings, so quotes inside need no escaping.
                r#"val q = s"""SELECT id FROM users WHERE id = $id""""#,
                // A quoted identifier right before the interpolation.
                r#"val u = s"""SELECT id FROM "$table" WHERE id = 1""""#,
                r#"val q = s"""SELECT id FROM users WHERE name = '${user.name}'""""#,
                r#"val q = f"""SELECT id FROM users WHERE id = $id%d""""#,
            ] {
                assert!(sqli(name, s), "expected code.sql-injection in {name}: {s}");
            }
            for s in [
                r#"val msg = s"Selected $n users from the list""#,
                r#"val msg = s"updated $n rows""#,
                r#"val q = s"SELECT id FROM users WHERE id = ?""#,
                r#"val q = s"SELECT id FROM users WHERE id = $1""#,
                r#"val q = s"SELECT id FROM prices WHERE currency = '\$'""#,
                r#"val q = s"SELECT id FROM users WHERE name = '\$name'""#,
                // Slick and doobie bind their $ holes as parameters.
                r#"val q = sql"SELECT id FROM users WHERE id = $id""#,
                // Without an interpolator a $ is just text in Scala.
                r#"val q = "SELECT id FROM users WHERE id = $id""#,
                r#"val msg = s"""Selected $n users from the list""""#,
                // A triple-quoted string starting with a word that begins with a keyword.
                r#"val msg = s"""Selected $n rows from $table""""#,
                // "from" inside an interpolated name is not the SQL keyword.
                r#"val m = s"""Select a date range: $from - $to""""#,
                r#"val n = s"""Select between ${from} and ${to}""""#,
                r#"val o = s"""Select rows between $dateFrom and $dateTo""""#,
                r#"val q = s"""SELECT id FROM users WHERE id = ?""""#,
                r#"val q = sql"""SELECT id FROM users WHERE id = $id""""#,
                r#"val q = """SELECT id FROM users WHERE id = $id""""#,
            ] {
                assert!(
                    !sqli(name, s),
                    "unexpected code.sql-injection in {name}: {s}"
                );
            }
        }
        for s in [
            r#"val q = s"SELECT id FROM users WHERE id = $id""#,
            r#"val q = f"SELECT id FROM users WHERE id = $id%d""#,
        ] {
            for name in ["Repo.java", "Repo.groovy"] {
                assert!(
                    !sqli(name, s),
                    "unexpected code.sql-injection in {name}: {s}"
                );
            }
        }
    }

    #[test]
    fn jvm_and_csharp_sql_injection_match_escaped_whitespace() {
        let sqli = |name: &str, s: &str| {
            check(&FileInfo::new(name), s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for name in ["UserRepo.java", "UserRepo.kt", "Users.cs"] {
            for s in [
                r#"q = "SELECT id\nFROM users WHERE id = " + id;"#,
                r#"q = "SELECT id\tFROM users WHERE id = " + id;"#,
                r#"q = "SELECT id\r\nFROM users WHERE id = " + id;"#,
                r#"q = "UPDATE users\nSET role = " + role;"#,
                r#"q = "DELETE\nFROM sessions WHERE id = " + id;"#,
                r#"q = "INSERT\nINTO logs VALUES (" + msg;"#,
            ] {
                assert!(sqli(name, s), "expected code.sql-injection in {name}: {s}");
            }
            for s in [
                r#"msg = "selected\n" + n + " files";"#,
                r#"msg = "selected\n" + n + " files from " + dir;"#,
                r#"msg = "inserted\n" + n + " rows";"#,
            ] {
                assert!(
                    !sqli(name, s),
                    "unexpected code.sql-injection in {name}: {s}"
                );
            }
        }
        // The C# interpolated branch, plain and verbatim.
        for s in [
            r#"q = $"SELECT Id\nFROM Users WHERE Id = {id}";"#,
            r#"q = $"SELECT Id\tFROM Users WHERE Id = {id}";"#,
            r#"q = $"SELECT Id\r\nFROM Users WHERE Id = {id}";"#,
            r#"q = $"UPDATE Users\nSET Role = {role}";"#,
            r#"q = $"DELETE\nFROM Sessions WHERE Id = {id}";"#,
            r#"q = $@"SELECT Id FROM Users WHERE Id = {id}";"#,
            // `@$"` is the same verbatim interpolation, `$` and `@` swapped.
            r#"q = @$"SELECT ""Id"" FROM Users WHERE Id = {id}";"#,
            "q = $@\"SELECT Id\nFROM Users WHERE Id = {id}\";",
        ] {
            assert!(sqli("Users.cs", s), "expected code.sql-injection: {s}");
        }
        for s in [
            r#"msg = $"selected\n{n} files";"#,
            r#"msg = $"selected\n{n} files from {dir}";"#,
            r#"msg = $"updated\n{n} rows";"#,
        ] {
            assert!(!sqli("Users.cs", s), "unexpected code.sql-injection: {s}");
        }
    }

    #[test]
    fn php_sql_injection_matches_escaped_whitespace() {
        let f = FileInfo::new("db.php");
        let sqli = |s| {
            check(&f, s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for s in [
            // Interpolation.
            r#"$q = "SELECT id\nFROM users WHERE id = $id";"#,
            r#"$q = "SELECT id\tFROM users WHERE id = $id";"#,
            r#"$q = "SELECT id\r\nFROM users WHERE id = {$id}";"#,
            r#"$q = "UPDATE users\nSET role = '$role'";"#,
            r#"$q = "DELETE\nFROM sessions WHERE id = $id";"#,
            r#"$q = "INSERT\nINTO logs VALUES ('$msg')";"#,
            // Concatenation.
            r#"$q = "SELECT id\nFROM users WHERE id = " . $id;"#,
            r#"$q = "UPDATE users\nSET role = " . $role;"#,
            r#"$q = "DELETE\nFROM sessions WHERE id = " . $id;"#,
        ] {
            assert!(sqli(s), "expected code.sql-injection for: {s}");
        }
        for s in [
            r#"$msg = "selected\n$n files";"#,
            r#"$msg = "selected\n$n files from $dir";"#,
            r#"$msg = "selected\n" . $n . " files from " . $dir;"#,
            r#"$msg = "updated\n$n rows";"#,
            r#"$q = "SELECT id\nFROM users WHERE id = ?";"#,
        ] {
            assert!(!sqli(s), "unexpected code.sql-injection for: {s}");
        }
    }

    #[test]
    fn ruby_sql_injection_matches_escaped_whitespace() {
        let f = FileInfo::new("db.rb");
        let sqli = |s| {
            check(&f, s, false)
                .iter()
                .any(|x| x.rule == "code.sql-injection")
        };
        for s in [
            r##"q = "SELECT id\nFROM users WHERE id = #{id}""##,
            r##"q = "SELECT id\tFROM users WHERE id = #{id}""##,
            r##"q = "SELECT id\r\nFROM users WHERE id = #{id}""##,
            r##"q = "UPDATE users\nSET role = '#{role}'""##,
            r##"q = "DELETE\nFROM sessions WHERE id = #{id}""##,
            r##"q = "INSERT\nINTO logs VALUES ('#{msg}')""##,
        ] {
            assert!(sqli(s), "expected code.sql-injection for: {s}");
        }
        for s in [
            r##"msg = "selected\n#{n} files""##,
            r##"msg = "selected\n#{n} files from #{dir}""##,
            r##"msg = "updated\n#{n} rows""##,
            r##"q = "SELECT id\nFROM users WHERE id = ?""##,
        ] {
            assert!(!sqli(s), "unexpected code.sql-injection for: {s}");
        }
    }

    #[test]
    fn xss_inner_html_skips_sanitizers_and_static_templates() {
        let f = FileInfo::new("view.js");
        let xss = |s| {
            check(&f, s, false)
                .iter()
                .any(|x| x.rule == "code.xss-inner-html")
        };
        for s in [
            r#"el.innerHTML = userHtml;"#,
            r#"el.outerHTML += html;"#,
            r#"el.innerHTML = `<p>${name}</p>`;"#,
            r#"el.innerHTML = `<p>$${name}</p>`;"#,
            r#"el.innerHTML = `${name}`;"#,
            r#"el.outerHTML += `<li>${item}</li>`;"#,
            r#"el.innerHTML = `<b>hi</b>` + userHtml;"#,
            r#"el.innerHTML = `<b>hi</b>` + userHtml; // comment"#,
            "el.innerHTML = `\n  <p>${name}</p>\n`;",
            r#"sanitizedEl.innerHTML = userHtml;"#,
            r#"el.innerHTML = unsanitizedHtml;"#,
            r#"el.innerHTML = notDOMPurify;"#,
            r#"el.innerHTML = userHtml + sanitize(other);"#,
            r#"el.innerHTML = sanitize(other) + userHtml;"#,
            r#"el.innerHTML = userHtml; // TODO: sanitize"#,
            r#"el.innerHTML = userHtml // TODO: sanitize"#,
            r#"el.innerHTML = userHtml /* sanitize */"#,
            r#"el.innerHTML = userHtml + "sanitize";"#,
            r#"el.innerHTML = userHtml + 'purify';"#,
            r#"el.innerHTML = userHtml + `sanitize`;"#,
            r#"a.innerHTML = userHtml; b.innerHTML = sanitize(other);"#,
            r#"b.innerHTML = sanitize(other); a.innerHTML = userHtml;"#,
            r#"el.innerHTML = '\';' + userHtml;"#,
            r#"el.innerHTML = "\";" + userHtml;"#,
            r#"el.innerHTML = `\`;${userHtml}`;"#,
        ] {
            assert!(xss(s), "expected code.xss-inner-html for: {s}");
        }
        for s in [
            r#"el.innerHTML = '';"#,
            r#"el.innerHTML = "";"#,
            r#"el.innerHTML = ``;"#,
            r#"el.innerHTML = "<b>static</b>";"#,
            r#"el.innerHTML = 'it\'s static';"#,
            r#"el.innerHTML = `\`static\``;"#,
            r#"a.innerHTML = sanitize(x); b.innerHTML = '';"#,
            r#"el.innerHTML = DOMPurify.sanitize(html);"#,
            r#"el.innerHTML = DOMPurify.sanitize("https://example.com");"#,
            r#"el.innerHTML = sanitize(userHtml);"#,
            r#"el.innerHTML = sanitizeHtml(userHtml);"#,
            r#"el.innerHTML = html_sanitize(userHtml);"#,
            r#"el.innerHTML = purify(userHtml);"#,
            r#"el.outerHTML += DOMPurify.sanitize(item);"#,
            r#"el.innerHTML = `<div class="row">loading</div>`;"#,
            r#"el.innerHTML = `<div class="row">loading</div>`"#,
            r#"el.innerHTML = `<div class="row">loading</div>`; // placeholder"#,
            r#"el.innerHTML = `<span>$5</span>`;"#,
            r#"el.innerHTML = `<span>cost: $$</span>`;"#,
            r#"el.outerHTML += `<hr>`;"#,
        ] {
            assert!(!xss(s), "unexpected code.xss-inner-html for: {s}");
        }
    }

    fn servlet(body: &str, extra: &str) -> String {
        format!(
            "public class T extends HttpServlet {{\n    @Override\n    public void doPost(HttpServletRequest request, HttpServletResponse response)\n            throws ServletException, IOException {{\n{body}\n    }}\n{extra}}}\n"
        )
    }

    fn rule_lines(f: &FileInfo, src: &str, rule: &str) -> Vec<usize> {
        check(f, src, false)
            .into_iter()
            .filter(|x| x.rule == rule)
            .map(|x| x.line)
            .collect()
    }

    #[test]
    fn java_reflected_xss_needs_request_input_without_html_encoding() {
        let java = FileInfo::new("web/EchoServlet.java");
        let xss = |src: &str| !rule_lines(&java, src, "code.xss-reflected").is_empty();
        for body in [
            r#"String param = request.getParameter("q");
response.getWriter().print(param);"#,
            r#"String param = "";
java.util.Enumeration<String> headers = request.getHeaders("Referer");
if (headers != null && headers.hasMoreElements()) { param = headers.nextElement(); }
param = java.net.URLDecoder.decode(param, "UTF-8");
response.getWriter().format(java.util.Locale.US, param, obj);"#,
            r#"String bar = request.getHeader("Referer");
Object[] obj = {"a", bar};
response.getWriter().format("Formatted like: %1$s and %2$s.", obj);"#,
            r#"String param = request.getQueryString();
java.io.PrintWriter out = response.getWriter();
out.write(param.toCharArray(), 0, param.length());"#,
            r#"javax.servlet.http.Cookie[] cookies = request.getCookies();
String param = "none";
for (javax.servlet.http.Cookie c : cookies) { param = c.getValue(); }
StringBuilder sb = new StringBuilder();
sb.append(param);
response.getWriter().println("Hello " + sb.toString());"#,
            r#"String param = request.getParameter("q");
String bar = new Test().doSomething(request, param);
response.getWriter().println(bar);"#,
        ] {
            let src = servlet(
                body,
                "    private class Test {\n        public String doSomething(HttpServletRequest request, String param) {\n            return param + \"!\";\n        }\n    }\n",
            );
            assert!(xss(&src), "expected code.xss-reflected for:\n{src}");
        }
        let spring = r#"@Controller
class Hello {
    @GetMapping("/hi")
    void hi(@RequestParam("name") String name, HttpServletResponse response) throws IOException {
        response.getWriter().write("<p>" + name + "</p>");
    }
}
"#;
        assert_eq!(rule_lines(&java, spring, "code.xss-reflected"), [5]);
        for body in [
            r#"response.getWriter().println("<p>Hello</p>");"#,
            r#"String param = request.getParameter("q");
response.getWriter().print(org.owasp.esapi.ESAPI.encoder().encodeForHTML(param));"#,
            r#"String param = request.getParameter("q");
String bar = org.springframework.web.util.HtmlUtils.htmlEscape(param);
response.getWriter().print(bar);"#,
            r#"String param = request.getParameter("q");
response.getWriter().print(Encode.forHtml(param));"#,
            r#"String param = request.getParameter("q");
String bar = new Test().doSomething(request, param);
response.getWriter().println(bar);"#,
            r#"String param = request.getParameter("q");
System.out.println(param);
StringBuilder sb = new StringBuilder();
sb.append(param);"#,
            r#"String param = request.getParameter("q");
String g = "barbarians_at_the_gate";
String bar = thing.doSomething(g);
response.getWriter().print(bar);"#,
            r#"String param = request.getParameter("q");
// response.getWriter().print(param);"#,
        ] {
            let src = servlet(
                body,
                "    private class Test {\n        public String doSomething(HttpServletRequest request, String param) {\n            String bar = org.springframework.web.util.HtmlUtils.htmlEscape(param);\n            return bar;\n        }\n    }\n",
            );
            assert!(!xss(&src), "unexpected code.xss-reflected for:\n{src}");
        }
        let helper = "class Out {\n    void show(java.io.PrintWriter out, String text) {\n        out.println(text);\n    }\n}\n";
        assert!(!xss(helper), "a writer that is not a response's");
    }

    #[test]
    fn java_path_traversal_needs_request_input() {
        let java = FileInfo::new("web/FileServlet.java");
        let path = |src: &str| rule_lines(&java, src, "code.path-traversal");
        let src = servlet(
            r#"String param = request.getParameter("file");
String fileName = org.owasp.benchmark.helpers.Utils.TESTFILES_DIR + param;
java.io.FileInputStream fis = new java.io.FileInputStream(new java.io.File(fileName));
java.nio.file.Path p = java.nio.file.Paths.get(param);
java.io.File target = new java.io.File(new java.io.File(BASE), param);"#,
            "",
        );
        assert_eq!(path(&src), [7, 8, 9]);
        let spring = "class Files {\n    @GetMapping(\"/f/{name}\")\n    byte[] get(@PathVariable String name) throws IOException {\n        return java.nio.file.Files.readAllBytes(Path.of(ROOT, name));\n    }\n}\n";
        assert_eq!(path(spring), [4]);
        for src in [
            servlet(
                r#"String param = request.getParameter("file");
java.io.File config = new java.io.File(BASE_DIR, "config.yml");
java.io.File named = new java.io.File(BASE_DIR, FilenameUtils.getName(param));"#,
                "",
            ),
            "class Store {\n    java.io.File open(String dir, String name) {\n        return new java.io.File(dir, name);\n    }\n}\n".to_string(),
            "class Store {\n    java.io.File home = new java.io.File(System.getProperty(\"user.home\"));\n}\n".to_string(),
        ] {
            assert!(path(&src).is_empty(), "unexpected code.path-traversal for:\n{src}");
        }
    }

    #[test]
    fn java_command_injection_skips_commands_built_only_from_constants() {
        let java = FileInfo::new("web/CmdServlet.java");
        let cmdi = |src: &str| !rule_lines(&java, src, "code.command-injection").is_empty();
        for src in [
            servlet(
                r#"String param = request.getHeader("x");
String a1 = "sh";
String a2 = "-c";
String[] args = {a1, a2, "echo " + param};
ProcessBuilder pb = new ProcessBuilder(args);
pb.start();"#,
                "",
            ),
            servlet(
                r#"String param = request.getHeader("x");
java.util.List<String> argList = new java.util.ArrayList<String>();
argList.add("sh");
argList.add("-c");
argList.add("echo " + param);
ProcessBuilder pb = new ProcessBuilder();
pb.command(argList);"#,
                "",
            ),
            servlet(
                r#"String param = request.getHeader("x");
String[] argsEnv = {param};
Runtime r = Runtime.getRuntime();
Process p = r.exec(cmd, argsEnv);"#,
                "",
            ),
            "class Ping {\n    void ping(String host) throws IOException {\n        Runtime.getRuntime().exec(\"ping \" + host);\n    }\n}\n".to_string(),
        ] {
            assert!(cmdi(&src), "expected code.command-injection for:\n{src}");
        }
        for src in [
            servlet(
                r#"String param = request.getHeader("x");
String bar = doSomething(request, param);
String cmd = org.owasp.benchmark.helpers.Utils.getOSCommandString("echo");
String[] argsEnv = {bar};
Runtime r = Runtime.getRuntime();
Process p = r.exec(cmd, argsEnv);"#,
                "    private static String doSomething(HttpServletRequest request, String param) {\n        String g = \"barbarians_at_the_gate\";\n        String bar = thing.doSomething(g);\n        return bar;\n    }\n",
            ),
            servlet(
                r#"String param = request.getHeader("x");
java.util.List<String> argList = new java.util.ArrayList<String>();
argList.add("sh");
argList.add("-c");
argList.add("echo safe");
ProcessBuilder pb = new ProcessBuilder();
pb.command(argList);"#,
                "",
            ),
            servlet(
                r#"String param = request.getHeader("x");
String[] args = {"git", "log", param};
ProcessBuilder pb = new ProcessBuilder(args);"#,
                "",
            ),
            servlet(
                r#"String param = request.getHeader("x");
String cmd = "ls " + org.owasp.esapi.ESAPI.encoder().encodeForOS(new UnixCodec(), param);
Runtime.getRuntime().exec(cmd);"#,
                "",
            ),
        ] {
            assert!(!cmdi(&src), "unexpected code.command-injection for:\n{src}");
        }
    }

    #[test]
    fn jvm_command_injection_catches_process_builder_and_multi_arg_runtime_exec() {
        let java = FileInfo::new("api/ExecServlet.java");
        let kt = FileInfo::new("api/Exec.kt");
        let cmdi = |f: &FileInfo, s: &str| {
            check(f, s, false)
                .iter()
                .any(|x| x.rule == "code.command-injection")
        };
        for s in [
            r#"Runtime.getRuntime().exec("ping " + host);"#,
            r#"Runtime.getRuntime().exec("ping " + host, env);"#,
            r#"Runtime.getRuntime().exec(cmd);"#,
            r#"Runtime.getRuntime().exec(args, argsEnv);"#,
            r#"Runtime.getRuntime().exec(args, argsEnv, dir);"#,
            r#"Runtime.getRuntime().exec(cmd + param);"#,
            r#"Runtime.getRuntime().exec(new String[] { "sh", "-c", "echo " + param });"#,
            r#"Runtime.getRuntime().exec(new String[] { "cmd.exe", "/c", cmd }, env);"#,
            "Runtime r = Runtime.getRuntime();\nProcess p = r.exec(args, argsEnv);",
            r#"new ProcessBuilder("sh", "-c", "echo " + param).start();"#,
            r#"new ProcessBuilder("bash", "-c", cmd).start();"#,
            r#"new ProcessBuilder("/bin/sh", "-c", cmd).start();"#,
            r#"new ProcessBuilder("cmd.exe", "/c", "echo " + param).start();"#,
            r#"new ProcessBuilder("cmd", "/C", cmd).start();"#,
            r#"new ProcessBuilder(Arrays.asList("sh", "-c", cmd)).start();"#,
            r#"new ProcessBuilder(List.of("/bin/bash", "-c", cmd)).start();"#,
            r#"new ProcessBuilder(new String[] { "sh", "-c", cmd }).start();"#,
            r#"new ProcessBuilder(new String[] { "cmd.exe", "/c", cmd }).start();"#,
            r#"pb.command("sh", "-c", "echo " + param);"#,
            r#"pb.command(Arrays.asList("cmd.exe", "/c", cmd));"#,
            r#"pb.command(List.of("sh", "-c", cmd));"#,
            r#"pb.command(new String[] { "sh", "-c", cmd });"#,
            "argList.add(\"sh\");\nargList.add(\"-c\");\nargList.add(\"echo \" + param);",
            "argList.add(\"cmd.exe\");\nargList.add(\"/c\");",
            "args.add(\"sh\");\nlogger.info(\"running command\");\nargs.add(\"-c\");\nargs.add(cmd);",
        ] {
            assert!(cmdi(&java, s), "expected code.command-injection for: {s}");
        }
        for s in [
            r#"ProcessBuilder("sh", "-c", cmd).start()"#,
            r#"ProcessBuilder(listOf("/bin/sh", "-c", cmd)).start()"#,
            "argList.add(\"sh\")\nargList.add(\"-c\")",
            "val r: Runtime = Runtime.getRuntime()\nr.exec(cmd)",
        ] {
            assert!(
                cmdi(&kt, s),
                "expected Kotlin code.command-injection for: {s}"
            );
        }
        for s in [
            r#"Runtime.getRuntime().exec("git status");"#,
            r#"Runtime.getRuntime().exec("git status", env);"#,
            r#"Runtime.getRuntime().exec(new String[] { "git", "status" });"#,
            "Runtime r = Runtime.getRuntime();\nProcess p = r.exec(\"git status\");",
            "Runtime r = Runtime.getRuntime();\nlong mem = r.freeMemory();",
            "Runtime rt = Runtime.getRuntime();\ndb.exec(query);",
            "Runtime r = Runtime.getRuntime();\nr = other;\nr.exec(query);",
            "// Runtime r = Runtime.getRuntime();\nr.exec(query);",
            r#"new ProcessBuilder("git", "status").start();"#,
            r#"new ProcessBuilder("sh", "deploy.sh").start();"#,
            r#"new ProcessBuilder(Arrays.asList("git", "log", "--oneline")).start();"#,
            r#"new ProcessBuilder(new String[] { "git", "status" }).start();"#,
            r#"pb.command("ls", "-la");"#,
            r#"pb.command("sh", "deploy.sh");"#,
            r#"pb.command(new String[] { "git", "status" });"#,
            "ok.add(\"git\");\nok.add(\"status\");",
            "ok.add(\"sh\");\nok.add(\"deploy.sh\");",
            "a.add(\"sh\");\nb.add(\"-c\");",
            "flags.add(\"-c\");",
            "args.add(\"sh\");\nargs.clear();\nargs.add(\"grep\");\nargs.add(\"-c\");",
        ] {
            assert!(
                !cmdi(&java, s),
                "unexpected code.command-injection for: {s}"
            );
        }

        let cmdi_lines = |s: &str| -> Vec<usize> {
            check(&java, s, false)
                .into_iter()
                .filter(|x| x.rule == "code.command-injection")
                .map(|x| x.line)
                .collect()
        };

        // Multiple calls on one local Runtime each report at their own exec line.
        assert_eq!(
            cmdi_lines("Runtime r = Runtime.getRuntime();\nr.exec(first);\nr.exec(second);"),
            vec![2, 3]
        );

        // Ignore marker applies at the exec call line, not at the declaration line.
        assert_eq!(
            cmdi_lines(
                "Runtime r = Runtime.getRuntime();\nint x = 1;\nr.exec(cmd); // safe-anything:ignore"
            ),
            Vec::<usize>::new()
        );
        assert_eq!(
            cmdi_lines(
                "Runtime r = Runtime.getRuntime(); // safe-anything:ignore\nint x = 1;\nr.exec(cmd);"
            ),
            vec![3]
        );

        // Local Runtime beyond 160 chars is still detected at the exec call line.
        let filler = "int padding_variable = 1234567890;\n".repeat(8);
        let distant = format!("Runtime r = Runtime.getRuntime();\n{filler}r.exec(cmd);");
        assert_eq!(cmdi_lines(&distant), vec![10]);

        // Sibling method scopes do not leak Runtime or shell-list bindings.
        assert_eq!(
            cmdi_lines(
                "void a() {\n  Runtime r = Runtime.getRuntime();\n  r.exec(cmd);\n}\nvoid b(Db r) {\n  r.exec(query);\n}"
            ),
            vec![3]
        );
        assert_eq!(
            cmdi_lines(
                "void a() {\n  args.add(\"sh\");\n  args.add(\"-c\");\n}\nvoid b() {\n  args.add(\"grep\");\n  args.add(\"-c\");\n}"
            ),
            vec![3]
        );
    }

    #[test]
    fn java_taint_filter_ignores_matches_inside_strings_and_inline_comments() {
        let src = r#"class Files {
    void handle(HttpServletRequest request) {
        String name = request.getParameter("name");
        String help = "Never pass raw input to Paths.get(name)";
        int ok = 1; /* Runtime.getRuntime().exec(name) */
        log.info(name);
    }
}
"#;
        let found = check(&FileInfo::new("Files.java"), src, false);
        assert!(
            found
                .iter()
                .all(|f| f.rule != "code.path-traversal" && f.rule != "code.command-injection"),
            "unexpected findings in strings/comments: {found:#?}"
        );

        let embedded = r#"class Cmd {
    void handle(String cmd) {
        String a = "Runtime.getRuntime().exec("; Runtime.getRuntime().exec(cmd); String b = "+x";
    }
}
"#;
        let found_embedded = check(&FileInfo::new("Cmd.java"), embedded, false);
        assert!(
            found_embedded
                .iter()
                .any(|f| f.rule == "code.command-injection"),
            "live exec(cmd) after string-literal lookalike must still be reported: {found_embedded:#?}"
        );
    }

    #[test]
    fn sql_injection_stays_inside_one_string_and_handles_escaped_quotes() {
        let fp = r#"String a = "Select a file"; String b = "loaded from disk: " + path;"#;
        let fp_found = check(&FileInfo::new("App.java"), fp, false);
        assert!(
            fp_found.iter().all(|f| f.rule != "code.sql-injection"),
            "must not cross string literal boundaries: {fp_found:#?}"
        );

        for (file, line) in [
            (
                "Repo.java",
                r#"String q = "SELECT * FROM \"users\" WHERE id = " + userId;"#,
            ),
            (
                "repo.py",
                r#"q = "SELECT * FROM \"users\" WHERE id = " + user_id"#,
            ),
            (
                "repo_cont.py",
                "q = \"SELECT * FROM users \\\nWHERE id = \" + user_id",
            ),
            (
                "Repo.cs",
                r#"var q = "SELECT * FROM \"users\" WHERE id = " + userId;"#,
            ),
            (
                "Verbatim.cs",
                r#"var q = @"SELECT * FROM users WHERE name = 'DOMAIN\" + userName + "'"; "#,
            ),
        ] {
            let found = check(&FileInfo::new(file), line, false);
            assert!(
                found.iter().any(|f| f.rule == "code.sql-injection"),
                "expected code.sql-injection for {file}: {found:#?}"
            );
        }
    }
}
