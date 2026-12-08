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
        r"\.(?:inner|outer)HTML\s*\+?=[^=]",
        Some(
            r#"^\.(?:inner|outer)HTML\s*\+?=\s*(?:(?:''|""|``|'(?:\\.|[^'\\$+])*'|"(?:\\.|[^"\\$+])*"|`(?:\\.|[^`\\$]|\$+(?:\\.|[^`${\\]))*\$*`)|(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)*(?:[A-Za-z0-9_$]*_)?(?i:purify|sanitize|dompurify)[\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\s*\((?:[^()'"`]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|\((?:[^()'"`]|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)*\))*\))?)\s*(?:;|$|//)"#,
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
        "code.xss-raw-html",
        Medium,
        rb,
        r"\braw\s*\(?\s*@|\.html_safe\b",
        None,
        "A value is marked as safe HTML, so Rails will not escape it (XSS if it holds user input).",
        "Let Rails escape it, or sanitize it with the sanitize helper."
    ),
    rule!(
        "code.eval",
        High,
        code,
        r"(?m)(?:^|[^\w.$\n])eval\s*\(|\b(?:window|globalThis)\.eval\s*\(|\bnew\s+Function\s*\(",
        Some(r#"^new\s+Function\s*\(\s*(?:(?:'[^']*'|"[^"]*")\s*,?\s*)+\)"#),
        "Code is evaluated from a string at run time; if any part comes from input, an attacker can run code.",
        "Remove eval. Parse data with JSON.parse / json.loads, or map allowed inputs to functions."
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
    rule!(
        "code.command-injection",
        High,
        py,
        r#"\bshell\s*=\s*True|\b(?:os\.(?:system|popen)|subprocess\.(?:getoutput|getstatusoutput))\s*\(\s*(?:f["']|[A-Za-z_]|["'][^"']*["']\s*[+%]|(?:"""(?:[^"]|"[^"]|""[^"])*"""|'''(?:[^']|'[^']|''[^'])*''')\s*[+%])"#,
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
        r#"Runtime\.getRuntime\(\)\.exec\(\s*(?:"[^"]*"\s*\+|[a-z_]\w*\s*\))"#,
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
    rule!(
        "code.command-injection",
        High,
        rb,
        r#"\b(?:system|exec|spawn)\s*\(?\s*"[^"]*#\{|`[^`]*#\{|%x\([^)]*#\{"#,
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
            kw!(r#"(?:[^"\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"[^"]*\{|\bf'\s*"#,
            kw!(r#"(?:[^'\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"[^']*\{|"\s*"#,
            kw!(r#"(?:[^"\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"[^"]*"\s*(?:%\s*[\w(]|\+\s*[A-Za-z_]|\.format\()|'\s*"#,
            kw!(r#"(?:[^'\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"[^']*'\s*(?:%\s*[\w(]|\+\s*[A-Za-z_]|\.format\()|"#,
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
            kw!(".", r"(?:\s|\\[nrt])"),
            r#"[^"]*"\s*\+\s*[A-Za-z_]"#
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
            r#""\s*"#,
            kw!(r#"(?:[^"\\]|\\.)"#, r"(?:\s|\\[nrt])"),
            r#"[^"]*"\s*\+\s*[A-Za-z_]|"#,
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
    rule!(
        "code.path-traversal",
        High,
        js,
        r"\b(?:sendFile|readFile|readFileSync|createReadStream|download|unlink|unlinkSync)\s*\(\s*req\.(?:query|params|body)",
        Some(r"\broot\s*:"),
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Resolve the path against a fixed base directory and reject results outside it, or map ids to known files."
    ),
    rule!(
        "code.path-traversal",
        High,
        py,
        r"\b(?:open|send_file|send_from_directory)\s*\(\s*request\.(?:args|form|values|GET|POST|files|json)",
        None,
        "A file path comes straight from the request, so ../ can reach any file on the server (path traversal).",
        "Resolve the path against a fixed base directory and reject results outside it, or map ids to known files."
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
        r"\b(?:requests\.(?:get|post|put|head|request)|urlopen|httpx\.(?:get|post))\s*\(\s*request\.(?:args|form|values|GET|POST|json)",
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
    rule!(
        "code.tls-verify-off",
        Medium,
        code,
        r#"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|\bverify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|ServerCertificateValidationCallback\s*=[^;]*=>\s*true|(?:[^=!<>]=|=>|[\w"']:)\s*(?:::)?(?:OpenSSL::SSL::VERIFY_NONE|ssl\.CERT_NONE)\b|ssl\._create_unverified_context\s*\(|\bcheck_hostname\s*=\s*False\b"#,
        None,
        "TLS certificate checks are turned off, so anyone on the network can read or change the traffic.",
        "Keep verification on; for a private CA, pass its certificate (ca / verify=path) instead of disabling checks."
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
        r#"createHash\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\(|hashlib\.new\s*\(\s*['"](?i:md5|sha1)['"]|\b(?:md5|sha1)\.New\(\)|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\b(?:md5|sha1)\s*\(\s*\$\w*(?:pass|pwd)|\b(?:md5|sha1)\.Sum\s*\(|\b(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)?\.Create\s*\(|new\s+(?:[\w.]+\.)?(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)\s*\(|\bDigest::(?:MD5|SHA1)\b"#,
        Some(r"usedforsecurity\s*=\s*False\b"),
        "MD5 and SHA-1 are broken for security use (collisions; too fast for passwords).",
        "Use SHA-256 or better for integrity, and bcrypt, scrypt or Argon2 for passwords. Ignore if this is a non-security checksum."
    ),
    rule!(
        "code.weak-cipher",
        Medium,
        code,
        r#"Cipher\.getInstance\(\s*"(?:DES|RC4|DESede|[^"]*/ECB/)|\bDES\.new\(|\bARC4\.new\(|\bMODE_ECB\b|createCipheriv\(\s*['"](?:des|rc4|aes-\d+-ecb)"#,
        None,
        "A weak cipher or ECB mode is used; ECB leaks patterns and DES/RC4 are broken.",
        "Use AES-GCM or ChaCha20-Poly1305 with a random nonce."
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
        r"\.\s*(?:setSecure|setHttpOnly)\s*\(\s*false\s*\)",
        None,
        "A cookie is set without HttpOnly or Secure, so scripts or plain HTTP can read it.",
        "Call setSecure(true), setHttpOnly(true) and setSameSite before adding the cookie to the response."
    ),
    rule!(
        "code.jwt-none",
        High,
        js_py,
        r#"algorithms\s*[:=]\s*\[\s*['"]none['"]|['"]verify_signature['"]\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False"#,
        None,
        "JWT signatures are not checked, so anyone can forge a token.",
        "Verify tokens with a fixed list of real algorithms (e.g. RS256 or HS256) and the right key."
    ),
    rule!(
        "code.cors-wildcard",
        Low,
        code,
        r#"Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]"#,
        None,
        "CORS allows every origin. Fine for public data; risky for anything behind a login.",
        "List the origins that may call the API instead of *."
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
    rule!(
        "code.debug-enabled",
        Medium,
        django_settings,
        r"(?m)^\s*DEBUG\s*=\s*True\b",
        None,
        "Django DEBUG is on; error pages leak settings and code.",
        "Set DEBUG from the environment and keep it False in production."
    ),
    rule!(
        "code.template-injection",
        High,
        py,
        r"\brender_template_string\s*\(\s*request\.|\bTemplate\s*\(\s*request\.",
        None,
        "A template is built from request input, so users can run code in the template engine (SSTI).",
        "Render fixed template files and pass user input only as variables."
    ),
    // Split from yaml.load/load_all below: `unless` is matched against the
    // whole line, so a SafeLoader call on the same line would otherwise hide
    // an unsafe call (e.g. `yaml.unsafe_load(x); yaml.load(y,
    // Loader=yaml.SafeLoader)`). These calls have no safe-loader form, so
    // they need no exception.
    rule!(
        "code.unsafe-deserialization",
        High,
        py,
        r"\bpickle\.loads?\s*\(|\byaml\.unsafe_load\s*\(|\bmarshal\.loads?\s*\(",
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
        r"\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b",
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
        r"(?i)\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+\*\.\*",
        None,
        "A database user gets every privilege on every database.",
        "Grant only the privileges the app needs on its own database."
    ),
    rule!(
        "code.sql-plaintext-password",
        Medium,
        sql,
        r"(?i)\bIDENTIFIED\s+BY\s+'([^']+)'|\bWITH\s+PASSWORD\s+'([^']+)'|\bCREATE\s+(?:USER|ROLE)\b[^;]*\bPASSWORD\s+'([^']+)'",
        None,
        "A database password is written in a SQL file.",
        "Create users with passwords passed in at deploy time, not stored in migrations."
    ),
];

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
}
