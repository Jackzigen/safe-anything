use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::{Family, Finding, Severity};

pub mod agent;
mod code;
mod config;
mod mobile;
pub mod secrets;

pub struct FileInfo {
    pub rel: String,
    pub name: String,
    pub ext: String,
    under_tests: bool,
    /// The last two folder names of the scan root, so a scan that starts inside `.codex` or
    /// `.github` still knows the folder the file is in.
    root_tail: String,
}

impl FileInfo {
    pub fn new(rel: &str) -> Self {
        let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_string())
            .unwrap_or_default();
        Self {
            rel: rel.to_string(),
            name,
            ext,
            under_tests: false,
            root_tail: String::new(),
        }
    }

    pub fn in_root(mut self, tail: String) -> Self {
        self.root_tail = tail;
        self
    }

    /// The path with the scan root's last two folders in front of it.
    pub fn rooted(&self) -> std::borrow::Cow<'_, str> {
        if self.root_tail.is_empty() {
            std::borrow::Cow::Borrowed(&self.rel)
        } else {
            std::borrow::Cow::Owned(format!("{}/{}", self.root_tail, self.rel))
        }
    }

    /// Marks the file as inside a test folder that lies above the scan root, so scanning `tests`
    /// itself classifies its files like scanning the repository does.
    pub fn in_tests(mut self, yes: bool) -> Self {
        self.under_tests = yes;
        self
    }

    pub fn ext_in(&self, exts: &[&str]) -> bool {
        exts.contains(&self.ext.as_str())
    }

    pub fn is_test(&self) -> bool {
        if agent::is_agent_file(self) {
            return false;
        }
        let mut parts = self.rel.split('/');
        parts.next_back();
        self.under_tests
            || parts.any(is_test_dir)
            || [".spec.", ".test.", "_test.", "_spec.", ".cy."]
                .iter()
                .any(|m| self.name.contains(m))
            || self.name.starts_with("test_")
    }

    pub fn under(&self, dir: &str) -> bool {
        let path = self.rooted();
        path.starts_with(dir) || path.contains(&format!("/{dir}"))
    }
}

fn is_test_dir(name: &str) -> bool {
    const DIRS: &[&str] = &[
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "cypress",
        "e2e",
        "fixtures",
        "__mocks__",
        "testdata",
        "mocks",
    ];
    DIRS.contains(&name.to_ascii_lowercase().as_str())
}

/// The names of the last two folders of the scan root, joined with `/`.
pub fn root_tail(base: &Path) -> String {
    let abs = std::fs::canonicalize(base)
        .or_else(|_| std::env::current_dir().map(|cwd| cwd.join(base)))
        .unwrap_or_else(|_| base.to_path_buf());
    let mut names: Vec<String> = abs
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let keep = names.len().saturating_sub(2);
    names.drain(..keep);
    names.join("/")
}

/// Whether the scan root is inside a test folder: one of its own folders, or one above it up to
/// the repository root (the nearest folder holding `.git`). Without a repository only the name of
/// the scan root itself counts.
pub fn root_in_tests(base: &Path) -> bool {
    let abs = std::fs::canonicalize(base)
        .or_else(|_| std::env::current_dir().map(|cwd| cwd.join(base)))
        .unwrap_or_else(|_| base.to_path_buf());
    let mut names = Vec::new();
    for dir in abs.ancestors() {
        if dir.join(".git").exists() {
            return names.iter().any(|n: &String| is_test_dir(n));
        }
        if let Some(name) = dir.file_name() {
            names.push(name.to_string_lossy().into_owned());
        }
    }
    names.first().is_some_and(|n| is_test_dir(n))
}

pub struct Rule {
    pub id: &'static str,
    pub family: Family,
    pub severity: Severity,
    pub files: fn(&FileInfo) -> bool,
    pub pattern: &'static str,
    pub unless: Option<&'static str>,
    pub message: &'static str,
    pub fix: &'static str,
}

struct Compiled {
    rule: &'static Rule,
    re: Regex,
    unless: Option<Regex>,
}

static RULES: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    [
        code::RULES,
        secrets::RULES,
        agent::RULES,
        mobile::RULES,
        config::RULES,
    ]
    .into_iter()
    .flatten()
    .map(|rule| {
        let source = |p: &'static str| {
            if agent::SEES_THROUGH_INVISIBLE.contains(&rule.id) {
                Cow::Owned(agent::see_through_invisible(p))
            } else {
                Cow::Borrowed(p)
            }
        };
        Compiled {
            rule,
            re: Regex::new(&source(rule.pattern)).unwrap_or_else(|e| panic!("{}: {e}", rule.id)),
            unless: rule.unless.map(|u| {
                Regex::new(&source(u)).unwrap_or_else(|e| panic!("{} unless: {e}", rule.id))
            }),
        }
    })
    .collect()
});

/// A rule that only counts inside a named block, compiled from the family's `IN_BLOCK` table.
struct BlockCompiled {
    id: &'static str,
    files: fn(&FileInfo) -> bool,
    block: Regex,
}

static BLOCKS: LazyLock<Vec<BlockCompiled>> = LazyLock::new(|| {
    mobile::IN_BLOCK
        .iter()
        .map(|b| BlockCompiled {
            id: b.id,
            files: b.files,
            block: Regex::new(b.block).unwrap_or_else(|e| panic!("{} block: {e}", b.id)),
        })
        .collect()
});

/// The text from the `}` that closed the block before the match, up to the match itself, so the
/// block patterns see the opener's name and the text between it and the match. A match inside a
/// block reads that block; one that is not inside any block reads nothing, and its pattern cannot
/// match.
fn block_window(src: &str, at: usize) -> &str {
    let start = src[..at].rfind('}').map_or(0, |i| i + 1);
    &src[start..at]
}

pub fn all() -> impl Iterator<Item = &'static Rule> {
    RULES.iter().map(|c| c.rule)
}

pub struct Text<'a> {
    pub src: &'a str,
    starts: Vec<usize>,
    /// What the `safe-anything:ignore` markers on each line cover, read once per line: a long
    /// line can hold many findings.
    marks: RefCell<HashMap<usize, Cover>>,
}

impl<'a> Text<'a> {
    pub fn new(src: &'a str) -> Self {
        let mut starts = vec![0];
        starts.extend(src.match_indices('\n').map(|(i, _)| i + 1));
        Self {
            src,
            starts,
            marks: RefCell::default(),
        }
    }

    pub fn line_of(&self, offset: usize) -> usize {
        self.starts.partition_point(|&s| s <= offset)
    }

    pub fn line_start(&self, n: usize) -> usize {
        self.starts[n - 1]
    }

    fn next_line_start(&self, n: usize) -> Option<usize> {
        self.starts.get(n).copied()
    }

    pub fn line(&self, n: usize) -> &'a str {
        let start = self.starts[n - 1];
        let end = self.starts.get(n).map(|e| e - 1).unwrap_or(self.src.len());
        self.src[start..end].trim_end_matches('\r')
    }

    fn trimmed_line_range(&self, n: usize) -> (usize, &'a str) {
        let full = self.line(n);
        let line_start = self.line_start(n);
        let trimmed_start = full.trim_start();
        let lead = full.len() - trimmed_start.len();
        let raw = trimmed_start.trim_end();
        (line_start + lead, raw)
    }

    /// Whether a `safe-anything:ignore` marker on line `n` or the line above covers `rule`.
    pub fn suppressed(&self, n: usize, rule: &str) -> bool {
        self.ignores(n, rule) || (n > 1 && self.ignores(n - 1, rule))
    }

    fn ignores(&self, n: usize, rule: &str) -> bool {
        self.marks
            .borrow_mut()
            .entry(n)
            .or_insert_with(|| Cover::of(self.line(n)))
            .covers(rule)
    }
}

/// The rules the `safe-anything:ignore` markers on a line cover.
///
/// A bare marker covers every rule. A marker followed by rule ids
/// (`safe-anything:ignore code.weak-hash, code.eval`) covers only the known ones among them, so a
/// typo like `code.weak-hashh` covers nothing and the finding stays in the report.
#[derive(Default)]
struct Cover {
    all: bool,
    ids: Vec<&'static str>,
}

impl Cover {
    fn of(line: &str) -> Self {
        const MARK: &str = "safe-anything:ignore";
        let mut cover = Self::default();
        // Splitting at the markers reads each part of the line once, however many it holds.
        for after in line.split(MARK).skip(1) {
            match marker_ids(after) {
                None => {
                    cover.all = true;
                    break;
                }
                Some(ids) => {
                    for id in ids {
                        if !cover.ids.contains(&id) {
                            cover.ids.push(id);
                        }
                    }
                }
            }
        }
        cover
    }

    fn covers(&self, rule: &str) -> bool {
        self.all || self.ids.contains(&rule)
    }
}

/// The known rule ids a marker lists, or `None` when it lists none and so is bare. `after` is the
/// text after the marker, up to the next one.
///
/// The list ends at `*/` or `-->` (the rest of the comment is not part of it). It must be set
/// apart from the marker by whitespace or `:`; `safe-anything:ignore,` is bare. Words are split at
/// whitespace and commas and read from the start while they look like rule ids (`family.name`);
/// one trailing `.`, `;` or `:` is dropped and ends the list.
fn marker_ids(after: &str) -> Option<Vec<&'static str>> {
    static KNOWN: LazyLock<std::collections::HashSet<&'static str>> =
        LazyLock::new(|| crate::rules().into_iter().map(|r| r.id).collect());
    let end = ["*/", "-->", "%>", "*@"]
        .iter()
        .filter_map(|closer| after.find(closer))
        .min()
        .unwrap_or(after.len());
    let list = &after[..end];
    let list = match list.strip_prefix(':') {
        Some(rest) => rest,
        None if list.is_empty() || list.starts_with(char::is_whitespace) => list,
        None => return None,
    };
    let mut ids = Vec::new();
    let mut listed = false;
    for word in list
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
    {
        let (id, last) = match word.strip_suffix(['.', ';', ':']) {
            Some(id) => (id, true),
            None => (word, false),
        };
        if !looks_like_id(id) {
            break;
        }
        listed = true;
        if let Some(&known) = KNOWN.get(id) {
            ids.push(known);
        }
        if last {
            break;
        }
    }
    listed.then_some(ids)
}

/// `family.name` for one of the rule families, the name starting with a letter or digit and going
/// on with letters, digits, `_` or `-`. Case and a plural family (`Code.Eval`, `secrets.x`) still
/// look like an id, so such a typo covers nothing instead of silencing every rule.
fn looks_like_id(word: &str) -> bool {
    const FAMILIES: [Family; 6] = [
        Family::Code,
        Family::Secret,
        Family::Agent,
        Family::Mobile,
        Family::Config,
        Family::Dependency,
    ];
    let Some((family, name)) = word.split_once('.') else {
        return false;
    };
    let family = family.to_ascii_lowercase();
    let alnum = |c: char| c.is_ascii_alphanumeric();
    (family == "dependencies"
        || FAMILIES
            .iter()
            .any(|f| family == f.as_str() || family == format!("{}s", f.as_str())))
        && name.starts_with(alnum)
        && name.chars().all(|c| alnum(c) || c == '_' || c == '-')
}

pub struct Meta<'a> {
    pub id: &'a str,
    pub family: Family,
    pub severity: Severity,
    pub message: &'a str,
    pub fix: &'a str,
}

pub fn finding(file: &FileInfo, text: &Text, line: usize, meta: Meta) -> Finding {
    let raw = text.line(line).trim();
    let raw = if secrets::ENV_VALUE_RULES.contains(&meta.id) {
        secrets::strip_env_comment(raw)
    } else {
        raw
    };
    Finding::new(
        meta.id,
        meta.family,
        meta.severity,
        file.rel.clone(),
        line,
        meta.message.to_string(),
        meta.fix.to_string(),
        shorten(raw),
    )
}

const SNIPPET_LIMIT: usize = 160;

fn sha256_hex(text: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn shorten(s: &str) -> String {
    if s.chars().count() > SNIPPET_LIMIT {
        format!("{}…", s.chars().take(SNIPPET_LIMIT).collect::<String>())
    } else {
        s.to_string()
    }
}

/// A byte range within a trimmed line to hide in snippets. `keep_prefix` masks via `mask()`;
/// `false` hides the whole slice as `****`, used for name-only rules (`secret.public-env-secret`).
#[derive(Clone, Copy)]
struct Redact {
    start: usize,
    end: usize,
    keep_prefix: bool,
}

#[derive(Default)]
struct LineRedactions {
    spans: Vec<(usize, usize)>,
    tail_from: Option<usize>,
    tail_checked: bool,
    literals: std::collections::HashSet<String>,
}

impl LineRedactions {
    fn is_empty(&self) -> bool {
        self.spans.is_empty() && self.tail_from.is_none() && self.literals.is_empty()
    }
}

fn ceil_char_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn merge_spans(raw_len: usize, spans: &mut Vec<Redact>) {
    spans.retain(|s| s.start < s.end && s.end <= raw_len);
    spans.sort_unstable_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let mut write = 0;
    for read in 0..spans.len() {
        let s = spans[read];
        if write > 0 && s.start < spans[write - 1].end {
            spans[write - 1].end = spans[write - 1].end.max(s.end);
            spans[write - 1].keep_prefix = spans[write - 1].keep_prefix && s.keep_prefix;
        } else {
            spans[write] = s;
            write += 1;
        }
    }
    spans.truncate(write);
}

/// Render up to `SNIPPET_LIMIT` characters from `raw`, pulling spans from `rest` (stored in
/// reverse start order) into `active` as needed. Returns the snippet and the plain-text byte
/// ranges of `raw` that were emitted unmasked.
fn render_step(
    raw: &str,
    active: &mut Vec<Redact>,
    rest: &mut Vec<Redact>,
    short_needles: &[&str],
) -> (String, Vec<(usize, usize)>) {
    let mut out = String::with_capacity(raw.len().min(SNIPPET_LIMIT + 4));
    let mut gaps: Vec<(usize, usize)> = Vec::new();
    let mut count = 0;
    let mut pos = 0;
    let mut idx = 0;

    loop {
        let s = if idx < active.len() {
            let s = active[idx];
            idx += 1;
            Some(s)
        } else if let Some(s) = rest.pop() {
            active.push(s);
            idx += 1;
            Some(s)
        } else {
            None
        };

        let gap_end = s.map_or(raw.len(), |s| s.start);
        if pos < gap_end {
            let mut emitted_end = gap_end;
            let mut hit_limit = false;
            for (rel, ch) in raw[pos..gap_end].char_indices() {
                if count == SNIPPET_LIMIT {
                    out.push('…');
                    emitted_end = pos + rel;
                    hit_limit = true;
                    break;
                }
                out.push(ch);
                count += 1;
            }
            if pos < emitted_end {
                gaps.push((pos, emitted_end));
            }
            if hit_limit {
                return (out, gaps);
            }
        }

        let Some(s) = s else {
            return (out, gaps);
        };
        let replacement = if s.keep_prefix {
            mask(&raw[s.start..s.end], short_needles)
        } else {
            "****".to_string()
        };
        for ch in replacement.chars() {
            if count == SNIPPET_LIMIT {
                out.push('…');
                return (out, gaps);
            }
            out.push(ch);
            count += 1;
        }
        pos = s.end;
    }
}

fn parse_json_escape(slice: &str, i: usize) -> Option<(char, usize)> {
    let b = slice.as_bytes();
    let next = *b.get(i + 1)?;
    let simple = match next {
        b'"' => Some('"'),
        b'\\' => Some('\\'),
        b'/' => Some('/'),
        b'b' => Some('\x08'),
        b'f' => Some('\x0c'),
        b'n' => Some('\n'),
        b'r' => Some('\r'),
        b't' => Some('\t'),
        _ => None,
    };
    if let Some(ch) = simple {
        return Some((ch, 2));
    }
    if next != b'u' {
        return None;
    }
    let hex1 = slice.get(i + 2..i + 6)?;
    let u1 = u16::from_str_radix(hex1, 16).ok()?;
    if (0xD800..=0xDBFF).contains(&u1)
        && slice.get(i + 6..i + 8) == Some(r"\u")
        && let Some(hex2) = slice.get(i + 8..i + 12)
        && let Ok(u2) = u16::from_str_radix(hex2, 16)
        && (0xDC00..=0xDFFF).contains(&u2)
    {
        let cp = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
        return char::from_u32(cp).map(|ch| (ch, 12));
    }
    char::from_u32(u1 as u32).map(|ch| (ch, 6))
}

/// Decode JSON escape sequences in `slice`, returning the decoded string along with the source
/// byte range `[raw_starts[d], raw_ends[d])` in `slice` that produced each decoded byte `d`.
fn decode_json_escapes(slice: &str) -> (String, Vec<usize>, Vec<usize>) {
    let b = slice.as_bytes();
    let mut decoded = String::with_capacity(slice.len());
    let mut raw_starts = Vec::with_capacity(slice.len());
    let mut raw_ends = Vec::with_capacity(slice.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && let Some((ch, esc_len)) = parse_json_escape(slice, i)
        {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            decoded.push_str(s);
            for _ in 0..s.len() {
                raw_starts.push(i);
                raw_ends.push(i + esc_len);
            }
            i += esc_len;
            continue;
        }
        let ch = slice[i..].chars().next().unwrap();
        let clen = ch.len_utf8();
        decoded.push(ch);
        for _ in 0..clen {
            raw_starts.push(i);
            raw_ends.push(i + clen);
        }
        i += clen;
    }
    (decoded, raw_starts, raw_ends)
}

/// Apply every redaction recorded for one line, also masking any repeated copies (including
/// JSON-escaped spellings such as `\/` or `\uXXXX`) that touch a rendered plain-text gap in the
/// 160-character snippet.
fn render_redacted_line(raw: &str, raw_start: usize, lr: &LineRedactions) -> String {
    const MAX_ROUNDS: usize = 8;
    let raw_end = raw_start + raw.len();
    let mut initial: Vec<Redact> =
        Vec::with_capacity(lr.spans.len() + usize::from(lr.tail_from.is_some()));
    let mut needles: Vec<&str> = Vec::new();
    let mut seen_needles: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for &(abs_start, abs_end) in &lr.spans {
        let start = abs_start.clamp(raw_start, raw_end) - raw_start;
        let end = abs_end.clamp(raw_start, raw_end) - raw_start;
        if start < end {
            initial.push(Redact {
                start,
                end,
                keep_prefix: true,
            });
            let slice = &raw[start..end];
            if seen_needles.insert(slice) {
                needles.push(slice);
            }
        }
    }
    if let Some(tail_abs) = lr.tail_from {
        let start = tail_abs.clamp(raw_start, raw_end) - raw_start;
        if start < raw.len() {
            initial.push(Redact {
                start,
                end: raw.len(),
                keep_prefix: false,
            });
        }
    }
    for lit in &lr.literals {
        if !lit.is_empty() && seen_needles.insert(lit.as_str()) {
            needles.push(lit.as_str());
        }
    }
    let max_esc_pad = needles.iter().map(|n| n.len()).max().unwrap_or(0).min(512) * 6;
    let short_needles: Vec<&str> = needles
        .iter()
        .copied()
        .filter(|n| !n.is_empty() && n.chars().take(5).count() <= 4)
        .collect();

    merge_spans(raw.len(), &mut initial);
    initial.reverse();
    let mut rest = initial;
    let mut active: Vec<Redact> = Vec::new();
    let mut checked_end = 0usize;

    for round in 0..MAX_ROUNDS {
        let (snippet, gaps) = render_step(raw, &mut active, &mut rest, &short_needles);
        let new_gaps: Vec<(usize, usize)> = gaps
            .into_iter()
            .filter_map(|(s, e)| {
                let s = s.max(checked_end);
                (s < e).then_some((s, e))
            })
            .collect();
        if new_gaps.is_empty() {
            return snippet;
        }
        let mut new_spans: Vec<Redact> = Vec::new();
        for &needle in &needles {
            if needle.is_empty() {
                continue;
            }
            let pad = needle.len() - 1;
            for &(g_start, g_end) in &new_gaps {
                let win_start = ceil_char_boundary(raw, g_start.saturating_sub(pad));
                let win_end = ceil_char_boundary(raw, g_end.saturating_add(pad));
                for (rel, _) in raw[win_start..win_end].match_indices(needle) {
                    let idx = win_start + rel;
                    let end = idx + needle.len();
                    if idx < g_end && end > g_start {
                        new_spans.push(Redact {
                            start: idx,
                            end,
                            keep_prefix: true,
                        });
                    }
                }
            }
        }
        if max_esc_pad > 0 {
            for &(g_start, g_end) in &new_gaps {
                let scan_start = ceil_char_boundary(raw, g_start.saturating_sub(max_esc_pad));
                let scan_end = ceil_char_boundary(raw, g_end.saturating_add(max_esc_pad));
                let window = &raw[scan_start..scan_end];
                if !window.contains('\\') {
                    continue;
                }
                let (decoded, raw_starts, raw_ends) = decode_json_escapes(window);
                for &needle in &needles {
                    if needle.is_empty() {
                        continue;
                    }
                    for (d_idx, _) in decoded.match_indices(needle) {
                        let idx = scan_start + raw_starts[d_idx];
                        let end = scan_start + raw_ends[d_idx + needle.len() - 1];
                        if idx < g_end && end > g_start {
                            new_spans.push(Redact {
                                start: idx,
                                end,
                                keep_prefix: true,
                            });
                        }
                    }
                }
            }
        }
        if new_spans.is_empty() {
            return snippet;
        }
        let min_new_start = new_spans.iter().map(|s| s.start).min().unwrap_or(0);
        let max_new_end = new_spans.iter().map(|s| s.end).max().unwrap_or(0);
        checked_end = checked_end.max(min_new_start);
        while rest.last().is_some_and(|s| s.start < max_new_end) {
            active.push(rest.pop().unwrap());
        }
        active.extend(new_spans);
        merge_spans(raw.len(), &mut active);

        if round + 1 == MAX_ROUNDS {
            // Everything before `checked_end` is already clean, and any span covering
            // `checked_end` is masked through its end; stop there so no unchecked gap prints.
            let safe_end = active
                .iter()
                .find(|s| s.start <= checked_end && checked_end < s.end)
                .map_or(checked_end, |s| s.end)
                .min(raw.len());
            let mut clamped: Vec<Redact> = active
                .into_iter()
                .filter_map(|s| {
                    let end = s.end.min(safe_end);
                    (s.start < end).then_some(Redact { end, ..s })
                })
                .collect();
            let mut empty = Vec::new();
            let (mut out, _) =
                render_step(&raw[..safe_end], &mut clamped, &mut empty, &short_needles);
            if safe_end < raw.len() && !out.ends_with('…') {
                out.push('…');
            }
            return out;
        }
    }
    unreachable!("MAX_ROUNDS > 0")
}

/// Secrets up to this long are looked up by length; longer ones by their first bytes.
const COPY_NEEDLE_MAX: usize = 64;

/// The byte ranges of `hay` that equal one of `needles`: one pass per needle length up to
/// `COPY_NEEDLE_MAX`, and one pass for the longer ones, which are found by their first
/// `COPY_NEEDLE_MAX` bytes and then compared in full, within a budget so a line of near-copies
/// cannot make the work grow with the product of its size and the number of secrets.
fn copies_of(hay: &str, needles: &std::collections::HashSet<&str>) -> Vec<(usize, usize)> {
    let lengths: std::collections::BTreeSet<usize> = needles
        .iter()
        .map(|n| n.len())
        .filter(|&len| len <= COPY_NEEDLE_MAX)
        .collect();
    let mut long: HashMap<&[u8], Vec<&str>> = HashMap::new();
    for &n in needles.iter().filter(|n| n.len() > COPY_NEEDLE_MAX) {
        long.entry(&n.as_bytes()[..COPY_NEEDLE_MAX])
            .or_default()
            .push(n);
    }
    let mut budget = hay.len().saturating_mul(16).saturating_add(4096);
    let mut found = Vec::new();
    for (i, _) in hay.char_indices() {
        for &len in &lengths {
            if let Some(slice) = hay.get(i..i + len)
                && needles.contains(slice)
            {
                found.push((i, i + len));
            }
        }
        if long.is_empty() {
            continue;
        }
        let Some(head) = hay.as_bytes().get(i..i + COPY_NEEDLE_MAX) else {
            continue;
        };
        for &n in long.get(head).into_iter().flatten() {
            if budget < n.len() {
                break;
            }
            budget -= n.len();
            if hay[i..].starts_with(n) {
                found.push((i, i + n.len()));
            }
        }
    }
    found
}

/// The whole line with every recorded secret masked, for the baseline fingerprint: no length limit
/// and every copy of a secret and of the values in `literals` masked too, plain or spelled with
/// JSON escapes (`\/`, `\uXXXX`).
fn mask_line(raw: &str, raw_start: usize, lr: &LineRedactions) -> String {
    let raw_end = raw_start + raw.len();
    let mut spans: Vec<Redact> = Vec::new();
    let mut needles: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for &(abs_start, abs_end) in &lr.spans {
        let start = abs_start.clamp(raw_start, raw_end) - raw_start;
        let end = abs_end.clamp(raw_start, raw_end) - raw_start;
        if start < end {
            spans.push(Redact {
                start,
                end,
                keep_prefix: true,
            });
            needles.insert(&raw[start..end]);
        }
    }
    needles.extend(lr.literals.iter().map(String::as_str));
    needles.retain(|n| !n.is_empty());
    let mut copies = copies_of(raw, &needles);
    if !needles.is_empty() && raw.contains('\\') {
        let (decoded, starts, ends) = decode_json_escapes(raw);
        copies.extend(
            copies_of(&decoded, &needles)
                .into_iter()
                .map(|(from, to)| (starts[from], ends[to - 1])),
        );
    }
    spans.extend(copies.into_iter().map(|(start, end)| Redact {
        start,
        end,
        keep_prefix: true,
    }));
    if let Some(tail_abs) = lr.tail_from {
        let start = tail_abs.clamp(raw_start, raw_end) - raw_start;
        if start < raw.len() {
            spans.push(Redact {
                start,
                end: raw.len(),
                keep_prefix: false,
            });
        }
    }
    let short_needles: Vec<&str> = needles
        .iter()
        .copied()
        .filter(|n| n.chars().take(5).count() <= 4)
        .collect();
    merge_spans(raw.len(), &mut spans);
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0;
    for s in spans {
        out.push_str(&raw[pos..s.start]);
        if s.keep_prefix {
            out.push_str(&mask(&raw[s.start..s.end], &short_needles));
        } else {
            out.push_str("****");
        }
        pos = s.end;
    }
    out.push_str(&raw[pos..]);
    out
}

/// Absolute byte offset where the non-empty tail after a variable name starts on its line, or
/// `None` when nothing is assigned: nothing follows, only `=` or `:` with nothing after it
/// (`NAME=`), or only closing punctuation without any `=` or `:` (`NAME;`, `process.env.NAME)`,
/// `env["NAME"]`).
fn after_name_offset(src: &str, after_pos: usize) -> Option<usize> {
    let line_rest = src[after_pos..].lines().next().unwrap_or("");
    let trimmed_start = line_rest.trim_start();
    let tail = trimmed_start.trim_end();
    let nothing = matches!(tail, "" | "=" | ":")
        || tail
            .chars()
            .all(|c| c.is_whitespace() || ";,)]}\"'`".contains(c));
    (!nothing).then_some(after_pos + (line_rest.len() - trimmed_start.len()))
}

/// The secret with all but its start hidden. At most 4 characters are kept, and never more
/// than a third of the value, so a short password is not printed whole. If keeping that prefix
/// would expose another short secret recorded on the same line, drop the prefix.
fn mask(secret: &str, short_needles: &[&str]) -> String {
    let n = secret.chars().take(12).count();
    let keep: String = secret.chars().take(4.min(n / 3)).collect();
    if !keep.is_empty() && short_needles.iter().any(|s| keep.contains(s)) {
        return "****".to_string();
    }
    format!("{keep}****")
}

/// Secret rules that read any assignment, not a provider's own key format. Under test paths
/// only the provider-specific ones count.
const GENERIC_SECRETS: &[&str] = &[
    "secret.hardcoded-password",
    "secret.url-credentials",
    "secret.env-file",
    "secret.env-example-value",
    "secret.public-env-secret",
];

/// Rules outside the Secret family whose last capture group is a secret value, masked in
/// snippets the way a Secret rule's value is.
const VALUE_REDACTED: &[&str] = &[
    "config.docker-secret-env",
    "code.sql-plaintext-password",
    "mobile.insecure-storage",
];

fn kept_in_tests(rule: &Rule) -> bool {
    rule.family == Family::Secret
        && (rule.severity == Severity::Critical || !GENERIC_SECRETS.contains(&rule.id))
}

/// How far past a match a Code rule's `unless` may look for its safe form.
const UNLESS_TAIL: usize = 2048;

/// Rules whose `unless` is anchored at the match and reads the rest of the line.
const LINE_TAIL: &[&str] = &["code.xss-inner-html", "code.eval"];

/// End offset just past the `}` closing the interpolation that starts at
/// `from` (right after its `${` / `#{` opener), tracking nested braces.
/// Braces inside quoted strings and comments are literal text, not
/// nesting: a quoted `{` must not extend the scan past the real close, or a
/// sanitizer in a later interpolation hides a raw value in this one.
/// `None` when no closing brace turns up within `UNLESS_TAIL`, or when the
/// boundary is uncertain (an unclosed string, comment or nested template at
/// the window end, or a bare `/`: a regex literal or division, whose quotes
/// or backticks the scanner would misread as string or template
/// delimiters): the caller then fails closed with an empty scope.
fn interp_close(src: &str, from: usize) -> Option<usize> {
    #[derive(Clone, Copy, PartialEq)]
    enum Ctx {
        Code,
        Sq,
        Dq,
        Tpl,
        Line,
        Block,
    }
    let win = ceil_char_boundary(src, (from + UNLESS_TAIL).min(src.len()));
    // Contexts entered from code; a `}` returns to the context below it.
    let mut stack: Vec<Ctx> = vec![Ctx::Code];
    // Whether each open `{` past the outermost one opened an interpolation
    // (its `}` returns to a string context) or a plain block.
    let mut brace: Vec<bool> = Vec::new();
    let mut depth = 1usize;
    let mut it = src[from..win].char_indices().peekable();
    while let Some((i, ch)) = it.next() {
        let at = from + i;
        match *stack.last().unwrap() {
            Ctx::Code => match ch {
                '{' => {
                    depth += 1;
                    brace.push(false);
                }
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(at + 1);
                    }
                    if brace.pop().unwrap_or(false) {
                        stack.pop();
                    }
                }
                '\'' => stack.push(Ctx::Sq),
                '"' => stack.push(Ctx::Dq),
                '`' => stack.push(Ctx::Tpl),
                '/' if it.peek().is_some_and(|&(_, c)| c == '/') => {
                    it.next();
                    stack.push(Ctx::Line);
                }
                '/' if it.peek().is_some_and(|&(_, c)| c == '*') => {
                    it.next();
                    stack.push(Ctx::Block);
                }
                // A bare `/` is a regex literal or division, and the
                // scanner cannot tell which: a regex's quotes or
                // backticks would be misread as string or template
                // delimiters and swallow the real closing brace, so the
                // boundary is uncertain and there is no close.
                '/' => return None,
                // An opener inside code (a nested template's `${` written
                // without its backticks around, or a Ruby `#{`): it opens
                // an interpolation like the string cases below.
                '$' | '#' if it.peek().is_some_and(|&(_, c)| c == '{') => {
                    it.next();
                    depth += 1;
                    brace.push(true);
                    stack.push(Ctx::Code);
                }
                _ => {}
            },
            // Inside a string a backslash escapes the next character, and
            // only the string's own delimiter ends the context. A `#{`
            // inside a double-quoted string (Ruby) or a `${` / `#{` inside
            // a template literal opens a nested interpolation.
            Ctx::Sq => match ch {
                '\\' => {
                    it.next();
                }
                '\'' => {
                    stack.pop();
                }
                _ => {}
            },
            Ctx::Dq => match ch {
                '\\' => {
                    it.next();
                }
                '"' => {
                    stack.pop();
                }
                '#' if it.peek().is_some_and(|&(_, c)| c == '{') => {
                    it.next();
                    depth += 1;
                    brace.push(true);
                    stack.push(Ctx::Code);
                }
                _ => {}
            },
            Ctx::Tpl => match ch {
                '\\' => {
                    it.next();
                }
                '`' => {
                    stack.pop();
                }
                '$' | '#' if it.peek().is_some_and(|&(_, c)| c == '{') => {
                    it.next();
                    depth += 1;
                    brace.push(true);
                    stack.push(Ctx::Code);
                }
                _ => {}
            },
            Ctx::Line => {
                if ch == '\n' {
                    stack.pop();
                }
            }
            Ctx::Block => {
                if ch == '*' && it.peek().is_some_and(|&(_, c)| c == '/') {
                    it.next();
                    stack.pop();
                }
            }
        }
    }
    // No close in range, or the scan ended inside a string, comment or
    // nested template: the boundary is uncertain, so report no close.
    None
}

/// Top-level `${` / `#{` openers in `src[at..m_end]`, each with the span of
/// the text inside it (via `interp_close`). An opener nested inside an
/// earlier interpolation is skipped with it; an escaped opener (`\${`,
/// `\#{`) is literal text, not an interpolation. `None` when a close is
/// missing: the boundary is uncertain, so the caller fails closed with an
/// empty scope rather than guessing. Ruby interpolates `#{...}`; every other
/// language here uses `${...}`.
fn interps_in(src: &str, at: usize, m_end: usize, hash: bool) -> Option<Vec<(usize, usize)>> {
    let open = if hash { "#{" } else { "${" };
    let mut out = Vec::new();
    let mut i = at;
    while i < m_end {
        let rest = &src[i..m_end];
        let Some(c) = rest.chars().next() else {
            break;
        };
        if c == '\\' {
            i += 1 + rest[1..].chars().next().map_or(0, |n| n.len_utf8());
            continue;
        }
        if rest.starts_with(open) {
            let close = interp_close(src, i + 2)?;
            out.push((i + 2, close - 1));
            i = close;
            continue;
        }
        i += c.len_utf8();
    }
    Some(out)
}

/// What a rule's `unless` is matched against: the matched text, so a safe value elsewhere on the
/// line cannot hide it. A Code rule's pattern stops before its safe form (`sanitize(...)` after
/// `dangerouslySetInnerHTML=`), so those read on to the end of the statement. An Agent rule's
/// `unless` recognises a guard sentence, so it reads the line around the match.
fn unless_scope<'a>(
    c: &Compiled,
    file: &FileInfo,
    text: &Text<'a>,
    line: usize,
    at: usize,
    m_end: usize,
) -> &'a str {
    let line_start = text.line_start(line);
    let line_end = line_start + text.line(line).len();
    let end = m_end.max(line_end);
    let (from, to) = match c.rule.family {
        Family::Code if LINE_TAIL.contains(&c.rule.id) => (at, end),
        Family::Code => {
            // A match holding interpolations (`${...}` in JS, `#{...}` in
            // Ruby) is only safe when EVERY one of them is sanitized: a
            // sanitizer in a later interpolation must not hide an earlier
            // raw one, and a sanitizer in an earlier one must not hide a
            // later raw one. When any is raw the scope is empty, so
            // `unless` cannot match and the finding is reported; when all
            // are safe the scope is the last interpolation's text, which
            // the safe pattern matches. Matches without interpolations
            // keep the old tail below.
            // Only for SQL injection: other rules' `unless` patterns are
            // anchored at the match start (e.g. insecure-random's name
            // check), and this branch would move the scope off it.
            if c.rule.id == "code.sql-injection"
                && let Some(unless) = &c.unless
            {
                let hash = file.ext_in(&["rb", "erb", "haml"]);
                match interps_in(text.src, at, m_end, hash) {
                    // No close in range: the boundary is uncertain, so fail
                    // closed with an empty scope. Falling through to the
                    // generic tail would let a sanitizer in a later hole
                    // hide a raw earlier one (or vice versa).
                    None => return &text.src[m_end..m_end],
                    Some(interps) if !interps.is_empty() => {
                        let all_safe = interps
                            .iter()
                            .all(|&(s, e)| unless.is_match(&text.src[s..e]));
                        if all_safe {
                            let &(s, e) = interps.last().unwrap();
                            return &text.src[s..e];
                        }
                        return &text.src[m_end..m_end];
                    }
                    Some(_) => {}
                }
            }
            // A match may span lines (a multi-line string); the tail to inspect
            // runs to the end of the line the match ENDS on, not the line it
            // starts on — with the old line the limit collapses to the match
            // end and a sanitizer just past the match is never seen.
            //
            // But only for a match that ends on its (single) interpolation
            // opener: the tail's sanitizer belongs to that interpolation. Any
            // other shape — a raw value earlier in the match, or a match that
            // ends on a joined value (`+ quote(id)`) or a format verb (`%s`)
            // — keeps the old empty tail, so a sanitizer after the match
            // cannot hide a raw value the match already holds. Single-line
            // matches are untouched.
            //
            // And only up to that interpolation's closing `}`: a sanitizer
            // in a LATER interpolation on the same line belongs to that one,
            // not this one. No closing brace in range means no tail at all.
            let end = {
                let end_line = text.line_of(m_end);
                let m = &text.src[at..m_end];
                let single = m
                    .strip_suffix("${")
                    .or_else(|| m.strip_suffix("#{"))
                    .is_some_and(|b| !b.contains("${") && !b.contains("#{"));
                if end_line != line && single {
                    interp_close(text.src, m_end).unwrap_or(m_end)
                } else if end_line != line {
                    m_end
                } else {
                    end
                }
            };
            let limit = ceil_char_boundary(text.src, end.min(m_end + UNLESS_TAIL));
            let from = m_end.min(limit);
            let to = text.src[from..limit]
                .find(';')
                .map_or(limit, |i| from + i + 1);
            (at, to)
        }
        Family::Agent => (
            ceil_char_boundary(text.src, at.saturating_sub(UNLESS_TAIL).max(line_start)),
            ceil_char_boundary(text.src, end.min(m_end + UNLESS_TAIL)),
        ),
        _ => (at, m_end),
    };
    &text.src[from..to.max(m_end)]
}

fn line_prefix<'a>(text: &Text<'a>, line: usize, at: usize) -> &'a str {
    let line_start = text.line_start(line);
    let from = ceil_char_boundary(text.src, at.saturating_sub(UNLESS_TAIL).max(line_start));
    &text.src[from.min(at)..at]
}

pub fn check(file: &FileInfo, src: &str, include_tests: bool) -> Vec<Finding> {
    let text = Text::new(src);
    let test_file = !include_tests && file.is_test();
    let mut out = Vec::new();
    let mut seen: HashSet<(&str, usize)> = HashSet::new();
    let mut skip: HashMap<usize, Option<usize>> = HashMap::new();
    let mut redactions: HashMap<usize, LineRedactions> = HashMap::new();
    let mut html_comments: Option<Vec<(usize, usize)>> = None;
    let mut java_file = code::JavaFile::default();
    for c in RULES.iter() {
        if !(c.rule.files)(file) {
            continue;
        }
        let block = BLOCKS.iter().find(|b| b.id == c.rule.id);
        if test_file && !kept_in_tests(c.rule) {
            continue;
        }
        let name_only = secrets::NAME_ONLY.contains(&c.rule.id);
        let redacts = c.rule.family == Family::Secret || VALUE_REDACTED.contains(&c.rule.id);
        let mut pos = 0;
        while pos <= src.len() {
            let Some(caps) = c.re.captures_at(src, pos) else {
                break;
            };
            let m = caps.get(0).expect("whole match");
            let next_after_match = if m.end() > m.start() {
                m.end()
            } else if let Some(ch) = src[m.end()..].chars().next() {
                m.end() + ch.len_utf8()
            } else {
                src.len() + 1
            };
            let next_after_start = if let Some(ch) = src[m.start()..].chars().next() {
                m.start() + ch.len_utf8()
            } else {
                src.len() + 1
            };
            pos = next_after_match;
            // A connection string with no user name ends before the next `://`, so the scheme of a
            // URL right after it is inside the match: look again from just after its start.
            if c.rule.id == "secret.url-credentials"
                && m.as_str()
                    .split_once("://")
                    .is_some_and(|(_, rest)| rest.starts_with(':'))
            {
                pos = next_after_start;
            }
            let lead = m.as_str().len() - m.as_str().trim_start().len();
            let at = if lead < m.len() {
                m.start() + lead
            } else {
                m.start()
            };
            // A rule that only counts inside a named block: the same line means something else
            // under another one, so a match whose block does not match is no finding at all.
            if let Some(b) = block
                && (b.files)(file)
                && !b.block.is_match(block_window(src, at))
            {
                pos = next_after_start;
                continue;
            }
            let line = text.line_of(at);
            // A line that already has this rule's finding has nothing more to give, unless the
            // rule records secrets to mask: every match on the line must be seen for those.
            if !redacts && seen.contains(&(c.rule.id, line)) {
                match text.next_line_start(line) {
                    Some(next) => pos = pos.max(next),
                    None => break,
                }
                continue;
            }
            if matches!(c.rule.family, Family::Code | Family::Mobile) {
                let until = *skip
                    .entry(line)
                    .or_insert_with(|| code_skip_until(file, text.line(line)));
                if until.is_some_and(|end| at - text.line_start(line) < end) {
                    // A match that starts in a comment can run on into live code, so look again
                    // from just after its start rather than from its end.
                    pos = next_after_start;
                    continue;
                }
            }
            if c.rule.family == Family::Mobile
                && file.ext_in(&["xml", "plist"])
                && html_comments
                    .get_or_insert_with(|| html_comment_ranges(src))
                    .iter()
                    .any(|&(from, to)| from <= at && at < to)
            {
                continue;
            }
            // A name-only rule matches a variable name; what follows it on the line holds the
            // value. It is read at most once per line, so a long line with many names is not read
            // again for each of them.
            let secret_match = if name_only {
                None
            } else if c.rule.family == Family::Secret {
                Some(caps.iter().skip(1).flatten().last().unwrap_or(m))
            } else if redacts {
                caps.iter().skip(1).flatten().last()
            } else {
                None
            };
            let secret = secret_match.map(|sm| sm.as_str().lines().next().unwrap_or(""));
            if !secrets::plausible(c.rule.id, secret, &src[m.end()..]) {
                pos = next_after_start;
                continue;
            }
            // Record secret spans before `unless` and suppression, so a skipped or silenced
            // match cannot leave its secret in the snippet of another finding on the same line.
            if let (Some(sm), Some(first_line)) = (secret_match, secret)
                && !first_line.is_empty()
            {
                let secret_line = text.line_of(sm.start());
                redactions
                    .entry(secret_line)
                    .or_default()
                    .spans
                    .push((sm.start(), sm.start() + first_line.len()));
                if secret_line != line {
                    redactions
                        .entry(line)
                        .or_default()
                        .literals
                        .insert(first_line.to_string());
                }
            }
            if name_only {
                let entry = redactions.entry(line).or_default();
                if !entry.tail_checked {
                    entry.tail_checked = true;
                    entry.tail_from = after_name_offset(src, m.end());
                }
            }
            if let Some(unless) = &c.unless
                && unless.is_match(unless_scope(c, file, &text, line, at, m.end()))
            {
                continue;
            }
            if c.rule.id == "agent.sensitive-file-access"
                && agent::negated_sensitive_file(line_prefix(&text, line, at))
            {
                continue;
            }
            if c.rule.id == "agent.sensitive-file-access"
                && agent::negated_sensitive_file(line_prefix(&text, line, at))
            {
                continue;
            }
            if c.rule.id == "code.command-injection"
                && !code::keep_jvm_command_injection(file, src, at, m.as_str())
            {
                continue;
            }
            // A Java open redirect inside a string or comment runs nothing. The Spring form opens
            // with its own `"redirect:"` literal, so for it the `+` after the literal is checked.
            if c.rule.id == "code.open-redirect" {
                let s = m.as_str();
                let probe = if s.starts_with('"') {
                    m.start() + s.find('+').unwrap_or(0)
                } else {
                    at
                };
                if code::java_match_masked(file, src, probe, &mut java_file) {
                    pos = next_after_start;
                    continue;
                }
            }
            if c.rule.id == "code.open-redirect"
                && file.ext_in(&["rb", "erb", "haml"])
                && code::rails_redirect_own_host_only(src, m.as_str(), m.end())
            {
                continue;
            }
            if c.rule.id == "code.xss-raw-html"
                && m.as_str().starts_with("<%==")
                && code::inside_erb_comment(src, at)
            {
                continue;
            }
            // A Java jwt-none method name inside a string or comment parses nothing.
            if c.rule.id == "code.jwt-none"
                && code::java_match_masked(file, src, at, &mut java_file)
            {
                pos = next_after_start;
                continue;
            }
            if matches!(
                c.rule.id,
                "code.command-injection" | "code.xss-reflected" | "code.path-traversal"
            ) {
                if code::java_match_masked(file, src, at, &mut java_file) {
                    pos = next_after_start;
                    continue;
                }
                if !code::keep_java_input_flow(
                    file,
                    src,
                    m.start(),
                    m.as_str(),
                    c.rule.id,
                    &mut java_file,
                ) {
                    continue;
                }
            }
            if text.suppressed(line, c.rule.id) {
                continue;
            }
            if seen.insert((c.rule.id, line)) {
                out.push(finding(
                    file,
                    &text,
                    line,
                    Meta {
                        id: c.rule.id,
                        family: c.rule.family,
                        severity: c.rule.severity,
                        message: c.rule.message,
                        fix: c.rule.fix,
                    },
                ));
            }
        }
    }
    let mut seen: HashSet<(String, usize)> = seen
        .into_iter()
        .map(|(rule, line)| (rule.to_string(), line))
        .collect();
    let mut hcl = config::HclWalk::default();
    out.retain(|f| config::keep(file, &text, f, &mut hcl));
    if !test_file {
        for (f, secret) in agent::structured(file, &text) {
            if let Some(secret) = secret {
                let mut value_line = None;
                if let Some((start, end)) = secret.span
                    && start < end
                {
                    let secret_line = text.line_of(start);
                    value_line = Some(secret_line);
                    redactions
                        .entry(secret_line)
                        .or_default()
                        .spans
                        .push((start, end));
                    if secret_line != f.line {
                        let raw_val = text.src[start..end].lines().next().unwrap_or("");
                        if !raw_val.is_empty() {
                            redactions
                                .entry(f.line)
                                .or_default()
                                .literals
                                .insert(raw_val.to_string());
                        }
                    }
                }
                if !secret.literal.is_empty() {
                    if let Some(secret_line) = value_line
                        && secret_line != f.line
                    {
                        redactions
                            .entry(secret_line)
                            .or_default()
                            .literals
                            .insert(secret.literal.clone());
                    }
                    redactions
                        .entry(f.line)
                        .or_default()
                        .literals
                        .insert(secret.literal);
                }
            }
            if !text.suppressed(f.line, &f.rule) && seen.insert((f.rule.clone(), f.line)) {
                out.push(f);
            }
        }
    }
    let mut fingerprints: HashMap<(usize, bool), String> = HashMap::new();
    for f in &mut out {
        let strip_comment = secrets::ENV_VALUE_RULES.contains(&f.rule.as_str());
        let print = fingerprints
            .entry((f.line, strip_comment))
            .or_insert_with(|| {
                let (raw_start, raw) = text.trimmed_line_range(f.line);
                let raw = if strip_comment {
                    secrets::strip_env_comment(raw)
                } else {
                    raw
                };
                match redactions.get(&f.line) {
                    Some(lr) if !lr.is_empty() => sha256_hex(&mask_line(raw, raw_start, lr)),
                    _ => sha256_hex(raw),
                }
            });
        f.fingerprint.clone_from(print);
    }
    if !redactions.is_empty() {
        let mut rendered: HashMap<(usize, bool), String> = HashMap::new();
        for f in &mut out {
            if let Some(lr) = redactions.get(&f.line)
                && !lr.is_empty()
            {
                let strip_comment = secrets::ENV_VALUE_RULES.contains(&f.rule.as_str());
                let snippet = rendered.entry((f.line, strip_comment)).or_insert_with(|| {
                    let (raw_start, raw) = text.trimmed_line_range(f.line);
                    let raw = if strip_comment {
                        secrets::strip_env_comment(raw)
                    } else {
                        raw
                    };
                    render_redacted_line(raw, raw_start, lr)
                });
                if VALUE_REDACTED.contains(&f.rule.as_str()) && f.snippet != *snippet {
                    f.legacy_snippet = std::mem::take(&mut f.snippet);
                }
                f.snippet.clone_from(snippet);
            }
        }
    }
    out
}

/// Where the code starts on a line a Code rule must not read: `None` when it starts at the
/// first character, a byte offset when a comment or prose runs up to there, `usize::MAX` when it
/// fills the line. Markers that are comments in the file's own language count (`#` in Python,
/// Ruby, PHP, shell and SQL, `--` in SQL, `//` and `/*` in C-like languages); code after a closed
/// block comment (`/* x */ eval(y)`) is read.
fn code_skip_until(file: &FileInfo, line: &str) -> Option<usize> {
    if is_prose(file, line) {
        return Some(usize::MAX);
    }
    let t = line.trim_start();
    let lead = line.len() - t.len();
    let ext = file.ext.as_str();
    let hash = matches!(
        ext,
        "py" | "pyw" | "pyi" | "rb" | "php" | "phtml" | "php5" | "sql" | "sh"
    );
    let scripting = matches!(ext, "py" | "pyw" | "pyi" | "rb" | "erb" | "haml");
    let closed = |opener: usize, closer: &str| {
        Some(
            t[opener..]
                .find(closer)
                .map_or(usize::MAX, |i| lead + opener + i + closer.len()),
        )
    };
    if (t.starts_with("//") && !scripting && ext != "sql")
        || (t.starts_with('#') && hash)
        || (t.starts_with("--") && ext == "sql")
    {
        Some(usize::MAX)
    } else if t.starts_with("/*") && !scripting {
        closed(2, "*/")
    } else if (t.starts_with("* ") || t == "*") && !scripting && ext != "sql" {
        closed(1, "*/")
    } else if t.starts_with("<!--") {
        closed(4, "-->")
    } else {
        None
    }
}

/// The byte ranges of `<!-- ... -->` comments, an unclosed one running to the end of the file.
fn html_comment_ranges(src: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut pos = 0;
    while let Some(i) = src[pos..].find("<!--") {
        let from = pos + i;
        let to = src[from + 4..]
            .find("-->")
            .map_or(src.len(), |j| from + 4 + j + 3);
        ranges.push((from, to));
        pos = to;
    }
    ranges
}

/// Text that reads as Markdown: any `**`, warning sign or `\b` in a Markdown or text file, and in
/// other files only a closed bold phrase (`"**Note**: ..."`), so `**kwargs` and `a ** 2` stay code.
fn is_prose(file: &FileInfo, line: &str) -> bool {
    static BOLD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?:^|[\s("'])\*\*[A-Za-z][^*,()=]*\*\*"#).unwrap());
    if file.ext_in(&["md", "mdx", "markdown", "txt", "rst", "adoc"]) {
        line.contains("**") || line.contains('⚠') || line.contains("\\b")
    } else {
        BOLD.is_match(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Gradle build type is the case `IN_BLOCK` exists for: the flag line is identical under
    /// `debug` and `release`, so only the block it sits in tells them apart.
    #[test]
    fn gradle_debuggable_only_counts_inside_release() {
        let hits = |name: &str, src: &str| -> Vec<usize> {
            check(&FileInfo::new(name), src, false)
                .into_iter()
                .filter(|f| f.rule == "mobile.android-debuggable")
                .map(|f| f.line)
                .collect()
        };
        let gradle = "android {\n    buildTypes {\n        release {\n            debuggable true\n        }\n    }\n}\n";
        assert_eq!(
            hits("app/build.gradle", gradle),
            vec![4],
            "the flag line, not the block"
        );

        let debug = "android {\n    buildTypes {\n        debug {\n            debuggable true\n        }\n    }\n}\n";
        assert!(hits("app/build.gradle", debug).is_empty());

        // A debug block after a release block: the last `{` before the flag is the debug one.
        let both = "android {\n    buildTypes {\n        release {\n            minifyEnabled true\n        }\n        debug {\n            debuggable true\n        }\n    }\n}\n";
        assert!(hits("app/build.gradle", both).is_empty());

        let kts = "android {\n    buildTypes {\n        getByName(\"release\") {\n            isDebuggable = true\n        }\n    }\n}\n";
        assert_eq!(hits("app/build.gradle.kts", kts), vec![4]);

        let kts_debug = "android {\n    buildTypes {\n        getByName(\"debug\") {\n            isDebuggable = true\n        }\n    }\n}\n";
        assert!(hits("app/build.gradle.kts", kts_debug).is_empty());

        // A build type whose name merely ends in `release` is not the release build type.
        let prerelease = "android {\n    buildTypes {\n        create(\"prerelease\") {\n            debuggable true\n        }\n    }\n}\n";
        assert!(hits("app/build.gradle", prerelease).is_empty());

        // A manifest has no block, so the rule reports it as it always did.
        assert_eq!(
            hits(
                "AndroidManifest.xml",
                "<application android:debuggable=\"true\">\n"
            ),
            vec![1]
        );
    }

    struct TempTree(std::path::PathBuf);

    impl std::ops::Deref for TempTree {
        type Target = std::path::Path;

        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_tree(dirs: &[&str]) -> TempTree {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let root = std::env::temp_dir().join(format!(
            "safe-anything-rules-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        for d in dirs {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        TempTree(root)
    }

    #[test]
    fn root_in_tests_looks_up_to_the_repository_root() {
        let root = temp_tree(&[".git", "tests/fixtures/x", "src/deep"]);
        assert!(!root_in_tests(&root));
        assert!(!root_in_tests(&root.join("src")));
        assert!(!root_in_tests(&root.join("src/deep")));
        assert!(root_in_tests(&root.join("tests")));
        assert!(root_in_tests(&root.join("tests/fixtures")));
        assert!(root_in_tests(&root.join("tests/fixtures/x")));
    }

    #[test]
    fn root_in_tests_without_a_repository_reads_only_the_root_name() {
        let base = temp_tree(&["plain/tests/inner", "tests"]);
        assert!(!root_in_tests(&base.join("plain")));
        assert!(!root_in_tests(&base.join("plain/tests/inner")));
        assert!(root_in_tests(&base.join("plain/tests")));
        assert!(root_in_tests(&base.join("tests")));
    }

    #[test]
    fn a_file_under_a_test_root_is_a_test_file() {
        let plain = FileInfo::new("cli.rs");
        let under = FileInfo::new("cli.rs").in_tests(true);
        assert!(!plain.is_test());
        assert!(under.is_test());
        assert!(!FileInfo::new("SKILL.md").in_tests(true).is_test());
    }

    #[test]
    fn only_provider_secrets_are_kept_in_tests() {
        let rule = |id: &str| all().find(|r| r.id == id).unwrap();
        for (id, kept) in [
            ("secret.google-api-key", true),
            ("secret.hardcoded-password", false),
        ] {
            assert_eq!(rule(id).severity, Severity::High, "{id}");
            assert_eq!(kept_in_tests(rule(id)), kept, "{id}");
        }
    }

    #[test]
    fn agent_files_are_never_test_files() {
        for rel in [
            "skills/spec/SKILL.md",
            "commands/test/CLAUDE.md",
            "tests/fixtures/.claude/commands/run.md",
            "e2e/.cursor/rules/a.md",
        ] {
            assert!(!FileInfo::new(rel).is_test(), "{rel}");
        }
        assert!(FileInfo::new("tests/notes.md").is_test());
    }

    #[test]
    fn first_non_blank_offset_picks_the_line() {
        let src = "a = 1\n\n\n  DEBUG = True\n";
        let found = check(&FileInfo::new("settings.py"), src, false);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].line, found[0].snippet.as_str()),
            (4, "DEBUG = True")
        );
    }

    #[test]
    fn a_long_line_reads_each_rule_once() {
        let src = "eval(x);".repeat(50_000);
        let start = std::time::Instant::now();
        let found = check(&FileInfo::new("bundle.js"), &src, false);
        assert_eq!(found.len(), 1);
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn code_after_a_closed_block_comment_is_read() {
        let js = FileInfo::new("a.js");
        let py = FileInfo::new("a.py");
        assert_eq!(code_skip_until(&js, "/* x */ eval(y)"), Some(7));
        assert_eq!(code_skip_until(&js, "/* eval(y)"), Some(usize::MAX));
        assert_eq!(code_skip_until(&js, " * eval(y) */ z"), Some(13));
        assert_eq!(code_skip_until(&js, "#x = 1"), None);
        assert_eq!(code_skip_until(&js, "--i; eval(x)"), None);
        assert_eq!(code_skip_until(&py, "# eval(y)"), Some(usize::MAX));
        assert_eq!(code_skip_until(&py, "// not a comment"), None);
        assert_eq!(
            code_skip_until(&FileInfo::new("a.sql"), "-- x"),
            Some(usize::MAX)
        );
        assert_eq!(code_skip_until(&js, "f(**kw); a ** 2"), None);
        assert_eq!(
            code_skip_until(&py, "H = \"**Note**: shell=True\""),
            Some(usize::MAX)
        );
    }

    #[test]
    fn ignore_marker_with_rule_ids() {
        let cases = [
            ("x // safe-anything:ignore", "code.eval", true),
            ("x <!-- safe-anything:ignore -->", "code.eval", true),
            ("x /* safe-anything:ignore*/", "code.eval", true),
            (
                "x /* safe-anything:ignore */ // see code.eval",
                "code.weak-hash",
                true,
            ),
            (
                "x // safe-anything:ignore false positive, reviewed",
                "code.eval",
                true,
            ),
            (
                "x // safe-anything:ignore not code.eval",
                "code.weak-hash",
                true,
            ),
            (
                "x // safe-anything:ignore - code.eval",
                "code.weak-hash",
                true,
            ),
            // A case or plural typo still looks like an id, so it covers nothing.
            ("x // safe-anything:ignore Code.Eval", "code.eval", false),
            (
                "x // safe-anything:ignore code.weakHash",
                "code.eval",
                false,
            ),
            (
                "x // safe-anything:ignore secrets.hardcoded-password",
                "secret.hardcoded-password",
                false,
            ),
            // ERB and Razor comment closers end the list.
            (
                "<%# safe-anything:ignore code.eval%><% eval(x) %>",
                "code.eval",
                true,
            ),
            (
                "<%# safe-anything:ignore code.eval%><% eval(x) %>",
                "code.weak-hash",
                false,
            ),
            ("@* safe-anything:ignore code.eval*@", "code.eval", true),
            (
                "x // uses safe-anything:ignore, code.eval is fine",
                "code.weak-hash",
                true,
            ),
            (
                "x // safe-anything:ignored code.eval",
                "code.weak-hash",
                true,
            ),
            ("x // safe-anything:ignorefoo", "code.eval", true),
            ("x // safe-anything:ignore code.eval", "code.eval", true),
            (
                "x // safe-anything:ignore code.eval",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore\tcode.eval",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore code.weak-hash,code.eval",
                "code.eval",
                true,
            ),
            (
                "x // safe-anything:ignore code.weak-hash, code.eval",
                "code.eval",
                true,
            ),
            (
                "x // safe-anything:ignore code.weak-hash code.eval",
                "code.weak-hash",
                true,
            ),
            (
                "x // safe-anything:ignore code.weak-hash code.eval",
                "secret.aws-access-key",
                false,
            ),
            ("x // safe-anything:ignore: code.eval", "code.eval", true),
            (
                "x // safe-anything:ignore: code.eval",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore:code.eval",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore code.weak-hash: checksum",
                "code.weak-hash",
                true,
            ),
            (
                "x // safe-anything:ignore code.weak-hash: checksum",
                "code.eval",
                false,
            ),
            (
                "x // safe-anything:ignore code.eval.",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore code.eval; code.weak-hash",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore code.eval - unlike secret.hardcoded-password this is safe",
                "code.eval",
                true,
            ),
            (
                "x // safe-anything:ignore code.eval - unlike secret.hardcoded-password this is safe",
                "secret.hardcoded-password",
                false,
            ),
            (
                "x // safe-anything:ignore code.eval reviewed by ü",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore code.eval — geprüft",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore secret.aws_access_key, code.eval",
                "code.eval",
                true,
            ),
            (
                "x // safe-anything:ignore secret.aws_access_key, code.eval",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore code.eval, secret.aws_access_key, code.weak-hash",
                "code.weak-hash",
                true,
            ),
            ("x /* safe-anything:ignore code.eval*/", "code.eval", true),
            (
                "x /* safe-anything:ignore code.eval*/",
                "code.weak-hash",
                false,
            ),
            (
                "x /* safe-anything:ignore code.eval */",
                "code.weak-hash",
                false,
            ),
            (
                "x /* safe-anything:ignore code.eval*/eval(y)",
                "code.eval",
                true,
            ),
            (
                "x /* safe-anything:ignore code.eval*/eval(y)",
                "code.weak-hash",
                false,
            ),
            (
                "x /* safe-anything:ignore code.eval*/ code.weak-hash",
                "code.weak-hash",
                false,
            ),
            (
                "x <!-- safe-anything:ignore code.xss-v-html--><div>",
                "code.xss-v-html",
                true,
            ),
            (
                "x <!-- safe-anything:ignore code.xss-v-html--><div>",
                "code.eval",
                false,
            ),
            (
                "x <!-- safe-anything:ignore code.xss-v-html -->",
                "code.eval",
                false,
            ),
            (
                "x // safe-anything:ignore code.weak-hashh",
                "code.weak-hash",
                false,
            ),
            (
                "x // safe-anything:ignore code.weak-hashh",
                "code.eval",
                false,
            ),
            ("x {/* safe-anything:ignore code.x*/}", "code.eval", false),
            (
                "x // safe-anything:ignore code.js is generated",
                "code.eval",
                false,
            ),
            (
                "x # safe-anything:ignore code.eval # safe-anything:ignore",
                "code.weak-hash",
                true,
            ),
            (
                "x # safe-anything:ignore code.eval safe-anything:ignore code.weak-hash",
                "code.weak-hash",
                true,
            ),
            (
                "x # safe-anything:ignore code.eval safe-anything:ignore code.weak-hash",
                "code.eval",
                true,
            ),
            (
                "x # safe-anything:ignore code.eval safe-anything:ignore code.weak-hash",
                "secret.aws-access-key",
                false,
            ),
            ("x // nothing to see", "code.eval", false),
        ];
        let wrong: Vec<_> = cases
            .iter()
            .filter(|&&(line, rule, want)| Cover::of(line).covers(rule) != want)
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn ignore_marker_on_the_line_above_with_rule_ids() {
        let text = Text::new("// safe-anything:ignore code.eval\nx\ny\n");
        assert!(!text.suppressed(1, "code.weak-hash"));
        assert!(text.suppressed(2, "code.eval"));
        assert!(!text.suppressed(2, "code.weak-hash"));
        assert!(!text.suppressed(3, "code.eval"));
    }

    #[test]
    fn ignore_rule_ids_in_an_mcp_config() {
        let src = r#"{
  "mcp": {
    "x": {
      "type": "local",
      // safe-anything:ignore agent.mcp-unpinned
      "command": ["npx", "-y", "some-mcp"],
      // safe-anything:ignore agent.mcp-unpinned
      "environment": { "API_TOKEN": "example-plaintext-value" }
    }
  }
}"#;
        let found: Vec<(usize, String)> = check(&FileInfo::new("opencode.jsonc"), src, false)
            .into_iter()
            .filter(|f| f.family == Family::Agent)
            .map(|f| (f.line, f.rule))
            .collect();
        assert_eq!(found, vec![(8, "agent.mcp-plaintext-secret".to_string())]);
    }

    #[test]
    fn multiple_secrets_on_one_line_are_all_masked() {
        let gh1 = ["gh", "p_", "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"].concat();
        let gh2 = ["gh", "p_", "9876543210ZyXwVuTsRqPoNmLkJiHgFeDcBa"].concat();
        let aws = ["AK", "IA", "IOSFODNN7ABCDEFG"].concat();
        let pass = ["Sup3r", "S3cr3t", "Pass99"].concat();
        let mcp1 = ["FirstMcp", "Plaintext", "Token11"].concat();
        let mcp2 = ["SecondMcp", "Plaintext", "Secret22"].concat();

        // Two tokens matching the same rule on one line.
        let same_rule = format!("const keys = [\"{gh1}\", \"{gh2}\"];\n");
        let found = check(&FileInfo::new("app.js"), &same_rule, false);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].snippet,
            "const keys = [\"ghp_****\", \"ghp_****\"];"
        );

        // Two tokens matching different secret rules on one line.
        let diff_rules = format!("{{\"aws\": \"{aws}\", \"gh\": \"{gh1}\"}}\n");
        let found = check(&FileInfo::new("cfg.json"), &diff_rules, false);
        assert_eq!(found.len(), 2);
        for f in &found {
            assert_eq!(f.snippet, "{\"aws\": \"AKIA****\", \"gh\": \"ghp_****\"}");
        }

        // A secret and a non-secret code rule on the same line.
        let with_code = format!("eval(\"{gh1}\");\n");
        let found = check(&FileInfo::new("app.js"), &with_code, false);
        assert!(found.iter().any(|f| f.rule == "code.eval"));
        assert!(found.iter().any(|f| f.rule == "secret.github-token"));
        for f in &found {
            assert!(
                !f.snippet.contains(&gh1[4..]),
                "leaked in {}: {}",
                f.rule,
                f.snippet
            );
            assert_eq!(f.snippet, "eval(\"ghp_****\");");
        }

        // A regular secret before a name-only public env secret on the same line.
        let pub_pw = ["VITE", "_ADMIN_PASSWORD"].concat();
        let before_public = format!("const t = \"{gh1}\"; {pub_pw}={pass}\n");
        let found = check(&FileInfo::new("app.js"), &before_public, false);
        assert_eq!(found.len(), 2);
        for f in &found {
            assert_eq!(f.snippet, format!("const t = \"ghp_****\"; {pub_pw}****"));
        }

        // Overlapping name-only tail and token value keeps the stricter hide-all mask.
        let pub_sec = ["VITE", "_ADMIN_SECRET"].concat();
        let overlap_public = format!("{pub_sec}=\"{gh1}\"\n");
        let found = check(&FileInfo::new("app.js"), &overlap_public, false);
        // The name-only public rule, the GitHub token and `secret.hardcoded-password`
        // (the name ends in `_SECRET`).
        assert_eq!(found.len(), 3);
        for f in &found {
            assert_eq!(f.snippet, format!("{pub_sec}****"));
        }

        // Overlapping URL credential and GitHub token merges cleanly without leaking either.
        let url = format!(
            "const u = \"{}admin:{gh1}@git.internal/repo\";\n",
            "https://"
        );
        let found = check(&FileInfo::new("app.js"), &url, false);
        assert_eq!(found.len(), 2);
        for f in &found {
            assert!(
                !f.snippet.contains(&gh1[4..]),
                "leaked in {}: {}",
                f.rule,
                f.snippet
            );
            assert!(
                !f.snippet.contains("admin"),
                "user leaked in {}: {}",
                f.rule,
                f.snippet
            );
        }

        // Repeated occurrence of the same password on one line is also masked.
        let masked_pass = "Sup3****";
        let repeated = format!("password = \"{pass}\"; log(\"{pass}\");\n");
        let found = check(&FileInfo::new("app.js"), &repeated, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains(&pass));
        assert_eq!(
            found[0].snippet,
            format!("password = \"{masked_pass}\"; log(\"{masked_pass}\");")
        );

        // Single-line MCP config with two plaintext secrets and an unpinned command.
        let mcp_json = format!(
            "{{\"mcpServers\":{{\"s\":{{\"command\":\"npx\",\"args\":[\"-y\",\"pkg\"],\"env\":{{\"API_TOKEN\":\"{mcp1}\",\"DB_PASSWORD\":\"{mcp2}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &mcp_json, false);
        assert!(found.iter().any(|f| f.rule == "agent.mcp-unpinned"));
        assert!(found.iter().any(|f| f.rule == "agent.mcp-plaintext-secret"));
        for f in &found {
            assert!(
                !f.snippet.contains(&mcp1[4..]),
                "mcp1 leaked in {}: {}",
                f.rule,
                f.snippet
            );
            assert!(
                !f.snippet.contains(&mcp2[4..]),
                "mcp2 leaked in {}: {}",
                f.rule,
                f.snippet
            );
        }

        // Long line over 4096 bytes with an unmatched copy of the secret before the match.
        let padding = " ".repeat(12_000);
        let long_line = format!("login(\"{pass}\");var cfg={{password:\"{pass}\"}};{padding}x\n");
        let found = check(&FileInfo::new("app.js"), &long_line, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains(&pass));
        let want_long = format!("login(\"{masked_pass}\");var cfg={{password:\"{masked_pass}\"}};");
        assert!(
            found[0].snippet.starts_with(&want_long),
            "unexpected snippet: {}",
            found[0].snippet
        );

        // Suppressed secret still stays masked in another finding on the same line.
        let suppressed_code =
            format!("eval(x); const t = \"{gh1}\"; // safe-anything:ignore secret.github-token\n");
        let found = check(&FileInfo::new("app.js"), &suppressed_code, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "code.eval");
        assert!(!found[0].snippet.contains(&gh1[4..]));
        assert!(found[0].snippet.contains("ghp_****"));

        // Suppressed MCP secret stays masked in agent.mcp-unpinned on the same line.
        let suppressed_mcp = format!(
            "// safe-anything:ignore agent.mcp-plaintext-secret\n{{\"mcpServers\":{{\"s\":{{\"command\":\"npx\",\"args\":[\"-y\",\"pkg\"],\"env\":{{\"API_TOKEN\":\"{mcp1}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new("opencode.jsonc"), &suppressed_mcp, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "agent.mcp-unpinned");
        assert!(!found[0].snippet.contains(&mcp1[4..]));

        // MCP values with JSON escapes (\/, \uXXXX, \u001F, \") and escaped keys stay masked.
        let escaped_raw = [r"tok\/", r"\u004d", r"\u00e9", r"\u001F", "Tail99"].concat();
        let escaped_mcp = format!(
            "{{\"mcpServers\":{{\"s\":{{\"command\":\"npx\",\"args\":[\"-y\",\"pkg\"],\"env\":{{\"\\u0041PI_TOKEN\":\"{escaped_raw}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &escaped_mcp, false);
        assert!(found.iter().any(|f| f.rule == "agent.mcp-plaintext-secret"));
        assert!(found.iter().any(|f| f.rule == "agent.mcp-unpinned"));
        for f in &found {
            assert!(
                !f.snippet.contains("Tail99"),
                "escaped MCP secret leaked in {}: {}",
                f.rule,
                f.snippet
            );
        }

        // MCP value on the line after its key is masked on the value's line too.
        let split_mcp = format!(
            "{{\n  \"mcpServers\": {{\n    \"s\": {{\n      \"env\": {{\n        \"API_TOKEN\":\n          \"{mcp1}\" // {gh1}\n      }}\n    }}\n  }}\n}}\n"
        );
        let found = check(&FileInfo::new("opencode.jsonc"), &split_mcp, false);
        for f in &found {
            assert!(
                !f.snippet.contains(&mcp1[4..]),
                "split-line MCP value leaked in {}: {}",
                f.rule,
                f.snippet
            );
            assert!(
                !f.snippet.contains(&gh1[4..]),
                "gh1 leaked in {}: {}",
                f.rule,
                f.snippet
            );
        }

        // CRLF line endings and multi-byte UTF-8 text around secrets render cleanly.
        let utf8_crlf =
            format!("  // ümlaut 日本語\r\n  const x = \"é {gh1} é\", y = \"ñ {aws} ñ\";\r\n");
        let found = check(&FileInfo::new("app.js"), &utf8_crlf, false);
        assert_eq!(found.len(), 2);
        for f in &found {
            assert_eq!(
                f.snippet,
                "const x = \"é ghp_**** é\", y = \"ñ AKIA**** ñ\";"
            );
        }

        // Many repeated matches on one line stay fast and bounded without leaking.
        let many = format!("{}\n", vec![aws.as_str(); 500].join(" "));
        let found = check(&FileInfo::new("keys.txt"), &many, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains(&aws[4..]));

        // Duplicate MCP key on one line masks the real value without clobbering the placeholder.
        let dup_mcp = format!(
            "{{\"mcpServers\":{{\"s\":{{\"env\":{{\"API_TOKEN\":\"${{API_TOKEN}}\",\"API_TOKEN\":\"{mcp1}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &dup_mcp, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains(&mcp1[4..]));
        assert!(found[0].snippet.contains("${API_TOKEN}"));

        // MCP value on the next line also masks a plain copy on the key line.
        let split_copy_mcp = format!(
            "{{\"mcpServers\":{{\"s\":{{\"args\":[\"--t={mcp1}\"],\"env\":{{\"API_TOKEN\":\n\"{mcp1}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &split_copy_mcp, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains(&mcp1[4..]));

        // Escaped MCP value in env and plain copy in args on one line are both masked.
        let esc_val_raw = [r"esc\/", "PlainCopy99"].concat();
        let esc_val_plain = ["esc/", "PlainCopy99"].concat();
        let mixed_esc_mcp = format!(
            "{{\"mcpServers\":{{\"s\":{{\"args\":[\"--t={esc_val_plain}\"],\"env\":{{\"API_TOKEN\":\"{esc_val_raw}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &mixed_esc_mcp, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains("PlainCopy99"));

        // Plain MCP value in env and JSON-escaped (\/ or \uXXXX) copy in args on one line.
        let tok_plain = ["tok/", "enSecret99"].concat();
        let tok_slash = [r"tok\/", "enSecret99"].concat();
        let tok_uni = [r"tok\u002f", "enSecret99"].concat();
        for arg_copy in [&tok_slash, &tok_uni] {
            let escaped_arg_mcp = format!(
                "{{\"mcpServers\":{{\"s\":{{\"command\":\"npx\",\"args\":[\"-y\",\"pkg\",\"--t={arg_copy}\"],\"env\":{{\"API_TOKEN\":\"{tok_plain}\"}}}}}}}}\n"
            );
            let found = check(&FileInfo::new(".mcp.json"), &escaped_arg_mcp, false);
            assert!(found.iter().any(|f| f.rule == "agent.mcp-unpinned"));
            assert!(found.iter().any(|f| f.rule == "agent.mcp-plaintext-secret"));
            for f in &found {
                assert!(
                    !f.snippet.contains("enSecret99"),
                    "JSON-escaped copy leaked in {}: {}",
                    f.rule,
                    f.snippet
                );
            }
        }

        // A longer secret's 4-char mask prefix must not expose a shorter multi-byte secret on the same line.
        let short_mb = ["日", "本", "語"].concat();
        let long_mb = format!("{short_mb}ABCDEFGHIJ");
        let prefix_leak_mcp = format!(
            "{{\"mcpServers\":{{\"s\":{{\"env\":{{\"API_TOKEN\":\"{short_mb}\",\"DB_PASSWORD\":\"{long_mb}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &prefix_leak_mcp, false);
        // `agent.mcp-plaintext-secret`, plus `secret.hardcoded-password` for `DB_PASSWORD`.
        assert_eq!(found.len(), 2);
        for f in &found {
            assert!(
                !f.snippet.contains(&short_mb),
                "short multi-byte secret leaked via another secret's prefix in {}: {}",
                f.rule,
                f.snippet
            );
        }

        // Multi-line password assignment also masks a copy on the assignment's first line.
        let multiline_pw = format!("log(\"{pass}\"); password =\n  \"{pass}\";\n");
        let found = check(&FileInfo::new("app.js"), &multiline_pw, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains(&pass));
        assert!(found[0].snippet.contains("Sup3****"));

        // Many distinct tokens behind a public-env name stay fast and masked.
        let distinct_tokens: String = (0..1000)
            .map(|i| format!(" {}{:016}", ["AK", "IA"].concat(), i))
            .collect();
        let pub_many = format!("{pub_pw}=x{distinct_tokens}\n");
        let found = check(&FileInfo::new("app.js"), &pub_many, false);
        assert!(found.iter().any(|f| f.rule == "secret.public-env-secret"));
        for f in &found {
            assert_eq!(f.snippet, format!("{pub_pw}****"));
        }

        // Split-line escaped MCP value masks both plain copy on value line and escaped copy on key line.
        let split_esc_val_line = format!(
            "{{\"mcpServers\":{{\"s\":{{\"command\":\"npx\",\"env\":{{\"API_TOKEN\":\n\"{esc_val_raw}\"}},\"args\":[\"-y\",\"pkg\",\"--t={esc_val_plain}\"]}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &split_esc_val_line, false);
        assert!(found.iter().any(|f| f.rule == "agent.mcp-unpinned"));
        for f in &found {
            assert!(
                !f.snippet.contains("PlainCopy99"),
                "leaked in {}: {}",
                f.rule,
                f.snippet
            );
        }

        let split_esc_key_line = format!(
            "{{\"mcpServers\":{{\"s\":{{\"args\":[\"--t={esc_val_raw}\"],\"env\":{{\"API_TOKEN\":\n\"{esc_val_raw}\"}}}}}}}}\n"
        );
        let found = check(&FileInfo::new(".mcp.json"), &split_esc_key_line, false);
        assert_eq!(found.len(), 1);
        assert!(!found[0].snippet.contains("PlainCopy99"));

        // Overlapping copies of a secret starting with a multi-byte character are fully masked.
        let mb_pw = ["éABCDE", "FGHIJKé"].concat();
        let mb_overlap = format!("password=\"{mb_pw}\"; x = \"{}ABCDEFGHIJKé\";\n", mb_pw);
        let found = check(&FileInfo::new("app.js"), &mb_overlap, false);
        assert_eq!(found.len(), 1);
        assert!(
            !found[0].snippet.contains("FGHIJK"),
            "multi-byte overlap leaked: {}",
            found[0].snippet
        );

        // Repeating overlapping password followed by many distinct keys stays fast and masked.
        let rep_pw = ["abab", "ababa"].concat();
        let rep_keys: String = (0..10_000)
            .map(|i| format!(" {}{:016}", ["AK", "IA"].concat(), i))
            .collect();
        let rep_line = format!("password=\"{rep_pw}\"; {}{rep_keys}\n", "ab".repeat(50_000));
        let found = check(&FileInfo::new("app.js"), &rep_line, false);
        assert!(!found.is_empty());
        for f in &found {
            assert!(
                !f.snippet.contains(&rep_pw),
                "repeating password leaked in {}: {}",
                f.rule,
                f.snippet
            );
        }
    }

    #[test]
    fn render_redacted_line_respects_snippet_limit() {
        let exact = "a".repeat(SNIPPET_LIMIT);
        assert_eq!(
            render_redacted_line(&exact, 0, &LineRedactions::default()),
            exact
        );
        let over = "a".repeat(SNIPPET_LIMIT + 1);
        assert_eq!(
            render_redacted_line(&over, 0, &LineRedactions::default()),
            format!("{exact}…")
        );

        // Secret starting right near the 160-char boundary never leaks raw tail characters.
        let prefix = "x".repeat(SNIPPET_LIMIT - 2);
        let secret = ["Sup3r", "S3cr3t", "BoundaryVal"].concat();
        let line = format!("{prefix}{secret}");
        let lr = LineRedactions {
            spans: vec![(prefix.len(), line.len())],
            ..LineRedactions::default()
        };
        let out = render_redacted_line(&line, 0, &lr);
        assert_eq!(out, format!("{prefix}Su…"));
        assert!(!out.contains(&secret[4..]));
    }

    #[test]
    fn html_comment_ranges_close_at_the_arrow_or_run_to_the_end() {
        let src = "a <!-- b --> c <!-- d\n e --> f <!-- g";
        let ranges = html_comment_ranges(src);
        assert_eq!(ranges.len(), 3);
        assert_eq!(&src[ranges[0].0..ranges[0].1], "<!-- b -->");
        assert_eq!(&src[ranges[1].0..ranges[1].1], "<!-- d\n e -->");
        assert_eq!(ranges[2].1, src.len());
    }

    #[test]
    fn an_unclosed_html_comment_marker_in_source_hides_nothing() {
        let src = "val s = \"<!--\"\nwebView.addJavascriptInterface(Bridge(), \"b\")\n";
        for name in ["A.kt", "A.java"] {
            let found = check(&FileInfo::new(name), src, false);
            assert!(
                found.iter().any(|f| f.rule == "mobile.webview-js-bridge"),
                "{name}: {found:?}"
            );
        }
    }

    #[test]
    fn the_fingerprint_covers_the_whole_line_and_masks_secrets() {
        let file = FileInfo::new("a.js");
        let long = |tail: &str| format!("eval(x); // {}{tail}\n", "x".repeat(200));
        let a = check(&file, &long("one"), false);
        let b = check(&file, &long("two"), false);
        assert_eq!(a[0].snippet, b[0].snippet);
        assert_ne!(a[0].fingerprint, b[0].fingerprint);
        assert_eq!(a[0].fingerprint.len(), 64);

        let py = FileInfo::new("a.py");
        let first = check(&py, "password = \"correct-horse-9\"\n", false);
        let second = check(&py, "password = \"correct-donkey-7\"\n", false);
        let third = check(&py, "password = \"wrong-horse-9\"\n", false);
        assert_eq!(first[0].fingerprint, second[0].fingerprint);
        assert_ne!(first[0].fingerprint, third[0].fingerprint);
        let copy = |value: &str| {
            check(
                &py,
                &format!("password = \"{value}\"  # was {value}\n"),
                false,
            )[0]
            .fingerprint
            .clone()
        };
        assert_eq!(copy("correct-horse-9"), copy("correct-donkey-7"));
        assert_ne!(
            first[0].fingerprint,
            sha256_hex("password = \"correct-horse-9\"")
        );
    }

    #[test]
    fn the_fingerprint_masks_long_and_json_escaped_copies() {
        let py = FileInfo::new("a.py");
        let long = |middle: &str| {
            let value = format!("correct-horse-{}{middle}", "a1b2c3".repeat(11));
            assert!(value.len() > COPY_NEEDLE_MAX);
            check(
                &py,
                &format!("password = \"{value}\"  # was {value}  # again {value}\n"),
                false,
            )[0]
            .fingerprint
            .clone()
        };
        assert_eq!(long("first-value"), long("other-value"));

        let mcp = |tail: &str| {
            let plain = format!("tok/{tail}");
            let escaped = format!(r"tok\/{tail}");
            let src = format!(
                "{{\"mcpServers\":{{\"s\":{{\"command\":\"npx\",\"args\":[\"-y\",\"pkg\",\"--t={escaped}\"],\"env\":{{\"API_TOKEN\":\"{plain}\"}}}}}}}}\n"
            );
            let found = check(&FileInfo::new(".mcp.json"), &src, false);
            assert!(!found.is_empty());
            assert!(found.iter().all(|f| f.fingerprint == found[0].fingerprint));
            found[0].fingerprint.clone()
        };
        assert_eq!(mcp("enSecret99"), mcp("otherVal77"));
    }

    #[test]
    fn interp_close_ignores_braces_in_strings_and_comments() {
        // A quoted `{` inside the interpolation must not extend the scan:
        // the close is the `}` right after `name + "{"`, not the
        // function's closing brace further down.
        let src = "name + \"{\"}' AND id = ${escapeLiteral(id)}`;\n  return db.query(q);\n}";
        assert_eq!(interp_close(src, 0), Some(11));
        // A `}` inside a string or a comment is literal text; the close
        // is the brace after it.
        assert_eq!(interp_close("foo(\"}\") }", 0), Some(10));
        assert_eq!(interp_close("foo(/* } */) }", 0), Some(14));
        assert_eq!(interp_close("foo() // }\n}", 0), Some(12));
        // Nested braces and nested templates still nest.
        assert_eq!(interp_close("x({a: 1})}", 0), Some(10));
        assert_eq!(interp_close("foo(`x ${bar}`)}", 0), Some(16));
        // No close in range, or an unclosed string at the window end:
        // uncertain, so no close rather than a wrong one.
        assert_eq!(interp_close("foo(\"bar", 0), None);
        assert_eq!(interp_close("foo(", 0), None);
        // A bare `/` is a regex literal or division, which the scanner
        // cannot tell apart: a regex's quote or backtick would be misread
        // as a string or template delimiter and swallow the real close,
        // so there is no close rather than a wrong one. A `/` inside a
        // string is literal text and still scans fine; division pays the
        // same fail-closed cost as a regex.
        assert_eq!(interp_close("/'/.test(user) ? user : user}", 0), None);
        assert_eq!(interp_close("name.replace(/`/g, \"\")}", 0), None);
        assert_eq!(interp_close("a / b }", 0), None);
        assert_eq!(interp_close("foo('a/b') }", 0), Some(12));
    }

    #[test]
    fn sql_injection_unclosed_interpolation_fails_closed() {
        // A raw hole whose closing brace sits past UNLESS_TAIL, next to a
        // sanitized hole: the boundary is uncertain, so the finding must
        // still be reported instead of letting the sanitizer hide the raw
        // hole. Both orders: the raw hole first, and the raw hole last
        // (its content runs past the match end).
        let long = "a".repeat(UNLESS_TAIL + 52);
        let raw_first = format!(
            "const q = `SELECT id FROM users WHERE id = ${{'{long}'}} AND name = ${{escapeLiteral(name)}}`;\n"
        );
        let found = check(&FileInfo::new("app.ts"), &raw_first, false);
        assert!(
            found.iter().any(|f| f.rule == "code.sql-injection"),
            "raw first hole hidden by a sanitized later hole: {found:?}"
        );
        let raw_last = format!(
            "const q = `SELECT id FROM users WHERE id = ${{escapeLiteral(id)}} AND bio = ${{'{long}'}}`;\n"
        );
        let found = check(&FileInfo::new("app.ts"), &raw_last, false);
        assert!(
            found.iter().any(|f| f.rule == "code.sql-injection"),
            "raw last hole hidden by a sanitized earlier hole: {found:?}"
        );
        // The all-sanitized twin is the known cost of failing closed: a
        // hole past the window cannot be proven safe, so it is reported.
        // The same applies when the scanner misreads the hole (a regex
        // literal can look like an unclosed string): uncertain means reported.
        let all_safe = format!(
            "const q = `SELECT id FROM users WHERE id = ${{escapeLiteral('{long}')}} AND name = ${{escapeLiteral(name)}}`;\n"
        );
        let found = check(&FileInfo::new("app.ts"), &all_safe, false);
        assert!(
            found.iter().any(|f| f.rule == "code.sql-injection"),
            "over-long sanitized hole was expected to fail closed: {found:?}"
        );
    }

    #[test]
    fn sql_injection_regex_in_interpolation_fails_closed() {
        // CodeRabbit round 6 (Major): a regex literal `/'/` inside
        // `${...}` must not let the scanner misread the interpolation
        // boundary and let a later sanitizer hide the raw hole.
        let src = "function lookup(user) {\n  const sql = `SELECT *\nFROM users WHERE name = ${/'/.test(user) ? user : user}`;\n  const safe = Number(1); // '\n  return sql;\n}\n";
        let found = check(&FileInfo::new("app.ts"), src, false);
        assert!(
            found.iter().any(|f| f.rule == "code.sql-injection"),
            "regex-literal hole suppressed: {found:?}"
        );
        // CodeRabbit round 6 (Minor): a backtick inside a regex (`/`/g`)
        // inside `${...}` must not open a nested template that swallows
        // the real closing brace, letting a later sanitizer hide the raw
        // hole.
        let src = "function f(name, id) {\n  const q = `SELECT id FROM users WHERE name = '${name.replace(/`/g, \"\")}'`;\n  const x = escapeLiteral(id);\n  return db.query(q);\n}\n";
        let found = check(&FileInfo::new("app.ts"), src, false);
        assert!(
            found.iter().any(|f| f.rule == "code.sql-injection"),
            "backtick-regex hole suppressed: {found:?}"
        );
        // Division inside a sanitized hole pays the same fail-closed cost
        // as a regex: the `/` makes the boundary uncertain, so the finding
        // is reported. That is the documented trade-off, not a regression.
        let src = "const q = `SELECT id FROM users LIMIT ${Number(n) / 2}`;\n";
        let found = check(&FileInfo::new("app.ts"), src, false);
        assert!(
            found.iter().any(|f| f.rule == "code.sql-injection"),
            "division hole should fail closed: {found:?}"
        );
    }
}
