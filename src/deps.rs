use std::collections::{HashMap, HashSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::rules::{FileInfo, Text};
use crate::{Family, Finding, Severity};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub path: String,
    pub line: usize,
}

#[derive(Debug, Clone)]
pub struct Advisory {
    pub id: String,
    pub summary: String,
    pub severity: Severity,
    pub fixed: Option<String>,
}

pub trait Advisories: Send + Sync {
    fn lookup(&self, packages: &[Package]) -> Result<HashMap<usize, Vec<Advisory>>, String>;
}

fn pkg(eco: &str, name: &str, version: &str, file: &FileInfo, line: usize) -> Package {
    Package {
        ecosystem: eco.to_string(),
        name: name.to_string(),
        version: version.trim_start_matches(['v', '=']).to_string(),
        path: file.rel.clone(),
        line,
    }
}

/// A JSON object's entries in the order the file lists them. serde_json's own map
/// iterates in byte order, so looking each key up from it would search back from the
/// top of the file whenever the two orders differ.
struct Ordered<T = Value>(Vec<(String, T)>);

/// Reads an object member as `Ordered`. Any other value (null, an array, a string, ...)
/// is read past and counts as absent, as `Value::as_object` did.
fn ordered<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Ordered<T>>, D::Error> {
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
    struct Entries<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Entries<T> {
        type Value = Option<Ordered<T>>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(map.size_hint().unwrap_or(0));
            while let Some(entry) = map.next_entry()? {
                out.push(entry);
            }
            Ok(Some(Ordered(out)))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
        }
    }
    d.deserialize_any(Entries(std::marker::PhantomData))
}

type Parser = fn(&FileInfo, &str) -> Vec<Package>;

/// The parser for a lockfile name, or `None` when the file is not one.
fn parser(name: &str) -> Option<Parser> {
    Some(match name {
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock,
        "yarn.lock" => yarn_lock,
        "pnpm-lock.yaml" => pnpm_lock,
        "bun.lock" => bun_lock,
        "cargo.lock" => |f, t| toml_packages(f, t, "crates.io", true),
        "poetry.lock" | "uv.lock" | "pdm.lock" => |f, t| toml_packages(f, t, "PyPI", false),
        "go.mod" => go_mod,
        "gemfile.lock" => gemfile_lock,
        "composer.lock" => composer_lock,
        "pipfile.lock" => pipfile_lock,
        "pubspec.lock" => pubspec_lock,
        "package.resolved" => package_resolved,
        n if n.starts_with("requirements") && n.ends_with(".txt") => requirements,
        _ => return None,
    })
}

/// bun's text lockfile (bun 1.2 and later), the one packages are read from.
pub const BUN_TEXT_LOCKFILE: &str = "bun.lock";

/// bun's binary lockfile, written before bun 1.2. It cannot be read for
/// packages, so the scan names it instead of passing over it in silence.
pub const BUN_BINARY_LOCKFILE: &str = "bun.lockb";

/// True for the files `parse_lockfile` reads packages from.
pub fn is_lockfile(file: &FileInfo) -> bool {
    parser(&file.name).is_some()
}

pub fn parse_lockfile(file: &FileInfo, text: &str) -> Vec<Package> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    parser(&file.name).map_or_else(Vec::new, |parse| parse(file, text))
}

#[derive(Deserialize)]
struct NpmLock {
    #[serde(default, deserialize_with = "ordered")]
    packages: Option<Ordered>,
    #[serde(default, deserialize_with = "ordered")]
    dependencies: Option<Ordered<NpmEntry>>,
}

/// An entry of a version 1 lockfile's `dependencies`. Anything that is not an object
/// with a string `version` reads as `Other`.
#[derive(Deserialize)]
#[serde(untagged)]
enum NpmEntry {
    Dep(NpmDep),
    Other(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct NpmDep {
    #[serde(default)]
    version: Option<String>,
    #[serde(default, deserialize_with = "ordered")]
    dependencies: Option<Ordered<NpmEntry>>,
}

fn npm_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let Ok(json) = serde_json::from_str::<NpmLock>(text) else {
        return Vec::new();
    };
    let lines = Text::new(text);
    let mut out = Vec::new();
    let mut cursor = 0;
    if let Some(Ordered(packages)) = &json.packages {
        for (key, p) in packages {
            let Some(name) = key.rsplit_once("node_modules/").map(|(_, n)| n) else {
                continue;
            };
            if p.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(version) = p.get("version").and_then(Value::as_str) else {
                continue;
            };
            let name = p
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty())
                .unwrap_or(name);
            let at = find_from(text, &mut cursor, &format!("\"{key}\""));
            let line = lines.line_of(find_after(text, at, "\"version\""));
            out.push(pkg("npm", name, version, file, line));
        }
    } else if let Some(Ordered(deps)) = &json.dependencies {
        npm_v1(file, text, &lines, deps, &mut cursor, &mut out);
    }
    out
}

/// Version 1 nests a package under the one that needs another version of it, so
/// the entries are read depth first, in file order.
fn npm_v1(
    file: &FileInfo,
    text: &str,
    lines: &Text,
    deps: &[(String, NpmEntry)],
    cursor: &mut usize,
    out: &mut Vec<Package>,
) {
    for (name, entry) in deps {
        let NpmEntry::Dep(dep) = entry else {
            continue;
        };
        let at = find_member(text, cursor, name, |v| v.starts_with('{'));
        if let Some(version) = &dep.version {
            // An alias is `"version": "npm:real-name@1.0.0"`.
            let (name, version) = match version.strip_prefix("npm:") {
                Some(spec) => spec
                    .rsplit_once('@')
                    .filter(|(n, _)| !n.is_empty())
                    .unwrap_or((name, spec)),
                None => (name.as_str(), version.as_str()),
            };
            // A git, file or tarball dependency is not fetched from the registry.
            if !version.contains([':', '/']) {
                out.push(pkg("npm", name, version, file, lines.line_of(at)));
            }
        }
        if let Some(Ordered(nested)) = &dep.dependencies {
            npm_v1(file, text, lines, nested, cursor, out);
        }
    }
}

#[derive(Deserialize)]
struct BunLock {
    #[serde(default, deserialize_with = "ordered")]
    packages: Option<Ordered>,
}

/// bun's text lockfile (bun 1.2 and later). It is JSONC: bun writes a comma after the
/// last entry of every object and array. Each `packages` value is an array whose first
/// item is `name@version` for a registry package, or `name@workspace:...`,
/// `name@github:...`, `name@file:...` and the like for one that is not.
fn bun_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let Ok(json) = serde_json::from_str::<BunLock>(&jsonc_to_json(text)) else {
        return Vec::new();
    };
    let lines = Text::new(text);
    let mut out = Vec::new();
    let mut cursor = 0;
    for (key, entry) in json.packages.iter().flat_map(|Ordered(p)| p) {
        let Some(spec) = entry.get(0).and_then(Value::as_str) else {
            continue;
        };
        // The name can start with `@` (a scope), so split at the last one.
        let Some((name, version)) = spec.rsplit_once('@') else {
            continue;
        };
        if name.is_empty()
            || !version.starts_with(|c: char| c.is_ascii_digit())
            || version.contains([':', '/'])
        {
            continue;
        }
        // The workspaces section above lists the same names as `"name": "range"`, so
        // look for the key followed by its array.
        let needle = format!("\"{key}\": [");
        let at = if text[cursor..].contains(&needle) {
            find_from(text, &mut cursor, &needle)
        } else {
            find_from(text, &mut cursor, &format!("\"{key}\""))
        };
        out.push(pkg("npm", name, version, file, lines.line_of(at)));
    }
    out
}

/// Turns JSONC into JSON: drops `//` and `/* */` comments and the comma before a
/// closing `}` or `]`. Line breaks are kept.
fn jsonc_to_json(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut in_str = false;
    // Where the last comma sits in `out`, while only whitespace has followed it.
    let mut comma: Option<usize> = None;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if c == '\\' {
                out.extend(chars.next());
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                    }
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
            }
            ',' => {
                comma = Some(out.len());
                out.push(c);
            }
            '}' | ']' => {
                if let Some(at) = comma.take() {
                    out.replace_range(at..=at, " ");
                }
                out.push(c);
            }
            c if c.is_whitespace() => out.push(c),
            c => {
                comma = None;
                in_str = c == '"';
                out.push(c);
            }
        }
    }
    out
}

fn yarn_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for (i, line) in text.lines().enumerate() {
        if !line.starts_with(' ') && line.ends_with(':') && !line.starts_with('#') {
            let first = line
                .trim_end_matches(':')
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"');
            // A workspace, link, portal or file descriptor (e.g. `my-app@workspace:.`) is not a
            // package fetched from the registry. Its `version` is a local placeholder like
            // `0.0-0-use.local`, and sending the name to OSV can match an unrelated public
            // package. `npm_lock` already skips `link: true`; do the same here.
            let local = ["@workspace:", "@link:", "@portal:", "@file:"]
                .iter()
                .any(|sep| first.contains(sep));
            current = if local { None } else { yarn_name(first) };
        } else if let (Some(name), Some(v)) = (&current, line.trim().strip_prefix("version ")) {
            out.push(pkg("npm", name, v.trim_matches('"'), file, i + 1));
            current = None;
        } else if let (Some(name), Some(v)) = (&current, line.trim().strip_prefix("version: ")) {
            out.push(pkg("npm", name, v.trim_matches('"'), file, i + 1));
            current = None;
        }
    }
    out
}

/// The package a yarn descriptor installs. `alias@npm:real@^1` and the berry form
/// `resolve@patch:resolve@^1#...` name the real package after the protocol.
fn yarn_name(descriptor: &str) -> Option<String> {
    let at_after_first = |s: &str| {
        s.char_indices()
            .skip(1)
            .find(|&(_, c)| c == '@')
            .map(|(i, _)| i)
    };
    let at = at_after_first(descriptor)?;
    let (name, range) = (&descriptor[..at], &descriptor[at + 1..]);
    let real = range
        .strip_prefix("npm:")
        .or_else(|| range.strip_prefix("patch:"))
        .and_then(|r| at_after_first(r).map(|i| &r[..i]));
    Some(real.unwrap_or(name).to_string())
}

fn pnpm_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_packages = false;
    // pnpm 7 and before (lockfileVersion 5) key a package `/name/version_peers`.
    let mut slashed = false;
    for (i, line) in text.lines().enumerate() {
        // pnpm puts a blank line after `packages:` and between entries; it does not end the section.
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            if let Some(v) = line.strip_prefix("lockfileVersion:") {
                slashed = v
                    .trim()
                    .trim_matches(['\'', '"'])
                    .split('.')
                    .next()
                    .and_then(|major| major.parse::<u32>().ok())
                    .is_some_and(|major| major < 6);
            }
            in_packages = line.starts_with("packages:");
            continue;
        }
        if !in_packages || line.starts_with("    ") {
            continue;
        }
        let key = line.trim().trim_end_matches(':').trim_matches(['\'', '"']);
        let key = key.split('(').next().unwrap_or(key);
        let split = if slashed {
            key.strip_prefix('/')
                .and_then(|k| k.rsplit_once('/'))
                .map(|(name, version)| (name, version.split('_').next().unwrap_or(version)))
        } else {
            let key = key.trim_start_matches('/');
            key.rfind('@')
                .filter(|&a| a > 0)
                .map(|a| (&key[..a], &key[a + 1..]))
        };
        // A tarball, file or git entry has no registry version.
        if let Some((name, version)) = split
            && !name.is_empty()
            && version.starts_with(|c: char| c.is_ascii_digit())
        {
            out.push(pkg("npm", name, version, file, i + 1));
        }
    }
    out
}

#[derive(Default)]
struct TomlPackage {
    name: Option<String>,
    version: Option<String>,
    line: usize,
    registry: bool,
    local: bool,
}

/// True for a `source` value that names a registry: Cargo's `registry+URL` and
/// `sparse+URL`, or uv's `{ registry = "URL" }`.
fn registry_source(value: &str) -> bool {
    let value = value.trim();
    let value = match value.strip_prefix('{') {
        Some(inline) => inline.trim_start(),
        None => value.trim_matches('"'),
    };
    ["registry+", "sparse+", "registry ", "registry="]
        .iter()
        .any(|prefix| value.starts_with(prefix))
}

/// The text of a TOML string value, ignoring whatever follows its closing quote (a comment).
fn toml_string(value: &str) -> Option<String> {
    let value = value.trim();
    if let Some(literal) = value.strip_prefix('\'') {
        return literal.split_once('\'').map(|(text, _)| text.to_string());
    }
    let mut chars = value.strip_prefix('"')?.chars();
    let mut text = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(text),
            '\\' => text.push(chars.next()?),
            c => text.push(c),
        }
    }
    None
}

fn toml_packages(file: &FileInfo, text: &str, eco: &str, need_source: bool) -> Vec<Package> {
    #[derive(PartialEq)]
    enum Table {
        Package,
        Source,
        Other,
    }
    let mut out = Vec::new();
    let mut current: Option<TomlPackage> = None;
    let mut table = Table::Other;
    let mut finish = |p: Option<TomlPackage>| {
        if let Some(TomlPackage {
            name: Some(n),
            version: Some(v),
            line,
            registry,
            local,
        }) = p
            && (registry || !need_source)
            && !local
        {
            out.push(pkg(eco, &n, &v, file, line));
        }
    };
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.starts_with('[') {
            if l == "[[package]]" {
                finish(current.take());
                current = Some(TomlPackage::default());
                table = Table::Package;
            } else if l == "[package.source]" {
                table = Table::Source;
            } else if l.starts_with("[package.") || l.starts_with("[[package.") {
                table = Table::Other;
            } else {
                finish(current.take());
                table = Table::Other;
            }
            continue;
        }
        let Some(p) = current.as_mut() else {
            continue;
        };
        match table {
            Table::Package => {
                if let Some(v) = l.strip_prefix("name = ") {
                    p.name = Some(v.trim_matches('"').to_string());
                } else if let Some(v) = l.strip_prefix("version = ") {
                    p.version = Some(v.trim_matches('"').to_string());
                    p.line = i + 1;
                } else if let Some(v) = l.strip_prefix("source = ") {
                    p.registry = registry_source(v);
                    p.local |= !p.registry;
                } else if ["editable =", "virtual =", "path =", "git =", "url ="]
                    .iter()
                    .any(|key| l.starts_with(key))
                {
                    p.local = true;
                }
            }
            // poetry writes where a package that is not from PyPI comes from here; a
            // `legacy` source is a package index, which can be a mirror of PyPI.
            Table::Source => {
                if let Some((key, v)) = l.split_once('=')
                    && key.trim() == "type"
                {
                    p.local |= matches!(
                        toml_string(v).as_deref(),
                        Some("git" | "directory" | "file" | "url")
                    );
                }
            }
            Table::Other => {}
        }
    }
    finish(current.take());
    out
}

fn go_mod(file: &FileInfo, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut block = false;
    for (i, line) in text.lines().enumerate() {
        let l = line.split("//").next().unwrap_or("").trim();
        if l == "require (" || l == "require(" {
            block = true;
            continue;
        }
        if block && l == ")" {
            block = false;
            continue;
        }
        let spec = if block {
            l
        } else if let Some(s) = l.strip_prefix("require ") {
            s.trim()
        } else {
            continue;
        };
        let mut parts = spec.split_whitespace();
        if let (Some(name), Some(v)) = (parts.next(), parts.next()) {
            out.push(pkg("Go", name, v, file, i + 1));
        }
    }
    out
}

fn gemfile_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    // Only a `GEM` section lists gems from a gem server. `GIT` and `PATH`
    // sections list gems built from a git repository or a local folder.
    let mut in_gem = false;
    let mut in_specs = false;
    for (i, line) in text.lines().enumerate() {
        if !line.starts_with(' ') {
            in_gem = line.trim_end() == "GEM";
            in_specs = false;
            continue;
        }
        if line.trim() == "specs:" {
            in_specs = in_gem;
            continue;
        }
        if in_specs
            && line.starts_with("    ")
            && !line.starts_with("     ")
            && let Some((name, rest)) = line.trim().split_once(" (")
        {
            let v = rest.trim_end_matches(')').split('-').next().unwrap_or("");
            out.push(pkg("RubyGems", name, v, file, i + 1));
        }
    }
    out
}

fn composer_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let Ok(json) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let lines = Text::new(text);
    let mut out = Vec::new();
    let mut cursor = 0;
    for key in ["packages", "packages-dev"] {
        for p in json
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(n), Some(v)) = (
                p.get("name").and_then(Value::as_str),
                p.get("version").and_then(Value::as_str),
            ) {
                let at = find_member(text, &mut cursor, "name", |value| {
                    value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_prefix(n))
                        .is_some_and(|v| v.starts_with('"'))
                });
                out.push(pkg(
                    "Packagist",
                    n,
                    v,
                    file,
                    lines.line_of(find_after(text, at, "\"version\"")),
                ));
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct PipfileLock {
    #[serde(default, deserialize_with = "ordered")]
    default: Option<Ordered>,
    #[serde(default, deserialize_with = "ordered")]
    develop: Option<Ordered>,
}

fn pipfile_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let Ok(json) = serde_json::from_str::<PipfileLock>(text) else {
        return Vec::new();
    };
    let lines = Text::new(text);
    let mut out = Vec::new();
    for (key, section) in [("default", &json.default), ("develop", &json.develop)] {
        let Some(Ordered(map)) = section else {
            continue;
        };
        let mut cursor = text.find(&format!("\"{key}\"")).unwrap_or(0);
        for (n, p) in map {
            let at = find_from(text, &mut cursor, &format!("\"{n}\""));
            // A git, path, file or editable entry is not fetched from PyPI.
            let local = ["git", "path", "file", "editable"]
                .iter()
                .any(|k| p.get(k).is_some());
            if let (Some(v), false) = (p.get("version").and_then(Value::as_str), local) {
                out.push(pkg(
                    "PyPI",
                    n,
                    v,
                    file,
                    lines.line_of(find_after(text, at, "\"version\"")),
                ));
            }
        }
    }
    out
}

fn pubspec_lock(file: &FileInfo, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut skip = HashSet::new();
    let mut in_packages = false;
    let mut name = "";
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages || line.starts_with("     ") {
            continue;
        }
        let l = line.trim();
        if !line.starts_with("    ") {
            name = l.trim_end_matches(':').trim_matches('"');
        } else if let Some(v) = l.strip_prefix("version: ") {
            out.push(pkg("Pub", name, v.trim_matches('"'), file, i + 1));
        } else if ["source: sdk", "source: path", "source: git"].contains(&l) {
            skip.insert(name);
        }
    }
    out.retain(|p| !skip.contains(p.name.as_str()));
    out
}

/// Swift Package Manager's lockfile. Version 1 lists `object.pins` with a
/// `repositoryURL`, versions 2 and 3 list `pins` with a `location`.
fn package_resolved(file: &FileInfo, text: &str) -> Vec<Package> {
    let Ok(json) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let (pins, key) = match json.get("object") {
        Some(object) => (object.get("pins"), "repositoryURL"),
        None => (json.get("pins"), "location"),
    };
    let lines = Text::new(text);
    let mut out = Vec::new();
    let mut cursor = 0;
    for p in pins.and_then(Value::as_array).into_iter().flatten() {
        let Some(url) = p.get(key).and_then(Value::as_str) else {
            continue;
        };
        let at = find_from(text, &mut cursor, &format!("\"{key}\""));
        // A local package is not fetched, and a branch or a bare revision has no version.
        let local = matches!(
            p.get("kind").and_then(Value::as_str),
            Some("localSourceControl" | "fileSystem")
        );
        let version = p.pointer("/state/version").and_then(Value::as_str);
        if let (Some(v), false) = (version, local) {
            out.push(pkg(
                "SwiftURL",
                &swift_url(url),
                v,
                file,
                lines.line_of(find_after(text, at, "\"version\"")),
            ));
        }
    }
    out
}

/// The name OSV gives a Swift package: its URL without the scheme, the user and
/// `.git`, so `git@github.com:vapor/vapor.git` is `github.com/vapor/vapor`.
fn swift_url(url: &str) -> String {
    let url = url.trim().trim_end_matches('/').trim_end_matches(".git");
    let (scheme, rest) = match url.split_once("://") {
        Some((_, rest)) => (true, rest),
        None => (false, url),
    };
    let rest = match rest.split_once('@') {
        Some((user, host)) if !user.contains('/') => host,
        _ => rest,
    };
    if scheme {
        rest.to_string()
    } else {
        // scp-like `host:path`
        rest.replacen(':', "/", 1)
    }
}

fn requirements(file: &FileInfo, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('\\')
            .trim();
        if l.starts_with('-') {
            continue;
        }
        if let Some((name, v)) = l.split_once("==") {
            let name = name.split('[').next().unwrap_or(name).trim();
            let v = v
                .trim_start_matches('=')
                .trim()
                .split(|c: char| c == ',' || c.is_whitespace())
                .next()
                .unwrap_or("");
            // `1.*` is a range, not a version.
            if !name.is_empty()
                && !name.contains(char::is_whitespace)
                && !v.is_empty()
                && !v.contains('*')
            {
                out.push(pkg("PyPI", name, v, file, i + 1));
            }
        }
    }
    out
}

fn find_from(text: &str, cursor: &mut usize, needle: &str) -> usize {
    let Some(at) = text[*cursor..]
        .find(needle)
        .map(|i| *cursor + i)
        .or_else(|| text.find(needle))
    else {
        return 0;
    };
    *cursor = at + needle.len();
    at
}

/// Where the member `"key": value` next sits at or after `cursor` (or anywhere, when
/// there is none) for which `value` accepts the text after the colon.
fn find_member(text: &str, cursor: &mut usize, key: &str, value: impl Fn(&str) -> bool) -> usize {
    let needle = format!("\"{key}\"");
    let from = |start: usize| {
        text[start..]
            .match_indices(&needle)
            .map(|(i, _)| start + i)
            .find(|&at| {
                text[at + needle.len()..]
                    .trim_start()
                    .strip_prefix(':')
                    .is_some_and(|v| value(v.trim_start()))
            })
    };
    let Some(at) = from(*cursor)
        .or_else(|| from(0))
        .or_else(|| text.find(&needle))
    else {
        return 0;
    };
    *cursor = at + needle.len();
    at
}

fn find_after(text: &str, at: usize, needle: &str) -> usize {
    text[at..].find(needle).map(|i| at + i).unwrap_or(at)
}

pub fn findings(packages: &[Package], found: HashMap<usize, Vec<Advisory>>) -> Vec<Finding> {
    let mut found: Vec<(&Package, Vec<Advisory>)> = found
        .into_iter()
        .filter(|(_, advisories)| !advisories.is_empty())
        .filter_map(|(i, advisories)| packages.get(i).map(|p| (p, advisories)))
        .collect();
    found.sort_by(|(a, _), (b, _)| {
        (&a.path, a.line, &a.name, &a.version, &a.ecosystem).cmp(&(
            &b.path,
            b.line,
            &b.name,
            &b.version,
            &b.ecosystem,
        ))
    });
    let mut out = Vec::new();
    for (p, mut advisories) in found {
        advisories.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
        let severity = advisories
            .iter()
            .map(|a| a.severity)
            .max()
            .unwrap_or(Severity::Medium);
        let list = advisories
            .iter()
            .map(|a| {
                if a.summary.is_empty() {
                    a.id.clone()
                } else {
                    format!("{} ({})", a.id, a.summary)
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        let fixes: Vec<(&str, &str)> = advisories
            .iter()
            .filter_map(|a| a.fixed.as_deref().map(|f| (a.id.as_str(), f)))
            .collect();
        let fixed = fixes
            .iter()
            .map(|(_, f)| *f)
            .max_by(|a, b| version_cmp(&p.ecosystem, a, b));
        let apart = fixed.is_some_and(|top| {
            fixes
                .iter()
                .any(|(_, f)| version_cmp(&p.ecosystem, f, top).is_ne())
        });
        let unfixed = advisories
            .iter()
            .filter(|a| a.fixed.is_none())
            .map(|a| a.id.as_str())
            .collect::<Vec<_>>();
        out.push(Finding::new(
            "dependency.known-vulnerability",
            Family::Dependency,
            severity,
            p.path.clone(),
            p.line,
            format!("{} {} has known vulnerabilities: {list}", p.name, p.version),
            match (fixed, unfixed.as_slice()) {
                (Some(_), unfixed) if apart => {
                    let each = fixes
                        .iter()
                        .map(|(id, f)| format!("{id} in {f}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let rest = match unfixed {
                        [] => String::new(),
                        [one] => format!(" {one} has no fixed version yet."),
                        many => format!(" {} have no fixed version yet.", many.join(", ")),
                    };
                    format!(
                        "No single version is known to fix every advisory ({each}); read the advisories before choosing an upgrade.{rest}"
                    )
                }
                (Some(v), []) => format!(
                    "Upgrade {} to {v}, the version checked against the advisories; consult their affected ranges before choosing a later release.",
                    p.name
                ),
                (Some(v), [one]) => format!(
                    "Upgrade {} to {v}, the version checked against the advisories; it does not fix {one}, which has no fixed version yet. Consult the affected ranges before choosing a later release.",
                    p.name
                ),
                (Some(v), many) => format!(
                    "Upgrade {} to {v}, the version checked against the advisories; it does not fix {}, which have no fixed version yet. Consult the affected ranges before choosing a later release.",
                    p.name,
                    many.join(", ")
                ),
                (None, _) => "No fixed version is published yet; read the advisory for workarounds or replace the package.".into(),
            },
            format!("{}@{} ({})", p.name, p.version, p.ecosystem),
        ));
    }
    out
}

/// A version split for comparing: the epoch (PyPI only), the numbers of the release,
/// whether it is a pre-release (-1), a release (0) or a post-release (1, PyPI only),
/// and the words and numbers that follow the release.
struct Version {
    epoch: String,
    release: Vec<String>,
    stage: i8,
    tags: Vec<Tag>,
    pre: Vec<PreId>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PreId {
    Number(usize, String),
    Word(String),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Tag {
    Number(usize, String),
    Word(u8, String),
}

impl Version {
    fn parse(ecosystem: &str, s: &str) -> Self {
        let pypi = ecosystem == "PyPI";
        let s = s.trim().trim_start_matches(['v', 'V', '=']);
        let s = s.split('+').next().unwrap_or(s);
        let (epoch, s) = match s.split_once('!') {
            Some((e, rest)) if pypi && !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
                (e.trim_start_matches('0').to_string(), rest)
            }
            _ => (String::new(), s),
        };
        let mut end = 0;
        let mut chars = s.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            let next_is_digit = chars.peek().is_some_and(|(_, n)| n.is_ascii_digit());
            if c.is_ascii_digit() || (c == '.' && next_is_digit) {
                end = i + c.len_utf8();
            } else {
                break;
            }
        }
        let mut release: Vec<String> = s[..end]
            .split('.')
            .map(|n| n.trim_start_matches('0').to_string())
            .collect();
        while release.last().is_some_and(String::is_empty) {
            release.pop();
        }
        if matches!(ecosystem, "npm" | "crates.io") {
            let pre: Vec<PreId> = s[end..]
                .trim_start_matches('-')
                .split('.')
                .filter(|id| !id.is_empty())
                .map(|id| {
                    if id.bytes().all(|b| b.is_ascii_digit()) {
                        let n = id.trim_start_matches('0').to_string();
                        PreId::Number(n.len(), n)
                    } else {
                        PreId::Word(id.to_string())
                    }
                })
                .collect();
            return Self {
                epoch,
                release,
                stage: if pre.is_empty() { 0 } else { -1 },
                tags: Vec::new(),
                pre,
            };
        }
        let mut tags = Vec::new();
        let mut word = String::new();
        let mut number = String::new();
        let flush = |word: &mut String, number: &mut String, tags: &mut Vec<Tag>| {
            if !word.is_empty() {
                let rank = match word.as_str() {
                    "dev" => 0,
                    "a" | "alpha" => 1,
                    "b" | "beta" => 2,
                    "c" | "rc" | "pre" | "preview" => 3,
                    _ => 4,
                };
                tags.push(Tag::Word(rank, std::mem::take(word)));
            }
            if !number.is_empty() {
                let n = number.trim_start_matches('0').to_string();
                tags.push(Tag::Number(n.len(), n));
                number.clear();
            }
        };
        for c in s[end..].chars() {
            if c.is_ascii_digit() {
                if !word.is_empty() {
                    flush(&mut word, &mut number, &mut tags);
                }
                number.push(c);
            } else if c.is_ascii_alphabetic() {
                if !number.is_empty() {
                    flush(&mut word, &mut number, &mut tags);
                }
                word.push(c.to_ascii_lowercase());
            } else {
                flush(&mut word, &mut number, &mut tags);
            }
        }
        flush(&mut word, &mut number, &mut tags);
        let post = pypi
            && matches!(tags.first(), Some(Tag::Word(_, w)) if ["post", "rev", "r"].contains(&w.as_str()));
        let stage = if tags.is_empty() {
            0
        } else if post {
            1
        } else {
            -1
        };
        Self {
            epoch,
            release,
            stage,
            tags,
            pre: Vec::new(),
        }
    }
}

fn version_cmp(ecosystem: &str, a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (Version::parse(ecosystem, a), Version::parse(ecosystem, b));
    let width = a.release.len().max(b.release.len());
    let part = |v: &Version, i: usize| v.release.get(i).cloned().unwrap_or_default();
    a.epoch
        .len()
        .cmp(&b.epoch.len())
        .then_with(|| a.epoch.cmp(&b.epoch))
        .then_with(|| {
            (0..width)
                .map(|i| {
                    let (x, y) = (part(&a, i), part(&b, i));
                    x.len().cmp(&y.len()).then_with(|| x.cmp(&y))
                })
                .find(|o| o.is_ne())
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .then(a.stage.cmp(&b.stage))
        .then_with(|| a.tags.cmp(&b.tags))
        .then_with(|| a.pre.cmp(&b.pre))
}

/// How many times a request that failed in a way that may pass is sent in all.
const ATTEMPTS: u32 = 3;

/// Queries OSV answers in one `querybatch` request, at most.
const BATCH: usize = 1000;

/// Most pages of one `querybatch` answer followed before giving up.
const MAX_PAGES: usize = 100;

struct Fail {
    transient: bool,
    message: String,
}

/// What `lookup` needs from the network, so the protocol can be tested without it.
trait Transport: Sync {
    fn post(&self, path: &str, body: &Value) -> Result<Value, Fail>;
    fn get(&self, path: &str) -> Result<Value, Fail>;
    /// Waits before the next try; `retries` is how many have been made already.
    fn pause(&self, retries: u32);
}

fn retrying<T>(
    transport: &dyn Transport,
    mut call: impl FnMut() -> Result<T, Fail>,
) -> Result<T, String> {
    let mut retries = 0;
    loop {
        match call() {
            Ok(v) => return Ok(v),
            Err(f) if f.transient && retries + 1 < ATTEMPTS => {
                transport.pause(retries);
                retries += 1;
            }
            Err(f) => return Err(f.message),
        }
    }
}

pub struct OsvClient {
    pub endpoint: String,
}

impl Default for OsvClient {
    fn default() -> Self {
        Self {
            endpoint: "https://api.osv.dev/v1".into(),
        }
    }
}

struct Http<'a> {
    endpoint: &'a str,
    agent: ureq::Agent,
}

/// A rate limit, a timeout, a server error or a dropped connection may pass; any
/// other answer will not change by asking again.
fn http_fail(context: &str, e: &ureq::Error) -> Fail {
    let transient = match e {
        ureq::Error::StatusCode(code) => matches!(code, 408 | 429 | 500..),
        _ => true,
    };
    Fail {
        transient,
        message: format!("{context}: {e}"),
    }
}

impl Transport for Http<'_> {
    fn post(&self, path: &str, body: &Value) -> Result<Value, Fail> {
        let mut resp = self
            .agent
            .post(&format!("{}{path}", self.endpoint))
            .send_json(body)
            .map_err(|e| http_fail("OSV query failed", &e))?;
        resp.body_mut().read_json().map_err(|e| Fail {
            transient: true,
            message: format!("OSV answer unreadable: {e}"),
        })
    }

    fn get(&self, path: &str) -> Result<Value, Fail> {
        let mut resp = self
            .agent
            .get(&format!("{}{path}", self.endpoint))
            .call()
            .map_err(|e| http_fail("OSV advisory lookup failed", &e))?;
        resp.body_mut().read_json().map_err(|e| Fail {
            transient: true,
            message: format!("OSV answer unreadable: {e}"),
        })
    }

    fn pause(&self, retries: u32) {
        std::thread::sleep(Duration::from_millis(500 << retries));
    }
}

impl OsvClient {
    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("safe-anything/", env!("CARGO_PKG_VERSION")))
            .build()
            .into()
    }
}

impl Advisories for OsvClient {
    fn lookup(&self, packages: &[Package]) -> Result<HashMap<usize, Vec<Advisory>>, String> {
        let http = Http {
            endpoint: &self.endpoint,
            agent: Self::agent(),
        };
        lookup_with(&http, packages)
    }
}

/// The advisory ids OSV lists for each package, by index into `packages`. The answer
/// must hold one result per query: a short one would read as "no advisories".
fn query_ids(
    transport: &dyn Transport,
    packages: &[Package],
) -> Result<HashMap<usize, Vec<String>>, String> {
    let mut ids_for: HashMap<usize, Vec<String>> = HashMap::new();
    for (chunk_no, chunk) in packages.chunks(BATCH).enumerate() {
        let mut pending: Vec<(usize, Value)> = chunk
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let query = json!({"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version});
                (chunk_no * BATCH + i, query)
            })
            .collect();
        let mut pages = 0;
        while !pending.is_empty() {
            pages += 1;
            if pages > MAX_PAGES {
                return Err("OSV answer has too many pages".into());
            }
            let queries: Vec<&Value> = pending.iter().map(|(_, q)| q).collect();
            let body = json!({ "queries": queries });
            let answer = retrying(transport, || transport.post("/querybatch", &body))?;
            let results = answer["results"]
                .as_array()
                .ok_or("OSV answer unreadable: it has no results")?;
            if results.len() != pending.len() {
                return Err(format!(
                    "OSV answer unreadable: {} results for {} queries",
                    results.len(),
                    pending.len()
                ));
            }
            let mut next = Vec::new();
            for ((index, query), result) in pending.into_iter().zip(results) {
                let result = result
                    .as_object()
                    .ok_or("OSV answer unreadable: a result is not an object")?;
                let ids: Vec<String> = match result.get("vulns") {
                    None => Vec::new(),
                    Some(Value::Array(vulns)) => vulns
                        .iter()
                        .map(|v| {
                            v["id"]
                                .as_str()
                                .filter(|id| !id.is_empty())
                                .map(String::from)
                                .ok_or("OSV answer unreadable: an advisory in a result has no id")
                        })
                        .collect::<Result<_, _>>()?,
                    Some(_) => {
                        return Err("OSV answer unreadable: a result's vulns is not a list".into());
                    }
                };
                let token = match result.get("next_page_token") {
                    None => None,
                    Some(Value::String(t)) => Some(t).filter(|t| !t.is_empty()),
                    Some(_) => {
                        return Err("OSV answer unreadable: a page token is not a string".into());
                    }
                };
                if !ids.is_empty() {
                    ids_for.entry(index).or_default().extend(ids);
                }
                if let Some(token) = token {
                    let mut query = query;
                    query["page_token"] = json!(token);
                    next.push((index, query));
                }
            }
            pending = next;
        }
    }
    Ok(ids_for)
}

fn lookup_with(
    transport: &dyn Transport,
    packages: &[Package],
) -> Result<HashMap<usize, Vec<Advisory>>, String> {
    let ids_for = query_ids(transport, packages)?;
    let mut unique: Vec<&String> = ids_for
        .values()
        .flatten()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    unique.sort();
    // A package that OSV lists an advisory for must not be reported without its
    // details, which hold the severity and the fixed version: one that cannot be
    // read fails the lookup.
    let fetched: Vec<Result<Vec<(String, Value)>, String>> = std::thread::scope(|s| {
        let workers: Vec<_> = unique
            .chunks(unique.len().div_ceil(8).max(1))
            .map(|ids| {
                s.spawn(move || {
                    ids.iter()
                        .map(|id| {
                            let d = retrying(transport, || {
                                let d = transport.get(&format!("/vulns/{id}"))?;
                                if d["id"].as_str() == Some(id.as_str()) {
                                    Ok(d)
                                } else {
                                    Err(Fail {
                                        transient: true,
                                        message: format!(
                                            "OSV answer unreadable: advisory {id} came back with another id"
                                        ),
                                    })
                                }
                            })?;
                            Ok((id.to_string(), d))
                        })
                        .collect()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| {
                w.join()
                    .unwrap_or_else(|_| Err("OSV advisory lookup stopped unexpectedly".into()))
            })
            .collect()
    });
    let mut details: HashMap<String, Value> = HashMap::new();
    for part in fetched {
        details.extend(part?);
    }
    let mut out = HashMap::new();
    for (i, ids) in ids_for {
        let p = &packages[i];
        let mut list: Vec<(Advisory, Vec<&Value>)> = alias_groups(&ids, &details)
            .iter()
            .map(|group| {
                let ds: Vec<&Value> = group.iter().map(|id| &details[id]).collect();
                (merged(p, group, &ds), ds)
            })
            .collect();
        list.sort_by(|(a, _), (b, _)| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
        settle(p, &mut list);
        out.insert(i, list.into_iter().map(|(a, _)| a).collect());
    }
    Ok(out)
}

/// The queried ids that name one advisory, each group in id order. Two ids are one
/// advisory when either lists the other as an alias, or both list a third.
fn alias_groups(ids: &[String], details: &HashMap<String, Value>) -> Vec<Vec<String>> {
    let mut sorted: Vec<&str> = ids.iter().map(String::as_str).collect();
    sorted.sort();
    sorted.dedup();
    let mut links: HashMap<&str, Vec<&str>> = HashMap::new();
    for &id in &sorted {
        for alias in details[id]["aliases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            links.entry(id).or_default().push(alias);
            links.entry(alias).or_default().push(id);
        }
    }
    let queried: HashSet<&str> = sorted.iter().copied().collect();
    let mut grouped: HashSet<&str> = HashSet::new();
    let mut groups = Vec::new();
    for &start in &sorted {
        if grouped.contains(start) {
            continue;
        }
        let mut visited = HashSet::from([start]);
        let mut stack = vec![start];
        let mut group = Vec::new();
        while let Some(id) = stack.pop() {
            if queried.contains(id) {
                grouped.insert(id);
                group.push(id.to_string());
            }
            for &next in links.get(id).into_iter().flatten() {
                if visited.insert(next) {
                    stack.push(next);
                }
            }
        }
        group.sort();
        groups.push(group);
    }
    groups
}

/// One advisory for a group of aliases: the first id, the highest severity any of them
/// states and the latest fix any of them lists.
fn merged(p: &Package, group: &[String], ds: &[&Value]) -> Advisory {
    let mut all = group.iter().zip(ds).map(|(id, d)| advisory(id, d, p));
    let mut first = all.next().expect("a group holds an id");
    let rest: Vec<Advisory> = all.collect();
    if let Some(severity) = ds.iter().filter_map(|d| rated(d, p)).max() {
        first.severity = severity;
    }
    if first.summary.is_empty() {
        first.summary = rest
            .iter()
            .map(|a| a.summary.clone())
            .find(|s| !s.is_empty())
            .unwrap_or_default();
    }
    first.fixed = first
        .fixed
        .into_iter()
        .chain(rest.into_iter().filter_map(|a| a.fixed))
        .max_by(|a, b| version_cmp(&p.ecosystem, a, b));
    first
}

/// The nearest version at or above the latest fix that none of the advisories that
/// have one still lists as affected, if there is one, becomes the fix of all of them,
/// whether they named the same fix or not: a fix that an advisory reintroduces the
/// problem at is not a fix to promise.
fn settle(p: &Package, list: &mut [(Advisory, Vec<&Value>)]) {
    let cmp = |a: &str, b: &str| version_cmp(&p.ecosystem, a, b);
    let fixes: Vec<&str> = list
        .iter()
        .filter_map(|(a, _)| a.fixed.as_deref())
        .collect();
    let Some(top) = fixes.iter().copied().max_by(|a, b| cmp(a, b)) else {
        return;
    };
    let top = top.to_string();
    let safe = list
        .iter()
        .flat_map(|(_, ds)| ds.iter().flat_map(|d| matching(d, p)))
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str())
        .filter(|f| cmp(f, &top).is_ge())
        .filter(|f| {
            list.iter()
                .filter(|(a, _)| a.fixed.is_some())
                .all(|(_, ds)| !ds.iter().any(|d| affects(d, p, f)))
        })
        .min_by(|a, b| cmp(a, b))
        .map(String::from);
    if let Some(safe) = safe {
        for (a, _) in list.iter_mut().filter(|(a, _)| a.fixed.is_some()) {
            a.fixed = Some(safe.clone());
        }
    }
}

/// Whether `version` falls in a range or list of versions that `d` gives for the
/// package: the events of a range are a timeline, so a fix holds only until the next
/// introduction.
fn affects(d: &Value, p: &Package, version: &str) -> bool {
    let cmp = |a: &str, b: &str| version_cmp(&p.ecosystem, a, b);
    let up_to = |event: &str| event == "0" || cmp(event, version).is_le();
    let past = |event: &str| cmp(event, version).is_lt();
    matching(d, p).any(|a| {
        a["versions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|v| cmp(v, version).is_eq())
            || a["ranges"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["type"].as_str() != Some("GIT"))
                .any(|r| {
                    let mut events: Vec<(u8, &str)> = r["events"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|e| {
                            [("fixed", 0), ("last_affected", 1), ("introduced", 2)]
                                .into_iter()
                                .find_map(|(k, rank)| e[k].as_str().map(|v| (rank, v)))
                        })
                        .collect();
                    events.sort_by(|(ra, a), (rb, b)| match (*a == "0", *b == "0") {
                        (true, true) => ra.cmp(rb),
                        (true, false) => std::cmp::Ordering::Less,
                        (false, true) => std::cmp::Ordering::Greater,
                        (false, false) => cmp(a, b).then(ra.cmp(rb)),
                    });
                    let mut affected = false;
                    for (rank, event) in events {
                        if rank == 2 {
                            affected |= up_to(event);
                        } else if if rank == 1 { past(event) } else { up_to(event) } {
                            affected = false;
                        }
                    }
                    affected
                })
    })
}

/// The base score of a CVSS v3 vector, or `None` when it is not one.
fn cvss3_score(vector: &str) -> Option<f64> {
    let mut metrics = vector.split('/');
    metrics.next()?.strip_prefix("CVSS:3.")?;
    let metric: HashMap<&str, &str> = metrics.filter_map(|m| m.split_once(':')).collect();
    let get = |k: &str| metric.get(k).copied();
    let changed = match get("S")? {
        "C" => true,
        "U" => false,
        _ => return None,
    };
    let weight = |k: &str, table: &[(&str, f64)]| {
        table.iter().find(|(v, _)| Some(*v) == get(k)).map(|e| e.1)
    };
    let cia = [("H", 0.56), ("L", 0.22), ("N", 0.0)];
    let attack_vector = weight("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?;
    let complexity = weight("AC", &[("L", 0.77), ("H", 0.44)])?;
    let privileges = if changed {
        weight("PR", &[("N", 0.85), ("L", 0.68), ("H", 0.5)])?
    } else {
        weight("PR", &[("N", 0.85), ("L", 0.62), ("H", 0.27)])?
    };
    let interaction = weight("UI", &[("N", 0.85), ("R", 0.62)])?;
    let confidentiality = weight("C", &cia)?;
    let integrity = weight("I", &cia)?;
    let availability = weight("A", &cia)?;
    let iss = 1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * attack_vector * complexity * privileges * interaction;
    let raw = if changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    // Round up to one decimal, as the specification does.
    let scaled = (raw * 100_000.0).round() as i64;
    Some(if scaled % 10_000 == 0 {
        scaled as f64 / 100_000.0
    } else {
        ((scaled / 10_000) + 1) as f64 / 10.0
    })
}

fn severity_of_score(score: f64) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        _ => Severity::Low,
    }
}

/// PyPI names are equal when they match after lower-casing and folding runs of
/// `-`, `_` and `.` into one dash; the other ecosystems compare without case.
fn same_package(osv_name: &str, p: &Package) -> bool {
    let norm = |s: &str| {
        if p.ecosystem != "PyPI" {
            return s.to_ascii_lowercase();
        }
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            if matches!(c, '-' | '_' | '.') {
                if !out.ends_with('-') {
                    out.push('-');
                }
            } else {
                out.push(c.to_ascii_lowercase());
            }
        }
        out
    };
    norm(osv_name) == norm(&p.name)
}

/// The `affected` entries of an advisory that are for this package: the same
/// ecosystem and the same name.
fn matching<'a>(d: &'a Value, p: &'a Package) -> impl Iterator<Item = &'a Value> {
    d["affected"].as_array().into_iter().flatten().filter(|a| {
        a["package"]["ecosystem"]
            .as_str()
            .is_some_and(|e| e.eq_ignore_ascii_case(&p.ecosystem))
            && a["package"]["name"]
                .as_str()
                .is_some_and(|n| same_package(n, p))
    })
}

/// The severity the advisory states for the package, if it states one. The database's
/// own word comes first, then the CVSS vectors of the package's `affected` entries,
/// then the advisory's own.
fn rated(d: &Value, p: &Package) -> Option<Severity> {
    let top = std::iter::once(&d["severity"]);
    let score = |vectors: &mut dyn Iterator<Item = &Value>| {
        vectors
            .flat_map(|v| v.as_array().into_iter().flatten())
            .filter_map(|s| cvss3_score(s["score"].as_str()?))
            .max_by(f64::total_cmp)
            .map(severity_of_score)
    };
    d["database_specific"]["severity"]
        .as_str()
        .map(str::to_ascii_uppercase)
        .and_then(|s| match s.as_str() {
            "CRITICAL" => Some(Severity::Critical),
            "HIGH" => Some(Severity::High),
            "MODERATE" | "MEDIUM" => Some(Severity::Medium),
            "LOW" => Some(Severity::Low),
            _ => None,
        })
        .or_else(|| score(&mut matching(d, p).map(|a| &a["severity"])))
        .or_else(|| score(&mut top.into_iter()))
}

fn advisory(id: &str, d: &Value, p: &Package) -> Advisory {
    let fixed = matching(d, p)
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str())
        .filter(|f| version_cmp(&p.ecosystem, f, &p.version).is_gt())
        .min_by(|a, b| version_cmp(&p.ecosystem, a, b))
        .map(String::from);
    Advisory {
        id: id.into(),
        summary: d["summary"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(120)
            .collect(),
        severity: rated(d, p).unwrap_or(Severity::Medium),
        fixed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn npm(text: &str) -> Vec<(String, usize)> {
        parse_lockfile(&FileInfo::new("package-lock.json"), text)
            .into_iter()
            .map(|p| (p.name, p.line))
            .collect()
    }

    #[test]
    fn npm_packages_that_are_not_an_object_fall_back_to_dependencies() {
        for packages in ["null", "[]", "\"x\"", "[1, {\"b\": [2, null]}]"] {
            let text = format!(
                "{{\"packages\": {packages},
\"dependencies\": {{\"left-pad\": {{\"version\": \"1.3.0\"}}}}}}"
            );
            assert_eq!(
                npm(&text),
                [("left-pad".to_string(), 2)],
                "packages: {packages}"
            );
        }
    }

    fn bun(text: &str) -> Vec<(String, String, usize)> {
        parse_lockfile(&FileInfo::new("bun.lock"), text)
            .into_iter()
            .map(|p| (p.name, p.version, p.line))
            .collect()
    }

    #[test]
    fn bun_lock_reads_registry_packages_and_skips_the_rest() {
        let text = r#"{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "app", "dependencies": { "lodash": "^4.17.20", }, },
  },
  "packages": {
    "@types/node": ["@types/node@22.10.1", "", {}, "sha512-x"],
    "lodash": ["lodash@4.17.20", "", {}, "sha512-x"],
    "app": ["app@workspace:."],
    "debug": ["debug@github:debug-js/debug#1a2b3c4", {}, "x"],
    "local": ["local@file:../local", {}],
    "tar": ["tar@https://example.com/tar-1.0.0.tgz", {}, "x"],
    "alias": ["left-pad@1.3.0", "", {}, "sha512-x"],
    "ui/lodash": ["lodash@3.10.1", "", {}, "sha512-x"],
  }
}"#;
        assert_eq!(
            bun(text),
            [
                ("@types/node".to_string(), "22.10.1".to_string(), 7),
                ("lodash".to_string(), "4.17.20".to_string(), 8),
                ("left-pad".to_string(), "1.3.0".to_string(), 13),
                ("lodash".to_string(), "3.10.1".to_string(), 14),
            ]
        );
    }

    #[test]
    fn bun_lock_reads_comments_and_one_line_files() {
        let text = "// written by bun\n{\"packages\": { /* one */ \"ms\": [\"ms@2.1.3\", \"\", {}, \"x\"] }}";
        assert_eq!(bun(text), [("ms".to_string(), "2.1.3".to_string(), 2)]);
        // A `,}` or `//` inside a string is text, not syntax.
        let text = r#"{"packages": {"a,}": ["a@1.0.0", "http://x/,]", {}, "x"],}}"#;
        assert_eq!(bun(text), [("a".to_string(), "1.0.0".to_string(), 1)]);
    }

    #[test]
    fn bun_lock_that_is_not_an_object_of_arrays_gives_nothing() {
        for text in [
            "",
            "not json",
            "{\"packages\": []}",
            "{\"packages\": {\"a\": \"a@1.0.0\", \"b\": [], \"c\": [1], \"d\": [\"no-version\"]}}",
        ] {
            assert_eq!(bun(text), [], "{text}");
        }
    }

    #[test]
    fn npm_keys_out_of_byte_order_keep_their_lines() {
        let text = "{\"packages\": {
\"node_modules/b\": {
\"version\": \"1.0.0\"},
\"node_modules/a\": {
\"version\": \"2.0.0\"}}}";
        assert_eq!(npm(text), [("b".to_string(), 3), ("a".to_string(), 5)]);
    }

    fn swift(text: &str) -> Vec<(String, String, usize)> {
        parse_lockfile(&FileInfo::new("Package.resolved"), text)
            .into_iter()
            .map(|p| (p.name, p.version, p.line))
            .collect()
    }

    #[test]
    fn swift_urls_are_named_as_osv_names_them() {
        for url in [
            "https://github.com/vapor/vapor.git",
            "https://github.com/vapor/vapor",
            "https://github.com/vapor/vapor/",
            "http://github.com/vapor/vapor.git",
            "ssh://git@github.com/vapor/vapor.git",
            "git@github.com:vapor/vapor.git",
            "github.com/vapor/vapor",
        ] {
            assert_eq!(swift_url(url), "github.com/vapor/vapor", "{url}");
        }
    }

    #[test]
    fn package_resolved_v1_reads_object_pins() {
        let text = r#"{
  "object": {
    "pins": [
      {
        "package": "swift-nio",
        "repositoryURL": "https://github.com/apple/swift-nio.git",
        "state": {
          "branch": "main",
          "revision": "0000000000000000000000000000000000000000",
          "version": null
        }
      },
      {
        "package": "vapor",
        "repositoryURL": "https://github.com/vapor/vapor.git",
        "state": {
          "branch": null,
          "revision": "0000000000000000000000000000000000000000",
          "version": "4.0.0"
        }
      }
    ]
  },
  "version": 1
}"#;
        assert_eq!(
            swift(text),
            [(
                "github.com/vapor/vapor".to_string(),
                "4.0.0".to_string(),
                19
            )]
        );
    }

    #[test]
    fn package_resolved_v2_and_v3_read_pins_and_skip_local_and_unversioned() {
        for version in [2, 3] {
            let text = format!(
                r#"{{
  "originHash" : "x",
  "pins" : [
    {{
      "identity" : "local",
      "kind" : "localSourceControl",
      "location" : "/tmp/local",
      "state" : {{ "revision" : "0", "version" : "1.0.0" }}
    }},
    {{
      "identity" : "branch",
      "kind" : "remoteSourceControl",
      "location" : "https://github.com/a/branch.git",
      "state" : {{ "branch" : "main", "revision" : "0" }}
    }},
    {{
      "identity" : "vapor",
      "kind" : "remoteSourceControl",
      "location" : "git@github.com:vapor/vapor.git",
      "state" : {{
        "revision" : "0",
        "version" : "4.0.0"
      }}
    }}
  ],
  "version" : {version}
}}"#
            );
            assert_eq!(
                swift(&text),
                [(
                    "github.com/vapor/vapor".to_string(),
                    "4.0.0".to_string(),
                    22
                )],
                "version {version}"
            );
        }
    }

    fn lock(name: &str, text: &str) -> Vec<(String, String, usize)> {
        parse_lockfile(&FileInfo::new(name), text)
            .into_iter()
            .map(|p| (p.name, p.version, p.line))
            .collect()
    }

    fn row(name: &str, version: &str, line: usize) -> (String, String, usize) {
        (name.to_string(), version.to_string(), line)
    }

    #[test]
    fn a_leading_bom_does_not_hide_the_first_entry() {
        let b = "\u{feff}";
        assert_eq!(
            lock(
                "requirements.txt",
                &format!("{b}requests==2.0.0\nflask==1.0\n")
            ),
            [row("requests", "2.0.0", 1), row("flask", "1.0", 2)]
        );
        assert_eq!(
            lock(
                "package-lock.json",
                &format!("{b}{{\"packages\":{{\"node_modules/a\":{{\"version\":\"1.0.0\"}}}}}}")
            ),
            [row("a", "1.0.0", 1)]
        );
        assert_eq!(
            lock(
                "composer.lock",
                &format!("{b}{{\"packages\":[{{\"name\":\"a/b\",\"version\":\"1.0.0\"}}]}}")
            ),
            [row("a/b", "1.0.0", 1)]
        );
        assert_eq!(
            lock(
                "bun.lock",
                &format!("{b}{{\"packages\":{{\"a\":[\"a@1.0.0\"]}}}}")
            ),
            [row("a", "1.0.0", 1)]
        );
        assert_eq!(
            lock("go.mod", &format!("{b}require a.b/c v1.0.0\n")),
            [row("a.b/c", "1.0.0", 1)]
        );
    }

    #[test]
    fn requirements_pins_with_spaces_backslashes_and_wildcards() {
        let text = "foo == 1.0.0\nbar==2.0 \\\n   --hash=sha256:aa\nbaz===3.0\nqux==1.0\\\nwild==1.*\nfoo2 ==1.1 ; python_version < '3'\n-e git+https://h/r.git@v1#egg=foo\nurl @ https://x/y.whl#sha256=ab\n";
        assert_eq!(
            lock("requirements.txt", text),
            [
                row("foo", "1.0.0", 1),
                row("bar", "2.0", 2),
                row("baz", "3.0", 4),
                row("qux", "1.0", 5),
                row("foo2", "1.1", 7),
            ]
        );
    }

    #[test]
    fn npm_v1_reads_nested_dependencies_and_anchors_lines_on_the_entry() {
        let text = r#"{
  "lockfileVersion": 1,
  "dependencies": {
    "a": {
      "version": "1.0.0",
      "requires": {
        "b": "^1.0.0"
      },
      "dependencies": {
        "b": { "version": "0.9.0" }
      }
    },
    "b": {
      "version": "2.0.0"
    }
  }
}"#;
        assert_eq!(
            npm(text),
            [
                ("a".to_string(), 4),
                ("b".to_string(), 10),
                ("b".to_string(), 13)
            ]
        );
    }

    #[test]
    fn npm_alias_is_queried_under_the_real_name() {
        let v3 = r#"{"packages":{"":{"name":"x"},"node_modules/my-alias":{"name":"real-pkg","version":"1.0.0"}}}"#;
        assert_eq!(lock("package-lock.json", v3), [row("real-pkg", "1.0.0", 1)]);
        let v1 = r#"{"dependencies":{"my-alias":{"version":"npm:real-pkg@1.0.0"},"git-dep":{"version":"git+ssh://git@github.com/x/y.git#abc"},"loc":{"version":"file:../loc"}}}"#;
        assert_eq!(lock("package-lock.json", v1), [row("real-pkg", "1.0.0", 1)]);
    }

    #[test]
    fn pnpm_v5_keys_name_and_version_are_split_on_the_slash() {
        let text = "lockfileVersion: 5.4\n\npackages:\n\n  /lodash/4.17.20:\n    resolution: {integrity: sha512-x}\n    dev: false\n\n  /@babel/core/7.0.0_react@17.0.0:\n    resolution: {integrity: sha512-y}\n\n  github.com/u/r/0123abc:\n    resolution: {tarball: x}\n";
        assert_eq!(
            lock("pnpm-lock.yaml", text),
            [row("lodash", "4.17.20", 5), row("@babel/core", "7.0.0", 9)]
        );
    }

    #[test]
    fn pnpm_comment_at_column_zero_does_not_end_the_packages_section() {
        let text = "packages:\n  /a@1.0.0:\n    x: 1\n# comment\n  /b@2.0.0:\n    x: 1\n";
        assert_eq!(
            lock("pnpm-lock.yaml", text),
            [row("a", "1.0.0", 2), row("b", "2.0.0", 5)]
        );
    }

    #[test]
    fn pnpm_entries_that_are_not_registry_versions_are_skipped() {
        let text = "lockfileVersion: '9.0'\n\npackages:\n\n  lodash@4.17.20:\n    resolution: {integrity: x}\n\n  foo@file:foo.tgz:\n    resolution: {tarball: file:foo.tgz}\n";
        assert_eq!(lock("pnpm-lock.yaml", text), [row("lodash", "4.17.20", 5)]);
    }

    #[test]
    fn yarn_alias_and_patch_descriptors_are_named_by_the_real_package() {
        let text = "# yarn lockfile v1\n\n\"alias@npm:real@^1.0.0\":\n  version \"1.0.0\"\n\n\"resolve@patch:resolve@^1.1.7#~builtin<compat/resolve>::version=1.22.1&hash=c3c19d\":\n  version: 1.22.1\n\n\"@scope/a@npm:@scope/real@^2\":\n  version \"2.0.0\"\n\nfoo@^1:\n  resolved \"x\"\n\nbar@^2:\n  version \"2.0.0\"\n";
        assert_eq!(
            lock("yarn.lock", text),
            [
                row("real", "1.0.0", 4),
                row("resolve", "1.22.1", 7),
                row("@scope/real", "2.0.0", 10),
                row("bar", "2.0.0", 16),
            ]
        );
    }

    #[test]
    fn toml_packages_from_a_directory_git_or_path_source_are_skipped() {
        let poetry = "[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\n\n[package.dependencies]\nname = \"x\"\n\n[package.source]\ntype = \"directory\"\nurl = \"../foo\"\n\n[[package]]\nname = \"bar\"\nversion = \"2.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/x/registry\"\n\n[[package]]\nname = \"ok\"\nversion = \"3.0\"\n\n[package.dependencies]\nbar = \"*\"\n";
        assert_eq!(lock("poetry.lock", poetry), [row("ok", "3.0", 22)]);
        let pdm = "[[package]]\nname = \"loc\"\nversion = \"0.1.0\"\neditable = true\npath = \"./loc\"\n\n[[package]]\nname = \"g\"\nversion = \"0.2.0\"\ngit = \"https://github.com/x/g.git\"\n\n[[package]]\nname = \"ok\"\nversion = \"1.0\"\n";
        assert_eq!(lock("pdm.lock", pdm), [row("ok", "1.0", 14)]);
        let uv = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"g\"\nversion = \"1.0.0\"\nsource = { git = \"https://github.com/x/registry?rev=1#abc\" }\n\n[[package]]\nname = \"d\"\nversion = \"1.0.0\"\nsource = { directory = \"../d\" }\n";
        assert_eq!(lock("uv.lock", uv), [row("a", "1.0.0", 3)]);
    }

    #[test]
    fn toml_source_types_are_decoded_before_they_are_classified() {
        let source = |kind: &str| {
            format!(
                "[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\n\n[package.source]\ntype = {kind}\nurl = \"x\"\n"
            )
        };
        for kind in [
            "'git'",
            "\"git\"  # comment",
            "'directory' # c",
            "\"file\"#c",
            "\"url\"",
        ] {
            assert_eq!(lock("poetry.lock", &source(kind)), [], "{kind}");
        }
        for kind in ["\"legacy\"  # mirror", "'legacy'"] {
            assert_eq!(
                lock("poetry.lock", &source(kind)),
                [row("foo", "1.0.0", 3)],
                "{kind}"
            );
        }
    }

    #[test]
    fn cargo_git_source_with_registry_in_its_url_is_not_a_registry() {
        let cargo = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"git+https://github.com/x/registry#abc\"\n\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"c\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\n";
        assert_eq!(
            lock("Cargo.lock", cargo),
            [row("b", "1.0.0", 8), row("c", "1.0.0", 13)]
        );
        assert_eq!(
            lock("Cargo.lock", &cargo.replace('\n', "\r\n")),
            [row("b", "1.0.0", 8), row("c", "1.0.0", 13)]
        );
    }

    #[test]
    fn pubspec_path_and_git_packages_are_skipped() {
        let text = "packages:\n  async:\n    dependency: \"direct main\"\n    description:\n      name: async\n    source: hosted\n    version: \"2.8.2\"\n  mypath:\n    dependency: \"direct main\"\n    description:\n      path: \"../mypath\"\n    source: path\n    version: \"1.0.0\"\n  mygit:\n    description:\n      url: \"https://github.com/x/y\"\n    source: git\n    version: \"1.1.0\"\n  flutter:\n    source: sdk\n    version: \"0.0.0\"\n";
        assert_eq!(lock("pubspec.lock", text), [row("async", "2.8.2", 7)]);
    }

    #[test]
    fn go_mod_require_block_without_a_space_is_read() {
        let text = "module x\nrequire(\n\tj.k/l v1.0.0\n)\n";
        assert_eq!(lock("go.mod", text), [row("j.k/l", "1.0.0", 3)]);
    }

    #[test]
    fn composer_lines_follow_the_name_not_a_require_mention() {
        let text = r#"{
    "packages": [
        {
            "name": "aaa/one",
            "version": "1.0.0",
            "require": {
                "ccc/three": "^1.0"
            }
        },
        {
            "name": "bbb/two",
            "version": "2.0.0"
        },
        {
            "name": "ccc/three",
            "version": "3.0.0"
        }
    ],
    "packages-dev": [
        {
            "name": "bbb/two",
            "version": "4.0.0"
        }
    ]
}"#;
        assert_eq!(
            lock("composer.lock", text),
            [
                row("aaa/one", "1.0.0", 5),
                row("bbb/two", "2.0.0", 12),
                row("ccc/three", "3.0.0", 16),
                row("bbb/two", "4.0.0", 22),
            ]
        );
    }

    #[test]
    fn versions_order_pre_releases_below_releases_and_ignore_trailing_zeros() {
        use std::cmp::Ordering::*;
        for (a, b, want) in [
            ("2.0.0-rc.1", "2.0.0", Less),
            ("2.0.0rc1", "2.0.0", Less),
            ("1.0.0", "1.0.0.0", Equal),
            ("1.10", "1.9", Greater),
            ("99999999999999999999.1", "1.0", Greater),
            ("1.0.0-alpha", "1.0.0-alpha.1", Less),
            ("1.0.0-alpha.1", "1.0.0-beta", Less),
            ("1.0.0-beta", "1.0.0-rc.1", Less),
            ("1.0.0.post1", "1.0.0", Greater),
            ("v1.2.3+incompatible", "1.2.3", Equal),
            ("1.0.0", "1.0.1", Less),
        ] {
            assert_eq!(version_cmp("PyPI", a, b), want, "{a} vs {b}");
            assert_eq!(version_cmp("PyPI", b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn npm_and_cargo_versions_order_pre_releases_by_semver_identifiers() {
        use std::cmp::Ordering::*;
        for ecosystem in ["npm", "crates.io"] {
            for (a, b, want) in [
                ("1.1.0-beta", "1.1.0-dev", Less),
                ("1.1.0-dev", "1.1.0-rc.1", Less),
                ("1.0.0-alpha", "1.0.0-alpha.1", Less),
                ("1.0.0-alpha.2", "1.0.0-alpha.10", Less),
                ("1.0.0-alpha.1", "1.0.0-alpha.beta", Less),
                ("1.0.0-1", "1.0.0-alpha", Less),
                ("1.0.0-B", "1.0.0-a", Less),
                ("1.0.0-rc.1", "1.0.0", Less),
                ("1.0.0-rc.1+build.5", "1.0.0-rc.1", Equal),
                ("1.0.0-a.b.c", "1.0.0-a.b", Greater),
            ] {
                assert_eq!(
                    version_cmp(ecosystem, a, b),
                    want,
                    "{ecosystem}: {a} vs {b}"
                );
                assert_eq!(
                    version_cmp(ecosystem, b, a),
                    want.reverse(),
                    "{ecosystem}: {b} vs {a}"
                );
            }
        }
        assert_eq!(version_cmp("PyPI", "1.1.0b1", "1.1.0.dev1"), Greater);
        assert_eq!(version_cmp("PyPI", "1.1.0-beta", "1.1.0-dev"), Greater);
    }

    #[test]
    fn a_shared_npm_upgrade_is_not_a_pre_release_that_a_lexically_later_fix_still_affects() {
        let a = json!({"id": "A-1", "affected": [affecting("p0", "npm",
            json!([{"introduced": "0"}, {"fixed": "1.1.0-dev"}]))]});
        let b = json!({"id": "B-1", "affected": [affecting("p0", "npm",
            json!([{"introduced": "0"}, {"fixed": "1.1.0-beta"}]))]});
        let details = Box::leak(Box::new([("A-1", a), ("B-1", b)]));
        let list = upgrade(details);
        let fixes: Vec<_> = list.iter().map(|a| a.fixed.as_deref()).collect();
        assert_eq!(fixes, [Some("1.1.0-dev"), Some("1.1.0-dev")]);
    }

    fn package(name: &str, line: usize) -> Package {
        Package {
            ecosystem: "npm".into(),
            name: name.into(),
            version: "1.0.0".into(),
            path: "l.json".into(),
            line,
        }
    }

    fn known(id: &str, severity: Severity, fixed: Option<&str>) -> Advisory {
        Advisory {
            id: id.into(),
            summary: String::new(),
            severity,
            fixed: fixed.map(String::from),
        }
    }

    #[test]
    fn findings_come_out_in_the_same_order_every_time() {
        let packages: Vec<Package> = (0..8).map(|i| package(&format!("p{i}"), 1)).collect();
        let order = || {
            let found = (0..8)
                .map(|i| (i, vec![known(&format!("A{i}"), Severity::High, None)]))
                .collect();
            findings(&packages, found)
                .iter()
                .map(|f| f.message.split(' ').next().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        let first = order();
        assert_eq!(first, ["p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7"]);
        for _ in 0..20 {
            assert_eq!(order(), first);
        }
    }

    #[test]
    fn a_fix_for_one_advisory_does_not_hide_one_without_a_fix() {
        let found = HashMap::from([(
            0,
            vec![
                known("A", Severity::High, Some("1.2.0")),
                known("B", Severity::Critical, None),
            ],
        )]);
        let f = findings(&[package("foo", 1)], found);
        assert_eq!(
            f[0].fix,
            "Upgrade foo to 1.2.0, the version checked against the advisories; it does not fix B, which has no fixed version yet. Consult the affected ranges before choosing a later release."
        );
        let found = HashMap::from([(0, vec![known("A", Severity::High, Some("1.2.0"))])]);
        assert_eq!(
            findings(&[package("foo", 1)], found)[0].fix,
            "Upgrade foo to 1.2.0, the version checked against the advisories; consult their affected ranges before choosing a later release."
        );
    }

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Batch = Box<dyn Fn(&[Value], usize) -> Result<Value, Fail> + Sync>;
    type Vuln = Box<dyn Fn(&str, usize) -> Result<Value, Fail> + Sync>;

    struct Fake {
        batch: Batch,
        vuln: Vuln,
        batches: Mutex<Vec<Value>>,
        gets: Mutex<HashMap<String, usize>>,
        pauses: AtomicUsize,
    }

    impl Fake {
        fn new(
            batch: impl Fn(&[Value], usize) -> Result<Value, Fail> + Sync + 'static,
            vuln: impl Fn(&str, usize) -> Result<Value, Fail> + Sync + 'static,
        ) -> Self {
            Self {
                batch: Box::new(batch),
                vuln: Box::new(vuln),
                batches: Mutex::default(),
                gets: Mutex::default(),
                pauses: AtomicUsize::new(0),
            }
        }
    }

    impl Transport for Fake {
        fn post(&self, _: &str, body: &Value) -> Result<Value, Fail> {
            let queries = body["queries"].as_array().unwrap().clone();
            let mut seen = self.batches.lock().unwrap();
            seen.push(body.clone());
            (self.batch)(&queries, seen.len() - 1)
        }
        fn get(&self, path: &str) -> Result<Value, Fail> {
            let id = path.trim_start_matches("/vulns/");
            let mut gets = self.gets.lock().unwrap();
            let n = gets.entry(id.to_string()).or_default();
            *n += 1;
            (self.vuln)(id, *n)
        }
        fn pause(&self, _: u32) {
            self.pauses.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn down(transient: bool) -> Fail {
        Fail {
            transient,
            message: "OSV advisory lookup failed: http status: 429".into(),
        }
    }

    fn many(n: usize) -> Vec<Package> {
        (0..n).map(|i| package(&format!("p{i}"), i + 1)).collect()
    }

    /// An answer that lists GHSA-1 for the query at `hit` and nothing for the rest.
    fn hit(queries: &[Value], hit: usize) -> Result<Value, Fail> {
        let results: Vec<Value> = (0..queries.len())
            .map(|k| {
                if k == hit {
                    json!({"vulns": [{"id": "GHSA-1"}]})
                } else {
                    json!({})
                }
            })
            .collect();
        Ok(json!({ "results": results }))
    }

    fn full() -> Value {
        json!({"id": "GHSA-1", "summary": "bad", "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"name": "p0", "ecosystem": "npm"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]}]})
    }

    #[test]
    fn lookup_reads_severity_and_fix_from_the_details() {
        let t = Fake::new(|q, _| hit(q, 0), |_, _| Ok(full()));
        let found = lookup_with(&t, &many(2)).unwrap();
        let a = &found[&0][0];
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.fixed.as_deref(), Some("1.2.0"));
        assert_eq!(t.pauses.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn advisory_details_that_keep_failing_fail_the_lookup() {
        for transient in [true, false] {
            let t = Fake::new(|q, _| hit(q, 0), move |_, _| Err(down(transient)));
            let err = lookup_with(&t, &many(2)).unwrap_err();
            assert!(err.contains("429"), "{err}");
            assert_eq!(
                t.gets.lock().unwrap()["GHSA-1"],
                if transient { ATTEMPTS as usize } else { 1 }
            );
            assert_eq!(
                t.pauses.load(Ordering::SeqCst),
                if transient { ATTEMPTS as usize - 1 } else { 0 }
            );
        }
    }

    #[test]
    fn advisory_details_that_pass_on_a_retry_are_used() {
        let t = Fake::new(
            |q, _| hit(q, 0),
            |_, n| {
                if n < ATTEMPTS as usize {
                    Err(down(true))
                } else {
                    Ok(full())
                }
            },
        );
        let found = lookup_with(&t, &many(2)).unwrap();
        assert_eq!(found[&0][0].severity, Severity::Critical);
        assert_eq!(t.pauses.load(Ordering::SeqCst), ATTEMPTS as usize - 1);
    }

    #[test]
    fn advisory_details_without_an_id_are_not_trusted() {
        let t = Fake::new(|q, _| hit(q, 0), |_, _| Ok(json!({})));
        assert!(lookup_with(&t, &many(2)).is_err());
    }

    #[test]
    fn a_batch_answer_with_the_wrong_number_of_results_is_an_error() {
        let answers = [
            json!({"results": []}),
            json!({}),
            json!({"results": [{}, {}]}),
            json!({"results": [{}, {}, {}, {}]}),
            json!({"results": null}),
        ];
        for answer in answers {
            let t = Fake::new(move |_, _| Ok(answer.clone()), |_, _| Ok(full()));
            let err = lookup_with(&t, &many(3)).unwrap_err();
            assert!(err.contains("OSV answer unreadable"), "{err}");
        }
    }

    #[test]
    fn a_failed_batch_is_retried_and_then_reported() {
        let t = Fake::new(|_, _| Err(down(true)), |_, _| Ok(full()));
        assert!(lookup_with(&t, &many(2)).is_err());
        assert_eq!(t.batches.lock().unwrap().len(), ATTEMPTS as usize);
        let t = Fake::new(
            |q, n| if n == 0 { Err(down(true)) } else { hit(q, 0) },
            |_, _| Ok(full()),
        );
        assert!(lookup_with(&t, &many(2)).unwrap().contains_key(&0));
    }

    #[test]
    fn a_hit_in_a_later_batch_lands_on_its_package() {
        let t = Fake::new(
            |q, n| {
                if n == 1 {
                    hit(q, 0)
                } else {
                    hit(q, usize::MAX)
                }
            },
            |_, _| Ok(full()),
        );
        let found = lookup_with(&t, &many(BATCH + 1)).unwrap();
        assert_eq!(found.keys().collect::<Vec<_>>(), [&BATCH]);
        assert_eq!(
            t.batches.lock().unwrap()[0]["queries"]
                .as_array()
                .unwrap()
                .len(),
            BATCH
        );
    }

    #[test]
    fn pages_of_a_batch_answer_are_followed() {
        let t = Fake::new(
            |q, n| {
                Ok(match n {
                    0 => json!({"results": [
                        {"vulns": [{"id": "GHSA-1"}], "next_page_token": "t1"},
                        {}
                    ]}),
                    _ => {
                        assert_eq!(q.len(), 1);
                        assert_eq!(q[0]["package"]["name"], "p0");
                        assert_eq!(q[0]["page_token"], "t1");
                        json!({"results": [{"vulns": [{"id": "GHSA-2"}]}]})
                    }
                })
            },
            |id, _| Ok(json!({"id": id, "summary": id})),
        );
        let found = lookup_with(&t, &many(2)).unwrap();
        let ids: Vec<&str> = found[&0].iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["GHSA-1", "GHSA-2"]);
        assert_eq!(t.batches.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_page_token_that_never_ends_is_an_error() {
        let t = Fake::new(
            |q, _| {
                Ok(
                    json!({"results": q.iter().map(|_| json!({"next_page_token": "t"})).collect::<Vec<_>>()}),
                )
            },
            |_, _| Ok(full()),
        );
        assert!(lookup_with(&t, &many(1)).is_err());
    }

    #[test]
    fn only_rate_limits_timeouts_and_server_errors_are_retried() {
        for (code, transient) in [
            (429, true),
            (408, true),
            (500, true),
            (503, true),
            (400, false),
            (403, false),
            (404, false),
        ] {
            assert_eq!(
                http_fail("x", &ureq::Error::StatusCode(code)).transient,
                transient,
                "{code}"
            );
        }
        assert!(http_fail("x", &ureq::Error::Timeout(ureq::Timeout::Global)).transient);
    }

    #[test]
    fn an_alias_of_an_advisory_is_reported_once() {
        let t = Fake::new(
            |q, _| {
                Ok(
                    json!({"results": q.iter().map(|_| json!({"vulns": [{"id": "CVE-1"}, {"id": "GHSA-1"}]})).collect::<Vec<_>>()}),
                )
            },
            |id, _| Ok(json!({"id": id, "aliases": ["GHSA-1", "CVE-1"]})),
        );
        let found = lookup_with(&t, &many(1)).unwrap();
        assert_eq!(found[&0].len(), 1);
        assert_eq!(found[&0][0].id, "CVE-1");
    }

    #[test]
    fn cvss_v3_vectors_are_scored_as_the_specification_does() {
        for (vector, score) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", 5.4),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ] {
            assert_eq!(cvss3_score(vector), Some(score), "{vector}");
        }
        for vector in [
            "",
            "CVSS:4.0/AV:N",
            "CVSS:3.1/AV:N/AC:L",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ] {
            assert_eq!(cvss3_score(vector), None, "{vector}");
        }
    }

    #[test]
    fn severity_comes_from_the_database_then_from_a_cvss_vector() {
        let p = package("foo", 1);
        let with = |d: Value| advisory("X", &d, &p).severity;
        let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        assert_eq!(
            with(json!({"severity": [{"type": "CVSS_V3", "score": vector}]})),
            Severity::Critical
        );
        assert_eq!(
            with(
                json!({"database_specific": {"severity": "LOW"}, "severity": [{"type": "CVSS_V3", "score": vector}]})
            ),
            Severity::Low
        );
        assert_eq!(
            with(
                json!({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}]})
            ),
            Severity::High
        );
        assert_eq!(
            with(json!({"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}]})),
            Severity::Medium
        );
        assert_eq!(with(json!({})), Severity::Medium);
    }

    #[test]
    fn the_fixed_version_is_the_nearest_one_above_the_current_version() {
        let fix = |name: &str, current: &str, d: Value| {
            let mut p = package(name, 1);
            p.version = current.into();
            advisory("X", &d, &p).fixed
        };
        let d = json!({"affected": [{"package": {"name": "typing-extensions", "ecosystem": "PyPI"}, "ranges": [{"events": [{"fixed": "4.0.1"}]}]}]});
        let mut p = package("typing_extensions", 1);
        p.ecosystem = "PyPI".into();
        p.version = "4.0.0".into();
        assert_eq!(advisory("X", &d, &p).fixed.as_deref(), Some("4.0.1"));
        // npm names are not folded.
        let npm = json!({"affected": [{"package": {"name": "typing-extensions", "ecosystem": "npm"}, "ranges": [{"events": [{"fixed": "4.0.1"}]}]}]});
        assert_eq!(fix("typing_extensions", "4.0.0", npm.clone()), None);
        assert_eq!(
            fix("typing-extensions", "4.0.0", npm).as_deref(),
            Some("4.0.1")
        );
        let d = json!({"affected": [{"package": {"name": "foo", "ecosystem": "npm"}, "ranges": [{"events": [{"fixed": "2.0.0"}, {"fixed": "2.1.0"}]}]}]});
        assert_eq!(
            fix("foo", "2.0.0-rc.1", d.clone()).as_deref(),
            Some("2.0.0")
        );
        assert_eq!(fix("foo", "1.0.0", d).as_deref(), Some("2.0.0"));
        let d = json!({"affected": [{"package": {"name": "foo", "ecosystem": "npm"}, "ranges": [
            {"events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}, {"events": [{"introduced": "2.0.0"}]}]}]});
        assert_eq!(fix("foo", "2.1.0", d), None);
    }

    #[test]
    fn a_search_that_misses_does_not_move_the_cursor_into_a_character() {
        let text = "\u{e9}\u{e9}\u{e9}{\"b\": {}}";
        let mut cursor = 0;
        assert_eq!(find_member(text, &mut cursor, "a", |_| true), 0);
        assert_eq!(cursor, 0);
        assert_eq!(find_from(text, &mut cursor, "\"a\""), 0);
        assert_eq!(cursor, 0);
        assert_eq!(find_member(text, &mut cursor, "b", |_| true), 7);
        let text = "{\"\u{e9}\": 1, \"dependencies\": {\"\\u0061\": {\"version\": \"1.0.0\"}, \"b\": {\"version\": \"1.0.0\"}}}";
        assert_eq!(npm(text).len(), 2);
    }

    fn osv(
        ids: &'static [&'static str],
        vuln: impl Fn(&str, usize) -> Result<Value, Fail> + Sync + 'static,
    ) -> Fake {
        Fake::new(
            move |q, _| {
                let vulns: Vec<Value> = ids.iter().map(|id| json!({ "id": id })).collect();
                Ok(
                    json!({"results": q.iter().map(|_| json!({ "vulns": vulns })).collect::<Vec<_>>()}),
                )
            },
            vuln,
        )
    }

    fn affecting(name: &str, ecosystem: &str, events: Value) -> Value {
        json!({"package": {"name": name, "ecosystem": ecosystem}, "ranges": [{"type": "ECOSYSTEM", "events": events}]})
    }

    #[test]
    fn merged_aliases_keep_the_highest_severity_and_the_fix() {
        let t = osv(&["CVE-1", "GHSA-1"], |id, _| {
            Ok(if id == "CVE-1" {
                json!({"id": id, "aliases": ["GHSA-1"]})
            } else {
                json!({"id": id, "aliases": ["CVE-1"], "summary": "bad",
                    "database_specific": {"severity": "CRITICAL"},
                    "affected": [affecting("p0", "npm", json!([{"introduced": "0"}, {"fixed": "1.2.0"}]))]})
            })
        });
        let found = lookup_with(&t, &many(1)).unwrap();
        assert_eq!(found[&0].len(), 1);
        let a = &found[&0][0];
        assert_eq!(a.id, "CVE-1");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.fixed.as_deref(), Some("1.2.0"));
        assert_eq!(a.summary, "bad");
    }

    #[test]
    fn an_alias_listed_by_only_one_side_or_through_a_third_id_is_reported_once() {
        let one_way = osv(&["A-1", "B-1"], |id, _| {
            Ok(if id == "A-1" {
                json!({"id": id, "aliases": ["B-1"]})
            } else {
                json!({"id": id})
            })
        });
        let found = lookup_with(&one_way, &many(1)).unwrap();
        assert_eq!(found[&0].len(), 1);
        assert_eq!(found[&0][0].id, "A-1");
        let hub = osv(&["A-1", "B-1", "C-1"], |id, _| {
            Ok(match id {
                "A-1" => json!({"id": id, "aliases": ["X-9"]}),
                "B-1" => json!({"id": id, "aliases": ["X-9"]}),
                _ => json!({"id": id}),
            })
        });
        let found = lookup_with(&hub, &many(1)).unwrap();
        let ids: Vec<&str> = found[&0].iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["A-1", "C-1"]);
    }

    #[test]
    fn advisory_details_for_another_id_are_not_trusted() {
        let t = osv(&["GHSA-1"], |_, _| Ok(json!({"id": "GHSA-2"})));
        let err = lookup_with(&t, &many(1)).unwrap_err();
        assert!(err.contains("GHSA-1"), "{err}");
        assert_eq!(t.gets.lock().unwrap()["GHSA-1"], ATTEMPTS as usize);
    }

    #[test]
    fn a_fix_for_another_ecosystem_is_not_taken() {
        let d = json!({"affected": [
            affecting("foo", "PyPI", json!([{"fixed": "1.1.0"}])),
            affecting("foo", "npm", json!([{"fixed": "2.0.0"}]))]});
        let mut p = package("foo", 1);
        assert_eq!(advisory("X", &d, &p).fixed.as_deref(), Some("2.0.0"));
        p.ecosystem = "PyPI".into();
        assert_eq!(advisory("X", &d, &p).fixed.as_deref(), Some("1.1.0"));
        let d = json!({"affected": [{"package": {"name": "foo"}, "ranges": [{"events": [{"fixed": "2.0.0"}]}]}]});
        assert_eq!(advisory("X", &d, &package("foo", 1)).fixed, None);
    }

    #[test]
    fn severity_vectors_come_from_the_matching_package() {
        let critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let low = "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N";
        let entry = |name: &str, vector: &str| {
            json!({"package": {"name": name, "ecosystem": "npm"},
                "severity": [{"type": "CVSS_V3", "score": vector}]})
        };
        let p = package("foo", 1);
        let with =
            |affected: Vec<Value>| advisory("X", &json!({ "affected": affected }), &p).severity;
        assert_eq!(with(vec![entry("foo", critical)]), Severity::Critical);
        assert_eq!(
            with(vec![entry("bar", critical), entry("foo", low)]),
            Severity::Low
        );
        assert_eq!(with(vec![entry("bar", critical)]), Severity::Medium);
        let mut other = entry("foo", critical);
        other["package"]["ecosystem"] = json!("PyPI");
        assert_eq!(with(vec![other]), Severity::Medium);
    }

    #[test]
    fn a_cvss_scope_that_is_neither_changed_nor_unchanged_is_not_a_score() {
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H"),
            None
        );
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H"),
            None
        );
    }

    #[test]
    fn malformed_query_results_fail_the_lookup() {
        let answers = [
            json!({"results": [{"vulns": "GHSA-1"}]}),
            json!({"results": [{"vulns": {"id": "GHSA-1"}}]}),
            json!({"results": [{"vulns": null}]}),
            json!({"results": [{"vulns": [{"id": 1}]}]}),
            json!({"results": [{"vulns": [{}]}]}),
            json!({"results": [{"vulns": [{"id": ""}]}]}),
            json!({"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": 7}]}),
            json!({"results": [null]}),
            json!({"results": ["x"]}),
        ];
        for answer in answers {
            let t = Fake::new(
                {
                    let answer = answer.clone();
                    move |_, _| Ok(answer.clone())
                },
                |_, _| Ok(full()),
            );
            let err = lookup_with(&t, &many(1)).unwrap_err();
            assert!(err.contains("OSV answer unreadable"), "{answer}: {err}");
        }
    }

    #[test]
    fn empty_query_results_and_a_missing_or_empty_page_token_end_the_query() {
        let answers = [
            json!({"results": [{}]}),
            json!({"results": [{"vulns": []}]}),
            json!({"results": [{"next_page_token": ""}]}),
            json!({"results": [{"vulns": [], "next_page_token": ""}]}),
        ];
        for answer in answers {
            let t = Fake::new(move |_, _| Ok(answer.clone()), |_, _| Ok(full()));
            assert!(lookup_with(&t, &many(1)).unwrap().is_empty());
        }
    }

    #[test]
    fn pypi_epochs_come_before_release_components() {
        let mut p = package("foo", 1);
        p.ecosystem = "PyPI".into();
        p.version = "2025.1".into();
        let d = json!({"affected": [affecting("foo", "PyPI", json!([{"fixed": "1!1.0"}]))]});
        assert_eq!(advisory("X", &d, &p).fixed.as_deref(), Some("1!1.0"));
        p.version = "1!1.0".into();
        let d = json!({"affected": [affecting("foo", "PyPI", json!([{"fixed": "2025.1"}, {"fixed": "2!0.1"}]))]});
        assert_eq!(advisory("X", &d, &p).fixed.as_deref(), Some("2!0.1"));
        let found = HashMap::from([(
            0,
            vec![
                known("A", Severity::High, Some("2025.1")),
                known("B", Severity::High, Some("1!1.0")),
            ],
        )]);
        let mut p = package("foo", 1);
        p.ecosystem = "PyPI".into();
        assert_eq!(
            findings(&[p], found)[0].fix,
            "No single version is known to fix every advisory (A in 2025.1, B in 1!1.0); read the advisories before choosing an upgrade."
        );
    }

    #[test]
    fn an_npm_post_tag_is_a_pre_release() {
        let mut p = package("foo", 1);
        p.version = "1.0.0-post.1".into();
        let d = json!({"affected": [affecting("foo", "npm", json!([{"fixed": "1.0.0"}]))]});
        assert_eq!(advisory("X", &d, &p).fixed.as_deref(), Some("1.0.0"));
        p.ecosystem = "PyPI".into();
        p.version = "1.0.0.post1".into();
        let d = json!({"affected": [affecting("foo", "PyPI", json!([{"fixed": "1.0.0"}]))]});
        assert_eq!(advisory("X", &d, &p).fixed, None);
    }

    fn upgrade(details: &'static [(&'static str, Value)]) -> Vec<Advisory> {
        let t = osv(&["A-1", "B-1"], move |id, _| {
            Ok(details.iter().find(|(i, _)| *i == id).unwrap().1.clone())
        });
        lookup_with(&t, &many(1)).unwrap().remove(&0).unwrap()
    }

    #[test]
    fn a_shared_upgrade_must_not_land_in_a_range_that_comes_back() {
        let a = json!({"id": "A-1", "affected": [affecting("p0", "npm",
            json!([{"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "2.0.0"}]))]});
        let b = json!({"id": "B-1", "affected": [affecting("p0", "npm",
            json!([{"introduced": "0"}, {"fixed": "2.1.0"}]))]});
        let stuck = Box::leak(Box::new([("A-1", a.clone()), ("B-1", b.clone())]));
        let list = upgrade(stuck);
        let fixes: Vec<_> = list.iter().map(|a| a.fixed.as_deref()).collect();
        assert_eq!(fixes, [Some("1.1.0"), Some("2.1.0")]);
        let f = findings(&many(1), HashMap::from([(0, list)]));
        assert!(f[0].fix.starts_with("No single version"), "{}", f[0].fix);
        assert!(f[0].fix.contains("A-1 in 1.1.0"), "{}", f[0].fix);
        assert!(f[0].fix.contains("B-1 in 2.1.0"), "{}", f[0].fix);

        let a = json!({"id": "A-1", "affected": [affecting("p0", "npm",
            json!([{"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "2.0.0"}, {"fixed": "2.2.0"}]))]});
        let rescued = Box::leak(Box::new([("A-1", a), ("B-1", b)]));
        let list = upgrade(rescued);
        let fixes: Vec<_> = list.iter().map(|a| a.fixed.as_deref()).collect();
        assert_eq!(fixes, [Some("2.2.0"), Some("2.2.0")]);
        let f = findings(&many(1), HashMap::from([(0, list)]));
        assert!(
            f[0].fix
                .starts_with("Upgrade p0 to 2.2.0, the version checked"),
            "{}",
            f[0].fix
        );
    }

    #[test]
    fn a_shared_upgrade_that_is_safe_for_every_advisory_is_kept() {
        let a = json!({"id": "A-1", "affected": [affecting("p0", "npm",
            json!([{"introduced": "0"}, {"fixed": "1.1.0"}]))]});
        let b = json!({"id": "B-1", "affected": [affecting("p0", "npm",
            json!([{"introduced": "0"}, {"fixed": "1.3.0"}]))]});
        let list = upgrade(Box::leak(Box::new([("A-1", a), ("B-1", b)])));
        let f = findings(&many(1), HashMap::from([(0, list)]));
        assert!(
            f[0].fix
                .starts_with("Upgrade p0 to 1.3.0, the version checked"),
            "{}",
            f[0].fix
        );
    }

    #[test]
    fn poetry_legacy_sources_are_still_looked_up() {
        let text = "[[package]]\nname = \"mirrored\"\nversion = \"1.0.0\"\n\n[package.source]\ntype = \"legacy\"\nurl = \"https://mirror.example/simple\"\nreference = \"mirror\"\n\n[[package]]\nname = \"gitty\"\nversion = \"2.0.0\"\n\n[package.source]\ntype = \"git\"\nurl = \"https://github.com/x/gitty.git\"\n\n[[package]]\nname = \"flat\"\nversion = \"3.0.0\"\n\n[package.source]\ntype = \"file\"\nurl = \"flat-3.0.0.tar.gz\"\n\n[[package]]\nname = \"web\"\nversion = \"4.0.0\"\n\n[package.source]\ntype = \"url\"\nurl = \"https://example.com/web-4.0.0.tar.gz\"\n\n[[package]]\nname = \"dir\"\nversion = \"5.0.0\"\n\n[package.source]\ntype = \"directory\"\nurl = \"../dir\"\n";
        assert_eq!(lock("poetry.lock", text), [row("mirrored", "1.0.0", 3)]);
    }

    fn timeline(events: Value) -> Value {
        affecting("p0", "npm", events)
    }

    fn settled(details: Vec<(&'static str, Value)>) -> Vec<Option<String>> {
        let details: &'static [(&'static str, Value)] = Box::leak(details.into_boxed_slice());
        let t = osv(&["A-1", "B-1"], move |id, _| {
            Ok(details.iter().find(|(i, _)| *i == id).unwrap().1.clone())
        });
        lookup_with(&t, &many(1))
            .unwrap()
            .remove(&0)
            .unwrap()
            .into_iter()
            .map(|a| a.fixed)
            .collect()
    }

    fn some(v: &str) -> Option<String> {
        Some(v.to_string())
    }

    #[test]
    fn last_affected_is_inclusive_but_fixed_is_not() {
        let a = json!({"id": "A-1", "affected": [timeline(json!([
            {"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]))]});
        let b = json!({"id": "B-1", "affected": [timeline(json!([{"introduced": "0"}, {"fixed": "2.1.0"}]))]});
        let list = settled(vec![("A-1", a.clone()), ("B-1", b.clone())]);
        assert_eq!(list, [some("1.1.0"), some("2.1.0")]);
        let a = json!({"id": "A-1", "affected": [timeline(json!([
            {"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "2.0.0"}, {"fixed": "2.1.0"}]))]});
        assert_eq!(
            settled(vec![("A-1", a), ("B-1", b)]),
            [some("2.1.0"), some("2.1.0")]
        );
        let d = json!({"affected": [timeline(json!([{"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]))]});
        let mut p = package("p0", 1);
        for (version, hit) in [
            ("1.9.9", false),
            ("2.0.0", true),
            ("2.1.0", true),
            ("2.1.1", false),
        ] {
            p.version = version.into();
            assert_eq!(affects(&d, &p, version), hit, "{version}");
        }
    }

    #[test]
    fn a_fix_is_checked_against_every_range_even_when_the_advisories_agree() {
        let first = json!({"id": "A-1", "affected": [timeline(json!([{"introduced": "0"}, {"fixed": "2.0.0"}]))]});
        let back = json!({"id": "B-1", "affected": [
            timeline(json!([{"introduced": "0"}, {"fixed": "2.0.0"}])),
            timeline(json!([{"introduced": "2.0.0"}, {"fixed": "2.1.0"}]))]});
        assert_eq!(
            settled(vec![("A-1", first.clone()), ("B-1", back.clone())]),
            [some("2.1.0"), some("2.1.0")]
        );
        let alone = json!({"id": "A-1", "affected": [
            timeline(json!([{"introduced": "0"}, {"fixed": "2.0.0"}])),
            timeline(json!([{"introduced": "2.0.0"}, {"fixed": "2.1.0"}]))]});
        let t = osv(&["A-1"], move |_, _| Ok(alone.clone()));
        let list = lookup_with(&t, &many(1)).unwrap().remove(&0).unwrap();
        assert_eq!(list[0].fixed.as_deref(), Some("2.1.0"));
        let t = osv(&["A-1"], move |_, _| Ok(first.clone()));
        let list = lookup_with(&t, &many(1)).unwrap().remove(&0).unwrap();
        assert_eq!(list[0].fixed.as_deref(), Some("2.0.0"));
    }

    #[test]
    fn the_upgrade_names_the_checked_version_and_does_not_promise_later_ones() {
        let found = HashMap::from([(0, vec![known("A", Severity::High, Some("1.2.0"))])]);
        let fix = findings(&[package("foo", 1)], found)[0].fix.clone();
        assert!(fix.starts_with("Upgrade foo to 1.2.0"), "{fix}");
        assert!(!fix.contains("or later"), "{fix}");
        assert!(fix.contains("affected ranges"), "{fix}");
        let found = HashMap::from([(
            0,
            vec![
                known("A", Severity::High, Some("1.2.0")),
                known("B", Severity::Critical, None),
                known("C", Severity::Low, None),
            ],
        )]);
        let fix = findings(&[package("foo", 1)], found)[0].fix.clone();
        assert!(fix.contains("does not fix B, C"), "{fix}");
        assert!(!fix.contains("or later"), "{fix}");
        assert!(fix.contains("affected ranges"), "{fix}");
    }
}
