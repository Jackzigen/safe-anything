use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::{WalkBuilder, WalkState};

use crate::Finding;
use crate::deps::{self, Package};
use crate::rules::{self, FileInfo};

const MAX_BYTES: u64 = 2 * 1024 * 1024;
/// Lockfiles get a larger limit: a mid-size monorepo's package-lock.json is
/// several MB, and the dependency check is only as good as the lockfile it reads.
pub(crate) const MAX_LOCK_BYTES: u64 = 64 * 1024 * 1024;
const IGNORE_FILE: &str = ".safe-anything-ignore";
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    "Pods",
    ".gradle",
];

/// Extensions of binary formats that are skipped without opening the file.
/// Real files of each kind have a zero byte in their first 8 KB, so
/// `read_text` would skip them anyway. Formats that can be plain text are
/// left out: `pdf` and `svg` often have no zero byte, and a `.so` can be a
/// linker script.
const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "icns", "bmp", "tif", "tiff", "avif", "heic",
    "psd", "woff", "woff2", "ttf", "otf", "ttc", "zip", "jar", "gz", "tgz", "bz2", "xz", "zst",
    "7z", "rar", "mp3", "mp4", "m4a", "mov", "wav", "flac", "exe", "dll", "class", "wasm", "pyc",
];

/// Minified bundles, source maps, logs, JSONL data and known binary formats,
/// decided from the name alone.
fn skipped_by_name(info: &FileInfo) -> bool {
    info.name.ends_with(".min.js")
        || info.ext_in(&["map", "jsonl", "log"])
        || info.ext_in(BINARY_EXTS)
}

/// What `read_text` found in a file it could open.
enum Contents {
    Text(Vec<u8>),
    /// The file grew past the limit after its size was checked.
    TooLarge,
    Binary,
}

fn utf16_bom(bytes: &[u8]) -> bool {
    matches!(bytes, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..])
}

/// Reads a file whose first 8 KB hold no zero byte (a file that starts with a UTF-16 byte order
/// mark is text, and is full of them). A binary file is left after those 8 KB instead of being
/// read in full. `len` is the size from the file's metadata; a file that has grown past `max`
/// since is reported as `TooLarge`.
fn read_text(path: &Path, len: u64, max: u64) -> std::io::Result<Contents> {
    const HEAD: u64 = 8192;
    let mut file = File::open(path)?;
    let mut bytes = Vec::with_capacity(usize::try_from(len.min(HEAD)).unwrap_or(0));
    (&mut file).take(HEAD).read_to_end(&mut bytes)?;
    if bytes.contains(&0) && !utf16_bom(&bytes) {
        return Ok(Contents::Binary);
    }
    // Fewer than 8 KB means the end of the file was reached already.
    if bytes.len() as u64 == HEAD {
        let rest = usize::try_from(len.min(max).saturating_sub(HEAD)).unwrap_or(0);
        bytes.reserve(rest);
        file.take(max + 1 - HEAD).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max {
            return Ok(Contents::TooLarge);
        }
    }
    Ok(Contents::Text(bytes))
}

/// The text of a file: UTF-16 with a byte order mark is decoded, a UTF-8 byte order mark is
/// dropped so it cannot hide the first line from a rule that anchors on the line start.
fn decode(bytes: &[u8]) -> Cow<'_, str> {
    let utf16 = |from: fn([u8; 2]) -> u16| {
        let (pairs, _) = bytes[2..].as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|&c| from(c)).collect();
        Cow::Owned(String::from_utf16_lossy(&units))
    };
    match bytes {
        [0xFF, 0xFE, ..] => utf16(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => utf16(u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)),
    }
}

pub struct Scanned {
    pub files: usize,
    pub findings: Vec<Finding>,
    pub packages: Vec<Package>,
    pub env_files: Vec<String>,
    /// Lockfiles left out of the dependency check because they are over `MAX_LOCK_BYTES`.
    pub lockfiles_too_large: Vec<String>,
    /// Binary lockfiles (`bun.lockb`, or any lockfile with a zero byte in its head), which cannot
    /// be read for packages.
    pub lockfiles_binary: Vec<String>,
    /// Files and folders the walk could not open or read.
    pub unreadable: Vec<String>,
    /// Why git could not list the tracked files that `.gitignore` also lists, when it could not.
    pub tracked_files_unlisted: Option<String>,
}

/// The `.safe-anything-ignore` files of the scanned tree. They only add to what `.gitignore`
/// skips: a `!` line there cannot bring back a file `.gitignore` lists.
#[derive(Default)]
struct ExtraIgnore {
    cache: Mutex<HashMap<PathBuf, Option<Arc<Gitignore>>>>,
}

impl ExtraIgnore {
    fn in_dir(&self, dir: &Path) -> Option<Arc<Gitignore>> {
        self.cache
            .lock()
            .unwrap()
            .entry(dir.to_path_buf())
            .or_insert_with(|| {
                let file = dir.join(IGNORE_FILE);
                if !file.is_file() {
                    return None;
                }
                let mut builder = GitignoreBuilder::new(dir);
                let _ = builder.add(&file);
                builder.build().ok().map(Arc::new)
            })
            .clone()
    }

    /// Whether a `.safe-anything-ignore` in one of the `depth` folders above `path` lists it.
    fn ignores(&self, path: &Path, depth: usize, is_dir: bool) -> bool {
        path.ancestors().skip(1).take(depth).any(|dir| {
            self.in_dir(dir)
                .is_some_and(|m| m.matched(path, is_dir).is_ignore())
        })
    }
}

fn skipped_dir(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy());
    let agent_copy = name.as_deref() == Some("worktrees")
        && path
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|p| p == ".claude");
    agent_copy || name.is_some_and(|n| SKIP_DIRS.contains(&n.as_ref()))
}

/// Paths the walk cannot open or read. Errors in an ignore file's patterns are not among them.
fn unreadable_paths(err: &ignore::Error, path: Option<&Path>, found: &mut Vec<PathBuf>) {
    match err {
        ignore::Error::WithPath { path, err } => unreadable_paths(err, Some(path), found),
        ignore::Error::WithDepth { err, .. } | ignore::Error::WithLineNumber { err, .. } => {
            unreadable_paths(err, path, found);
        }
        ignore::Error::Partial(errs) => {
            for err in errs {
                unreadable_paths(err, path, found);
            }
        }
        ignore::Error::Io(_) => found.push(path.unwrap_or(Path::new(".")).to_path_buf()),
        _ => {}
    }
}

/// Files git tracks that `.gitignore` also lists: the walk skips them, but they are in the
/// repository. Empty when `root` is not inside a git repository or git is not installed; an error
/// when git is there and the folder is in a repository but the listing failed.
fn tracked_but_ignored(root: &Path) -> Result<HashSet<String>, String> {
    let output = Command::new("git")
        .args(["-c", "core.fsmonitor=false", "ls-files", "-z", "-c", "-i"])
        .arg("--exclude-standard")
        .current_dir(root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output();
    let Ok(output) = output else {
        return Ok(HashSet::new());
    };
    if output.status.success() {
        return Ok(output
            .stdout
            .split(|&b| b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("not a git repository") {
        return Ok(HashSet::new());
    }
    let why = stderr.lines().next().unwrap_or("").trim();
    Err(if why.is_empty() {
        format!("git ls-files {}", output.status)
    } else {
        why.to_string()
    })
}

fn scan_file(
    out: &Mutex<Scanned>,
    path: &Path,
    rel: String,
    len: Option<u64>,
    include_tests: bool,
    root_in_tests: bool,
    root_tail: &str,
) {
    let info = FileInfo::new(&rel)
        .in_tests(root_in_tests)
        .in_root(root_tail.to_string());
    // Named here, before the binary check in `read_text` drops it.
    if info.name == deps::BUN_BINARY_LOCKFILE {
        out.lock().unwrap().lockfiles_binary.push(rel);
        return;
    }
    if skipped_by_name(&info) {
        return;
    }
    let Some(len) = len else {
        out.lock().unwrap().unreadable.push(rel);
        return;
    };
    let lockfile = deps::is_lockfile(&info);
    let max = if lockfile { MAX_LOCK_BYTES } else { MAX_BYTES };
    if len > max {
        if lockfile {
            out.lock().unwrap().lockfiles_too_large.push(rel);
        }
        return;
    }
    let bytes = match read_text(path, len, max) {
        Ok(Contents::Text(bytes)) => bytes,
        Ok(Contents::TooLarge) => {
            if lockfile {
                out.lock().unwrap().lockfiles_too_large.push(rel);
            }
            return;
        }
        Ok(Contents::Binary) => {
            if lockfile {
                out.lock().unwrap().lockfiles_binary.push(rel);
            }
            return;
        }
        Err(_) => {
            out.lock().unwrap().unreadable.push(rel);
            return;
        }
    };
    let text = decode(&bytes);
    // A lockfile over the usual limit is read for its packages only,
    // as no file that size was checked by the rules before.
    let findings = if info.ext == "lock" || bytes.len() as u64 > MAX_BYTES {
        Vec::new()
    } else {
        rules::check(&info, &text, include_tests)
    };
    let packages = deps::parse_lockfile(&info, &text);
    let mut out = out.lock().unwrap();
    out.files += 1;
    out.findings.extend(findings);
    out.packages.extend(packages);
    if rules::secrets::is_env(&info.name) && !info.is_test() {
        out.env_files.push(rel);
    }
}

pub fn scan_files(root: &Path, include_tests: bool) -> Scanned {
    let out = Mutex::new(Scanned {
        files: 0,
        findings: Vec::new(),
        packages: Vec::new(),
        env_files: Vec::new(),
        lockfiles_too_large: Vec::new(),
        lockfiles_binary: Vec::new(),
        unreadable: Vec::new(),
        tracked_files_unlisted: None,
    });
    let single_file = root.is_file();
    let base = if single_file {
        root.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        root.to_path_buf()
    };
    let root_in_tests = rules::root_in_tests(&base);
    let root_tail = rules::root_tail(&base);
    let relative = |path: &Path| {
        path.strip_prefix(&base)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    };
    let extra = Arc::new(ExtraIgnore::default());
    let listed = if single_file {
        Ok(HashSet::new())
    } else {
        tracked_but_ignored(root)
    };
    let tracked = Mutex::new(listed.clone().unwrap_or_default());
    out.lock().unwrap().tracked_files_unlisted = listed.err();
    let any_tracked = !tracked.lock().unwrap().is_empty();
    WalkBuilder::new(root)
        .hidden(false)
        .ignore(false)
        .parents(false)
        .git_exclude(false)
        .git_global(false)
        .git_ignore(true)
        .require_git(false)
        .filter_entry({
            let extra = Arc::clone(&extra);
            move |e| {
                let is_dir = e.file_type().is_some_and(|t| t.is_dir());
                !(is_dir && skipped_dir(e.path())) && !extra.ignores(e.path(), e.depth(), is_dir)
            }
        })
        .build_parallel()
        .run(|| {
            let out = &out;
            let tracked = &tracked;
            let relative = &relative;
            let root_tail = root_tail.as_str();
            Box::new(move |entry| {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(err) => {
                        let mut paths = Vec::new();
                        unreadable_paths(&err, None, &mut paths);
                        out.lock()
                            .unwrap()
                            .unreadable
                            .extend(paths.iter().map(|p| relative(p)));
                        return WalkState::Continue;
                    }
                };
                if !entry.file_type().is_some_and(|t| t.is_file()) {
                    return WalkState::Continue;
                }
                let path = entry.path();
                let rel = relative(path);
                if any_tracked {
                    tracked.lock().unwrap().remove(&rel);
                }
                let len = entry.metadata().ok().map(|m| m.len());
                scan_file(out, path, rel, len, include_tests, root_in_tests, root_tail);
                WalkState::Continue
            })
        });
    for rel in tracked.into_inner().unwrap() {
        let path = base.join(&rel);
        let hidden_dir = Path::new(&rel)
            .parent()
            .is_some_and(|p| p.ancestors().any(skipped_dir));
        if hidden_dir || extra.ignores(&path, rel.matches('/').count() + 1, false) {
            continue;
        }
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(_) => {
                out.lock().unwrap().unreadable.push(rel);
                continue;
            }
        };
        if !meta.is_file() {
            continue;
        }
        scan_file(
            &out,
            &path,
            rel,
            Some(meta.len()),
            include_tests,
            root_in_tests,
            &root_tail,
        );
    }
    let mut scanned = out.into_inner().unwrap();
    // A binary bun.lockb next to a text bun.lock has already been migrated:
    // the text lockfile was read, so naming the old one would be misleading.
    scanned.lockfiles_binary.retain(|rel| {
        let sibling = base.join(rel).with_file_name(deps::BUN_TEXT_LOCKFILE);
        !sibling.exists()
    });
    scanned.packages.sort();
    scanned.packages.dedup();
    scanned.lockfiles_too_large.sort();
    scanned.lockfiles_binary.sort();
    scanned.unreadable.sort();
    scanned.unreadable.dedup();
    scanned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_text_stops_at_the_size_limit() {
        let dir =
            std::env::temp_dir().join(format!("safe-anything-read-text-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("grown.txt");
        let max = usize::try_from(MAX_BYTES).unwrap();
        let text_len = |len: u64| match read_text(&path, len, MAX_BYTES).unwrap() {
            Contents::Text(bytes) => Some(bytes.len()),
            _ => None,
        };
        // The metadata said 100 bytes, but the file is now over the limit.
        std::fs::write(&path, "x".repeat(max + 1)).unwrap();
        assert!(matches!(
            read_text(&path, 100, MAX_BYTES).unwrap(),
            Contents::TooLarge
        ));
        std::fs::write(&path, "x".repeat(max)).unwrap();
        assert_eq!(text_len(100), Some(max));
        std::fs::write(&path, "x".repeat(10)).unwrap();
        assert_eq!(text_len(MAX_BYTES), Some(10));
        // A binary file is neither text nor too large.
        std::fs::write(&path, b"x\0y").unwrap();
        assert!(matches!(
            read_text(&path, 3, MAX_BYTES).unwrap(),
            Contents::Binary
        ));
        // A file that cannot be opened is an error, not a skip.
        assert!(read_text(&dir.join("missing"), 3, MAX_BYTES).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn utf16_with_a_byte_order_mark_is_text() {
        let dir = std::env::temp_dir().join(format!("safe-anything-utf16-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.txt");
        std::fs::write(&path, b"\xFF\xFEa\0b\0").unwrap();
        assert!(matches!(
            read_text(&path, 6, MAX_BYTES).unwrap(),
            Contents::Text(_)
        ));
        std::fs::write(&path, b"\xEF\xBB\xBFab\0").unwrap();
        assert!(matches!(
            read_text(&path, 6, MAX_BYTES).unwrap(),
            Contents::Binary
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_strips_the_byte_order_mark_and_reads_utf16() {
        assert_eq!(decode(b"\xEF\xBB\xBFKEY=1"), "KEY=1");
        assert_eq!(decode(b"KEY=1"), "KEY=1");
        assert_eq!(decode(b"\xFF\xFEK\0=\0\xE9\0"), "K=\u{e9}");
        assert_eq!(decode(b"\xFE\xFF\0K\0=\0\xE9"), "K=\u{e9}");
        // An odd trailing byte is dropped, a lone surrogate becomes U+FFFD.
        assert_eq!(decode(b"\xFF\xFEK\0\x3D"), "K");
        assert_eq!(decode(b"\xFF\xFE\x00\xD8"), "\u{fffd}");
        assert_eq!(decode(b""), "");
    }

    #[test]
    fn only_io_errors_make_the_scan_incomplete() {
        let io = || ignore::Error::Io(std::io::Error::other("denied"));
        let mut found = Vec::new();
        let err = ignore::Error::WithDepth {
            depth: 1,
            err: Box::new(ignore::Error::WithPath {
                path: PathBuf::from("a/b"),
                err: Box::new(io()),
            }),
        };
        unreadable_paths(&err, None, &mut found);
        assert_eq!(found, [PathBuf::from("a/b")]);
        let mut found = Vec::new();
        let bad_glob = ignore::Error::WithPath {
            path: PathBuf::from(".gitignore"),
            err: Box::new(ignore::Error::WithLineNumber {
                line: 1,
                err: Box::new(ignore::Error::UnrecognizedFileType("x".into())),
            }),
        };
        unreadable_paths(
            &ignore::Error::Partial(vec![bad_glob, io()]),
            None,
            &mut found,
        );
        assert_eq!(found, [PathBuf::from(".")]);
    }
}
