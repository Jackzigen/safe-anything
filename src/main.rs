use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use safe_anything::{Family, Finding, Options, Severity, report};
use serde::{Deserialize, Serialize};

const AFTER_HELP: &str = "\
Examples:
  safe-anything .
  safe-anything . --offline --fail-on never
  safe-anything . --sarif > results.sarif
  safe-anything . --write-baseline baseline.json
  safe-anything . --baseline baseline.json
  safe-anything mcp    serve scan and list_rules to AI agents over MCP

To ignore a finding, put safe-anything:ignore in a comment on that line or the line above it
(follow it with rule ids to silence only those), or list paths in .safe-anything-ignore.";

#[derive(Parser)]
#[command(
    version,
    about = "Find vulnerabilities in any app, and in the AI agent setup that builds it.",
    after_help = AFTER_HELP,
    args_conflicts_with_subcommands = true,
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Folder or file to scan
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print the report as JSON
    #[arg(long, conflicts_with = "sarif")]
    json: bool,
    /// Print the report as SARIF 2.1.0 (GitHub code scanning)
    #[arg(long)]
    sarif: bool,
    /// Also write the report as SARIF 2.1.0 to this file, from the same scan
    #[arg(long, value_name = "FILE")]
    sarif_file: Option<PathBuf>,
    /// Skip the dependency check (no network)
    #[arg(long)]
    offline: bool,
    /// Lowest severity to report: low, medium, high, critical
    #[arg(long, default_value = "low", value_parser = parse_severity)]
    severity: Severity,
    /// Exit with 1 when a finding is at least this severe: low, medium, high, critical, never.
    /// Exit 2 when the scan did not finish (dependency check failed, a file could not be read),
    /// unless never
    #[arg(long, default_value = "high")]
    fail_on: String,
    /// Also report findings in test, spec and fixture files (by default only real tokens and keys count there)
    #[arg(long)]
    include_tests: bool,
    /// List every rule and exit
    #[arg(long)]
    list_rules: bool,
    /// Hide the findings recorded in this file by --write-baseline
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Record the current findings in this file for --baseline and exit (rule, path and a hash of
    /// the line; no code or secrets)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["baseline", "json", "sarif", "sarif_file"])]
    write_baseline: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve `scan` and `list_rules` to AI agents over MCP (JSON-RPC on stdin and stdout)
    Mcp,
}

/// The file `--write-baseline` writes and `--baseline` reads.
#[derive(Serialize, Deserialize)]
struct Baseline {
    version: u32,
    findings: Vec<Known>,
}

/// What a baseline keeps of a finding. Not the line itself: a snippet can hold a secret the scan
/// does not mask, and the file is meant to be committed. `fingerprint` hashes the whole line with
/// its secrets masked; `sha256` is the older hash of the shortened snippet, still written so an
/// older release can read the file, and the only hash an entry from an older release has.
#[derive(Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Known {
    path: String,
    rule: String,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
}

fn sha256_hex(text: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

impl Known {
    /// Line numbers are left out, so moving code does not bring an old finding back. A
    /// dependency's snippet is only `name@version (ecosystem)`, so its hash also takes the message,
    /// which names the advisories: a new advisory for the same version is a new finding.
    fn of(f: &Finding) -> Self {
        let line = f.snippet.trim();
        let text = if f.family == Family::Dependency {
            format!("{line}\n{}", f.message)
        } else {
            line.to_string()
        };
        let sha256 = sha256_hex(&text);
        let fingerprint = if f.fingerprint.is_empty() {
            sha256.clone()
        } else {
            f.fingerprint.clone()
        };
        Self {
            path: f.path.clone(),
            rule: f.rule.clone(),
            sha256,
            fingerprint: Some(fingerprint),
        }
    }

    /// How the entry is looked up: by its fingerprint when it has one, else by the older hash.
    fn key(&self) -> Self {
        match &self.fingerprint {
            Some(fp) => Self {
                path: self.path.clone(),
                rule: self.rule.clone(),
                sha256: String::new(),
                fingerprint: Some(fp.clone()),
            },
            None => Self {
                path: self.path.clone(),
                rule: self.rule.clone(),
                sha256: self.sha256.clone(),
                fingerprint: None,
            },
        }
    }

    fn legacy_key(&self) -> Self {
        Self {
            path: self.path.clone(),
            rule: self.rule.clone(),
            sha256: self.sha256.clone(),
            fingerprint: None,
        }
    }
}

fn write_baseline(file: &Path, findings: &[Finding]) -> Result<(), String> {
    let mut findings: Vec<Known> = findings.iter().map(Known::of).collect();
    findings.sort();
    let json = serde_json::to_string_pretty(&Baseline {
        version: 1,
        findings,
    })
    .unwrap();
    write_atomic(file, &(json + "\n")).map_err(|e| format!("{}: {e}", file.display()))
}

/// Writes to a temporary file in the same folder and renames it over `file`, so a scan that is
/// killed half way leaves the old file or none, not a cut-off one. A target that is not a regular
/// file (`/dev/stdout`) is written directly.
fn write_atomic(file: &Path, contents: &str) -> std::io::Result<()> {
    let target = match std::fs::canonicalize(file) {
        Ok(p) if p.is_file() => p,
        Ok(_) => return std::fs::write(file, contents),
        Err(_) => file.to_path_buf(),
    };
    let dir = match target.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let written = std::fs::write(&tmp, contents)
        .and_then(|()| match std::fs::metadata(&target) {
            Ok(m) => std::fs::set_permissions(&tmp, m.permissions()),
            Err(_) => Ok(()),
        })
        .and_then(|()| std::fs::rename(&tmp, &target));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Prints to stdout; a reader that went away (`| head`) is not an error.
fn print_out(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        done => done,
    }
}

/// Reads a `--write-baseline` file into a count per finding.
fn load_baseline(file: &Path) -> Result<HashMap<Known, usize>, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let baseline: Baseline = serde_json::from_str(text)
        .ok()
        .filter(|b: &Baseline| b.version == 1)
        .ok_or_else(|| {
            format!(
                "{} is not a baseline written by --write-baseline",
                file.display()
            )
        })?;
    let mut known = HashMap::new();
    for k in baseline.findings {
        *known.entry(k.key()).or_default() += 1;
    }
    Ok(known)
}

/// Drops the findings in the baseline and returns how many. Each entry hides one finding, so a
/// second copy of a known line still counts as new.
fn apply_baseline(known: &mut HashMap<Known, usize>, findings: &mut Vec<Finding>) -> usize {
    let before = findings.len();
    findings.retain(|f| {
        let k = Known::of(f);
        for key in [k.key(), k.legacy_key()] {
            if let Some(n) = known.get_mut(&key)
                && *n > 0
            {
                *n -= 1;
                return false;
            }
        }
        true
    });
    before - findings.len()
}

fn findings(n: usize) -> String {
    if n == 1 {
        "1 finding".into()
    } else {
        format!("{n} findings")
    }
}

fn parse_severity(s: &str) -> Result<Severity, String> {
    Severity::parse(s)
        .ok_or_else(|| format!("unknown severity `{s}` (low, medium, high, critical)"))
}

/// GitHub code scanning reads SARIF paths from the repository root, so they start at the working
/// directory (where the action runs) instead of the scanned folder. This is that folder as a
/// `dir/` prefix, or nothing when it is the working directory or lies outside it.
fn sarif_prefix(root: &Path) -> String {
    let dir = match root.parent() {
        Some(parent) if root.is_file() => parent,
        _ => root,
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let Ok(cwd) = std::env::current_dir() else {
        return String::new();
    };
    let plain = std::path::absolute(dir)
        .ok()
        .filter(|p| !p.components().any(|c| c == Component::ParentDir))
        .and_then(|p| p.strip_prefix(&cwd).ok().map(Path::to_path_buf));
    // `..`, or a symlink like macOS's /tmp, needs the real paths.
    let rel = plain.or_else(|| {
        let (dir, cwd) = (dir.canonicalize().ok()?, cwd.canonicalize().ok()?);
        dir.strip_prefix(cwd).ok().map(Path::to_path_buf)
    });
    rel.map(|p| {
        p.components()
            .map(|c| format!("{}/", c.as_os_str().to_string_lossy()))
            .collect()
    })
    .unwrap_or_default()
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(Command::Mcp) = cli.command {
        return match safe_anything::mcp::serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }
    if cli.list_rules {
        let rules = safe_anything::rules();
        let mut text = String::new();
        if cli.json {
            text = serde_json::to_string_pretty(&rules).unwrap() + "\n";
        } else {
            for r in rules {
                text += &format!(
                    "{:<36} {:<9} {:<9} {}\n",
                    r.id,
                    r.severity.as_str(),
                    r.cwe,
                    r.message
                );
            }
        }
        return match print_out(&text) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }
    let fail_on = match cli.fail_on.as_str() {
        "never" => None,
        s => match Severity::parse(s) {
            Some(s) => Some(s),
            None => {
                eprintln!("error: unknown --fail-on `{s}` (low, medium, high, critical, never)");
                return ExitCode::from(2);
            }
        },
    };
    let mut baseline = match cli.baseline.as_deref().map(load_baseline).transpose() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let mut options = if cli.offline {
        Options::offline()
    } else {
        Options::online()
    };
    options.include_tests = cli.include_tests;
    let mut report = match safe_anything::scan(&cli.path, &options) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    report.findings.retain(|f| f.severity >= cli.severity);
    let incomplete = report.incomplete();
    if let Some(file) = &cli.write_baseline {
        if !incomplete.is_empty() {
            let hint = if matches!(
                report.dependency_check,
                safe_anything::DependencyCheck::Skipped
            ) {
                ""
            } else {
                " Pass --offline to leave the dependency check out."
            };
            eprintln!(
                "error: not writing {}: the scan did not finish, so the baseline would leave findings out: {}.{hint}",
                file.display(),
                incomplete.join("; ")
            );
            return ExitCode::from(2);
        }
        return match write_baseline(file, &report.findings) {
            Ok(()) => {
                let n = findings(report.findings.len());
                eprintln!("Wrote {n} to {}.", file.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }
    if let Some(known) = &mut baseline {
        let n = apply_baseline(known, &mut report.findings);
        let verb = if n == 1 { "is" } else { "are" };
        eprintln!("{} {verb} in the baseline and not shown.", findings(n));
    }
    let sarif = (cli.sarif || cli.sarif_file.is_some()).then(|| {
        let prefix = sarif_prefix(&cli.path);
        let paths: Vec<String> = report
            .findings
            .iter_mut()
            .map(|f| {
                let path = format!("{prefix}{}", f.path);
                std::mem::replace(&mut f.path, path)
            })
            .collect();
        let out = serde_json::to_string_pretty(&safe_anything::sarif::render(&report)).unwrap();
        for (f, path) in report.findings.iter_mut().zip(paths) {
            f.path = path;
        }
        out
    });
    if let Some(path) = &cli.sarif_file
        && let Some(sarif) = &sarif
        && let Err(e) = write_atomic(path, &format!("{sarif}\n"))
    {
        eprintln!("error: can't write {}: {e}", path.display());
        return ExitCode::from(2);
    }
    let text = if cli.sarif
        && let Some(sarif) = &sarif
    {
        format!("{sarif}\n")
    } else if cli.json {
        serde_json::to_string_pretty(&report).unwrap() + "\n"
    } else {
        let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        report::terminal(&report, &report::Style { color })
    };
    if let Err(e) = print_out(&text) {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }
    if !incomplete.is_empty() {
        let level = if fail_on.is_some() {
            "error"
        } else {
            "warning"
        };
        if cli.json || cli.sarif {
            eprintln!(
                "{level}: the scan did not finish: {}.",
                incomplete.join("; ")
            );
        }
        if fail_on.is_some() {
            return ExitCode::from(2);
        }
    }
    let failed = fail_on.is_some_and(|t| report.findings.iter().any(|f| f.severity >= t));
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(family: Family, line: usize, message: &str, snippet: &str) -> Finding {
        Finding {
            rule: "r".into(),
            family,
            severity: Severity::High,
            path: "p".into(),
            line,
            message: message.into(),
            fix: String::new(),
            snippet: snippet.into(),
            fingerprint: String::new(),
            cwe: String::new(),
            owasp: String::new(),
            learn_more: String::new(),
        }
    }

    #[test]
    fn write_atomic_replaces_the_file_and_leaves_no_temporary_file() {
        let dir = std::env::temp_dir().join(format!("safe-anything-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("out.json");
        write_atomic(&file, "one").unwrap();
        write_atomic(&file, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["out.json"]);
        assert!(write_atomic(&dir.join("missing/out.json"), "x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_is_a_subcommand_and_a_path_still_parses() {
        let cli = Cli::try_parse_from(["safe-anything", "mcp"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Mcp)));
        let cli = Cli::try_parse_from(["safe-anything", "./mcp", "--offline"]).unwrap();
        assert!(cli.command.is_none() && cli.path == Path::new("./mcp"));
        let cli = Cli::try_parse_from(["safe-anything"]).unwrap();
        assert!(cli.command.is_none() && cli.path == Path::new("."));
    }

    #[test]
    fn baseline_entry_ignores_the_line_but_not_a_new_advisory() {
        let code =
            |line, message, snippet| Known::of(&finding(Family::Code, line, message, snippet));
        assert!(code(1, "a", "x = 1") == code(9, "b", "  x = 1 "));
        assert!(code(1, "a", "x = 1") != code(1, "a", "x = 2"));
        assert_eq!(code(1, "a", "").sha256.len(), 64);
        let dep = |message| {
            Known::of(&finding(
                Family::Dependency,
                1,
                message,
                "lodash@4.17.20 (npm)",
            ))
        };
        assert!(
            dep("lodash 4.17.20 has known vulnerabilities: GHSA-1")
                == dep("lodash 4.17.20 has known vulnerabilities: GHSA-1")
        );
        assert!(
            dep("lodash 4.17.20 has known vulnerabilities: GHSA-1")
                != dep("lodash 4.17.20 has known vulnerabilities: GHSA-1; GHSA-2")
        );
    }
}
