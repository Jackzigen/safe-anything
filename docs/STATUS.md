# Status

What works, and how it was last checked. Updated 2026-11-30.

**Verified**: run on real code someone else wrote, every finding read by hand. **Tested**: covered
by this repository's tests (a fixture per family with safe look-alikes that must not be flagged).

## Families

| Family | Status | Last real run | Result |
| --- | --- | --- | --- |
| Code | Verified | OWASP Juice Shop, DVWA, express, flask (2026-11-22) | finds the known SQL injections, command injections and `eval` in Juice Shop and DVWA; 0 findings in express; the noisiest rule is `code.xss-inner-html` |
| Secrets | Verified | Juice Shop seeded users, rust-anything, the 73 Next.js examples that ship env files, each scanned as its own project (2026-11-22) | seeded passwords found; placeholders (`xoxp-...`, `****`, `${VAR}`, `your-key-here`) ignored; in the Next.js examples the env checks flag one project, a password behind `NEXT_PUBLIC_` that ships to the browser, and nothing else |
| Agent setups | Verified | anthropics/skills, vercel-labs/agent-skills, a real `~/.claude` (2026-11-22) | no false prompt-injection hits left on skills that warn against injection; MCP-config checks tested on fixtures only |
| Mobile | Tested | none | Android manifest, network security config, WebView, iOS plist, storage on fixtures |
| Config | Verified | Juice Shop Terraform and workflows, modelcontextprotocol/servers (2026-11-22) | open ingress, `pull_request_target`, unpinned actions found; build-stage `FROM` and action inputs no longer flagged |
| Dependencies | Verified | the dependency fixture against live OSV.dev (2026-11-22) | that run covered 13 packages in six ecosystems: real advisories, nearest fixed version. The fixture has grown since to 32 packages from 15 lockfiles in eight ecosystems (npm, PyPI, Go, RubyGems, crates.io, Packagist, Pub, SwiftURL); `tests/scan.rs` reads all of them with a stub advisory source, and the added lockfiles have not been run against live OSV.dev |

## Outputs

| Output | Status | Notes |
| --- | --- | --- |
| Terminal | Tested | `tests/cli.rs` |
| `--json` | Tested | `tests/cli.rs` |
| `--sarif` | Tested | shape checked in `tests/cli.rs`; not yet uploaded to GitHub code scanning |
| `--sarif-file` | Tested | `tests/cli.rs`: same SARIF as `--sarif`, written by the run that prints the report and sets the exit code |
| MCP (`safe-anything mcp`) | Tested | initialize, tools/list, tools/call over stdio in `tests/cli.rs`; bad input and a scan that did not finish (`isError`, `incomplete`) in `tests/audit_G2.rs`; not yet run inside an agent |
| GitHub Action (`action.yml`) | Not run | needs a published release to download |

## Known limits

- Patterns, not data flow: a command built in one statement and run in another is not flagged.
- Each finding sees one line; multi-line SQL strings are matched only on the line the keyword is on.
- No Swift code rules yet (beyond mobile storage and WebView checks). Rust gets three: command injection through `sh -c`, SQL built with `format!`, and `danger_accept_invalid_certs(true)`. Kotlin gets the JVM rules (SQL injection, command injection, unsafe deserialization) and `code.sql-injection` also reports string templates in a query.
- A scan that did not finish (the dependency check failed, a lockfile was too large or binary, a file could not be read) says so and exits 2; `--fail-on never` keeps exit 0. A lockfile that exists but cannot be parsed is not detected as unfinished.
- Only `.gitignore` files inside the scanned folder are used, plus `.safe-anything-ignore`, which can only add. A `.gitignore` above the scanned folder is not read: scan from the repository root to use it.
- Masking covers secrets a rule recognises. A secret in a format no rule knows, on a line no rule flags as one, is not masked. A baseline hashes the line with such secrets masked, so a rotated secret with the same first characters on an otherwise identical line stays hidden.
- Env files: plain `*_KEY` and `*_TOKEN` names with a public prefix (`NEXT_PUBLIC_SUPABASE_ANON_KEY`) are not reported, because those keys are public by design. UTF-32 files are not read.
