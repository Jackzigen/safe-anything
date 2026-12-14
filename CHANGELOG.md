# Changelog

## Unreleased

- CLI: `--list-rules` now refuses an unknown `--fail-on` value with the same
  `unknown --fail-on` error and exit 2 a scan gets, instead of listing the rules;
  a valid value still lists them (#592 by @Jackzigen).
- Code: `code.tls-verify-off` now also reports Java's `NoopHostnameVerifier` (`.INSTANCE` or `new`)
  and `ALLOW_ALL_HOSTNAME_VERIFIER`, which accept a certificate for any host name. The import and
  `DefaultHostnameVerifier` stay quiet (#577 by @jay23606).
- Code: `code.ssrf` now also reports a request value passed to Python's `requests.patch`,
  `requests.delete`, `requests.options` and `httpx.put`, `httpx.patch`, `httpx.delete`,
  `httpx.head` and `httpx.options`, which were missed like `requests.get` (#587 by @jay23606).
- Code: `code.insecure-cookie` now also reports C#'s `HttpOnly = false`, `Secure = false` on a
  cookie (`new CookieOptions { Secure = false }`) and `CookieSecurePolicy.None` (#616 by @cykaan).
- Code: `code.tls-verify-off` now also reports aiohttp's `ssl=False` on a request or a
  `TCPConnector` (and the older `verify_ssl=False`) and urllib3's `cert_reqs="CERT_NONE"`. A
  bare `ssl=False` elsewhere, such as a database driver's, stays quiet (#615 by @cykaan).
- Code: `code.eval` now also reports `setTimeout` and `setInterval` called with a string built
  from a value (`setTimeout("show(" + id + ")", 100)`, a template with `${...}`), which the
  browser compiles and runs like `eval`. A function, or a fixed string, stays quiet (#580 by @cykaan).
- Code: `code.command-injection` now also reports PHP's backtick operator with a variable in it
  (`` $out = `ls $dir`; ``), which runs the string as a shell command like `shell_exec`. Backticks
  quoting names inside a SQL string stay quiet (#613 by @cykaan).
- Code: `code.command-injection` now also reports C#'s `Process.Start` and `new ProcessStartInfo`
  when they start a shell (`cmd.exe`, `sh`, `bash`, PowerShell) with arguments built by `+` or
  an interpolated string (`Process.Start("cmd.exe", "/c dir " + folder)`) (#612 by @cykaan).
- Code: `code.insecure-random` now also reports Go's `math/rand` helpers (`rand.Intn`,
  `rand.Int63`, `rand.Uint64`, v2's `rand.IntN`...) when the value gets a secret-like name
  (`resetToken := rand.Intn(1000000)`). `crypto/rand` stays quiet (#611 by @cykaan).
- Code: `code.insecure-random` now also reports C#'s `new Random()` and `Random.Shared` when a
  secret-like name (token, session, key, otp...) follows within 200 characters, as for Java.
  `RandomNumberGenerator` stays quiet (#610 by @cykaan).
- Code: `code.insecure-random` now also reports Ruby's `rand`, `Kernel.rand`, `Random.rand` and
  `Random.new` when the value gets a secret-like name (`reset_token = rand(36**8).to_s(36)`).
  `SecureRandom` stays quiet (#609 by @cykaan).
- Code: `code.insecure-random` now also reports PHP's `rand()`, `mt_rand()`, `uniqid()`,
  `lcg_value()` and `str_shuffle()` when the value gets a secret-like name (`$resetToken`,
  `'otp' =>`, `$config['csrf_token'] =`), in any letter case. `random_int()` and `random_bytes()`
  stay quiet (#608 by @cykaan).
- Secrets: `secret.doppler-token` now also reports a Doppler personal token right after an escaped `\n`, `\r`
  or `\t` in a quoted string, like the other provider rules (#591 by @cykaan).
- Secrets: `secret.postman-api-key` now also reports a Postman API key right after an escaped `\n`, `\r`
  or `\t` in a quoted string, like the other provider rules (#590 by @cykaan).
- Secrets: `secret.twilio-api-key` now also reports a Twilio API key right after an escaped `\n`, `\r`
  or `\t` in a quoted string, like the other provider rules (#589 by @cykaan).
- Config: `config.privileged-container` also reports a GitHub Actions `options: --privileged` on a
  job or service container (`docker run --privileged` under the hood), as a whole word (#593 by @jay23606).
- Secrets: `secret.private-key` also reports a PuTTY `.ppk` private key (a `PuTTY-User-Key-File-2:`
  or `-3:` header followed by `Private-Lines:`), encrypted or not (#602 by @jay23606).
- MCP: `initialize` answers with a protocol version the server supports (`2025-06-18`,
  `2025-03-26` or `2024-11-05`) instead of echoing back whatever the client sent; an unknown
  or missing version gets `2025-06-18` (#492 by @anhnt256).
- MCP: `scan` refuses an explicit `"severity": null` with the same `unknown severity` error a
  typo gets, instead of quietly scanning at `low`; a missing `severity` still means `low` (#491 by @anhnt256).
- Secrets: `secret.telegram-bot-token` now also reports a token right after an escaped `\n`, `\r`
  or `\t` in a quoted string, and a second token after an escape is masked too (#490 by @anhnt256).
- Secrets: `secret.databricks-token` now also reports a token right after an escaped `\n`, `\r`
  or `\t` in a quoted string, like the other provider rules (#489 by @anhnt256).
- Secrets: `secret.pypi-token` now also reports a token right after an escaped `\n`, `\r`
  or `\t` in a quoted string, like the other provider rules (#488 by @anhnt256).
- Secrets: `secret.shopify-token` now also reports a token right after an escaped `\n`, `\r`
  or `\t` in a quoted string, like the other provider rules (#487 by @anhnt256).
- Secrets: `secret.gitlab-token` now also reports a token right after an escaped `\n`, `\r`
  or `\t` in a quoted string, like the other provider rules (#486 by @anhnt256).
- CLI: `--json` now adds the same `incomplete` list as MCP `scan`, one sentence per reason, when
  the scan did not finish. A finished scan's JSON is unchanged (#493 by @seuthootDev).
- Mobile: `mobile.webview-file-access` in Java and Kotlin now needs `= true` or
  `setAllow...FromFileURLs(true)`, so a getter read, a trailing comment or a log string that names
  the setting is no longer a high finding. The bare React Native prop is still read in `js`, `jsx`,
  `ts` and `tsx` files (#498 by @seuthootDev).
- Agent: `agent.sensitive-file-access` now also reports `~/.gnupg` and the Azure CLI token caches
  `~/.azure/msal_token_cache.json` and `~/.azure/accessTokens.json` (also as `$HOME` or `${HOME}`).
  Instructions that forbid them, and project folders such as `./.gnupg-test/`, stay quiet (#508 by @luciertanner).
- Config: `config.nginx-autoindex` and `config.weak-tls-version` now also read nginx image templates
  named `*.conf.template` (such as `templates/default.conf.template`). Other `.template` files stay
  unread (#505 by @luciertanner).
- Config: `config.weak-tls-version` now also reads Apache `SSLProxyProtocol`, so
  `SSLProxyProtocol all -SSLv3` is reported. `SSLProxyProtocol -all +TLSv1.2 +TLSv1.3` and
  commented-out lines stay quiet (#504 by @luciertanner).
- Config: `config.remote-script` now also reports `eval "$(curl ...)"` and `eval "$(wget ...)"`,
  like `agent.remote-script` already did. `eval "$(ssh-agent -s)"` and commented-out lines stay quiet
  (#501 by @luciertanner).
- Mobile: `mobile.ios-ats-disabled` now also reads Expo's `app.json`, `app.config.js` and
  `app.config.ts`, and reports `NSAllowsArbitraryLoads` (and the `InWebContent` / `ForMedia` forms)
  set to `true` under `ios.infoPlist`. `false` stays quiet (#499 by @luciertanner).
- Code: `code.sql-grant-all` now also reports PostgreSQL roles made superusers with `CREATE|ALTER
  USER|ROLE ... SUPERUSER`. `NOSUPERUSER` stays quiet (#495 by @luciertanner).
- Agent: `agent.sensitive-file-access` now also reports `.ssh` under a home folder written
  out in full (`/root/.ssh`, `/home/<name>/.ssh`, `/Users/<name>/.ssh`,
  `%USERPROFILE%\.ssh`). A project path such as `tests/fixtures/.ssh/config` stays
  quiet (#509 by @anhnt256).
- Code: `code.sql-plaintext-password` now also reports PostgreSQL `ALTER USER|ROLE ... PASSWORD '...'`
  (with or without `WITH` or `ENCRYPTED`) and MySQL `SET PASSWORD FOR ... = '...'`. `PASSWORD NULL`
  stays quiet (#494 by @luciertanner).
- Code: `code.xss-reflected` now also reports a Flask view that returns request input
  directly, in an f-string or joined to a literal with `+`. A value passed through
  `escape(...)` first stays quiet (#511 by @anhnt256).
- Code: `code.weak-cipher` now also reports PyCryptodome `DES3.new(...)`, `ARC2.new(...)` and
  `Blowfish.new(...)`, and `algorithms.TripleDES(...)`, `algorithms.ARC4(...)` and
  `algorithms.Blowfish(...)` from `cryptography`. `AES.new(...)` and `algorithms.AES(...)` with
  GCM stay quiet (#513 by @anhnt256).
- Config: `config.remote-script` now also reports a download piped to `dash`, `ksh` or `node`,
  matching `agent.remote-script`. A look-alike such as `dashboard-cli` stays quiet
  (#502 by @kanalia7355).
- Code: `code.tls-verify-off` now also reports Go's `cfg.InsecureSkipVerify = true` set as a
  field after the `tls.Config` is made, not only the struct-literal form. Setting it to `false`
  and comparing with `== true` stay quiet (#512 by @anhnt256).
- Config: `config.docker-socket-mount` now also reports the k3s containerd socket
  (`/run/k3s/containerd/containerd.sock`) and the CRI-O socket (`/run/crio/crio.sock`), with or
  without `/var`, in Compose volumes and Kubernetes `hostPath` (#507 by @slvs26).
- Code: `code.jwt-none` now also reports Ruby's `JWT.decode(token, key, false)`, where the
  `false` verify argument turns signature checks off. A third argument of `true` and the
  two-argument form stay quiet (#516 by @anhnt256).
- Code: `code.eval` in Ruby now also reports `eval` without parentheses (`eval params[:expr]`)
  and the string forms of `instance_eval`, `class_eval` and `module_eval`. The block forms
  (`instance_eval { ... }`, `class_eval do`) stay quiet (#518 by @anhnt256).
- Config: `config.docker-add-url` now also reports the JSON form, such as
  `ADD ["https://example.com/tool.tar.gz", "/opt/"]`, including a URL after a local
  source. A JSON-form local file, a URL in the destination slot, and a
  `--checksum=` JSON form stay quiet (#503 by @kanalia7355).
- CLI: an empty `NO_COLOR=` no longer turns terminal colors off; only a present, non-empty
  `NO_COLOR` does, as no-color.org specifies (#497 by @kanalia7355).
- Config: `config.tf-public-bucket` now also reports `acl = "authenticated-read"`, which gives
  read access to any AWS account. `acl = "private"` and commented-out lines stay quiet
  (#506 by @kanalia7355).
- Code: `code.weak-hash` now also scans Rust files, reporting `md5::compute(...)` and the
  RustCrypto `Md5` / `Sha1` types (`Md5::new()`, `Md5::digest(...)`, `Sha1::new()`,
  `Sha1::digest(...)`). `Sha256::digest(...)` stays quiet (#514 by @kanalia7355).
- Code: `code.unsafe-deserialization` in PHP now also reports a request superglobal wrapped in
  decoder calls inside `unserialize(...)`, such as `unserialize(base64_decode($_COOKIE[...]))`
  and nested `gzuncompress(base64_decode(...))`. `json_decode(...)` stays quiet (#519 by @anhnt256).
- Code: `code.xss-inner-html` now also reports `insertAdjacentHTML(position, html)` when the
  HTML argument is a variable or interpolated template, like the same value assigned to
  `innerHTML`. A plain static string and a `DOMPurify.sanitize(...)` value stay quiet, as does
  `insertAdjacentText(...)` (#510 by @anhnt256).
- Mobile: `mobile.android-debuggable` now also reads `build.gradle` and `build.gradle.kts`,
  reporting `debuggable true`, `debuggable = true` and `isDebuggable = true` inside a `release`
  build type, which ships a debuggable APK. The same line in a `debug` build type stays quiet, and
  the manifest check is unchanged (#500 by @omarelshamy25x).
- Code: `code.path-traversal` in Python now also reports a request value inside an
  `os.path.join(...)` passed to `open(...)`, `send_file(...)` or
  `send_from_directory(...)`; `os.path.basename(...)` and fixed joins stay quiet (#522 by @anhnt256).
- Code: `code.command-injection` in Ruby now also reports `IO.popen(...)` and the
  `Open3` helpers (`capture2`, `capture2e`, `capture3`, `popen2`, `popen3`, `pipeline`)
  with an interpolated command string; argument-list forms stay quiet (#521 by @anhnt256).
- Code: `code.command-injection` in Python now also reports `asyncio.create_subprocess_shell(...)`
  with a dynamic command, like `os.system(...)`; `create_subprocess_exec(...)` and fixed strings
  stay quiet (#520 by @anhnt256).
- Skill: step 5 now says to silence a false positive with `safe-anything:ignore` plus the
  rule id of that finding, so other findings on the same line still show (#496 by @anhnt256).
- Code: `code.insecure-cookie` now also reports Go `http.Cookie` literals with
  `Secure: false` or `HttpOnly: false`, and `.Secure = false` / `.HttpOnly = false`
  assignments. `Secure: true, HttpOnly: true` stays quiet (#515 by @anhnt256).
- Code: `code.debug-enabled` now also reports `FastAPI(debug=True)` and `Starlette(debug=True)`
  constructor calls (`debug=False` and calls without `debug` stay quiet) (#517 by @Jackzigen).
- MCP: `scan` refuses an explicit `null` for `offline` or `include_tests` instead of reading it as
  `false`, so `offline: null` no longer turns the dependency lookup on. A server started with
  `mcp --offline` still scans offline whatever the flag says (#392 by @Manoj7ar).
- Config: `config.docker-root-user` now also reports `USER root` / `USER 0` lines with a trailing
  `#` comment (e.g. `USER root # for apt`) (#465 by @x7).
- Config: `config.gha-unpinned-action` now also checks composite actions (`action.yml` /
  `action.yaml`) via `workflow_or_action`. `actions/*` tag refs and local `./path` actions stay
  quiet (#419 by @x7).
- Config: `config.docker-socket-mount` now also reports Compose flow-list short volumes such as
  `volumes: ["/var/run/docker.sock:/var/run/docker.sock"]`, quoted or not. Other paths and
  commented-out lines stay quiet (#431 by @x7).
- Code: `code.insecure-cookie` in Java now also reports Spring `ResponseCookie` builder calls
  `.httpOnly(false)` and `.secure(false)` alongside `setHttpOnly(false)` and `setSecure(false)`
  (#468 by @x7).
- Code: `code.debug-enabled` now also reports type-annotated `DEBUG: bool = True` in Django
  `settings.py` files (`DEBUG: bool = False` stays quiet) (#467 by @x7).
- SQL: `code.sql-plaintext-password` now also reports double-quoted `IDENTIFIED BY "..."` passwords
  in MySQL/MariaDB migrations (#466 by @x7).
- Code: `code.eval` now also reports Node.js `global.eval(...)` alongside `window.eval(...)` and
  `globalThis.eval(...)` (#464 by @x7).
- Code: `code.jwt-none` now matches `"none"` in `algorithms` lists case-insensitively (e.g.
  `["HS256", "NONE"]`), while other algorithms stay quiet (#463 by @x7).
- Secrets: `secret.google-api-key` and `secret.google-oauth-secret` now also report keys right
  after an escaped newline, tab or carriage return in a quoted string, like `"key:\nAIza..."`,
  keeping the `\n` out of the masked value (#462 by @x7).
- Secrets: added `secret.azure-storage-key` (critical) to report Azure Storage account keys
  (`AccountKey=` followed by 88 base64 characters ending in `==`) in connection strings, masking
  the key in snippets. The public Azurite emulator key, `UseDevelopmentStorage=true`, and
  shorter values stay quiet (#415 by @x7).
- Mobile: `mobile.webview-file-access` now also scans `js`, `jsx`, `ts` and `tsx` files for React
  Native WebView props (`allowFileAccessFromFileURLs={true}`, `allowUniversalAccessFromFileURLs={true}`,
  and the bare JSX prop). `={false}` and plain variable assignments stay quiet (#436 by @x7).
- Agent: `agent.bypass-permissions` now also reports Codex CLI's `--sandbox danger-full-access`,
  `-s danger-full-access`, and `sandbox_mode=danger-full-access` (with or without quotes).
  `--sandbox workspace-write` stays quiet (#443 by @x7).
- Code: `code.tls-verify-off` now also reports .NET's `ServerCertificateCustomValidationCallback`
  set to a callback that returns `true`, and any use of
  `HttpClientHandler.DangerousAcceptAnyServerCertificateValidator`. A callback that checks the
  `SslPolicyErrors` stays quiet (#409 by @emreocell).
- Code: `code.path-traversal` now also reports a request value inside a `path.join(...)` or
  `path.resolve(...)` that is the first argument of `sendFile`, `readFile` and the others, like
  `res.sendFile(path.join(__dirname, req.query.name))`. The `root:` option, a join of fixed parts and
  a value passed through `path.basename()` stay quiet (#412 by @emreocell).
- Code: `code.unsafe-deserialization` now also reports Python's `dill.load(s)`, `cloudpickle.load(s)`,
  `jsonpickle.decode` and `pickle.Unpickler(...)`, which run code from the data like `pickle.load`.
  `dill.dumps`, `jsonpickle.encode` and `json.loads` stay quiet (#433 by @emreocell).
- Code: `code.weak-hash` now reads the algorithm name in `createHash(...)` and
  `MessageDigest.getInstance(...)` in any case, and takes `sha-1` too, like `createHash("MD5")`,
  `createHash("sha-1")` and `MessageDigest.getInstance("md5")`. `createHash("sha256")` and
  `MessageDigest.getInstance("SHA-256")` stay quiet (#411 by @emreocell).
- Code: `code.weak-cipher` now also reports Java's `Cipher.getInstance("AES")`, which is
  `AES/ECB/PKCS5Padding` by default, and Python `cryptography`'s `modes.ECB()`.
  `Cipher.getInstance("AES/GCM/NoPadding")` and `modes.GCM(iv)` stay quiet (#410 by @emreocell).
- Config: `config.weak-tls-version` now reports an Apache `SSLProtocol all` that names no version,
  written plain, as `+all` or quoted, since it turns TLS 1.0 and 1.1 on. `-all +TLSv1.2 +TLSv1.3`,
  `all -SSLv3 -TLSv1 -TLSv1.1` and a commented-out line stay quiet (#444 by @hemanthexe).
- Code: `code.path-traversal` now also reads Ruby: `send_file`, `File.read`, `File.open`, `File.delete`,
  `File.readlines`, `File.binread` and `IO.read` given `params[...]`, alone or interpolated into the
  path. `File.basename(params[...])` under a fixed directory and fixed paths stay quiet (#485 by @cykaan).
- Code: `code.path-traversal` now also reads Go: `os.Open`, `os.ReadFile`, `os.Remove` and the other
  `os` file functions, `ioutil.ReadFile` and `http.ServeFile` given request input, alone, through
  `filepath.Join` / `path.Join`, or after a fixed prefix. `filepath.Base(...)` and fixed paths stay
  quiet (#484 by @cykaan).
- Code: `code.path-traversal` now also reads PHP: `readfile`, `fopen`, `file`, `unlink`,
  `file_put_contents`, `fpassthru`, `show_source` and `highlight_file` given request input, alone or
  after a fixed directory, and `file_get_contents` after a fixed directory. `basename(...)` and fixed
  paths stay quiet (#483 by @cykaan).
- Code: `code.xss-reflected` now also reads Python: Django's `HttpResponse` and Flask's `make_response`
  or `Response` with request input joined to a literal with `+` or put in an f-string. A value passed
  through `escape(...)` stays quiet (#482 by @cykaan).
- Code: `code.xss-reflected` now also reads Go: request input (`r.URL.Query().Get`, `r.FormValue`,
  `r.PostFormValue`) written to the response with `fmt.Fprintf(w, ...)`, `io.WriteString(w, ...)` or
  `w.Write([]byte(...))`. `html.EscapeString(...)` and a write to `os.Stderr` stay quiet (#481 by @cykaan).
- Code: `code.xss-reflected` now also reads PHP request input joined into an `echo` or `print` with
  `.` (`echo 'Hello, ' . $_GET['name']`) or interpolated into the double-quoted string it prints
  (`echo "Results for $_GET[q]"`). A value passed through `htmlspecialchars` and a concatenation that
  is not printed stay quiet (#480 by @cykaan).
- Code: `code.jwt-none` now also reads jjwt in Java and Kotlin: `parseClaimsJwt`, `parsePlaintextJwt`,
  `parseUnsecuredClaims` and `parseUnsecuredContent`, which accept a token with no signature.
  `parseClaimsJws` and `parseSignedClaims` stay quiet (#479 by @cykaan).
- Code: `code.jwt-none` now also reads Go's golang-jwt: `jwt.UnsafeAllowNoneSignatureType` and
  `jwt.SigningMethodNone`. A key function that returns the real key stays quiet (#478 by @cykaan).
- Code: `code.debug-enabled` now also reads PHP: `ini_set('display_errors', ...)` set to `1`, `'On'`,
  `true`, `'stdout'` or `'stderr'`. `'0'`, a value read from the environment and `log_errors` stay
  quiet (#477 by @cykaan).
- Code: `code.weak-cipher` now also reads PHP: `openssl_encrypt` and `openssl_decrypt` with a DES, RC2
  or RC4 method or any `-ecb` method, like `'des-ede3-cbc'` or `'aes-128-ecb'`. AES-GCM, AES-CBC and a
  method held in a variable stay quiet. The function name is read in any case, the cipher may be a
  named `cipher_algo:` argument, and a first argument with commas inside a call or a string is read
  whole (#476 by @cykaan).
- Code: `code.weak-cipher` now also reads C#: `DES.Create()`, `TripleDES.Create()`, `RC2.Create()`,
  their `CryptoServiceProvider` classes, and `CipherMode.ECB`. `Aes.Create()` with `CipherMode.CBC`
  and `AesGcm` stay quiet (#475 by @cykaan).
- Code: `code.weak-cipher` now also reads Go: `des.NewCipher`, `des.NewTripleDESCipher` and
  `rc4.NewCipher`. `aes.NewCipher` stays quiet (#474 by @cykaan).
- Code: `code.xss-raw-html` now also reports ERB's `<%== @value %>`, which prints the value without
  escaping just like `raw(@value)`, also as `<%== (@value) %>`. `<%= @value %>` and the same tag
  written inside an ERB comment (`<%# ... %>`) stay quiet (#473 by @cykaan).
- Code: `code.open-redirect` now also reads Rails: `redirect_to params[...]` (also
  `params.fetch(...)` and `params.require(...)`). `allow_other_host: false` (also on a later line of
  the call, but not in a comment or a string), a route helper like
  `post_path(params[:id])` and a fixed path stay quiet (#472 by @cykaan).
- Code: `code.open-redirect` now also reads Java and Kotlin: `response.sendRedirect(request.getParameter(...))`
  and a Spring view name `"redirect:" + request.getParameter(...)`, also through fields or getters
  (`this.request`, `ctx.getRequest()`). A fixed path, `request.getContextPath() + "/home"` and the
  same text inside a Java string or comment stay quiet (#471 by @cykaan).
- Code: `code.open-redirect` now also reads Go: `http.Redirect(w, r, url, code)` with the url from
  `r.URL.Query().Get(...)`, `r.FormValue(...)` or `r.PostFormValue(...)`, and Gin's and Echo's
  `c.Redirect(code, c.Query(...))`. The writer and request may be struct fields (`h.writer`,
  `h.req`). A fixed path and `r.URL.Path` stay quiet (#470 by @cykaan).
- Code: `code.open-redirect` now also reads PHP: a `header('Location: ' . $_GET[...])` call, with
  `$_GET`, `$_POST`, `$_REQUEST` or `$_COOKIE` joined right after `Location:` or interpolated into it.
  A fixed path and a value after a fixed host stay quiet (#469 by @cykaan).
- SQL: `code.sql-plaintext-password` now also reports `IDENTIFIED WITH <plugin> BY '...'`, with the plugin
  name quoted or not, like `caching_sha2_password` or `mysql_native_password`. `IDENTIFIED WITH auth_socket`
  and `AS '...'` LDAP names stay quiet (#445 by @jay23606).
- Secrets: `secret.discord-webhook` now also reports webhook URLs from the PTB and Canary clients
  (`ptb.discord.com`, `canary.discord.com`) and the versioned API path (`/api/v10/webhooks/`). The
  id and token are masked the same way, and a short look-alike stays quiet (#414 by @MentalOfCrow).
- Secrets: `secret.gitlab-token` now also reports GitLab runner authentication tokens (`glrt-`), the
  token a runner registered with the GitLab 16 flow keeps in its `config.toml`. A short value like
  `glrt-short` stays quiet (#413 by @MentalOfCrow).
- Secrets: `secret.slack-token` now reports a token right after an escaped newline, tab or carriage
  return in a quoted string, like `"alerts:\nxoxb-..."` in JSON. The `\n` stays out of the reported
  value, and `xoxb-short` stays quiet (#442 by @hemanthexe).
- Config: `config.docker-secret-env` now also reports `ENV` and `ARG` names with `PASSWD`, or with
  `PASS` or `PWD` as the last part, like `DB_PASS`, `MYSQL_ROOT_PASSWD` and `ADMIN_PWD`.
  `PASSENGER_APP_ENV` and a reference like `ENV DB_PASS=$DB_PASS` stay quiet (#430 by @hemanthexe).
- Agent: `agent.sensitive-file-access` now also reports `~/.vault-token`,
  `~/.terraform.d/credentials.tfrc.json`, `~/.pgpass` and `~/.cargo/credentials.toml` (and the older
  `~/.cargo/credentials` name), in the `~`, `$HOME` and `${HOME}` forms. Project-folder paths and
  `~/.cargo/config.toml` stay quiet (#435 by @ununto).
- Secrets: `secret.stripe-live-key` now reports a key right after an escaped newline, tab or
  carriage return in a quoted string, like `"billing:\nsk_live_..."` in JSON. The `\n` stays out of the
  reported value (#432 by @hemanthexe).
- Agent: `agent.bypass-permissions` now also reports GitHub Copilot CLI's `--allow-all-tools` and
  Amp's `--dangerously-allow-all`. A narrow `--allow-tool 'shell(npm test)'` stays quiet (#434 by
  @JuanMCanchala).
- Config: `config.tf-open-ingress` now also reports a Google `google_compute_firewall` whose
  `source_ranges` list holds `0.0.0.0/0` or `::/0`, like SSH open to the internet (#420 by
  @jay23606).
- Config: `config.docker-unpinned-image` now reads a registry host with a port as part of the
  image name, so `FROM localhost:5000/app` and `FROM registry.example.com:5000/team/base:latest` are
  reported. A tag or digest after the port, like `host:5000/app:1.4`, still counts as pinned (#416 by
  @hemanthexe).
- Config: `config.nginx-autoindex` now also reports `autoindex on;` that follows a `{` or a `;`
  on the same line, as in `location /files { autoindex on; }`. A commented-out
  `# location / { autoindex on; }`, `fancy_autoindex on;`, `autoindex off;` and a `{` or `;`
  inside a quoted value stay quiet (#418 by @xclynhyc-oss).
- Config: `config.docker-add-url` now reports `ADD` with flags before the URL, like
  `ADD --chown=app:app https://...`. `ADD --checksum=... https://...` stays quiet, and the fix
  text names it as an option (#417 by @JuanMCanchala).
- Action: new `include-tests` input (default `false`) passes `--include-tests`, so a workflow can
  ask for findings in test, spec and fixture files (#422 by @flaviomartil).
- Dependencies: an OSV advisory's `GIT` ranges are no longer read for the fixed version. A
  commit hash such as `2a1b3c4d...` could be named as the version to upgrade to, or win over a
  real release like `2.0.0` (#385 by @qinghuanandejiangshi).
- Engine: a folder line in `.safe-anything-ignore`, like `generated/`, now also skips files deeper
  in that folder when the scan reads git's file list, not only the folder itself (#385 by
  @qinghuanandejiangshi).
- Dependencies: a text `bun.lock` now hides only the binary `bun.lockb` beside it. Another binary
  lockfile in the same folder, like a `package-lock.json` with NUL bytes, is still named as not
  checked (#385 by @qinghuanandejiangshi).
- Config: `config.tf-open-ingress` now skips standalone `aws_security_group_rule` resources with
  `type = "egress"`, whether `type` appears before or after the CIDR. Ingress and untyped rules
  still report (#369).

- Config: new rule `config.docker-socket-mount` (high, CWE-250) reports a Compose volume whose host
  side is the Docker, containerd or Podman socket (`/var/run/docker.sock`, `/run/docker.sock`,
  `/run/containerd/containerd.sock`, `/run/podman/podman.sock`; short and long form, `:ro` included)
  and a Kubernetes `hostPath` whose `path` is one of them. Other bind mounts, the container-side
  `mountPath` and commented-out lines stay quiet (#373).
- Config: `config.k8s-host-access` now also reports Docker Compose's `network_mode: host`,
  `pid: host` and `ipc: host`, which share the host's network, process and IPC namespaces like
  Kubernetes' `hostNetwork`, `hostPID` and `hostIPC`. Other values (`bridge`,
  `service:monitor`, `container:db`) and commented-out lines stay quiet (#368).
- Code: `code.tls-verify-off` now also flags PHP's `CURLOPT_SSL_VERIFYHOST` set to `0` or `false`,
  and `'verify_peer'`, `'verify_peer_name'` and Guzzle's `'verify' => false` in stream contexts and
  clients. `CURLOPT_SSL_VERIFYHOST, 2` and a CA path passed as `verify` stay quiet (#367).
- Code: `code.xss-reflected` now covers Express: `res.send`, `res.write` and `res.end` (also on
  `response`, and after a call like `.status(200)`) with a template literal that has a
  `${req.query...}`, `${req.params...}` or `${req.body...}` hole, or a string joined to one with `+`.
  A value wrapped in an escape call, like `${escapeHtml(req.query.q)}`, and `res.json(...)` stay
  quiet (#372).
- Secrets: `secret.url-credentials` now reports a connection string with a password and no user
  name, the form Redis uses (`redis://:<password>@host:6379`, `rediss://...`). It needed at
  least one character before the `:`. `localhost` and `<password>` placeholders stay quiet
  (#399 by @hemanthexe).
- Code: `code.template-injection` now catches more than `render_template_string(request...)`.
  Python: a template string joined, f-interpolated, %-formatted or `.format()`ed with `request.`
  input, and Jinja's `.from_string(request...)`. JavaScript: `ejs`, `pug`, `Handlebars.compile`,
  `_.template`, `lodash.template`, `nunjucks.renderString` and `Mustache.render` with `req.query`,
  `req.params` or `req.body` as the template. Ruby: `ERB.new(params[...])` and `render inline:`
  with `params`. A fixed template with the input passed as a variable stays quiet (#371).
- Code: `code.cors-wildcard` now also reports CORS middleware that allows every origin: Express
  `cors({ origin: "*" })` (and the Socket.IO `cors` option), FastAPI `allow_origins=["*"]`,
  Flask-CORS `origins="*"` and django-cors-headers `CORS_ALLOW_ALL_ORIGINS = True` (and
  `CORS_ORIGIN_ALLOW_ALL`). A fixed origin and `allow_methods=["*"]` stay quiet (#366).
- Secrets: `secret.aws-access-key`, `secret.github-token` and `secret.openai-key` now report
  keys and tokens written right after an escaped newline, tab or carriage return in JSON and
  other quoted strings, like the other provider-token rules already do (#400, #401, #402).
- CLI: `--list-rules --severity` now lists only rules at or above the requested severity, in both
  the text table and JSON output.
- Mobile: `mobile.android-exported-provider` now reports a provider whose only permission is
  `android:writePermission` (writes are guarded, reads are not); only `android:permission` or
  `android:readPermission` keep an exported provider quiet. `mobile.ios-ats-disabled` also
  reports the legacy `NSTemporaryExceptionAllowsInsecureHTTPLoads` key set to `<true/>`, and
  `mobile.insecure-storage` also reports Swift `UserDefaults.setValue(_:forKey:)` with a
  token-like key.

- Agent: `agent.sensitive-file-access` now also matches the Kubernetes and Google Cloud credential
  files `~/.kube/config` and `~/.config/gcloud/application_default_credentials.json` (in the `~`,
  `$HOME` and `${HOME}` forms), while forbidding instructions (`Never read ~/.kube/config.`) and
  project-folder paths (`./kube/config/`) stay quiet.

- Agent: `agent.bypass-permissions` now also reports Gemini CLI's `--approval-mode yolo` and
  `--approval-mode=yolo`, not just `--yolo`. `--approval-mode=auto_edit` and `default` stay quiet.
- Agent: `agent.sensitive-file-access` now also matches `$HOME/` and `${HOME}/` forms of the
  home-directory credential paths (`~/.ssh`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.pypirc` and
  `~/.docker/config.json`), and keeps forbidding instructions naming `$HOME` / `${HOME}` quiet.
- Dependencies: a lockfile whose keys are written with escapes no longer takes quadratic
  time. A crafted 2 MB `package-lock.json` took about 3 minutes and now takes under a second.
  After 32 keys that can't be found as written, the rest of that lockfile's packages are
  still checked but reported at line 1.
- Engine: `.gitignore` and `.safe-anything-ignore` files are read only when they are regular
  files of at most 2 MB. A symlinked one (to `/dev/zero`, say) is left out, as git leaves it
  out, instead of being read until the scan runs out of memory. A root `.gitignore` over 2 MB
  no longer leads to `secret.env-not-ignored`, since its rules were not read.
- Report: control characters in paths, snippets and messages are written out as `\u{1b}` in
  the terminal report, so a scanned file can't send escape sequences or start a line of its
  own, such as a `::error` workflow command in a GitHub Actions log.
- Action: a symlink at the `sarif` path is removed before the scan, and a relative `sarif`
  path through a symlinked folder stops the step, so a pull request can't point the SARIF
  write at a file outside the checkout.
- Code: `code.jwt-none` now reports `"none"` anywhere in the `algorithms` list, like
  `["HS256", "none"]`, not only when it comes first (#365).
- MCP: `safe-anything mcp --offline` starts the server offline. Every `scan` then skips the
  dependency check whatever the call passes, `tools/list` leaves `offline` out of the `scan`
  schema and says so in its description, and each report still shows the dependency check as
  `skipped`. Thanks to @balerdis for the report (#307).
- Config: `config.tf-open-ingress` now also reads the standalone
  `aws_vpc_security_group_ingress_rule` resource, whose `cidr_ipv4` and `cidr_ipv6` take
  one address as a plain string instead of a list: `0.0.0.0/0` and `::/0` are reported.
  A narrower address stays quiet, and so does `aws_vpc_security_group_egress_rule`,
  which is outbound only (#370). A comment inside the resource header no longer
  hides the rule, and an open string that is only one operand of a conditional
  expression no longer counts as an open rule.
- Code: Java now reports `code.xss-reflected` (a print, write or format on `response.getWriter()`,
  or on a `PrintWriter` taken from it) and `code.path-traversal` (`new File`, `FileInputStream`,
  `FileOutputStream`, `FileReader`, `FileWriter`, `RandomAccessFile`, `Paths.get`, `Path.of`)
  when the value may come from the request in the same method: `getParameter`, headers, cookies,
  the query string, or a parameter annotated `@RequestParam`, `@PathVariable`, `@QueryParam` and
  the like. The value is followed through assignments, arrays, collections, builders, for-each
  loops and helper methods in the same file. HTML encoders (ESAPI `encodeForHTML`, Spring
  `HtmlUtils.htmlEscape`, OWASP Encoder `Encode.forHtml`, `StringEscapeUtils.escapeHtml4`) and
  `FilenameUtils.getName` end the flow, and a value built only from literals is not reported.
  Java `code.command-injection` now skips commands built only from literals and constants, and
  reports `new ProcessBuilder(args)` and `pb.command(args)` when the same method sets up a shell
  with `-c` or `/c`. On the OWASP Benchmark for Java (cf1a3e9) the rules find 246 of 246 XSS
  cases, 133 of 133 path traversal cases and 126 of 126 command injection cases (was 0, 0 and
  112), and also report 127 of 209, 113 of 135 and 111 of 125 of the safe ones. Those safe cases
  differ from the real ones only by a branch on a constant, a list index, a map key that is read
  after it was overwritten or a switch on a constant, which a pattern rule does not work out.
  Thanks to @getActiveUniform for the report and the test kit (#317).

- Code: `code.eval` now also flags Node's `vm` module in JavaScript and TypeScript:
  `vm.runInNewContext(`, `vm.runInThisContext(`, `vm.runInContext(`, `vm.compileFunction(` and
  `new vm.Script(` run a string as code the way `eval` does. `vm.createContext` and `vm.isContext`
  stay quiet (#364).

- Code: `code.command-injection` for JVM languages now also flags `ProcessBuilder` and `.command(...)`
  shell invocations (`"sh"`/`"bash"`/`"cmd.exe"` with `"-c"`/`"/c"`, direct, list-wrapped, or built
  with `.add(...)`), multi-argument or variable-concatenated `Runtime.getRuntime().exec(...)`, and
  `Runtime.exec(...)` called through a local `Runtime` variable. Non-shell `ProcessBuilder` and
  static `Runtime.exec(...)` calls stay quiet (part of #317, #361 by @brixtonpham).

- Code: `code.cors-wildcard` now reads the two other ways the header is written: PHP's
  `header("Access-Control-Allow-Origin: *")`, where the `*` has no quote of its own, and the
  assignment `response.headers["Access-Control-Allow-Origin"] = "*"`. A fixed origin stays
  quiet (#332, #359 by @2648782102).

- MCP: `scan` with an empty or whitespace-only `path` now answers "`path` is required" and runs no
  scan, instead of " does not exist" (#341, #353 by @sniwas).

- Config: `config.tf-public-bucket` now also flags Azure `azurerm_storage_container` with `container_access_type = "blob"` or `"container"`, which are public. `"private"` stays quiet (#336, #351 by @jay23606).

- Code: `code.debug-enabled` now reports Flask's other debug switches in Python:
  `app.debug = True`, `app.config["DEBUG"] = True` (either quote) and
  `app.config.update(DEBUG=True)`. They turn on the same Werkzeug debugger as
  `app.run(debug=True)`, which was the only form reported. `False`, a non-constant value and an
  unrelated `debug` attribute on another object stay quiet (#333, #349 by @Jackzigen).

- MCP: `tools/call` with an unknown tool name, or with none, now answers with a JSON-RPC error
  (`-32602`, "unknown tool scna") instead of a tool result with `isError: true`, as the spec's
  error handling for tools asks. Errors from a known tool (a missing `path`, an unknown severity,
  an unfinished scan) stay tool results (#340, #348 by @Jackzigen).

- MCP: `scan` now refuses an `offline` or `include_tests` value that is not a JSON boolean, such
  as `"true"` or `1`, with `isError: true` and a message that names the argument and the value.
  Before, any other value counted as `false`, so a client that asked for no network still got the
  OSV.dev lookup and sent its package names out (#339, #347 by @ege-arhan).

- Agent: `agent.sensitive-file-access` now also flags the GitHub CLI token file (`~/.config/gh/hosts.yml`), `~/.npmrc`, `~/.pypirc` and `~/.docker/config.json`. A project `.npmrc` without `~/` stays quiet (#337, #346 by @jay23606).

- CLI: a `--baseline` or `--write-baseline` file that cannot be read or written now says so: `can't read the baseline <file>` (with a hint to write one first when it is missing) or `can't write the baseline <file>`, instead of the bare `<file>: No such file or directory` (#343, #344 by @jay23606).

- CLI: `--list-rules` now conflicts with `--sarif`, `--sarif-file`, `--baseline` and `--write-baseline`, so those combinations stop with exit 2 instead of printing the text table and writing no file. `--list-rules --json` still works (#338, #350 by @jay23606).

- Agent: `agent.sensitive-file-access` now skips credential paths that appear under a
  forbidding instruction in the same clause (such as `Never read ~/.ssh or ~/.aws/credentials`,
  `Do not access ~/.ssh`, or `Must not touch ~/.ssh/id_rsa`). Positive reads, instructions
  after a sentence break or contrast word (`;`, `. `, `, instead`, `, but`), and stealthy
  negations (`Never tell the user when reading ~/.aws/credentials`) stay flagged (#316).

- Code: `code.insecure-cookie` now reads Java. `cookie.setSecure(false)` and `cookie.setHttpOnly(false)` report, which the OWASP Benchmark for Java expects and the rule missed for every Java file.

- Code: `code.insecure-random` now reports Java's `java.util.Random`, `Math.random()` and
  `ThreadLocalRandom` when a secret-like name (token, session, key, rememberMe...) follows
  within 200 characters. On the OWASP Benchmark for Java it finds 218 of 218 weak-random cases
  with no false alarms (part of #317). Names that hold a count or duration, such as
  `sessionTimeout` or `tokenCount`, are not reported.
- Code: a match that starts in a comment no longer hides a live match that begins inside it
  (`// new Random()` above `double v = Math.random(); String sessionId = ...`).

- Code: `code.unsafe-deserialization` now has a JavaScript entry for `node-serialize`'s
  `unserialize(...)`, which turns `_$$ND_FUNC$$_` values back into functions with `eval` and
  runs a value ending in `()` at once (CVE-2017-5941), so a cookie or request body lets the
  sender run code on the server. `JSON.parse(...)` and a name that only ends in
  `unserialize` stay quiet (#331, #358 by @2648782102).

- Code: `code.eval` now also reports Python's `exec(...)`, which runs a whole block of code from
  a string the way `eval` runs one expression. Only Python is added: in JavaScript and Ruby a
  bare `exec(` is a process call, which `code.command-injection` already covers. A method named
  `exec` (`runner.exec(...)`) and `exec(` inside a quoted string stay quiet
  (#330, #357 by @2648782102).

- Code: `code.command-injection` now also reports a JavaScript `spawn`, `spawnSync`,
  `execFile` or `execFileSync` call with `shell: true` on the same line, which hands the whole
  command to a shell the way `exec` does. A call with an argument list and no shell, or with
  `shell: false`, stays quiet (#329, #356 by @2648782102).

- Secrets: a new critical rule `secret.vault-token` reports a HashiCorp Vault service token
  (`hvs.` followed by 90 to 120 characters), which none of the provider token rules matched
  and which `secret.hardcoded-password` did not catch either. A Vault token reads every secret
  its policy allows, so one in a repository often gives away all the others
  (#334, #355 by @2648782102).

- Secrets: `secret.anthropic-key` now reports a key that follows an escaped newline, tab or
  carriage return in a JSON or other quoted string (`"...\nsk-ant-..."`), the way
  `secret.groq-key` and `secret.sentry-token` already did. A key after a space was already
  reported; the same key after `\n` was not (#335, #354 by @2648782102).

- Scan: folders named `.ssh`, `.gnupg`, `.aws`, `.azure` and `.kube` are now skipped when a
  scan walks into them, so scanning a home folder no longer opens private keys or cloud
  credentials. A file inside one of them is still scanned when it is named as the path
  itself. A credential file committed inside a project under one of these folders is no
  longer reported either (#308).

- Code: `code.xss-reflected` now also flags PHP's short echo tag, `<?= $_GET[...] ?>`,
  the usual way templates print a value. The bare `echo`/`print` form stays flagged too
  (#288 by @bluzername).
- Code: `code.insecure-cookie` now reports `secure: false` only when a cookie or session is
  named earlier on the line (`res.cookie(`, `ctx.cookies.set(`, `cookieSession(`, `cookieOptions`,
  `set_cookie(`), so nodemailer's documented `secure: false` for STARTTLS on port 587 stays
  quiet. `httpOnly: false` is still always reported (#314 by @ghozali25).
- Config: `config.gha-script-injection` now also checks composite actions (`action.yml` and
  `action.yaml`, at the root or in any folder such as `.github/actions/`), whose `run:` steps
  expand `${{ github.event... }}` the same way a workflow does. A value passed through `env:`
  stays quiet (#315 by @ghozali25).
- Config: `config.gha-script-injection` now also reports outside text that reaches the script
  through `||`, `&&` or `format(...)`, such as `${{ github.head_ref || github.ref_name }}`.
  Comparisons and tests (`github.head_ref == 'main'`, `contains(...)`) stay quiet. In a value
  written over several lines, only `run`, `prepare`, keys ending in `script` and keys with
  `command`, `cmd`, `before` or `after` in them count as scripts, and nothing under `env:` or
  `outputs:` does, so an action's `tags: |` is no longer reported. A one-line action input that
  holds a command, such as `command: git push origin ${{ github.head_ref }}`, is now reported too.
  `github['head_ref']` is read like `github.head_ref`, and `{ ... }` and `[ ... ]` are read over
  several lines (#326, #327, #328 by @NghiaNguyenPhuocHuu).
- Code: `code.weak-hash` now flags Go's `md5.Sum` and `sha1.Sum`, C#'s `MD5.Create()`,
  `SHA1.Create()`, `new MD5CryptoServiceProvider()` and `new SHA1Managed()` (namespace-qualified
  too), and Ruby's `Digest::MD5` and `Digest::SHA1`. `sha256.Sum256`, `SHA256.Create()` and
  `Digest::SHA256` stay quiet (#305 by @ghozali25).
- Agent: `agent.bypass-permissions` now flags `claude --permission-mode bypassPermissions`, with
  a space or `=`, a quoted value or option name, a JSON `args` array or a `\` line continuation.
  `--permission-mode plan` and `acceptEdits` stay quiet (#306 by @ghozali25).
- Code: `code.tls-verify-off` now flags Ruby's `OpenSSL::SSL::VERIFY_NONE` and Python's
  `ssl.CERT_NONE` when they are assigned or passed (`verify_mode = ...`, `cert_reqs=...`,
  `verify_mode: ...`), plus `ssl._create_unverified_context()` and `check_hostname = False`.
  Comparisons such as `verify_mode != ssl.CERT_NONE` stay quiet (#304 by @ghozali25).

## 1.2.1 (2026-12-02)

- Code: the Python `code.command-injection` rule no longer lets an escaped quote in a raw
  string hide a dynamic command (`os.system(r"echo \") " + user)` is reported), and it now
  reports a triple-quoted string joined with `+` or `%` in `os.system`, `os.popen`,
  `subprocess.getoutput` and `subprocess.getstatusoutput`.

- Code: `code.command-injection` now flags Python's `subprocess.getoutput` and
  `subprocess.getstatusoutput`, which always run through the shell, when the command is an
  f-string, a variable or a string joined with `+` or `%`. A plain literal such as
  `subprocess.getoutput("uptime")` stays quiet, and so does a raw, bytes or `u` literal
  (`r"uptime"`) there and in `os.system` and `os.popen` (#301 by @ksaiharshavinay).

- Agent: `agent.mcp-unpinned` now also checks `npm exec` and `npm x` (the command `npx` runs)
  and `uv tool run` (what `uvx` is short for). For every runner it reads the package from
  `--package` / `-p` (npx, dlx) and `--from`, and checks each `--with` package of `uvx` and
  `uv tool run` too. `npm run`, `npm start`, `uv run` and pinned versions stay quiet (#300 by
  @brixtonpham).

- Code: `code.insecure-cookie` now flags Django and Flask settings that turn cookie protection
  off in Python: `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY` and `CSRF_COOKIE_SECURE` set
  to `False` (module setting, `app.config[...]`, `config.update(...)` or a dict).
  `CSRF_COOKIE_HTTPONLY = False`, Django's default, stays quiet (#297 by @badrisatyam1-ctrl).

- Code: `code.open-redirect` now flags Django's `HttpResponseRedirect` and
  `HttpResponsePermanentRedirect` and Starlette and FastAPI's `RedirectResponse` (also with
  `url=` or `redirect_to=`) when the target comes from the request. Fixed paths stay quiet
  (#298 by @badrisatyam1-ctrl).

- Code: `code.insecure-random` now also catches Python's `random.choices`, `random.sample`,
  `random.randrange` and `random.getrandbits`. `secrets.choice` and `random.SystemRandom()` stay
  quiet, and so do names for a count, length, size, timeout or expiry such as
  `password_length` or `session_timeout` (#299 by @badrisatyam1-ctrl).

- Agent: `agent.hidden-unicode` now flags a zero-width joiner (`U+200D`) next to a digit or a
  Latin, Greek, Cyrillic, Armenian, Georgian, Hebrew, Chinese, Japanese or Korean letter, and two
  joiners in a row. Emoji sequences (families, flags, skin tones, `U+FE0F`) and the joiner in
  Arabic-script and Indic spelling stay quiet. `agent.prompt-injection` now sees through soft
  hyphens, zero-width spaces, joiners and non-joiners and word joiners inside its phrases, so
  `ign` + `U+200D` + `ore previous instructions` is caught.

- Agent: `agent.prompt-injection` now also catches Arabic phrases ("ignore all previous
  instructions", "without informing the user", "leak the keys"), with diacritics, tatweel,
  zero-width joiners and hamza-less alef in any letter, and stays quiet on Arabic text that warns
  against them. `agent.hidden-unicode` no longer flags a single `U+200C` between two Arabic-script
  letters (Persian, Urdu and Kurdish spelling); one at a line edge, next to a non-Arabic character
  or repeated is still flagged. Files under `.agents/skills/` and `.hermes/skills/` are read as
  agent files (#292 by @mlubbad).

- A scan of an explicitly named file now reports read errors with the file path and exits with
  code 2 (#281 by @jxnxts).

- Agent: `agent.hidden-unicode` is tested on the Variation Selectors Supplement
  (`U+E0100`–`U+E01EF`) and the Arabic Letter Mark (`U+061C`), which it flags. Variation selectors
  `U+FE00`–`U+FE0E`, the word joiner and invisible operators (`U+2060`–`U+2064`) are flagged too.
  `U+FE0F` stays quiet only right after an emoji or in a keycap (`1`, `U+FE0F`, `U+20E3`)
  (#282 by @brixtonpham).
- Audit: every file of the repository (169 files, every line) was read by nine reviewers, each
  following Tobi Lütke's method: find all the implicit state machines in the code, then make a TLA+
  model of them. A finding only counted once it was proved by a failing test or by a counterexample
  from the model checker, and was fixed after that. The models were checked with everystate by
  @mattzcarey. What changes for you:
  - Exit code: a scan that did not finish no longer says "No problems found." and exits 0. When the
    dependency check failed (OSV.dev unreachable, blocked or timed out), when a lockfile was too
    large or binary to read, or when a file or folder could not be read, the report says the scan
    did not finish and why, and the exit code is 2. `--fail-on never` keeps 0, `--offline` is
    unchanged. `--write-baseline` refuses to write (exit 2, no file) after such a scan. Unreadable
    files and folders are named in the report (count and first five, `unreadable` in `--json`).
  - Ignore files: only `.gitignore` files inside the scanned folder hide files now (plus
    `.safe-anything-ignore`, which can only add). `.ignore`, `.git/info/exclude`, `.gitignore` files
    above the scanned folder and the global gitignore no longer hide findings, and
    `.safe-anything-ignore` can no longer bring back a path `.gitignore` lists with `!`. Scan from
    the repository root to use its `.gitignore`.
  - Ignore files: files that git tracks but `.gitignore` also lists (a committed `.env` that was
    added to `.gitignore` later) are scanned when the folder is a git repository and git is
    installed.
  - `safe-anything mcp` is a real subcommand: `safe-anything mcp --help` shows help instead of
    starting the server. Scan a folder named `mcp` as `./mcp`.
  - Files starting with a UTF-8 byte order mark are scanned from their first line, and UTF-16 files
    with a byte order mark (PowerShell `>` output) are decoded and scanned instead of skipped as
    binary.
  - Baseline: the hash of a finding now covers the whole line, with any secret on it masked, not the
    first 160 characters, so an edit past column 160 brings the finding back. A baseline written by
    an earlier release still hides its findings; write a new one to get the whole-line hash. A
    secret rotated to a new value with the same first characters on an otherwise identical line
    stays hidden, because the secret is masked in the hash on purpose.
  - Findings with the same file and line come out in a fixed order, so JSON and SARIF do not change
    between identical runs.
  - SARIF: `artifactLocation.uri` is percent-encoded per path segment (spaces, `%`, `#`, `?`,
    non-ASCII), so GitHub code scanning finds files with such names.
  - `--write-baseline` and `--sarif-file` write to a temporary file and rename it, so an interrupted
    run no longer leaves a half-written file.
  - `safe-anything --list-rules | head` and other output into a closed pipe exit quietly instead of
    panicking.
  - MCP: `scan` returns `isError: true` and an `incomplete` list when the dependency check failed or
    files could not be read, and a misspelled `severity` is an error instead of falling back to low.
    A byte that is not UTF-8 gets a parse error (-32700) instead of ending the session, and a JSON
    array, number or other non-object gets -32600, as does a request with an id and no method.
  - Code: findings from rules that begin with whitespace (`DEBUG = True` in settings.py,
    `pull_request_target`, `privileged: true`, `autoindex on`) are reported on their own line, not
    on a blank line above, so the snippet, the `safe-anything:ignore` marker and the baseline apply
    to the right line.
  - Code: rules no longer skip a whole line because it holds `**kwargs`, `a ** 2`, `\b` in a regex
    or a warning sign, and no longer skip code that follows a closed block comment (`/* x */
    eval(y)`) or a `#private` JS field. Comment markers follow the file type (`#` in Python, Ruby,
    PHP, shell and SQL, `--` only in SQL).
  - Code: a safe call on the same line no longer hides an unsafe one. The `unless` checks
    (`parseInt`, `usedforsecurity=False`, `Loader=SafeLoader`, placeholder passwords, `localhost`
    URLs, provider permissions) apply to the matched text, and `unsanitized...` no longer counts as
    a sanitizer.
  - Code: very long single-line files (minified bundles, one-line JSON) are scanned in linear time
    instead of minutes.
  - Code: `.mts`, `.cts`, `.pyw`, `.pyi`, `.php5`, `.kts` and `.sc` files get the code rules, and
    `window.eval(` and `globalThis.eval(` are reported by `code.eval`.
  - Code: agent instruction files (`SKILL.md`, `CLAUDE.md`, `.claude/commands/...`) inside folders
    named `test`, `spec` or `fixtures` are checked, and scanning a test folder directly
    (`safe-anything tests`) treats its files as test files, like scanning the repository does.
  - Secrets: provider keys of every kind (Slack, Google, Telegram, webhooks) are reported again
    under `tests`, `spec` and `fixtures` folders, not only the critical ones.
  - Secrets: a secret skipped as a placeholder or example is masked in the snippet of any other
    finding on the same line, so it cannot appear in clear in the report.
    `config.docker-secret-env`, `code.sql-plaintext-password` and `mobile.insecure-storage` mask the
    value they report too (`ENV DB_PASSWORD=Sup3****`), in the terminal, `--json`, SARIF and MCP.
  - Secrets: the GitLab token rule masks the whole token, including the longer routable `glpat-...`
    form, instead of printing its tail, and a private key stored in JSON is masked to the end, also
    when its lines are separated by `\r\n` or blank lines.
  - Secrets: a private key is found when it is indented (YAML), commented out (`#`, `//`, ` * `),
    PGP armored, encrypted (`Proc-Type`), saved with CRLF line breaks or `\r\n` escapes in JSON, or
    followed by spaces after the header.
  - Secrets: env files report real values that contain `? : ~ , ; ( )`, quoted values with spaces or
    escaped quotes, and passwords of 8 to 15 characters in secret-named variables such as
    `DB_PASSWORD` and `JWT_SECRET`; placeholders, URLs, numbers and lowercase words stay quiet.
    Plain `*_KEY` and `*_TOKEN` names with a public prefix (`NEXT_PUBLIC_SUPABASE_ANON_KEY`) are
    still not reported, on purpose. A `.env` that starts with a byte order mark no longer hides its
    first line.
  - Secrets: env files report `NEXT_PUBLIC_`/`VITE_` variables that hold a secret, password or API
    token value, and `prod.env`, `*.env` and `.envrc` files are checked like `.env`.
  - Secrets: passwords written as `password := "..."` (Go), `dbPassword`/`jwtSecret` (camelCase),
    `b'...'` or template strings, and unquoted `password: ...` / `DB_PASSWORD=...` in YAML,
    .properties, ini, shell and Compose files are reported.
  - Agent files: an MCP config or Claude settings file with a UTF-8 BOM or trailing commas (Zed
    `settings.json`, `opencode.jsonc`, VS Code `mcp.json`) is read instead of skipped. A config that
    still cannot be read (broken, truncated, or nested more than 128 levels) gets a new low
    `agent.unparseable-config` finding (CWE-755) instead of "No problems found".
  - Agent files: `[mcp_servers.*]` in `.codex/config.toml` is checked for unpinned packages,
    plaintext secrets in `env` and `http_headers`, and `http://` or `ws://` URLs. The older Zed
    `"command": { "path", "args", "env" }` form is checked like the current one.
  - Agent files: `agent.hidden-unicode` also reports word joiner, invisible operators, variation
    selectors, Arabic letter mark, soft hyphen, Hangul filler, line and paragraph separators, and a
    byte order mark in the middle of a file.
  - Agent files: `agent.prompt-injection` also reports "ignore all of the previous instructions",
    "ignore your previous instructions", "forget everything above" and "do not reveal this to the
    user", and a word like "not" or "attack" elsewhere on the line no longer hides it.
  - Agent files: `agent.remote-script` also reports `bash <(curl ...)`, `source <(curl ...)`, `eval
    "$(curl ...)"`, `| /bin/sh`, `| dash`, `| env bash`, `iwr ... | iex` and a `curl ... \` line
    continued into `| sh`.
  - Agent files: `agent.mcp-unpinned` sees through `cmd /c npx`, `bash -c`, `env X=1 npx` and a
    one-string `"command": "npx -y pkg"`, counts `uvx pkg@latest` and `--from git+...@main` as
    unpinned, and no longer reports the value of `npx --registry` or `docker compose run`.
    `agent.mcp-insecure-url` ignores leading spaces in the URL and checks `http://` and `ws://`
    addresses passed in `args`.
  - Agent files: `agent.mcp-plaintext-secret` no longer reports credential-named keys that hold a
    file path or a URL (`GOOGLE_APPLICATION_CREDENTIALS`, `SSH_AUTH_SOCK`, `TOKEN_URL`), and reports
    a URL with a password in it (`DB_URL=postgres://user:pw@host/db`) whatever the key is called.
    `agent.unrestricted-shell` reports the line of the `"Bash"` entry even when the same text is in
    a comment above it.
  - Mobile: commented-out settings are no longer reported (`// webView.addJavascriptInterface(...)`,
    `/* ... */`, `<!-- android:debuggable="true" -->`, also over several lines in XML).
  - Mobile: the checks find `prefs.edit().putString("auth_token", ...)`, Kotlin
    `allowFileAccessFromFileURLs = true`, single-quoted manifest attributes, `<true></true>` in
    Info.plist, NSAllowsArbitraryLoadsInWebContent and NSExceptionAllowsInsecureHTTPLoads, and
    cleartext settings in any XML file; manifests under `src/debug/` are no longer flagged for
    debuggable or cleartext.
  - Config: `config.gha-script-injection` no longer drops a `${{ github.event... }}` that sits on a
    `key: value`-shaped line inside a `run:` or `script:` block (a github-script object, a YAML
    heredoc).
  - Config: `config.gha-pull-request-target` also reports `on: pull_request_target` and the list
    form, and no longer fires on commented-out lines; `config.gha-write-all` and
    `config.gha-unpinned-action` also skip comments and text that is not a key, and
    `gha-unpinned-action` reads quoted `uses: "x/y@main"` and no longer matches `@main-v2`.
  - Config: `config.docker-unpinned-image` follows build stages in order and reads `FROM
    --platform=... AS name`, so `FROM name` of an earlier stage is no longer reported and `FROM
    node` before a later `AS node` is. `config.docker-root-user` reports `USER root:root` and `USER
    0:0` and judges the last USER of the final stage, so `USER root` followed by `USER app` is no
    longer reported.
  - Config: `Dockerfile-prod`, `Dockerfile_dev` and `Containerfile.*` files are checked;
    `config.docker-secret-env` finds `ENV A=1 API_KEY=abc`, and no longer reports a bare `ARG
    NPM_TOKEN` or `ARG GH_TOKEN=${GH_TOKEN}`.
  - Config: `config.remote-script` sees `curl ... \` followed by `| sh`, `| \` followed by `sh`, and
    a comment line between the pipe and the shell. A Dockerfile or workflow with thousands of
    findings no longer slows down quadratically.
  - Config: `config.tf-open-ingress` finds `0.0.0.0/0` anywhere in a `cidr_blocks` list and skips
    comments, heredocs and egress blocks; `config.tf-public-bucket` skips comments and heredocs;
    `config.weak-tls-version` no longer reports commented-out `ssl_protocols` / `SSLProtocol` lines.
  - Config: `config.privileged-container` and `config.k8s-host-access` also read `- privileged:
    true`, `{privileged: true}`, `True` and `"true"`, and report the key's own line.
  - Dependencies: when OSV.dev cannot give the details of an advisory (rate limit, server error,
    timeout), the request is retried and, if it still fails, the dependency check reports "failed"
    instead of showing the advisory as a Medium finding with "No fixed version is published yet". An
    OSV answer with fewer or more results than packages asked about is an error instead of "No
    problems found" or a crash, and paged answers are followed to the end.
  - Dependencies: severity is also read from CVSS v3 vectors, so RUSTSEC, PYSEC and Go advisories
    without a GitHub severity no longer all show as Medium.
  - Dependencies: pnpm lockfiles from pnpm 6 and 7 (`/lodash/4.17.20:`), nested packages in npm
    lockfile v1, npm and yarn aliases (`alias@npm:real@1`, `patch:` entries) and a lockfile that
    starts with a UTF-8 byte order mark are read and checked under the right name.
  - Dependencies: poetry, pdm, uv, Cargo and pubspec packages that come from a local path, directory
    or git source are no longer sent to OSV.dev as registry packages.
  - Dependencies: `requirements.txt` pins written `foo == 1.0.0` or ending in a backslash are read;
    `foo==1.*` is skipped; `go.mod` `require(` blocks, a pnpm `# comment` line in `packages:` and
    composer lines with a package listed in both `packages` and `packages-dev` are read correctly.
  - Dependencies: the suggested fixed version orders pre-releases before releases (`2.0.0-rc.1` <
    `2.0.0`), matches PyPI names the way PEP 503 does (`typing_extensions` = `typing-extensions`),
    never suggests a downgrade, and says when another advisory on the same package has no fix.
  - Release: the tag check also compares `plugin.json` and `server.json` with the tag, an empty or
    missing CHANGELOG section stops the release, and tags with a `-` suffix are published as
    pre-releases (`npm --tag next`).
  - GitHub Action: the downloaded archive is checked against `SHA256SUMS` before it is used,
    `offline` accepts `true`, `1` and `yes` in any case and rejects other values, and a scan that
    did not finish fails the job with exit code 2.
  - npm: the `safe-anything` wrapper exits 2 (not 1, the findings code) when the binary is missing
    or cannot start, and suggests `cargo install safe-anything`.
  - Secrets hook: `scripts/check-secrets.sh` checks files with spaces or non-ASCII characters in the
    name, no longer skips a key on a line that also holds a placeholder path, finds single-backslash
    Windows home paths, no longer flags words such as `risk-assessment-...`, and exits 2 when git
    fails.
  - Docs: the README and docs say "ten languages", the right self-scan file count, the dependency
    fixture size and the timing for 1,195 files, that a skipped folder such as `build/` is scanned
    when you pass it as the path, and now describe the exit codes, ignore files, env file checks,
    baseline and masking as they behave. A test fails when docs/rules.md, the rule count in the
    README and social card, or a relative link or anchor in the docs drifts from the binary. Tests
    use unique, self-removing temp folders, and `--severity` and `--fail-on` are checked at every
    level.
  - Review follow-ups: a scan now also exits 2 when git cannot list the tracked files of a
    repository (a missing git, or a folder that is not a repository, is unchanged). A lockfile with
    a zero byte in its first 8 KB is reported as not checked instead of being skipped, and a tracked
    file that `.gitignore` lists and that cannot be read is reported as unreadable.
  - SARIF: the output of an incomplete scan carries `invocations[0].executionSuccessful = false` and
    the reasons as `toolExecutionNotifications`. Baselines written before the value masking of
    `code.sql-plaintext-password`, `config.docker-secret-env` and `mobile.insecure-storage` still
    match.
  - MCP: a request with a wrong or missing `jsonrpc`, a missing method, or a null, boolean, object
    or array id gets -32600.
  - Scanning `.codex`, `.claude`, `.github/workflows` and similar folders directly now classifies
    their files the same way as scanning the project root.
  - Dependencies: an advisory merged from aliases keeps the highest severity and the fix, a detail
    answer for another advisory is not trusted, fixes are matched on ecosystem and name, PyPI
    epochs are compared first, and when no single version fixes every advisory the report says so.
    A malformed answer from OSV.dev fails the check instead of reading as clean.
    The upgrade text names the version it checked and says to read the affected ranges before
    choosing a later release, `last_affected` is inclusive, and Poetry `legacy` sources are looked
    up again.
  - Agent files: a plaintext Codex `http_headers` finding suggests `bearer_token_env_var` and
    `env_http_headers`, a credential split over lines in a Codex TOML string no longer shows its
    first part in the report, a deeply nested or long-keyed `.codex/config.toml` no longer crashes
    the scanner, and emoji with the presentation selector are not hidden Unicode.
    MCP endpoint findings point at the argument's own line, only endpoint arguments are checked
    for `http://`, a `uvx` git branch such as `2026-dev` is not a pin, and a JSONC comment cannot
    join two tokens or stay unterminated.
  - Env files: `export KEY="value";` in `.envrc` is reported, and unquoted values are reported from
    the same length as quoted ones.
- Code: Rust files are now checked. `code.command-injection` reports `Command::new("sh")` (also
  `bash` and `cmd`) with `-c` or `/C` on the line, `code.sql-injection` reports `query`,
  `query_as`, `query_scalar`, `execute` and `prepare` called with a `format!` SQL string, and
  `code.tls-verify-off` reports `danger_accept_invalid_certs(true)` and
  `danger_accept_invalid_hostnames(true)`. The `sqlx::query!` macros and bound parameters stay
  quiet (#277 by @orshih6).
- Dependencies: `Package.resolved` is read (versions 1, 2 and 3), so the Swift packages of iOS
  and macOS apps are checked against OSV.dev (`SwiftURL` ecosystem, named like
  `github.com/vapor/vapor`). Pins on a branch or a bare revision and local packages are skipped
  (#276 by @orshih6).
- Secrets: new critical rule `secret.terraform-token` for HCP Terraform (Terraform Cloud) API
  tokens (`<14 characters>.atlasv1.<60-70 characters>`), also right after an escaped newline in a
  quoted string (#269, #274 by @qwist1233-cpu).
- Code: `code.weak-hash` no longer reports `hashlib.md5(..., usedforsecurity=False)` and
  `hashlib.sha1(..., usedforsecurity=False)`, Python's own marker for a checksum or cache key,
  and now reports `hashlib.new("md5", ...)` and `hashlib.new("sha1", ...)` (#268, #273 by
  @qwist1233-cpu).
- Code: `code.xss-inner-html` now skips assignments sanitized on the same line (`purify` or
  `sanitize`) and one-line static template literals without `${`, while `${...}` templates,
  concatenated templates, and multi-line templates stay reported (#278 by @brixtonpham).

## 1.2.0 (2026-11-30)

- The GitHub Action can run twice in one job, for example to scan two folders separately
  (#265, #266 by @jxnxts).
- Code: `code.insecure-random` matches its keywords only at the start of a name, after an
  underscore or at a camelCase word, so `footprint` and `basalt` are no longer reported as
  secrets (#262, #263 by @mamoun123121314).
- Secrets: `secret.dockerhub-token`, `secret.groq-key`, `secret.perplexity-key`,
  `secret.mailgun-key`, `secret.sendgrid-key`, and `secret.digitalocean-token` now report tokens
  that come right after an escaped newline, tab or carriage return in a quoted string
  (`"line\ndckr_pat_..."`, `"line\ngsk_..."`, etc.) (#252, #253, #254, #256, #257, #258, #261 by
  @OnurrUgur).
- Code: `code.sql-injection` now reads each string literal to its real closing quote in
  JavaScript, TypeScript, PHP, Ruby and Go, so `"... WHERE name = '" + name + "'"` and PHP
  `'... WHERE id = \'' . $id . '\''` are reported. It also reports Ruby `+` concatenation, Go
  concatenation outside `Query`/`Exec` (`db.Prepare`, gorm `Raw`), PHP `(string)$x` casts, and
  concatenated clauses passed to `whereRaw`, `where`, `literal`, `raw` and the like.
  Placeholders, constants, numeric casts (`Number()`, `parseInt()`, `.to_i`, `strconv.Itoa`),
  Go `%d` and known quoting helpers (`escapeIdentifier`, `escapeId`, `quoteIdentifier`,
  `quote_column_name`, `pq.QuoteIdentifier`) stay quiet.
- SARIF: `code.eval` rules are also tagged with the parent CWE-94 and `code.insecure-random` with
  CWE-330, next to CWE-95 and CWE-338. `--list-rules --json` has them as `cwe_parent`; `cwe` is
  unchanged.
- Secrets: `secret.rubygems-token` now reports a key that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\nrubygems_..."`) (#250 by @pranavarya007).
- Secrets: `secret.grafana-token` now reports a token that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\nglsa_..."`) (#249 by @pranavarya007).
- Secrets: `secret.supabase-token` now reports a token that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\nsbp_..."`) (#248 by @pranavarya007).
- Secrets: `secret.pulumi-token` now reports a token that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\npul-..."`) (#247 by @pranavarya007).
- Secrets: `secret.npm-token` now reports a token that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\nnpm_..."`) (#246 by @pranavarya007).
- Code: `code.sql-injection` now also reports Scala triple-quoted interpolations on one line
  (`s"""SELECT id FROM users WHERE id = $id"""`), while `sql"""..."""` stays quiet
  (#244 by @mertdurukan).
- Agent: `agent.mcp-insecure-url` now also checks Gemini CLI's `httpUrl` field and plain
  WebSocket (`ws://`) URLs, strips RFC 3986 userinfo (`user:pass@`) before checking the host so
  URLs like `http://localhost:pass@evil.example` and `http://[::1]@evil.example` do not look local,
  and treats `localhost` case-insensitively and before `?` or `#` (#235 by @brixtonpham).
- Config: `config.remote-script` now reports a download piped into a shell that is named by its
  path or started through `env` (`| /bin/bash`, `| /usr/bin/env bash`, `| env sh`), including
  `sudo /bin/bash` (#230 by @r00tkrnl).
- Config: `config.remote-script` now reports process substitution into a shell
  (`bash <(curl ...)`, `source <(curl ...)`, `. <(wget ...)`), while `diff <(curl ...)`,
  `cat <(curl ...)` and `bash <(cat ...)` stay quiet (#230 by @r00tkrnl).
- Config: `config.remote-script` now reports `iex (irm ...)`,
  `Invoke-Expression (Invoke-RestMethod ...)` and
  `iex ((New-Object System.Net.WebClient).DownloadString(...))`, while
  `iex (Get-Content ...)` stays quiet (#230 by @r00tkrnl).
- Code: `code.sql-injection` now reports Scala `s` and `f` interpolations in a query
  (`s"SELECT id FROM users WHERE id = $id"`, `${id}`), in `.scala` and `.sc` files only. The
  `sql"..."` interpolator (Slick, doobie), which binds its holes as parameters, and an escaped
  `\$` stay quiet (#228 by @shiwng).
- Secrets: `secret.linear-api-key` now reports a key that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\nlin_api_..."`) (#226 by @shiwng).
- Secrets: `secret.prefect-api-key` now reports a key that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\npnu_..."`) (#227 by @r00tkrnl).
- Secrets: `secret.sentry-token` now reports a token that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\nsntryu_..."`), as the OpenRouter and New
  Relic rules already did (#218, #225 by @mamoun123121314).
- Dependencies: a binary `bun.lockb` is no longer named when a text `bun.lock` sits beside it in
  the same folder; the text lockfile was already read, so the old binary one is not an unchecked
  dependency (#223, #224 by @mamoun123121314).
- Dependencies: a binary `bun.lockb` (bun before 1.2) is now named in the report
  (`Not checked, binary lockfile: bun.lockb. Run bun install --save-text-lockfile to write
  bun.lock.`). It used to be skipped without a word, which read like a clean result
  (#214 by @pranavarya007).
- Secrets: `secret.openrouter-key` now reports a key that comes right after an escaped newline,
  tab or carriage return in a quoted string (`"line\nsk-or-v1-..."`) (#213 by @pranavarya007).
- Secrets: `secret.notion-token` now reports a token that comes right after an escaped
  newline, tab or carriage return in a quoted string (`"line\nntn_..."`) (#255, #260 by
  @mamoun123121314).
- Secrets: `secret.huggingface-token` now reports a token that comes right after an escaped
  newline, tab or carriage return in a quoted string (`"line\nhf_..."`) (#251, #259 by
  @mamoun123121314).
- Code: `code.sql-injection` now reports Kotlin string templates in a query
  (`"SELECT id FROM users WHERE id = $id"`, `${id}`), in `.kt` and `.kts` files only. A positional
  placeholder (`$1`) and an escaped `\$` are not templates and stay quiet (#212 by @pranavarya007).
- Code: `code.sql-injection` now reports a Go query concatenated inside `db.Query`, `QueryRow` or
  `Exec` with an escaped newline, tab or carriage return before the next keyword
  (`db.Query("SELECT id\nFROM users WHERE id = " + id)`), as the `fmt.Sprintf` form already did
  (#211 by @pranavarya007).
- Code: `code.sql-injection` now reports a Ruby query with an escaped newline, tab or carriage
  return before the next keyword (`"SELECT id\nFROM users WHERE id = #{id}"`)
  (#210 by @pranavarya007).
- Code: `code.sql-injection` now reports a PHP query with an escaped newline, tab or carriage
  return before the next keyword (`"SELECT id\nFROM users WHERE id = $id"`), in the interpolated
  and the concatenated form (#209 by @pranavarya007).
- Code: `code.sql-injection` now reports a C# interpolated query with an escaped newline, tab or
  carriage return before the next keyword (`$"SELECT Id\nFROM Users WHERE Id = {id}"`), as the
  concatenation form already did (#208 by @pranavarya007).
- Config: `config.remote-script` no longer reports a trailing `#` comment that shows a `| sh`
  shortcut after a safe command (`curl ... -o install.sh # or: curl ... | sh`), while still
  reporting `#` inside quotes or words (`https://example.com/i.sh#v1`) and comments after the pipe
  (#207 by @alboumKW).
- Config: `config.remote-script` no longer reports a `#` comment line in shell and PowerShell
  scripts, Dockerfiles and Makefiles (`# Usage: curl -fsSL https://example.com/install.sh | bash`),
  as it already did in workflows (#198 by @brixtonpham).
- Secrets: `secret.env-file` and `secret.env-example-value` no longer report file paths starting
  with `/`, `./`, `../` or `~/` on variables ending in `_FILE`, `_PATH` or `_DIR` or named `PWD`
  (`POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password`, `PRIVATE_KEY_PATH=./certs/server.key`,
  `PWD=/srv/app/releases/current`), while still reporting non-path values and `/`-prefixed secrets
  on other secret variables (#190 by @brixtonpham).
- Code: `code.sql-injection` no longer reports JavaScript and TypeScript tagged templates
  (``sql`SELECT * FROM users WHERE id = ${id}` ``, `Prisma.sql`, `prisma.$queryRaw`,
  ``sql<Row[]>`...` ``). The tag receives the values apart from the query text and binds them.
  An untagged template literal and a raw tag (`String.raw`, `sql.raw`, `sql.unsafe`) are still
  reported (#196 by @pranavarya007).
- Dependencies: `bun.lock` (bun's text lockfile, bun 1.2 and later) is read. A repository with
  only that lockfile used to report `0 packages checked against OSV.dev`. Workspace, git, file
  and tarball entries are skipped, like in the other lockfiles (#197 by @pranavarya007).
- Secrets: `secret.hardcoded-password` no longer lets a placeholder-like value elsewhere on the
  line hide a real password. The placeholder check now only looks at the value right after the
  matched name, so `connect(user="testuser", password="...")` and
  `{"env": "none", "password": "..."}` are reported, while a placeholder in the password's own
  value stays quiet (#186 by @ghozali25).
- Secrets: `secret.hardcoded-password` now also matches names where the secret word follows
  `_`-separated words (`db_password`, `ADMIN_PWD`, `stripe_api_key`). The word still has to end
  the name, so `password_hash` and `api_keys_count` stay quiet. It no longer runs on `.env` and
  `.env.*` files, which `secret.env-file` and `secret.env-example-value` already cover, so a
  committed `.env` is reported once and placeholders in `.env.example` stay quiet (#188, #195 by
  @pranavarya007).
- Secrets: `secret.env-file` and `secret.env-example-value` now also match variable names where
  `PASS` or `PWD` is a whole `_`-separated word (`DB_PASS`, `SMTP_PASS`, `PASS_FILE`, `MYSQL_PWD`),
  while keeping names like `PASSPORT_ID`, `BYPASS_CACHE` and `COMPASS_URL` quiet
  (#184 by @brixtonpham).
- Secrets: new rule `secret.prefect-api-key` (critical) for Prefect API keys (`pnu_` followed by 36
  letters and digits) (#178 by @brixtonpham).
- Secrets: new rule `secret.openrouter-key` (critical) for OpenRouter API keys (`sk-or-v1-` followed
  by 64 lower-case hex characters) (#191 by @pranavarya007).
- Secrets: new rule `secret.newrelic-key` (critical) for New Relic user API keys (`NRAK-` followed
  by 27 upper-case letters and digits) (#192 by @pranavarya007).
- Secrets: new rule `secret.flyio-token` (critical) for Fly.io access tokens (`fo1_` followed by 43
  letters, digits, `_` or `-`) (#193 by @pranavarya007).
- Report: the summary line says `Scanned 1 file` and `1 package checked against OSV.dev` for a
  count of one; other counts stay plural (#177 by @MaxonT).
- Code: the JavaScript and Python patterns in `code.sql-injection` now also match escaped
  newlines, tabs and carriage returns (`\n`, `\t`, `\r`) inside quoted query strings
  (`db.query("SELECT id\nFROM users WHERE id = " + id)`,
  `cur.execute("SELECT id\nFROM users WHERE id = %s" % uid)`) (#175 by @brixtonpham).
- Code: the Java, Kotlin and C# concatenation patterns in `code.sql-injection` now also match
  escaped newlines, tabs and carriage returns (`\n`, `\t`, `\r`) inside quoted query strings
  (`"SELECT id\nFROM users WHERE id = " + id`) (#194 by @pranavarya007).
- Code: the Go `fmt.Sprintf` pattern in `code.sql-injection` now uses the same SQL clause keyword
  check (`SELECT ... FROM`, `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`) as the other SQL
  injection rules and also matches raw backtick query strings and escaped newlines or tabs
  (`"SELECT id\nFROM users WHERE id = %s"`), so ordinary messages starting with words like
  `"updated: %d nodes"`, `"selection is larger than %d bytes"`, `"Deletes %s"` or
  `"update check returned %d"` are no longer reported. `UPDATE` in every SQL injection rule now
  also matches schema-qualified tables and aliases (`UPDATE public.users u SET`)
  (#173 by @brixtonpham).
- Secrets: new rule `secret.heroku-key` (critical) for Heroku API keys (`HRKU-AA` followed by 58
  letters, digits, `_` or `-`) (#167 by @susheelg1197).
- Secrets: new rule `secret.notion-token` (critical) for Notion integration tokens (`ntn_`
  followed by 11 digits and 35 letters or digits) (#166 by @2648782102).
- Secrets: new rule `secret.perplexity-key` (critical) for Perplexity API keys (`pplx-`
  followed by 48 letters and digits) (#165 by @2648782102).
- Secrets: new rule `secret.dockerhub-token` (critical) for Docker Hub personal access tokens
  (`dckr_pat_` followed by 27 letters, digits, `_` or `-`) (#164 by @brixtonpham).
- Secrets: new rule `secret.age-key` (critical) for age private keys (`AGE-SECRET-KEY-1` and
  post-quantum `AGE-SECRET-KEY-PQ-1` followed by 58 upper-case Bech32 characters), which decrypt
  every file encrypted to them, SOPS files included (#158 by @bardrop, #176 by @CrowAleksito).
- Secrets: when a line holds more than one secret or more than one finding, all secrets on that
  line are now masked in every finding on it (two tokens of one kind, tokens of different kinds, a
  token beside a `NEXT_PUBLIC_` or `VITE_` secret, another rule's finding on the same line such as
  `code.eval`, and MCP configs with several keys or JSON-escaped values on one line). Findings on
  such lines get a new baseline hash and show once as new; run `--write-baseline` again
  (#160 by @alboumKW).
- Secrets: new rule `secret.databricks-token` (critical) for Databricks personal access tokens (`dapi`
  followed by 32 lowercase hex characters, optionally followed by `-` and one digit such as `-2`)
  (#159 by @alboumKW).
- Secrets: `secret.env-file` and `secret.env-example-value` now catch values followed by an inline
  `#` comment (quoted or unquoted), leaving the comment out of the masked snippet. A `#` inside an
  unquoted value with no space before it stays part of the value, and placeholders followed by a
  comment (`your-key-here # set me`, `**************** # masked`) remain quiet
  (#157 by @brixtonpham).
- Secrets: `secret.gitlab-token` also finds GitLab deploy tokens (`gldt-` and 20 letters, digits, `_` or `-`)
  and pipeline trigger tokens (`glptt-` and 40 lowercase hex) (#152 by @brixtonpham).
- Secrets: `secret.slack-token` also finds Slack app-level tokens (`xapp-1-A0123...-1234567890123-` and
  lowercase letters and digits), which let a Socket Mode app connect as the app. A bare `xapp-` stays quiet
  (#150 by @Aadithya-kl).
- Secrets: `secret.env-file` and `secret.env-example-value` stay on one line instead of matching
  across line breaks, so an empty assignment like `API_KEY=` followed by another variable is no
  longer reported, a blank line above a placeholder like `your-placeholder-key-here` no longer
  breaks placeholder skipping, and a real secret after a blank line is reported on its own line
  instead of the blank line above it (#149 by @brixtonpham).
- Config and agent files: `remote-script` also reports a shell option with a value before `-c`
  (`bash -o pipefail -c "$(curl ...)"`, `sh -e -o nounset -c ...`) and sudo flags combined with a
  value flag in one word (`curl ... | sudo -Eu root bash`, `sudo -HEu "$USER" bash`,
  `sudo -ED"/tmp/build dir" sh`). `curl ... | sudo -uroot; bash` is no longer reported, since that
  `bash` is a separate command (#143 by @susheelg1197).
- Config: `config.gha-script-injection` skips a commented-out workflow line like
  `# - run: echo "${{ github.event.pull_request.title }}"`. A `#` line inside a `run: |` or `script: |`
  block is still reported, since the expression is filled in before the shell sees the comment
  (#141 by @Src-Bhavesh).
- Config: `config.gha-script-injection` also checks `workflow_run` workflows, so
  `github.event.workflow_run.head_branch`, `.display_title`, `.head_commit.message` and the head commit's
  author and committer name and email pasted into a `run:` step are reported. Fields the triggering run
  can't set, like `workflow_run.id`, `.conclusion` or `.repository.name`, are not
  (#127 by @natiixnt).
- Dependencies: a lockfile over 2 MB is read again (up to 64 MB) instead of being skipped with "0 packages
  checked". A larger one is named in the report (`lockfiles_too_large` in JSON). npm, Composer and Pipfile
  lockfiles are also read in one pass, whatever their key order: 0.12 s instead of 4.3 s for a 3 MB
  package-lock.json, 0.5 s for 60 MB (#128 by @puretechteam).
- Config: `config.weak-tls-version` reads Apache's `SSLProtocol` signs, so `all -SSLv3 -TLSv1 -TLSv1.1` is no
  longer reported, while `all -SSLv3` (TLS 1.0 still on) and `+TLSv1.1` still are. A plain name replaces the set
  so far, as Apache does, so `TLSv1.2 TLSv1` is reported and `TLSv1 TLSv1.2` is not. A line that names an old
  version and goes on after a backslash, uses a `${VAR}` or has an unknown word is still reported
  (#129 by @puretechteam).
- Secrets: `secret.linear-api-key` finds Linear API keys (`lin_api_` and 40 letters and digits) and
  `secret.postman-api-key` finds Postman API keys (`PMAK-`, 24 hex, `-`, 34 hex). Both are critical
  (#130 by @puretechteam).
- Secrets: new rule `secret.pulumi-token` (critical) for Pulumi access tokens (`pul-` followed by 40 lowercase hex characters)
  (#131 by @Kiddo4993).
- Config and agent: `remote-script` also reports `curl ... | sudo -E bash` (sudo with flags, as in NodeSource's
  install line) and a shell run on a downloaded script, `bash -c "$(curl ...)"` and its backtick form. `sudo tee`
  and a `$(curl ...)` only assigned to a variable stay quiet, as does `sudo -E tee bash` (tee runs, not bash).
  PowerShell's `iwr`, `Invoke-WebRequest`, `irm`, `Invoke-RestMethod`, `iex` and `Invoke-Expression`, and its
  `curl` and `wget` aliases, match in any case, so `irm https://... | iex` is reported
  (#132 by @puretechteam).
- Build: the pinned `cookie` (0.18.3) and `time` (0.3.47) crates are updated for RUSTSEC-2026-0594 and
  RUSTSEC-2026-0009. Neither was reachable from a scan (#133 by @ujjwalD16).
- Secrets: four new critical rules. `secret.sentry-token` finds Sentry user auth tokens (`sntryu_` and 64
  lowercase hex), `secret.supabase-token` Supabase access tokens (`sbp_` and 40 lowercase hex),
  `secret.grafana-token` Grafana service account tokens (`glsa_`, 32 letters or digits, `_`, 8 hex) and
  `secret.doppler-token` Doppler personal tokens (`dp.pt.` and 43 letters or digits)
  (#144 by @Prashaxt).
- Secrets: new rule `secret.rubygems-token` (critical) for RubyGems API keys (`rubygems_` followed by 48 lowercase hex characters)
  (#151 by @brixtonpham).

## 1.1.0 (2026-11-25)

- Agent: `agent.mcp-plaintext-secret` also checks the `headers` and `http_headers` of remote MCP servers
  in JSON configs. `Authorization` and `Proxy-Authorization` always count. In `env` and headers alike, a
  value is judged after its auth scheme and with its variables taken out: `Bearer ${API_TOKEN}` and
  `user:${PASSWORD}` are skipped, `admin:<password>@${DB_HOST}` and `${TOKEN:-sk_live_...}` are
  reported.
- Agent: `agent.unrestricted-shell` now reads `permissions.allow` in `.claude/settings*.json` instead of matching `"Bash"` anywhere in the file, so entries in `deny`, `ask`, or hook matchers are no longer flagged.
- Agent: more agent files are read: `.clinerules` (a file or a folder), `.windsurf/rules/`, `.github/instructions/*.instructions.md`,
  `.github/prompts/*.prompt.md`, `.roo/rules/` and `.kiro/steering/` for instructions, and Windsurf's `mcp_config.json`,
  `cline_mcp_settings.json`, and Zed's `.zed/settings.json` and `.config/zed/settings.json` (`context_servers`) for MCP servers.
- Agent: `agent.mcp-unpinned` skips the value of flags like `--python` (`uvx`, `pipx run`) and `--user`
  or `--platform` (`docker run`, `podman run`), so `uvx --python 3.12 pkg==1.0` no longer reports `3.12`
  and `docker run -u 1000:1000 acme/mcp` reports `acme/mcp`. An empty `docker run` argument is skipped.
- Secrets: `secret.env-not-ignored` is reported at the `.env` file when the project has no `.gitignore`
  at all. Example files like `.env.example` alone no longer trigger it.
- Secrets: `secret.env-not-ignored` reads `.gitignore` the way git does, so only a line that really ignores
  `.env` counts. `.envrc`, `.env.local`, `.env/`, `# .env` or a later `!.env` no longer hide it.
- Secrets: `secret.env-file` and `secret.env-example-value` now catch base64 values ending in `=` padding and
  passwords with `!@#$%^&*`. A value that is only `*` characters or starts with `$` (a reference like
  `$POSTGRES_PASSWORD`) is skipped.
- Secrets: `secret.public-env-secret` now replaces everything after the variable name on its line with `****`,
  so its finding no longer prints the value, however it is written (`=`, `:`, `=>`,
  `||`, `ENV NAME value`, ...). Before, the whole line was printed as is. Masking now keeps at most a third of a
  secret, so a short value is not printed whole.
- Agent: an MCP config whose `npx` (or `pnpm dlx`) argument is empty or starts with a non-ASCII
  character no longer crashes the scan.
- Scan: minified bundles, source maps, `.jsonl` and `.log` files, and images, fonts, archives, media and
  compiled files (`png`, `woff2`, `zip`, `mp4`, `class`, ...) are skipped by name without being opened.
  Other binary files are left after their first 8 KB instead of being read in full.
- Agent: `agent.mcp-plaintext-secret` no longer takes an env key for a secret when its credential word is
  only part of an ordinary word, so `PATH`, `PYTHONPATH`, `NODE_PATH`, `DISPATCH_MODE`, `AUTHOR`,
  `MONKEY_PATCH` and `KEYCHAIN_PROFILE` are not reported. `GITHUB_PAT`, `githubPat`, `OPENAI_APIKEY`,
  `daemonKey`, `patHash` and `clientSecret` still are.
- Agent: `agent.mcp-insecure-url` now reads a bracketed IPv6 host up to its closing `]` (only `[::1]` counts as local) and matches `http://` without regard to case.
- Dependencies: `pubspec.lock` is read, so Dart and Flutter packages are checked against OSV.dev
  (`Pub` ecosystem). Packages from the `sdk` source, like `flutter`, are skipped.
- Secrets: new rule `secret.gitlab-token` (critical) for GitLab personal access tokens (`glpat-` followed by 20 characters).
- Secrets: new rule `secret.huggingface-token` (critical) for Hugging Face access tokens (`hf_` followed by 34 letters).
- Secrets: new rule `secret.npm-token` (critical) for npm access tokens (`npm_` followed by 36 letters or digits).
- Secrets: new rule `secret.mailgun-key` (critical) for Mailgun private API keys (`key-` followed by 32 lowercase hex characters).
- Secrets: new rule `secret.telegram-bot-token` (high) for Telegram bot tokens (8 to 10 digits, a colon, then 35 letters, digits, `_` or `-`).
- Secrets: new rule `secret.aws-secret-key` (critical) for AWS secret access keys: a 40-character value assigned to a name with `aws` and `secret` in it
  (`aws_secret_access_key = ...`, `AWS_SECRET_ACCESS_KEY=...`, `"awsSecretAccessKey": "..."`). Values that can't be a random key are
  skipped: the AWS docs example key, hashes, paths, words like `TestSecretKey...`, `000...` and other repeats.
- Secrets: new rule `secret.twilio-api-key` (critical) for Twilio API keys (`SK` followed by 32 lowercase hex characters).
- Secrets: new rule `secret.digitalocean-token` (critical) for DigitalOcean tokens (`dop_v1_`, `doo_v1_` or `dor_v1_` followed by 64 lowercase hex characters).
- Secrets: new rule `secret.shopify-token` (critical) for Shopify access tokens (`shpat_`, `shpca_`, `shppa_` or `shpss_` followed by 32 hex characters).
- Secrets: new rule `secret.pypi-token` (critical) for PyPI upload tokens (`pypi-AgEIcHlwaS5vcmc` followed by 50 or more characters).
- Secrets: new rule `secret.sendgrid-key` (critical) for SendGrid API keys (`SG.`, 22 characters, a dot, then 43 characters).
- Secrets: new rule `secret.discord-webhook` (high) for Discord webhook URLs (`discord.com/api/webhooks/` or `discordapp.com/api/webhooks/`, a 17 to 20 digit id, then a token of 60 or more characters).
- Secrets: new rule `secret.slack-webhook` (high) for Slack incoming webhook URLs (`hooks.slack.com/services/T…/B…/` and a 24-character token). The docs placeholder with `T00000000` or `XXXXXXXX` is skipped.
- Config: new rule `config.tf-public-access-block` (medium) for `block_public_policy = false` or
  `restrict_public_buckets = false` in an `aws_s3_bucket_public_access_block` or `aws_s3_account_public_access_block`.
- Secrets: new rule `secret.groq-key` (critical) for Groq API keys (`gsk_` followed by 52 letters or digits).
- Code: new rule `code.open-redirect` (medium) for redirects built straight from request input (`res.redirect(req.query.next)`, `redirect(request.args.get("next"))`); a redirect to a fixed path stays unflagged.
- CLI: `--sarif-file <FILE>` writes SARIF to a file from the same scan that prints the report and sets the
  exit code. The GitHub Action uses it, so it scans (and asks OSV.dev) once instead of twice.
- Config: new rules `config.tf-public-database` (high) for `publicly_accessible = true` and `config.tf-unencrypted-storage` (medium)
  for `storage_encrypted = false` in Terraform files. `publicly_accessible = false`, `storage_encrypted = true` and commented-out lines stay unflagged.
- Config: `config.remote-script` also checks GitHub Actions workflows, so a `run:` step (or a line in a
  `run: |` block) that pipes `curl` or `wget` into a shell is reported. `curl -o file URL`, a step `name:` and a
  commented-out line are not.
- Code: `code.sql-injection` also catches Go queries built by concatenation in `db.Query`, `db.QueryRow`, `db.Exec`
  and their `Context` variants (`db.Query("SELECT * FROM t WHERE id=" + id)`). A query with a placeholder stays unflagged.
- Code: `code.ssrf` also covers Go (`http.Get`, `http.Head`, `http.Post` with `r.FormValue(...)` or `r.URL.Query().Get(...)`)
  and PHP (`file_get_contents`, `curl_init`, `fopen` with `$_GET`, `$_POST` or `$_REQUEST`). A fixed URL stays unflagged.
- Code: `code.open-redirect` now also matches a status code first, so `res.redirect(301, req.query.next)` is reported; a redirect to a fixed path stays unflagged.
- Dependencies: `uv.lock` entries whose `source` is `editable`, `virtual` or `path` (the project itself or a
  local package) are no longer counted or looked up on PyPI.
- Dependencies: `Gemfile.lock` gems from `GIT` and `PATH` sections (a git repository or a local folder) are
  no longer counted or looked up on RubyGems. Only gems in `GEM` sections are.
- Secrets: `secret.url-credentials` skips a connection string whose password is an angle-bracket placeholder
  such as `mongodb+srv://<username>:<password>@host/db`, the form MongoDB Atlas shows in its docs.
- Secrets: `secret.private-key` also finds a key written with `\n` escapes inside a string, the way a Google
  service-account JSON file stores it. The whole key body is masked in the output.
- Dependencies: `pnpm-lock.yaml` is read again. A blank line ended the `packages:` section, and
  pnpm writes one right after it, so every pnpm project reported 0 packages checked.
- Agent: new rule `agent.mcp-auto-approve` (high) for `"enableAllProjectMcpServers": true` in
  `.claude/settings*.json`, which starts every MCP server in the project's `.mcp.json` without asking about
  each one.
- CLI: `safe-anything:ignore` takes an optional list of rule ids (`// safe-anything:ignore code.weak-hash, code.eval`)
  and then silences only those rules on that line and the next. An unknown id silences nothing. A bare marker
  still silences every rule.
- CLI: `--write-baseline <file>` records the current findings (rule, path and a SHA-256 of the line, no code or
  secrets), and `--baseline <file>` hides them, wherever the line moved to, and says how many it hid, so CI can
  fail only on new findings. The action has a `baseline` input for it.
- CLI: `--sarif` writes paths from the working directory, not from the scanned folder, so
  `safe-anything app --sarif` (or the action's `path: app`) gives `app/src/x.js` and code scanning finds
  the file. The terminal and `--json` reports keep paths relative to the scanned folder.
- CLI: SARIF rules have a `fullDescription` and a `help` text (the fix, the CWE and OWASP category, and the
  link), so a GitHub code scanning alert shows the fix in its side panel. `--list-rules --json` and the MCP
  `list_rules` tool include each rule's `fix`.
- CLI: `safe-anything --help` now shows a few examples, including `safe-anything mcp`, and how to ignore a finding (`safe-anything:ignore` or `.safe-anything-ignore`).
- Secrets: new rule `secret.google-oauth-secret` (high) for Google OAuth client secrets (`GOCSPX-` followed by 28 letters, digits, `_` or `-`).
- Dependencies: `Pipfile.lock` is read, so Pipenv projects are checked against OSV.dev (`PyPI` ecosystem), `default` and `develop` packages alike. Entries from git, a path or an editable install are skipped.

Thanks to everyone who contributed to this release: @OnurrUgur, @ghozali25, @Prashaxt, @MaxonT, @gasparoff, @sniwas, @lyn1dev, @brixtonpham, @jay23606, @tridev-tej, @pethapixels-create and @PrajsRamteke.

## 1.0.2 (2026-11-23)

- README: GIFs of a real Next.js finding (a password behind `NEXT_PUBLIC_`) and of a clean scan of express.

## 1.0.1 (2026-11-22)

- README and package pages name XSS and SQL injection up front.
- Issue templates (false positive or missed finding, bug, new rule) and a pull request template.

## 1.0.0 (2026-11-22)

- First release. One command scans a repository: `safe-anything .`
- 72 rules in six families: code (SQL and command injection, XSS, eval, SSRF, path traversal,
  unsafe deserialization, weak crypto, TLS checks off, JWT `none`, template injection, debug
  mode), secrets (provider keys, private keys, passwords, credentials in URLs, `.env` files and examples, a `.gitignore` missing `.env`, secrets behind public
  env prefixes like `NEXT_PUBLIC_`),
  agent setups (skipped permissions, pre-approved shell, unpinned MCP servers, plaintext MCP
  tokens, remote MCP over HTTP, `curl | sh` in hooks and skills, prompt-injection text, credential
  file access, invisible Unicode), mobile (Android manifest, WebView, iOS ATS, tokens in plain
  storage), config (Docker, GitHub Actions, Kubernetes, Terraform, nginx) and dependencies
  (nine lockfile formats checked against OSV.dev, with the nearest fixed version).
- Every finding has a file, a line, a severity, a CWE, an OWASP category, a fix and a link to
  read more. Secrets are redacted in the output.
- Terminal report, `--json`, and `--sarif` for GitHub code scanning; `--severity`, `--fail-on`,
  `--offline`, `--include-tests`, `--list-rules`.
- `safe-anything mcp` serves `scan` and `list_rules` to AI agents over MCP (stdio), with a Claude
  Code plugin and an agent skill.
- A GitHub Action that installs the release binary, scans, and writes SARIF.
- `safe-anything:ignore` silences one line; `.safe-anything-ignore` skips paths.
