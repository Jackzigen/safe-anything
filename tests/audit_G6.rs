use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!(
            "safe-anything-g6-{}-{}-{nanos}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, body: &str) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `path:line rule` of every config finding, sorted.
fn scan(files: &[(&str, &str)]) -> Vec<String> {
    let dir = TempDir::new();
    for (rel, body) in files {
        dir.write(rel, body);
    }
    scan_dir(&dir)
}

fn scan_dir(dir: &TempDir) -> Vec<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_safe-anything"))
        .args([
            "--offline",
            "--include-tests",
            "--fail-on",
            "never",
            "--json",
        ])
        .arg(dir.path())
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let mut found: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"].as_str().unwrap().starts_with("config."))
        .map(|f| {
            format!(
                "{}:{} {}",
                f["path"].as_str().unwrap(),
                f["line"],
                f["rule"].as_str().unwrap()
            )
        })
        .collect();
    found.sort();
    found
}

fn only(found: &[String], rule: &str) -> Vec<String> {
    let mut hits: Vec<(String, usize)> = found
        .iter()
        .filter_map(|f| f.strip_suffix(&format!(" config.{rule}")))
        .map(|f| {
            let (path, line) = f.rsplit_once(':').unwrap();
            (path.to_string(), line.parse().unwrap())
        })
        .collect();
    hits.sort();
    hits.into_iter()
        .map(|(path, line)| format!("{path}:{line}"))
        .collect()
}

#[test]
fn a6_1_key_shaped_line_in_a_script_block_is_still_an_injection() {
    let wf = concat!(
        "on: push\n",
        "jobs:\n",
        "  b:\n",
        "    steps:\n",
        "      - uses: actions/github-script@v7\n",
        "        with:\n",
        "          script: |\n",
        "            await github.rest.issues.createComment({\n",
        "              body: `Thanks ${{ github.event.issue.title }}`\n",
        "            })\n",
        "      - name: x\n",
        "        env:\n",
        "          title: ${{ github.event.pull_request.title }}\n",
        "      - run: |\n",
        "          cat > x.yml <<EOT\n",
        "          title: ${{ github.event.pull_request.title }}\n",
        "          EOT\n",
    );
    let found = scan(&[(".github/workflows/a.yml", wf)]);
    assert_eq!(
        only(&found, "gha-script-injection"),
        [".github/workflows/a.yml:9", ".github/workflows/a.yml:16"],
        "{found:?}"
    );
}

#[test]
fn a6_2_pull_request_target_in_every_spelling_and_not_in_comments() {
    let found = scan(&[
        (
            ".github/workflows/a.yml",
            "on: pull_request_target\njobs: {}\n",
        ),
        (
            ".github/workflows/b.yml",
            "on:\n  - pull_request_target\njobs: {}\n",
        ),
        (
            ".github/workflows/c.yml",
            "on: [push, pull_request_target]\njobs: {}\n",
        ),
        (
            ".github/workflows/d.yml",
            "# on: [pull_request_target]\n# permissions: write-all\n# uses: a/b@main\nname: x\non: push\n",
        ),
        (
            ".github/workflows/e.yml",
            "on:\n  pull_request_target:\n    types: [opened]\n",
        ),
        (".github/workflows/f.yml", "on: \"pull_request_target\"\n"),
        (
            ".github/workflows/g.yml",
            "on: push # pull_request_target\nenv:\n  EVENT: pull_request_target\njobs:\n  a:\n    name: handle pull_request_target\n",
        ),
        (
            ".github/workflows/h.yml",
            "on: {push: {}, pull_request_target: {}}\n",
        ),
    ]);
    let mut want: Vec<String> = [
        "a.yml:1", "b.yml:2", "c.yml:1", "e.yml:2", "f.yml:1", "h.yml:1",
    ]
    .iter()
    .map(|s| format!(".github/workflows/{s}"))
    .collect();
    want.sort();
    let mut got = only(&found, "gha-pull-request-target");
    got.sort();
    assert_eq!(got, want, "{found:?}");
    assert!(only(&found, "gha-write-all").is_empty(), "{found:?}");
    assert!(only(&found, "gha-unpinned-action").is_empty(), "{found:?}");
}

#[test]
fn a6_2_write_all_and_unpinned_action_ignore_text_that_is_not_a_key() {
    let wf = concat!(
        "on: push\n",
        "permissions: write-all # broad\n",
        "jobs:\n",
        "  a:\n",
        "    name: permissions: write-all\n",
        "    steps:\n",
        "      - run: echo \"uses: a/b@main\"\n",
        "      - uses: a/b@main\n",
    );
    let found = scan(&[(".github/workflows/a.yml", wf)]);
    assert_eq!(only(&found, "gha-write-all"), [".github/workflows/a.yml:2"]);
    assert_eq!(
        only(&found, "gha-unpinned-action"),
        [".github/workflows/a.yml:8"]
    );
}

#[test]
fn a6_3_a_from_of_an_earlier_stage_is_not_an_image_pull() {
    let found = scan(&[
        (
            "d1/Dockerfile",
            "FROM --platform=$BUILDPLATFORM golang:1.22 AS builder\nRUN go build\nFROM builder\nRUN x\nFROM Builder AS final\n",
        ),
        (
            "d2/Dockerfile",
            "FROM node\nRUN x\nFROM alpine:3.19 AS node\nRUN y\n",
        ),
        ("d3/Dockerfile", "FROM node AS node\nRUN x\n"),
    ]);
    assert_eq!(
        only(&found, "docker-unpinned-image"),
        ["d2/Dockerfile:1", "d3/Dockerfile:1"]
    );
}

#[test]
fn a6_4_root_user_is_the_last_user_of_the_last_stage() {
    let found = scan(&[
        (
            "d3/Dockerfile",
            "FROM alpine:3.19 AS build\nUSER root\nRUN apk add x\nUSER app\nFROM alpine:3.19\nUSER root:root\n",
        ),
        ("d4/Dockerfile", "FROM alpine:3.19\nUSER 0:0\n"),
        ("d5/Dockerfile", "FROM alpine:3.19\nUSER root\nUSER app\n"),
        ("d6/Dockerfile", "FROM alpine:3.19\nUSER app\nUSER root\n"),
        (
            "d7/Dockerfile",
            "FROM alpine:3.19\nUSER root\nFROM alpine:3.19\nUSER app\n",
        ),
        ("d8/Dockerfile", "FROM alpine:3.19\nUSER app:root\n"),
        ("d9/Dockerfile", "FROM alpine:3.19\nUSER 0:1000\n"),
    ]);
    assert_eq!(
        only(&found, "docker-root-user"),
        [
            "d3/Dockerfile:6",
            "d4/Dockerfile:2",
            "d6/Dockerfile:3",
            "d9/Dockerfile:2"
        ]
    );
}

#[test]
fn a6_5_remote_script_across_a_line_continuation() {
    let found = scan(&[
        (
            "install.sh",
            "curl -fsSL https://x.io/i.sh \\\n  | sh\ncurl -fsSL https://x.io/i.sh |\n# comment\nsh\ncurl -fsSL https://x.io/i.sh | \\\n  sh\ncurl -fsSL https://x.io/i.sh \\\n  -o i.sh\nsh i.sh\n",
        ),
        (
            "Dockerfile",
            "FROM alpine:3.19\nRUN curl -fsSL https://x.io/i.sh | \\\n  sh\nRUN curl -fsSL https://x.io/i.sh \\\n  | sh\n",
        ),
    ]);
    assert_eq!(
        only(&found, "remote-script"),
        [
            "Dockerfile:2",
            "Dockerfile:4",
            "install.sh:1",
            "install.sh:3",
            "install.sh:6"
        ]
    );
}

#[test]
fn a6_8_large_files_are_judged_in_one_pass() {
    let dir = TempDir::new();
    let mut docker = String::new();
    for _ in 0..5_000 {
        docker.push_str("FROM node\n");
    }
    dir.write("Dockerfile", &docker);
    let mut wf = String::from("on: push\njobs:\n  a:\n    steps:\n");
    for _ in 0..5_000 {
        wf.push_str("      # ${{ github.event.pull_request.title }}\n");
    }
    dir.write(".github/workflows/a.yml", &wf);
    let start = Instant::now();
    let found = scan_dir(&dir);
    assert_eq!(only(&found, "docker-unpinned-image").len(), 5_000);
    assert!(only(&found, "gha-script-injection").is_empty());
    assert!(
        start.elapsed().as_secs() < 10,
        "scan took {:?}",
        start.elapsed()
    );
}

#[test]
fn host_settings_quoted_in_a_long_line_are_judged_in_one_pass() {
    let yaml = format!(
        "services:\n  a:\n    command: \"{}\"\n    network_mode: host\n",
        "{pid: host} ".repeat(30_000)
    );
    let start = Instant::now();
    let found = scan(&[("docker-compose.yml", &yaml)]);
    assert_eq!(only(&found, "k8s-host-access"), ["docker-compose.yml:4"]);
    assert!(
        start.elapsed().as_secs() < 10,
        "scan took {:?}",
        start.elapsed()
    );
}

#[test]
fn a6_9_terraform_open_ingress_reads_the_hcl_around_the_key() {
    let tf = concat!(
        "resource \"aws_security_group\" \"a\" {\n",
        "  ingress {\n",
        "    cidr_blocks = [\"10.0.0.0/8\", \"0.0.0.0/0\"]\n",
        "  }\n",
        "  ingress {\n",
        "    cidr_blocks = [\n",
        "      \"0.0.0.0/0\",\n",
        "    ]\n",
        "  }\n",
        "  egress {\n",
        "    cidr_blocks = [\"0.0.0.0/0\"]\n",
        "  }\n",
        "  # cidr_blocks = [\"0.0.0.0/0\"]\n",
        "  /* acl = \"public-read\" */\n",
        "  ingress {\n",
        "    cidr_blocks = [\n",
        "      # \"0.0.0.0/0\",\n",
        "      \"10.0.0.0/8\",\n",
        "    ]\n",
        "    ipv6_cidr_blocks = [\"2001:db8::/32\", \"::/0\"]\n",
        "  }\n",
        "}\n",
        "resource \"aws_s3_bucket\" \"b\" {\n",
        "  # acl = \"public-read\"\n",
        "  policy = <<EOP\n",
        "  acl = \"public-read\"\n",
        "EOP\n",
        "  acl = \"public-read\"\n",
        "}\n",
    );
    let found = scan(&[("main.tf", tf)]);
    assert_eq!(
        only(&found, "tf-open-ingress"),
        ["main.tf:3", "main.tf:6", "main.tf:20"]
    );
    assert_eq!(only(&found, "tf-public-bucket"), ["main.tf:28"]);
}

#[test]
fn a6_10_commented_out_tls_versions_are_not_reported() {
    let found = scan(&[(
        "site.conf",
        "# ssl_protocols TLSv1 TLSv1.1;\n#SSLProtocol all -SSLv3\nSSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n  # ssl_protocols SSLv3;\nssl_protocols TLSv1 TLSv1.1;\n",
    )]);
    assert_eq!(only(&found, "weak-tls-version"), ["site.conf:5"]);
}

#[test]
fn a6_10_a_plain_sslprotocol_all_is_reported() {
    let found = scan(&[(
        "ssl.conf",
        concat!(
            "SSLProtocol all\n",
            "SSLProtocol +all\n",
            "SSLProtocol \"all\"\n",
            "SSLProtocol all -SSLv3\n",
            "SSLProtocol -all +TLSv1.2 +TLSv1.3\n",
            "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n",
            "# SSLProtocol all\n",
            "SSLProxyProtocol all -SSLv3\n",
            "SSLProxyProtocol -all +TLSv1.2 +TLSv1.3\n",
            "# SSLProxyProtocol all\n",
        ),
    )]);
    assert_eq!(
        only(&found, "weak-tls-version"),
        [
            "ssl.conf:1",
            "ssl.conf:2",
            "ssl.conf:3",
            "ssl.conf:4",
            "ssl.conf:8"
        ]
    );
}

#[test]
fn a6_12_nginx_image_templates_are_read_like_conf_files() {
    let conf = concat!(
        "server {\n",
        "    listen 443 ssl;\n",
        "    server_name ${NGINX_HOST};\n",
        "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n",
        "    location /files { autoindex on; }\n",
        "}\n",
    );
    let found = scan(&[
        ("templates/default.conf.template", conf),
        ("templates/email.html.template", conf),
    ]);
    assert_eq!(
        only(&found, "weak-tls-version"),
        ["templates/default.conf.template:4"]
    );
    assert_eq!(
        only(&found, "nginx-autoindex"),
        ["templates/default.conf.template:5"]
    );
}

#[test]
fn a6_11_privileged_and_host_access_in_every_yaml_spelling() {
    let yaml = concat!(
        "spec:\n",
        "  containers:\n",
        "    - name: a\n",
        "      securityContext: {privileged: true}\n",
        "    - name: b\n",
        "      securityContext:\n",
        "        privileged: True\n",
        "    - name: c\n",
        "      securityContext:\n",
        "        privileged: \"true\"\n",
        "    - privileged: true\n",
        "    - name: d\n",
        "      securityContext:\n",
        "        privileged: false\n",
        "        # privileged: true\n",
        "    # securityContext: {privileged: true}\n",
        "  hostNetwork: true\n",
        "  hostPID: 'true'\n",
        "  - hostIPC: true\n",
        "  x: {hostNetwork: true}\n",
        "  hostNetwork: false\n",
    );
    let found = scan(&[("a.yaml", yaml)]);
    assert_eq!(
        only(&found, "privileged-container"),
        ["a.yaml:4", "a.yaml:7", "a.yaml:10", "a.yaml:11"]
    );
    assert_eq!(
        only(&found, "k8s-host-access"),
        ["a.yaml:17", "a.yaml:18", "a.yaml:19", "a.yaml:20"]
    );
}

#[test]
fn a6_12_quoted_uses_and_a_longer_ref_name() {
    let wf = concat!(
        "on: push\n",
        "jobs:\n",
        "  a:\n",
        "    steps:\n",
        "      - uses: \"evil/act@main\"\n",
        "      - uses: 'evil/act@main'\n",
        "      - uses: evil/act@main-v2\n",
        "      - uses: evil/act@mainline\n",
        "      - uses: evil/act@main # tracking\n",
        "      - uses: evil/act@v1\n",
        "      - uses: evil/act@latest\n",
    );
    let found = scan(&[(".github/workflows/a.yml", wf)]);
    assert_eq!(
        only(&found, "gha-unpinned-action"),
        [
            ".github/workflows/a.yml:5",
            ".github/workflows/a.yml:6",
            ".github/workflows/a.yml:9",
            ".github/workflows/a.yml:11"
        ]
    );
}

#[test]
fn a6_13_dockerfile_names_and_secret_env_forms() {
    let docker = concat!(
        "FROM alpine:3.19\n",
        "ARG NPM_TOKEN\n",
        "  RUN echo hi\n",
        "ENV A=1 API_KEY=abc123\n",
        "ARG GH_TOKEN=${GH_TOKEN}\n",
        "ENV DB_PASSWORD hunter2\n",
        "ENV X=1 \\\n",
        "    SECRET_KEY=abc\n",
        "ENV EMPTY_TOKEN=\"\"\n",
        "ENV QUOTED_TOKEN=\"$QUOTED_TOKEN\"\n",
        "ENV DB_PASS=hunter2hunter2\n",
        "ENV ADMIN_PWD hunter2hunter2\n",
        "ENV PASSENGER_APP_ENV=production\n",
        "ENV DB_PASS=$DB_PASS\n",
    );
    let found = scan(&[
        ("Dockerfile", docker),
        ("Dockerfile-prod", "FROM ubuntu\n"),
        ("Dockerfile_dev", "FROM ubuntu\n"),
        ("Dockerfile-notes.md", "FROM ubuntu\n"),
        ("dockerfile_test.go", "FROM ubuntu\n"),
    ]);
    assert_eq!(
        only(&found, "docker-secret-env"),
        [
            "Dockerfile:4",
            "Dockerfile:6",
            "Dockerfile:7",
            "Dockerfile:11",
            "Dockerfile:12"
        ]
    );
    assert_eq!(
        only(&found, "docker-unpinned-image"),
        ["Dockerfile-prod:1", "Dockerfile_dev:1"]
    );
}
