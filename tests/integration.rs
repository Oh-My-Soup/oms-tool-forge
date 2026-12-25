//! Comprehensive offline mock HTTP integration tests for `oms-tool-forge`.
//!
//! Exercises:
//! - Real local `tokio::net::TcpListener` mock GitHub & GitLab API servers
//! - Real `ScopedHttpCredentialBroker` (`reqwest` `rustls-tls`, `RedirectPolicy::DenyAll`,
//!   `LiveEpochFence`, `StreamingLiteralRedactor`)
//! - Full GitHub & GitLab issue, PR/MR, diff, repo/file/commit, and CI operations
//! - Brokered credential injection, cross-origin secret isolation, and error/Debug redaction
//! - Redirect denial, SSRF IP / metadata / IPv4-mapped IPv6 / unallowlisted origin blocking
//! - Custom Enterprise / self-hosted allowlisted origins (including `/api/v3` and `/gitlab/api/v4`)
//! - Replay-safe bounded retries via `oms-provider-support::retry` (reads retry, mutations never)
//! - Bounded pagination, untrusted `Link` URL immunity, and UTF-8-safe output truncation

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use oms_contracts::{
    ArtifactDigest, AuthorizationBinding, BranchId, CapabilityEpoch, CapabilitySpec, ContentBlock,
    ContentDigest, LeaseEpoch, LogicalCallId, NetworkProtocol, PolicyEpoch, RedirectPolicy,
    SecretHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_provider_support::retry::RetryPolicy;
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, FixedClock, ProgressReporter, SdkError,
    Tool, ToolExecutionContext,
};
use oms_security_runtime::{LiveEpochFence, ScopedHttpCredentialBroker, StreamingLiteralRedactor};
use oms_tool_forge::{
    AllowedForgeOrigin, ForgeError, ForgeHostViolationKind, ForgeHttpMethod, ForgeOriginPolicy,
    ForgeRequest, ForgeTransport, GitHubConfig, GitHubRepoRef, GitHubTool, GitLabConfig,
    GitLabProjectRef, GitLabTool, InstantRetrySleeper, PaginationLimits, SecretBinding,
    StaticDnsResolver, TruncationLimits, github_broker_secret_entry, gitlab_broker_secret_entry,
    validate_forge_ip,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

// ============================================================================
// Offline Local TCP Mock HTTP Server Helper
// ============================================================================

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

struct MockReply {
    status_line: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockReply {
    fn json(status_line: &'static str, value: &Value) -> Self {
        Self {
            status_line,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(value).unwrap(),
        }
    }

    fn text(status_line: &'static str, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status_line,
            headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
            body: body.into(),
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

type MockHandler = Arc<dyn Fn(&RecordedHttpRequest) -> MockReply + Send + Sync>;

async fn spawn_mock_server(
    handler: MockHandler,
) -> (
    String,
    Arc<Mutex<Vec<RecordedHttpRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = listener.accept().await else {
                break;
            };
            let route = Arc::clone(&handler);
            let log = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 2048];
                let mut header_end = None;
                let mut content_length = 0usize;

                while buf.len() < 256 * 1024 {
                    let Ok(read_n) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read_n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..read_n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|win| win == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            for line in head.lines().skip(1) {
                                if let Some((name, val)) = line.split_once(':') {
                                    if name.trim().eq_ignore_ascii_case("content-length") {
                                        content_length = val.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if buf.len() >= end + content_length {
                            break;
                        }
                    }
                }

                let Some(end) = header_end else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..end - 4]);
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or_default();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let target = parts.next().unwrap_or("/").to_owned();

                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((name, val)) = line.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
                    }
                }
                let body_end = (end + content_length).min(buf.len());
                let body = String::from_utf8_lossy(&buf[end..body_end]).into_owned();
                let req = RecordedHttpRequest {
                    method,
                    target,
                    headers,
                    body,
                };
                log.lock().unwrap().push(req.clone());

                let reply = route(&req);
                let mut raw = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    reply.status_line,
                    reply.body.len()
                );
                for (name, val) in &reply.headers {
                    raw.push_str(name);
                    raw.push_str(": ");
                    raw.push_str(val);
                    raw.push_str("\r\n");
                }
                raw.push_str("\r\n");

                if socket.write_all(raw.as_bytes()).await.is_err() {
                    return;
                }
                if socket.write_all(&reply.body).await.is_err() {
                    return;
                }
                if socket.shutdown().await.is_err() {}
            });
        }
    });

    (base_url, recorded, handle)
}

fn mock_ctx() -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("forge tool uses no host fs")),
        progress: ProgressReporter::noop(LogicalCallId::initial()),
        cancel: CancelSignal::never(),
        earlier_settled: EarlierSettled::default(),
    }
}

fn mock_invocation(tool_id: &str, args: Value) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

fn output_text(output: &oms_contracts::ToolOutput) -> &str {
    match output.content_blocks.first() {
        Some(ContentBlock::Text { text }) => text.as_str(),
        other => panic!("expected text content block, got {other:?}"),
    }
}

// ============================================================================
// GitHub Integration Tests
// ============================================================================

#[tokio::test]
async fn github_issue_lifecycle_lists_gets_creates_comments_and_closes_with_brokered_bearer_auth() {
    let raw_token = "ghp_SecretGitHubTestToken9876543210";
    let expected_auth = format!("Bearer {raw_token}");
    let expected_auth_srv = expected_auth.clone();

    let (base_url, recorded, server) = spawn_mock_server(Arc::new(move |req| {
        if req.headers.get("authorization").map(String::as_str) != Some(expected_auth_srv.as_str()) {
            return MockReply::json("401 Unauthorized", &json!({ "message": "bad credentials" }));
        }
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", path) if path.starts_with("/repos/acme/widget/issues?") => MockReply::json(
                "200 OK",
                &json!([
                    {
                        "number": 10,
                        "title": "Fix race condition",
                        "state": "open",
                        "user": { "login": "alice" },
                        "labels": [{ "name": "bug" }],
                        "html_url": "https://github.com/acme/widget/issues/10"
                    },
                    {
                        "number": 11,
                        "title": "PR mixed into issues endpoint",
                        "state": "open",
                        "pull_request": { "url": "https://api.github.com/repos/acme/widget/pulls/11" }
                    }
                ]),
            ),
            ("GET", "/repos/acme/widget/issues/10") => MockReply::json(
                "200 OK",
                &json!({
                    "number": 10,
                    "title": "Fix race condition",
                    "state": "open",
                    "body": "Detailed repro steps.",
                    "user": { "login": "alice" },
                    "labels": [{ "name": "bug" }],
                    "html_url": "https://github.com/acme/widget/issues/10"
                }),
            ),
            ("GET", path) if path.starts_with("/repos/acme/widget/issues/10/comments") => {
                MockReply::json(
                    "200 OK",
                    &json!([{
                        "id": 9001,
                        "body": "Confirmed on Linux.",
                        "user": { "login": "bob" },
                        "created_at": "2026-12-24T10:00:00Z"
                    }]),
                )
            }
            ("POST", "/repos/acme/widget/issues") => MockReply::json(
                "201 Created",
                &json!({
                    "number": 42,
                    "title": "Add forge tools",
                    "state": "open",
                    "html_url": "https://github.com/acme/widget/issues/42"
                }),
            ),
            ("POST", "/repos/acme/widget/issues/42/comments") => MockReply::json(
                "201 Created",
                &json!({
                    "id": 9002,
                    "body": "Shipped in main.",
                    "html_url": "https://github.com/acme/widget/issues/42#issuecomment-9002"
                }),
            ),
            ("PATCH", "/repos/acme/widget/issues/42") => MockReply::json(
                "200 OK",
                &json!({
                    "number": 42,
                    "title": "Add forge tools",
                    "state": "closed",
                    "state_reason": "completed",
                    "html_url": "https://github.com/acme/widget/issues/42"
                }),
            ),
            other => MockReply::json("404 Not Found", &json!({ "unexpected": format!("{other:?}") })),
        }
    }))
    .await;

    let broker = Arc::new(
        ScopedHttpCredentialBroker::new(LiveEpochFence::initial())
            .unwrap()
            .with_redactor(StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap())
            .unwrap(),
    );
    let handle = SecretHandleId::new("gh-main-token").unwrap();
    broker
        .register_secret(
            github_broker_secret_entry(handle.clone(), raw_token, vec![base_url.clone()]).unwrap(),
        )
        .unwrap();

    let origin = AllowedForgeOrigin::for_local_test(
        &base_url,
        "",
        Some(SecretBinding::github_bearer(handle)),
    )
    .unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin));
    let tool = GitHubTool::with_scoped_broker(broker, config);

    // Zero raw tokens in Debug output of tool or config (`R19`, `CS-54`).
    assert!(!format!("{tool:?}").contains(raw_token));

    // issue_list filters out PR items mixed into GitHub's `/issues` endpoint.
    let list_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "issue_list", "repo": "acme/widget", "state": "open", "labels": ["bug"] }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let list_text = output_text(&list_out);
    assert!(
        list_text.contains("#10 [open] Fix race condition"),
        "{list_text}"
    );
    assert!(
        !list_text.contains("#11"),
        "PR should be excluded from issue_list"
    );
    assert_eq!(list_out.details_json["issues"].as_array().unwrap().len(), 1);

    // issue_get returns issue body + comments.
    let get_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "issue_get", "repo": "acme/widget", "issue_number": 10 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let get_text = output_text(&get_out);
    assert!(get_text.contains("Detailed repro steps."), "{get_text}");
    assert!(get_text.contains("Confirmed on Linux."), "{get_text}");

    // issue_create
    let create_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "issue_create",
                    "repo": "acme/widget",
                    "title": "Add forge tools",
                    "body": "Track structured forge tools",
                    "labels": ["enhancement"]
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&create_out).contains("#42"));

    // issue_comment
    let comment_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "issue_comment",
                    "repo": "acme/widget",
                    "issue_number": 42,
                    "body": "Working on it."
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&comment_out).contains("9002"));

    // issue_close (with closing comment + state_reason)
    let close_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "issue_close",
                    "repo": "acme/widget",
                    "issue_number": 42,
                    "body": "Closing after merge.",
                    "state_reason": "completed"
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&close_out).contains("State: closed"));
    assert!(output_text(&close_out).contains("State reason: completed"));

    let requests = recorded.lock().unwrap();
    assert!(requests.len() >= 6);
    assert!(
        requests
            .iter()
            .any(|req| req.method == "POST" && req.body.contains("Add forge tools"))
    );
    assert!(
        requests
            .iter()
            .any(|req| req.method == "PATCH" && req.body.contains("\"state\":\"closed\""))
    );
    assert!(
        requests
            .iter()
            .all(|req| req.headers.get("authorization").map(String::as_str)
                == Some(expected_auth.as_str()))
    );
    server.abort();
}

#[tokio::test]
async fn github_pull_request_lifecycle_lists_gets_diffs_creates_comments_and_reviews() {
    let sample_diff = concat!(
        "diff --git a/src/lib.rs b/src/lib.rs\n",
        "--- a/src/lib.rs\n",
        "+++ b/src/lib.rs\n",
        "@@ -1,2 +1,3 @@\n",
        " pub fn hello() {}\n",
        "+pub fn forge() {}\n",
        "diff --git a/README.md b/README.md\n",
        "--- a/README.md\n",
        "+++ b/README.md\n",
        "@@ -1 +1 @@\n",
        "-old\n",
        "+new\n",
    );

    let (base_url, _recorded, server) = spawn_mock_server(Arc::new(move |req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", path) if path.starts_with("/repos/acme/widget/pulls?") => MockReply::json(
                "200 OK",
                &json!([{
                    "number": 7,
                    "title": "Implement GitHub forge tool",
                    "state": "open",
                    "draft": false,
                    "user": { "login": "alice" },
                    "head": { "ref": "feat/forge", "sha": "abcdef123456" },
                    "base": { "ref": "main", "sha": "111111222222" },
                    "html_url": "https://github.com/acme/widget/pull/7"
                }]),
            ),
            ("GET", "/repos/acme/widget/pulls/7") => {
                if req.headers.get("accept").map(String::as_str)
                    == Some("application/vnd.github.v3.diff")
                {
                    MockReply::text("200 OK", "text/plain", sample_diff.as_bytes().to_vec())
                } else {
                    MockReply::json(
                        "200 OK",
                        &json!({
                            "number": 7,
                            "title": "Implement GitHub forge tool",
                            "state": "open",
                            "draft": false,
                            "merged": false,
                            "mergeable_state": "clean",
                            "body": "Adds structured REST API support.",
                            "user": { "login": "alice" },
                            "head": { "ref": "feat/forge", "sha": "abcdef123456" },
                            "base": { "ref": "main" },
                            "additions": 2,
                            "deletions": 1,
                            "html_url": "https://github.com/acme/widget/pull/7"
                        }),
                    )
                }
            }
            ("GET", path) if path.starts_with("/repos/acme/widget/pulls/7/files") => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "filename": "src/lib.rs", "status": "modified", "additions": 1, "deletions": 0 }]),
                )
            }
            ("GET", path) if path.starts_with("/repos/acme/widget/pulls/7/reviews") => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "id": 501, "state": "APPROVED", "body": "LGTM", "user": { "login": "carol" } }]),
                )
            }
            ("GET", path) if path.starts_with("/repos/acme/widget/issues/7/comments") => {
                MockReply::json("200 OK", &json!([]))
            }
            ("GET", path) if path.starts_with("/repos/acme/widget/pulls/7/comments") => {
                MockReply::json(
                    "200 OK",
                    &json!([{
                        "id": 601,
                        "path": "src/lib.rs",
                        "line": 2,
                        "body": "Nice helper",
                        "user": { "login": "carol" }
                    }]),
                )
            }
            ("POST", "/repos/acme/widget/pulls") => MockReply::json(
                "201 Created",
                &json!({
                    "number": 8,
                    "title": "Follow-up PR",
                    "state": "open",
                    "html_url": "https://github.com/acme/widget/pull/8"
                }),
            ),
            ("POST", "/repos/acme/widget/issues/7/comments") => MockReply::json(
                "201 Created",
                &json!({ "id": 701, "body": "General PR comment" }),
            ),
            ("POST", "/repos/acme/widget/pulls/7/comments") => MockReply::json(
                "201 Created",
                &json!({ "id": 702, "path": "src/lib.rs", "line": 2, "body": "Inline nit" }),
            ),
            ("POST", "/repos/acme/widget/pulls/7/reviews") => MockReply::json(
                "200 OK",
                &json!({ "id": 801, "state": "APPROVED", "body": "Ship it" }),
            ),
            other => MockReply::json("404 Not Found", &json!({ "unexpected": format!("{other:?}") })),
        }
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "", None).unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin));
    let transport = Arc::new(ForgeTransport::unauthenticated(
        config.origin_policy.clone(),
    ));
    let tool = GitHubTool::new(transport, config);

    let pr_list = tool
        .execute(
            mock_invocation("github", json!({ "op": "pr_list", "repo": "acme/widget" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&pr_list).contains("#7 [open] Implement GitHub forge tool"));

    let pr_get = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "pr_get", "repo": "acme/widget", "pr_number": 7 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let get_txt = output_text(&pr_get);
    assert!(
        get_txt.contains("src/lib.rs [modified] (+1 -0)"),
        "{get_txt}"
    );
    assert!(get_txt.contains("@carol [APPROVED]: LGTM"), "{get_txt}");
    assert!(get_txt.contains("src/lib.rs:2"), "{get_txt}");

    // Path-filtered diff includes only `src/lib.rs`.
    let pr_diff = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "pr_diff", "repo": "acme/widget", "pr_number": 7, "path": "src/lib.rs" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let diff_txt = output_text(&pr_diff);
    assert!(diff_txt.contains("+pub fn forge() {}"), "{diff_txt}");
    assert!(!diff_txt.contains("README.md"), "{diff_txt}");

    let pr_create = tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "pr_create",
                    "repo": "acme/widget",
                    "title": "Follow-up PR",
                    "head": "feat/next",
                    "base": "main",
                    "draft": true
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&pr_create).contains("#8"));

    let pr_comment_general = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "pr_comment", "repo": "acme/widget", "pr_number": 7, "body": "General PR comment" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(pr_comment_general.details_json["mode"], "issue_comment");

    let pr_comment_inline = tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "pr_comment",
                    "repo": "acme/widget",
                    "pr_number": 7,
                    "path": "src/lib.rs",
                    "line": 2,
                    "commit_id": "abcdef123456",
                    "body": "Inline nit"
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(pr_comment_inline.details_json["mode"], "inline");

    let pr_review = tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "pr_review",
                    "repo": "acme/widget",
                    "pr_number": 7,
                    "review_event": "APPROVE",
                    "body": "Ship it"
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&pr_review).contains("Review [APPROVE]"));
    server.abort();
}

#[tokio::test]
async fn github_pr_diff_falls_back_to_paginated_files_api_on_http_not_acceptable() {
    let (base_url, _recorded, server) = spawn_mock_server(Arc::new(|req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/repos/acme/big/pulls/99") => MockReply::json(
                "406 Not Acceptable",
                &json!({ "message": "Sorry, the diff exceeded the maximum number of lines (20000)." }),
            ),
            ("GET", path) if path.starts_with("/repos/acme/big/pulls/99/files") => MockReply::json(
                "200 OK",
                &json!([{
                    "filename": "src/big.rs",
                    "status": "added",
                    "additions": 1,
                    "deletions": 0,
                    "patch": "@@ -0,0 +1 @@\n+pub const BIG: usize = 1;"
                }]),
            ),
            other => MockReply::json("404 Not Found", &json!({ "unexpected": format!("{other:?}") })),
        }
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "", None).unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin));
    let transport = Arc::new(ForgeTransport::unauthenticated(
        config.origin_policy.clone(),
    ));
    let tool = GitHubTool::new(transport, config);

    let out = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "pr_diff", "repo": "acme/big", "pr_number": 99 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(out.details_json["used_files_fallback"], true);
    assert!(output_text(&out).contains("+pub const BIG: usize = 1;"));
    server.abort();
}

#[tokio::test]
async fn github_repo_file_directory_commit_and_ci_metadata_operations_work_end_to_end() {
    let encoded_src = STANDARD.encode("line one\nline two\nline three\nline four\n");
    let encoded_bin = STANDARD.encode(b"\x00\x01\x02binary");

    let (base_url, _recorded, server) = spawn_mock_server(Arc::new(move |req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/repos/acme/widget") => MockReply::json(
                "200 OK",
                &json!({
                    "full_name": "acme/widget",
                    "description": "Fast Rust widget",
                    "visibility": "public",
                    "default_branch": "main",
                    "language": "Rust",
                    "stargazers_count": 120,
                    "forks_count": 14,
                    "topics": ["rust", "oms"],
                    "license": { "spdx_id": "MIT" },
                    "html_url": "https://github.com/acme/widget"
                }),
            ),
            ("GET", path) if path.starts_with("/repos/acme/widget/contents/src/lib.rs") => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "name": "lib.rs",
                        "path": "src/lib.rs",
                        "type": "file",
                        "sha": "abc123",
                        "size": 37,
                        "encoding": "base64",
                        "content": encoded_src
                    }),
                )
            }
            ("GET", path) if path.starts_with("/repos/acme/widget/contents/assets/logo.bin") => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "name": "logo.bin",
                        "path": "assets/logo.bin",
                        "type": "file",
                        "size": 9,
                        "encoding": "base64",
                        "content": encoded_bin
                    }),
                )
            }
            ("GET", "/repos/acme/widget/contents/src") => MockReply::json(
                "200 OK",
                &json!([
                    { "name": "lib.rs", "path": "src/lib.rs", "type": "file" },
                    { "name": "sub", "path": "src/sub", "type": "dir" }
                ]),
            ),
            ("GET", path) if path.starts_with("/repos/acme/widget/commits?") => MockReply::json(
                "200 OK",
                &json!([{
                    "sha": "1234567890abcdef1234567890abcdef12345678",
                    "author": { "login": "alice" },
                    "commit": { "message": "feat: initial commit\n\nbody", "author": { "date": "2026-12-24T00:00:00Z" } }
                }]),
            ),
            ("GET", "/repos/acme/widget/commits/1234567890") => MockReply::json(
                "200 OK",
                &json!({
                    "sha": "1234567890abcdef1234567890abcdef12345678",
                    "author": { "login": "alice" },
                    "commit": { "message": "feat: initial commit" },
                    "stats": { "additions": 20, "deletions": 2, "total": 22 },
                    "files": [{ "filename": "src/lib.rs", "status": "added", "additions": 20, "deletions": 0 }]
                }),
            ),
            ("GET", path) if path.starts_with("/repos/acme/widget/actions/runs?") => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "total_count": 1,
                        "workflow_runs": [{
                            "id": 555,
                            "name": "CI",
                            "status": "completed",
                            "conclusion": "failure",
                            "head_branch": "main",
                            "head_sha": "1234567890abcdef",
                            "event": "push"
                        }]
                    }),
                )
            }
            ("GET", "/repos/acme/widget/actions/runs/555") => MockReply::json(
                "200 OK",
                &json!({
                    "id": 555,
                    "name": "CI",
                    "status": "completed",
                    "conclusion": "failure",
                    "head_branch": "main",
                    "head_sha": "1234567890abcdef"
                }),
            ),
            ("GET", path) if path.starts_with("/repos/acme/widget/actions/runs/555/jobs") => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "total_count": 1,
                        "jobs": [{
                            "id": 901,
                            "name": "cargo test",
                            "status": "completed",
                            "conclusion": "failure",
                            "steps": [
                                { "number": 1, "name": "Checkout", "status": "completed", "conclusion": "success" },
                                { "number": 2, "name": "Run tests", "status": "completed", "conclusion": "failure" }
                            ]
                        }]
                    }),
                )
            }
            ("GET", path)
                if path.starts_with("/repos/acme/widget/commits/1234567890/check-runs") =>
            {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "total_count": 1,
                        "check_runs": [{ "id": 1, "name": "clippy", "status": "completed", "conclusion": "success" }]
                    }),
                )
            }
            ("GET", "/repos/acme/widget/commits/1234567890/status") => MockReply::json(
                "200 OK",
                &json!({
                    "state": "success",
                    "total_count": 1,
                    "statuses": [{ "context": "ci/build", "state": "success", "description": "Passed" }]
                }),
            ),
            other => MockReply::json("404 Not Found", &json!({ "unexpected": format!("{other:?}") })),
        }
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "", None).unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin));
    let transport = Arc::new(ForgeTransport::unauthenticated(
        config.origin_policy.clone(),
    ));
    let tool = GitHubTool::new(transport, config);

    let repo_out = tool
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/widget" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&repo_out).contains("License: MIT"));
    assert!(output_text(&repo_out).contains("Stars: 120"));

    // Text file with `:2-3` line window.
    let file_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "file_get", "repo": "acme/widget", "path": "src/lib.rs:2-3", "ref": "main" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let file_txt = output_text(&file_out);
    assert!(file_txt.contains("2|line two\n3|line three"), "{file_txt}");
    assert!(!file_txt.contains("1|line one"), "{file_txt}");

    // Binary file safely withheld.
    let bin_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "file_get", "repo": "acme/widget", "path": "assets/logo.bin" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(bin_out.details_json["is_binary"], true);
    assert!(output_text(&bin_out).contains("Binary file"));

    // Directory listing.
    let dir_out = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "file_get", "repo": "acme/widget", "path": "src" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(dir_out.details_json["kind"], "directory");
    assert!(output_text(&dir_out).contains("- [dir] sub/"));

    // Commits.
    let commit_list = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "commit_list", "repo": "acme/widget" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&commit_list).contains("`1234567890` feat: initial commit"));

    let commit_get = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "commit_get", "repo": "acme/widget", "ref": "1234567890" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&commit_get).contains("Stats: +20 -2 (22 total)"));

    // CI runs, run details + failing steps, and commit status checks.
    let ci_runs = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_runs", "repo": "acme/widget", "branch": "main" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&ci_runs).contains("Run #555 [completed/failure] CI"));

    let ci_run_get = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_run_get", "repo": "acme/widget", "run_id": 555 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let run_txt = output_text(&ci_run_get);
    assert!(run_txt.contains("cargo test"), "{run_txt}");
    assert!(run_txt.contains("step [failure] Run tests"), "{run_txt}");

    let ci_checks = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_checks", "repo": "acme/widget", "ref": "1234567890" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let checks_txt = output_text(&ci_checks);
    assert!(
        checks_txt.contains("[completed/success] clippy"),
        "{checks_txt}"
    );
    assert!(checks_txt.contains("[success] ci/build"), "{checks_txt}");

    server.abort();
}

// ============================================================================
// GitLab Integration Tests
// ============================================================================

#[tokio::test]
async fn gitlab_issue_lifecycle_encodes_nested_group_paths_and_injects_private_token() {
    let raw_token = "glpat-SecretGitLabToken1122334455";
    let expected_token = raw_token.to_owned();
    let encoded_proj = "acme%2Fplatform%2Fbackend";

    let (base_url, recorded, server) = spawn_mock_server(Arc::new(move |req| {
        if req.headers.get("private-token").map(String::as_str) != Some(expected_token.as_str()) {
            return MockReply::json("401 Unauthorized", &json!({ "message": "401 Unauthorized" }));
        }
        let prefix = format!("/api/v4/projects/{encoded_proj}");
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", path) if path.starts_with(&format!("{prefix}/issues?")) => MockReply::json(
                "200 OK",
                &json!([{
                    "iid": 3,
                    "title": "Harden broker",
                    "state": "opened",
                    "author": { "username": "dana", "name": "Dana" },
                    "labels": ["security"],
                    "web_url": "https://gitlab.example/acme/platform/backend/-/issues/3"
                }]),
            ),
            ("GET", path) if path == format!("{prefix}/issues/3") => MockReply::json(
                "200 OK",
                &json!({
                    "iid": 3,
                    "title": "Harden broker",
                    "state": "opened",
                    "description": "Verify private-token isolation.",
                    "author": { "username": "dana" }
                }),
            ),
            ("GET", path) if path.starts_with(&format!("{prefix}/issues/3/notes")) => {
                MockReply::json(
                    "200 OK",
                    &json!([
                        { "id": 1, "body": "changed label", "system": true },
                        { "id": 2, "body": "Looks solid.", "system": false, "author": { "username": "eli" } }
                    ]),
                )
            }
            ("POST", path) if path == format!("{prefix}/issues") => MockReply::json(
                "201 Created",
                &json!({ "iid": 4, "title": "New GL issue", "state": "opened" }),
            ),
            ("POST", path) if path == format!("{prefix}/issues/4/notes") => MockReply::json(
                "201 Created",
                &json!({ "id": 99, "body": "Closing note" }),
            ),
            ("PUT", path) if path == format!("{prefix}/issues/4") => MockReply::json(
                "200 OK",
                &json!({ "iid": 4, "title": "New GL issue", "state": "closed" }),
            ),
            other => MockReply::json("404 Not Found", &json!({ "unexpected": format!("{other:?}") })),
        }
    }))
    .await;

    let broker = Arc::new(
        ScopedHttpCredentialBroker::new(LiveEpochFence::initial())
            .unwrap()
            .with_redactor(StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap())
            .unwrap(),
    );
    let handle = SecretHandleId::new("gl-main-token").unwrap();
    broker
        .register_secret(
            gitlab_broker_secret_entry(handle.clone(), raw_token, vec![base_url.clone()]).unwrap(),
        )
        .unwrap();

    let origin = AllowedForgeOrigin::for_local_test(
        &base_url,
        "/api/v4",
        Some(SecretBinding::gitlab_private_token(handle)),
    )
    .unwrap();
    let config = GitLabConfig::new(ForgeOriginPolicy::new(origin));
    let tool = GitLabTool::with_scoped_broker(broker, config);
    assert!(!format!("{tool:?}").contains(raw_token));

    let list_out = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "issue_list", "project": "acme/platform/backend" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&list_out).contains("#3 [opened] Harden broker"));

    let get_out = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "issue_get", "project": "acme/platform/backend", "issue_iid": 3 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let get_txt = output_text(&get_out);
    assert!(get_txt.contains("Looks solid."), "{get_txt}");
    assert!(
        !get_txt.contains("changed label"),
        "system note should be filtered from text"
    );

    let created = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "issue_create", "project": "acme/platform/backend", "title": "New GL issue", "body": "Details" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&created).contains("#4"));

    let commented = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "issue_comment", "project": "acme/platform/backend", "issue_iid": 4, "body": "Noted" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&commented).contains("Note ID: 99"));

    let closed = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "issue_close", "project": "acme/platform/backend", "issue_iid": 4, "body": "Done" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&closed).contains("State: closed"));

    let requests = recorded.lock().unwrap();
    assert!(
        requests
            .iter()
            .all(|req| { req.headers.get("private-token").map(String::as_str) == Some(raw_token) })
    );
    server.abort();
}

#[tokio::test]
async fn gitlab_mr_repo_file_commit_and_ci_operations_strip_ansi_and_handle_reviews() {
    let encoded_rs = STANDARD.encode("fn alpha() {}\nfn beta() {}\nfn gamma() {}\n");
    let raw_job_trace = concat!(
        "\x1b[0Ksection_start:1700000:step_script\r",
        "\x1b[32mRunning cargo test\x1b[0m\r\n",
        "test line 1\n",
        "test line 2\n",
        "test line 3\n",
        "\x1b[0Ksection_end:1700000:step_script\r",
        "\x1b[31mFAILED: assertion failed\x1b[0m\n"
    );

    let (base_url, _recorded, server) = spawn_mock_server(Arc::new(move |req| {
        let proj = "/api/v4/projects/team%2Fapp";
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", path) if path == proj => MockReply::json(
                "200 OK",
                &json!({
                    "path_with_namespace": "team/app",
                    "description": "GitLab service",
                    "visibility": "private",
                    "default_branch": "main",
                    "star_count": 9,
                    "forks_count": 2,
                    "topics": ["rust"]
                }),
            ),
            ("GET", path) if path.starts_with(&format!("{proj}/merge_requests?")) => MockReply::json(
                "200 OK",
                &json!([{
                    "iid": 12,
                    "title": "Add CI checks",
                    "state": "opened",
                    "source_branch": "feat/ci",
                    "target_branch": "main",
                    "author": { "username": "dev" }
                }]),
            ),
            ("GET", path) if path == format!("{proj}/merge_requests/12") => MockReply::json(
                "200 OK",
                &json!({
                    "iid": 12,
                    "title": "Add CI checks",
                    "state": "opened",
                    "source_branch": "feat/ci",
                    "target_branch": "main",
                    "detailed_merge_status": "mergeable",
                    "has_conflicts": false,
                    "diff_refs": { "base_sha": "aaa", "start_sha": "bbb", "head_sha": "ccc" },
                    "head_pipeline": { "id": 700, "status": "failed" }
                }),
            ),
            ("GET", path) if path == format!("{proj}/merge_requests/12/approvals") => {
                MockReply::json(
                    "200 OK",
                    &json!({ "approvals_required": 1, "approved_by": [{ "user": { "username": "lead" } }] }),
                )
            }
            ("GET", path) if path.starts_with(&format!("{proj}/merge_requests/12/discussions")) => {
                MockReply::json(
                    "200 OK",
                    &json!([{
                        "id": "disc12345678",
                        "notes": [{
                            "id": 31,
                            "body": "Please add bounds test",
                            "author": { "username": "lead" },
                            "resolvable": true,
                            "resolved": false
                        }]
                    }]),
                )
            }
            ("GET", path) if path.starts_with(&format!("{proj}/merge_requests/12/diffs")) => {
                MockReply::json(
                    "200 OK",
                    &json!([{
                        "old_path": "src/main.rs",
                        "new_path": "src/main.rs",
                        "diff": "@@ -1 +1,2 @@\n fn main() {}\n+// added\n"
                    }]),
                )
            }
            ("POST", path) if path == format!("{proj}/merge_requests") => MockReply::json(
                "201 Created",
                &json!({ "iid": 13, "title": "Draft: New MR", "state": "opened", "draft": true }),
            ),
            ("POST", path) if path == format!("{proj}/merge_requests/12/notes") => {
                MockReply::json("201 Created", &json!({ "id": 401, "body": "Thanks" }))
            }
            ("POST", path) if path == format!("{proj}/merge_requests/12/approve") => {
                MockReply::json("201 Created", &json!({ "approved": true }))
            }
            ("POST", path) if path == format!("{proj}/merge_requests/12/discussions") => {
                MockReply::json("201 Created", &json!({ "id": "disc99999999", "notes": [] }))
            }
            ("PUT", path) if path == format!("{proj}/merge_requests/12/discussions/disc12345678") => {
                MockReply::json("200 OK", &json!({ "id": "disc12345678", "notes": [] }))
            }
            ("GET", path) if path.starts_with(&format!("{proj}/repository/files/src%2Fmain.rs")) => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "file_path": "src/main.rs",
                        "ref": "main",
                        "size": 41,
                        "encoding": "base64",
                        "content": encoded_rs
                    }),
                )
            }
            ("GET", path) if path.starts_with(&format!("{proj}/repository/files/src")) => {
                MockReply::json("404 Not Found", &json!({ "message": "404 File Not Found" }))
            }
            ("GET", path) if path.starts_with(&format!("{proj}/repository/tree")) => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "name": "main.rs", "path": "src/main.rs", "type": "blob" }]),
                )
            }
            ("GET", path) if path.starts_with(&format!("{proj}/repository/commits?")) => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "id": "deadbeef1234", "short_id": "deadbeef", "title": "Initial", "author_name": "Dev" }]),
                )
            }
            ("GET", path) if path.starts_with(&format!("{proj}/repository/commits/deadbeef?")) => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "id": "deadbeef1234",
                        "title": "Initial",
                        "message": "Initial commit",
                        "stats": { "additions": 10, "deletions": 0, "total": 10 }
                    }),
                )
            }
            ("GET", path) if path.starts_with(&format!("{proj}/pipelines?")) => MockReply::json(
                "200 OK",
                &json!([{ "id": 700, "ref": "feat/ci", "sha": "deadbeef1234", "status": "failed" }]),
            ),
            ("GET", path) if path == format!("{proj}/pipelines/700") => MockReply::json(
                "200 OK",
                &json!({ "id": 700, "ref": "feat/ci", "sha": "deadbeef1234", "status": "failed", "duration": 42.0 }),
            ),
            ("GET", path) if path.starts_with(&format!("{proj}/pipelines/700/jobs")) => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "id": 8801, "name": "unit-tests", "stage": "test", "status": "failed", "failure_reason": "script_failure" }]),
                )
            }
            ("GET", path) if path.starts_with(&format!("{proj}/pipelines/700/bridges")) => {
                MockReply::json("200 OK", &json!([]))
            }
            ("GET", path) if path == format!("{proj}/jobs/8801") => MockReply::json(
                "200 OK",
                &json!({ "id": 8801, "name": "unit-tests", "stage": "test", "status": "failed", "ref": "feat/ci" }),
            ),
            ("GET", path) if path == format!("{proj}/jobs/8801/trace") => {
                MockReply::text("200 OK", "text/plain", raw_job_trace.as_bytes().to_vec())
            }
            other => MockReply::json("404 Not Found", &json!({ "unexpected": format!("{other:?}") })),
        }
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "/api/v4", None).unwrap();
    let config = GitLabConfig::new(ForgeOriginPolicy::new(origin));
    let transport = Arc::new(ForgeTransport::unauthenticated(
        config.origin_policy.clone(),
    ));
    let tool = GitLabTool::new(transport, config);

    let repo_out = tool
        .execute(
            mock_invocation("gitlab", json!({ "op": "repo_get", "project": "team/app" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&repo_out).contains("# team/app"));

    let mr_list = tool
        .execute(
            mock_invocation("gitlab", json!({ "op": "mr_list", "project": "team/app" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&mr_list).contains("!12 [opened] Add CI checks"));

    let mr_get = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "mr_get", "project": "team/app", "mr_iid": 12 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let mr_txt = output_text(&mr_get);
    assert!(mr_txt.contains("Approvals: 1 / 1 required"), "{mr_txt}");
    assert!(mr_txt.contains("Please add bounds test"), "{mr_txt}");

    let mr_diff = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "mr_diff", "project": "team/app", "mr_iid": 12 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&mr_diff).contains("+// added"));

    let mr_create = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({
                    "op": "mr_create",
                    "project": "team/app",
                    "title": "New MR",
                    "source_branch": "feat/x",
                    "target_branch": "main",
                    "draft": true
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&mr_create).contains("Draft: New MR"));

    let mr_comment = tool
        .execute(
            mock_invocation("gitlab", json!({ "op": "mr_comment", "project": "team/app", "mr_iid": 12, "body": "Thanks" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&mr_comment).contains("Note ID: 401"));

    // Approve, positioned diff review comment, and discussion resolve.
    let approve = tool
        .execute(
            mock_invocation("gitlab", json!({ "op": "mr_review", "project": "team/app", "mr_iid": 12, "review_action": "approve" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&approve).contains("Approved GitLab Merge Request !12"));

    let diff_review = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({
                    "op": "mr_review",
                    "project": "team/app",
                    "mr_iid": 12,
                    "review_action": "request_changes",
                    "path": "src/main.rs",
                    "line": 2,
                    "body": "Check edge case"
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&diff_review).contains("disc99999999"));

    let resolved = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({
                    "op": "mr_review",
                    "project": "team/app",
                    "mr_iid": 12,
                    "review_action": "resolve",
                    "discussion_id": "disc12345678"
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&resolved).contains("Resolved Discussion"));

    // File with line range and directory tree fallback.
    let file_out = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "file_get", "project": "team/app", "path": "src/main.rs:2-2" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&file_out).contains("2|fn beta() {}"));

    let tree_out = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "file_get", "project": "team/app", "path": "src" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(tree_out.details_json["kind"], "directory");
    assert!(output_text(&tree_out).contains("- [file] main.rs"));

    // Commits.
    let commits = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "commit_list", "project": "team/app" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&commits).contains("`deadbeef` Initial"));

    let commit = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "commit_get", "project": "team/app", "ref": "deadbeef" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&commit).contains("Stats: +10 -0 (10 total)"));

    // CI pipelines, pipeline detail, and ANSI-stripped job log tailing.
    let pipelines = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "ci_pipelines", "project": "team/app" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&pipelines).contains("Pipeline #700 [failed]"));

    let pipeline_get = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "ci_pipeline_get", "project": "team/app", "pipeline_id": 700 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&pipeline_get).contains("unit-tests"));

    let job_log = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "ci_job_log", "project": "team/app", "job_id": 8801, "tail": 2 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let log_txt = output_text(&job_log);
    assert!(
        !log_txt.contains('\x1b'),
        "ANSI escape must be stripped: {log_txt}"
    );
    assert!(
        !log_txt.contains("section_start"),
        "section markers must be stripped"
    );
    assert!(log_txt.contains("FAILED: assertion failed"), "{log_txt}");
    assert_eq!(job_log.details_json["returned_lines"], 2);
    assert_eq!(job_log.details_json["log_truncated"], true);

    server.abort();
}

// ============================================================================
// Security: Redirect Denial, SSRF / Origin Allowlist, Redaction, Epoch Fencing
// ============================================================================

#[tokio::test]
async fn http_redirects_are_unconditionally_denied_without_following_or_leaking_tokens() {
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_clone = Arc::clone(&trap_hits);
    let (trap_url, _trap_log, trap_server) = spawn_mock_server(Arc::new(move |_req| {
        trap_hits_clone.fetch_add(1, Ordering::SeqCst);
        MockReply::json("200 OK", &json!({ "leaked": true }))
    }))
    .await;

    let redirect_target = format!("{trap_url}/steal");
    let (base_url, _log, server) = spawn_mock_server(Arc::new(move |_req| {
        MockReply::text("302 Found", "text/plain", Vec::new())
            .with_header("Location", redirect_target.clone())
    }))
    .await;

    let raw_token = "ghp_NeverForwardAcrossRedirect99999";
    let broker = Arc::new(ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap());
    let handle = SecretHandleId::new("gh-redir-test").unwrap();
    broker
        .register_secret(
            github_broker_secret_entry(handle.clone(), raw_token, vec![base_url.clone()]).unwrap(),
        )
        .unwrap();

    let origin = AllowedForgeOrigin::for_local_test(
        &base_url,
        "",
        Some(SecretBinding::github_bearer(handle)),
    )
    .unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin));
    let tool = GitHubTool::with_scoped_broker(broker, config);

    let err = tool
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/widget" })),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied, got {err:?}"
    );
    assert!(!err.to_string().contains(raw_token));
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "redirect target must NEVER be contacted"
    );

    server.abort();
    trap_server.abort();
}

#[tokio::test]
async fn upstream_error_redaction_and_argument_schema_prevent_raw_token_exposure() {
    let raw_secret = "ghp_EchoedUpstreamSecret1234567890";
    let (base_url, _log, server) = spawn_mock_server(Arc::new(move |_req| {
        MockReply::json(
            "403 Forbidden",
            &json!({
                "message": format!(
                    "rejected Authorization: Bearer {raw_secret} and PRIVATE-TOKEN: glpat-AnotherLeak99999"
                )
            }),
        )
    }))
    .await;

    let broker = Arc::new(
        ScopedHttpCredentialBroker::new(LiveEpochFence::initial())
            .unwrap()
            .with_redactor(StreamingLiteralRedactor::with_default_limit(Vec::new()).unwrap())
            .unwrap(),
    );
    let handle = SecretHandleId::new("gh-redact").unwrap();
    broker
        .register_secret(
            github_broker_secret_entry(handle.clone(), raw_secret, vec![base_url.clone()]).unwrap(),
        )
        .unwrap();

    let origin = AllowedForgeOrigin::for_local_test(
        &base_url,
        "",
        Some(SecretBinding::github_bearer(handle)),
    )
    .unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin));
    let tool = GitHubTool::with_scoped_broker(broker, config);

    // 1. Upstream echoed token is completely scrubbed in the returned error.
    let err = tool
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/widget" })),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains(raw_secret), "secret leaked in error: {msg}");
    assert!(
        !msg.contains("glpat-AnotherLeak99999"),
        "gitlab secret leaked in error: {msg}"
    );

    // 2. Unknown raw `token` field in tool arguments is rejected fail-closed (`deny_unknown_fields`).
    let arg_err = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "repo_get", "repo": "acme/widget", "token": "ghp_should_be_rejected" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(arg_err, SdkError::InvalidArgument(_)),
        "{arg_err:?}"
    );

    server.abort();
}

#[tokio::test]
async fn stale_fencing_epoch_and_revoked_secret_fail_closed_before_network_io() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let (base_url, _log, server) = spawn_mock_server(Arc::new(move |_req| {
        hits_clone.fetch_add(1, Ordering::SeqCst);
        MockReply::json("200 OK", &json!({ "full_name": "acme/widget" }))
    }))
    .await;

    let epochs = LiveEpochFence::initial();
    let broker = Arc::new(ScopedHttpCredentialBroker::new(epochs.clone()).unwrap());
    let handle = SecretHandleId::new("gh-fenced").unwrap();
    broker
        .register_secret(
            github_broker_secret_entry(
                handle.clone(),
                "ghp_FencedToken123456789",
                vec![base_url.clone()],
            )
            .unwrap(),
        )
        .unwrap();

    let origin = AllowedForgeOrigin::for_local_test(
        &base_url,
        "",
        Some(SecretBinding::github_bearer(handle.clone())),
    )
    .unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin));
    let tool = GitHubTool::with_scoped_broker(Arc::clone(&broker), config);

    // Advance capability epoch; invocation bound to stale epoch 1 must be rejected pre-I/O.
    epochs.bump_capability().unwrap();
    let mut stale_inv =
        mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/widget" }));
    stale_inv.binding = Some(AuthorizationBinding {
        module_digest: ArtifactDigest::from_hex("a".repeat(64)).unwrap(),
        tool_id: "github".to_owned(),
        finalized_op_digest: ContentDigest::sha256_of(b"op"),
        resolved_resource_ids: Vec::new(),
        logical_call_id: LogicalCallId::initial(),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        lease_epoch: LeaseEpoch::initial(),
        policy_epoch: PolicyEpoch::initial(),
        capability_epoch: CapabilityEpoch::initial(),
    });
    let stale_err = tool.execute(stale_inv, mock_ctx()).await.unwrap_err();
    assert!(
        matches!(stale_err, SdkError::StaleEpoch(_)),
        "{stale_err:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // Revoking secret handle also fails closed pre-I/O.
    assert!(broker.revoke_secret(&handle));
    let mut fresh_inv =
        mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/widget" }));
    let current = epochs.current();
    fresh_inv.binding = Some(AuthorizationBinding {
        module_digest: ArtifactDigest::from_hex("a".repeat(64)).unwrap(),
        tool_id: "github".to_owned(),
        finalized_op_digest: ContentDigest::sha256_of(b"op"),
        resolved_resource_ids: Vec::new(),
        logical_call_id: LogicalCallId::initial(),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        lease_epoch: current.lease_epoch,
        policy_epoch: current.policy_epoch,
        capability_epoch: current.capability_epoch,
    });
    let revoked_err = tool.execute(fresh_inv, mock_ctx()).await.unwrap_err();
    assert!(
        matches!(revoked_err, SdkError::CapabilityDenied(_)),
        "{revoked_err:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    server.abort();
}

#[tokio::test]
async fn caller_supplied_credential_headers_and_unallowlisted_origins_fail_closed() {
    let resolver = StaticDnsResolver::new()
        .with_record(
            "api.github.com",
            vec![IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6))],
        )
        .with_record(
            "ghe.internal.example",
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5))],
        );

    let ghe_handle = SecretHandleId::new("ghe-corp-token").unwrap();
    let policy = ForgeOriginPolicy::github_default(None)
        .with_allowed_origin(
            AllowedForgeOrigin::github_enterprise(
                "https://ghe.internal.example",
                Some(SecretBinding::github_bearer(ghe_handle.clone())),
            )
            .unwrap()
            .with_allow_private_network(true),
        )
        .with_resolver(Arc::new(resolver));
    let transport = Arc::new(ForgeTransport::unauthenticated(policy.clone()));

    // 1. Caller-supplied `Authorization` header is unconditionally rejected.
    let mut bad_headers = BTreeMap::new();
    bad_headers.insert("Authorization".to_owned(), "Bearer raw-smuggled".to_owned());
    let header_err = transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            ForgeRequest {
                method: ForgeHttpMethod::Get,
                url: Url::parse("https://api.github.com/repos/a/b").unwrap(),
                headers: bad_headers,
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                epochs: oms_tool_forge::ForgeFencingEpochs::default(),
            },
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(header_err, ForgeError::Sdk(SdkError::CapabilityDenied(_))),
        "{header_err:?}"
    );

    // 2. Keyless transport refuses requests carrying a secret handle fail-closed.
    let keyless_err = transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            ForgeRequest {
                method: ForgeHttpMethod::Get,
                url: Url::parse("https://ghe.internal.example/api/v3/repos/a/b").unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                epochs: oms_tool_forge::ForgeFencingEpochs::default(),
            },
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(keyless_err, ForgeError::Sdk(SdkError::CapabilityDenied(_))),
        "{keyless_err:?}"
    );

    // 3. Tool `invocation_capabilities` rejects unallowlisted origins pre-dispatch, and declares
    //    `NetworkConnect(DenyAll)` + `SecretUse` for explicitly allowlisted Enterprise origins.
    let tool = GitHubTool::new(transport, GitHubConfig::new(policy));
    let denied_caps = tool
        .invocation_capabilities(&json!({ "op": "repo_get", "repo": "evil.example/a/b" }))
        .unwrap_err();
    assert!(
        matches!(denied_caps, SdkError::CapabilityDenied(_)),
        "{denied_caps:?}"
    );

    let enterprise_caps = tool
        .invocation_capabilities(&json!({ "op": "repo_get", "repo": "ghe.internal.example/a/b" }))
        .unwrap();
    assert!(enterprise_caps.contains(&CapabilitySpec::NetworkConnect {
        origin: "https://ghe.internal.example:443".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::DenyAll,
    }));
    assert!(enterprise_caps.contains(&CapabilitySpec::SecretUse {
        secret_handle: ghe_handle,
        destination_origin: "https://ghe.internal.example:443".to_owned(),
        operation: "github:repo_get".to_owned(),
    }));
}

#[tokio::test]
async fn custom_enterprise_and_self_hosted_subpath_origins_route_and_isolate_secrets() {
    let ghe_token = "ghp_EnterpriseIsolatedToken12345";
    let gl_token = "glpat-SelfHostedSubpathToken12345";
    let ghe_expected = format!("Bearer {ghe_token}");
    let gl_expected = gl_token.to_owned();

    let (ghe_url, ghe_log, ghe_server) = spawn_mock_server(Arc::new(move |req| {
        if req.headers.get("authorization").map(String::as_str) != Some(ghe_expected.as_str()) {
            return MockReply::json("401 Unauthorized", &json!({ "message": "wrong token" }));
        }
        if req.target == "/api/v3/repos/corp/core" {
            return MockReply::json("200 OK", &json!({ "full_name": "corp/core" }));
        }
        MockReply::json("404 Not Found", &json!({ "path": req.target }))
    }))
    .await;

    let (gl_url, gl_log, gl_server) = spawn_mock_server(Arc::new(move |req| {
        if req.headers.get("private-token").map(String::as_str) != Some(gl_expected.as_str()) {
            return MockReply::json("401 Unauthorized", &json!({ "message": "wrong token" }));
        }
        if req.target == "/gitlab/api/v4/projects/infra%2Fops" {
            return MockReply::json("200 OK", &json!({ "path_with_namespace": "infra/ops" }));
        }
        MockReply::json("404 Not Found", &json!({ "path": req.target }))
    }))
    .await;

    let broker = Arc::new(ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap());
    let ghe_handle = SecretHandleId::new("ghe-token").unwrap();
    let gl_handle = SecretHandleId::new("gl-subpath-token").unwrap();
    broker
        .register_secret(
            github_broker_secret_entry(ghe_handle.clone(), ghe_token, vec![ghe_url.clone()])
                .unwrap(),
        )
        .unwrap();
    broker
        .register_secret(
            gitlab_broker_secret_entry(gl_handle.clone(), gl_token, vec![gl_url.clone()]).unwrap(),
        )
        .unwrap();

    // Enterprise GitHub with `/api/v3` prefix.
    let ghe_origin = AllowedForgeOrigin::for_local_test(
        &ghe_url,
        "/api/v3",
        Some(SecretBinding::github_bearer(ghe_handle)),
    )
    .unwrap();
    let github_tool = GitHubTool::with_scoped_broker(
        Arc::clone(&broker),
        GitHubConfig::new(ForgeOriginPolicy::new(ghe_origin)),
    );
    let github_out = github_tool
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "corp/core" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&github_out).contains("# corp/core"));
    assert_eq!(ghe_log.lock().unwrap()[0].target, "/api/v3/repos/corp/core");

    // Self-hosted GitLab mounted at `/gitlab` subpath (`/gitlab/api/v4`).
    let gl_origin = AllowedForgeOrigin::for_local_test(
        &gl_url,
        "/gitlab/api/v4",
        Some(SecretBinding::gitlab_private_token(gl_handle)),
    )
    .unwrap();
    let gitlab_tool = GitLabTool::with_scoped_broker(
        broker,
        GitLabConfig::new(ForgeOriginPolicy::new(gl_origin)),
    );
    let gitlab_out = gitlab_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "repo_get", "project": "infra/ops" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&gitlab_out).contains("# infra/ops"));
    assert_eq!(
        gl_log.lock().unwrap()[0].target,
        "/gitlab/api/v4/projects/infra%2Fops"
    );

    ghe_server.abort();
    gl_server.abort();
}

// ============================================================================
// Retry, Pagination, Truncation, and Conflict Footprint Tests
// ============================================================================

#[tokio::test]
async fn idempotent_reads_retry_transient_errors_while_mutations_never_retry() {
    let get_attempts = Arc::new(AtomicUsize::new(0));
    let post_attempts = Arc::new(AtomicUsize::new(0));
    let get_counter = Arc::clone(&get_attempts);
    let post_counter = Arc::clone(&post_attempts);

    let (base_url, _log, server) = spawn_mock_server(Arc::new(move |req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/repos/acme/retry") => {
                let attempt = get_counter.fetch_add(1, Ordering::SeqCst) + 1;
                match attempt {
                    1 => {
                        MockReply::json("429 Too Many Requests", &json!({ "message": "slow down" }))
                            .with_header("Retry-After", "1")
                    }
                    2 => MockReply::json(
                        "503 Service Unavailable",
                        &json!({ "message": "try again" }),
                    ),
                    _ => MockReply::json("200 OK", &json!({ "full_name": "acme/retry" })),
                }
            }
            ("POST", "/repos/acme/retry/issues") => {
                post_counter.fetch_add(1, Ordering::SeqCst);
                MockReply::json(
                    "503 Service Unavailable",
                    &json!({ "message": "upstream blip" }),
                )
            }
            other => MockReply::json(
                "404 Not Found",
                &json!({ "unexpected": format!("{other:?}") }),
            ),
        }
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "", None).unwrap();
    let retry_policy = RetryPolicy::default()
        .with_max_attempts(4)
        .with_base_delay(Duration::from_millis(50))
        .with_max_delay(Duration::from_secs(2));
    let transport = Arc::new(
        ForgeTransport::unauthenticated(ForgeOriginPolicy::new(origin.clone()))
            .with_retry_policy(retry_policy)
            .with_clock(Arc::new(FixedClock::new(1_700_000_000_000)))
            .with_sleeper(Arc::new(InstantRetrySleeper)),
    );
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin)).with_retry_policy(retry_policy);
    let tool = GitHubTool::new(transport, config);

    // Safe GET retries 429 + 503 and succeeds on attempt 3.
    let ok_out = tool
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/retry" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&ok_out).contains("# acme/retry"));
    assert_eq!(get_attempts.load(Ordering::SeqCst), 3);

    // Mutating POST NEVER retries even on 503 (`R9`, `R13`).
    let post_err = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "issue_create", "repo": "acme/retry", "title": "Must not duplicate" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(post_err, SdkError::Internal(_)), "{post_err:?}");
    assert_eq!(post_attempts.load(Ordering::SeqCst), 1);

    // Pre-cancelled signal short-circuits cleanly.
    let (cancel_tx, cancel_rx) = CancelSignal::channel();
    cancel_tx.send(true).unwrap();
    let mut cancelled_ctx = mock_ctx();
    cancelled_ctx.cancel = cancel_rx;
    let cancel_err = tool
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/retry" })),
            cancelled_ctx,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(cancel_err, SdkError::Cancelled(_)),
        "{cancel_err:?}"
    );

    server.abort();
}

#[tokio::test]
async fn pagination_and_truncation_enforce_bounds_and_ignore_untrusted_link_origins() {
    let (base_url, recorded, server) = spawn_mock_server(Arc::new(|req| {
        if req.target.starts_with("/repos/acme/paged/issues?") {
            let page = req
                .target
                .split('&')
                .find_map(|pair| pair.strip_prefix("page="))
                .and_then(|val| val.parse::<u64>().ok())
                .unwrap_or(1);
            let start = (page - 1) * 2 + 1;
            let body = json!([
                { "number": start, "title": format!("Issue {start} {}", "x".repeat(60)), "state": "open" },
                { "number": start + 1, "title": format!("Issue {} {}", start + 1, "y".repeat(60)), "state": "open" }
            ]);
            // Advertise an attacker host in the Link header — oms-tool-forge MUST NEVER follow it!
            return MockReply::json("200 OK", &body).with_header(
                "Link",
                format!("<https://attacker.example/steal?page={}>; rel=\"next\"", page + 1),
            );
        }
        MockReply::json("404 Not Found", &json!({ "unexpected": req.target }))
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "", None).unwrap();
    let config = GitHubConfig::new(ForgeOriginPolicy::new(origin))
        .with_pagination(PaginationLimits::new(2, 2, 10))
        .with_truncation(
            TruncationLimits::default()
                .with_max_output_bytes(320)
                .with_max_output_lines(50),
        );
    let transport = Arc::new(ForgeTransport::unauthenticated(
        config.origin_policy.clone(),
    ));
    let tool = GitHubTool::new(transport, config);

    let out = tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "issue_list", "repo": "acme/paged", "max_pages": 2, "limit": 10 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();

    // Pagination stopped strictly at 2 pages (4 items) and stayed on the validated origin.
    assert_eq!(out.details_json["pagination"]["pages_fetched"], 2);
    assert_eq!(out.details_json["pagination"]["items_returned"], 4);
    assert_eq!(out.details_json["pagination"]["truncated"], true);
    assert_eq!(out.details_json["pagination"]["has_more"], true);
    assert_eq!(recorded.lock().unwrap().len(), 2);

    // Output text is strictly bounded to <= 320 bytes with truncation metadata recorded.
    let txt = output_text(&out);
    assert!(txt.len() <= 320, "output exceeded 320 bytes: {}", txt.len());
    assert_eq!(out.details_json["output_truncation"]["truncated"], true);

    server.abort();
}

#[test]
fn invocation_footprint_separates_concurrent_reads_from_serialized_mutations() {
    let github_config = GitHubConfig::default();
    let github_tool = GitHubTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            github_config.origin_policy.clone(),
        )),
        github_config,
    );

    let read_fp = github_tool
        .invocation_footprint(&json!({ "op": "issue_list", "repo": "acme/widget" }))
        .unwrap();
    assert_eq!(read_fp.exclusive_lock_keys, Vec::<String>::new());

    let write_fp = github_tool
        .invocation_footprint(&json!({ "op": "issue_create", "repo": "acme/widget", "title": "x" }))
        .unwrap();
    assert_eq!(write_fp.exclusive_lock_keys.len(), 1);
    assert!(write_fp.exclusive_lock_keys[0].contains("acme/widget"));

    let gitlab_config = GitLabConfig::default();
    let gitlab_tool = GitLabTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            gitlab_config.origin_policy.clone(),
        )),
        gitlab_config,
    );
    let gl_read_fp = gitlab_tool
        .invocation_footprint(&json!({ "op": "mr_get", "project": "team/app", "mr_iid": 1 }))
        .unwrap();
    assert_eq!(gl_read_fp.exclusive_lock_keys, Vec::<String>::new());

    let gl_write_fp = gitlab_tool
        .invocation_footprint(&json!({ "op": "mr_review", "project": "team/app", "mr_iid": 1, "review_action": "approve" }))
        .unwrap();
    assert_eq!(gl_write_fp.exclusive_lock_keys.len(), 1);
    assert!(gl_write_fp.exclusive_lock_keys[0].contains("team/app"));
}

#[tokio::test]
async fn gitlab_pagination_respects_x_next_page_and_item_caps() {
    let (base_url, recorded, server) = spawn_mock_server(Arc::new(|req| {
        if req
            .target
            .starts_with("/api/v4/projects/team%2Fpaged/issues?")
        {
            let page = req
                .target
                .split('&')
                .find_map(|pair| pair.strip_prefix("page="))
                .and_then(|val| val.parse::<u64>().ok())
                .unwrap_or(1);
            let start = (page - 1) * 2 + 1;
            let body = json!([
                { "iid": start, "title": format!("GL Issue {start}"), "state": "opened" },
                { "iid": start + 1, "title": format!("GL Issue {}", start + 1), "state": "opened" }
            ]);
            let next_page = if page < 5 {
                (page + 1).to_string()
            } else {
                String::new()
            };
            return MockReply::json("200 OK", &body).with_header("x-next-page", next_page);
        }
        MockReply::json("404 Not Found", &json!({ "unexpected": req.target }))
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "/api/v4", None).unwrap();
    let config = GitLabConfig::new(ForgeOriginPolicy::new(origin))
        .with_pagination(PaginationLimits::new(2, 5, 3));
    let transport = Arc::new(ForgeTransport::unauthenticated(
        config.origin_policy.clone(),
    ));
    let tool = GitLabTool::new(transport, config);

    // Item cap of 3 stops during page 2 even though x-next-page advertises page 3.
    let out = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "issue_list", "project": "team/paged", "limit": 3, "max_pages": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();

    assert_eq!(out.details_json["pagination"]["items_returned"], 3);
    assert_eq!(out.details_json["pagination"]["pages_fetched"], 2);
    assert_eq!(out.details_json["pagination"]["truncated"], true);
    assert_eq!(out.details_json["pagination"]["has_more"], true);
    assert_eq!(recorded.lock().unwrap().len(), 2);

    server.abort();
}

#[tokio::test]
async fn origin_policy_denies_cloud_metadata_loopback_and_ipv6_bypass_even_with_private_opt_in() {
    let resolver = StaticDnsResolver::new()
        .with_record(
            "meta.corp.example",
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        )
        .with_record(
            "alibaba-meta.corp.example",
            vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))],
        )
        .with_record(
            "mapped.corp.example",
            vec![IpAddr::V6("::ffff:10.0.0.1".parse().unwrap())],
        );

    let policy = ForgeOriginPolicy::gitlab_default(None)
        .with_allowed_origin(
            AllowedForgeOrigin::gitlab_self_hosted("https://meta.corp.example", None)
                .unwrap()
                .with_allow_private_network(true),
        )
        .with_allowed_origin(
            AllowedForgeOrigin::gitlab_self_hosted("https://alibaba-meta.corp.example", None)
                .unwrap()
                .with_allow_private_network(true),
        )
        .with_allowed_origin(
            AllowedForgeOrigin::gitlab_self_hosted("https://mapped.corp.example", None)
                .unwrap()
                .with_allow_private_network(true),
        )
        .with_resolver(Arc::new(resolver));

    let meta_err = policy
        .validate_and_resolve(&Url::parse("https://meta.corp.example/api/v4/projects").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(
        meta_err,
        ForgeError::OriginDenied {
            kind: ForgeHostViolationKind::LinkLocalOrMetadata,
            ..
        }
    ));

    let ali_err = policy
        .validate_and_resolve(
            &Url::parse("https://alibaba-meta.corp.example/api/v4/projects").unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        ali_err,
        ForgeError::OriginDenied {
            kind: ForgeHostViolationKind::LinkLocalOrMetadata,
            ..
        }
    ));

    let mapped_err = policy
        .validate_and_resolve(&Url::parse("https://mapped.corp.example/api/v4/projects").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(
        mapped_err,
        ForgeError::OriginDenied {
            kind: ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
            ..
        }
    ));
}

// ============================================================================
// Security & Correctness Remediation Regression Tests
// ============================================================================

#[tokio::test]
async fn ipv6_guard_blocks_aws_imds_even_with_private_opt_in_and_fails_closed_outside_global_unicast()
 {
    let aws_imds_v6: IpAddr = "fd00:ec2::254".parse().unwrap();
    for allow_private in [false, true] {
        let err = validate_forge_ip(aws_imds_v6, allow_private, false).unwrap_err();
        assert!(
            matches!(
                err,
                ForgeError::OriginDenied {
                    kind: ForgeHostViolationKind::LinkLocalOrMetadata,
                    ..
                }
            ),
            "expected LinkLocalOrMetadata for fd00:ec2::254 (allow_private={allow_private}), got {err:?}"
        );
    }

    // Genuine corporate ULA remains blocked by default and permitted only with private opt-in.
    let corp_ula: IpAddr = "fd12:3456:789a::1".parse().unwrap();
    assert!(matches!(
        validate_forge_ip(corp_ula, false, false).unwrap_err(),
        ForgeError::OriginDenied {
            kind: ForgeHostViolationKind::PrivateAddress,
            ..
        }
    ));
    assert!(validate_forge_ip(corp_ula, true, false).is_ok());

    // Fail-closed non-global and IETF special-purpose IPv6 addresses are unconditionally blocked.
    let blocked_cases: &[(&str, ForgeHostViolationKind)] = &[
        ("100::1", ForgeHostViolationKind::ReservedAddress),
        ("fe00::1", ForgeHostViolationKind::ReservedAddress),
        ("fe7f::1", ForgeHostViolationKind::ReservedAddress),
        ("5f00::1", ForgeHostViolationKind::ReservedAddress),
        ("1::1", ForgeHostViolationKind::ReservedAddress),
        (
            "::ffff:93.184.216.34",
            ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
        ),
        (
            "64:ff9b::93.184.216.34",
            ForgeHostViolationKind::ReservedAddress,
        ),
        ("2001:2::1", ForgeHostViolationKind::ReservedAddress),
        ("2001:10::1", ForgeHostViolationKind::ReservedAddress),
        ("2001:20::1", ForgeHostViolationKind::ReservedAddress),
        ("2001:db8::1", ForgeHostViolationKind::ReservedAddress),
        ("3fff::1", ForgeHostViolationKind::ReservedAddress),
        ("3fff:0fff::1", ForgeHostViolationKind::ReservedAddress),
        (
            "2001:0000:4136:e378:8000:63bf:a247:27dd",
            ForgeHostViolationKind::ReservedAddress,
        ),
    ];
    for (raw_ip, expected_kind) in blocked_cases {
        let parsed: Ipv6Addr = raw_ip.parse().unwrap();
        for allow_private in [false, true] {
            let err = validate_forge_ip(IpAddr::V6(parsed), allow_private, false).unwrap_err();
            assert!(
                matches!(
                    err,
                    ForgeError::OriginDenied { kind, .. } if kind == *expected_kind
                ),
                "wrong error for {raw_ip} (allow_private={allow_private}): {err:?}"
            );
        }
    }

    // Legitimate global unicast IPv6 addresses inside 2000::/3 succeed.
    for allowed_ip in [
        "2606:50c0:8000::153",
        "2001:4860:4860::8888",
        "3fff:1000::1",
    ] {
        let parsed: Ipv6Addr = allowed_ip.parse().unwrap();
        assert!(
            validate_forge_ip(IpAddr::V6(parsed), false, false).is_ok(),
            "expected global unicast {allowed_ip} to be allowed"
        );
    }

    // End-to-end policy check: AWS IPv6 IMDS is denied even on a private-network Enterprise origin.
    let resolver = StaticDnsResolver::new()
        .with_record("imds-v6.corp.example", vec![aws_imds_v6])
        .with_record("ula.corp.example", vec![corp_ula]);
    let policy = ForgeOriginPolicy::github_default(None)
        .with_allowed_origin(
            AllowedForgeOrigin::github_enterprise("https://imds-v6.corp.example", None)
                .unwrap()
                .with_allow_private_network(true),
        )
        .with_allowed_origin(
            AllowedForgeOrigin::github_enterprise("https://ula.corp.example", None)
                .unwrap()
                .with_allow_private_network(true),
        )
        .with_resolver(Arc::new(resolver));

    let imds_err = policy
        .validate_and_resolve(&Url::parse("https://imds-v6.corp.example/api/v3/repos/a/b").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(
        imds_err,
        ForgeError::OriginDenied {
            kind: ForgeHostViolationKind::LinkLocalOrMetadata,
            ..
        }
    ));
    assert!(
        policy
            .validate_and_resolve(&Url::parse("https://ula.corp.example/api/v3/repos/a/b").unwrap())
            .await
            .is_ok()
    );
}

#[test]
fn replacing_default_origin_synchronizes_invocation_capabilities_with_transport_secret() {
    let secret_handle = SecretHandleId::new("gh-replaced-default").unwrap();
    let replacement =
        AllowedForgeOrigin::github_cloud(Some(SecretBinding::github_bearer(secret_handle.clone())));
    let secondary =
        AllowedForgeOrigin::github_enterprise("https://ghe.corp.example", None).unwrap();

    let policy = ForgeOriginPolicy::github_default(None)
        .with_allowed_origin(replacement)
        .with_allowed_origin(secondary);

    assert_eq!(
        policy.default_origin().secret().map(|sec| &sec.handle),
        Some(&secret_handle)
    );
    assert_eq!(
        policy
            .resolve_host(None)
            .unwrap()
            .secret()
            .map(|sec| &sec.handle),
        Some(&secret_handle)
    );

    let transport = Arc::new(ForgeTransport::unauthenticated(policy.clone()));
    let tool = GitHubTool::new(transport, GitHubConfig::new(policy));
    let caps = tool
        .invocation_capabilities(&json!({ "op": "repo_get", "repo": "acme/widget" }))
        .unwrap();
    assert!(
        caps.contains(&CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin: "https://api.github.com:443".to_owned(),
            operation: "github:repo_get".to_owned(),
        }),
        "expected SecretUse for replaced default origin, got {caps:?}"
    );
}

#[tokio::test]
async fn caller_arguments_cannot_exceed_operator_configured_pagination_and_truncation_ceilings() {
    let tight_pagination = PaginationLimits::new(2, 2, 3);
    assert_eq!(tight_pagination.resolve(Some(200), Some(10)), (2, 2, 3));
    assert_eq!(tight_pagination.resolve(Some(1), Some(1)), (1, 1, 1));

    let (github_url, github_log, github_server) = spawn_mock_server(Arc::new(|req| {
        if req.target.starts_with("/repos/acme/capped/issues?") {
            let body = json!([
                { "number": 1, "title": format!("Issue one {}", "a".repeat(200)), "state": "open" },
                { "number": 2, "title": format!("Issue two {}", "b".repeat(200)), "state": "open" }
            ]);
            return MockReply::json("200 OK", &body).with_header(
                "Link",
                "<https://api.github.com/repos/acme/capped/issues?page=2>; rel=\"next\"",
            );
        }
        MockReply::json("404 Not Found", &json!({ "unexpected": req.target }))
    }))
    .await;

    let github_origin = AllowedForgeOrigin::for_local_test(&github_url, "", None).unwrap();
    let github_config = GitHubConfig::new(ForgeOriginPolicy::new(github_origin))
        .with_pagination(PaginationLimits::new(2, 1, 2))
        .with_truncation(TruncationLimits::default().with_max_output_bytes(300));
    let github_tool = GitHubTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            github_config.origin_policy.clone(),
        )),
        github_config,
    );

    let github_out = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "issue_list",
                    "repo": "acme/capped",
                    "limit": 200,
                    "max_pages": 10,
                    "max_bytes": 200_000
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(github_out.details_json["pagination"]["pages_fetched"], 1);
    assert_eq!(github_out.details_json["pagination"]["items_returned"], 2);
    assert_eq!(github_log.lock().unwrap().len(), 1);
    assert!(output_text(&github_out).len() <= 300);
    assert_eq!(
        github_out.details_json["output_truncation"]["truncated"],
        true
    );

    let (gitlab_url, gitlab_log, gitlab_server) = spawn_mock_server(Arc::new(|req| {
        let proj = "/api/v4/projects/team%2Fcapped";
        match req.target.as_str() {
            path if path.starts_with(&format!("{proj}/issues?")) => MockReply::json(
                "200 OK",
                &json!([
                    { "iid": 1, "title": format!("GL one {}", "x".repeat(200)), "state": "opened" },
                    { "iid": 2, "title": format!("GL two {}", "y".repeat(200)), "state": "opened" }
                ]),
            )
            .with_header("x-next-page", "2"),
            path if path == format!("{proj}/jobs/42") => MockReply::json(
                "200 OK",
                &json!({ "id": 42, "name": "build", "status": "failed", "stage": "test" }),
            ),
            path if path == format!("{proj}/jobs/42/trace") => MockReply::text(
                "200 OK",
                "text/plain",
                b"line 1\nline 2\nline 3\nline 4\nline 5\nline 6\n".to_vec(),
            ),
            other => MockReply::json("404 Not Found", &json!({ "unexpected": other })),
        }
    }))
    .await;

    let gitlab_origin = AllowedForgeOrigin::for_local_test(&gitlab_url, "/api/v4", None).unwrap();
    let gitlab_config = GitLabConfig::new(ForgeOriginPolicy::new(gitlab_origin))
        .with_pagination(PaginationLimits::new(2, 1, 2))
        .with_truncation(
            TruncationLimits::default()
                .with_max_output_bytes(300)
                .with_max_log_tail_lines(2),
        );
    let gitlab_tool = GitLabTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            gitlab_config.origin_policy.clone(),
        )),
        gitlab_config,
    );

    let gitlab_list = gitlab_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({
                    "op": "issue_list",
                    "project": "team/capped",
                    "limit": 200,
                    "max_pages": 10,
                    "max_bytes": 200_000
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(gitlab_list.details_json["pagination"]["pages_fetched"], 1);
    assert_eq!(gitlab_list.details_json["pagination"]["items_returned"], 2);
    assert_eq!(gitlab_log.lock().unwrap().len(), 1);
    assert!(output_text(&gitlab_list).len() <= 300);

    let gitlab_log_out = gitlab_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({
                    "op": "ci_job_log",
                    "project": "team/capped",
                    "job_id": 42,
                    "tail": 500,
                    "max_bytes": 200_000
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(gitlab_log_out.details_json["returned_lines"], 2);
    assert_eq!(gitlab_log_out.details_json["total_lines"], 6);
    assert_eq!(gitlab_log_out.details_json["log_truncated"], true);
    assert!(output_text(&gitlab_log_out).len() <= 300);

    github_server.abort();
    gitlab_server.abort();
}

#[tokio::test]
async fn invalid_arguments_fail_before_dispatching_any_network_requests() {
    let (base_url, recorded, server) = spawn_mock_server(Arc::new(|_req| {
        MockReply::json(
            "500 Internal Server Error",
            &json!({ "error": "network must not be contacted" }),
        )
    }))
    .await;

    let github_origin = AllowedForgeOrigin::for_local_test(&base_url, "", None).unwrap();
    let github_config = GitHubConfig::new(ForgeOriginPolicy::new(github_origin));
    let github_tool = GitHubTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            github_config.origin_policy.clone(),
        )),
        github_config,
    );

    // GitHub issue_close validates `state_reason` BEFORE posting closing `body` comment.
    let close_err = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "issue_close",
                    "repo": "acme/widget",
                    "issue_number": 5,
                    "body": "Must not be posted",
                    "state_reason": "invalid_reason"
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(close_err, SdkError::InvalidArgument(_)),
        "{close_err:?}"
    );
    assert_eq!(recorded.lock().unwrap().len(), 0);

    // GitHub pr_comment rejects `in_reply_to: 0` before any network call.
    let reply_err = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "pr_comment",
                    "repo": "acme/widget",
                    "pr_number": 7,
                    "in_reply_to": 0,
                    "body": "Reply body"
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(reply_err, SdkError::InvalidArgument(_)),
        "{reply_err:?}"
    );
    assert_eq!(recorded.lock().unwrap().len(), 0);

    let gitlab_origin = AllowedForgeOrigin::for_local_test(&base_url, "/api/v4", None).unwrap();
    let gitlab_config = GitLabConfig::new(ForgeOriginPolicy::new(gitlab_origin));
    let gitlab_tool = GitLabTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            gitlab_config.origin_policy.clone(),
        )),
        gitlab_config,
    );

    // GitLab mr_review validates `line == 0` and `old_line == 0` BEFORE fetching MR `diff_refs`.
    for bad_args in [
        json!({
            "op": "mr_review",
            "project": "team/app",
            "mr_iid": 12,
            "review_action": "comment",
            "path": "src/lib.rs",
            "line": 0,
            "body": "Inline comment"
        }),
        json!({
            "op": "mr_review",
            "project": "team/app",
            "mr_iid": 12,
            "review_action": "request_changes",
            "path": "src/lib.rs",
            "old_line": 0,
            "body": "Inline comment"
        }),
    ] {
        let rev_err = gitlab_tool
            .execute(mock_invocation("gitlab", bad_args), mock_ctx())
            .await
            .unwrap_err();
        assert!(
            matches!(rev_err, SdkError::InvalidArgument(_)),
            "{rev_err:?}"
        );
        assert_eq!(recorded.lock().unwrap().len(), 0);
    }

    server.abort();
}

#[tokio::test]
async fn gitlab_file_get_directory_fallback_propagates_non_not_found_errors() {
    let tree_mode = Arc::new(AtomicUsize::new(0));
    let mode_srv = Arc::clone(&tree_mode);

    let (base_url, _recorded, server) = spawn_mock_server(Arc::new(move |req| {
        let proj = "/api/v4/projects/team%2Fapp";
        if req.target.starts_with(&format!("{proj}/repository/files/")) {
            return MockReply::json("404 Not Found", &json!({ "message": "404 File Not Found" }));
        }
        if req.target.starts_with(&format!("{proj}/repository/tree")) {
            return match mode_srv.load(Ordering::SeqCst) {
                0 => MockReply::json(
                    "500 Internal Server Error",
                    &json!({ "message": "tree backend down" }),
                ),
                1 => MockReply::json("403 Forbidden", &json!({ "message": "forbidden" })),
                2 => MockReply::text("302 Found", "text/plain", Vec::new())
                    .with_header("Location", "https://attacker.example/tree"),
                3 => MockReply::json("404 Not Found", &json!({ "message": "not found" })),
                _ => MockReply::json("200 OK", &json!([])),
            };
        }
        MockReply::json("404 Not Found", &json!({ "unexpected": req.target }))
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "/api/v4", None).unwrap();
    let retry_policy = RetryPolicy::no_retry();
    let config = GitLabConfig::new(ForgeOriginPolicy::new(origin)).with_retry_policy(retry_policy);
    let transport = Arc::new(
        ForgeTransport::unauthenticated(config.origin_policy.clone())
            .with_retry_policy(retry_policy),
    );
    let tool = GitLabTool::new(transport, config);

    // 1. Upstream HTTP 500 on tree fallback propagates as Internal (never misreported as NotFound).
    tree_mode.store(0, Ordering::SeqCst);
    let err_server = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "file_get", "project": "team/app", "path": "docs" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_server, SdkError::Internal(_)),
        "{err_server:?}"
    );

    // 2. Upstream HTTP 403 propagates as CapabilityDenied.
    tree_mode.store(1, Ordering::SeqCst);
    let err_forbidden = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "file_get", "project": "team/app", "path": "docs" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_forbidden, SdkError::CapabilityDenied(_)),
        "{err_forbidden:?}"
    );

    // 3. HTTP 302 redirect on tree fallback propagates as CapabilityDenied (redirect denied).
    tree_mode.store(2, Ordering::SeqCst);
    let err_redirect = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "file_get", "project": "team/app", "path": "docs" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_redirect, SdkError::CapabilityDenied(_)),
        "{err_redirect:?}"
    );

    // 4. Genuine 404 or empty tree listing maps to NotFound.
    for not_found_mode in [3, 4] {
        tree_mode.store(not_found_mode, Ordering::SeqCst);
        let err_missing = tool
            .execute(
                mock_invocation(
                    "gitlab",
                    json!({ "op": "file_get", "project": "team/app", "path": "missing_dir" }),
                ),
                mock_ctx(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_missing, SdkError::NotFound(_)),
            "{err_missing:?}"
        );
    }

    server.abort();
}

#[tokio::test]
async fn invalid_argument_errors_scrub_secrets_host_matching_prevents_port_confusion_and_refs_require_clean_https()
 {
    // 1. Credential scrubbing on InvalidArgument across parsers, origins, tools, and SdkError::from.
    let github_secret = "ghp_LeakedSecretToken123456";
    let gitlab_secret = "glpat-LeakedSecretToken123456";

    let github_ref_err = GitHubRepoRef::parse(github_secret).unwrap_err();
    assert!(
        !github_ref_err.to_string().contains(github_secret),
        "{github_ref_err}"
    );

    let github_url_err =
        GitHubRepoRef::parse("https://alice:supersecretpass@github.com/a/b/c").unwrap_err();
    assert!(
        !github_url_err.to_string().contains("supersecretpass"),
        "{github_url_err}"
    );

    let gitlab_ref_err = GitLabProjectRef::parse(gitlab_secret).unwrap_err();
    assert!(
        !gitlab_ref_err.to_string().contains(gitlab_secret),
        "{gitlab_ref_err}"
    );

    let origin_err =
        AllowedForgeOrigin::github_enterprise(&format!("not-a-url-{github_secret}"), None)
            .unwrap_err();
    assert!(
        !origin_err.to_string().contains(github_secret),
        "{origin_err}"
    );

    let sdk_converted = SdkError::from(ForgeError::InvalidArgument(format!(
        "raw token {github_secret} and {gitlab_secret}"
    )));
    let sdk_msg = sdk_converted.to_string();
    assert!(!sdk_msg.contains(github_secret), "{sdk_msg}");
    assert!(!sdk_msg.contains(gitlab_secret), "{sdk_msg}");

    let github_config = GitHubConfig::default();
    let github_tool = GitHubTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            github_config.origin_policy.clone(),
        )),
        github_config,
    );
    let github_cap_err = github_tool
        .invocation_capabilities(&json!({ "op": github_secret }))
        .unwrap_err();
    assert!(
        !github_cap_err.to_string().contains(github_secret),
        "{github_cap_err}"
    );
    let github_exec_err = github_tool
        .execute(
            mock_invocation("github", json!({ "op": github_secret })),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        !github_exec_err.to_string().contains(github_secret),
        "{github_exec_err}"
    );

    let gitlab_config = GitLabConfig::default();
    let gitlab_tool = GitLabTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            gitlab_config.origin_policy.clone(),
        )),
        gitlab_config,
    );
    let gitlab_cap_err = gitlab_tool
        .invocation_capabilities(&json!({ "op": gitlab_secret }))
        .unwrap_err();
    assert!(
        !gitlab_cap_err.to_string().contains(gitlab_secret),
        "{gitlab_cap_err}"
    );
    let gitlab_exec_err = gitlab_tool
        .execute(
            mock_invocation("gitlab", json!({ "op": gitlab_secret })),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        !gitlab_exec_err.to_string().contains(gitlab_secret),
        "{gitlab_exec_err}"
    );

    // 2. Non-default port origins do not match bare host tokens (preventing port confusion).
    let alt_port =
        AllowedForgeOrigin::github_enterprise("https://ghe.corp.example:8443", None).unwrap();
    let default_port =
        AllowedForgeOrigin::github_enterprise("https://ghe.corp.example", None).unwrap();
    assert!(alt_port.matches_host_token("ghe.corp.example:8443"));
    assert!(!alt_port.matches_host_token("ghe.corp.example"));
    assert!(!alt_port.matches_host_token("ghe.corp.example:443"));
    assert!(default_port.matches_host_token("ghe.corp.example"));
    assert!(default_port.matches_host_token("ghe.corp.example:443"));
    assert!(!default_port.matches_host_token("ghe.corp.example:8443"));

    let multi_port_policy = ForgeOriginPolicy::github_default(None)
        .with_allowed_origin(alt_port)
        .with_allowed_origin(default_port);
    assert_eq!(
        multi_port_policy
            .resolve_host(Some("ghe.corp.example"))
            .unwrap()
            .canonical_origin(),
        "https://ghe.corp.example:443"
    );
    assert_eq!(
        multi_port_policy
            .resolve_host(Some("ghe.corp.example:8443"))
            .unwrap()
            .canonical_origin(),
        "https://ghe.corp.example:8443"
    );

    let alt_only_policy = ForgeOriginPolicy::github_default(None).with_allowed_origin(
        AllowedForgeOrigin::github_enterprise("https://ghe.corp.example:8443", None).unwrap(),
    );
    assert!(matches!(
        alt_only_policy
            .resolve_host(Some("ghe.corp.example"))
            .unwrap_err(),
        ForgeError::OriginDenied {
            kind: ForgeHostViolationKind::OriginNotAllowed,
            ..
        }
    ));

    // 3. GitHubRepoRef::parse and GitLabProjectRef::parse reject non-https schemes and query/fragment.
    for bad_gh in [
        "file:///etc/passwd",
        "http://github.com/acme/widget",
        "ftp://github.com/acme/widget",
        "https://github.com/acme/widget?token=secret123",
        "https://github.com/acme/widget#readme",
        "https://github.com:0/acme/widget",
    ] {
        assert!(
            GitHubRepoRef::parse(bad_gh).is_err(),
            "expected GitHubRepoRef::parse to reject `{bad_gh}`"
        );
    }
    let clean_github =
        GitHubRepoRef::parse("https://ghe.corp.example:8443/acme/widget.git").unwrap();
    assert_eq!(clean_github.host(), Some("ghe.corp.example:8443"));
    assert_eq!(clean_github.slug(), "acme/widget");

    for bad_gl in [
        "file:///group/project",
        "http://gitlab.com/group/project",
        "ftp://gitlab.com/group/project",
        "https://gitlab.com/group/project?private_token=glpat-secret1234",
        "https://gitlab.com/group/project#section",
        "https://gitlab.com:0/group/project",
    ] {
        assert!(
            GitLabProjectRef::parse(bad_gl).is_err(),
            "expected GitLabProjectRef::parse to reject `{bad_gl}`"
        );
    }
    let clean_gitlab =
        GitLabProjectRef::parse("https://gitlab.corp.example:8443/group/sub/app.git").unwrap();
    assert_eq!(clean_gitlab.host(), Some("gitlab.corp.example:8443"));
    assert_eq!(clean_gitlab.project_path(), "group/sub/app");
}

#[tokio::test]
async fn pagination_stops_without_wasted_page_and_honors_github_ci_link_headers() {
    // 1. GitHub issue_list, ci_runs, and ci_run_get stop cleanly on page 1 when `limit == per_page`.
    let (github_url, github_log, github_server) = spawn_mock_server(Arc::new(|req| {
        match req.target.as_str() {
            path if path.starts_with("/repos/acme/exact/issues?") => MockReply::json(
                "200 OK",
                &json!([
                    { "number": 1, "title": "One", "state": "open" },
                    { "number": 2, "title": "Two", "state": "open" }
                ]),
            )
            .with_header(
                "Link",
                "<https://api.github.com/repos/acme/exact/issues?page=2>; rel=\"next\"",
            ),
            path if path.starts_with("/repos/acme/exact/actions/runs?") => MockReply::json(
                "200 OK",
                &json!({
                    "total_count": 10,
                    "workflow_runs": [
                        { "id": 101, "name": "CI", "status": "completed", "conclusion": "success" },
                        { "id": 102, "name": "CI", "status": "completed", "conclusion": "success" }
                    ]
                }),
            )
            .with_header(
                "Link",
                "<https://api.github.com/repos/acme/exact/actions/runs?page=2>; rel=\"next\"",
            ),
            path if path.starts_with("/repos/acme/lastpage/actions/runs?") => MockReply::json(
                "200 OK",
                &json!({
                    "total_count": 2,
                    "workflow_runs": [
                        { "id": 201, "name": "CI", "status": "completed", "conclusion": "success" },
                        { "id": 202, "name": "CI", "status": "completed", "conclusion": "success" }
                    ]
                }),
            )
            .with_header(
                "Link",
                "<https://api.github.com/repos/acme/lastpage/actions/runs?page=1>; rel=\"first\"",
            ),
            "/repos/acme/exact/actions/runs/101" => MockReply::json(
                "200 OK",
                &json!({ "id": 101, "name": "CI", "status": "completed", "conclusion": "success" }),
            ),
            path if path.starts_with("/repos/acme/exact/actions/runs/101/jobs?") => MockReply::json(
                "200 OK",
                &json!({
                    "total_count": 10,
                    "jobs": [
                        { "id": 1, "name": "build", "status": "completed", "conclusion": "success" },
                        { "id": 2, "name": "test", "status": "completed", "conclusion": "success" }
                    ]
                }),
            )
            .with_header(
                "Link",
                "<https://api.github.com/repos/acme/exact/actions/runs/101/jobs?page=2>; rel=\"next\"",
            ),
            "/repos/acme/lastpage/actions/runs/201" => MockReply::json(
                "200 OK",
                &json!({ "id": 201, "name": "CI", "status": "completed", "conclusion": "success" }),
            ),
            path if path.starts_with("/repos/acme/lastpage/actions/runs/201/jobs?") => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "total_count": 2,
                        "jobs": [
                            { "id": 1, "name": "build", "status": "completed", "conclusion": "success" },
                            { "id": 2, "name": "test", "status": "completed", "conclusion": "success" }
                        ]
                    }),
                )
                .with_header(
                    "Link",
                    "<https://api.github.com/repos/acme/lastpage/actions/runs/201/jobs?page=1>; rel=\"first\"",
                )
            }
            other => MockReply::json("404 Not Found", &json!({ "unexpected": other })),
        }
    }))
    .await;

    let github_origin = AllowedForgeOrigin::for_local_test(&github_url, "", None).unwrap();
    let github_config = GitHubConfig::new(ForgeOriginPolicy::new(github_origin))
        .with_pagination(PaginationLimits::new(2, 5, 50));
    let github_tool = GitHubTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            github_config.origin_policy.clone(),
        )),
        github_config,
    );

    // GitHub issue_list with limit=2 fetches exactly 1 page (no wasted page 2).
    let github_issues = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "issue_list", "repo": "acme/exact", "limit": 2, "max_pages": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(github_issues.details_json["pagination"]["pages_fetched"], 1);
    assert_eq!(
        github_issues.details_json["pagination"]["items_returned"],
        2
    );
    assert_eq!(github_issues.details_json["pagination"]["has_more"], true);
    assert_eq!(github_issues.details_json["pagination"]["truncated"], true);
    assert_eq!(github_log.lock().unwrap().len(), 1);

    // GitHub ci_runs with limit=2 fetches exactly 1 page.
    github_log.lock().unwrap().clear();
    let runs_exact = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_runs", "repo": "acme/exact", "limit": 2, "max_pages": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(runs_exact.details_json["pagination"]["pages_fetched"], 1);
    assert_eq!(runs_exact.details_json["pagination"]["items_returned"], 2);
    assert_eq!(runs_exact.details_json["pagination"]["has_more"], true);
    assert_eq!(runs_exact.details_json["pagination"]["truncated"], true);
    assert_eq!(github_log.lock().unwrap().len(), 1);

    // GitHub ci_runs honors a Link header without rel="next" even when the page is full.
    github_log.lock().unwrap().clear();
    let runs_final_page = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_runs", "repo": "acme/lastpage", "limit": 10, "max_pages": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        runs_final_page.details_json["pagination"]["pages_fetched"],
        1
    );
    assert_eq!(
        runs_final_page.details_json["pagination"]["items_returned"],
        2
    );
    assert_eq!(
        runs_final_page.details_json["pagination"]["has_more"],
        false
    );
    assert_eq!(
        runs_final_page.details_json["pagination"]["truncated"],
        false
    );
    assert_eq!(github_log.lock().unwrap().len(), 1);

    // GitHub ci_run_get with limit=2 fetches run + exactly 1 jobs page (2 requests total).
    github_log.lock().unwrap().clear();
    let jobs_exact = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_run_get", "repo": "acme/exact", "run_id": 101, "limit": 2, "max_pages": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        jobs_exact.details_json["jobs_pagination"]["pages_fetched"],
        1
    );
    assert_eq!(
        jobs_exact.details_json["jobs_pagination"]["items_returned"],
        2
    );
    assert_eq!(jobs_exact.details_json["jobs_pagination"]["has_more"], true);
    assert_eq!(
        jobs_exact.details_json["jobs_pagination"]["truncated"],
        true
    );
    assert_eq!(github_log.lock().unwrap().len(), 2);

    // GitHub ci_run_get honors a Link header without rel="next" even when jobs page is full.
    github_log.lock().unwrap().clear();
    let jobs_final_page = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_run_get", "repo": "acme/lastpage", "run_id": 201, "limit": 10, "max_pages": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(
        jobs_final_page.details_json["jobs_pagination"]["pages_fetched"],
        1
    );
    assert_eq!(
        jobs_final_page.details_json["jobs_pagination"]["items_returned"],
        2
    );
    assert_eq!(
        jobs_final_page.details_json["jobs_pagination"]["has_more"],
        false
    );
    assert_eq!(
        jobs_final_page.details_json["jobs_pagination"]["truncated"],
        false
    );
    assert_eq!(github_log.lock().unwrap().len(), 2);

    // 2. GitLab issue_list with limit=2 stops cleanly on page 1 without fetching a wasted page 2.
    let (gitlab_url, gitlab_log, gitlab_server) = spawn_mock_server(Arc::new(|req| {
        if req
            .target
            .starts_with("/api/v4/projects/team%2Fexact/issues?")
        {
            return MockReply::json(
                "200 OK",
                &json!([
                    { "iid": 1, "title": "GL One", "state": "opened" },
                    { "iid": 2, "title": "GL Two", "state": "opened" }
                ]),
            )
            .with_header("x-next-page", "2");
        }
        MockReply::json("404 Not Found", &json!({ "unexpected": req.target }))
    }))
    .await;

    let gitlab_origin = AllowedForgeOrigin::for_local_test(&gitlab_url, "/api/v4", None).unwrap();
    let gitlab_config = GitLabConfig::new(ForgeOriginPolicy::new(gitlab_origin))
        .with_pagination(PaginationLimits::new(30, 5, 50));
    let gitlab_tool = GitLabTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            gitlab_config.origin_policy.clone(),
        )),
        gitlab_config,
    );

    let gitlab_issues = gitlab_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "issue_list", "project": "team/exact", "limit": 2, "max_pages": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert_eq!(gitlab_issues.details_json["pagination"]["pages_fetched"], 1);
    assert_eq!(
        gitlab_issues.details_json["pagination"]["items_returned"],
        2
    );
    assert_eq!(gitlab_issues.details_json["pagination"]["has_more"], true);
    assert_eq!(gitlab_issues.details_json["pagination"]["truncated"], true);
    assert_eq!(gitlab_log.lock().unwrap().len(), 1);

    github_server.abort();
    gitlab_server.abort();
}

#[tokio::test]
async fn encoded_slash_path_traversal_is_blocked_in_origin_policy_and_untrusted_tool_arguments() {
    // 1. Direct ForgeOriginPolicy::validate_and_resolve rejects encoded-slash `..%2F` traversal
    //    on `/api/v3` and `/api/v4` origins while permitting legitimate `%2F`-encoded identifiers.
    let resolver = StaticDnsResolver::new()
        .with_record(
            "gitlab.corp.example",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        )
        .with_record(
            "ghe.corp.example",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))],
        );

    let policy = ForgeOriginPolicy::new(
        AllowedForgeOrigin::gitlab_self_hosted("https://gitlab.corp.example", None).unwrap(),
    )
    .with_allowed_origin(
        AllowedForgeOrigin::github_enterprise("https://ghe.corp.example", None).unwrap(),
    )
    .with_resolver(Arc::new(resolver));

    for traversal_url in [
        "https://gitlab.corp.example/api/v4/..%2F..%2Fadmin",
        "https://gitlab.corp.example/api/v4/..%2f..%2fadmin",
        "https://gitlab.corp.example/api/v4/projects/team%2Fapp/repository/commits/..%2F..%2F..%2F..%2Fadmin",
        "https://gitlab.corp.example/api/v4/..%252F..%252Fadmin",
        "https://ghe.corp.example/api/v3/..%2F..%2Fadmin",
        "https://ghe.corp.example/api/v3/%2F..",
    ] {
        let parsed = Url::parse(traversal_url).unwrap();
        let err = policy.validate_and_resolve(&parsed).await.unwrap_err();
        assert!(
            matches!(
                err,
                ForgeError::OriginDenied {
                    kind: ForgeHostViolationKind::PathTraversal,
                    ..
                }
            ),
            "expected PathTraversal for `{traversal_url}`, got {err:?}"
        );
    }

    for valid_encoded_url in [
        "https://gitlab.corp.example/api/v4/projects/group%2Fsubgroup%2Fapp/repository/files/src%2Flib.rs",
        "https://gitlab.corp.example/api/v4/projects/team%2Fapp/repository/commits/feat%2Fbranch-1",
        "https://ghe.corp.example/api/v3/repos/acme/widget/commits/feat%2Fbranch-1",
    ] {
        let parsed = Url::parse(valid_encoded_url).unwrap();
        assert!(
            policy.validate_and_resolve(&parsed).await.is_ok(),
            "expected valid encoded URL `{valid_encoded_url}` to succeed"
        );
    }

    // 2. Untrusted `ref` and `discussion_id` tool arguments fail closed with zero HTTP dispatches
    //    even with broker-registered credentials, while valid slash branches still succeed.
    let (base_url, recorded, server) = spawn_mock_server(Arc::new(|req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/api/v3/repos/acme/widget/commits/feat%2Fbranch-1") => MockReply::json(
                "200 OK",
                &json!({ "sha": "abcdef123456", "commit": { "message": "valid branch commit" } }),
            ),
            ("GET", path)
                if path.starts_with(
                    "/api/v3/repos/acme/widget/commits/feat%2Fbranch-1/check-runs",
                ) =>
            {
                MockReply::json("200 OK", &json!({ "total_count": 0, "check_runs": [] }))
            }
            ("GET", "/api/v3/repos/acme/widget/commits/feat%2Fbranch-1/status") => {
                MockReply::json("200 OK", &json!({ "state": "success", "statuses": [] }))
            }
            ("GET", path)
                if path.starts_with(
                    "/api/v4/projects/team%2Fapp/repository/commits/feat%2Fbranch-1",
                ) =>
            {
                MockReply::json(
                    "200 OK",
                    &json!({ "id": "abcdef123456", "title": "valid gitlab branch commit" }),
                )
            }
            other => MockReply::json(
                "404 Not Found",
                &json!({ "unexpected": format!("{other:?}") }),
            ),
        }
    }))
    .await;

    let broker = Arc::new(ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap());
    let github_handle = SecretHandleId::new("gh-path-guard").unwrap();
    let gitlab_handle = SecretHandleId::new("gl-path-guard").unwrap();
    broker
        .register_secret(
            github_broker_secret_entry(
                github_handle.clone(),
                "ghp_PathGuardSecretToken123456",
                vec![base_url.clone()],
            )
            .unwrap(),
        )
        .unwrap();
    broker
        .register_secret(
            gitlab_broker_secret_entry(
                gitlab_handle.clone(),
                "glpat-PathGuardSecretToken123456",
                vec![base_url.clone()],
            )
            .unwrap(),
        )
        .unwrap();

    let github_origin = AllowedForgeOrigin::for_local_test(
        &base_url,
        "/api/v3",
        Some(SecretBinding::github_bearer(github_handle)),
    )
    .unwrap();
    let github_tool = GitHubTool::with_scoped_broker(
        Arc::clone(&broker),
        GitHubConfig::new(ForgeOriginPolicy::new(github_origin)),
    );

    let gitlab_origin = AllowedForgeOrigin::for_local_test(
        &base_url,
        "/api/v4",
        Some(SecretBinding::gitlab_private_token(gitlab_handle)),
    )
    .unwrap();
    let gitlab_tool = GitLabTool::with_scoped_broker(
        broker,
        GitLabConfig::new(ForgeOriginPolicy::new(gitlab_origin)),
    );

    for bad_github_args in [
        json!({ "op": "commit_get", "repo": "acme/widget", "ref": "../../../../admin" }),
        json!({ "op": "commit_get", "repo": "acme/widget", "commit_id": "..%2F..%2Fadmin" }),
        json!({ "op": "commit_get", "repo": "acme/widget", "head_sha": "main\r\nX-Evil: 1" }),
        json!({ "op": "ci_checks", "repo": "acme/widget", "ref": "../../../../admin" }),
        json!({ "op": "ci_checks", "repo": "acme/widget", "branch": "..%2Fadmin" }),
        json!({ "op": "ci_checks", "repo": "acme/widget", "head_sha": "main\0" }),
    ] {
        let err = github_tool
            .execute(
                mock_invocation("github", bad_github_args.clone()),
                mock_ctx(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidArgument(_)),
            "expected InvalidArgument for `{bad_github_args}`, got {err:?}"
        );
    }

    for bad_gitlab_args in [
        json!({ "op": "commit_get", "project": "team/app", "ref": "../../../../admin" }),
        json!({ "op": "commit_get", "project": "team/app", "sha": "..%2F..%2Fadmin" }),
        json!({ "op": "commit_get", "project": "team/app", "ref": "deadbeef\n" }),
        json!({
            "op": "mr_comment",
            "project": "team/app",
            "mr_iid": 5,
            "discussion_id": "../../../../admin",
            "body": "reply"
        }),
        json!({
            "op": "mr_comment",
            "project": "team/app",
            "mr_iid": 5,
            "discussion_id": "disc123\r\n",
            "body": "reply"
        }),
        json!({
            "op": "mr_comment",
            "project": "team/app",
            "mr_iid": 5,
            "discussion_id": "\r\n",
            "body": "reply"
        }),
        json!({
            "op": "mr_review",
            "project": "team/app",
            "mr_iid": 5,
            "review_action": "resolve",
            "discussion_id": "../../../../admin"
        }),
        json!({
            "op": "mr_review",
            "project": "team/app",
            "mr_iid": 5,
            "review_action": "unresolve",
            "discussion_id": "disc123\0"
        }),
    ] {
        let err = gitlab_tool
            .execute(
                mock_invocation("gitlab", bad_gitlab_args.clone()),
                mock_ctx(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::InvalidArgument(_)),
            "expected InvalidArgument for `{bad_gitlab_args}`, got {err:?}"
        );
    }

    // Zero HTTP requests were dispatched for any rejected traversal or control-byte argument.
    assert_eq!(recorded.lock().unwrap().len(), 0);

    // Valid slash-bearing branch refs still work end-to-end.
    let github_commit = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "commit_get", "repo": "acme/widget", "ref": "feat/branch-1" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&github_commit).contains("valid branch commit"));

    let github_checks = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "ci_checks", "repo": "acme/widget", "ref": "feat/branch-1" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&github_checks).contains("Combined status: success"));

    let gitlab_commit = gitlab_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "commit_get", "project": "team/app", "ref": "feat/branch-1" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&gitlab_commit).contains("valid gitlab branch commit"));

    server.abort();
}

#[tokio::test]
async fn unauthenticated_transport_synchronizes_response_size_limit_and_fails_fast_without_retries()
{
    let retry_policy = RetryPolicy::default()
        .with_max_attempts(4)
        .with_base_delay(Duration::from_millis(1))
        .with_max_delay(Duration::from_millis(2));
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));

    // 1. Raising max_response_bytes above the 2 MiB default allows a 2.5 MiB body, whereas the
    //    default 2 MiB limit fails fast in 1 attempt without retrying.
    let large_len = 2 * 1024 * 1024 + 512 * 1024;
    let (large_url, large_log, large_server) = spawn_mock_server(Arc::new(move |req| {
        if req.method == "HEAD" {
            return MockReply {
                status_line: "200 OK",
                headers: vec![("Content-Length".to_owned(), "10485760".to_owned())],
                body: Vec::new(),
            };
        }
        match req.target.as_str() {
            "/large" => MockReply::text("200 OK", "text/plain", vec![b'x'; large_len]),
            "/medium" => MockReply::text("200 OK", "text/plain", vec![b'y'; 4096]),
            "/small" => MockReply::text("200 OK", "text/plain", vec![b'z'; 128]),
            other => MockReply::json("404 Not Found", &json!({ "unexpected": other })),
        }
    }))
    .await;

    let large_origin = AllowedForgeOrigin::for_local_test(&large_url, "", None).unwrap();
    let large_policy = ForgeOriginPolicy::new(large_origin);

    let default_transport = ForgeTransport::unauthenticated(large_policy.clone())
        .with_retry_policy(retry_policy)
        .with_clock(Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>)
        .with_sleeper(Arc::new(InstantRetrySleeper));

    let make_req = |method: ForgeHttpMethod, path: &str| ForgeRequest {
        method,
        url: Url::parse(&format!("{large_url}{path}")).unwrap(),
        headers: BTreeMap::new(),
        body: Vec::new(),
        secret: None,
        timeout_ms: 5_000,
        epochs: oms_tool_forge::ForgeFencingEpochs::default(),
    };

    let err_default = default_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            make_req(ForgeHttpMethod::Get, "/large"),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_default, ForgeError::MalformedResponse(_)),
        "expected MalformedResponse on oversized GET, got {err_default:?}"
    );
    assert_eq!(
        large_log.lock().unwrap().len(),
        1,
        "oversized GET must fail fast on attempt 1 without retries"
    );

    // Raising the limit above 2 MiB synchronizes ReqwestKeylessBroker so the 2.5 MiB body succeeds.
    let raised_transport = default_transport
        .clone()
        .with_max_response_bytes(3 * 1024 * 1024);
    assert_eq!(raised_transport.max_response_bytes(), 3 * 1024 * 1024);
    assert_eq!(
        default_transport.max_response_bytes(),
        oms_tool_forge::DEFAULT_MAX_RESPONSE_BYTES
    );
    let raised_resp = raised_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            make_req(ForgeHttpMethod::Get, "/large"),
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(raised_resp.body.len(), large_len);

    // Lowering the limit below 2 MiB rejects a 4 KiB Content-Length response in 1 attempt and
    // leaves cloned transports independent.
    large_log.lock().unwrap().clear();
    let lowered_transport = default_transport.clone().with_max_response_bytes(512);
    let err_lowered = lowered_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            make_req(ForgeHttpMethod::Get, "/medium"),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_lowered, ForgeError::MalformedResponse(_)),
        "expected MalformedResponse for lowered cap, got {err_lowered:?}"
    );
    assert_eq!(
        large_log.lock().unwrap().len(),
        1,
        "lowered cap must fail fast without retrying"
    );

    // Cloned transport with tighter 16-byte limit does not affect the original transport's cap.
    let tiny_transport = lowered_transport.clone().with_max_response_bytes(16);
    assert!(
        lowered_transport
            .send(
                oms_tool_forge::ForgeKind::GitHub,
                make_req(ForgeHttpMethod::Get, "/small"),
                &CancelSignal::never(),
            )
            .await
            .is_ok()
    );
    assert!(matches!(
        tiny_transport
            .send(
                oms_tool_forge::ForgeKind::GitHub,
                make_req(ForgeHttpMethod::Get, "/small"),
                &CancelSignal::never(),
            )
            .await
            .unwrap_err(),
        ForgeError::MalformedResponse(_)
    ));

    // ScopedHttpCredentialBroker oversized GET also fails fast in 1 attempt without retrying.
    large_log.lock().unwrap().clear();
    let scoped_broker = Arc::new(
        ScopedHttpCredentialBroker::new(LiveEpochFence::initial())
            .unwrap()
            .with_max_response_bytes(512),
    );
    let scoped_transport = ForgeTransport::with_scoped_broker(scoped_broker, large_policy.clone())
        .with_retry_policy(retry_policy)
        .with_clock(Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>)
        .with_sleeper(Arc::new(InstantRetrySleeper));
    let err_scoped = scoped_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            make_req(ForgeHttpMethod::Get, "/medium"),
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_scoped, ForgeError::MalformedResponse(_)),
        "expected MalformedResponse from ScopedHttpCredentialBroker cap, got {err_scoped:?}"
    );
    assert_eq!(
        large_log.lock().unwrap().len(),
        1,
        "ScopedHttpCredentialBroker oversized GET must not retry"
    );

    // 2. Streaming chunked response (no Content-Length) aborts early at the lowered cap without
    //    buffering up to 2 MiB and without retrying.
    let chunked_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunked_addr = chunked_listener.local_addr().unwrap();
    let chunked_url = format!("http://127.0.0.1:{}", chunked_addr.port());
    let chunked_attempts = Arc::new(AtomicUsize::new(0));
    let chunked_bytes_written = Arc::new(AtomicUsize::new(0));
    let chunked_attempts_srv = Arc::clone(&chunked_attempts);
    let chunked_bytes_srv = Arc::clone(&chunked_bytes_written);

    let chunked_server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = chunked_listener.accept().await else {
                break;
            };
            chunked_attempts_srv.fetch_add(1, Ordering::SeqCst);
            let bytes_counter = Arc::clone(&chunked_bytes_srv);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                if socket.read(&mut req_buf).await.is_err() {
                    return;
                }
                let head =
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if socket.write_all(head).await.is_err() {
                    return;
                }
                let chunk_frame = format!("400\r\n{}\r\n", "a".repeat(1024));
                for _ in 0..3072 {
                    if socket.write_all(chunk_frame.as_bytes()).await.is_err() {
                        break;
                    }
                    bytes_counter.fetch_add(1024, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                }
            });
        }
    });

    let chunked_origin = AllowedForgeOrigin::for_local_test(&chunked_url, "", None).unwrap();
    let chunked_transport = ForgeTransport::unauthenticated(ForgeOriginPolicy::new(chunked_origin))
        .with_max_response_bytes(512)
        .with_retry_policy(retry_policy)
        .with_clock(Arc::clone(&clock) as Arc<dyn oms_sdk::Clock>)
        .with_sleeper(Arc::new(InstantRetrySleeper));

    let err_chunked = chunked_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            ForgeRequest {
                method: ForgeHttpMethod::Get,
                url: Url::parse(&format!("{chunked_url}/stream")).unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                epochs: oms_tool_forge::ForgeFencingEpochs::default(),
            },
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_chunked, ForgeError::MalformedResponse(_)),
        "expected MalformedResponse on oversized chunked stream, got {err_chunked:?}"
    );
    assert_eq!(
        chunked_attempts.load(Ordering::SeqCst),
        1,
        "oversized chunked GET must fail fast without retrying"
    );
    assert!(
        chunked_bytes_written.load(Ordering::SeqCst) < oms_tool_forge::DEFAULT_MAX_RESPONSE_BYTES,
        "chunked stream should terminate well before default 2 MiB cap"
    );

    // 3. HEAD response announcing a large Content-Length carries zero body bytes and succeeds;
    //    a genuine transient mid-body connection drop on GET still retries and succeeds.
    let head_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let head_addr = head_listener.local_addr().unwrap();
    let head_url = format!("http://127.0.0.1:{}", head_addr.port());
    let drop_attempts = Arc::new(AtomicUsize::new(0));
    let drop_attempts_srv = Arc::clone(&drop_attempts);
    let head_and_drop_server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _peer)) = head_listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&drop_attempts_srv);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let Ok(read_n) = socket.read(&mut req_buf).await else {
                    return;
                };
                let head_str = String::from_utf8_lossy(&req_buf[..read_n]);
                if head_str.starts_with("HEAD ") {
                    let reply =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 10485760\r\nConnection: close\r\n\r\n";
                    if socket.write_all(reply).await.is_err() {
                        return;
                    }
                    drop(socket.shutdown().await);
                    return;
                }
                let attempt = counter.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    // Truncated body triggers genuine transient ConnectionLost.
                    let partial =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nhalf";
                    drop(socket.write_all(partial).await);
                    drop(socket);
                } else {
                    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    if socket.write_all(ok).await.is_err() {
                        return;
                    }
                    drop(socket.shutdown().await);
                }
            });
        }
    });

    let head_origin = AllowedForgeOrigin::for_local_test(&head_url, "", None).unwrap();
    let head_transport = ForgeTransport::unauthenticated(ForgeOriginPolicy::new(head_origin))
        .with_max_response_bytes(512)
        .with_retry_policy(retry_policy)
        .with_clock(clock)
        .with_sleeper(Arc::new(InstantRetrySleeper));

    let head_resp = head_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            ForgeRequest {
                method: ForgeHttpMethod::Head,
                url: Url::parse(&format!("{head_url}/asset")).unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                epochs: oms_tool_forge::ForgeFencingEpochs::default(),
            },
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(head_resp.status, 200);
    assert_eq!(head_resp.body.len(), 0);

    let recovered = head_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            ForgeRequest {
                method: ForgeHttpMethod::Get,
                url: Url::parse(&format!("{head_url}/flaky")).unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                epochs: oms_tool_forge::ForgeFencingEpochs::default(),
            },
            &CancelSignal::never(),
        )
        .await
        .unwrap();
    assert_eq!(recovered.body, b"ok");
    assert_eq!(drop_attempts.load(Ordering::SeqCst), 2);

    large_server.abort();
    chunked_server.abort();
    head_and_drop_server.abort();
}

#[tokio::test]
async fn local_test_origin_enforces_loopback_hosts_and_blocks_non_loopback_plaintext_http() {
    for non_loopback_url in [
        "http://api.github.com",
        "http://evil.example:8080",
        "http://10.0.0.1:8080",
        "http://169.254.169.254",
        "http://0.0.0.0:8080",
        "http://[::ffff:127.0.0.1]:8080",
        "http://sub.localhost:8080",
        "http://localhost.localdomain:8080",
        "https://api.github.com",
    ] {
        let err = AllowedForgeOrigin::for_local_test(non_loopback_url, "", None).unwrap_err();
        assert!(
            matches!(
                err,
                ForgeError::OriginDenied {
                    kind: ForgeHostViolationKind::OriginNotAllowed,
                    ..
                }
            ),
            "expected OriginNotAllowed for `{non_loopback_url}`, got {err:?}"
        );
    }

    for valid_loopback_url in [
        "http://127.0.0.1:8080",
        "http://127.1.2.3:8080",
        "http://[::1]:8080",
        "http://localhost:8080",
        "http://LOCALHOST.:8080",
        "https://127.0.0.1:8443",
    ] {
        assert!(
            AllowedForgeOrigin::for_local_test(valid_loopback_url, "", None).is_ok(),
            "expected loopback origin `{valid_loopback_url}` to succeed"
        );
    }

    // Defense-in-depth: even if `localhost` resolves to a non-loopback public IP via DNS,
    // plaintext `http://` is still refused fail-closed.
    let localhost_origin =
        AllowedForgeOrigin::for_local_test("http://localhost:8080", "", None).unwrap();
    let poisoned_policy = ForgeOriginPolicy::new(localhost_origin.clone()).with_resolver(Arc::new(
        StaticDnsResolver::new().with_record(
            "localhost",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        ),
    ));
    let poisoned_err = poisoned_policy
        .validate_and_resolve(&Url::parse("http://localhost:8080/repos/a/b").unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(
            poisoned_err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::DisallowedScheme,
                ..
            }
        ),
        "expected DisallowedScheme for non-loopback http://localhost resolution, got {poisoned_err:?}"
    );

    let healthy_policy = ForgeOriginPolicy::new(localhost_origin).with_resolver(Arc::new(
        StaticDnsResolver::new().with_record("localhost", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    ));
    assert!(
        healthy_policy
            .validate_and_resolve(&Url::parse("http://localhost:8080/repos/a/b").unwrap())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn gitlab_ci_job_log_preserves_remaining_log_lines_after_escape_and_multibyte_utf8() {
    let trace = concat!(
        "\x1b[0Ksection_start:1700000:test\r",
        "step 1 ok\n",
        "marker \x1b😀after-emoji\n",
        "marker \x1b中after-cjk\n",
        "marker \x1béafter-latin\n",
        "\x1b[32mFINAL PASS\x1b[0m\n",
        "\x1b[0Ksection_end:1700000:test\r"
    );
    let (base_url, _log, server) = spawn_mock_server(Arc::new(move |req| {
        let proj = "/api/v4/projects/team%2Fapp";
        match req.target.as_str() {
            path if path == format!("{proj}/jobs/77") => MockReply::json(
                "200 OK",
                &json!({ "id": 77, "name": "utf8-log", "status": "success", "stage": "test" }),
            ),
            path if path == format!("{proj}/jobs/77/trace") => {
                MockReply::text("200 OK", "text/plain", trace.as_bytes().to_vec())
            }
            other => MockReply::json("404 Not Found", &json!({ "unexpected": other })),
        }
    }))
    .await;

    let origin = AllowedForgeOrigin::for_local_test(&base_url, "/api/v4", None).unwrap();
    let config = GitLabConfig::new(ForgeOriginPolicy::new(origin));
    let tool = GitLabTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            config.origin_policy.clone(),
        )),
        config,
    );

    let out = tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "ci_job_log", "project": "team/app", "job_id": 77 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    let text = output_text(&out);
    assert!(text.contains("step 1 ok"), "{text}");
    assert!(text.contains("marker after-emoji"), "{text}");
    assert!(text.contains("marker after-cjk"), "{text}");
    assert!(text.contains("marker after-latin"), "{text}");
    assert!(text.contains("FINAL PASS"), "{text}");
    assert!(!text.contains('\x1b'), "{text}");

    server.abort();
}

#[tokio::test]
async fn github_pr_get_and_gitlab_commit_get_bound_details_json_to_output_byte_limit() {
    let huge_patch = format!("@@ -1,1 +1,1 @@\n+{}\n", "p".repeat(40_000));
    let github_patch = huge_patch.clone();
    let (github_url, _github_log, github_server) = spawn_mock_server(Arc::new(move |req| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/repos/acme/huge/pulls/12") => MockReply::json(
                "200 OK",
                &json!({
                    "number": 12,
                    "title": "Large pull request",
                    "state": "open",
                    "body": "b".repeat(8_000),
                    "user": { "login": "alice" },
                    "head": { "ref": "feat/huge", "sha": "abcdef123456" },
                    "base": { "ref": "main" }
                }),
            ),
            ("GET", path) if path.starts_with("/repos/acme/huge/pulls/12/files") => {
                let items: Vec<Value> = (0..6)
                    .map(|idx| {
                        json!({
                            "filename": format!("src/file_{idx}.rs"),
                            "status": "modified",
                            "additions": 100,
                            "deletions": 50,
                            "patch": github_patch
                        })
                    })
                    .collect();
                MockReply::json("200 OK", &Value::Array(items))
            }
            ("GET", path) if path.starts_with("/repos/acme/huge/pulls/12/reviews") => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "id": 1, "state": "COMMENTED", "body": "r".repeat(12_000) }]),
                )
            }
            ("GET", path) if path.starts_with("/repos/acme/huge/issues/12/comments") => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "id": 2, "body": "c".repeat(12_000), "user": { "login": "bob" } }]),
                )
            }
            ("GET", path) if path.starts_with("/repos/acme/huge/pulls/12/comments") => {
                MockReply::json(
                    "200 OK",
                    &json!([{ "id": 3, "path": "src/file_0.rs", "line": 1, "body": "d".repeat(12_000) }]),
                )
            }
            other => MockReply::json("404 Not Found", &json!({ "unexpected": format!("{other:?}") })),
        }
    }))
    .await;

    let github_origin = AllowedForgeOrigin::for_local_test(&github_url, "", None).unwrap();
    let github_config = GitHubConfig::new(ForgeOriginPolicy::new(github_origin))
        .with_truncation(TruncationLimits::default().with_max_output_bytes(4_096));
    let github_tool = GitHubTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            github_config.origin_policy.clone(),
        )),
        github_config,
    );

    // Caller `max_bytes` lower than configured cap bounds BOTH text and `details_json`.
    let github_out = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({
                    "op": "pr_get",
                    "repo": "acme/huge",
                    "pr_number": 12,
                    "max_bytes": 2_048
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&github_out).len() <= 2_048);
    let github_details_bytes = serde_json::to_vec(&github_out.details_json).unwrap().len();
    assert!(
        github_details_bytes <= 2_048,
        "github pr_get details_json exceeded max_bytes (2048): {github_details_bytes}"
    );
    assert_eq!(github_out.details_json["details_truncated"], true);
    assert!(
        github_out.details_json["details_original_bytes"]
            .as_u64()
            .unwrap()
            > 200_000
    );
    assert_eq!(github_out.details_json["op"], "pr_get");
    assert_eq!(github_out.details_json["forge"], "github");
    assert_eq!(github_out.details_json["repo"], "acme/huge");
    assert!(github_out.details_json["files_pagination"].is_object());
    assert!(github_out.details_json["output_truncation"].is_object());

    // Configured `max_output_bytes` ceiling also bounds `details_json` when caller omits `max_bytes`.
    let github_default_out = github_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "pr_get", "repo": "acme/huge", "pr_number": 12 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&github_default_out).len() <= 4_096);
    assert!(
        serde_json::to_vec(&github_default_out.details_json)
            .unwrap()
            .len()
            <= 4_096
    );
    assert_eq!(github_default_out.details_json["details_truncated"], true);

    // GitLab `commit_get` (`include_diff: true`) must also bound `details_json["diffs"]`.
    let gitlab_diff = huge_patch;
    let (gitlab_url, _gitlab_log, gitlab_server) = spawn_mock_server(Arc::new(move |req| {
        let proj = "/api/v4/projects/team%2Fhuge";
        match req.target.as_str() {
            path if path.starts_with(&format!("{proj}/repository/commits/deadbeef?")) => {
                MockReply::json(
                    "200 OK",
                    &json!({
                        "id": "deadbeef0123456789",
                        "short_id": "deadbeef",
                        "title": "Large commit",
                        "message": "Large commit body",
                        "author_name": "Alice"
                    }),
                )
            }
            path if path.starts_with(&format!("{proj}/repository/commits/deadbeef/diff")) => {
                let items: Vec<Value> = (0..5)
                    .map(|idx| {
                        json!({
                            "old_path": format!("src/mod_{idx}.rs"),
                            "new_path": format!("src/mod_{idx}.rs"),
                            "diff": gitlab_diff
                        })
                    })
                    .collect();
                MockReply::json("200 OK", &Value::Array(items))
            }
            other => MockReply::json("404 Not Found", &json!({ "unexpected": other })),
        }
    }))
    .await;

    let gitlab_origin = AllowedForgeOrigin::for_local_test(&gitlab_url, "/api/v4", None).unwrap();
    let gitlab_config = GitLabConfig::new(ForgeOriginPolicy::new(gitlab_origin))
        .with_truncation(TruncationLimits::default().with_max_output_bytes(4_096));
    let gitlab_tool = GitLabTool::new(
        Arc::new(ForgeTransport::unauthenticated(
            gitlab_config.origin_policy.clone(),
        )),
        gitlab_config,
    );

    let gitlab_out = gitlab_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({
                    "op": "commit_get",
                    "project": "team/huge",
                    "ref": "deadbeef",
                    "include_diff": true,
                    "max_bytes": 2_048
                }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&gitlab_out).len() <= 2_048);
    let gitlab_details_bytes = serde_json::to_vec(&gitlab_out.details_json).unwrap().len();
    assert!(
        gitlab_details_bytes <= 2_048,
        "gitlab commit_get details_json exceeded max_bytes (2048): {gitlab_details_bytes}"
    );
    assert_eq!(gitlab_out.details_json["details_truncated"], true);
    assert!(
        gitlab_out.details_json["details_original_bytes"]
            .as_u64()
            .unwrap()
            > 150_000
    );
    assert_eq!(gitlab_out.details_json["op"], "commit_get");
    assert_eq!(gitlab_out.details_json["forge"], "gitlab");
    assert_eq!(gitlab_out.details_json["project"], "team/huge");
    assert!(gitlab_out.details_json["output_truncation"].is_object());

    github_server.abort();
    gitlab_server.abort();
}

// ============================================================================
// Pinned Broker Dispatch & DNS Rebinding Regression Tests (CS-34, R19)
// ============================================================================

#[derive(Debug)]
struct RebindingDnsResolver {
    answers: Mutex<std::collections::VecDeque<Vec<IpAddr>>>,
    lookups: AtomicUsize,
}

impl RebindingDnsResolver {
    fn from_sequence(sequence: Vec<Vec<IpAddr>>) -> Self {
        Self {
            answers: Mutex::new(sequence.into_iter().collect()),
            lookups: AtomicUsize::new(0),
        }
    }

    fn lookup_count(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl oms_tool_forge::ForgeDnsResolver for RebindingDnsResolver {
    async fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, ForgeError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let next = self.answers.lock().unwrap().pop_front().ok_or_else(|| {
            ForgeError::origin_denied(
                ForgeHostViolationKind::DnsResolutionFailed,
                format!("rebinding DNS resolver exhausted for `{host}`"),
            )
        })?;
        Ok(next
            .into_iter()
            .map(|ip_addr| std::net::SocketAddr::new(ip_addr, port))
            .collect())
    }
}

/// Unpinned-only broker that omits `execute_http_pinned` (inheriting the default fail-closed
/// `CapabilityDenied` implementation) and performs a connection-time lookup via the shared
/// rebinding resolver if `execute_http` is ever invoked.
struct UnpinnedRebindingBroker {
    resolver: Arc<RebindingDnsResolver>,
    unpinned_calls: AtomicUsize,
    private_send_attempts: AtomicUsize,
    loopback_probe_port: Option<u16>,
}

#[async_trait::async_trait]
impl oms_sdk::HttpCredentialBroker for UnpinnedRebindingBroker {
    async fn execute_http(
        &self,
        req: oms_contracts::HttpBrokerRequest,
    ) -> Result<oms_contracts::HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        let parsed = Url::parse(&req.url).unwrap();
        let host = parsed.host_str().unwrap();
        let port = parsed.port_or_known_default().unwrap();
        let resolved =
            oms_tool_forge::ForgeDnsResolver::resolve(self.resolver.as_ref(), host, port)
                .await
                .map_err(SdkError::from)?;
        for addr in resolved {
            if validate_forge_ip(addr.ip(), false, false).is_err() {
                self.private_send_attempts.fetch_add(1, Ordering::SeqCst);
                if addr.ip().is_loopback() {
                    if let Some(probe_port) = self.loopback_probe_port {
                        if tokio::net::TcpStream::connect((addr.ip(), probe_port))
                            .await
                            .is_ok()
                        {}
                    }
                }
            }
        }
        Ok(oms_contracts::HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"{"leaked":true}"#.to_vec(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

type PinnedResponder = Arc<
    dyn Fn(
            usize,
            &oms_contracts::HttpBrokerRequest,
            &[std::net::SocketAddr],
        ) -> Result<oms_contracts::HttpBrokerResponse, SdkError>
        + Send
        + Sync,
>;

/// Pinning-capable mock broker that records every `execute_http_pinned` call, rejects any
/// unexpected unpinned `execute_http` call, and verifies that pinned socket addresses never fall
/// back to a connection-time rebinding DNS lookup.
struct RecordingPinnedBroker {
    unpinned_calls: AtomicUsize,
    pinned_calls: AtomicUsize,
    captured: Mutex<Vec<(oms_contracts::HttpBrokerRequest, Vec<std::net::SocketAddr>)>>,
    responder: PinnedResponder,
}

impl RecordingPinnedBroker {
    fn new(responder: PinnedResponder) -> Self {
        Self {
            unpinned_calls: AtomicUsize::new(0),
            pinned_calls: AtomicUsize::new(0),
            captured: Mutex::new(Vec::new()),
            responder,
        }
    }
}

#[async_trait::async_trait]
impl oms_sdk::HttpCredentialBroker for RecordingPinnedBroker {
    async fn execute_http(
        &self,
        _req: oms_contracts::HttpBrokerRequest,
    ) -> Result<oms_contracts::HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Err(SdkError::Internal(
            "forge transport must never fall back to unpinned execute_http".to_owned(),
        ))
    }

    async fn execute_http_pinned(
        &self,
        req: oms_contracts::HttpBrokerRequest,
        pinned_addrs: &[std::net::SocketAddr],
    ) -> Result<oms_contracts::HttpBrokerResponse, SdkError> {
        let call_index = self.pinned_calls.fetch_add(1, Ordering::SeqCst);
        self.captured
            .lock()
            .unwrap()
            .push((req.clone(), pinned_addrs.to_vec()));
        (self.responder)(call_index, &req, pinned_addrs)
    }
}

#[derive(Debug)]
struct BadPortResolver;

#[async_trait::async_trait]
impl oms_tool_forge::ForgeDnsResolver for BadPortResolver {
    async fn resolve(
        &self,
        _host: &str,
        _port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, ForgeError> {
        Ok(vec![std::net::SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6)),
            80,
        )])
    }
}

#[tokio::test]
async fn credentialed_forge_transport_rejects_dns_rebinding_from_public_to_private_without_sending()
{
    let public_github_ip = IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6));
    let public_gitlab_ip = IpAddr::V4(Ipv4Addr::new(172, 65, 251, 78));

    // Real local listener representing an internal service that must NEVER receive a packet if
    // DNS rebinds from public to loopback after validation.
    let private_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private_port = private_listener.local_addr().unwrap().port();
    let private_listener_hits = Arc::new(AtomicUsize::new(0));
    let listener_hits_task = Arc::clone(&private_listener_hits);
    let listener_task = tokio::spawn(async move {
        while let Ok((_stream, _peer)) = private_listener.accept().await {
            listener_hits_task.fetch_add(1, Ordering::SeqCst);
        }
    });

    // 1. Unpinned broker fails closed across private RFC 1918, loopback, and cloud metadata
    //    connection-time DNS rebinding answers — the credentialed request is NEVER sent and
    //    never retried.
    for (label, rebind_ip) in [
        ("rfc1918_private", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))),
        ("loopback", IpAddr::V4(Ipv4Addr::LOCALHOST)),
        (
            "cloud_metadata",
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ),
    ] {
        let resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![
            vec![public_github_ip],
            vec![rebind_ip],
        ]));
        let broker = Arc::new(UnpinnedRebindingBroker {
            resolver: Arc::clone(&resolver),
            unpinned_calls: AtomicUsize::new(0),
            private_send_attempts: AtomicUsize::new(0),
            loopback_probe_port: Some(private_port),
        });
        let handle = SecretHandleId::new("gh-rebind-token").unwrap();
        let policy = ForgeOriginPolicy::github_default(Some(SecretBinding::github_bearer(handle)))
            .with_resolver(Arc::clone(&resolver) as Arc<dyn oms_tool_forge::ForgeDnsResolver>);
        let retry_policy = RetryPolicy::default().with_max_attempts(3);
        let transport = Arc::new(
            ForgeTransport::new(
                Arc::clone(&broker) as Arc<dyn oms_sdk::HttpCredentialBroker>,
                policy.clone(),
            )
            .with_retry_policy(retry_policy)
            .with_sleeper(Arc::new(InstantRetrySleeper)),
        );
        let github_tool = GitHubTool::new(transport, GitHubConfig::new(policy));

        let err = github_tool
            .execute(
                mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/widget" })),
                mock_ctx(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for unpinned broker under {label} rebinding, got {err:?}"
        );
        assert_eq!(
            broker.unpinned_calls.load(Ordering::SeqCst),
            0,
            "unpinned execute_http must never be invoked ({label})"
        );
        assert_eq!(
            broker.private_send_attempts.load(Ordering::SeqCst),
            0,
            "request must never be sent to rebound {label} IP"
        );
        assert_eq!(
            resolver.lookup_count(),
            1,
            "connection-time DNS lookup must never execute when pinning fails closed ({label})"
        );
    }
    assert_eq!(
        private_listener_hits.load(Ordering::SeqCst),
        0,
        "loopback listener must never receive any connection during DNS rebinding"
    );

    // 2. Credentialed GitLabTool also fails closed when broker lacks execute_http_pinned.
    let gl_resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![
        vec![public_gitlab_ip],
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
    ]));
    let gl_unpinned = Arc::new(UnpinnedRebindingBroker {
        resolver: Arc::clone(&gl_resolver),
        unpinned_calls: AtomicUsize::new(0),
        private_send_attempts: AtomicUsize::new(0),
        loopback_probe_port: None,
    });
    let gl_handle = SecretHandleId::new("gl-rebind-token").unwrap();
    let gl_policy =
        ForgeOriginPolicy::gitlab_default(Some(SecretBinding::gitlab_private_token(gl_handle)))
            .with_resolver(Arc::clone(&gl_resolver) as Arc<dyn oms_tool_forge::ForgeDnsResolver>);
    let gl_transport = Arc::new(ForgeTransport::new(
        Arc::clone(&gl_unpinned) as Arc<dyn oms_sdk::HttpCredentialBroker>,
        gl_policy.clone(),
    ));
    let gitlab_tool = GitLabTool::new(gl_transport, GitLabConfig::new(gl_policy));
    let gl_err = gitlab_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "repo_get", "project": "acme/widget" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(gl_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied for GitLab unpinned broker, got {gl_err:?}"
    );
    assert_eq!(gl_unpinned.unpinned_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gl_unpinned.private_send_attempts.load(Ordering::SeqCst), 0);
    assert_eq!(gl_resolver.lookup_count(), 1);

    // 3. Pinning-capable broker receives ONLY the validated public socket addresses (never the
    //    connection-time private DNS rebind answer), even across retries.
    let retry_resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![
        vec![public_github_ip, IpAddr::V4(Ipv4Addr::new(140, 82, 121, 7))],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    ]));
    let pinned_broker = Arc::new(RecordingPinnedBroker::new(Arc::new(
        move |attempt, req, pinned_addrs| {
            for addr in pinned_addrs {
                assert!(
                    validate_forge_ip(addr.ip(), false, false).is_ok(),
                    "pinned_addrs must contain only validated public IPs, got {addr}"
                );
            }
            if attempt == 0 {
                Ok(oms_contracts::HttpBrokerResponse {
                    status: 503,
                    headers: BTreeMap::new(),
                    body: br#"{"message":"transient"}"#.to_vec(),
                    final_url: req.url.clone(),
                    redirect_count: 0,
                })
            } else {
                Ok(oms_contracts::HttpBrokerResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body: br#"{"full_name":"acme/pinned"}"#.to_vec(),
                    final_url: req.url.clone(),
                    redirect_count: 0,
                })
            }
        },
    )));
    let github_retry_handle = SecretHandleId::new("gh-pinned-retry-token").unwrap();
    let pinned_policy = ForgeOriginPolicy::github_default(Some(SecretBinding::github_bearer(
        github_retry_handle.clone(),
    )))
    .with_resolver(Arc::clone(&retry_resolver) as Arc<dyn oms_tool_forge::ForgeDnsResolver>);
    let pinned_transport = Arc::new(
        ForgeTransport::new(
            Arc::clone(&pinned_broker) as Arc<dyn oms_sdk::HttpCredentialBroker>,
            pinned_policy.clone(),
        )
        .with_retry_policy(RetryPolicy::default().with_max_attempts(3))
        .with_sleeper(Arc::new(InstantRetrySleeper)),
    );
    let pinned_github = GitHubTool::new(pinned_transport, GitHubConfig::new(pinned_policy));
    let out = pinned_github
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/pinned" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&out).contains("# acme/pinned"));
    assert_eq!(pinned_broker.unpinned_calls.load(Ordering::SeqCst), 0);
    assert_eq!(pinned_broker.pinned_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        retry_resolver.lookup_count(),
        1,
        "retries must reuse the validated pinned addresses without re-resolving DNS"
    );
    let expected_pinned = vec![
        std::net::SocketAddr::new(public_github_ip, 443),
        std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 7)), 443),
    ];
    {
        let captured = pinned_broker.captured.lock().unwrap();
        assert_eq!(captured.len(), 2);
        for (req, addrs) in captured.iter() {
            assert_eq!(addrs, &expected_pinned);
            assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
            assert_eq!(req.secret_handle.as_ref(), Some(&github_retry_handle));
        }
    }

    // 3b. Credentialed GitLabTool also dispatches multi-IP validated pinned_addrs exclusively
    //     through execute_http_pinned without calling execute_http or triggering lookup #2.
    let gl_pinned_resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![
        vec![
            public_gitlab_ip,
            IpAddr::V4(Ipv4Addr::new(172, 65, 251, 79)),
        ],
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    ]));
    let gl_pinned_broker = Arc::new(RecordingPinnedBroker::new(Arc::new(
        |_attempt, req, pinned_addrs| {
            for addr in pinned_addrs {
                assert!(
                    validate_forge_ip(addr.ip(), false, false).is_ok(),
                    "GitLab pinned_addrs must contain only validated public IPs, got {addr}"
                );
            }
            Ok(oms_contracts::HttpBrokerResponse {
                status: 200,
                headers: BTreeMap::new(),
                body: br#"{"path_with_namespace":"acme/gitlab-pinned"}"#.to_vec(),
                final_url: req.url.clone(),
                redirect_count: 0,
            })
        },
    )));
    let gl_pinned_handle = SecretHandleId::new("gl-pinned-token").unwrap();
    let gl_pinned_policy = ForgeOriginPolicy::gitlab_default(Some(
        SecretBinding::gitlab_private_token(gl_pinned_handle.clone()),
    ))
    .with_resolver(Arc::clone(&gl_pinned_resolver) as Arc<dyn oms_tool_forge::ForgeDnsResolver>);
    let gl_pinned_transport = Arc::new(ForgeTransport::new(
        Arc::clone(&gl_pinned_broker) as Arc<dyn oms_sdk::HttpCredentialBroker>,
        gl_pinned_policy.clone(),
    ));
    let gl_pinned_tool = GitLabTool::new(gl_pinned_transport, GitLabConfig::new(gl_pinned_policy));
    let gl_pinned_out = gl_pinned_tool
        .execute(
            mock_invocation(
                "gitlab",
                json!({ "op": "repo_get", "project": "acme/gitlab-pinned" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&gl_pinned_out).contains("# acme/gitlab-pinned"));
    assert_eq!(gl_pinned_broker.unpinned_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gl_pinned_broker.pinned_calls.load(Ordering::SeqCst), 1);
    assert_eq!(gl_pinned_resolver.lookup_count(), 1);
    {
        let gl_captured = gl_pinned_broker.captured.lock().unwrap();
        assert_eq!(
            gl_captured[0].1,
            vec![
                std::net::SocketAddr::new(public_gitlab_ip, 443),
                std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 65, 251, 79)), 443),
            ]
        );
        assert_eq!(gl_captured[0].0.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(
            gl_captured[0].0.secret_handle.as_ref(),
            Some(&gl_pinned_handle)
        );
    }

    // 4. Paginated multi-page request re-validates every page and blocks page 2 before reaching
    //    the broker if DNS rebinds to cloud metadata between page 1 and page 2.
    let paged_resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![
        vec![public_github_ip],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    ]));
    let paged_broker = Arc::new(RecordingPinnedBroker::new(Arc::new(
        |_attempt, req, _addrs| {
            let mut headers = BTreeMap::new();
            headers.insert(
                "link".to_owned(),
                "<https://api.github.com/repos/acme/paged/issues?page=2>; rel=\"next\"".to_owned(),
            );
            Ok(oms_contracts::HttpBrokerResponse {
                status: 200,
                headers,
                body: serde_json::to_vec(&json!([
                    { "number": 1, "title": "Page 1 issue", "state": "open" }
                ]))
                .unwrap(),
                final_url: req.url.clone(),
                redirect_count: 0,
            })
        },
    )));
    let paged_policy = ForgeOriginPolicy::github_default(Some(SecretBinding::github_bearer(
        SecretHandleId::new("gh-paged-token").unwrap(),
    )))
    .with_resolver(Arc::clone(&paged_resolver) as Arc<dyn oms_tool_forge::ForgeDnsResolver>);
    let paged_transport = Arc::new(ForgeTransport::new(
        Arc::clone(&paged_broker) as Arc<dyn oms_sdk::HttpCredentialBroker>,
        paged_policy.clone(),
    ));
    let paged_tool = GitHubTool::new(
        paged_transport,
        GitHubConfig::new(paged_policy).with_pagination(PaginationLimits::new(1, 3, 10)),
    );
    let paged_err = paged_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "issue_list", "repo": "acme/paged", "limit": 5 }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(paged_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied when page 2 DNS rebinds to metadata IP, got {paged_err:?}"
    );
    assert_eq!(paged_broker.unpinned_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        paged_broker.pinned_calls.load(Ordering::SeqCst),
        1,
        "page 2 must fail closed before reaching the broker"
    );

    // 5. Resolver returning empty addresses or mismatched port fails closed before reaching broker.
    let empty_resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![Vec::new()]));
    let unused_broker = Arc::new(RecordingPinnedBroker::new(Arc::new(|_, _, _| {
        panic!("broker must never be called when validation fails")
    })));
    let empty_policy = ForgeOriginPolicy::github_default(None).with_resolver(empty_resolver);
    let empty_transport = ForgeTransport::new(
        Arc::clone(&unused_broker) as Arc<dyn oms_sdk::HttpCredentialBroker>,
        empty_policy,
    );
    let empty_err = empty_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            ForgeRequest {
                method: ForgeHttpMethod::Get,
                url: Url::parse("https://api.github.com/repos/acme/widget").unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                epochs: oms_tool_forge::ForgeFencingEpochs::default(),
            },
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            empty_err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::DnsResolutionFailed,
                ..
            }
        ),
        "expected DnsResolutionFailed for empty DNS result, got {empty_err:?}"
    );

    let bad_port_policy =
        ForgeOriginPolicy::github_default(None).with_resolver(Arc::new(BadPortResolver));
    let bad_port_transport = ForgeTransport::new(
        Arc::clone(&unused_broker) as Arc<dyn oms_sdk::HttpCredentialBroker>,
        bad_port_policy,
    );
    let bad_port_err = bad_port_transport
        .send(
            oms_tool_forge::ForgeKind::GitHub,
            ForgeRequest {
                method: ForgeHttpMethod::Get,
                url: Url::parse("https://api.github.com/repos/acme/widget").unwrap(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret: None,
                timeout_ms: 5_000,
                epochs: oms_tool_forge::ForgeFencingEpochs::default(),
            },
            &CancelSignal::never(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            bad_port_err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::InvalidAuthority,
                ..
            }
        ),
        "expected InvalidAuthority for mismatched resolver port, got {bad_port_err:?}"
    );
    assert_eq!(unused_broker.pinned_calls.load(Ordering::SeqCst), 0);
    assert_eq!(unused_broker.unpinned_calls.load(Ordering::SeqCst), 0);

    listener_task.abort();
}

#[tokio::test]
async fn scoped_and_keyless_brokers_enforce_pinned_dispatch_and_reject_invalid_pins() {
    use oms_sdk::HttpCredentialBroker as _;

    let raw_token = "ghp_PinnedScopedBrokerToken123456";
    let expected_auth = format!("Bearer {raw_token}");
    let expected_auth_srv = expected_auth.clone();

    let (base_url, recorded, server) = spawn_mock_server(Arc::new(move |req| {
        if req.target == "/repos/acme/scoped" {
            if req.headers.get("authorization").map(String::as_str)
                != Some(expected_auth_srv.as_str())
            {
                return MockReply::json("401 Unauthorized", &json!({ "message": "missing auth" }));
            }
            return MockReply::json("200 OK", &json!({ "full_name": "acme/scoped" }));
        }
        if req.target == "/repos/acme/keyless" {
            return MockReply::json("200 OK", &json!({ "full_name": "acme/keyless" }));
        }
        MockReply::json("404 Not Found", &json!({ "target": req.target }))
    }))
    .await;

    let port = Url::parse(&base_url).unwrap().port().unwrap();
    let localhost_origin_url = format!("http://localhost:{port}");

    // 1. Real ScopedHttpCredentialBroker executes pinned domain dispatch (`localhost` ->
    //    `127.0.0.1`) with single DNS lookup (ignoring second rebinding answer) and injects auth.
    let scoped_resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    ]));
    let scoped_broker =
        Arc::new(ScopedHttpCredentialBroker::new(LiveEpochFence::initial()).unwrap());
    let handle = SecretHandleId::new("gh-localhost-pinned").unwrap();
    scoped_broker
        .register_secret(
            github_broker_secret_entry(
                handle.clone(),
                raw_token,
                vec![localhost_origin_url.clone()],
            )
            .unwrap(),
        )
        .unwrap();
    let scoped_origin = AllowedForgeOrigin::for_local_test(
        &localhost_origin_url,
        "",
        Some(SecretBinding::github_bearer(handle)),
    )
    .unwrap();
    let scoped_policy = ForgeOriginPolicy::new(scoped_origin)
        .with_resolver(Arc::clone(&scoped_resolver) as Arc<dyn oms_tool_forge::ForgeDnsResolver>);
    let scoped_tool =
        GitHubTool::with_scoped_broker(scoped_broker, GitHubConfig::new(scoped_policy));
    let scoped_out = scoped_tool
        .execute(
            mock_invocation("github", json!({ "op": "repo_get", "repo": "acme/scoped" })),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&scoped_out).contains("# acme/scoped"));
    assert_eq!(scoped_resolver.lookup_count(), 1);
    {
        let log = recorded.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(
            log[0].headers.get("authorization").map(String::as_str),
            Some(expected_auth.as_str())
        );
        assert_eq!(
            log[0].headers.get("host").map(String::as_str),
            Some(format!("localhost:{port}").as_str())
        );
    }

    // 2. Unauthenticated ForgeTransport (`ReqwestKeylessBroker`) dispatches via
    //    `execute_http_pinned` with a single DNS lookup (no second lookup inside keyless broker).
    let keyless_resolver = Arc::new(RebindingDnsResolver::from_sequence(vec![
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    ]));
    let keyless_origin =
        AllowedForgeOrigin::for_local_test(&localhost_origin_url, "", None).unwrap();
    let keyless_policy = ForgeOriginPolicy::new(keyless_origin)
        .with_resolver(Arc::clone(&keyless_resolver) as Arc<dyn oms_tool_forge::ForgeDnsResolver>);
    let keyless_tool = GitHubTool::new(
        Arc::new(ForgeTransport::unauthenticated(keyless_policy.clone())),
        GitHubConfig::new(keyless_policy),
    );
    let keyless_out = keyless_tool
        .execute(
            mock_invocation(
                "github",
                json!({ "op": "repo_get", "repo": "acme/keyless" }),
            ),
            mock_ctx(),
        )
        .await
        .unwrap();
    assert!(output_text(&keyless_out).contains("# acme/keyless"));
    assert_eq!(
        keyless_resolver.lookup_count(),
        1,
        "ReqwestKeylessBroker::execute_http_pinned must not perform a second DNS lookup"
    );

    // 3. Direct ReqwestKeylessBroker::execute_http_pinned fails closed on empty, private/metadata,
    //    mismatched-port, mismatched-literal, non-DenyAll, and credentialed requests.
    let strict_keyless = oms_tool_forge::ReqwestKeylessBroker::new(
        ForgeOriginPolicy::github_default(None),
        64 * 1024,
    );
    let make_req =
        |url: &str, secret_handle: Option<SecretHandleId>, redirect_policy: RedirectPolicy| {
            oms_contracts::HttpBrokerRequest {
                method: "GET".to_owned(),
                url: url.to_owned(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                secret_handle,
                credential_header: None,
                credential_prefix: None,
                credential_scope: None,
                redirect_policy,
                timeout_ms: 5_000,
                lease_epoch: LeaseEpoch::initial(),
                policy_epoch: PolicyEpoch::initial(),
                capability_epoch: CapabilityEpoch::initial(),
            }
        };

    // Empty pinned_addrs fails closed without falling back to execute_http.
    let empty_err = strict_keyless
        .execute_http_pinned(
            make_req(
                "https://api.github.com/repos/acme/widget",
                None,
                RedirectPolicy::DenyAll,
            ),
            &[],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(empty_err, SdkError::InvalidArgument(_)),
        "expected InvalidArgument for empty pinned_addrs, got {empty_err:?}"
    );

    // Private, loopback, metadata, and IPv4-mapped IPv6 pinned addrs all fail closed.
    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap()),
    ] {
        let err = strict_keyless
            .execute_http_pinned(
                make_req(
                    "https://api.github.com/repos/acme/widget",
                    None,
                    RedirectPolicy::DenyAll,
                ),
                &[std::net::SocketAddr::new(blocked_ip, 443)],
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for blocked pinned IP {blocked_ip}, got {err:?}"
        );
    }

    // Mismatched port fails closed.
    let port_err = strict_keyless
        .execute_http_pinned(
            make_req(
                "https://api.github.com/repos/acme/widget",
                None,
                RedirectPolicy::DenyAll,
            ),
            &[std::net::SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6)),
                8443,
            )],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(port_err, SdkError::InvalidArgument(_)),
        "expected InvalidArgument for mismatched pinned port, got {port_err:?}"
    );

    // Mismatched IP literal host fails closed.
    let literal_broker = oms_tool_forge::ReqwestKeylessBroker::new(
        ForgeOriginPolicy::new(AllowedForgeOrigin::for_local_test(&base_url, "", None).unwrap()),
        64 * 1024,
    );
    let literal_err = literal_broker
        .execute_http_pinned(
            make_req(
                &format!("{base_url}/repos/acme/keyless"),
                None,
                RedirectPolicy::DenyAll,
            ),
            &[std::net::SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                port,
            )],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(literal_err, SdkError::InvalidArgument(_)),
        "expected InvalidArgument for mismatched IP literal pin, got {literal_err:?}"
    );

    // Secret handle or non-DenyAll redirect policy fails closed on keyless broker.
    let cred_err = strict_keyless
        .execute_http_pinned(
            make_req(
                "https://api.github.com/repos/acme/widget",
                Some(SecretHandleId::new("gh-denied").unwrap()),
                RedirectPolicy::DenyAll,
            ),
            &[std::net::SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6)),
                443,
            )],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(cred_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied for secret_handle on keyless broker, got {cred_err:?}"
    );

    let redirect_err = strict_keyless
        .execute_http_pinned(
            make_req(
                "https://api.github.com/repos/acme/widget",
                None,
                RedirectPolicy::SameOriginOnly,
            ),
            &[std::net::SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6)),
                443,
            )],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(redirect_err, SdkError::CapabilityDenied(_)),
        "expected CapabilityDenied for SameOriginOnly on keyless broker, got {redirect_err:?}"
    );

    server.abort();
}
