# oms-tool-forge

Opt-in structured GitHub (`github`) and GitLab (`gitlab`) forge tools for [OMS](https://github.com/Oh-My-Soup/oms-next), implementing `oms_sdk::Tool`.

## Tools

### `github` (`GitHubTool`)
Structured GitHub REST API v3 operations for `github.com` and explicitly allowlisted GitHub Enterprise Server instances:
- **Issues**: `issue_list`, `issue_get`, `issue_create`, `issue_comment`, `issue_close`
- **Pull Requests**: `pr_list`, `pr_get`, `pr_diff` (with automatic HTTP 406 per-file fallback), `pr_create`, `pr_comment`, `pr_review`
- **Repository / File / Commit Metadata**: `repo_get`, `file_get` (file decoding with `:start-end`/`:start-`/`:-N` line ranges + directory listings), `commit_list`, `commit_get`
- **CI Workflow / Status Checks**: `ci_runs`, `ci_run_get`, `ci_checks`

### `gitlab` (`GitLabTool`)
Structured GitLab REST API v4 operations for `gitlab.com` and explicitly allowlisted self-hosted GitLab instances (supporting nested group/subgroup namespaces and numeric project IDs):
- **Issues**: `issue_list`, `issue_get`, `issue_create`, `issue_comment`, `issue_close`
- **Merge Requests**: `mr_list`, `mr_get`, `mr_diff`, `mr_create`, `mr_comment`, `mr_review` (`approve`, `unapprove`, `comment`, `request_changes`, `resolve`, `unresolve`)
- **Repository / File / Commit Metadata**: `repo_get`, `file_get` (file decoding with line ranges + repository tree fallback), `commit_list`, `commit_get`
- **CI Pipeline Status Checks**: `ci_pipelines`, `ci_pipeline_get`, `ci_job_log` (ANSI and GitLab section markers stripped)

## RFC-0001 Security Model

- **Zero `unsafe` Code (`CS-15`, `CS-64`)**: Enforced crate-wide via `#![forbid(unsafe_code)]`.
- **Brokered Credential Isolation (`R19`, `CS-54`, `CS-56`)**: Tool configurations, descriptors, arguments, logs, `Debug` output, and errors hold **zero raw tokens**. Credentials are referenced exclusively by opaque `oms_contracts::SecretHandleId` handles injected at the transport boundary by `oms_security_runtime::ScopedHttpCredentialBroker` (`oms_sdk::HttpCredentialBroker`), with each forge origin bound independently so credentials never cross hosts.
- **No Implicit Redirects (`RedirectPolicy::DenyAll`)**: Every outbound request is backed by `reqwest` (`rustls-tls`) with `Policy::none()`, `no_proxy()`, and `RedirectPolicy::DenyAll` enforced both in `ScopedHttpCredentialBroker` and defensively in `ForgeTransport`.
- **Strict Origin Allowlist & SSRF Protection**: Fails closed on any host not present in `ForgeOriginPolicy`. Rejects non-HTTPS schemes (unless explicitly opted in for local testing), embedded URL userinfo, path traversal, cloud metadata endpoints (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`), loopback, multicast, unspecified, non-global/reserved IPv4 and IPv6 ranges (fail-closed outside `2000::/3` plus IETF special-purpose/documentation prefixes), and IPv4-mapped/translated/NAT64/6to4/Teredo IPv6 bypasses. Custom Enterprise / self-hosted origins require explicit allowlisting (and explicit opt-in for RFC 1918 / IPv6 ULA private networks).
- **Replay-Safe Bounded Retries (`R9`, `R13`)**: Idempotent `GET`/`HEAD` requests retry transient `408`/`424`/`429`/`5xx` statuses via `oms-provider-support::retry` with `Retry-After` support and cooperative cancellation; mutating `POST`/`PUT`/`PATCH`/`DELETE` requests never auto-retry.
- **Bounded Pagination & Truncation (`CS-37`)**: Hard compile-time upper bounds cap `per_page`, `max_pages`, `max_items`, HTTP response bytes, decoded file sizes, diff payloads, log tail lines, and formatted tool output bytes/lines.

### Note on GitLab Broker Secret Registration

GitLab REST API v4 uses percent-encoded slashes (`%2F`) inside project and file paths (for example `/api/v4/projects/group%2Fsubgroup%2Frepo/issues`). When registering a GitLab credential with `ScopedHttpCredentialBroker`, use `oms_tool_forge::gitlab_broker_secret_entry` (which binds the secret to the exact canonical origin while letting `oms-tool-forge` enforce `/api/v4/...` prefix containment and reject `..` / `%2e` / `%5c` traversal).

## Development

Requires Rust 1.100.1 with `oms-contracts` and `oms-engine` checked out alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
