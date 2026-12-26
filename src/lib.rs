//! `oms-tool-forge` — Opt-in structured brokered GitHub (`github`) and GitLab (`gitlab`) forge
//! tools for OMS v2 (RFC-0001 §4.3, §4.4 Slot 3, R19, B5).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` (`CS-15`, `CS-64`).
//! - **Brokered Credential Isolation (`R19`, `CS-54`, `CS-56`)**: Zero raw tokens in tool
//!   configs, arguments, `Debug`/`Display` output, or error strings. Credentials are referenced
//!   strictly through opaque [`oms_contracts::SecretHandleId`] handles injected at the transport
//!   boundary by [`oms_security_runtime::ScopedHttpCredentialBroker`] /
//!   [`oms_sdk::HttpCredentialBroker`].
//! - **Strict Redirect Denial (`RedirectPolicy::DenyAll`)**: All outbound requests use `reqwest`
//!   (`rustls-tls`) with `Policy::none()`, `no_proxy()`, and `RedirectPolicy::DenyAll`.
//! - **Fail-Closed Origin Allowlist, Pinned DNS & SSRF Guard**: Supports `github.com`,
//!   `gitlab.com`, and explicitly allowlisted custom GitHub Enterprise / self-hosted GitLab origins
//!   while blocking unallowlisted hosts, URL userinfo, path traversal, cloud metadata, loopback,
//!   multicast, unspecified, reserved ranges, and IPv4-mapped IPv6 bypasses. Every request is
//!   dispatched through [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] with the validated
//!   socket addresses (failing closed if pinning is unavailable) to block post-validation DNS
//!   rebinding.
//! - **Replay-Safe Bounded Retries (`R9`, `R13`)**: Idempotent `GET`/`HEAD` requests retry
//!   transient HTTP errors through [`oms_provider_support::retry`]; mutating `POST`/`PUT`/`PATCH`
//!   requests never auto-retry.
//! - **Bounded Pagination & Truncation (`CS-37`)**: Every list, file, diff, log, and formatted
//!   response enforces explicit compile-time upper caps.

#![forbid(unsafe_code)]

pub mod error;
pub mod format;
pub mod github;
pub mod gitlab;
pub mod origin;
pub mod transport;
pub mod types;

use std::sync::Arc;

pub use error::{
    ForgeError, ForgeHostViolationKind, scrub_forge_body_excerpt, scrub_forge_error_message,
    scrub_url_for_display,
};
pub use format::{
    DecodedFile, DiffFileSummary, decode_base64_file, parse_and_filter_unified_diff,
    parse_file_path_and_range, slice_file_lines, strip_ansi_and_gitlab_markers, tail_log_lines,
    truncate_output, truncate_output_with_limits,
};
pub use github::{DEFAULT_FORGE_USER_AGENT, GITHUB_TOOL_ID, GitHubConfig, GitHubOp, GitHubTool};
pub use gitlab::{GITLAB_TOOL_ID, GitLabConfig, GitLabOp, GitLabTool};
use oms_contracts::{ContractSlot, TrustClass};
use oms_sdk::{RpcToolServer, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use origin::{
    AllowedForgeOrigin, DEFAULT_DNS_TIMEOUT, ForgeDnsResolver, ForgeOriginPolicy,
    GITHUB_DEFAULT_API_URL, GITHUB_DEFAULT_WEB_HOST, GITHUB_ENTERPRISE_API_V3_PREFIX,
    GITLAB_API_V4_PREFIX, GITLAB_DEFAULT_ORIGIN_URL, HARD_MAX_DNS_TIMEOUT, MAX_RESOLVED_ADDRS,
    StaticDnsResolver, TokioDnsResolver, ValidatedForgeTarget, validate_forge_hostname,
    validate_forge_ip,
};
pub use transport::{
    ForgeHttpMethod, ForgeRequest, ForgeResponse, ForgeTransport, InstantRetrySleeper,
    ReqwestKeylessBroker, RetrySleeper, TokioRetrySleeper,
};
pub use types::{
    DEFAULT_MAX_DIFF_BYTES, DEFAULT_MAX_DIR_ENTRIES, DEFAULT_MAX_ITEMS, DEFAULT_MAX_LOG_TAIL_LINES,
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_OUTPUT_LINES, DEFAULT_MAX_PAGES,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_PER_PAGE, DEFAULT_REQUEST_TIMEOUT_MS, ForgeFencingEpochs,
    ForgeKind, GitHubRepoRef, GitLabProjectRef, HARD_MAX_DIFF_BYTES, HARD_MAX_DIR_ENTRIES,
    HARD_MAX_ITEMS, HARD_MAX_LOG_TAIL_LINES, HARD_MAX_OUTPUT_BYTES, HARD_MAX_OUTPUT_LINES,
    HARD_MAX_PAGES, HARD_MAX_PER_PAGE, HARD_MAX_REQUEST_TIMEOUT_MS, HARD_MAX_RESPONSE_BYTES,
    IssueNumber, JobId, LineRange, MergeRequestIid, OutputTruncationMeta, PaginationLimits,
    PaginationMeta, PipelineId, PullRequestNumber, SecretBinding, TruncationLimits, WorkflowRunId,
    github_broker_secret_entry, gitlab_broker_secret_entry,
};

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-forge";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-forge`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-forge`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting `github` and `gitlab`.
pub fn build_rpc_server(
    github_tool: Arc<GitHubTool>,
    gitlab_tool: Arc<GitLabTool>,
) -> RpcToolServer {
    let limits = WireLimits::default();
    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(github_tool)
        .with_tool(gitlab_tool)
}

#[cfg(test)]
mod manifest_tests {
    use oms_contracts::{
        CapabilitySpec, ModuleManifest, ModuleTransport, NetworkProtocol, RedirectPolicy,
    };

    use super::*;

    #[test]
    fn embedded_module_manifest_parses_and_declares_deny_all_forge_origins() {
        let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
        manifest.check_host_compatibility().unwrap();
        assert_eq!(manifest.module_id.as_str(), MODULE_ID);
        assert_eq!(manifest.publisher_id.as_str(), PUBLISHER_ID);
        assert_eq!(manifest.trust_class, TrustClass::TrustedStatic);
        assert_eq!(manifest.transport, ModuleTransport::StaticRust);
        assert!(manifest.entrypoint.is_none());

        let limits = WireLimits::default();
        let info = handshake_info(&limits);
        let expected_confined = default_handshake_info(
            MODULE_ID,
            MODULE_VERSION,
            TrustClass::ConfinedNative,
            &[ContractSlot::Tool],
            &limits,
        );
        assert_eq!(info.trust_class, expected_confined.trust_class);

        let caps = &manifest.interfaces[0].capabilities;
        for origin in ["https://api.github.com", "https://gitlab.com"] {
            assert!(
                caps.contains(&CapabilitySpec::NetworkConnect {
                    origin: origin.to_owned(),
                    protocol: NetworkProtocol::Https,
                    redirect_policy: RedirectPolicy::DenyAll,
                }),
                "manifest missing NetworkConnect(DenyAll) for {origin}"
            );
        }
    }
}
