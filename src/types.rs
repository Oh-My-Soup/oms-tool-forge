//! Strongly typed forge identifiers, repository references, secret bindings, and resource bounds
//! (`CS-27`, `CS-36`, `CS-37`, `CS-82`, `R19`).

use std::fmt;

use oms_contracts::{
    CapabilityEpoch, CredentialScope, LeaseEpoch, PolicyEpoch, SecretHandleId, ToolInvocation,
};
use oms_sdk::SdkError;
use oms_security_runtime::BrokerSecretEntry;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde::{Deserialize, Deserializer, Serialize, de};
use url::Url;

use crate::error::ForgeError;

/// Default page size requested from GitHub and GitLab REST APIs.
pub const DEFAULT_PER_PAGE: u32 = 30;

/// Hard maximum page size requested in a single API call (`CS-37`).
pub const HARD_MAX_PER_PAGE: u32 = 100;

/// Default maximum pages traversed when paginating list endpoints (`CS-37`).
pub const DEFAULT_MAX_PAGES: u32 = 3;

/// Hard maximum pages traversed for a single tool invocation (`CS-37`).
pub const HARD_MAX_PAGES: u32 = 10;

/// Default maximum items returned by list operations (`CS-37`).
pub const DEFAULT_MAX_ITEMS: usize = 50;

/// Hard maximum items returned by list operations (`CS-37`).
pub const HARD_MAX_ITEMS: usize = 200;

/// Default maximum HTTP response body size accepted from a forge API (2 MiB, `CS-37`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Hard maximum HTTP response body size accepted from a forge API (8 MiB, `CS-37`).
pub const HARD_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum formatted Markdown output bytes returned to the model (64 KiB, `CS-37`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Hard maximum formatted Markdown output bytes returned to the model (256 KiB, `CS-37`).
pub const HARD_MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Default maximum formatted output lines returned to the model (`CS-37`).
pub const DEFAULT_MAX_OUTPUT_LINES: usize = 500;

/// Hard maximum formatted output lines returned to the model (`CS-37`).
pub const HARD_MAX_OUTPUT_LINES: usize = 2_000;

/// Default maximum diff text bytes returned by PR/MR diff operations (64 KiB, `CS-37`).
pub const DEFAULT_MAX_DIFF_BYTES: usize = 64 * 1024;

/// Hard maximum diff text bytes returned by PR/MR diff operations (256 KiB, `CS-37`).
pub const HARD_MAX_DIFF_BYTES: usize = 256 * 1024;

/// Default log lines tailed by CI job log operations (`CS-37`).
pub const DEFAULT_MAX_LOG_TAIL_LINES: usize = 200;

/// Hard maximum log lines tailed by CI job log operations (`CS-37`).
pub const HARD_MAX_LOG_TAIL_LINES: usize = 1_000;

/// Default maximum directory/tree entries formatted in `file_get` (`CS-37`).
pub const DEFAULT_MAX_DIR_ENTRIES: usize = 200;

/// Hard maximum directory/tree entries formatted in `file_get` (`CS-37`).
pub const HARD_MAX_DIR_ENTRIES: usize = 1_000;

/// Default request timeout in milliseconds (30 seconds).
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;

/// Hard maximum request timeout in milliseconds (120 seconds, `CS-37`).
pub const HARD_MAX_REQUEST_TIMEOUT_MS: u64 = 120_000;

/// Strict URL path-segment percent-encoding set (RFC 3986 unreserved characters left unencoded).
pub(crate) const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Percent-encode a single URL path segment (encodes `/` as `%2F` as required by GitLab API v4).
pub(crate) fn encode_path_segment(segment: &str) -> String {
    utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Supported code hosting forge platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForgeKind {
    GitHub,
    GitLab,
}

impl ForgeKind {
    /// Canonical lowercase identifier for this forge.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
        }
    }
}

impl fmt::Display for ForgeKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

macro_rules! define_positive_forge_id {
    ($(#[$meta:meta])* $name:ident, $label:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(u64);

        impl $name {
            /// Construct a validated positive identifier (rejects `0`).
            pub fn new(value: u64) -> Result<Self, ForgeError> {
                if value == 0 {
                    return Err(ForgeError::InvalidArgument(format!(
                        "{} must be a positive integer (>= 1)",
                        $label
                    )));
                }
                Ok(Self(value))
            }

            /// Return the underlying positive integer value.
            pub const fn as_u64(self) -> u64 {
                self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = u64::deserialize(deserializer)?;
                Self::new(raw).map_err(de::Error::custom)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}", self.0)
            }
        }
    };
}

define_positive_forge_id!(
    /// Positive GitHub issue number or GitLab issue IID (`CS-27`).
    IssueNumber,
    "issue_number"
);
define_positive_forge_id!(
    /// Positive GitHub pull request number (`CS-27`).
    PullRequestNumber,
    "pr_number"
);
define_positive_forge_id!(
    /// Positive GitLab project-scoped merge request IID (`CS-27`).
    MergeRequestIid,
    "mr_iid"
);
define_positive_forge_id!(
    /// Positive GitHub Actions workflow run identifier (`CS-27`).
    WorkflowRunId,
    "run_id"
);
define_positive_forge_id!(
    /// Positive GitLab CI pipeline identifier (`CS-27`).
    PipelineId,
    "pipeline_id"
);
define_positive_forge_id!(
    /// Positive GitLab CI or GitHub Actions job identifier (`CS-27`).
    JobId,
    "job_id"
);

/// Validated GitHub repository reference (`[host/]owner/repo`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GitHubRepoRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    owner: String,
    repo: String,
}

impl GitHubRepoRef {
    /// Parse a GitHub repository reference from `owner/repo`, `host/owner/repo`, or
    /// `https://host/owner/repo[.git]`.
    pub fn parse(raw: &str) -> Result<Self, ForgeError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ForgeError::InvalidArgument(
                "GitHub repository must not be empty".to_owned(),
            ));
        }

        let (host, owner, repo) = if trimmed.contains("://") {
            let parsed = Url::parse(trimmed).map_err(|error| {
                ForgeError::invalid_argument(format!("invalid GitHub repository URL: {error}"))
            })?;
            if parsed.scheme() != "https" {
                return Err(ForgeError::invalid_argument(format!(
                    "GitHub repository URL scheme `{}` is not allowed; expected `https://`",
                    parsed.scheme()
                )));
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(ForgeError::invalid_argument(
                    "GitHub repository URL must not contain embedded userinfo",
                ));
            }
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(ForgeError::invalid_argument(
                    "GitHub repository URL must not contain query parameters or fragments",
                ));
            }
            if parsed.port() == Some(0) {
                return Err(ForgeError::invalid_argument(
                    "GitHub repository URL port 0 is invalid",
                ));
            }
            let host_str = parsed.host_str().ok_or_else(|| {
                ForgeError::invalid_argument("GitHub repository URL is missing host")
            })?;
            let host_with_port = match parsed.port() {
                Some(port) => format!("{}:{port}", host_str.to_ascii_lowercase()),
                None => host_str.to_ascii_lowercase(),
            };
            let segments: Vec<&str> = parsed
                .path()
                .trim_matches('/')
                .trim_end_matches(".git")
                .split('/')
                .filter(|seg| !seg.is_empty())
                .collect();
            let [owner_seg, repo_seg] = segments.as_slice() else {
                return Err(ForgeError::invalid_argument(format!(
                    "invalid GitHub repository URL `{trimmed}`; expected https://host/owner/repo"
                )));
            };
            (
                Some(host_with_port),
                (*owner_seg).to_owned(),
                (*repo_seg).to_owned(),
            )
        } else {
            let cleaned = trimmed.trim_matches('/').trim_end_matches(".git");
            let segments: Vec<&str> = cleaned.split('/').collect();
            match segments.as_slice() {
                [owner_seg, repo_seg] => (None, (*owner_seg).to_owned(), (*repo_seg).to_owned()),
                [host_seg, owner_seg, repo_seg] => (
                    Some(host_seg.to_ascii_lowercase()),
                    (*owner_seg).to_owned(),
                    (*repo_seg).to_owned(),
                ),
                _ => {
                    return Err(ForgeError::invalid_argument(format!(
                        "invalid GitHub repository `{trimmed}`; expected `owner/repo` or `host/owner/repo`"
                    )));
                }
            }
        };

        validate_repo_segment(&owner, "GitHub owner")?;
        validate_repo_segment(&repo, "GitHub repository name")?;
        if let Some(ref host_val) = host {
            validate_host_token(host_val)?;
        }

        Ok(Self { host, owner, repo })
    }

    /// Optional explicit host (e.g. `github.com` or `ghe.corp.example`).
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Repository owner or organization login.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Repository name without `.git` suffix.
    pub fn repo(&self) -> &str {
        &self.repo
    }

    /// Canonical `owner/repo` slug.
    pub fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    /// Percent-encoded owner path segment.
    pub(crate) fn encoded_owner(&self) -> String {
        encode_path_segment(&self.owner)
    }

    /// Percent-encoded repository name path segment.
    pub(crate) fn encoded_repo(&self) -> String {
        encode_path_segment(&self.repo)
    }
}

impl fmt::Display for GitHubRepoRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Some(host) => write!(formatter, "{host}/{}/{}", self.owner, self.repo),
            None => write!(formatter, "{}/{}", self.owner, self.repo),
        }
    }
}

/// Validated GitLab project reference (`[host/]group[/subgroup]/project` or numeric project ID).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GitLabProjectRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    project_path: String,
}

impl GitLabProjectRef {
    /// Parse a GitLab project reference from `group/project`, `group/sub/project`,
    /// `host/group/project`, `https://host/group/project[.git]`, or a positive numeric project ID.
    pub fn parse(raw: &str) -> Result<Self, ForgeError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ForgeError::InvalidArgument(
                "GitLab project must not be empty".to_owned(),
            ));
        }

        if trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
            let numeric = trimmed.parse::<u64>().map_err(|_| {
                ForgeError::invalid_argument(format!("invalid GitLab project ID `{trimmed}`"))
            })?;
            if numeric == 0 {
                return Err(ForgeError::invalid_argument(
                    "GitLab numeric project ID must be positive",
                ));
            }
            return Ok(Self {
                host: None,
                project_path: trimmed.to_owned(),
            });
        }

        let (host, segments) = if trimmed.contains("://") {
            let parsed = Url::parse(trimmed).map_err(|error| {
                ForgeError::invalid_argument(format!("invalid GitLab project URL: {error}"))
            })?;
            if parsed.scheme() != "https" {
                return Err(ForgeError::invalid_argument(format!(
                    "GitLab project URL scheme `{}` is not allowed; expected `https://`",
                    parsed.scheme()
                )));
            }
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(ForgeError::invalid_argument(
                    "GitLab project URL must not contain embedded userinfo",
                ));
            }
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(ForgeError::invalid_argument(
                    "GitLab project URL must not contain query parameters or fragments",
                ));
            }
            if parsed.port() == Some(0) {
                return Err(ForgeError::invalid_argument(
                    "GitLab project URL port 0 is invalid",
                ));
            }
            let host_str = parsed.host_str().ok_or_else(|| {
                ForgeError::invalid_argument("GitLab project URL is missing host")
            })?;
            let host_with_port = match parsed.port() {
                Some(port) => format!("{}:{port}", host_str.to_ascii_lowercase()),
                None => host_str.to_ascii_lowercase(),
            };
            let path_segments: Vec<String> = parsed
                .path()
                .trim_matches('/')
                .trim_end_matches(".git")
                .split('/')
                .filter(|seg| !seg.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            (Some(host_with_port), path_segments)
        } else {
            let cleaned = trimmed.trim_matches('/').trim_end_matches(".git");
            let parts: Vec<&str> = cleaned.split('/').collect();
            if parts.len() >= 3 && parts.first().is_some_and(|first| looks_like_host(first)) {
                let host_seg = parts.first().copied().unwrap_or_default();
                let rest: Vec<String> = parts
                    .get(1..)
                    .unwrap_or_default()
                    .iter()
                    .map(|seg| (*seg).to_owned())
                    .collect();
                (Some(host_seg.to_ascii_lowercase()), rest)
            } else {
                let all: Vec<String> = parts.iter().map(|seg| (*seg).to_owned()).collect();
                (None, all)
            }
        };

        if segments.len() < 2 {
            return Err(ForgeError::invalid_argument(format!(
                "invalid GitLab project `{trimmed}`; expected `[host/]group[/subgroup]/project` or numeric ID"
            )));
        }
        if let Some(ref host_val) = host {
            validate_host_token(host_val)?;
        }
        for segment in &segments {
            validate_repo_segment(segment, "GitLab project path segment")?;
        }

        Ok(Self {
            host,
            project_path: segments.join("/"),
        })
    }

    /// Optional explicit GitLab host (e.g. `gitlab.com` or `gitlab.corp.example`).
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Namespace-qualified project path (e.g. `group/subgroup/project`) or numeric ID string.
    pub fn project_path(&self) -> &str {
        &self.project_path
    }

    /// Percent-encoded project identifier suitable for `/api/v4/projects/{id}` (`/` -> `%2F`).
    pub fn encoded_id(&self) -> String {
        encode_path_segment(&self.project_path)
    }
}

impl fmt::Display for GitLabProjectRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Some(host) => write!(formatter, "{host}/{}", self.project_path),
            None => formatter.write_str(&self.project_path),
        }
    }
}

fn looks_like_host(segment: &str) -> bool {
    segment.contains('.') || segment.contains(':') || segment.eq_ignore_ascii_case("localhost")
}

fn validate_repo_segment(segment: &str, label: &str) -> Result<(), ForgeError> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(ForgeError::invalid_argument(format!(
            "{label} `{segment}` is invalid"
        )));
    }
    if segment.len() > 255 {
        return Err(ForgeError::invalid_argument(format!(
            "{label} exceeds maximum length of 255 bytes"
        )));
    }
    let valid = segment
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if !valid {
        return Err(ForgeError::invalid_argument(format!(
            "{label} `{segment}` contains unsupported characters"
        )));
    }
    Ok(())
}

fn validate_host_token(host: &str) -> Result<(), ForgeError> {
    if host.is_empty() || host.len() > 255 {
        return Err(ForgeError::invalid_argument(
            "forge host must be between 1 and 255 characters",
        ));
    }
    if host == "."
        || host == ".."
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(ForgeError::invalid_argument(format!(
            "forge host `{host}` is invalid"
        )));
    }
    let valid_chars = host.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':' | b'[' | b']')
    });
    if !valid_chars || !host.bytes().any(|byte| byte.is_ascii_alphanumeric()) {
        return Err(ForgeError::invalid_argument(format!(
            "forge host `{host}` contains forbidden characters"
        )));
    }
    Ok(())
}

/// Fencing epochs propagated from [`ToolInvocation`] into brokered HTTP requests (`R13`, `B3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgeFencingEpochs {
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl Default for ForgeFencingEpochs {
    fn default() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

impl ForgeFencingEpochs {
    /// Extract live fencing epochs from a [`ToolInvocation`], defaulting to initial epochs when
    /// unbound.
    pub fn from_invocation(invocation: &ToolInvocation) -> Self {
        match &invocation.binding {
            Some(binding) => Self {
                lease_epoch: binding.lease_epoch,
                policy_epoch: binding.policy_epoch,
                capability_epoch: binding.capability_epoch,
            },
            None => Self::default(),
        }
    }
}

/// Opaque brokered credential binding referencing a [`SecretHandleId`] (`R19`).
///
/// Holds **zero raw tokens**; credentials are injected strictly at the transport boundary by
/// [`oms_sdk::HttpCredentialBroker`] / [`oms_security_runtime::ScopedHttpCredentialBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretBinding {
    /// Opaque handle registered in the host HTTP credential broker.
    pub handle: SecretHandleId,
    /// Target HTTP header name (e.g., `"authorization"` or `"private-token"`).
    pub header_name: String,
    /// Optional header value prefix prepended by the broker (e.g., `"Bearer "`).
    pub prefix: Option<String>,
    /// Optional provider instance and account scope enforced by the broker.
    pub scope: Option<CredentialScope>,
}

impl SecretBinding {
    /// Standard GitHub REST API Bearer authentication (`authorization: Bearer <secret>`).
    pub fn github_bearer(handle: SecretHandleId) -> Self {
        Self {
            handle,
            header_name: "authorization".to_owned(),
            prefix: Some("Bearer ".to_owned()),
            scope: None,
        }
    }

    /// Standard GitLab Personal / Project / Group Access Token header (`private-token: <secret>`).
    pub fn gitlab_private_token(handle: SecretHandleId) -> Self {
        Self {
            handle,
            header_name: "private-token".to_owned(),
            prefix: None,
            scope: None,
        }
    }

    /// GitLab OAuth / Bearer token header (`authorization: Bearer <secret>`).
    pub fn gitlab_bearer(handle: SecretHandleId) -> Self {
        Self {
            handle,
            header_name: "authorization".to_owned(),
            prefix: Some("Bearer ".to_owned()),
            scope: None,
        }
    }

    /// Attach an explicit [`CredentialScope`] for strict broker scope validation.
    pub fn with_scope(mut self, scope: CredentialScope) -> Self {
        self.scope = Some(scope);
        self
    }
}

/// Construct a [`BrokerSecretEntry`] for GitHub API origins with `RedirectPolicy::DenyAll`.
pub fn github_broker_secret_entry(
    handle: SecretHandleId,
    secret_value: impl Into<String>,
    allowed_origins: Vec<String>,
) -> Result<BrokerSecretEntry, SdkError> {
    BrokerSecretEntry::new(handle, secret_value, allowed_origins, Vec::new())
}

/// Construct a [`BrokerSecretEntry`] for GitLab API origins with `RedirectPolicy::DenyAll`.
///
/// Leaves `allowed_path_prefixes` origin-scoped so GitLab API v4 percent-encoded project and file
/// paths (`%2F`) are accepted by `ScopedHttpCredentialBroker`, while `oms-tool-forge` enforces
/// `/api/v4` path containment and rejects `..` / `%2e` / `%5c` traversal prior to dispatch.
pub fn gitlab_broker_secret_entry(
    handle: SecretHandleId,
    secret_value: impl Into<String>,
    allowed_origins: Vec<String>,
) -> Result<BrokerSecretEntry, SdkError> {
    BrokerSecretEntry::new(handle, secret_value, allowed_origins, Vec::new())
}

/// Bounded pagination settings enforced across all list endpoints (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaginationLimits {
    per_page: u32,
    max_pages: u32,
    max_items: usize,
}

impl Default for PaginationLimits {
    fn default() -> Self {
        Self {
            per_page: DEFAULT_PER_PAGE,
            max_pages: DEFAULT_MAX_PAGES,
            max_items: DEFAULT_MAX_ITEMS,
        }
    }
}

impl PaginationLimits {
    /// Construct bounded [`PaginationLimits`], clamping every field to hard compile-time caps.
    pub const fn new(per_page: u32, max_pages: u32, max_items: usize) -> Self {
        let clamped_per_page = clamp_u32(per_page, 1, HARD_MAX_PER_PAGE);
        let clamped_max_pages = clamp_u32(max_pages, 1, HARD_MAX_PAGES);
        let clamped_max_items = clamp_usize(max_items, 1, HARD_MAX_ITEMS);
        Self {
            per_page: clamped_per_page,
            max_pages: clamped_max_pages,
            max_items: clamped_max_items,
        }
    }

    /// Configured page size (`1..=HARD_MAX_PER_PAGE`).
    pub const fn per_page(self) -> u32 {
        self.per_page
    }

    /// Configured maximum pages fetched (`1..=HARD_MAX_PAGES`).
    pub const fn max_pages(self) -> u32 {
        self.max_pages
    }

    /// Configured maximum items returned (`1..=HARD_MAX_ITEMS`).
    pub const fn max_items(self) -> usize {
        self.max_items
    }

    /// Compute effective `(per_page, max_pages, max_items)` for an invocation with optional caller
    /// overrides, strictly clamped to this configuration's ceilings (`CS-37`).
    pub fn resolve(self, limit: Option<usize>, max_pages: Option<u32>) -> (u32, u32, usize) {
        let effective_items = limit.map_or(self.max_items, |requested| {
            clamp_usize(requested, 1, self.max_items)
        });
        let effective_pages = max_pages.map_or(self.max_pages, |requested| {
            clamp_u32(requested, 1, self.max_pages)
        });
        let desired_per_page = u32::try_from(effective_items).unwrap_or(self.per_page);
        let effective_per_page = self.per_page.min(desired_per_page).clamp(1, self.per_page);
        (effective_per_page, effective_pages, effective_items)
    }
}

/// Bounded response and formatted-output truncation limits (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TruncationLimits {
    response_bytes: usize,
    output_bytes: usize,
    output_lines: usize,
    diff_bytes: usize,
    log_tail_lines: usize,
    dir_entries: usize,
}

impl Default for TruncationLimits {
    fn default() -> Self {
        Self {
            response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            output_lines: DEFAULT_MAX_OUTPUT_LINES,
            diff_bytes: DEFAULT_MAX_DIFF_BYTES,
            log_tail_lines: DEFAULT_MAX_LOG_TAIL_LINES,
            dir_entries: DEFAULT_MAX_DIR_ENTRIES,
        }
    }
}

impl TruncationLimits {
    /// Override maximum HTTP response bytes (clamped to `1..=HARD_MAX_RESPONSE_BYTES`).
    pub const fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.response_bytes = clamp_usize(bytes, 1, HARD_MAX_RESPONSE_BYTES);
        self
    }

    /// Override maximum formatted output bytes (clamped to `256..=HARD_MAX_OUTPUT_BYTES`).
    pub const fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.output_bytes = clamp_usize(bytes, 256, HARD_MAX_OUTPUT_BYTES);
        self
    }

    /// Override maximum formatted output lines (clamped to `1..=HARD_MAX_OUTPUT_LINES`).
    pub const fn with_max_output_lines(mut self, lines: usize) -> Self {
        self.output_lines = clamp_usize(lines, 1, HARD_MAX_OUTPUT_LINES);
        self
    }

    /// Override maximum diff bytes (clamped to `256..=HARD_MAX_DIFF_BYTES`).
    pub const fn with_max_diff_bytes(mut self, bytes: usize) -> Self {
        self.diff_bytes = clamp_usize(bytes, 256, HARD_MAX_DIFF_BYTES);
        self
    }

    /// Override maximum CI job log tail lines (clamped to `1..=HARD_MAX_LOG_TAIL_LINES`).
    pub const fn with_max_log_tail_lines(mut self, lines: usize) -> Self {
        self.log_tail_lines = clamp_usize(lines, 1, HARD_MAX_LOG_TAIL_LINES);
        self
    }

    /// Override maximum directory entries returned by `file_get` (clamped to `1..=HARD_MAX_DIR_ENTRIES`).
    pub const fn with_max_dir_entries(mut self, entries: usize) -> Self {
        self.dir_entries = clamp_usize(entries, 1, HARD_MAX_DIR_ENTRIES);
        self
    }

    /// Maximum HTTP response body size in bytes.
    pub const fn max_response_bytes(self) -> usize {
        self.response_bytes
    }

    /// Maximum formatted Markdown output bytes.
    pub const fn max_output_bytes(self) -> usize {
        self.output_bytes
    }

    /// Maximum formatted Markdown output lines.
    pub const fn max_output_lines(self) -> usize {
        self.output_lines
    }

    /// Maximum unified diff text bytes.
    pub const fn max_diff_bytes(self) -> usize {
        self.diff_bytes
    }

    /// Maximum CI job log tail lines.
    pub const fn max_log_tail_lines(self) -> usize {
        self.log_tail_lines
    }

    /// Maximum directory/tree entries shown in `file_get`.
    pub const fn max_dir_entries(self) -> usize {
        self.dir_entries
    }
}

/// Structured pagination summary recorded in `ToolOutput::details_json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaginationMeta {
    pub items_returned: usize,
    pub pages_fetched: u32,
    pub truncated: bool,
    pub has_more: bool,
}

/// Structured output truncation summary recorded in `ToolOutput::details_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputTruncationMeta {
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub returned_bytes: usize,
    pub original_bytes: usize,
    pub returned_lines: usize,
    pub total_lines: usize,
}

/// 1-indexed inclusive line window parsed from `:start-end`, `:start-`, or `:-tail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineRange {
    /// 1-indexed inclusive slice `start..=end` (or to EOF when `end` is `None`).
    Window { start: usize, end: Option<usize> },
    /// Last `tail` lines of the file.
    Tail(usize),
}

const fn clamp_u32(value: u32, min_val: u32, max_val: u32) -> u32 {
    if value < min_val {
        min_val
    } else if value > max_val {
        max_val
    } else {
        value
    }
}

const fn clamp_usize(value: usize, min_val: usize, max_val: usize) -> usize {
    if value < min_val {
        min_val
    } else if value > max_val {
        max_val
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_forge_ids_reject_zero_and_roundtrip_json() {
        assert!(IssueNumber::new(0).is_err());
        assert!(PullRequestNumber::new(0).is_err());
        assert!(MergeRequestIid::new(0).is_err());
        assert!(WorkflowRunId::new(0).is_err());
        assert!(PipelineId::new(0).is_err());
        assert!(JobId::new(0).is_err());

        let issue = IssueNumber::new(42).unwrap();
        let json = serde_json::to_string(&issue).unwrap();
        assert_eq!(json, "42");
        assert_eq!(serde_json::from_str::<IssueNumber>(&json).unwrap(), issue);
        assert!(serde_json::from_str::<IssueNumber>("0").is_err());
    }

    #[test]
    fn github_and_gitlab_refs_parse_standard_enterprise_and_reject_traversal() {
        let gh = GitHubRepoRef::parse("Oh-My-Soup/oms-next").unwrap();
        assert_eq!(gh.host(), None);
        assert_eq!(gh.owner(), "Oh-My-Soup");
        assert_eq!(gh.repo(), "oms-next");

        let ghe = GitHubRepoRef::parse("ghe.corp.example/org/repo.git").unwrap();
        assert_eq!(ghe.host(), Some("ghe.corp.example"));
        assert_eq!(ghe.slug(), "org/repo");

        assert!(GitHubRepoRef::parse("../etc/passwd").is_err());
        assert!(GitHubRepoRef::parse("https://user:pass@github.com/a/b").is_err());

        let gl = GitLabProjectRef::parse("group/subgroup/service").unwrap();
        assert_eq!(gl.host(), None);
        assert_eq!(gl.project_path(), "group/subgroup/service");
        assert_eq!(gl.encoded_id(), "group%2Fsubgroup%2Fservice");

        let gl_host = GitLabProjectRef::parse("gitlab.corp.example/team/app.git").unwrap();
        assert_eq!(gl_host.host(), Some("gitlab.corp.example"));
        assert_eq!(gl_host.project_path(), "team/app");

        let gl_num = GitLabProjectRef::parse("12345").unwrap();
        assert_eq!(gl_num.encoded_id(), "12345");
        assert!(GitLabProjectRef::parse("0").is_err());
        assert!(GitLabProjectRef::parse("group/../secret").is_err());
    }

    #[test]
    fn pagination_and_truncation_limits_enforce_hard_caps() {
        let pag = PaginationLimits::new(999, 999, 999_999);
        assert_eq!(pag.per_page(), HARD_MAX_PER_PAGE);
        assert_eq!(pag.max_pages(), HARD_MAX_PAGES);
        assert_eq!(pag.max_items(), HARD_MAX_ITEMS);

        let zero_pag = PaginationLimits::new(0, 0, 0);
        assert_eq!(zero_pag.per_page(), 1);
        assert_eq!(zero_pag.max_pages(), 1);
        assert_eq!(zero_pag.max_items(), 1);

        let trunc = TruncationLimits::default()
            .with_max_response_bytes(usize::MAX)
            .with_max_output_bytes(usize::MAX)
            .with_max_output_lines(usize::MAX)
            .with_max_diff_bytes(usize::MAX)
            .with_max_log_tail_lines(usize::MAX);
        assert_eq!(trunc.max_response_bytes(), HARD_MAX_RESPONSE_BYTES);
        assert_eq!(trunc.max_output_bytes(), HARD_MAX_OUTPUT_BYTES);
        assert_eq!(trunc.max_output_lines(), HARD_MAX_OUTPUT_LINES);
        assert_eq!(trunc.max_diff_bytes(), HARD_MAX_DIFF_BYTES);
        assert_eq!(trunc.max_log_tail_lines(), HARD_MAX_LOG_TAIL_LINES);
    }
}
