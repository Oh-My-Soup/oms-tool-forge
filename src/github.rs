//! Structured `github` tool implementing [`oms_sdk::Tool`] (`R19`).

mod api;
mod ci;
mod issues;
mod pulls;
mod repo;

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, SchedulingClass,
    SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_provider_support::retry::RetryPolicy;
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use oms_security_runtime::ScopedHttpCredentialBroker;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use self::api::{DEFAULT_GITHUB_API_VERSION, GitHubCallContext};
use crate::{
    error::{ForgeError, scrub_forge_error_message},
    format::{bound_details_json, truncate_output_with_limits},
    origin::{AllowedForgeOrigin, ForgeOriginPolicy},
    transport::ForgeTransport,
    types::{
        DEFAULT_REQUEST_TIMEOUT_MS, ForgeFencingEpochs, GitHubRepoRef, HARD_MAX_ITEMS,
        HARD_MAX_OUTPUT_BYTES, HARD_MAX_PAGES, HARD_MAX_REQUEST_TIMEOUT_MS, IssueNumber,
        PaginationLimits, PullRequestNumber, SecretBinding, TruncationLimits, WorkflowRunId,
    },
};

/// Canonical OMS tool identifier for the structured GitHub forge tool.
pub const GITHUB_TOOL_ID: &str = "github";

/// Default `User-Agent` header sent on GitHub API calls.
pub const DEFAULT_FORGE_USER_AGENT: &str = concat!("oms-tool-forge/", env!("CARGO_PKG_VERSION"));

/// Supported operations on [`GitHubTool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitHubOp {
    IssueList,
    IssueGet,
    IssueCreate,
    IssueComment,
    IssueClose,
    PrList,
    PrGet,
    PrDiff,
    PrCreate,
    PrComment,
    PrReview,
    RepoGet,
    FileGet,
    CommitList,
    CommitGet,
    CiRuns,
    CiRunGet,
    CiChecks,
}

impl GitHubOp {
    /// Canonical lowercase operation identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IssueList => "issue_list",
            Self::IssueGet => "issue_get",
            Self::IssueCreate => "issue_create",
            Self::IssueComment => "issue_comment",
            Self::IssueClose => "issue_close",
            Self::PrList => "pr_list",
            Self::PrGet => "pr_get",
            Self::PrDiff => "pr_diff",
            Self::PrCreate => "pr_create",
            Self::PrComment => "pr_comment",
            Self::PrReview => "pr_review",
            Self::RepoGet => "repo_get",
            Self::FileGet => "file_get",
            Self::CommitList => "commit_list",
            Self::CommitGet => "commit_get",
            Self::CiRuns => "ci_runs",
            Self::CiRunGet => "ci_run_get",
            Self::CiChecks => "ci_checks",
        }
    }

    /// Returns `true` when this operation mutates remote GitHub state.
    pub const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::IssueCreate
                | Self::IssueComment
                | Self::IssueClose
                | Self::PrCreate
                | Self::PrComment
                | Self::PrReview
        )
    }
}

/// Configuration for [`GitHubTool`] (holds ZERO raw tokens; secrets are opaque handles).
#[derive(Debug, Clone)]
pub struct GitHubConfig {
    /// Strict host/origin allowlist and SSRF policy (defaults to `https://api.github.com:443`).
    pub origin_policy: ForgeOriginPolicy,
    /// Optional default repository when callers omit `repo`.
    pub default_repo: Option<GitHubRepoRef>,
    /// Bounded pagination caps (`CS-37`).
    pub pagination: PaginationLimits,
    /// Bounded response and formatted output truncation limits (`CS-37`).
    pub truncation: TruncationLimits,
    /// Bounded retry policy for idempotent `GET`/`HEAD` requests.
    pub retry_policy: RetryPolicy,
    /// Per-request HTTP timeout in milliseconds (clamped to [`HARD_MAX_REQUEST_TIMEOUT_MS`]).
    pub request_timeout_ms: u64,
    /// GitHub REST API version header (`X-GitHub-Api-Version`).
    pub api_version: String,
    /// `User-Agent` header value advertised on GitHub REST requests.
    pub user_agent: String,
}

impl Default for GitHubConfig {
    fn default() -> Self {
        Self::new(ForgeOriginPolicy::github_default(None))
    }
}

impl GitHubConfig {
    /// Create a [`GitHubConfig`] with an explicit [`ForgeOriginPolicy`].
    pub fn new(origin_policy: ForgeOriginPolicy) -> Self {
        Self {
            origin_policy,
            default_repo: None,
            pagination: PaginationLimits::default(),
            truncation: TruncationLimits::default(),
            retry_policy: RetryPolicy::default(),
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            api_version: DEFAULT_GITHUB_API_VERSION.to_owned(),
            user_agent: DEFAULT_FORGE_USER_AGENT.to_owned(),
        }
    }

    /// Convenience constructor for `github.com` bound to an opaque [`SecretBinding`] (`R19`).
    pub fn github_cloud(secret: Option<SecretBinding>) -> Self {
        Self::new(ForgeOriginPolicy::github_default(secret))
    }

    /// Add an explicitly allowlisted GitHub Enterprise Server origin.
    pub fn with_enterprise_origin(mut self, origin: AllowedForgeOrigin) -> Self {
        self.origin_policy = self.origin_policy.with_allowed_origin(origin);
        self
    }

    /// Set a default `owner/repo` fallback when invocations omit `repo`.
    pub fn with_default_repo(mut self, repo: GitHubRepoRef) -> Self {
        self.default_repo = Some(repo);
        self
    }

    /// Override pagination limits (clamped to compile-time caps).
    pub const fn with_pagination(mut self, pagination: PaginationLimits) -> Self {
        self.pagination = pagination;
        self
    }

    /// Override response and output truncation limits (clamped to compile-time caps).
    pub const fn with_truncation(mut self, truncation: TruncationLimits) -> Self {
        self.truncation = truncation;
        self
    }

    /// Override the bounded retry policy for idempotent reads.
    pub const fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Override the per-request HTTP timeout in milliseconds.
    pub const fn with_request_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.request_timeout_ms = if timeout_ms == 0 {
            DEFAULT_REQUEST_TIMEOUT_MS
        } else if timeout_ms > HARD_MAX_REQUEST_TIMEOUT_MS {
            HARD_MAX_REQUEST_TIMEOUT_MS
        } else {
            timeout_ms
        };
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GitHubInput {
    pub(crate) op: GitHubOp,
    #[serde(default)]
    pub(crate) repo: Option<String>,
    #[serde(default)]
    pub(crate) issue_number: Option<IssueNumber>,
    #[serde(default)]
    pub(crate) pr_number: Option<PullRequestNumber>,
    #[serde(default)]
    pub(crate) run_id: Option<WorkflowRunId>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) state_reason: Option<String>,
    #[serde(default)]
    pub(crate) labels: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) assignees: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) assignee: Option<String>,
    #[serde(default)]
    pub(crate) creator: Option<String>,
    #[serde(default)]
    pub(crate) author: Option<String>,
    #[serde(default)]
    pub(crate) head: Option<String>,
    #[serde(default)]
    pub(crate) base: Option<String>,
    #[serde(default)]
    pub(crate) draft: Option<bool>,
    #[serde(default)]
    pub(crate) maintainer_can_modify: Option<bool>,
    #[serde(default)]
    pub(crate) review_event: Option<String>,
    #[serde(default)]
    pub(crate) commit_id: Option<String>,
    #[serde(default)]
    pub(crate) path: Option<String>,
    #[serde(default)]
    pub(crate) line: Option<u64>,
    #[serde(default)]
    pub(crate) side: Option<String>,
    #[serde(default)]
    pub(crate) in_reply_to: Option<u64>,
    #[serde(rename = "ref", default)]
    pub(crate) git_ref: Option<String>,
    #[serde(default)]
    pub(crate) branch: Option<String>,
    #[serde(default)]
    pub(crate) head_sha: Option<String>,
    #[serde(default)]
    pub(crate) event: Option<String>,
    #[serde(default)]
    pub(crate) since: Option<String>,
    #[serde(default)]
    pub(crate) until: Option<String>,
    #[serde(default)]
    pub(crate) sort: Option<String>,
    #[serde(default)]
    pub(crate) direction: Option<String>,
    #[serde(default)]
    pub(crate) include_comments: Option<bool>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
    #[serde(default)]
    pub(crate) max_pages: Option<u32>,
    #[serde(default)]
    pub(crate) max_bytes: Option<usize>,
}

/// Structured GitHub forge tool (`github`) implementing [`oms_sdk::Tool`] (`R19`).
#[derive(Debug, Clone)]
pub struct GitHubTool {
    transport: Arc<ForgeTransport>,
    config: GitHubConfig,
}

impl GitHubTool {
    /// Construct a [`GitHubTool`] with an explicit [`ForgeTransport`] and [`GitHubConfig`].
    pub fn new(transport: Arc<ForgeTransport>, config: GitHubConfig) -> Self {
        Self { transport, config }
    }

    /// Construct a [`GitHubTool`] backed directly by [`ScopedHttpCredentialBroker`] (`R19`).
    pub fn with_scoped_broker(
        broker: Arc<ScopedHttpCredentialBroker>,
        config: GitHubConfig,
    ) -> Self {
        let transport = Arc::new(
            ForgeTransport::with_scoped_broker(broker, config.origin_policy.clone())
                .with_retry_policy(config.retry_policy)
                .with_max_response_bytes(config.truncation.max_response_bytes())
                .with_default_timeout_ms(config.request_timeout_ms),
        );
        Self { transport, config }
    }

    /// Borrow the underlying [`ForgeTransport`].
    pub fn transport(&self) -> &ForgeTransport {
        &self.transport
    }

    /// Borrow the active [`GitHubConfig`].
    pub const fn config(&self) -> &GitHubConfig {
        &self.config
    }

    fn resolve_repo(&self, input: &GitHubInput) -> Result<GitHubRepoRef, ForgeError> {
        if let Some(raw_repo) = input
            .repo
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            GitHubRepoRef::parse(raw_repo)
        } else if let Some(default_repo) = &self.config.default_repo {
            Ok(default_repo.clone())
        } else {
            Err(ForgeError::InvalidArgument(
                "`repo` (`owner/repo` or `host/owner/repo`) is required when no default repository is configured"
                    .to_owned(),
            ))
        }
    }

    fn declared_capabilities(&self) -> Vec<CapabilitySpec> {
        let mut caps = Vec::new();
        for origin in self.transport.origin_policy().allowed_origins() {
            caps.extend(origin.capability_specs("github:*"));
        }
        caps
    }
}

#[async_trait]
impl Tool for GitHubTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: GITHUB_TOOL_ID.to_owned(),
            description: "Structured GitHub REST API tool for issues, pull requests, diffs, repository/file/commit metadata, and Actions CI checks with brokered credentials and strict origin/redirect isolation.".to_owned(),
            input_schema_json: github_input_schema(),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: self.declared_capabilities(),
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: GitHubInput = serde_json::from_value(arguments.clone()).map_err(|error| {
            SdkError::InvalidArgument(scrub_forge_error_message(&format!(
                "invalid github arguments: {error}"
            )))
        })?;
        let repo = self.resolve_repo(&input).map_err(SdkError::from)?;
        let origin = self
            .transport
            .origin_policy()
            .resolve_host(repo.host())
            .map_err(SdkError::from)?;
        let operation = format!("github:{}", input.op.as_str());
        Ok(origin.capability_specs(&operation))
    }

    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        let Ok(input) = serde_json::from_value::<GitHubInput>(arguments.clone()) else {
            return None;
        };
        if !input.op.is_mutating() {
            return Some(ConflictFootprint::default());
        }
        let repo_key = self
            .resolve_repo(&input)
            .map_or_else(|_| "unknown".to_owned(), |repo| repo.slug());
        let origin_key = self
            .resolve_repo(&input)
            .ok()
            .and_then(|repo| {
                self.transport
                    .origin_policy()
                    .resolve_host(repo.host())
                    .ok()
                    .map(|origin| origin.canonical_origin().to_owned())
            })
            .unwrap_or_else(|| {
                self.transport
                    .origin_policy()
                    .default_origin()
                    .canonical_origin()
                    .to_owned()
            });
        Some(ConflictFootprint {
            read_resources: Vec::new(),
            write_resources: Vec::new(),
            exclusive_lock_keys: vec![format!("forge:github:{origin_key}:{repo_key}")],
        })
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "github tool cancelled before execution".to_owned(),
            ));
        }

        let input: GitHubInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(scrub_forge_error_message(&format!(
                    "invalid github arguments: {error}"
                )))
            })?;
        let repo = self.resolve_repo(&input).map_err(SdkError::from)?;
        let origin = self
            .transport
            .origin_policy()
            .resolve_host(repo.host())
            .map_err(SdkError::from)?;
        let epochs = ForgeFencingEpochs::from_invocation(&invocation);

        ctx.progress
            .emit(
                format!("github {} on {}", input.op.as_str(), repo.slug()),
                None,
                None,
            )
            .await?;

        let call = GitHubCallContext {
            transport: &self.transport,
            origin,
            repo: &repo,
            epochs,
            cancel: &ctx.cancel,
            timeout_ms: self.config.request_timeout_ms,
            api_version: &self.config.api_version,
            user_agent: &self.config.user_agent,
            pagination: self.config.pagination,
        };

        let (raw_text, mut details) = match input.op {
            GitHubOp::IssueList => issues::execute_issue_list(&call, &input).await,
            GitHubOp::IssueGet => issues::execute_issue_get(&call, &input).await,
            GitHubOp::IssueCreate => issues::execute_issue_create(&call, &input).await,
            GitHubOp::IssueComment => issues::execute_issue_comment(&call, &input).await,
            GitHubOp::IssueClose => issues::execute_issue_close(&call, &input).await,
            GitHubOp::PrList => pulls::execute_pr_list(&call, &input).await,
            GitHubOp::PrGet => pulls::execute_pr_get(&call, &input).await,
            GitHubOp::PrDiff => pulls::execute_pr_diff(&call, &input, self.config.truncation).await,
            GitHubOp::PrCreate => pulls::execute_pr_create(&call, &input).await,
            GitHubOp::PrComment => pulls::execute_pr_comment(&call, &input).await,
            GitHubOp::PrReview => pulls::execute_pr_review(&call, &input).await,
            GitHubOp::RepoGet => repo::execute_repo_get(&call).await,
            GitHubOp::FileGet => {
                repo::execute_file_get(&call, &input, self.config.truncation).await
            }
            GitHubOp::CommitList => repo::execute_commit_list(&call, &input).await,
            GitHubOp::CommitGet => repo::execute_commit_get(&call, &input).await,
            GitHubOp::CiRuns => ci::execute_ci_runs(&call, &input).await,
            GitHubOp::CiRunGet => ci::execute_ci_run_get(&call, &input).await,
            GitHubOp::CiChecks => ci::execute_ci_checks(&call, &input).await,
        }
        .map_err(SdkError::from)?;

        let configured_max_bytes = self.config.truncation.max_output_bytes();
        let effective_max_bytes = input.max_bytes.map_or(configured_max_bytes, |requested| {
            requested.clamp(256, configured_max_bytes)
        });
        let (bounded_text, output_truncation) = truncate_output_with_limits(
            &raw_text,
            effective_max_bytes,
            self.config.truncation.max_output_lines(),
        );

        if let Some(obj) = details.as_object_mut() {
            obj.insert("forge".to_owned(), Value::String("github".to_owned()));
            obj.insert(
                "origin".to_owned(),
                Value::String(origin.canonical_origin().to_owned()),
            );
            if let Ok(trunc_val) = serde_json::to_value(&output_truncation) {
                obj.insert("output_truncation".to_owned(), trunc_val);
            }
        }
        bound_details_json(&mut details, effective_max_bytes);

        ctx.progress
            .emit(
                format!("github {} completed", input.op.as_str()),
                u64::try_from(bounded_text.len()).ok(),
                None,
            )
            .await?;

        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text { text: bounded_text }],
            details_json: details,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}

fn github_input_schema() -> Value {
    let mut properties = serde_json::Map::new();
    properties.insert(
        "op".to_owned(),
        json!({
            "type": "string",
            "enum": [
                "issue_list", "issue_get", "issue_create", "issue_comment", "issue_close",
                "pr_list", "pr_get", "pr_diff", "pr_create", "pr_comment", "pr_review",
                "repo_get", "file_get", "commit_list", "commit_get",
                "ci_runs", "ci_run_get", "ci_checks"
            ],
            "description": "GitHub operation to execute."
        }),
    );
    properties.insert(
        "repo".to_owned(),
        json!({ "type": "string", "description": "Repository in `owner/repo` or `host/owner/repo` format." }),
    );
    properties.insert(
        "issue_number".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "pr_number".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "run_id".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert("title".to_owned(), json!({ "type": "string" }));
    properties.insert("body".to_owned(), json!({ "type": "string" }));
    properties.insert("state".to_owned(), json!({ "type": "string" }));
    properties.insert(
        "state_reason".to_owned(),
        json!({ "type": "string", "enum": ["completed", "not_planned"] }),
    );
    properties.insert(
        "labels".to_owned(),
        json!({ "type": "array", "items": { "type": "string" } }),
    );
    properties.insert(
        "assignees".to_owned(),
        json!({ "type": "array", "items": { "type": "string" } }),
    );
    properties.insert("assignee".to_owned(), json!({ "type": "string" }));
    properties.insert("creator".to_owned(), json!({ "type": "string" }));
    properties.insert("author".to_owned(), json!({ "type": "string" }));
    properties.insert("head".to_owned(), json!({ "type": "string" }));
    properties.insert("base".to_owned(), json!({ "type": "string" }));
    properties.insert("draft".to_owned(), json!({ "type": "boolean" }));
    properties.insert(
        "maintainer_can_modify".to_owned(),
        json!({ "type": "boolean" }),
    );
    properties.insert(
        "review_event".to_owned(),
        json!({ "type": "string", "enum": ["APPROVE", "REQUEST_CHANGES", "COMMENT"] }),
    );
    properties.insert("commit_id".to_owned(), json!({ "type": "string" }));
    properties.insert(
        "path".to_owned(),
        json!({ "type": "string", "description": "Repository-relative file/directory path (optional `:start-end`/`:start-`/`:-N` line range for `file_get`)." }),
    );
    properties.insert(
        "line".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "side".to_owned(),
        json!({ "type": "string", "enum": ["LEFT", "RIGHT"] }),
    );
    properties.insert(
        "in_reply_to".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "ref".to_owned(),
        json!({ "type": "string", "description": "Git branch, tag, or commit SHA." }),
    );
    properties.insert("branch".to_owned(), json!({ "type": "string" }));
    properties.insert("head_sha".to_owned(), json!({ "type": "string" }));
    properties.insert("event".to_owned(), json!({ "type": "string" }));
    properties.insert("since".to_owned(), json!({ "type": "string" }));
    properties.insert("until".to_owned(), json!({ "type": "string" }));
    properties.insert("sort".to_owned(), json!({ "type": "string" }));
    properties.insert(
        "direction".to_owned(),
        json!({ "type": "string", "enum": ["asc", "desc"] }),
    );
    properties.insert("include_comments".to_owned(), json!({ "type": "boolean" }));
    properties.insert(
        "limit".to_owned(),
        json!({ "type": "integer", "minimum": 1, "maximum": HARD_MAX_ITEMS }),
    );
    properties.insert(
        "max_pages".to_owned(),
        json!({ "type": "integer", "minimum": 1, "maximum": HARD_MAX_PAGES }),
    );
    properties.insert(
        "max_bytes".to_owned(),
        json!({ "type": "integer", "minimum": 256, "maximum": HARD_MAX_OUTPUT_BYTES }),
    );

    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["op"],
        "properties": properties
    })
}
