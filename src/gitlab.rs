//! Structured `gitlab` tool implementing [`oms_sdk::Tool`] (`R19`).

mod api;
mod ci;
mod issues;
mod merge_requests;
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

use self::api::GitLabCallContext;
use crate::{
    error::{ForgeError, scrub_forge_error_message},
    format::{bound_details_json, truncate_output_with_limits},
    github::DEFAULT_FORGE_USER_AGENT,
    origin::{AllowedForgeOrigin, ForgeOriginPolicy},
    transport::ForgeTransport,
    types::{
        DEFAULT_REQUEST_TIMEOUT_MS, ForgeFencingEpochs, GitLabProjectRef, HARD_MAX_ITEMS,
        HARD_MAX_LOG_TAIL_LINES, HARD_MAX_OUTPUT_BYTES, HARD_MAX_PAGES,
        HARD_MAX_REQUEST_TIMEOUT_MS, IssueNumber, JobId, MergeRequestIid, PaginationLimits,
        PipelineId, SecretBinding, TruncationLimits,
    },
};

/// Canonical OMS tool identifier for the structured GitLab forge tool.
pub const GITLAB_TOOL_ID: &str = "gitlab";

/// Supported operations on [`GitLabTool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitLabOp {
    IssueList,
    IssueGet,
    IssueCreate,
    IssueComment,
    IssueClose,
    MrList,
    MrGet,
    MrDiff,
    MrCreate,
    MrComment,
    MrReview,
    RepoGet,
    FileGet,
    CommitList,
    CommitGet,
    CiPipelines,
    CiPipelineGet,
    CiJobLog,
}

impl GitLabOp {
    /// Canonical lowercase operation identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IssueList => "issue_list",
            Self::IssueGet => "issue_get",
            Self::IssueCreate => "issue_create",
            Self::IssueComment => "issue_comment",
            Self::IssueClose => "issue_close",
            Self::MrList => "mr_list",
            Self::MrGet => "mr_get",
            Self::MrDiff => "mr_diff",
            Self::MrCreate => "mr_create",
            Self::MrComment => "mr_comment",
            Self::MrReview => "mr_review",
            Self::RepoGet => "repo_get",
            Self::FileGet => "file_get",
            Self::CommitList => "commit_list",
            Self::CommitGet => "commit_get",
            Self::CiPipelines => "ci_pipelines",
            Self::CiPipelineGet => "ci_pipeline_get",
            Self::CiJobLog => "ci_job_log",
        }
    }

    /// Returns `true` when this operation mutates remote GitLab state.
    pub const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::IssueCreate
                | Self::IssueComment
                | Self::IssueClose
                | Self::MrCreate
                | Self::MrComment
                | Self::MrReview
        )
    }
}

/// Configuration for [`GitLabTool`] (holds ZERO raw tokens; secrets are opaque handles).
#[derive(Debug, Clone)]
pub struct GitLabConfig {
    /// Strict host/origin allowlist and SSRF policy (defaults to `https://gitlab.com:443`).
    pub origin_policy: ForgeOriginPolicy,
    /// Optional default project fallback when invocations omit `project`.
    pub default_project: Option<GitLabProjectRef>,
    /// Bounded pagination caps (`CS-37`).
    pub pagination: PaginationLimits,
    /// Bounded response and output truncation limits (`CS-37`).
    pub truncation: TruncationLimits,
    /// Bounded retry policy for idempotent `GET`/`HEAD` requests.
    pub retry_policy: RetryPolicy,
    /// Per-request HTTP timeout in milliseconds (clamped to [`HARD_MAX_REQUEST_TIMEOUT_MS`]).
    pub request_timeout_ms: u64,
    /// `User-Agent` header value advertised on GitLab REST requests.
    pub user_agent: String,
}

impl Default for GitLabConfig {
    fn default() -> Self {
        Self::new(ForgeOriginPolicy::gitlab_default(None))
    }
}

impl GitLabConfig {
    /// Create a [`GitLabConfig`] with an explicit [`ForgeOriginPolicy`].
    pub fn new(origin_policy: ForgeOriginPolicy) -> Self {
        Self {
            origin_policy,
            default_project: None,
            pagination: PaginationLimits::default(),
            truncation: TruncationLimits::default(),
            retry_policy: RetryPolicy::default(),
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            user_agent: DEFAULT_FORGE_USER_AGENT.to_owned(),
        }
    }

    /// Convenience constructor for `gitlab.com` bound to an opaque [`SecretBinding`] (`R19`).
    pub fn gitlab_cloud(secret: Option<SecretBinding>) -> Self {
        Self::new(ForgeOriginPolicy::gitlab_default(secret))
    }

    /// Add an explicitly allowlisted self-hosted GitLab origin.
    pub fn with_self_hosted_origin(mut self, origin: AllowedForgeOrigin) -> Self {
        self.origin_policy = self.origin_policy.with_allowed_origin(origin);
        self
    }

    /// Set a default `group/project` fallback when invocations omit `project`.
    pub fn with_default_project(mut self, project: GitLabProjectRef) -> Self {
        self.default_project = Some(project);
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
pub(crate) struct GitLabInput {
    pub(crate) op: GitLabOp,
    #[serde(default, alias = "repo")]
    pub(crate) project: Option<String>,
    #[serde(default, alias = "issue_number")]
    pub(crate) issue_iid: Option<IssueNumber>,
    #[serde(default)]
    pub(crate) mr_iid: Option<MergeRequestIid>,
    #[serde(default)]
    pub(crate) pipeline_id: Option<PipelineId>,
    #[serde(default)]
    pub(crate) job_id: Option<JobId>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default, alias = "description")]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) labels: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) assignee_username: Option<String>,
    #[serde(default)]
    pub(crate) author_username: Option<String>,
    #[serde(default)]
    pub(crate) search: Option<String>,
    #[serde(default)]
    pub(crate) source_branch: Option<String>,
    #[serde(default)]
    pub(crate) target_branch: Option<String>,
    #[serde(default)]
    pub(crate) draft: Option<bool>,
    #[serde(default)]
    pub(crate) remove_source_branch: Option<bool>,
    #[serde(default)]
    pub(crate) squash: Option<bool>,
    #[serde(default)]
    pub(crate) confidential: Option<bool>,
    #[serde(default)]
    pub(crate) internal: Option<bool>,
    #[serde(default)]
    pub(crate) resolvable: Option<bool>,
    #[serde(default)]
    pub(crate) discussion_id: Option<String>,
    #[serde(default)]
    pub(crate) review_action: Option<String>,
    #[serde(default)]
    pub(crate) sha: Option<String>,
    #[serde(default)]
    pub(crate) path: Option<String>,
    #[serde(default)]
    pub(crate) line: Option<u64>,
    #[serde(default)]
    pub(crate) old_line: Option<u64>,
    #[serde(rename = "ref", default)]
    pub(crate) git_ref: Option<String>,
    #[serde(default)]
    pub(crate) since: Option<String>,
    #[serde(default)]
    pub(crate) until: Option<String>,
    #[serde(default)]
    pub(crate) order_by: Option<String>,
    #[serde(default)]
    pub(crate) sort: Option<String>,
    #[serde(default)]
    pub(crate) include_comments: Option<bool>,
    #[serde(default)]
    pub(crate) include_diff: Option<bool>,
    #[serde(default)]
    pub(crate) tail: Option<usize>,
    #[serde(default)]
    pub(crate) limit: Option<usize>,
    #[serde(default)]
    pub(crate) max_pages: Option<u32>,
    #[serde(default)]
    pub(crate) max_bytes: Option<usize>,
}

/// Structured GitLab forge tool (`gitlab`) implementing [`oms_sdk::Tool`] (`R19`).
#[derive(Debug, Clone)]
pub struct GitLabTool {
    transport: Arc<ForgeTransport>,
    config: GitLabConfig,
}

impl GitLabTool {
    /// Construct a [`GitLabTool`] with an explicit [`ForgeTransport`] and [`GitLabConfig`].
    pub fn new(transport: Arc<ForgeTransport>, config: GitLabConfig) -> Self {
        Self { transport, config }
    }

    /// Construct a [`GitLabTool`] backed directly by [`ScopedHttpCredentialBroker`] (`R19`).
    pub fn with_scoped_broker(
        broker: Arc<ScopedHttpCredentialBroker>,
        config: GitLabConfig,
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

    /// Borrow the active [`GitLabConfig`].
    pub const fn config(&self) -> &GitLabConfig {
        &self.config
    }

    fn resolve_project(&self, input: &GitLabInput) -> Result<GitLabProjectRef, ForgeError> {
        if let Some(raw_project) = input
            .project
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            GitLabProjectRef::parse(raw_project)
        } else if let Some(default_project) = &self.config.default_project {
            Ok(default_project.clone())
        } else {
            Err(ForgeError::InvalidArgument(
                "`project` (`group/project`, `host/group/sub/project`, or numeric ID) is required when no default project is configured"
                    .to_owned(),
            ))
        }
    }

    fn declared_capabilities(&self) -> Vec<CapabilitySpec> {
        let mut caps = Vec::new();
        for origin in self.transport.origin_policy().allowed_origins() {
            caps.extend(origin.capability_specs("gitlab:*"));
        }
        caps
    }
}

#[async_trait]
impl Tool for GitLabTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: GITLAB_TOOL_ID.to_owned(),
            description: "Structured GitLab REST API v4 tool for issues, merge requests, diffs, project/file/commit metadata, and CI pipelines with brokered credentials and strict origin/redirect isolation.".to_owned(),
            input_schema_json: gitlab_input_schema(),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: self.declared_capabilities(),
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input: GitLabInput = serde_json::from_value(arguments.clone()).map_err(|error| {
            SdkError::InvalidArgument(scrub_forge_error_message(&format!(
                "invalid gitlab arguments: {error}"
            )))
        })?;
        let project = self.resolve_project(&input).map_err(SdkError::from)?;
        let origin = self
            .transport
            .origin_policy()
            .resolve_host(project.host())
            .map_err(SdkError::from)?;
        let operation = format!("gitlab:{}", input.op.as_str());
        Ok(origin.capability_specs(&operation))
    }

    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        let Ok(input) = serde_json::from_value::<GitLabInput>(arguments.clone()) else {
            return None;
        };
        if !input.op.is_mutating() {
            return Some(ConflictFootprint::default());
        }
        let project_key = self.resolve_project(&input).map_or_else(
            |_| "unknown".to_owned(),
            |proj| proj.project_path().to_owned(),
        );
        let origin_key = self
            .resolve_project(&input)
            .ok()
            .and_then(|proj| {
                self.transport
                    .origin_policy()
                    .resolve_host(proj.host())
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
            exclusive_lock_keys: vec![format!("forge:gitlab:{origin_key}:{project_key}")],
        })
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "gitlab tool cancelled before execution".to_owned(),
            ));
        }

        let input: GitLabInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(scrub_forge_error_message(&format!(
                    "invalid gitlab arguments: {error}"
                )))
            })?;
        let project = self.resolve_project(&input).map_err(SdkError::from)?;
        let origin = self
            .transport
            .origin_policy()
            .resolve_host(project.host())
            .map_err(SdkError::from)?;
        let epochs = ForgeFencingEpochs::from_invocation(&invocation);

        ctx.progress
            .emit(
                format!("gitlab {} on {}", input.op.as_str(), project.project_path()),
                None,
                None,
            )
            .await?;

        let call = GitLabCallContext {
            transport: &self.transport,
            origin,
            project: &project,
            epochs,
            cancel: &ctx.cancel,
            timeout_ms: self.config.request_timeout_ms,
            user_agent: &self.config.user_agent,
            pagination: self.config.pagination,
        };

        let (raw_text, mut details) = match input.op {
            GitLabOp::IssueList => issues::execute_issue_list(&call, &input).await,
            GitLabOp::IssueGet => issues::execute_issue_get(&call, &input).await,
            GitLabOp::IssueCreate => issues::execute_issue_create(&call, &input).await,
            GitLabOp::IssueComment => issues::execute_issue_comment(&call, &input).await,
            GitLabOp::IssueClose => issues::execute_issue_close(&call, &input).await,
            GitLabOp::MrList => merge_requests::execute_mr_list(&call, &input).await,
            GitLabOp::MrGet => merge_requests::execute_mr_get(&call, &input).await,
            GitLabOp::MrDiff => {
                merge_requests::execute_mr_diff(&call, &input, self.config.truncation).await
            }
            GitLabOp::MrCreate => merge_requests::execute_mr_create(&call, &input).await,
            GitLabOp::MrComment => merge_requests::execute_mr_comment(&call, &input).await,
            GitLabOp::MrReview => merge_requests::execute_mr_review(&call, &input).await,
            GitLabOp::RepoGet => repo::execute_repo_get(&call).await,
            GitLabOp::FileGet => {
                repo::execute_file_get(&call, &input, self.config.truncation).await
            }
            GitLabOp::CommitList => repo::execute_commit_list(&call, &input).await,
            GitLabOp::CommitGet => {
                repo::execute_commit_get(&call, &input, self.config.truncation).await
            }
            GitLabOp::CiPipelines => ci::execute_ci_pipelines(&call, &input).await,
            GitLabOp::CiPipelineGet => ci::execute_ci_pipeline_get(&call, &input).await,
            GitLabOp::CiJobLog => {
                ci::execute_ci_job_log(&call, &input, self.config.truncation).await
            }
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
            obj.insert("forge".to_owned(), Value::String("gitlab".to_owned()));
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
                format!("gitlab {} completed", input.op.as_str()),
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

fn gitlab_input_schema() -> Value {
    let mut properties = serde_json::Map::new();
    properties.insert(
        "op".to_owned(),
        json!({
            "type": "string",
            "enum": [
                "issue_list", "issue_get", "issue_create", "issue_comment", "issue_close",
                "mr_list", "mr_get", "mr_diff", "mr_create", "mr_comment", "mr_review",
                "repo_get", "file_get", "commit_list", "commit_get",
                "ci_pipelines", "ci_pipeline_get", "ci_job_log"
            ],
            "description": "GitLab operation to execute."
        }),
    );
    properties.insert(
        "project".to_owned(),
        json!({ "type": "string", "description": "Project path (`[host/]group[/subgroup]/project` or numeric ID)." }),
    );
    properties.insert(
        "repo".to_owned(),
        json!({ "type": "string", "description": "Alias for `project`." }),
    );
    properties.insert(
        "issue_iid".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "issue_number".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "mr_iid".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "pipeline_id".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "job_id".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert("title".to_owned(), json!({ "type": "string" }));
    properties.insert("body".to_owned(), json!({ "type": "string" }));
    properties.insert("description".to_owned(), json!({ "type": "string" }));
    properties.insert("state".to_owned(), json!({ "type": "string" }));
    properties.insert(
        "labels".to_owned(),
        json!({ "type": "array", "items": { "type": "string" } }),
    );
    properties.insert("assignee_username".to_owned(), json!({ "type": "string" }));
    properties.insert("author_username".to_owned(), json!({ "type": "string" }));
    properties.insert("search".to_owned(), json!({ "type": "string" }));
    properties.insert("source_branch".to_owned(), json!({ "type": "string" }));
    properties.insert("target_branch".to_owned(), json!({ "type": "string" }));
    properties.insert("draft".to_owned(), json!({ "type": "boolean" }));
    properties.insert(
        "remove_source_branch".to_owned(),
        json!({ "type": "boolean" }),
    );
    properties.insert("squash".to_owned(), json!({ "type": "boolean" }));
    properties.insert("confidential".to_owned(), json!({ "type": "boolean" }));
    properties.insert("internal".to_owned(), json!({ "type": "boolean" }));
    properties.insert("resolvable".to_owned(), json!({ "type": "boolean" }));
    properties.insert("discussion_id".to_owned(), json!({ "type": "string" }));
    properties.insert(
        "review_action".to_owned(),
        json!({
            "type": "string",
            "enum": ["approve", "unapprove", "comment", "request_changes", "resolve", "unresolve"]
        }),
    );
    properties.insert("sha".to_owned(), json!({ "type": "string" }));
    properties.insert(
        "path".to_owned(),
        json!({ "type": "string", "description": "Repository-relative file/directory path (optional `:start-end`/`:start-`/`:-N` line range for `file_get`)." }),
    );
    properties.insert(
        "line".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "old_line".to_owned(),
        json!({ "type": "integer", "minimum": 1 }),
    );
    properties.insert(
        "ref".to_owned(),
        json!({ "type": "string", "description": "Git branch, tag, or commit SHA." }),
    );
    properties.insert("since".to_owned(), json!({ "type": "string" }));
    properties.insert("until".to_owned(), json!({ "type": "string" }));
    properties.insert("order_by".to_owned(), json!({ "type": "string" }));
    properties.insert(
        "sort".to_owned(),
        json!({ "type": "string", "enum": ["asc", "desc"] }),
    );
    properties.insert("include_comments".to_owned(), json!({ "type": "boolean" }));
    properties.insert("include_diff".to_owned(), json!({ "type": "boolean" }));
    properties.insert(
        "tail".to_owned(),
        json!({ "type": "integer", "minimum": 1, "maximum": HARD_MAX_LOG_TAIL_LINES }),
    );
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
