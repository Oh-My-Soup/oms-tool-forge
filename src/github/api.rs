//! GitHub REST API v3 client helpers, bounded pagination, and typed response DTOs.

use std::collections::BTreeMap;

use oms_sdk::CancelSignal;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    error::ForgeError,
    origin::AllowedForgeOrigin,
    transport::{ForgeHttpMethod, ForgeRequest, ForgeResponse, ForgeTransport},
    types::{ForgeFencingEpochs, ForgeKind, GitHubRepoRef, PaginationLimits, PaginationMeta},
};

/// Default GitHub REST API version header value.
pub(super) const DEFAULT_GITHUB_API_VERSION: &str = "2022-11-28";

/// Default JSON media type requested from GitHub REST API v3.
pub(super) const GITHUB_JSON_ACCEPT: &str = "application/vnd.github+json";

/// Unified diff media type for GitHub PR diff requests.
pub(super) const GITHUB_DIFF_ACCEPT: &str = "application/vnd.github.v3.diff";

/// Shared execution context passed to GitHub operation handlers.
pub(crate) struct GitHubCallContext<'a> {
    pub(crate) transport: &'a ForgeTransport,
    pub(crate) origin: &'a AllowedForgeOrigin,
    pub(crate) repo: &'a GitHubRepoRef,
    pub(crate) epochs: ForgeFencingEpochs,
    pub(crate) cancel: &'a CancelSignal,
    pub(crate) timeout_ms: u64,
    pub(crate) api_version: &'a str,
    pub(crate) user_agent: &'a str,
    pub(crate) pagination: PaginationLimits,
}

impl GitHubCallContext<'_> {
    pub(crate) fn base_headers(&self, accept: &str) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_owned(), accept.to_owned());
        headers.insert(
            "x-github-api-version".to_owned(),
            self.api_version.to_owned(),
        );
        headers.insert("user-agent".to_owned(), self.user_agent.to_owned());
        headers
    }

    pub(crate) fn repo_api_path(&self, suffix: &str) -> String {
        format!(
            "/repos/{}/{}{suffix}",
            self.repo.encoded_owner(),
            self.repo.encoded_repo()
        )
    }

    pub(crate) async fn send_raw(
        &self,
        method: ForgeHttpMethod,
        api_path: &str,
        query: &[(&str, String)],
        accept: &str,
        json_body: Option<&serde_json::Value>,
    ) -> Result<ForgeResponse, ForgeError> {
        let url = self.origin.build_api_url(api_path, query)?;
        let mut headers = self.base_headers(accept);
        let body = if let Some(payload) = json_body {
            headers.insert("content-type".to_owned(), "application/json".to_owned());
            serde_json::to_vec(payload).map_err(|error| {
                ForgeError::InvalidArgument(format!(
                    "failed to serialize GitHub request body: {error}"
                ))
            })?
        } else {
            Vec::new()
        };

        let request = ForgeRequest {
            method,
            url,
            headers,
            body,
            secret: self.origin.secret().cloned(),
            timeout_ms: self.timeout_ms,
            epochs: self.epochs,
        };
        self.transport
            .send(ForgeKind::GitHub, request, self.cancel)
            .await
    }

    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        api_path: &str,
        query: &[(&str, String)],
    ) -> Result<(T, ForgeResponse), ForgeError> {
        let resp = self
            .send_raw(
                ForgeHttpMethod::Get,
                api_path,
                query,
                GITHUB_JSON_ACCEPT,
                None,
            )
            .await?;
        let parsed = parse_github_json::<T>(&resp)?;
        Ok((parsed, resp))
    }

    pub(crate) async fn post_json<T: DeserializeOwned>(
        &self,
        api_path: &str,
        payload: &serde_json::Value,
    ) -> Result<T, ForgeError> {
        let resp = self
            .send_raw(
                ForgeHttpMethod::Post,
                api_path,
                &[],
                GITHUB_JSON_ACCEPT,
                Some(payload),
            )
            .await?;
        parse_github_json::<T>(&resp)
    }

    pub(crate) async fn patch_json<T: DeserializeOwned>(
        &self,
        api_path: &str,
        payload: &serde_json::Value,
    ) -> Result<T, ForgeError> {
        let resp = self
            .send_raw(
                ForgeHttpMethod::Patch,
                api_path,
                &[],
                GITHUB_JSON_ACCEPT,
                Some(payload),
            )
            .await?;
        parse_github_json::<T>(&resp)
    }

    /// Fetch a paginated JSON array endpoint bounded by `PaginationLimits` (`CS-37`).
    ///
    /// Never follows raw URLs from server `Link` headers (preventing SSRF redirection); checks
    /// only whether `rel="next"` is advertised and increments `page` on our validated origin.
    pub(crate) async fn get_paginated_list<T: DeserializeOwned>(
        &self,
        api_path: &str,
        base_query: &[(&str, String)],
        limit: Option<usize>,
        max_pages: Option<u32>,
    ) -> Result<(Vec<T>, PaginationMeta), ForgeError> {
        self.get_paginated_filtered(api_path, base_query, limit, max_pages, |_| true)
            .await
    }

    /// Fetch a paginated JSON array endpoint while filtering items (e.g. excluding PRs from
    /// `/issues`) under strict page and item caps (`CS-37`).
    pub(crate) async fn get_paginated_filtered<T, F>(
        &self,
        api_path: &str,
        base_query: &[(&str, String)],
        limit: Option<usize>,
        max_pages: Option<u32>,
        mut keep: F,
    ) -> Result<(Vec<T>, PaginationMeta), ForgeError>
    where
        T: DeserializeOwned,
        F: FnMut(&T) -> bool,
    {
        let (per_page, page_cap, item_cap) = self.pagination.resolve(limit, max_pages);
        let mut items: Vec<T> = Vec::new();
        let mut pages_fetched: u32 = 0;
        let mut has_more = false;
        let mut truncated = false;

        for page in 1..=page_cap {
            let mut query = base_query.to_vec();
            query.push(("per_page", per_page.to_string()));
            query.push(("page", page.to_string()));

            let (page_items, resp) = self.get_json::<Vec<T>>(api_path, &query).await?;
            pages_fetched = pages_fetched.saturating_add(1);
            let raw_len = page_items.len();

            for entry in page_items {
                if !keep(&entry) {
                    continue;
                }
                if items.len() >= item_cap {
                    has_more = true;
                    truncated = true;
                    break;
                }
                items.push(entry);
            }

            if truncated {
                break;
            }
            if !github_server_may_have_more(resp.header("link"), raw_len, per_page) {
                break;
            }
            if items.len() >= item_cap || page == page_cap {
                has_more = true;
                truncated = true;
                break;
            }
        }

        let meta = PaginationMeta {
            items_returned: items.len(),
            pages_fetched,
            truncated,
            has_more,
        };
        Ok((items, meta))
    }
}

pub(crate) fn parse_github_json<T: DeserializeOwned>(
    resp: &ForgeResponse,
) -> Result<T, ForgeError> {
    serde_json::from_slice(&resp.body).map_err(|error| {
        ForgeError::MalformedResponse(format!("invalid JSON from GitHub API: {error}"))
    })
}

/// Determine whether a GitHub paginated endpoint may have another page after the current one,
/// honoring an explicit `Link` header (including one lacking `rel="next"`) without ever following
/// its raw URL.
pub(crate) fn github_server_may_have_more(
    link_header: Option<&str>,
    raw_len: usize,
    per_page: u32,
) -> bool {
    if raw_len == 0 {
        return false;
    }
    if link_header_has_next(link_header) {
        return true;
    }
    link_header.is_none() && usize::try_from(per_page).is_ok_and(|size| raw_len >= size)
}

/// Detect whether an HTTP `Link` header advertises a `rel="next"` page without trusting its URL.
pub(crate) fn link_header_has_next(header: Option<&str>) -> bool {
    let Some(raw) = header else {
        return false;
    };
    raw.split(',').any(|part| {
        part.split(';').skip(1).any(|param| {
            param.trim().eq_ignore_ascii_case("rel=\"next\"")
                || param.trim().eq_ignore_ascii_case("rel=next")
        })
    })
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhUserApi {
    #[serde(default)]
    pub(crate) login: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) email: Option<String>,
}

impl GhUserApi {
    pub(crate) fn display_name(&self) -> Option<String> {
        if let Some(login) = self
            .login
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            return Some(format!("@{login}"));
        }
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(ToOwned::to_owned)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhLabelApi {
    #[serde(default)]
    pub(crate) name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhIssueApi {
    #[serde(default)]
    pub(crate) number: Option<u64>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) state_reason: Option<String>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) user: Option<GhUserApi>,
    #[serde(default)]
    pub(crate) assignees: Vec<GhUserApi>,
    #[serde(default)]
    pub(crate) labels: Vec<GhLabelApi>,
    #[serde(default)]
    pub(crate) comments: Option<u64>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
    #[serde(default)]
    pub(crate) pull_request: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCommentApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) user: Option<GhUserApi>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhBranchRefApi {
    #[serde(rename = "ref", default)]
    pub(crate) git_ref: Option<String>,
    #[serde(default)]
    pub(crate) sha: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhPullApi {
    #[serde(default)]
    pub(crate) number: Option<u64>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) draft: Option<bool>,
    #[serde(default)]
    pub(crate) merged: Option<bool>,
    #[serde(default)]
    pub(crate) mergeable_state: Option<String>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) user: Option<GhUserApi>,
    #[serde(default)]
    pub(crate) labels: Vec<GhLabelApi>,
    #[serde(default)]
    pub(crate) head: Option<GhBranchRefApi>,
    #[serde(default)]
    pub(crate) base: Option<GhBranchRefApi>,
    #[serde(default)]
    pub(crate) additions: Option<u64>,
    #[serde(default)]
    pub(crate) deletions: Option<u64>,
    #[serde(default)]
    pub(crate) changed_files: Option<u64>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhPullFileApi {
    #[serde(default)]
    pub(crate) filename: Option<String>,
    #[serde(default)]
    pub(crate) previous_filename: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) additions: Option<u64>,
    #[serde(default)]
    pub(crate) deletions: Option<u64>,
    #[serde(default)]
    pub(crate) patch: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhPullReviewApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) user: Option<GhUserApi>,
    #[serde(default)]
    pub(crate) commit_id: Option<String>,
    #[serde(default)]
    pub(crate) submitted_at: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhPullReviewCommentApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) path: Option<String>,
    #[serde(default)]
    pub(crate) line: Option<u64>,
    #[serde(default)]
    pub(crate) original_line: Option<u64>,
    #[serde(default)]
    pub(crate) side: Option<String>,
    #[serde(default)]
    pub(crate) in_reply_to_id: Option<u64>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) user: Option<GhUserApi>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhLicenseApi {
    #[serde(default)]
    pub(crate) spdx_id: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhRepoApi {
    #[serde(default)]
    pub(crate) full_name: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) visibility: Option<String>,
    #[serde(default)]
    pub(crate) private: Option<bool>,
    #[serde(default)]
    pub(crate) default_branch: Option<String>,
    #[serde(default)]
    pub(crate) language: Option<String>,
    #[serde(default)]
    pub(crate) stargazers_count: Option<u64>,
    #[serde(default)]
    pub(crate) forks_count: Option<u64>,
    #[serde(default)]
    pub(crate) open_issues_count: Option<u64>,
    #[serde(default)]
    pub(crate) archived: Option<bool>,
    #[serde(default)]
    pub(crate) fork: Option<bool>,
    #[serde(default)]
    pub(crate) topics: Vec<String>,
    #[serde(default)]
    pub(crate) homepage: Option<String>,
    #[serde(default)]
    pub(crate) license: Option<GhLicenseApi>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhContentsEntryApi {
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) path: Option<String>,
    #[serde(rename = "type", default)]
    pub(crate) entry_type: Option<String>,
    #[serde(default)]
    pub(crate) sha: Option<String>,
    #[serde(default)]
    pub(crate) size: Option<u64>,
    #[serde(default)]
    pub(crate) encoding: Option<String>,
    #[serde(default)]
    pub(crate) content: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCommitGitActorApi {
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) email: Option<String>,
    #[serde(default)]
    pub(crate) date: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCommitDetailApi {
    #[serde(default)]
    pub(crate) message: Option<String>,
    #[serde(default)]
    pub(crate) author: Option<GhCommitGitActorApi>,
    #[serde(default)]
    pub(crate) committer: Option<GhCommitGitActorApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCommitStatsApi {
    #[serde(default)]
    pub(crate) total: Option<u64>,
    #[serde(default)]
    pub(crate) additions: Option<u64>,
    #[serde(default)]
    pub(crate) deletions: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCommitApi {
    #[serde(default)]
    pub(crate) sha: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
    #[serde(default)]
    pub(crate) author: Option<GhUserApi>,
    #[serde(default)]
    pub(crate) commit: Option<GhCommitDetailApi>,
    #[serde(default)]
    pub(crate) stats: Option<GhCommitStatsApi>,
    #[serde(default)]
    pub(crate) files: Vec<GhPullFileApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhWorkflowRunsResponseApi {
    #[serde(default)]
    pub(crate) total_count: Option<u64>,
    #[serde(default)]
    pub(crate) workflow_runs: Vec<GhWorkflowRunApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhWorkflowRunApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) display_title: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) conclusion: Option<String>,
    #[serde(default)]
    pub(crate) event: Option<String>,
    #[serde(default)]
    pub(crate) head_branch: Option<String>,
    #[serde(default)]
    pub(crate) head_sha: Option<String>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhWorkflowJobsResponseApi {
    #[serde(default)]
    pub(crate) total_count: Option<u64>,
    #[serde(default)]
    pub(crate) jobs: Vec<GhWorkflowJobApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhWorkflowStepApi {
    #[serde(default)]
    pub(crate) number: Option<u64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) conclusion: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhWorkflowJobApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) conclusion: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
    #[serde(default)]
    pub(crate) steps: Vec<GhWorkflowStepApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCheckRunsResponseApi {
    #[serde(default)]
    pub(crate) total_count: Option<u64>,
    #[serde(default)]
    pub(crate) check_runs: Vec<GhCheckRunApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCheckRunApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) conclusion: Option<String>,
    #[serde(default)]
    pub(crate) html_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCommitStatusItemApi {
    #[serde(default)]
    pub(crate) context: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) target_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GhCombinedStatusApi {
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) total_count: Option<u64>,
    #[serde(default)]
    pub(crate) statuses: Vec<GhCommitStatusItemApi>,
}
