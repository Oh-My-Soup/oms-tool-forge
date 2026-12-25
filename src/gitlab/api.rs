//! GitLab REST API v4 client helpers, bounded pagination, and typed response DTOs.

use std::collections::BTreeMap;

use oms_sdk::CancelSignal;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    error::ForgeError,
    origin::AllowedForgeOrigin,
    transport::{ForgeHttpMethod, ForgeRequest, ForgeResponse, ForgeTransport},
    types::{ForgeFencingEpochs, ForgeKind, GitLabProjectRef, PaginationLimits, PaginationMeta},
};

/// Shared execution context passed to GitLab operation handlers.
pub(crate) struct GitLabCallContext<'a> {
    pub(crate) transport: &'a ForgeTransport,
    pub(crate) origin: &'a AllowedForgeOrigin,
    pub(crate) project: &'a GitLabProjectRef,
    pub(crate) epochs: ForgeFencingEpochs,
    pub(crate) cancel: &'a CancelSignal,
    pub(crate) timeout_ms: u64,
    pub(crate) user_agent: &'a str,
    pub(crate) pagination: PaginationLimits,
}

impl GitLabCallContext<'_> {
    pub(crate) fn base_headers(&self, accept: &str) -> BTreeMap<String, String> {
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_owned(), accept.to_owned());
        headers.insert("user-agent".to_owned(), self.user_agent.to_owned());
        headers
    }

    pub(crate) fn project_api_path(&self, suffix: &str) -> String {
        format!("/projects/{}{suffix}", self.project.encoded_id())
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
                    "failed to serialize GitLab request body: {error}"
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
            .send(ForgeKind::GitLab, request, self.cancel)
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
                "application/json",
                None,
            )
            .await?;
        let parsed = parse_gitlab_json::<T>(&resp)?;
        Ok((parsed, resp))
    }

    pub(crate) async fn get_text(
        &self,
        api_path: &str,
        query: &[(&str, String)],
    ) -> Result<String, ForgeError> {
        let resp = self
            .send_raw(ForgeHttpMethod::Get, api_path, query, "text/plain", None)
            .await?;
        Ok(String::from_utf8_lossy(&resp.body).into_owned())
    }

    pub(crate) async fn post_json<T: DeserializeOwned>(
        &self,
        api_path: &str,
        payload: Option<&serde_json::Value>,
    ) -> Result<T, ForgeError> {
        let resp = self
            .send_raw(
                ForgeHttpMethod::Post,
                api_path,
                &[],
                "application/json",
                payload,
            )
            .await?;
        parse_gitlab_json::<T>(&resp)
    }

    pub(crate) async fn put_json<T: DeserializeOwned>(
        &self,
        api_path: &str,
        payload: &serde_json::Value,
    ) -> Result<T, ForgeError> {
        let resp = self
            .send_raw(
                ForgeHttpMethod::Put,
                api_path,
                &[],
                "application/json",
                Some(payload),
            )
            .await?;
        parse_gitlab_json::<T>(&resp)
    }

    /// Fetch a bounded paginated GitLab v4 JSON array endpoint (`x-next-page` + page/item caps).
    pub(crate) async fn get_paginated_list<T: DeserializeOwned>(
        &self,
        api_path: &str,
        base_query: &[(&str, String)],
        limit: Option<usize>,
        max_pages: Option<u32>,
    ) -> Result<(Vec<T>, PaginationMeta), ForgeError> {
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

            let next_page_hdr = resp.header("x-next-page").map(str::trim);
            let server_has_next = match next_page_hdr {
                Some(next) => !next.is_empty() && next != "0",
                None => usize::try_from(per_page).is_ok_and(|size| raw_len >= size),
            };
            if raw_len == 0 || !server_has_next {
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

pub(crate) fn parse_gitlab_json<T: DeserializeOwned>(
    resp: &ForgeResponse,
) -> Result<T, ForgeError> {
    serde_json::from_slice(&resp.body).map_err(|error| {
        ForgeError::MalformedResponse(format!("invalid JSON from GitLab API: {error}"))
    })
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlUserApi {
    #[serde(default)]
    pub(crate) username: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
}

impl GlUserApi {
    pub(crate) fn display_name(&self) -> Option<String> {
        match (
            self.name
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty()),
            self.username
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty()),
        ) {
            (Some(name), Some(username)) => Some(format!("{name} (@{username})")),
            (None, Some(username)) => Some(format!("@{username}")),
            (Some(name), None) => Some(name.to_owned()),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlProjectApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) path_with_namespace: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) visibility: Option<String>,
    #[serde(default)]
    pub(crate) default_branch: Option<String>,
    #[serde(default)]
    pub(crate) web_url: Option<String>,
    #[serde(default)]
    pub(crate) star_count: Option<u64>,
    #[serde(default)]
    pub(crate) forks_count: Option<u64>,
    #[serde(default)]
    pub(crate) open_issues_count: Option<u64>,
    #[serde(default)]
    pub(crate) archived: Option<bool>,
    #[serde(default)]
    pub(crate) topics: Vec<String>,
    #[serde(default)]
    pub(crate) tag_list: Vec<String>,
    #[serde(default)]
    pub(crate) last_activity_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlIssueApi {
    #[serde(default)]
    pub(crate) iid: Option<u64>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) confidential: Option<bool>,
    #[serde(default)]
    pub(crate) issue_type: Option<String>,
    #[serde(default)]
    pub(crate) author: Option<GlUserApi>,
    #[serde(default)]
    pub(crate) assignees: Vec<GlUserApi>,
    #[serde(default)]
    pub(crate) labels: Vec<String>,
    #[serde(default)]
    pub(crate) web_url: Option<String>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlDiffRefsApi {
    #[serde(rename = "base_sha", default)]
    pub(crate) base: Option<String>,
    #[serde(rename = "head_sha", default)]
    pub(crate) head: Option<String>,
    #[serde(rename = "start_sha", default)]
    pub(crate) start: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlPipelineSummaryApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) sha: Option<String>,
    #[serde(rename = "ref", default)]
    pub(crate) git_ref: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) source: Option<String>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
    #[serde(default)]
    pub(crate) web_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlMrApi {
    #[serde(default)]
    pub(crate) iid: Option<u64>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) draft: Option<bool>,
    #[serde(default)]
    pub(crate) work_in_progress: Option<bool>,
    #[serde(default)]
    pub(crate) source_branch: Option<String>,
    #[serde(default)]
    pub(crate) target_branch: Option<String>,
    #[serde(default)]
    pub(crate) sha: Option<String>,
    #[serde(default)]
    pub(crate) merge_status: Option<String>,
    #[serde(default)]
    pub(crate) detailed_merge_status: Option<String>,
    #[serde(default)]
    pub(crate) has_conflicts: Option<bool>,
    #[serde(default)]
    pub(crate) author: Option<GlUserApi>,
    #[serde(default)]
    pub(crate) assignees: Vec<GlUserApi>,
    #[serde(default)]
    pub(crate) reviewers: Vec<GlUserApi>,
    #[serde(default)]
    pub(crate) labels: Vec<String>,
    #[serde(default)]
    pub(crate) diff_refs: Option<GlDiffRefsApi>,
    #[serde(default)]
    pub(crate) head_pipeline: Option<GlPipelineSummaryApi>,
    #[serde(default)]
    pub(crate) web_url: Option<String>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlApprovalEntryApi {
    #[serde(default)]
    pub(crate) user: Option<GlUserApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlApprovalsApi {
    #[serde(default)]
    pub(crate) approvals_required: Option<u64>,
    #[serde(default)]
    pub(crate) approved_by: Vec<GlApprovalEntryApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlNotePositionApi {
    #[serde(default)]
    pub(crate) old_path: Option<String>,
    #[serde(default)]
    pub(crate) new_path: Option<String>,
    #[serde(default)]
    pub(crate) old_line: Option<u64>,
    #[serde(default)]
    pub(crate) new_line: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlNoteApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(rename = "type", default)]
    pub(crate) note_type: Option<String>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) author: Option<GlUserApi>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) system: Option<bool>,
    #[serde(default)]
    pub(crate) resolvable: Option<bool>,
    #[serde(default)]
    pub(crate) resolved: Option<bool>,
    #[serde(default)]
    pub(crate) internal: Option<bool>,
    #[serde(default)]
    pub(crate) position: Option<GlNotePositionApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlDiscussionApi {
    #[serde(default)]
    pub(crate) id: Option<String>,
    #[serde(default)]
    pub(crate) notes: Vec<GlNoteApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlDiffFileApi {
    #[serde(default)]
    pub(crate) old_path: Option<String>,
    #[serde(default)]
    pub(crate) new_path: Option<String>,
    #[serde(default)]
    pub(crate) new_file: Option<bool>,
    #[serde(default)]
    pub(crate) renamed_file: Option<bool>,
    #[serde(default)]
    pub(crate) deleted_file: Option<bool>,
    #[serde(default)]
    pub(crate) diff: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlFileApi {
    #[serde(default)]
    pub(crate) file_name: Option<String>,
    #[serde(default)]
    pub(crate) file_path: Option<String>,
    #[serde(default)]
    pub(crate) size: Option<u64>,
    #[serde(default)]
    pub(crate) encoding: Option<String>,
    #[serde(default)]
    pub(crate) content: Option<String>,
    #[serde(rename = "ref", default)]
    pub(crate) git_ref: Option<String>,
    #[serde(default)]
    pub(crate) blob_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlTreeEntryApi {
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(rename = "type", default)]
    pub(crate) entry_type: Option<String>,
    #[serde(default)]
    pub(crate) path: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlCommitStatsApi {
    #[serde(default)]
    pub(crate) additions: Option<u64>,
    #[serde(default)]
    pub(crate) deletions: Option<u64>,
    #[serde(default)]
    pub(crate) total: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlCommitApi {
    #[serde(default)]
    pub(crate) id: Option<String>,
    #[serde(default)]
    pub(crate) short_id: Option<String>,
    #[serde(default)]
    pub(crate) title: Option<String>,
    #[serde(default)]
    pub(crate) message: Option<String>,
    #[serde(default)]
    pub(crate) author_name: Option<String>,
    #[serde(default)]
    pub(crate) author_email: Option<String>,
    #[serde(default)]
    pub(crate) authored_date: Option<String>,
    #[serde(default)]
    pub(crate) committed_date: Option<String>,
    #[serde(default)]
    pub(crate) web_url: Option<String>,
    #[serde(default)]
    pub(crate) stats: Option<GlCommitStatsApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlPipelineApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) sha: Option<String>,
    #[serde(rename = "ref", default)]
    pub(crate) git_ref: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) source: Option<String>,
    #[serde(default)]
    pub(crate) duration: Option<f64>,
    #[serde(default)]
    pub(crate) created_at: Option<String>,
    #[serde(default)]
    pub(crate) updated_at: Option<String>,
    #[serde(default)]
    pub(crate) finished_at: Option<String>,
    #[serde(default)]
    pub(crate) web_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlJobApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) stage: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(rename = "ref", default)]
    pub(crate) git_ref: Option<String>,
    #[serde(default)]
    pub(crate) allow_failure: Option<bool>,
    #[serde(default)]
    pub(crate) failure_reason: Option<String>,
    #[serde(default)]
    pub(crate) duration: Option<f64>,
    #[serde(default)]
    pub(crate) web_url: Option<String>,
    #[serde(default)]
    pub(crate) pipeline: Option<GlPipelineSummaryApi>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(crate) struct GlBridgeApi {
    #[serde(default)]
    pub(crate) id: Option<u64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) stage: Option<String>,
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) allow_failure: Option<bool>,
    #[serde(default)]
    pub(crate) downstream_pipeline: Option<GlPipelineSummaryApi>,
}
