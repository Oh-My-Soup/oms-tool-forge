//! GitHub pull request operations (`pr_list`, `pr_get`, `pr_diff`, `pr_create`, `pr_comment`,
//! `pr_review`).

use serde_json::{Map, Value, json};

use super::{
    GitHubInput,
    api::{
        GITHUB_DIFF_ACCEPT, GhCommentApi, GhPullApi, GhPullFileApi, GhPullReviewApi,
        GhPullReviewCommentApi, GhUserApi, GitHubCallContext,
    },
};
use crate::{
    error::ForgeError,
    format::{
        format_short_sha, normalize_block, normalize_text, parse_and_filter_unified_diff, push_kv,
        truncate_output_with_limits,
    },
    transport::ForgeHttpMethod,
    types::TruncationLimits,
};

pub(crate) async fn execute_pr_list(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let state = input
        .state
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .unwrap_or("open");
    if !matches!(state, "open" | "closed" | "all") {
        return Err(ForgeError::invalid_argument(format!(
            "invalid GitHub PR state `{state}`; expected `open`, `closed`, or `all`"
        )));
    }
    let mut query = vec![("state", state.to_owned())];
    if let Some(head) = input
        .head
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("head", head.to_owned()));
    }
    if let Some(base) = input
        .base
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("base", base.to_owned()));
    }
    if let Some(sort) = input
        .sort
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("sort", sort.to_owned()));
    }
    if let Some(direction) = input
        .direction
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("direction", direction.to_owned()));
    }

    let api_path = call.repo_api_path("/pulls");
    let (pulls, pagination) = call
        .get_paginated_list::<GhPullApi>(&api_path, &query, input.limit, input.max_pages)
        .await?;

    let mut lines = vec![
        format!("# GitHub Pull Requests in {}", call.repo.slug()),
        String::new(),
        format!("State: {state}"),
        format!("Returned: {}", pulls.len()),
    ];
    if pagination.truncated {
        lines.push(format!(
            "Pagination: truncated after {} page(s) (more results available)",
            pagination.pages_fetched
        ));
    }
    if pulls.is_empty() {
        lines.push(String::new());
        lines.push("No pull requests found.".to_owned());
    } else {
        lines.push(String::new());
        for pull in &pulls {
            let num = pull
                .number
                .map_or_else(|| "?".to_owned(), |val| val.to_string());
            let title = pull.title.as_deref().unwrap_or("Untitled");
            let status = pull.state.as_deref().unwrap_or("unknown");
            let draft_tag = if pull.draft == Some(true) {
                " [draft]"
            } else {
                ""
            };
            lines.push(format!("- #{num} [{status}{draft_tag}] {title}"));
            let head_ref = pull
                .head
                .as_ref()
                .and_then(|branch| branch.git_ref.as_deref())
                .unwrap_or("?");
            let base_ref = pull
                .base
                .as_ref()
                .and_then(|branch| branch.git_ref.as_deref())
                .unwrap_or("?");
            lines.push(format!("  Branches: {head_ref} -> {base_ref}"));
            let author = pull.user.as_ref().and_then(GhUserApi::display_name);
            push_kv(&mut lines, "  Author", author.as_deref());
            push_kv(&mut lines, "  URL", pull.html_url.as_deref());
        }
    }

    let details = json!({
        "op": "pr_list",
        "repo": call.repo.slug(),
        "state": state,
        "pagination": pagination,
        "pull_requests": pulls,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_pr_get(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let number = input.pr_number.ok_or_else(|| {
        ForgeError::InvalidArgument("`pr_number` is required for `pr_get`".to_owned())
    })?;
    let api_path = call.repo_api_path(&format!("/pulls/{number}"));
    let (pull, _) = call.get_json::<GhPullApi>(&api_path, &[]).await?;

    let files_path = call.repo_api_path(&format!("/pulls/{number}/files"));
    let (files, files_pagination) = call
        .get_paginated_list::<GhPullFileApi>(&files_path, &[], input.limit, input.max_pages)
        .await?;

    let include_comments = input.include_comments.unwrap_or(true);
    let (reviews, issue_comments, review_comments) = if include_comments {
        let reviews_path = call.repo_api_path(&format!("/pulls/{number}/reviews"));
        let (revs, _) = call
            .get_paginated_list::<GhPullReviewApi>(&reviews_path, &[], input.limit, Some(2))
            .await?;
        let comments_path = call.repo_api_path(&format!("/issues/{number}/comments"));
        let (icoms, _) = call
            .get_paginated_list::<GhCommentApi>(&comments_path, &[], input.limit, Some(2))
            .await?;
        let rev_comments_path = call.repo_api_path(&format!("/pulls/{number}/comments"));
        let (rcoms, _) = call
            .get_paginated_list::<GhPullReviewCommentApi>(
                &rev_comments_path,
                &[],
                input.limit,
                Some(2),
            )
            .await?;
        (revs, icoms, rcoms)
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };

    let mut lines = vec![
        format!(
            "# Pull Request #{}: {}",
            pull.number.unwrap_or(number.as_u64()),
            pull.title.as_deref().unwrap_or("Untitled")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    push_kv(&mut lines, "State", pull.state.as_deref());
    if let Some(draft) = pull.draft {
        lines.push(format!("Draft: {draft}"));
    }
    if let Some(merged) = pull.merged {
        lines.push(format!("Merged: {merged}"));
    }
    push_kv(&mut lines, "Merge state", pull.mergeable_state.as_deref());
    let author = pull.user.as_ref().and_then(GhUserApi::display_name);
    push_kv(&mut lines, "Author", author.as_deref());
    if let Some(head) = &pull.head {
        let label = match (head.git_ref.as_deref(), head.sha.as_deref()) {
            (Some(branch), Some(sha)) => format!("{branch} ({})", format_short_sha(sha)),
            (Some(branch), None) => branch.to_owned(),
            (None, Some(sha)) => format_short_sha(sha).to_owned(),
            (None, None) => String::new(),
        };
        push_kv(&mut lines, "Head", Some(&label));
    }
    if let Some(base) = &pull.base {
        push_kv(&mut lines, "Base", base.git_ref.as_deref());
    }
    if let (Some(additions), Some(deletions)) = (pull.additions, pull.deletions) {
        lines.push(format!("Diff stats: +{additions} -{deletions}"));
    }
    push_kv(&mut lines, "URL", pull.html_url.as_deref());

    lines.push(String::new());
    lines.push("## Body".to_owned());
    lines.push(String::new());
    let body_text = normalize_text(pull.body.as_deref());
    lines.push(if body_text.is_empty() {
        "No description provided.".to_owned()
    } else {
        body_text
    });

    if !files.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Changed Files ({})", files.len()));
        lines.push(String::new());
        for file in &files {
            let name = file.filename.as_deref().unwrap_or("(unknown)");
            let status = file.status.as_deref().unwrap_or("modified");
            let adds = file.additions.unwrap_or(0);
            let dels = file.deletions.unwrap_or(0);
            lines.push(format!("- {name} [{status}] (+{adds} -{dels})"));
        }
        if files_pagination.truncated {
            lines.push("[…additional changed files truncated by pagination cap…]".to_owned());
        }
    }

    if !reviews.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Reviews ({})", reviews.len()));
        lines.push(String::new());
        for review in &reviews {
            let who = review
                .user
                .as_ref()
                .and_then(GhUserApi::display_name)
                .unwrap_or_else(|| "unknown".to_owned());
            let state = review.state.as_deref().unwrap_or("COMMENTED");
            let body = normalize_text(review.body.as_deref());
            lines.push(format!(
                "- {who} [{state}]{}",
                if body.is_empty() {
                    String::new()
                } else {
                    format!(": {body}")
                }
            ));
        }
    }

    if !review_comments.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Review Comments ({})", review_comments.len()));
        lines.push(String::new());
        for comment in &review_comments {
            let who = comment
                .user
                .as_ref()
                .and_then(GhUserApi::display_name)
                .unwrap_or_else(|| "unknown".to_owned());
            let loc = match (
                comment.path.as_deref(),
                comment.line.or(comment.original_line),
            ) {
                (Some(file_path), Some(line_no)) => format!("{file_path}:{line_no}"),
                (Some(file_path), None) => file_path.to_owned(),
                _ => "(general)".to_owned(),
            };
            lines.push(format!(
                "- {who} at `{loc}`: {}",
                normalize_text(comment.body.as_deref())
            ));
        }
    }

    if !issue_comments.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Comments ({})", issue_comments.len()));
        lines.push(String::new());
        for comment in &issue_comments {
            let who = comment
                .user
                .as_ref()
                .and_then(GhUserApi::display_name)
                .unwrap_or_else(|| "unknown".to_owned());
            lines.push(format!(
                "- {who}: {}",
                normalize_text(comment.body.as_deref())
            ));
        }
    }

    let details = json!({
        "op": "pr_get",
        "repo": call.repo.slug(),
        "pull_request": pull,
        "files": files,
        "files_pagination": files_pagination,
        "reviews": reviews,
        "review_comments": review_comments,
        "comments": issue_comments,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_pr_diff(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
    truncation: TruncationLimits,
) -> Result<(String, Value), ForgeError> {
    let number = input.pr_number.ok_or_else(|| {
        ForgeError::InvalidArgument("`pr_number` is required for `pr_diff`".to_owned())
    })?;
    let api_path = call.repo_api_path(&format!("/pulls/{number}"));

    let (raw_diff, used_files_fallback) = match call
        .send_raw(
            ForgeHttpMethod::Get,
            &api_path,
            &[],
            GITHUB_DIFF_ACCEPT,
            None,
        )
        .await
    {
        Ok(resp) => (String::from_utf8_lossy(&resp.body).into_owned(), false),
        Err(ForgeError::ApiStatus { status: 406, .. }) => {
            // GitHub returns HTTP 406 when a PR diff exceeds 20,000 lines; synthesize from
            // paginated `/files` patches cleanly.
            let files_path = call.repo_api_path(&format!("/pulls/{number}/files"));
            let (files, _) = call
                .get_paginated_list::<GhPullFileApi>(&files_path, &[], input.limit, input.max_pages)
                .await?;
            let synthesized = synthesize_github_diff(&files);
            (synthesized, true)
        }
        Err(other) => return Err(other),
    };

    let (files, filtered_diff) = parse_and_filter_unified_diff(&raw_diff, input.path.as_deref());
    let max_bytes = input.max_bytes.map_or(truncation.max_diff_bytes(), |req| {
        req.clamp(256, truncation.max_diff_bytes())
    });
    let (bounded_diff, diff_truncation) =
        truncate_output_with_limits(&filtered_diff, max_bytes, truncation.max_output_lines());

    let mut lines = vec![
        format!("# Pull Request #{number} Diff in {}", call.repo.slug()),
        String::new(),
        format!("Files matched: {}", files.len()),
    ];
    if used_files_fallback {
        lines.push(
            "Source: synthesized from per-file patches (HTTP 406 aggregate diff cap)".to_owned(),
        );
    }
    if let Some(filter) = input
        .path
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        lines.push(format!("Path filter: {filter}"));
    }
    if !files.is_empty() {
        lines.push(String::new());
        for summary in &files {
            lines.push(format!(
                "- {} [{}] (+{} -{})",
                summary.path, summary.change_type, summary.additions, summary.deletions
            ));
        }
    }
    lines.push(String::new());
    if bounded_diff.trim().is_empty() {
        lines.push("_No diff hunks matched._".to_owned());
    } else {
        lines.push("```diff".to_owned());
        lines.push(bounded_diff);
        lines.push("```".to_owned());
    }

    let details = json!({
        "op": "pr_diff",
        "repo": call.repo.slug(),
        "pr_number": number,
        "used_files_fallback": used_files_fallback,
        "files": files,
        "diff_truncation": diff_truncation,
    });
    Ok((lines.join("\n"), details))
}

fn synthesize_github_diff(files: &[GhPullFileApi]) -> String {
    let mut sections = Vec::new();
    for file in files {
        let Some(new_path) = file.filename.as_deref() else {
            continue;
        };
        let old_path = file.previous_filename.as_deref().unwrap_or(new_path);
        let status = file.status.as_deref().unwrap_or("modified");
        let mut lines = vec![format!("diff --git a/{old_path} b/{new_path}")];
        if status == "added" {
            lines.push("new file mode 100644".to_owned());
        } else if status == "removed" {
            lines.push("deleted file mode 100644".to_owned());
        } else if status == "renamed" {
            lines.push(format!("rename from {old_path}"));
            lines.push(format!("rename to {new_path}"));
        }
        if let Some(patch) = file.patch.as_deref().filter(|val| !val.is_empty()) {
            lines.push(if status == "added" {
                "--- /dev/null".to_owned()
            } else {
                format!("--- a/{old_path}")
            });
            lines.push(if status == "removed" {
                "+++ /dev/null".to_owned()
            } else {
                format!("+++ b/{new_path}")
            });
            lines.push(patch.to_owned());
        } else {
            lines.push(format!("Binary files a/{old_path} and b/{new_path} differ"));
        }
        sections.push(lines.join("\n"));
    }
    if sections.is_empty() {
        String::new()
    } else {
        format!("{}\n", sections.join("\n"))
    }
}

pub(crate) async fn execute_pr_create(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let title = input
        .title
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument("non-empty `title` is required for `pr_create`".to_owned())
        })?;
    let head = input
        .head
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "non-empty `head` branch is required for `pr_create`".to_owned(),
            )
        })?;
    let base = input
        .base
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "non-empty `base` branch is required for `pr_create`".to_owned(),
            )
        })?;

    let mut payload = Map::new();
    payload.insert("title".to_owned(), Value::String(title.to_owned()));
    payload.insert("head".to_owned(), Value::String(head.to_owned()));
    payload.insert("base".to_owned(), Value::String(base.to_owned()));
    if let Some(body) = &input.body {
        payload.insert(
            "body".to_owned(),
            Value::String(normalize_block(Some(body))),
        );
    }
    if let Some(draft) = input.draft {
        payload.insert("draft".to_owned(), Value::Bool(draft));
    }
    if let Some(can_modify) = input.maintainer_can_modify {
        payload.insert("maintainer_can_modify".to_owned(), Value::Bool(can_modify));
    }

    let api_path = call.repo_api_path("/pulls");
    let created = call
        .post_json::<GhPullApi>(&api_path, &Value::Object(payload))
        .await?;

    let mut lines = vec![
        format!(
            "# Created GitHub Pull Request #{}: {}",
            created
                .number
                .map_or_else(|| "?".to_owned(), |val| val.to_string()),
            created.title.as_deref().unwrap_or(title)
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    lines.push(format!("Branches: {head} -> {base}"));
    push_kv(&mut lines, "State", created.state.as_deref());
    push_kv(&mut lines, "URL", created.html_url.as_deref());

    let details = json!({
        "op": "pr_create",
        "repo": call.repo.slug(),
        "pull_request": created,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_pr_comment(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let number = input.pr_number.ok_or_else(|| {
        ForgeError::InvalidArgument("`pr_number` is required for `pr_comment`".to_owned())
    })?;
    let body = normalize_block(input.body.as_deref());
    if body.trim().is_empty() {
        return Err(ForgeError::InvalidArgument(
            "non-empty `body` is required for `pr_comment`".to_owned(),
        ));
    }

    let path = input
        .path
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty());

    if let Some(reply_to) = input.in_reply_to {
        if reply_to == 0 {
            return Err(ForgeError::invalid_argument(
                "`in_reply_to` must be a positive integer (>= 1)",
            ));
        }
        let api_path = call.repo_api_path(&format!("/pulls/{number}/comments"));
        let created = call
            .post_json::<GhPullReviewCommentApi>(
                &api_path,
                &json!({ "body": body, "in_reply_to": reply_to }),
            )
            .await?;
        let mut lines = vec![
            format!("# Replied to Review Comment on PR #{number}"),
            String::new(),
        ];
        push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
        if let Some(id) = created.id {
            lines.push(format!("Comment ID: {id}"));
        }
        push_kv(&mut lines, "URL", created.html_url.as_deref());
        let details = json!({
            "op": "pr_comment",
            "mode": "review_reply",
            "repo": call.repo.slug(),
            "pr_number": number,
            "comment": created,
        });
        return Ok((lines.join("\n"), details));
    }

    if let Some(file_path) = path {
        let line = input.line.ok_or_else(|| {
            ForgeError::InvalidArgument(
                "`line` is required when `path` is set for inline `pr_comment`".to_owned(),
            )
        })?;
        if line == 0 {
            return Err(ForgeError::InvalidArgument(
                "`line` must be a positive integer (>= 1)".to_owned(),
            ));
        }
        let commit_id = input
            .commit_id
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .ok_or_else(|| {
                ForgeError::InvalidArgument(
                    "`commit_id` is required when `path` is set for inline `pr_comment`".to_owned(),
                )
            })?;
        let side = input
            .side
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .unwrap_or("RIGHT");
        if !matches!(side, "LEFT" | "RIGHT") {
            return Err(ForgeError::invalid_argument(format!(
                "invalid `side` `{side}`; expected `LEFT` or `RIGHT`"
            )));
        }
        let api_path = call.repo_api_path(&format!("/pulls/{number}/comments"));
        let created = call
            .post_json::<GhPullReviewCommentApi>(
                &api_path,
                &json!({
                    "body": body,
                    "commit_id": commit_id,
                    "path": file_path,
                    "line": line,
                    "side": side,
                }),
            )
            .await?;
        let mut lines = vec![
            format!("# Posted Inline Review Comment on PR #{number}"),
            String::new(),
        ];
        push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
        lines.push(format!("Location: {file_path}:{line} ({side})"));
        push_kv(&mut lines, "URL", created.html_url.as_deref());
        let details = json!({
            "op": "pr_comment",
            "mode": "inline",
            "repo": call.repo.slug(),
            "pr_number": number,
            "comment": created,
        });
        return Ok((lines.join("\n"), details));
    }

    let api_path = call.repo_api_path(&format!("/issues/{number}/comments"));
    let created = call
        .post_json::<GhCommentApi>(&api_path, &json!({ "body": body }))
        .await?;

    let mut lines = vec![
        format!("# Commented on GitHub Pull Request #{number}"),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    if let Some(id) = created.id {
        lines.push(format!("Comment ID: {id}"));
    }
    push_kv(&mut lines, "URL", created.html_url.as_deref());

    let details = json!({
        "op": "pr_comment",
        "mode": "issue_comment",
        "repo": call.repo.slug(),
        "pr_number": number,
        "comment": created,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_pr_review(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let number = input.pr_number.ok_or_else(|| {
        ForgeError::InvalidArgument("`pr_number` is required for `pr_review`".to_owned())
    })?;
    let event = input
        .review_event
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "`review_event` (`APPROVE`, `REQUEST_CHANGES`, or `COMMENT`) is required for `pr_review`"
                    .to_owned(),
            )
        })?
        .to_ascii_uppercase();
    if !matches!(event.as_str(), "APPROVE" | "REQUEST_CHANGES" | "COMMENT") {
        return Err(ForgeError::invalid_argument(format!(
            "invalid `review_event` `{event}`; expected `APPROVE`, `REQUEST_CHANGES`, or `COMMENT`"
        )));
    }
    let body = normalize_block(input.body.as_deref());
    if matches!(event.as_str(), "REQUEST_CHANGES" | "COMMENT") && body.trim().is_empty() {
        return Err(ForgeError::InvalidArgument(format!(
            "`body` is required when `review_event` is `{event}`"
        )));
    }

    let mut payload = Map::new();
    payload.insert("event".to_owned(), Value::String(event.clone()));
    if !body.trim().is_empty() {
        payload.insert("body".to_owned(), Value::String(body));
    }
    if let Some(commit_id) = input
        .commit_id
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        payload.insert("commit_id".to_owned(), Value::String(commit_id.to_owned()));
    }

    let api_path = call.repo_api_path(&format!("/pulls/{number}/reviews"));
    let created = call
        .post_json::<GhPullReviewApi>(&api_path, &Value::Object(payload))
        .await?;

    let mut lines = vec![
        format!("# Submitted GitHub PR #{number} Review [{event}]"),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    if let Some(id) = created.id {
        lines.push(format!("Review ID: {id}"));
    }
    push_kv(&mut lines, "State", created.state.as_deref());
    push_kv(&mut lines, "URL", created.html_url.as_deref());

    let details = json!({
        "op": "pr_review",
        "repo": call.repo.slug(),
        "pr_number": number,
        "event": event,
        "review": created,
    });
    Ok((lines.join("\n"), details))
}
