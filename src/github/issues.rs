//! GitHub issue operations (`issue_list`, `issue_get`, `issue_create`, `issue_comment`,
//! `issue_close`).

use serde_json::{Map, Value, json};

use super::{
    GitHubInput,
    api::{GhCommentApi, GhIssueApi, GhLabelApi, GhUserApi, GitHubCallContext},
};
use crate::{
    error::ForgeError,
    format::{normalize_block, normalize_text, push_kv},
};

pub(crate) async fn execute_issue_list(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let mut query: Vec<(&str, String)> = Vec::new();
    let state = input
        .state
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .unwrap_or("open");
    if !matches!(state, "open" | "closed" | "all") {
        return Err(ForgeError::invalid_argument(format!(
            "invalid GitHub issue state `{state}`; expected `open`, `closed`, or `all`"
        )));
    }
    query.push(("state", state.to_owned()));

    if let Some(labels) = &input.labels {
        let joined: Vec<&str> = labels
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .collect();
        if !joined.is_empty() {
            query.push(("labels", joined.join(",")));
        }
    }
    if let Some(assignee) = input
        .assignee
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("assignee", assignee.to_owned()));
    }
    if let Some(creator) = input
        .creator
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("creator", creator.to_owned()));
    }
    if let Some(since) = input
        .since
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("since", since.to_owned()));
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

    let api_path = call.repo_api_path("/issues");
    // GitHub's `/issues` endpoint also includes pull requests; filter them out cleanly.
    let (issues, pagination) = call
        .get_paginated_filtered::<GhIssueApi, _>(
            &api_path,
            &query,
            input.limit,
            input.max_pages,
            |item| item.pull_request.is_none(),
        )
        .await?;

    let mut lines = vec![
        format!("# GitHub Issues in {}", call.repo.slug()),
        String::new(),
        format!("State: {state}"),
        format!("Returned: {}", issues.len()),
    ];
    if pagination.truncated {
        lines.push(format!(
            "Pagination: truncated after {} page(s) (more results available)",
            pagination.pages_fetched
        ));
    }
    if issues.is_empty() {
        lines.push(String::new());
        lines.push("No issues found.".to_owned());
    } else {
        lines.push(String::new());
        for issue in &issues {
            let num = issue
                .number
                .map_or_else(|| "?".to_owned(), |val| val.to_string());
            let title = issue.title.as_deref().unwrap_or("Untitled");
            let status = issue.state.as_deref().unwrap_or("unknown");
            lines.push(format!("- #{num} [{status}] {title}"));
            let author = issue.user.as_ref().and_then(GhUserApi::display_name);
            push_kv(&mut lines, "  Author", author.as_deref());
            let labels = format_labels(&issue.labels);
            push_kv(&mut lines, "  Labels", labels.as_deref());
            push_kv(&mut lines, "  Updated", issue.updated_at.as_deref());
            push_kv(&mut lines, "  URL", issue.html_url.as_deref());
        }
    }

    let details = json!({
        "op": "issue_list",
        "repo": call.repo.slug(),
        "state": state,
        "pagination": pagination,
        "issues": issues,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_issue_get(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let number = input.issue_number.ok_or_else(|| {
        ForgeError::InvalidArgument("`issue_number` is required for `issue_get`".to_owned())
    })?;
    let api_path = call.repo_api_path(&format!("/issues/{number}"));
    let (issue, _) = call.get_json::<GhIssueApi>(&api_path, &[]).await?;

    let include_comments = input.include_comments.unwrap_or(true);
    let (comments, comment_pagination) = if include_comments {
        let comments_path = call.repo_api_path(&format!("/issues/{number}/comments"));
        let (items, meta) = call
            .get_paginated_list::<GhCommentApi>(&comments_path, &[], input.limit, input.max_pages)
            .await?;
        (items, Some(meta))
    } else {
        (Vec::new(), None)
    };

    let mut lines = vec![
        format!(
            "# Issue #{}: {}",
            issue.number.unwrap_or(number.as_u64()),
            issue.title.as_deref().unwrap_or("Untitled")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    push_kv(&mut lines, "State", issue.state.as_deref());
    push_kv(&mut lines, "State reason", issue.state_reason.as_deref());
    let author = issue.user.as_ref().and_then(GhUserApi::display_name);
    push_kv(&mut lines, "Author", author.as_deref());
    let labels = format_labels(&issue.labels);
    push_kv(&mut lines, "Labels", labels.as_deref());
    push_kv(&mut lines, "Created", issue.created_at.as_deref());
    push_kv(&mut lines, "Updated", issue.updated_at.as_deref());
    push_kv(&mut lines, "URL", issue.html_url.as_deref());

    lines.push(String::new());
    lines.push("## Body".to_owned());
    lines.push(String::new());
    let body_text = normalize_text(issue.body.as_deref());
    lines.push(if body_text.is_empty() {
        "No description provided.".to_owned()
    } else {
        body_text
    });

    if include_comments && !comments.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Comments ({})", comments.len()));
        lines.push(String::new());
        for comment in &comments {
            let who = comment
                .user
                .as_ref()
                .and_then(GhUserApi::display_name)
                .unwrap_or_else(|| "unknown".to_owned());
            let when = comment
                .created_at
                .as_deref()
                .map_or_else(String::new, |ts| format!(" · {ts}"));
            lines.push(format!("### {who}{when}"));
            lines.push(String::new());
            let text = normalize_text(comment.body.as_deref());
            lines.push(if text.is_empty() {
                "No comment body.".to_owned()
            } else {
                text
            });
            lines.push(String::new());
        }
        if comment_pagination.is_some_and(|meta| meta.truncated) {
            lines.push("[…additional comments truncated by pagination cap…]".to_owned());
        }
    }

    let details = json!({
        "op": "issue_get",
        "repo": call.repo.slug(),
        "issue": issue,
        "comments": comments,
        "comments_pagination": comment_pagination,
    });
    Ok((lines.join("\n").trim_end().to_owned(), details))
}

pub(crate) async fn execute_issue_create(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let title = input
        .title
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "non-empty `title` is required for `issue_create`".to_owned(),
            )
        })?;

    let mut payload = Map::new();
    payload.insert("title".to_owned(), Value::String(title.to_owned()));
    if let Some(body) = &input.body {
        payload.insert(
            "body".to_owned(),
            Value::String(normalize_block(Some(body))),
        );
    }
    if let Some(labels) = &input.labels {
        let cleaned: Vec<Value> = labels
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(|val| Value::String(val.to_owned()))
            .collect();
        if !cleaned.is_empty() {
            payload.insert("labels".to_owned(), Value::Array(cleaned));
        }
    }
    if let Some(assignees) = &input.assignees {
        let cleaned: Vec<Value> = assignees
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(|val| Value::String(val.to_owned()))
            .collect();
        if !cleaned.is_empty() {
            payload.insert("assignees".to_owned(), Value::Array(cleaned));
        }
    }

    let api_path = call.repo_api_path("/issues");
    let created = call
        .post_json::<GhIssueApi>(&api_path, &Value::Object(payload))
        .await?;

    let mut lines = vec![
        format!(
            "# Created GitHub Issue #{}: {}",
            created
                .number
                .map_or_else(|| "?".to_owned(), |val| val.to_string()),
            created.title.as_deref().unwrap_or(title)
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    push_kv(&mut lines, "State", created.state.as_deref());
    push_kv(&mut lines, "URL", created.html_url.as_deref());

    let details = json!({
        "op": "issue_create",
        "repo": call.repo.slug(),
        "issue": created,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_issue_comment(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let number = input.issue_number.ok_or_else(|| {
        ForgeError::InvalidArgument("`issue_number` is required for `issue_comment`".to_owned())
    })?;
    let body = normalize_block(input.body.as_deref());
    if body.trim().is_empty() {
        return Err(ForgeError::InvalidArgument(
            "non-empty `body` is required for `issue_comment`".to_owned(),
        ));
    }

    let api_path = call.repo_api_path(&format!("/issues/{number}/comments"));
    let created = call
        .post_json::<GhCommentApi>(&api_path, &json!({ "body": body }))
        .await?;

    let mut lines = vec![
        format!("# Commented on GitHub Issue #{number}"),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    if let Some(comment_id) = created.id {
        lines.push(format!("Comment ID: {comment_id}"));
    }
    push_kv(&mut lines, "URL", created.html_url.as_deref());

    let details = json!({
        "op": "issue_comment",
        "repo": call.repo.slug(),
        "issue_number": number,
        "comment": created,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_issue_close(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let number = input.issue_number.ok_or_else(|| {
        ForgeError::InvalidArgument("`issue_number` is required for `issue_close`".to_owned())
    })?;

    let mut payload = Map::new();
    payload.insert("state".to_owned(), Value::String("closed".to_owned()));
    if let Some(reason) = input
        .state_reason
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        if !matches!(reason, "completed" | "not_planned") {
            return Err(ForgeError::invalid_argument(format!(
                "invalid GitHub `state_reason` `{reason}`; expected `completed` or `not_planned`"
            )));
        }
        payload.insert("state_reason".to_owned(), Value::String(reason.to_owned()));
    }

    let mut posted_comment: Option<GhCommentApi> = None;
    let closing_body = normalize_block(input.body.as_deref());
    if !closing_body.trim().is_empty() {
        let comment_path = call.repo_api_path(&format!("/issues/{number}/comments"));
        let comment = call
            .post_json::<GhCommentApi>(&comment_path, &json!({ "body": closing_body }))
            .await?;
        posted_comment = Some(comment);
    }

    let api_path = call.repo_api_path(&format!("/issues/{number}"));
    let closed = call
        .patch_json::<GhIssueApi>(&api_path, &Value::Object(payload))
        .await?;

    let mut lines = vec![
        format!(
            "# Closed GitHub Issue #{}: {}",
            closed.number.unwrap_or(number.as_u64()),
            closed.title.as_deref().unwrap_or("Untitled")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    push_kv(&mut lines, "State", closed.state.as_deref());
    push_kv(&mut lines, "State reason", closed.state_reason.as_deref());
    push_kv(&mut lines, "URL", closed.html_url.as_deref());

    let details = json!({
        "op": "issue_close",
        "repo": call.repo.slug(),
        "issue": closed,
        "closing_comment": posted_comment,
    });
    Ok((lines.join("\n"), details))
}

fn format_labels(labels: &[GhLabelApi]) -> Option<String> {
    let names: Vec<&str> = labels
        .iter()
        .filter_map(|label| label.name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        None
    } else {
        Some(names.join(", "))
    }
}
