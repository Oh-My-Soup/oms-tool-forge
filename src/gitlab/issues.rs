//! GitLab issue operations (`issue_list`, `issue_get`, `issue_create`, `issue_comment`,
//! `issue_close`).

use serde_json::{Map, Value, json};

use super::{
    GitLabInput,
    api::{GitLabCallContext, GlIssueApi, GlNoteApi, GlUserApi},
};
use crate::{
    error::ForgeError,
    format::{normalize_block, normalize_text, push_kv},
};

pub(crate) async fn execute_issue_list(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let state = input
        .state
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .unwrap_or("opened");
    if !matches!(state, "opened" | "closed" | "all") {
        return Err(ForgeError::invalid_argument(format!(
            "invalid GitLab issue state `{state}`; expected `opened`, `closed`, or `all`"
        )));
    }
    let mut query = vec![("state", state.to_owned())];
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
        .assignee_username
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("assignee_username", assignee.to_owned()));
    }
    if let Some(author) = input
        .author_username
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("author_username", author.to_owned()));
    }
    if let Some(search) = input
        .search
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("search", search.to_owned()));
    }
    if let Some(order_by) = input
        .order_by
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("order_by", order_by.to_owned()));
    }
    if let Some(sort) = input
        .sort
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("sort", sort.to_owned()));
    }

    let api_path = call.project_api_path("/issues");
    let (issues, pagination) = call
        .get_paginated_list::<GlIssueApi>(&api_path, &query, input.limit, input.max_pages)
        .await?;

    let mut lines = vec![
        format!("# GitLab Issues in {}", call.project.project_path()),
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
            let iid = issue
                .iid
                .map_or_else(|| "?".to_owned(), |val| val.to_string());
            let title = issue.title.as_deref().unwrap_or("Untitled");
            let status = issue.state.as_deref().unwrap_or("unknown");
            lines.push(format!("- #{iid} [{status}] {title}"));
            let author = issue.author.as_ref().and_then(GlUserApi::display_name);
            push_kv(&mut lines, "  Author", author.as_deref());
            if !issue.labels.is_empty() {
                lines.push(format!("  Labels: {}", issue.labels.join(", ")));
            }
            push_kv(&mut lines, "  Updated", issue.updated_at.as_deref());
            push_kv(&mut lines, "  URL", issue.web_url.as_deref());
        }
    }

    let details = json!({
        "op": "issue_list",
        "project": call.project.project_path(),
        "state": state,
        "pagination": pagination,
        "issues": issues,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_issue_get(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let iid = input.issue_iid.ok_or_else(|| {
        ForgeError::InvalidArgument("`issue_iid` is required for `issue_get`".to_owned())
    })?;
    let api_path = call.project_api_path(&format!("/issues/{iid}"));
    let (issue, _) = call.get_json::<GlIssueApi>(&api_path, &[]).await?;

    let include_comments = input.include_comments.unwrap_or(true);
    let (notes, notes_pagination) = if include_comments {
        let notes_path = call.project_api_path(&format!("/issues/{iid}/notes"));
        let (items, meta) = call
            .get_paginated_list::<GlNoteApi>(
                &notes_path,
                &[("sort", "asc".to_owned())],
                input.limit,
                input.max_pages,
            )
            .await?;
        (items, Some(meta))
    } else {
        (Vec::new(), None)
    };

    let mut lines = vec![
        format!(
            "# GitLab Issue #{}: {}",
            issue.iid.unwrap_or(iid.as_u64()),
            issue.title.as_deref().unwrap_or("Untitled")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    push_kv(&mut lines, "State", issue.state.as_deref());
    push_kv(&mut lines, "Type", issue.issue_type.as_deref());
    if issue.confidential == Some(true) {
        lines.push("Confidential: true".to_owned());
    }
    let author = issue.author.as_ref().and_then(GlUserApi::display_name);
    push_kv(&mut lines, "Author", author.as_deref());
    if !issue.labels.is_empty() {
        lines.push(format!("Labels: {}", issue.labels.join(", ")));
    }
    push_kv(&mut lines, "Created", issue.created_at.as_deref());
    push_kv(&mut lines, "Updated", issue.updated_at.as_deref());
    push_kv(&mut lines, "URL", issue.web_url.as_deref());

    lines.push(String::new());
    lines.push("## Description".to_owned());
    lines.push(String::new());
    let desc = normalize_text(issue.description.as_deref());
    lines.push(if desc.is_empty() {
        "No description provided.".to_owned()
    } else {
        desc
    });

    let visible_notes: Vec<&GlNoteApi> = notes
        .iter()
        .filter(|note| note.system != Some(true))
        .collect();
    if include_comments && !visible_notes.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Comments ({})", visible_notes.len()));
        lines.push(String::new());
        for note in &visible_notes {
            let who = note
                .author
                .as_ref()
                .and_then(GlUserApi::display_name)
                .unwrap_or_else(|| "unknown".to_owned());
            let when = note
                .created_at
                .as_deref()
                .map_or_else(String::new, |ts| format!(" · {ts}"));
            let internal_tag = if note.internal == Some(true) {
                " [internal]"
            } else {
                ""
            };
            lines.push(format!("### {who}{when}{internal_tag}"));
            lines.push(String::new());
            let body = normalize_text(note.body.as_deref());
            lines.push(if body.is_empty() {
                "No comment body.".to_owned()
            } else {
                body
            });
            lines.push(String::new());
        }
        if notes_pagination.is_some_and(|meta| meta.truncated) {
            lines.push("[…additional comments truncated by pagination cap…]".to_owned());
        }
    }

    let details = json!({
        "op": "issue_get",
        "project": call.project.project_path(),
        "issue": issue,
        "notes": notes,
        "notes_pagination": notes_pagination,
    });
    Ok((lines.join("\n").trim_end().to_owned(), details))
}

pub(crate) async fn execute_issue_create(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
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
            "description".to_owned(),
            Value::String(normalize_block(Some(body))),
        );
    }
    if let Some(labels) = &input.labels {
        let cleaned: Vec<&str> = labels
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .collect();
        if !cleaned.is_empty() {
            payload.insert("labels".to_owned(), Value::String(cleaned.join(",")));
        }
    }
    if let Some(confidential) = input.confidential {
        payload.insert("confidential".to_owned(), Value::Bool(confidential));
    }

    let api_path = call.project_api_path("/issues");
    let created = call
        .post_json::<GlIssueApi>(&api_path, Some(&Value::Object(payload)))
        .await?;

    let mut lines = vec![
        format!(
            "# Created GitLab Issue #{}: {}",
            created
                .iid
                .map_or_else(|| "?".to_owned(), |val| val.to_string()),
            created.title.as_deref().unwrap_or(title)
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    push_kv(&mut lines, "State", created.state.as_deref());
    push_kv(&mut lines, "URL", created.web_url.as_deref());

    let details = json!({
        "op": "issue_create",
        "project": call.project.project_path(),
        "issue": created,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_issue_comment(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let iid = input.issue_iid.ok_or_else(|| {
        ForgeError::InvalidArgument("`issue_iid` is required for `issue_comment`".to_owned())
    })?;
    let body = normalize_block(input.body.as_deref());
    if body.trim().is_empty() {
        return Err(ForgeError::InvalidArgument(
            "non-empty `body` is required for `issue_comment`".to_owned(),
        ));
    }

    let mut payload = Map::new();
    payload.insert("body".to_owned(), Value::String(body));
    if input.internal == Some(true) {
        payload.insert("internal".to_owned(), Value::Bool(true));
    }

    let api_path = call.project_api_path(&format!("/issues/{iid}/notes"));
    let created = call
        .post_json::<GlNoteApi>(&api_path, Some(&Value::Object(payload)))
        .await?;

    let mut lines = vec![format!("# Commented on GitLab Issue #{iid}"), String::new()];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    if let Some(id) = created.id {
        lines.push(format!("Note ID: {id}"));
    }

    let details = json!({
        "op": "issue_comment",
        "project": call.project.project_path(),
        "issue_iid": iid,
        "note": created,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_issue_close(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let iid = input.issue_iid.ok_or_else(|| {
        ForgeError::InvalidArgument("`issue_iid` is required for `issue_close`".to_owned())
    })?;

    let mut closing_note: Option<GlNoteApi> = None;
    let body = normalize_block(input.body.as_deref());
    if !body.trim().is_empty() {
        let note_path = call.project_api_path(&format!("/issues/{iid}/notes"));
        let note = call
            .post_json::<GlNoteApi>(&note_path, Some(&json!({ "body": body })))
            .await?;
        closing_note = Some(note);
    }

    let api_path = call.project_api_path(&format!("/issues/{iid}"));
    let closed = call
        .put_json::<GlIssueApi>(&api_path, &json!({ "state_event": "close" }))
        .await?;

    let mut lines = vec![
        format!(
            "# Closed GitLab Issue #{}: {}",
            closed.iid.unwrap_or(iid.as_u64()),
            closed.title.as_deref().unwrap_or("Untitled")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    push_kv(&mut lines, "State", closed.state.as_deref());
    push_kv(&mut lines, "URL", closed.web_url.as_deref());

    let details = json!({
        "op": "issue_close",
        "project": call.project.project_path(),
        "issue": closed,
        "closing_note": closing_note,
    });
    Ok((lines.join("\n"), details))
}
