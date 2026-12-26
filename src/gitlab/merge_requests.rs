//! GitLab merge request operations (`mr_list`, `mr_get`, `mr_diff`, `mr_create`, `mr_comment`,
//! `mr_review`).

use serde_json::{Map, Value, json};

use super::{
    GitLabInput,
    api::{
        GitLabCallContext, GlApprovalsApi, GlDiffFileApi, GlDiscussionApi, GlMrApi, GlNoteApi,
        GlUserApi,
    },
};
use crate::{
    error::ForgeError,
    format::{
        normalize_block, normalize_text, parse_and_filter_unified_diff, push_kv,
        truncate_output_with_limits,
    },
    types::{TruncationLimits, encode_path_segment, validate_gitlab_discussion_id},
};

pub(crate) async fn execute_mr_list(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let state = input
        .state
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .unwrap_or("opened");
    if !matches!(state, "opened" | "closed" | "locked" | "merged" | "all") {
        return Err(ForgeError::invalid_argument(format!(
            "invalid GitLab MR state `{state}`; expected `opened`, `closed`, `locked`, `merged`, or `all`"
        )));
    }
    let mut query = vec![("state", state.to_owned())];
    if let Some(source) = input
        .source_branch
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("source_branch", source.to_owned()));
    }
    if let Some(target) = input
        .target_branch
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("target_branch", target.to_owned()));
    }
    if let Some(author) = input
        .author_username
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("author_username", author.to_owned()));
    }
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
    if let Some(draft) = input.draft {
        query.push(("wip", if draft { "yes" } else { "no" }.to_owned()));
    }

    let api_path = call.project_api_path("/merge_requests");
    let (mrs, pagination) = call
        .get_paginated_list::<GlMrApi>(&api_path, &query, input.limit, input.max_pages)
        .await?;

    let mut lines = vec![
        format!("# GitLab Merge Requests in {}", call.project.project_path()),
        String::new(),
        format!("State: {state}"),
        format!("Returned: {}", mrs.len()),
    ];
    if pagination.truncated {
        lines.push(format!(
            "Pagination: truncated after {} page(s) (more results available)",
            pagination.pages_fetched
        ));
    }
    if mrs.is_empty() {
        lines.push(String::new());
        lines.push("No merge requests found.".to_owned());
    } else {
        lines.push(String::new());
        for merge_req in &mrs {
            let iid = merge_req
                .iid
                .map_or_else(|| "?".to_owned(), |val| val.to_string());
            let title = merge_req.title.as_deref().unwrap_or("Untitled");
            let status = merge_req.state.as_deref().unwrap_or("unknown");
            let draft_tag =
                if merge_req.draft == Some(true) || merge_req.work_in_progress == Some(true) {
                    " [draft]"
                } else {
                    ""
                };
            lines.push(format!("- !{iid} [{status}{draft_tag}] {title}"));
            let src = merge_req.source_branch.as_deref().unwrap_or("?");
            let tgt = merge_req.target_branch.as_deref().unwrap_or("?");
            lines.push(format!("  Branches: {src} -> {tgt}"));
            let author = merge_req.author.as_ref().and_then(GlUserApi::display_name);
            push_kv(&mut lines, "  Author", author.as_deref());
            push_kv(&mut lines, "  URL", merge_req.web_url.as_deref());
        }
    }

    let details = json!({
        "op": "mr_list",
        "project": call.project.project_path(),
        "state": state,
        "pagination": pagination,
        "merge_requests": mrs,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_mr_get(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let iid = input.mr_iid.ok_or_else(|| {
        ForgeError::InvalidArgument("`mr_iid` is required for `mr_get`".to_owned())
    })?;
    let api_path = call.project_api_path(&format!("/merge_requests/{iid}"));
    let (merge_req, _) = call.get_json::<GlMrApi>(&api_path, &[]).await?;

    let approvals_path = call.project_api_path(&format!("/merge_requests/{iid}/approvals"));
    let approvals = match call.get_json::<GlApprovalsApi>(&approvals_path, &[]).await {
        Ok((resp, _)) => Some(resp),
        Err(ForgeError::ApiStatus {
            status: 403 | 404, ..
        }) => None,
        Err(other) => return Err(other),
    };

    let include_comments = input.include_comments.unwrap_or(true);
    let (discussions, discussions_pagination) = if include_comments {
        let disc_path = call.project_api_path(&format!("/merge_requests/{iid}/discussions"));
        let (items, meta) = call
            .get_paginated_list::<GlDiscussionApi>(&disc_path, &[], input.limit, input.max_pages)
            .await?;
        (items, Some(meta))
    } else {
        (Vec::new(), None)
    };

    let is_draft = merge_req.draft == Some(true) || merge_req.work_in_progress == Some(true);
    let mut lines = vec![
        format!(
            "# GitLab Merge Request !{}: {}",
            merge_req.iid.unwrap_or(iid.as_u64()),
            merge_req.title.as_deref().unwrap_or("Untitled")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    let state_label = format!(
        "{}{}",
        merge_req.state.as_deref().unwrap_or("unknown"),
        if is_draft { " [draft]" } else { "" }
    );
    push_kv(&mut lines, "State", Some(&state_label));
    lines.push(format!(
        "Branches: {} -> {}",
        merge_req.source_branch.as_deref().unwrap_or("?"),
        merge_req.target_branch.as_deref().unwrap_or("?")
    ));
    let author = merge_req.author.as_ref().and_then(GlUserApi::display_name);
    push_kv(&mut lines, "Author", author.as_deref());
    push_kv(
        &mut lines,
        "Merge status",
        merge_req
            .detailed_merge_status
            .as_deref()
            .or(merge_req.merge_status.as_deref()),
    );
    if let Some(conflicts) = merge_req.has_conflicts {
        lines.push(format!("Has conflicts: {conflicts}"));
    }
    if let Some(app) = &approvals {
        let approvers: Vec<String> = app
            .approved_by
            .iter()
            .filter_map(|entry| entry.user.as_ref().and_then(GlUserApi::display_name))
            .collect();
        let req_part = app
            .approvals_required
            .map_or_else(String::new, |req| format!(" / {req} required"));
        let who_part = if approvers.is_empty() {
            String::new()
        } else {
            format!(" ({})", approvers.join(", "))
        };
        lines.push(format!(
            "Approvals: {}{req_part}{who_part}",
            approvers.len()
        ));
    }
    if let Some(pipeline) = &merge_req.head_pipeline {
        if let Some(pid) = pipeline.id {
            lines.push(format!(
                "Head pipeline: #{pid} [{}]",
                pipeline.status.as_deref().unwrap_or("unknown")
            ));
        }
    }
    push_kv(&mut lines, "URL", merge_req.web_url.as_deref());

    lines.push(String::new());
    lines.push("## Description".to_owned());
    lines.push(String::new());
    let desc = normalize_text(merge_req.description.as_deref());
    lines.push(if desc.is_empty() {
        "No description provided.".to_owned()
    } else {
        desc
    });

    if include_comments && !discussions.is_empty() {
        let visible_discussions: Vec<&GlDiscussionApi> = discussions
            .iter()
            .filter(|disc| disc.notes.iter().any(|note| note.system != Some(true)))
            .collect();
        if !visible_discussions.is_empty() {
            lines.push(String::new());
            lines.push(format!("## Discussions ({})", visible_discussions.len()));
            lines.push(String::new());
            for disc in &visible_discussions {
                let disc_id = disc.id.as_deref().unwrap_or("unknown");
                lines.push(format!("### Discussion `{disc_id}`"));
                for note in disc.notes.iter().filter(|note| note.system != Some(true)) {
                    let who = note
                        .author
                        .as_ref()
                        .and_then(GlUserApi::display_name)
                        .unwrap_or_else(|| "unknown".to_owned());
                    let resolved_tag = if note.resolvable == Some(true) {
                        if note.resolved == Some(true) {
                            " [resolved]"
                        } else {
                            " [unresolved]"
                        }
                    } else {
                        ""
                    };
                    lines.push(format!(
                        "- {who}{resolved_tag}: {}",
                        normalize_text(note.body.as_deref())
                    ));
                }
                lines.push(String::new());
            }
            if discussions_pagination.is_some_and(|meta| meta.truncated) {
                lines.push("[…additional discussions truncated by pagination cap…]".to_owned());
            }
        }
    }

    let details = json!({
        "op": "mr_get",
        "project": call.project.project_path(),
        "merge_request": merge_req,
        "approvals": approvals,
        "discussions": discussions,
        "discussions_pagination": discussions_pagination,
    });
    Ok((lines.join("\n").trim_end().to_owned(), details))
}

pub(crate) async fn execute_mr_diff(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
    truncation: TruncationLimits,
) -> Result<(String, Value), ForgeError> {
    let iid = input.mr_iid.ok_or_else(|| {
        ForgeError::InvalidArgument("`mr_iid` is required for `mr_diff`".to_owned())
    })?;
    let api_path = call.project_api_path(&format!("/merge_requests/{iid}/diffs"));
    let (diff_files, pagination) = call
        .get_paginated_list::<GlDiffFileApi>(&api_path, &[], input.limit, input.max_pages)
        .await?;

    let raw_diff = synthesize_gitlab_diff(&diff_files);
    let (files, filtered_diff) = parse_and_filter_unified_diff(&raw_diff, input.path.as_deref());
    let max_bytes = input.max_bytes.map_or(truncation.max_diff_bytes(), |req| {
        req.clamp(256, truncation.max_diff_bytes())
    });
    let (bounded_diff, diff_truncation) =
        truncate_output_with_limits(&filtered_diff, max_bytes, truncation.max_output_lines());

    let mut lines = vec![
        format!(
            "# GitLab Merge Request !{iid} Diff in {}",
            call.project.project_path()
        ),
        String::new(),
        format!("Files matched: {}", files.len()),
    ];
    if pagination.truncated {
        lines.push(format!(
            "Pagination: truncated after {} page(s) (additional diff files exist)",
            pagination.pages_fetched
        ));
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
        "op": "mr_diff",
        "project": call.project.project_path(),
        "mr_iid": iid,
        "pagination": pagination,
        "files": files,
        "diff_truncation": diff_truncation,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) fn synthesize_gitlab_diff(files: &[GlDiffFileApi]) -> String {
    let mut sections = Vec::new();
    for file in files {
        let new_path = file
            .new_path
            .as_deref()
            .or(file.old_path.as_deref())
            .unwrap_or("(unknown)");
        let old_path = file.old_path.as_deref().unwrap_or(new_path);
        let mut lines = vec![format!("diff --git a/{old_path} b/{new_path}")];
        if file.new_file == Some(true) {
            lines.push("new file mode 100644".to_owned());
        } else if file.deleted_file == Some(true) {
            lines.push("deleted file mode 100644".to_owned());
        } else if file.renamed_file == Some(true) {
            lines.push(format!("rename from {old_path}"));
            lines.push(format!("rename to {new_path}"));
        }
        if let Some(patch) = file.diff.as_deref().filter(|val| !val.is_empty()) {
            lines.push(if file.new_file == Some(true) {
                "--- /dev/null".to_owned()
            } else {
                format!("--- a/{old_path}")
            });
            lines.push(if file.deleted_file == Some(true) {
                "+++ /dev/null".to_owned()
            } else {
                format!("+++ b/{new_path}")
            });
            lines.push(patch.trim_end_matches('\n').to_owned());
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

pub(crate) async fn execute_mr_create(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let raw_title = input
        .title
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument("non-empty `title` is required for `mr_create`".to_owned())
        })?;
    let source_branch = input
        .source_branch
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "non-empty `source_branch` is required for `mr_create`".to_owned(),
            )
        })?;
    let target_branch = input
        .target_branch
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "non-empty `target_branch` is required for `mr_create`".to_owned(),
            )
        })?;

    let title = if input.draft == Some(true) && !raw_title.starts_with("Draft:") {
        format!("Draft: {raw_title}")
    } else {
        raw_title.to_owned()
    };

    let mut payload = Map::new();
    payload.insert("title".to_owned(), Value::String(title.clone()));
    payload.insert(
        "source_branch".to_owned(),
        Value::String(source_branch.to_owned()),
    );
    payload.insert(
        "target_branch".to_owned(),
        Value::String(target_branch.to_owned()),
    );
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
    if let Some(remove_src) = input.remove_source_branch {
        payload.insert("remove_source_branch".to_owned(), Value::Bool(remove_src));
    }
    if let Some(squash) = input.squash {
        payload.insert("squash".to_owned(), Value::Bool(squash));
    }

    let api_path = call.project_api_path("/merge_requests");
    let created = call
        .post_json::<GlMrApi>(&api_path, Some(&Value::Object(payload)))
        .await?;

    let mut lines = vec![
        format!(
            "# Created GitLab Merge Request !{}: {}",
            created
                .iid
                .map_or_else(|| "?".to_owned(), |val| val.to_string()),
            created.title.as_deref().unwrap_or(&title)
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    lines.push(format!("Branches: {source_branch} -> {target_branch}"));
    push_kv(&mut lines, "State", created.state.as_deref());
    push_kv(&mut lines, "URL", created.web_url.as_deref());

    let details = json!({
        "op": "mr_create",
        "project": call.project.project_path(),
        "merge_request": created,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_mr_comment(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let iid = input.mr_iid.ok_or_else(|| {
        ForgeError::InvalidArgument("`mr_iid` is required for `mr_comment`".to_owned())
    })?;
    let body = normalize_block(input.body.as_deref());
    if body.trim().is_empty() {
        return Err(ForgeError::InvalidArgument(
            "non-empty `body` is required for `mr_comment`".to_owned(),
        ));
    }

    if let Some(raw_disc_id) = input.discussion_id.as_deref() {
        if raw_disc_id.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(ForgeError::invalid_argument(format!(
                "invalid GitLab `discussion_id` `{raw_disc_id}`: must not contain control bytes"
            )));
        }
        if !raw_disc_id.trim().is_empty() {
            let disc_id = validate_gitlab_discussion_id(raw_disc_id)?;
            let api_path = call.project_api_path(&format!(
                "/merge_requests/{iid}/discussions/{}/notes",
                encode_path_segment(disc_id)
            ));
            let note = call
                .post_json::<GlNoteApi>(&api_path, Some(&json!({ "body": body })))
                .await?;
            let mut lines = vec![
                format!("# Replied to Discussion on GitLab MR !{iid}"),
                String::new(),
            ];
            push_kv(&mut lines, "Project", Some(call.project.project_path()));
            push_kv(&mut lines, "Discussion ID", Some(disc_id));
            if let Some(id) = note.id {
                lines.push(format!("Note ID: {id}"));
            }
            let details = json!({
                "op": "mr_comment",
                "mode": "discussion_reply",
                "project": call.project.project_path(),
                "mr_iid": iid,
                "discussion_id": disc_id,
                "note": note,
            });
            return Ok((lines.join("\n"), details));
        }
    }

    if input.resolvable == Some(true) && input.internal != Some(true) {
        let api_path = call.project_api_path(&format!("/merge_requests/{iid}/discussions"));
        let disc = call
            .post_json::<GlDiscussionApi>(&api_path, Some(&json!({ "body": body })))
            .await?;
        let mut lines = vec![
            format!("# Started Discussion on GitLab MR !{iid}"),
            String::new(),
        ];
        push_kv(&mut lines, "Project", Some(call.project.project_path()));
        push_kv(&mut lines, "Discussion ID", disc.id.as_deref());
        let details = json!({
            "op": "mr_comment",
            "mode": "discussion",
            "project": call.project.project_path(),
            "mr_iid": iid,
            "discussion": disc,
        });
        return Ok((lines.join("\n"), details));
    }

    let mut payload = Map::new();
    payload.insert("body".to_owned(), Value::String(body));
    if input.internal == Some(true) {
        payload.insert("internal".to_owned(), Value::Bool(true));
    }
    let api_path = call.project_api_path(&format!("/merge_requests/{iid}/notes"));
    let note = call
        .post_json::<GlNoteApi>(&api_path, Some(&Value::Object(payload)))
        .await?;

    let mut lines = vec![
        format!("# Commented on GitLab Merge Request !{iid}"),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    if let Some(id) = note.id {
        lines.push(format!("Note ID: {id}"));
    }

    let details = json!({
        "op": "mr_comment",
        "mode": "note",
        "project": call.project.project_path(),
        "mr_iid": iid,
        "note": note,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_mr_review(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let iid = input.mr_iid.ok_or_else(|| {
        ForgeError::InvalidArgument("`mr_iid` is required for `mr_review`".to_owned())
    })?;
    let action = input
        .review_action
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "`review_action` (`approve`, `unapprove`, `comment`, `request_changes`, `resolve`, or `unresolve`) is required for `mr_review`"
                    .to_owned(),
            )
        })?
        .to_ascii_lowercase();

    match action.as_str() {
        "approve" => {
            let api_path = call.project_api_path(&format!("/merge_requests/{iid}/approve"));
            let payload = input
                .sha
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .map(|sha_val| json!({ "sha": sha_val }));
            let approval: Value = call.post_json(&api_path, payload.as_ref()).await?;

            let mut note_posted: Option<GlNoteApi> = None;
            let body = normalize_block(input.body.as_deref());
            if !body.trim().is_empty() {
                let note_path = call.project_api_path(&format!("/merge_requests/{iid}/notes"));
                note_posted = Some(
                    call.post_json(&note_path, Some(&json!({ "body": body })))
                        .await?,
                );
            }

            let lines = [
                format!("# Approved GitLab Merge Request !{iid}"),
                String::new(),
                format!("Project: {}", call.project.project_path()),
            ];
            let details = json!({
                "op": "mr_review",
                "review_action": "approve",
                "project": call.project.project_path(),
                "mr_iid": iid,
                "approval": approval,
                "note": note_posted,
            });
            Ok((lines.join("\n"), details))
        }
        "unapprove" => {
            let api_path = call.project_api_path(&format!("/merge_requests/{iid}/unapprove"));
            let resp: Value = call.post_json(&api_path, None).await?;
            let lines = [
                format!("# Unapproved GitLab Merge Request !{iid}"),
                String::new(),
                format!("Project: {}", call.project.project_path()),
            ];
            let details = json!({
                "op": "mr_review",
                "review_action": "unapprove",
                "project": call.project.project_path(),
                "mr_iid": iid,
                "result": resp,
            });
            Ok((lines.join("\n"), details))
        }
        "resolve" | "unresolve" => {
            let raw_disc_id = input.discussion_id.as_deref().ok_or_else(|| {
                ForgeError::InvalidArgument(
                    "`discussion_id` is required when `review_action` is `resolve` or `unresolve`"
                        .to_owned(),
                )
            })?;
            let disc_id = validate_gitlab_discussion_id(raw_disc_id)?;
            let resolved = action == "resolve";
            let api_path = call.project_api_path(&format!(
                "/merge_requests/{iid}/discussions/{}",
                encode_path_segment(disc_id)
            ));
            let updated = call
                .put_json::<GlDiscussionApi>(&api_path, &json!({ "resolved": resolved }))
                .await?;
            let verb = if resolved { "Resolved" } else { "Reopened" };
            let lines = [
                format!("# {verb} Discussion on GitLab MR !{iid}"),
                String::new(),
                format!("Project: {}", call.project.project_path()),
                format!("Discussion ID: {disc_id}"),
            ];
            let details = json!({
                "op": "mr_review",
                "review_action": action,
                "project": call.project.project_path(),
                "mr_iid": iid,
                "discussion": updated,
            });
            Ok((lines.join("\n"), details))
        }
        "comment" | "request_changes" => {
            let body = normalize_block(input.body.as_deref());
            if body.trim().is_empty() {
                return Err(ForgeError::InvalidArgument(format!(
                    "non-empty `body` is required when `review_action` is `{action}`"
                )));
            }
            let effective_body = if action == "request_changes" {
                format!("[Changes Requested] {body}")
            } else {
                body
            };

            let mut payload = Map::new();
            payload.insert("body".to_owned(), Value::String(effective_body));

            if let Some(file_path) = input
                .path
                .as_deref()
                .map(str::trim)
                .filter(|val| !val.is_empty())
            {
                if input.line == Some(0) {
                    return Err(ForgeError::invalid_argument(
                        "`line` must be a positive integer (>= 1)",
                    ));
                }
                if input.old_line == Some(0) {
                    return Err(ForgeError::invalid_argument(
                        "`old_line` must be a positive integer (>= 1)",
                    ));
                }

                let mr_path = call.project_api_path(&format!("/merge_requests/{iid}"));
                let (merge_req, _) = call.get_json::<GlMrApi>(&mr_path, &[]).await?;
                let diff_refs = merge_req.diff_refs.ok_or_else(|| {
                    ForgeError::MalformedResponse(format!(
                        "GitLab MR !{iid} has no `diff_refs`; cannot post positioned diff review"
                    ))
                })?;
                let (Some(base_sha), Some(start_sha), Some(head_sha)) =
                    (diff_refs.base, diff_refs.start, diff_refs.head)
                else {
                    return Err(ForgeError::MalformedResponse(format!(
                        "GitLab MR !{iid} `diff_refs` is incomplete"
                    )));
                };

                let mut position = Map::new();
                let pos_type = if input.line.is_some() || input.old_line.is_some() {
                    "text"
                } else {
                    "file"
                };
                position.insert(
                    "position_type".to_owned(),
                    Value::String(pos_type.to_owned()),
                );
                position.insert("base_sha".to_owned(), Value::String(base_sha));
                position.insert("start_sha".to_owned(), Value::String(start_sha));
                position.insert("head_sha".to_owned(), Value::String(head_sha));
                position.insert("old_path".to_owned(), Value::String(file_path.to_owned()));
                position.insert("new_path".to_owned(), Value::String(file_path.to_owned()));
                if let Some(new_line) = input.line {
                    position.insert("new_line".to_owned(), json!(new_line));
                }
                if let Some(old_line) = input.old_line {
                    position.insert("old_line".to_owned(), json!(old_line));
                }
                payload.insert("position".to_owned(), Value::Object(position));
            }

            let api_path = call.project_api_path(&format!("/merge_requests/{iid}/discussions"));
            let disc = call
                .post_json::<GlDiscussionApi>(&api_path, Some(&Value::Object(payload)))
                .await?;

            let mut lines = vec![
                format!("# Posted GitLab MR !{iid} Review [{action}]"),
                String::new(),
            ];
            push_kv(&mut lines, "Project", Some(call.project.project_path()));
            push_kv(&mut lines, "Discussion ID", disc.id.as_deref());

            let details = json!({
                "op": "mr_review",
                "review_action": action,
                "project": call.project.project_path(),
                "mr_iid": iid,
                "discussion": disc,
            });
            Ok((lines.join("\n"), details))
        }
        other => Err(ForgeError::invalid_argument(format!(
            "invalid GitLab `review_action` `{other}`; expected `approve`, `unapprove`, `comment`, `request_changes`, `resolve`, or `unresolve`"
        ))),
    }
}
