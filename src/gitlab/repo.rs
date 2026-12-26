//! GitLab project, repository file/tree, and commit metadata operations (`repo_get`, `file_get`,
//! `commit_list`, `commit_get`).

use serde_json::{Value, json};

use super::{
    GitLabInput,
    api::{GitLabCallContext, GlCommitApi, GlDiffFileApi, GlFileApi, GlProjectApi, GlTreeEntryApi},
    merge_requests::synthesize_gitlab_diff,
};
use crate::{
    error::ForgeError,
    format::{
        DecodedFile, decode_base64_file, format_short_sha, normalize_text,
        parse_file_path_and_range, push_kv, slice_file_lines, truncate_output_with_limits,
    },
    types::{TruncationLimits, encode_path_segment, validate_git_ref},
};

pub(crate) async fn execute_repo_get(
    call: &GitLabCallContext<'_>,
) -> Result<(String, Value), ForgeError> {
    let api_path = call.project_api_path("");
    let (project, _) = call.get_json::<GlProjectApi>(&api_path, &[]).await?;

    let mut lines = vec![
        format!(
            "# {}",
            project
                .path_with_namespace
                .as_deref()
                .unwrap_or(call.project.project_path())
        ),
        String::new(),
    ];
    let desc = normalize_text(project.description.as_deref());
    lines.push(if desc.is_empty() {
        "No description provided.".to_owned()
    } else {
        desc
    });
    lines.push(String::new());
    push_kv(&mut lines, "URL", project.web_url.as_deref());
    push_kv(&mut lines, "Visibility", project.visibility.as_deref());
    push_kv(
        &mut lines,
        "Default branch",
        project.default_branch.as_deref(),
    );
    if let Some(stars) = project.star_count {
        lines.push(format!("Stars: {stars}"));
    }
    if let Some(forks) = project.forks_count {
        lines.push(format!("Forks: {forks}"));
    }
    if let Some(open_issues) = project.open_issues_count {
        lines.push(format!("Open issues: {open_issues}"));
    }
    if let Some(archived) = project.archived {
        lines.push(format!("Archived: {archived}"));
    }
    let topics = if project.topics.is_empty() {
        &project.tag_list
    } else {
        &project.topics
    };
    if !topics.is_empty() {
        lines.push(format!("Topics: {}", topics.join(", ")));
    }
    push_kv(
        &mut lines,
        "Last activity",
        project.last_activity_at.as_deref(),
    );

    let details = json!({
        "op": "repo_get",
        "project": call.project.project_path(),
        "repository": project,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_file_get(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
    truncation: TruncationLimits,
) -> Result<(String, Value), ForgeError> {
    let raw_path = input.path.as_deref().unwrap_or("");
    let (file_path, line_range) = parse_file_path_and_range(raw_path)?;
    let git_ref = input
        .git_ref
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty());

    if file_path.is_empty() {
        if line_range.is_some() {
            return Err(ForgeError::InvalidArgument(
                "line range is not supported for root directory listing".to_owned(),
            ));
        }
        return list_tree_directory(call, None, git_ref, input, truncation).await;
    }

    let revision = git_ref.unwrap_or("HEAD");
    let encoded_file = encode_path_segment(&file_path);
    let api_path = call.project_api_path(&format!("/repository/files/{encoded_file}"));

    let file = match call
        .get_json::<GlFileApi>(&api_path, &[("ref", revision.to_owned())])
        .await
    {
        Ok((entry, _)) => entry,
        Err(ForgeError::ApiStatus { status: 404, .. }) if line_range.is_none() => {
            // Fall back to repository tree listing when the path is a directory, propagating
            // any non-404 transport, cancellation, policy, or upstream error fail-closed (`CS-34`).
            match list_tree_directory(call, Some(&file_path), git_ref, input, truncation).await {
                Ok(tree_out) => return Ok(tree_out),
                Err(ForgeError::NotFound(_) | ForgeError::ApiStatus { status: 404, .. }) => {
                    return Err(ForgeError::not_found(format!(
                        "GitLab file or directory `{file_path}` at ref `{revision}` was not found"
                    )));
                }
                Err(other) => return Err(other),
            }
        }
        Err(other) => return Err(other),
    };

    let effective_ref = git_ref.or(file.git_ref.as_deref());
    let mut lines = vec![
        format!(
            "# File `{}` in {}",
            file.file_path.as_deref().unwrap_or(&file_path),
            call.project.project_path()
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Ref", effective_ref);
    push_kv(&mut lines, "Blob ID", file.blob_id.as_deref());
    if let Some(size) = file.size {
        lines.push(format!("Size: {size} bytes"));
    }
    lines.push(String::new());

    let mut is_binary = false;
    if file.encoding.as_deref() == Some("base64") {
        if let Some(encoded) = file.content.as_deref() {
            match decode_base64_file(encoded, truncation.max_response_bytes())? {
                DecodedFile::Text(text) => {
                    let rendered = match line_range {
                        Some(range) => slice_file_lines(&text, range),
                        None => text,
                    };
                    lines.push(rendered);
                }
                DecodedFile::Binary { byte_size } => {
                    is_binary = true;
                    lines.push(format!(
                        "[Binary file ({byte_size} bytes); raw bytes omitted.]"
                    ));
                }
            }
        } else {
            lines.push("[GitLab returned empty file content.]".to_owned());
        }
    } else if let Some(content) = file.content.as_deref() {
        let rendered = match line_range {
            Some(range) => slice_file_lines(content, range),
            None => content.to_owned(),
        };
        lines.push(rendered);
    } else {
        lines.push("[GitLab did not return inline file content.]".to_owned());
    }

    let details = json!({
        "op": "file_get",
        "kind": "file",
        "project": call.project.project_path(),
        "path": file.file_path.as_deref().unwrap_or(&file_path),
        "ref": effective_ref,
        "size": file.size,
        "blob_id": file.blob_id,
        "is_binary": is_binary,
    });
    Ok((lines.join("\n"), details))
}

async fn list_tree_directory(
    call: &GitLabCallContext<'_>,
    dir_path: Option<&str>,
    git_ref: Option<&str>,
    input: &GitLabInput,
    truncation: TruncationLimits,
) -> Result<(String, Value), ForgeError> {
    let mut query = Vec::new();
    if let Some(path) = dir_path {
        query.push(("path", path.to_owned()));
    }
    if let Some(ref_name) = git_ref {
        query.push(("ref", ref_name.to_owned()));
    }
    let tree_path = call.project_api_path("/repository/tree");
    let effective_limit = input.limit.map_or(truncation.max_dir_entries(), |req| {
        req.min(truncation.max_dir_entries())
    });
    let (entries, pagination) = call
        .get_paginated_list::<GlTreeEntryApi>(
            &tree_path,
            &query,
            Some(effective_limit),
            input.max_pages,
        )
        .await?;

    if dir_path.is_some() && entries.is_empty() {
        return Err(ForgeError::not_found(format!(
            "directory `{}` not found",
            dir_path.unwrap_or("/")
        )));
    }

    let dir_label = dir_path.map_or_else(|| "/".to_owned(), |path| format!("{path}/"));
    let mut lines = vec![
        format!("# Directory {dir_label} in {}", call.project.project_path()),
        String::new(),
    ];
    push_kv(&mut lines, "Ref", git_ref);
    lines.push(format!("Entries: {}", entries.len()));
    lines.push(String::new());
    if entries.is_empty() {
        lines.push("_Empty directory._".to_owned());
    } else {
        for entry in &entries {
            let kind = match entry.entry_type.as_deref() {
                Some("tree") => "dir",
                Some("commit") => "submodule",
                _ => "file",
            };
            let name = entry
                .name
                .as_deref()
                .or(entry.path.as_deref())
                .unwrap_or("(unknown)");
            let suffix = if kind == "dir" { "/" } else { "" };
            lines.push(format!("- [{kind}] {name}{suffix}"));
        }
        if pagination.truncated {
            lines.push(String::new());
            lines.push("[…additional directory entries truncated…]".to_owned());
        }
    }

    let details = json!({
        "op": "file_get",
        "kind": "directory",
        "project": call.project.project_path(),
        "path": dir_path.unwrap_or(""),
        "ref": git_ref,
        "pagination": pagination,
        "entries": entries,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_commit_list(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let mut query = Vec::new();
    if let Some(ref_name) = input
        .git_ref
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("ref_name", ref_name.to_owned()));
    }
    if let Some(path) = input
        .path
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("path", path.to_owned()));
    }
    if let Some(since) = input
        .since
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("since", since.to_owned()));
    }
    if let Some(until) = input
        .until
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("until", until.to_owned()));
    }

    let api_path = call.project_api_path("/repository/commits");
    let (commits, pagination) = call
        .get_paginated_list::<GlCommitApi>(&api_path, &query, input.limit, input.max_pages)
        .await?;

    let mut lines = vec![
        format!("# GitLab Commits in {}", call.project.project_path()),
        String::new(),
        format!("Returned: {}", commits.len()),
    ];
    if pagination.truncated {
        lines.push(format!(
            "Pagination: truncated after {} page(s) (more commits available)",
            pagination.pages_fetched
        ));
    }
    if commits.is_empty() {
        lines.push(String::new());
        lines.push("No commits found.".to_owned());
    } else {
        lines.push(String::new());
        for commit in &commits {
            let sha = commit
                .short_id
                .as_deref()
                .or_else(|| commit.id.as_deref().map(format_short_sha))
                .unwrap_or("?");
            let title = commit.title.as_deref().unwrap_or("(no commit message)");
            lines.push(format!("- `{sha}` {title}"));
            push_kv(&mut lines, "  Author", commit.author_name.as_deref());
            push_kv(
                &mut lines,
                "  Date",
                commit
                    .authored_date
                    .as_deref()
                    .or(commit.committed_date.as_deref()),
            );
            push_kv(&mut lines, "  URL", commit.web_url.as_deref());
        }
    }

    let details = json!({
        "op": "commit_list",
        "project": call.project.project_path(),
        "pagination": pagination,
        "commits": commits,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_commit_get(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
    truncation: TruncationLimits,
) -> Result<(String, Value), ForgeError> {
    let raw_ref = input
        .git_ref
        .as_deref()
        .or(input.sha.as_deref())
        .ok_or_else(|| {
            ForgeError::InvalidArgument("`ref` or `sha` is required for `commit_get`".to_owned())
        })?;
    let git_ref = validate_git_ref(raw_ref)?;
    let encoded_ref = encode_path_segment(git_ref);
    let api_path = call.project_api_path(&format!("/repository/commits/{encoded_ref}"));
    let (commit, _) = call
        .get_json::<GlCommitApi>(&api_path, &[("stats", "true".to_owned())])
        .await?;

    let diff_files = if input.include_diff == Some(true) {
        let diff_path = call.project_api_path(&format!("/repository/commits/{encoded_ref}/diff"));
        let (items, _) = call
            .get_paginated_list::<GlDiffFileApi>(&diff_path, &[], input.limit, Some(2))
            .await?;
        Some(items)
    } else {
        None
    };

    let sha = commit.id.as_deref().unwrap_or(git_ref);
    let mut lines = vec![
        format!(
            "# Commit `{}` in {}",
            format_short_sha(sha),
            call.project.project_path()
        ),
        String::new(),
    ];
    push_kv(&mut lines, "SHA", Some(sha));
    push_kv(&mut lines, "Author", commit.author_name.as_deref());
    push_kv(
        &mut lines,
        "Date",
        commit
            .authored_date
            .as_deref()
            .or(commit.committed_date.as_deref()),
    );
    if let Some(stats) = &commit.stats {
        lines.push(format!(
            "Stats: +{} -{} ({} total)",
            stats.additions.unwrap_or(0),
            stats.deletions.unwrap_or(0),
            stats.total.unwrap_or(0)
        ));
    }
    push_kv(&mut lines, "URL", commit.web_url.as_deref());
    lines.push(String::new());
    lines.push("## Message".to_owned());
    lines.push(String::new());
    let msg = normalize_text(commit.message.as_deref().or(commit.title.as_deref()));
    lines.push(if msg.is_empty() {
        "(no message)".to_owned()
    } else {
        msg
    });

    if let Some(diffs) = &diff_files {
        let raw_diff = synthesize_gitlab_diff(diffs);
        let (bounded, _) = truncate_output_with_limits(
            &raw_diff,
            truncation.max_diff_bytes(),
            truncation.max_output_lines(),
        );
        if !bounded.trim().is_empty() {
            lines.push(String::new());
            lines.push("## Diff".to_owned());
            lines.push(String::new());
            lines.push("```diff".to_owned());
            lines.push(bounded);
            lines.push("```".to_owned());
        }
    }

    let details = json!({
        "op": "commit_get",
        "project": call.project.project_path(),
        "commit": commit,
        "diffs": diff_files,
    });
    Ok((lines.join("\n"), details))
}
