//! GitHub repository, file/directory, and commit metadata operations (`repo_get`, `file_get`,
//! `commit_list`, `commit_get`).

use serde_json::{Value, json};

use super::{
    GitHubInput,
    api::{GhCommitApi, GhContentsEntryApi, GhRepoApi, GhUserApi, GitHubCallContext},
};
use crate::{
    error::ForgeError,
    format::{
        DecodedFile, decode_base64_file, format_short_sha, normalize_text,
        parse_file_path_and_range, push_kv, slice_file_lines,
    },
    types::{TruncationLimits, encode_path_segment, validate_git_ref},
};

pub(crate) async fn execute_repo_get(
    call: &GitHubCallContext<'_>,
) -> Result<(String, Value), ForgeError> {
    let api_path = call.repo_api_path("");
    let (repo, _) = call.get_json::<GhRepoApi>(&api_path, &[]).await?;

    let mut lines = vec![
        format!(
            "# {}",
            repo.full_name.as_deref().unwrap_or(&call.repo.slug())
        ),
        String::new(),
    ];
    let desc = normalize_text(repo.description.as_deref());
    lines.push(if desc.is_empty() {
        "No description provided.".to_owned()
    } else {
        desc
    });
    lines.push(String::new());
    push_kv(&mut lines, "URL", repo.html_url.as_deref());
    let visibility = repo.visibility.as_deref().or_else(|| {
        repo.private
            .map(|is_private| if is_private { "private" } else { "public" })
    });
    push_kv(&mut lines, "Visibility", visibility);
    push_kv(&mut lines, "Default branch", repo.default_branch.as_deref());
    push_kv(&mut lines, "Language", repo.language.as_deref());
    if let Some(stars) = repo.stargazers_count {
        lines.push(format!("Stars: {stars}"));
    }
    if let Some(forks) = repo.forks_count {
        lines.push(format!("Forks: {forks}"));
    }
    if let Some(open_issues) = repo.open_issues_count {
        lines.push(format!("Open issues: {open_issues}"));
    }
    if let Some(archived) = repo.archived {
        lines.push(format!("Archived: {archived}"));
    }
    if let Some(license) = &repo.license {
        push_kv(
            &mut lines,
            "License",
            license.spdx_id.as_deref().or(license.name.as_deref()),
        );
    }
    if !repo.topics.is_empty() {
        lines.push(format!("Topics: {}", repo.topics.join(", ")));
    }
    push_kv(&mut lines, "Homepage", repo.homepage.as_deref());
    push_kv(&mut lines, "Updated", repo.updated_at.as_deref());

    let details = json!({
        "op": "repo_get",
        "repo": call.repo.slug(),
        "repository": repo,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_file_get(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
    truncation: TruncationLimits,
) -> Result<(String, Value), ForgeError> {
    let raw_path = input.path.as_deref().unwrap_or("");
    let (file_path, line_range) = parse_file_path_and_range(raw_path)?;
    let git_ref = input
        .git_ref
        .as_deref()
        .or(input.branch.as_deref())
        .map(str::trim)
        .filter(|val| !val.is_empty());

    let encoded_path = if file_path.is_empty() {
        String::new()
    } else {
        let joined = file_path
            .split('/')
            .filter(|seg| !seg.is_empty())
            .map(encode_path_segment)
            .collect::<Vec<_>>()
            .join("/");
        format!("/{joined}")
    };
    let api_path = call.repo_api_path(&format!("/contents{encoded_path}"));
    let mut query = Vec::new();
    if let Some(ref_name) = git_ref {
        query.push(("ref", ref_name.to_owned()));
    }

    let (raw_value, _) = call.get_json::<Value>(&api_path, &query).await?;
    if raw_value.is_array() {
        if line_range.is_some() {
            return Err(ForgeError::invalid_argument(format!(
                "line range is not supported for directory `{}`",
                if file_path.is_empty() {
                    "/"
                } else {
                    &file_path
                }
            )));
        }
        let entries: Vec<GhContentsEntryApi> =
            serde_json::from_value(raw_value).map_err(|error| {
                ForgeError::MalformedResponse(format!(
                    "invalid GitHub directory contents response: {error}"
                ))
            })?;
        let total = entries.len();
        let cap = truncation.max_dir_entries();
        let shown: Vec<&GhContentsEntryApi> = entries.iter().take(cap).collect();
        let dir_label = if file_path.is_empty() {
            "/".to_owned()
        } else {
            format!("{file_path}/")
        };
        let mut lines = vec![
            format!("# Directory {dir_label} in {}", call.repo.slug()),
            String::new(),
        ];
        push_kv(&mut lines, "Ref", git_ref);
        lines.push(format!("Entries: {} (total {total})", shown.len()));
        lines.push(String::new());
        if shown.is_empty() {
            lines.push("_Empty directory._".to_owned());
        } else {
            for entry in &shown {
                let kind = entry.entry_type.as_deref().unwrap_or("file");
                let name = entry
                    .name
                    .as_deref()
                    .or(entry.path.as_deref())
                    .unwrap_or("(unknown)");
                let suffix = if kind == "dir" { "/" } else { "" };
                lines.push(format!("- [{kind}] {name}{suffix}"));
            }
            if total > shown.len() {
                lines.push(String::new());
                lines.push(format!(
                    "[…{} additional directory entries truncated…]",
                    total.saturating_sub(shown.len())
                ));
            }
        }
        let details = json!({
            "op": "file_get",
            "kind": "directory",
            "repo": call.repo.slug(),
            "path": file_path,
            "ref": git_ref,
            "total_entries": total,
            "truncated": total > shown.len(),
            "entries": shown,
        });
        return Ok((lines.join("\n"), details));
    }

    let entry: GhContentsEntryApi = serde_json::from_value(raw_value).map_err(|error| {
        ForgeError::MalformedResponse(format!("invalid GitHub file contents response: {error}"))
    })?;
    let kind = entry.entry_type.as_deref().unwrap_or("file");
    if kind != "file" {
        return Err(ForgeError::invalid_argument(format!(
            "GitHub path `{file_path}` has unsupported entry type `{kind}`"
        )));
    }

    let mut lines = vec![
        format!(
            "# File `{}` in {}",
            entry.path.as_deref().unwrap_or(&file_path),
            call.repo.slug()
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Ref", git_ref);
    push_kv(&mut lines, "SHA", entry.sha.as_deref());
    if let Some(size) = entry.size {
        lines.push(format!("Size: {size} bytes"));
    }
    push_kv(&mut lines, "URL", entry.html_url.as_deref());
    lines.push(String::new());

    let mut is_binary = false;
    if entry.encoding.as_deref() == Some("base64") {
        if let Some(encoded) = entry.content.as_deref() {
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
            lines.push("[GitHub returned empty file content.]".to_owned());
        }
    } else {
        lines.push("[GitHub did not return inline Base64 content for this file.]".to_owned());
    }

    let details = json!({
        "op": "file_get",
        "kind": "file",
        "repo": call.repo.slug(),
        "path": entry.path.as_deref().unwrap_or(&file_path),
        "ref": git_ref,
        "sha": entry.sha,
        "size": entry.size,
        "is_binary": is_binary,
        "url": entry.html_url,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_commit_list(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let mut query = Vec::new();
    if let Some(sha_or_branch) = input
        .git_ref
        .as_deref()
        .or(input.branch.as_deref())
        .or(input.head_sha.as_deref())
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("sha", sha_or_branch.to_owned()));
    }
    if let Some(path) = input
        .path
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("path", path.to_owned()));
    }
    if let Some(author) = input
        .author
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        query.push(("author", author.to_owned()));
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

    let api_path = call.repo_api_path("/commits");
    let (commits, pagination) = call
        .get_paginated_list::<GhCommitApi>(&api_path, &query, input.limit, input.max_pages)
        .await?;

    let mut lines = vec![
        format!("# GitHub Commits in {}", call.repo.slug()),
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
            let sha = commit.sha.as_deref().map_or("?", format_short_sha);
            let subject = commit
                .commit
                .as_ref()
                .and_then(|detail| detail.message.as_deref())
                .and_then(|msg| msg.lines().next())
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .unwrap_or("(no commit message)");
            lines.push(format!("- `{sha}` {subject}"));
            let author_name = commit
                .author
                .as_ref()
                .and_then(GhUserApi::display_name)
                .or_else(|| {
                    commit
                        .commit
                        .as_ref()
                        .and_then(|detail| detail.author.as_ref())
                        .and_then(|actor| actor.name.clone())
                });
            push_kv(&mut lines, "  Author", author_name.as_deref());
            let date = commit
                .commit
                .as_ref()
                .and_then(|detail| detail.author.as_ref())
                .and_then(|actor| actor.date.as_deref());
            push_kv(&mut lines, "  Date", date);
            push_kv(&mut lines, "  URL", commit.html_url.as_deref());
        }
    }

    let details = json!({
        "op": "commit_list",
        "repo": call.repo.slug(),
        "pagination": pagination,
        "commits": commits,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_commit_get(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let raw_ref = input
        .git_ref
        .as_deref()
        .or(input.commit_id.as_deref())
        .or(input.head_sha.as_deref())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "`ref` (commit SHA, tag, or branch) is required for `commit_get`".to_owned(),
            )
        })?;
    let git_ref = validate_git_ref(raw_ref)?;
    let api_path = call.repo_api_path(&format!("/commits/{}", encode_path_segment(git_ref)));
    let (commit, _) = call.get_json::<GhCommitApi>(&api_path, &[]).await?;

    let sha = commit.sha.as_deref().unwrap_or(git_ref);
    let mut lines = vec![
        format!(
            "# Commit `{}` in {}",
            format_short_sha(sha),
            call.repo.slug()
        ),
        String::new(),
    ];
    push_kv(&mut lines, "SHA", Some(sha));
    let author = commit
        .author
        .as_ref()
        .and_then(GhUserApi::display_name)
        .or_else(|| {
            commit
                .commit
                .as_ref()
                .and_then(|detail| detail.author.as_ref())
                .and_then(|actor| actor.name.clone())
        });
    push_kv(&mut lines, "Author", author.as_deref());
    let date = commit
        .commit
        .as_ref()
        .and_then(|detail| detail.author.as_ref())
        .and_then(|actor| actor.date.as_deref());
    push_kv(&mut lines, "Date", date);
    if let Some(stats) = &commit.stats {
        lines.push(format!(
            "Stats: +{} -{} ({} total)",
            stats.additions.unwrap_or(0),
            stats.deletions.unwrap_or(0),
            stats.total.unwrap_or(0)
        ));
    }
    push_kv(&mut lines, "URL", commit.html_url.as_deref());
    lines.push(String::new());
    lines.push("## Message".to_owned());
    lines.push(String::new());
    let message = normalize_text(
        commit
            .commit
            .as_ref()
            .and_then(|detail| detail.message.as_deref()),
    );
    lines.push(if message.is_empty() {
        "(no message)".to_owned()
    } else {
        message
    });

    if !commit.files.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Files ({})", commit.files.len()));
        lines.push(String::new());
        for file in commit.files.iter().take(100) {
            lines.push(format!(
                "- {} [{}] (+{} -{})",
                file.filename.as_deref().unwrap_or("(unknown)"),
                file.status.as_deref().unwrap_or("modified"),
                file.additions.unwrap_or(0),
                file.deletions.unwrap_or(0)
            ));
        }
        if commit.files.len() > 100 {
            lines.push(format!(
                "[…{} additional files elided…]",
                commit.files.len().saturating_sub(100)
            ));
        }
    }

    let details = json!({
        "op": "commit_get",
        "repo": call.repo.slug(),
        "commit": commit,
    });
    Ok((lines.join("\n"), details))
}
