//! GitLab CI pipeline status checks and job trace log operations (`ci_pipelines`,
//! `ci_pipeline_get`, `ci_job_log`).

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{
    GitLabInput,
    api::{GitLabCallContext, GlBridgeApi, GlJobApi, GlPipelineApi, GlPipelineSummaryApi},
};
use crate::{
    error::ForgeError,
    format::{format_short_sha, push_kv, strip_ansi_and_gitlab_markers, tail_log_lines},
    types::TruncationLimits,
};

pub(crate) async fn execute_ci_pipelines(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let (api_path, query, scope_note) = if let Some(mr_iid) = input.mr_iid {
        (
            call.project_api_path(&format!("/merge_requests/{mr_iid}/pipelines")),
            Vec::new(),
            Some(format!("MR !{mr_iid}")),
        )
    } else {
        let mut params = Vec::new();
        let ref_filter = input
            .git_ref
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty());
        if let Some(ref_val) = ref_filter {
            params.push(("ref", ref_val.to_owned()));
        }
        if let Some(sha) = input
            .sha
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            params.push(("sha", sha.to_owned()));
        }
        if let Some(status) = input
            .state
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            params.push(("status", status.to_owned()));
        }
        if let Some(since) = input
            .since
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            params.push(("updated_after", since.to_owned()));
        }
        if let Some(until) = input
            .until
            .as_deref()
            .map(str::trim)
            .filter(|val| !val.is_empty())
        {
            params.push(("updated_before", until.to_owned()));
        }
        (
            call.project_api_path("/pipelines"),
            params,
            ref_filter.map(|ref_val| format!("ref {ref_val}")),
        )
    };

    let (pipelines, pagination) = call
        .get_paginated_list::<GlPipelineSummaryApi>(&api_path, &query, input.limit, input.max_pages)
        .await?;

    let mut lines = vec![
        format!("# GitLab CI Pipelines in {}", call.project.project_path()),
        String::new(),
    ];
    push_kv(&mut lines, "Scope", scope_note.as_deref());
    lines.push(format!("Returned: {}", pipelines.len()));
    if pagination.truncated {
        lines.push(format!(
            "Pagination: truncated after {} page(s) (more pipelines available)",
            pagination.pages_fetched
        ));
    }
    if pipelines.is_empty() {
        lines.push(String::new());
        lines.push("No pipelines found.".to_owned());
    } else {
        lines.push(String::new());
        for pipeline in &pipelines {
            let pid = pipeline
                .id
                .map_or_else(|| "?".to_owned(), |val| val.to_string());
            let status = pipeline.status.as_deref().unwrap_or("unknown");
            lines.push(format!("- Pipeline #{pid} [{status}]"));
            push_kv(&mut lines, "  Ref", pipeline.git_ref.as_deref());
            push_kv(
                &mut lines,
                "  Commit",
                pipeline.sha.as_deref().map(format_short_sha),
            );
            push_kv(&mut lines, "  Source", pipeline.source.as_deref());
            push_kv(
                &mut lines,
                "  Updated",
                pipeline
                    .updated_at
                    .as_deref()
                    .or(pipeline.created_at.as_deref()),
            );
            push_kv(&mut lines, "  URL", pipeline.web_url.as_deref());
        }
    }

    let details = json!({
        "op": "ci_pipelines",
        "project": call.project.project_path(),
        "pagination": pagination,
        "pipelines": pipelines,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_ci_pipeline_get(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
) -> Result<(String, Value), ForgeError> {
    let pipeline_id = input.pipeline_id.ok_or_else(|| {
        ForgeError::InvalidArgument("`pipeline_id` is required for `ci_pipeline_get`".to_owned())
    })?;
    let base_path = call.project_api_path(&format!("/pipelines/{pipeline_id}"));
    let (pipeline, _) = call.get_json::<GlPipelineApi>(&base_path, &[]).await?;

    let jobs_path = format!("{base_path}/jobs");
    let (jobs, jobs_pagination) = call
        .get_paginated_list::<GlJobApi>(&jobs_path, &[], input.limit, input.max_pages)
        .await?;

    let bridges_path = format!("{base_path}/bridges");
    let bridges = match call
        .get_paginated_list::<GlBridgeApi>(&bridges_path, &[], Some(50), Some(2))
        .await
    {
        Ok((items, _)) => items,
        Err(ForgeError::ApiStatus {
            status: 403 | 404, ..
        }) => Vec::new(),
        Err(other) => return Err(other),
    };

    let mut lines = vec![
        format!(
            "# GitLab Pipeline #{} [{}]",
            pipeline.id.unwrap_or(pipeline_id.as_u64()),
            pipeline.status.as_deref().unwrap_or("unknown")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    push_kv(&mut lines, "Ref", pipeline.git_ref.as_deref());
    push_kv(
        &mut lines,
        "Commit",
        pipeline.sha.as_deref().map(format_short_sha),
    );
    push_kv(&mut lines, "Source", pipeline.source.as_deref());
    if let Some(duration) = pipeline.duration {
        if duration.is_finite() && duration >= 0.0 {
            lines.push(format!("Duration: {duration:.0}s"));
        }
    }
    push_kv(&mut lines, "Created", pipeline.created_at.as_deref());
    push_kv(&mut lines, "Finished", pipeline.finished_at.as_deref());
    push_kv(&mut lines, "URL", pipeline.web_url.as_deref());

    lines.push(String::new());
    lines.push(format!("## Jobs ({})", jobs.len()));
    if jobs.is_empty() {
        lines.push(String::new());
        lines.push("No jobs reported.".to_owned());
    } else {
        let mut by_stage: BTreeMap<String, Vec<&GlJobApi>> = BTreeMap::new();
        for job in &jobs {
            let stage = job.stage.as_deref().unwrap_or("default").to_owned();
            by_stage.entry(stage).or_default().push(job);
        }
        for (stage, stage_jobs) in by_stage {
            lines.push(String::new());
            lines.push(format!("### Stage: {stage}"));
            lines.push(String::new());
            for job in stage_jobs {
                let status = job.status.as_deref().unwrap_or("unknown");
                let name = job.name.as_deref().unwrap_or("job");
                let allow_tag = if job.allow_failure == Some(true) {
                    " (allowed to fail)"
                } else {
                    ""
                };
                let id_part = job.id.map_or_else(String::new, |jid| format!(" id:{jid}"));
                let reason_part = job
                    .failure_reason
                    .as_deref()
                    .map_or_else(String::new, |reason| format!(" — {reason}"));
                lines.push(format!(
                    "- [{status}] {name}{allow_tag}{reason_part}{id_part}"
                ));
            }
        }
    }

    if !bridges.is_empty() {
        lines.push(String::new());
        lines.push(format!("## Downstream Bridges ({})", bridges.len()));
        lines.push(String::new());
        for bridge in &bridges {
            let status = bridge.status.as_deref().unwrap_or("unknown");
            let name = bridge.name.as_deref().unwrap_or("bridge");
            let downstream = bridge
                .downstream_pipeline
                .as_ref()
                .map_or_else(String::new, |ds| {
                    format!(
                        " -> #{} [{}]",
                        ds.id.map_or_else(|| "?".to_owned(), |id| id.to_string()),
                        ds.status.as_deref().unwrap_or("unknown")
                    )
                });
            lines.push(format!("- [{status}] {name}{downstream}"));
        }
    }

    let details = json!({
        "op": "ci_pipeline_get",
        "project": call.project.project_path(),
        "pipeline": pipeline,
        "jobs": jobs,
        "jobs_pagination": jobs_pagination,
        "bridges": bridges,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_ci_job_log(
    call: &GitLabCallContext<'_>,
    input: &GitLabInput,
    truncation: TruncationLimits,
) -> Result<(String, Value), ForgeError> {
    let job_id = input.job_id.ok_or_else(|| {
        ForgeError::InvalidArgument("`job_id` is required for `ci_job_log`".to_owned())
    })?;
    let configured_tail_limit = truncation.max_log_tail_lines();
    let tail_limit = input.tail.map_or(configured_tail_limit, |requested| {
        requested.clamp(1, configured_tail_limit)
    });

    let job_path = call.project_api_path(&format!("/jobs/{job_id}"));
    let (job, _) = call.get_json::<GlJobApi>(&job_path, &[]).await?;
    let raw_trace = call.get_text(&format!("{job_path}/trace"), &[]).await?;
    let cleaned_trace = strip_ansi_and_gitlab_markers(&raw_trace);
    let (tailed, returned_lines, total_lines) = tail_log_lines(&cleaned_trace, tail_limit);

    let mut lines = vec![
        format!(
            "# GitLab Job #{}: {} [{}]",
            job.id.unwrap_or(job_id.as_u64()),
            job.name.as_deref().unwrap_or("job"),
            job.status.as_deref().unwrap_or("unknown")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Project", Some(call.project.project_path()));
    push_kv(&mut lines, "Stage", job.stage.as_deref());
    push_kv(&mut lines, "Ref", job.git_ref.as_deref());
    push_kv(&mut lines, "Failure reason", job.failure_reason.as_deref());
    push_kv(&mut lines, "URL", job.web_url.as_deref());
    lines.push(String::new());
    lines.push(format!(
        "Showing last {returned_lines} of {total_lines} log line(s):"
    ));
    lines.push("```text".to_owned());
    lines.push(tailed);
    lines.push("```".to_owned());

    let details = json!({
        "op": "ci_job_log",
        "project": call.project.project_path(),
        "job": job,
        "returned_lines": returned_lines,
        "total_lines": total_lines,
        "log_truncated": total_lines > returned_lines,
    });
    Ok((lines.join("\n"), details))
}
