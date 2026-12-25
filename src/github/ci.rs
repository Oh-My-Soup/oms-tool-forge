//! GitHub Actions workflow runs and commit status check operations (`ci_runs`, `ci_run_get`,
//! `ci_checks`).

use serde_json::{Value, json};

use super::{
    GitHubInput,
    api::{
        GhCheckRunsResponseApi, GhCombinedStatusApi, GhWorkflowJobApi, GhWorkflowJobsResponseApi,
        GhWorkflowRunApi, GhWorkflowRunsResponseApi, GitHubCallContext, link_header_has_next,
    },
};
use crate::{
    error::ForgeError,
    format::{format_short_sha, push_kv},
    types::{PaginationMeta, encode_path_segment},
};

pub(crate) async fn execute_ci_runs(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let mut base_query: Vec<(&str, String)> = Vec::new();
    if let Some(branch) = input
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        base_query.push(("branch", branch.to_owned()));
    }
    if let Some(head_sha) = input
        .head_sha
        .as_deref()
        .or(input.git_ref.as_deref())
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        base_query.push(("head_sha", head_sha.to_owned()));
    }
    if let Some(status) = input
        .state
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        base_query.push(("status", status.to_owned()));
    }
    if let Some(event) = input
        .event
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        base_query.push(("event", event.to_owned()));
    }

    let (per_page, page_cap, item_cap) = call.pagination.resolve(input.limit, input.max_pages);
    let api_path = call.repo_api_path("/actions/runs");
    let mut runs: Vec<GhWorkflowRunApi> = Vec::new();
    let mut pages_fetched: u32 = 0;
    let mut has_more = false;
    let mut truncated = false;
    let mut total_count: Option<u64> = None;

    for page in 1..=page_cap {
        let mut query = base_query.clone();
        query.push(("per_page", per_page.to_string()));
        query.push(("page", page.to_string()));
        let (resp_body, resp) = call
            .get_json::<GhWorkflowRunsResponseApi>(&api_path, &query)
            .await?;
        pages_fetched = pages_fetched.saturating_add(1);
        total_count = resp_body.total_count.or(total_count);
        let raw_len = resp_body.workflow_runs.len();
        let link_next = link_header_has_next(resp.header("link"));

        for run in resp_body.workflow_runs {
            if runs.len() >= item_cap {
                has_more = true;
                truncated = true;
                break;
            }
            runs.push(run);
        }
        if truncated {
            break;
        }
        let page_full = usize::try_from(per_page).is_ok_and(|size| raw_len >= size);
        if raw_len == 0 || (!link_next && !page_full) {
            break;
        }
        if page == page_cap {
            has_more = true;
            truncated = true;
        }
    }

    let pagination = PaginationMeta {
        items_returned: runs.len(),
        pages_fetched,
        truncated,
        has_more,
    };

    let mut lines = vec![
        format!("# GitHub Actions Runs in {}", call.repo.slug()),
        String::new(),
        format!("Returned: {}", runs.len()),
    ];
    if let Some(total) = total_count {
        lines.push(format!("Total reported: {total}"));
    }
    if runs.is_empty() {
        lines.push(String::new());
        lines.push("No workflow runs found.".to_owned());
    } else {
        lines.push(String::new());
        for run in &runs {
            let id = run.id.map_or_else(|| "?".to_owned(), |val| val.to_string());
            let name = run
                .name
                .as_deref()
                .or(run.display_title.as_deref())
                .unwrap_or("Workflow");
            let status = run.status.as_deref().unwrap_or("unknown");
            let conclusion = run
                .conclusion
                .as_deref()
                .map_or_else(String::new, |conc| format!("/{conc}"));
            lines.push(format!("- Run #{id} [{status}{conclusion}] {name}"));
            push_kv(&mut lines, "  Branch", run.head_branch.as_deref());
            push_kv(
                &mut lines,
                "  Commit",
                run.head_sha.as_deref().map(format_short_sha),
            );
            push_kv(&mut lines, "  Event", run.event.as_deref());
            push_kv(&mut lines, "  Updated", run.updated_at.as_deref());
            push_kv(&mut lines, "  URL", run.html_url.as_deref());
        }
    }

    let details = json!({
        "op": "ci_runs",
        "repo": call.repo.slug(),
        "total_count": total_count,
        "pagination": pagination,
        "workflow_runs": runs,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_ci_run_get(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let run_id = input.run_id.ok_or_else(|| {
        ForgeError::InvalidArgument("`run_id` is required for `ci_run_get`".to_owned())
    })?;
    let run_path = call.repo_api_path(&format!("/actions/runs/{run_id}"));
    let (run, _) = call.get_json::<GhWorkflowRunApi>(&run_path, &[]).await?;

    let (per_page, page_cap, item_cap) = call.pagination.resolve(input.limit, input.max_pages);
    let jobs_path = call.repo_api_path(&format!("/actions/runs/{run_id}/jobs"));
    let mut jobs: Vec<GhWorkflowJobApi> = Vec::new();
    let mut pages_fetched: u32 = 0;
    let mut has_more = false;
    let mut truncated = false;

    for page in 1..=page_cap {
        let query = vec![
            ("per_page", per_page.to_string()),
            ("page", page.to_string()),
        ];
        let (page_resp, resp) = call
            .get_json::<GhWorkflowJobsResponseApi>(&jobs_path, &query)
            .await?;
        pages_fetched = pages_fetched.saturating_add(1);
        let raw_len = page_resp.jobs.len();
        let link_next = link_header_has_next(resp.header("link"));
        for job in page_resp.jobs {
            if jobs.len() >= item_cap {
                has_more = true;
                truncated = true;
                break;
            }
            jobs.push(job);
        }
        if truncated {
            break;
        }
        let page_full = usize::try_from(per_page).is_ok_and(|size| raw_len >= size);
        if raw_len == 0 || (!link_next && !page_full) {
            break;
        }
        if page == page_cap {
            has_more = true;
            truncated = true;
        }
    }

    let jobs_pagination = PaginationMeta {
        items_returned: jobs.len(),
        pages_fetched,
        truncated,
        has_more,
    };

    let mut lines = vec![
        format!(
            "# GitHub Actions Run #{}: {}",
            run.id.unwrap_or(run_id.as_u64()),
            run.name
                .as_deref()
                .or(run.display_title.as_deref())
                .unwrap_or("Workflow")
        ),
        String::new(),
    ];
    push_kv(&mut lines, "Repository", Some(&call.repo.slug()));
    push_kv(&mut lines, "Status", run.status.as_deref());
    push_kv(&mut lines, "Conclusion", run.conclusion.as_deref());
    push_kv(&mut lines, "Branch", run.head_branch.as_deref());
    push_kv(
        &mut lines,
        "Commit",
        run.head_sha.as_deref().map(format_short_sha),
    );
    push_kv(&mut lines, "URL", run.html_url.as_deref());

    lines.push(String::new());
    lines.push(format!("## Jobs ({})", jobs.len()));
    lines.push(String::new());
    if jobs.is_empty() {
        lines.push("No jobs reported.".to_owned());
    } else {
        for job in &jobs {
            let jid = job.id.map_or_else(|| "?".to_owned(), |val| val.to_string());
            let name = job.name.as_deref().unwrap_or("job");
            let status = job.status.as_deref().unwrap_or("unknown");
            let conclusion = job
                .conclusion
                .as_deref()
                .map_or_else(String::new, |conc| format!("/{conc}"));
            lines.push(format!("- [{status}{conclusion}] {name} (id:{jid})"));
            for step in job.steps.iter().take(25) {
                let s_status = step
                    .conclusion
                    .as_deref()
                    .or(step.status.as_deref())
                    .unwrap_or("unknown");
                if matches!(
                    s_status,
                    "failure" | "timed_out" | "cancelled" | "in_progress"
                ) {
                    let s_name = step.name.as_deref().unwrap_or("step");
                    lines.push(format!("  - step [{s_status}] {s_name}"));
                }
            }
        }
    }

    let details = json!({
        "op": "ci_run_get",
        "repo": call.repo.slug(),
        "run": run,
        "jobs": jobs,
        "jobs_pagination": jobs_pagination,
    });
    Ok((lines.join("\n"), details))
}

pub(crate) async fn execute_ci_checks(
    call: &GitHubCallContext<'_>,
    input: &GitHubInput,
) -> Result<(String, Value), ForgeError> {
    let git_ref = input
        .git_ref
        .as_deref()
        .or(input.head_sha.as_deref())
        .or(input.branch.as_deref())
        .map(str::trim)
        .filter(|val| !val.is_empty())
        .ok_or_else(|| {
            ForgeError::InvalidArgument(
                "`ref` (commit SHA, branch, or tag) is required for `ci_checks`".to_owned(),
            )
        })?;
    let encoded_ref = encode_path_segment(git_ref);
    let (per_page, _, item_cap) = call.pagination.resolve(input.limit, Some(1));

    let checks_path = call.repo_api_path(&format!("/commits/{encoded_ref}/check-runs"));
    let (mut checks_resp, _) = call
        .get_json::<GhCheckRunsResponseApi>(&checks_path, &[("per_page", per_page.to_string())])
        .await?;
    checks_resp.check_runs.truncate(item_cap);

    let status_path = call.repo_api_path(&format!("/commits/{encoded_ref}/status"));
    let combined_status = match call
        .get_json::<GhCombinedStatusApi>(&status_path, &[])
        .await
    {
        Ok((mut status_resp, _)) => {
            status_resp.statuses.truncate(item_cap);
            Some(status_resp)
        }
        Err(ForgeError::ApiStatus { status: 404, .. }) => None,
        Err(other) => return Err(other),
    };

    let mut lines = vec![
        format!(
            "# CI Status Checks for `{}` in {}",
            format_short_sha(git_ref),
            call.repo.slug()
        ),
        String::new(),
    ];
    if let Some(combined) = &combined_status {
        push_kv(&mut lines, "Combined status", combined.state.as_deref());
    }
    lines.push(format!("Check runs: {}", checks_resp.check_runs.len()));
    if !checks_resp.check_runs.is_empty() {
        lines.push(String::new());
        lines.push("## Check Runs".to_owned());
        lines.push(String::new());
        for check in &checks_resp.check_runs {
            let name = check.name.as_deref().unwrap_or("check");
            let status = check.status.as_deref().unwrap_or("unknown");
            let conclusion = check
                .conclusion
                .as_deref()
                .map_or_else(String::new, |conc| format!("/{conc}"));
            lines.push(format!("- [{status}{conclusion}] {name}"));
            push_kv(&mut lines, "  URL", check.html_url.as_deref());
        }
    }

    if let Some(combined) = &combined_status {
        if !combined.statuses.is_empty() {
            lines.push(String::new());
            lines.push("## Commit Statuses".to_owned());
            lines.push(String::new());
            for status in &combined.statuses {
                let ctx = status.context.as_deref().unwrap_or("status");
                let state = status.state.as_deref().unwrap_or("unknown");
                let desc = status
                    .description
                    .as_deref()
                    .map_or_else(String::new, |text| format!(" — {text}"));
                lines.push(format!("- [{state}] {ctx}{desc}"));
                push_kv(&mut lines, "  URL", status.target_url.as_deref());
            }
        }
    }

    let details = json!({
        "op": "ci_checks",
        "repo": call.repo.slug(),
        "ref": git_ref,
        "check_runs": checks_resp,
        "combined_status": combined_status,
    });
    Ok((lines.join("\n"), details))
}
