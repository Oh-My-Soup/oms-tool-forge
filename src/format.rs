//! Shared formatting, bounded truncation, Base64 file decoding, line-range slicing,
//! unified diff parsing, and ANSI stripping helpers (`CS-37`).

mod details_budget;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

pub(crate) use self::details_budget::bound_details_json;
use crate::{
    error::ForgeError,
    types::{LineRange, OutputTruncationMeta, TruncationLimits},
};

/// Result of decoding a Base64-encoded repository file returned by GitHub or GitLab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedFile {
    /// Valid UTF-8 text content.
    Text(String),
    /// Binary or non-UTF-8 content; raw bytes are withheld from text output.
    Binary { byte_size: usize },
}

/// Summary metadata for one file inside a unified diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFileSummary {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub change_type: String,
    pub additions: usize,
    pub deletions: usize,
}

/// Append a `Label: value` line when `value` is non-empty.
pub(crate) fn push_kv(lines: &mut Vec<String>, label: &str, value: Option<&str>) {
    if let Some(val) = value.map(str::trim).filter(|val| !val.is_empty()) {
        lines.push(format!("{label}: {val}"));
    }
}

/// Return a short commit SHA prefix (up to 10 ASCII characters) without panicking.
pub(crate) fn format_short_sha(sha: &str) -> &str {
    let trimmed = sha.trim();
    let end = trimmed.floor_char_boundary(10.min(trimmed.len()));
    trimmed.get(..end).unwrap_or(trimmed)
}

/// Normalize CRLF/CR line endings and trim outer whitespace.
pub(crate) fn normalize_text(value: Option<&str>) -> String {
    value
        .unwrap_or_default()
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim()
        .to_owned()
}

/// Normalize CRLF/CR line endings and trim trailing whitespace only.
pub(crate) fn normalize_block(value: Option<&str>) -> String {
    value
        .unwrap_or_default()
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim_end()
        .to_owned()
}

/// Split a repository-relative path and optional `:start-end`, `:start-`, or `:-tail` line range.
///
/// Rejects leading `/`, `..` traversal segments, NUL bytes, and backslashes.
pub fn parse_file_path_and_range(raw: &str) -> Result<(String, Option<LineRange>), ForgeError> {
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(ForgeError::InvalidArgument(
            "repository file path contains forbidden control characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Ok((String::new(), None));
    }
    if trimmed.starts_with('/') {
        return Err(ForgeError::InvalidArgument(
            "repository file path must be relative (must not start with '/')".to_owned(),
        ));
    }
    if trimmed.contains('\\') {
        return Err(ForgeError::InvalidArgument(
            "repository file path contains forbidden characters".to_owned(),
        ));
    }

    let (file_path, range) = split_optional_line_range(trimmed)?;
    let cleaned = file_path.trim_end_matches('/');
    if cleaned.split('/').any(|seg| seg == "..") {
        return Err(ForgeError::InvalidArgument(
            "repository file path must not contain `..` traversal segments".to_owned(),
        ));
    }
    Ok((cleaned.to_owned(), range))
}

fn split_optional_line_range(input: &str) -> Result<(&str, Option<LineRange>), ForgeError> {
    let Some(colon_idx) = input.rfind(':') else {
        return Ok((input, None));
    };
    if colon_idx == 0 {
        return Ok((input, None));
    }
    let suffix = input.get(colon_idx.saturating_add(1)..).unwrap_or_default();
    let Some(dash_idx) = suffix.find('-') else {
        return Ok((input, None));
    };
    let left = suffix.get(..dash_idx).unwrap_or_default();
    let right = suffix.get(dash_idx.saturating_add(1)..).unwrap_or_default();
    let left_digits = left.bytes().all(|byte| byte.is_ascii_digit());
    let right_digits = right.bytes().all(|byte| byte.is_ascii_digit());
    if !left_digits || !right_digits || (left.is_empty() && right.is_empty()) {
        return Ok((input, None));
    }

    let prefix = input.get(..colon_idx).unwrap_or_default();
    if left.is_empty() {
        let tail = right.parse::<usize>().map_err(|_| {
            ForgeError::invalid_argument(format!("invalid tail line range `:{suffix}`"))
        })?;
        if tail == 0 {
            return Err(ForgeError::invalid_argument(format!(
                "invalid line range `:{suffix}`: tail line count must be positive"
            )));
        }
        return Ok((prefix, Some(LineRange::Tail(tail))));
    }

    let start = left.parse::<usize>().map_err(|_| {
        ForgeError::invalid_argument(format!("invalid start line in range `:{suffix}`"))
    })?;
    let end = if right.is_empty() {
        None
    } else {
        Some(right.parse::<usize>().map_err(|_| {
            ForgeError::invalid_argument(format!("invalid end line in range `:{suffix}`"))
        })?)
    };
    if start == 0 || end.is_some_and(|end_line| end_line < start) {
        return Err(ForgeError::invalid_argument(format!(
            "invalid line range `:{suffix}`: expected 1-indexed start <= end"
        )));
    }
    Ok((prefix, Some(LineRange::Window { start, end })))
}

/// Decode a Base64 file body with a strict pre-decode size cap (`CS-37`).
pub fn decode_base64_file(
    encoded: &str,
    max_decoded_bytes: usize,
) -> Result<DecodedFile, ForgeError> {
    // Base64 expands 3 bytes to 4 characters; bound cleaned input length before allocating.
    let max_b64_bytes = max_decoded_bytes
        .saturating_div(3)
        .saturating_add(2)
        .saturating_mul(4);
    let mut cleaned = String::with_capacity(encoded.len().min(max_b64_bytes));
    for byte in encoded.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if cleaned.len() >= max_b64_bytes {
            return Err(ForgeError::MalformedResponse(format!(
                "Base64 file payload exceeds maximum decoded limit of {max_decoded_bytes} bytes"
            )));
        }
        cleaned.push(char::from(byte));
    }

    let bytes = STANDARD.decode(cleaned.as_bytes()).map_err(|error| {
        ForgeError::MalformedResponse(format!("invalid Base64 file content: {error}"))
    })?;
    if bytes.len() > max_decoded_bytes {
        return Err(ForgeError::MalformedResponse(format!(
            "decoded file size ({} bytes) exceeds limit ({max_decoded_bytes} bytes)",
            bytes.len()
        )));
    }
    if bytes.contains(&0) {
        return Ok(DecodedFile::Binary {
            byte_size: bytes.len(),
        });
    }
    match String::from_utf8(bytes) {
        Ok(text) => Ok(DecodedFile::Text(text)),
        Err(utf8_err) => Ok(DecodedFile::Binary {
            byte_size: utf8_err.into_bytes().len(),
        }),
    }
}

/// Slice 1-indexed inclusive lines from `text` formatted as `N|line`.
pub fn slice_file_lines(text: &str, range: LineRange) -> String {
    if text.is_empty() {
        return "[File is empty.]".to_owned();
    }
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let stripped = normalized.strip_suffix('\n').unwrap_or(&normalized);
    let lines: Vec<&str> = stripped.split('\n').collect();
    let total = lines.len();

    let (start_idx, end_idx) = match range {
        LineRange::Tail(tail) => (total.saturating_sub(tail), total.saturating_sub(1)),
        LineRange::Window { start, end } => {
            if start > total {
                return format!("[Line {start} is beyond end of file ({total} lines total).]");
            }
            let start_zero = start.saturating_sub(1);
            let end_zero = end
                .map_or(total, |limit| limit.min(total))
                .saturating_sub(1);
            (start_zero, end_zero)
        }
    };

    let mut out = Vec::new();
    for (offset, line) in lines
        .get(start_idx..=end_idx)
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let line_no = start_idx.saturating_add(offset).saturating_add(1);
        out.push(format!("{line_no}|{line}"));
    }
    if start_idx > 0 || end_idx.saturating_add(1) < total {
        out.push(String::new());
        out.push(format!(
            "[Showing lines {}-{} of {total}]",
            start_idx.saturating_add(1),
            end_idx.saturating_add(1)
        ));
    }
    out.join("\n")
}

/// Truncate formatted tool text to bounded byte and line limits on UTF-8 char boundaries (`CS-37`).
pub fn truncate_output(text: &str, limits: TruncationLimits) -> (String, OutputTruncationMeta) {
    truncate_output_with_limits(text, limits.max_output_bytes(), limits.max_output_lines())
}

/// Truncate text to explicit byte and line bounds (`CS-37`).
pub fn truncate_output_with_limits(
    text: &str,
    max_bytes: usize,
    max_lines: usize,
) -> (String, OutputTruncationMeta) {
    let original_bytes = text.len();
    let total_lines = count_lines(text);

    let mut line_cut = false;
    let mut working = String::new();
    if total_lines > max_lines {
        line_cut = true;
        for (idx, line) in text.lines().take(max_lines).enumerate() {
            if idx > 0 {
                working.push('\n');
            }
            working.push_str(line);
        }
    } else {
        working.push_str(text);
    }

    let mut byte_cut = false;
    if working.len() > max_bytes {
        byte_cut = true;
        let cut = working.floor_char_boundary(max_bytes);
        working.truncate(cut);
    }

    if !line_cut && !byte_cut {
        let meta = OutputTruncationMeta {
            truncated: false,
            reason: None,
            returned_bytes: working.len(),
            original_bytes,
            returned_lines: total_lines,
            total_lines,
        };
        return (working, meta);
    }

    let reason = match (byte_cut, line_cut) {
        (true, true) => "exceeded max_output_bytes and max_output_lines".to_owned(),
        (true, false) => format!("exceeded max_output_bytes ({max_bytes})"),
        (false, true) => format!("exceeded max_output_lines ({max_lines})"),
        (false, false) => String::new(),
    };
    let notice = format!(
        "\n\n[…output truncated ({reason}); original {original_bytes} bytes, {total_lines} lines…]"
    );
    let max_body = max_bytes.saturating_sub(notice.len());
    if working.len() > max_body {
        let cut = working.floor_char_boundary(max_body);
        working.truncate(cut);
    }
    let returned_lines = count_lines(&working);
    working.push_str(&notice);
    if working.len() > max_bytes {
        let cut = working.floor_char_boundary(max_bytes);
        working.truncate(cut);
    }

    let meta = OutputTruncationMeta {
        truncated: true,
        reason: Some(reason),
        returned_bytes: working.len(),
        original_bytes,
        returned_lines,
        total_lines,
    };
    (working, meta)
}

fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count()
    }
}

/// Strip ANSI escape sequences and GitLab CI section markers (`\x1b[0Ksection_start:...`) so
/// job logs are clean plain text with zero raw terminal escape sequences (RFC-0001 §4.4 Slot 3).
pub fn strip_ansi_and_gitlab_markers(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut pos = 0usize;

    while let Some(&byte) = bytes.get(pos) {
        if byte == 0x1b {
            match bytes.get(pos.saturating_add(1)) {
                Some(b'[') => {
                    // CSI sequence: ESC [ <params> <final byte 0x40..=0x7E>
                    let mut scan = pos.saturating_add(2);
                    while let Some(&csi_byte) = bytes.get(scan) {
                        scan = scan.saturating_add(1);
                        if (0x40..=0x7e).contains(&csi_byte) {
                            break;
                        }
                    }
                    // Also skip GitLab CI section marker text immediately after ESC[0K.
                    if let Some(rest) = raw.get(scan..) {
                        if rest.starts_with("section_start:") || rest.starts_with("section_end:") {
                            while let Some(&marker_byte) = bytes.get(scan) {
                                scan = scan.saturating_add(1);
                                if marker_byte == b'\r' || marker_byte == b'\n' {
                                    break;
                                }
                            }
                        }
                    }
                    pos = scan;
                    continue;
                }
                Some(b']') => {
                    // OSC sequence: ESC ] ... BEL or ESC \
                    let mut scan = pos.saturating_add(2);
                    while let Some(&osc_byte) = bytes.get(scan) {
                        scan = scan.saturating_add(1);
                        if osc_byte == 0x07 {
                            break;
                        }
                        if osc_byte == 0x1b && bytes.get(scan) == Some(&b'\\') {
                            scan = scan.saturating_add(1);
                            break;
                        }
                    }
                    pos = scan;
                    continue;
                }
                Some(_) => {
                    let after_esc = pos.saturating_add(1);
                    if let Some(next_char) =
                        raw.get(after_esc..).and_then(|rest| rest.chars().next())
                    {
                        pos = after_esc.saturating_add(next_char.len_utf8());
                    } else {
                        break;
                    }
                    continue;
                }
                None => break,
            }
        }
        if let Some(ch) = raw.get(pos..).and_then(|rest| rest.chars().next()) {
            if ch == '\r' {
                if bytes.get(pos.saturating_add(1)) != Some(&b'\n') {
                    out.push('\n');
                }
            } else {
                out.push(ch);
            }
            pos = pos.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    out
}

/// Tail the last `max_lines` lines from normalized log text.
///
/// Returns `(tailed_text, returned_lines, total_lines)`.
pub fn tail_log_lines(text: &str, max_lines: usize) -> (String, usize, usize) {
    let normalized = text.trim_end_matches('\n');
    if normalized.is_empty() {
        return (String::new(), 0, 0);
    }
    let lines: Vec<&str> = normalized.split('\n').collect();
    let total = lines.len();
    let keep = max_lines.max(1);
    let start = total.saturating_sub(keep);
    let slice = lines.get(start..).unwrap_or_default();
    (slice.join("\n"), slice.len(), total)
}

/// Parse per-file summary metadata from a unified git diff and optionally filter to one file path.
pub fn parse_and_filter_unified_diff(
    diff_text: &str,
    path_filter: Option<&str>,
) -> (Vec<DiffFileSummary>, String) {
    if diff_text.is_empty() {
        return (Vec::new(), String::new());
    }

    let mut sections: Vec<(DiffFileSummary, &str)> = Vec::new();
    let mut starts: Vec<usize> = Vec::new();
    let mut offset = 0usize;
    for line in diff_text.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            starts.push(offset);
        }
        offset = offset.saturating_add(line.len());
    }

    if starts.is_empty() {
        return (Vec::new(), diff_text.to_owned());
    }

    for (idx, &start) in starts.iter().enumerate() {
        let end = starts
            .get(idx.saturating_add(1))
            .copied()
            .unwrap_or(diff_text.len());
        let section = diff_text.get(start..end).unwrap_or_default();
        let summary = parse_diff_section_summary(section);
        sections.push((summary, section));
    }

    let normalized_filter = path_filter
        .map(|val| val.trim().trim_start_matches("./"))
        .filter(|val| !val.is_empty());

    let mut summaries = Vec::with_capacity(sections.len());
    let mut filtered_text = String::new();
    for (summary, section) in sections {
        let matches = match normalized_filter {
            None => true,
            Some(target) => summary.path == target || summary.old_path.as_deref() == Some(target),
        };
        if matches {
            summaries.push(summary);
            filtered_text.push_str(section);
        }
    }

    (summaries, filtered_text)
}

fn parse_diff_section_summary(section: &str) -> DiffFileSummary {
    let mut lines = section.lines();
    let header = lines.next().unwrap_or_default();
    let (mut old_path, mut new_path) = parse_diff_header_paths(header);
    let mut change_type = "modified";
    let mut is_binary = false;
    let mut additions = 0usize;
    let mut deletions = 0usize;
    let mut in_hunk = false;

    for line in lines {
        if line.starts_with("new file mode") {
            change_type = "added";
            continue;
        }
        if line.starts_with("deleted file mode") {
            change_type = "deleted";
            continue;
        }
        if let Some(rest) = line.strip_prefix("rename from ") {
            change_type = "renamed";
            old_path = Some(rest.to_owned());
            continue;
        }
        if let Some(rest) = line.strip_prefix("rename to ") {
            new_path = Some(rest.to_owned());
            continue;
        }
        if line.starts_with("Binary files ") && line.ends_with(" differ") {
            is_binary = true;
            continue;
        }
        if line.starts_with("@@ ") {
            in_hunk = true;
            continue;
        }
        if !in_hunk && (line.starts_with("--- ") || line.starts_with("+++ ")) {
            continue;
        }
        if in_hunk {
            if line.starts_with('+') {
                additions = additions.saturating_add(1);
            } else if line.starts_with('-') {
                deletions = deletions.saturating_add(1);
            }
        }
    }

    if is_binary {
        if change_type == "modified" {
            change_type = "binary";
        }
        additions = 0;
        deletions = 0;
    }

    let display_path = if change_type == "deleted" {
        old_path
            .clone()
            .or(new_path)
            .unwrap_or_else(|| "(unknown)".to_owned())
    } else {
        new_path
            .or_else(|| old_path.clone())
            .unwrap_or_else(|| "(unknown)".to_owned())
    };
    let final_old = old_path.filter(|prev| prev != &display_path);

    DiffFileSummary {
        path: display_path,
        old_path: final_old,
        change_type: change_type.to_owned(),
        additions,
        deletions,
    }
}

fn parse_diff_header_paths(header: &str) -> (Option<String>, Option<String>) {
    let Some(rest) = header.strip_prefix("diff --git ") else {
        return (None, None);
    };
    if let Some((left, right)) = rest.split_once(" b/") {
        let old_p = left
            .strip_prefix("a/")
            .map(|val| val.trim_matches('"').to_owned());
        let new_p = Some(right.trim_matches('"').to_owned());
        return (old_p, new_p);
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_file_path_and_range_handles_ranges_and_rejects_traversal() {
        assert_eq!(
            parse_file_path_and_range("src/lib.rs:10-25").unwrap(),
            (
                "src/lib.rs".to_owned(),
                Some(LineRange::Window {
                    start: 10,
                    end: Some(25)
                })
            )
        );
        assert_eq!(
            parse_file_path_and_range("src/lib.rs:-5").unwrap(),
            ("src/lib.rs".to_owned(), Some(LineRange::Tail(5)))
        );
        assert_eq!(
            parse_file_path_and_range("notes:80").unwrap(),
            ("notes:80".to_owned(), None)
        );
        assert!(parse_file_path_and_range("/etc/passwd").is_err());
        assert!(parse_file_path_and_range("a/../secret").is_err());
    }

    #[test]
    fn truncate_output_respects_byte_and_line_bounds_safely_on_utf8() {
        let text = "line1 😀\nline2 😀\nline3 😀\nline4 😀\nline5 😀";
        let (truncated, meta) = truncate_output_with_limits(text, 256, 2);
        assert!(meta.truncated);
        assert_eq!(meta.returned_lines, 2);
        assert_eq!(meta.total_lines, 5);
        assert!(truncated.len() <= 256);
        assert!(truncated.contains("line1 😀"));
        assert!(!truncated.contains("line3"));
    }

    #[test]
    fn strip_ansi_and_gitlab_markers_removes_escape_sequences() {
        let raw = "\x1b[0Ksection_start:1700000:build\r\x1b[32mCompiling ok\x1b[0m\r\n\x1b[0Ksection_end:1700000:build\rDone\n";
        let clean = strip_ansi_and_gitlab_markers(raw);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains("section_start"));
        assert!(clean.contains("Compiling ok"));
        assert!(clean.contains("Done"));
    }

    #[test]
    fn strip_ansi_and_gitlab_markers_preserves_text_after_escape_followed_by_multibyte_utf8() {
        let raw = concat!(
            "before ",
            "\x1bé",
            "two-byte ",
            "\x1b中",
            "three-byte ",
            "\x1b😀",
            "four-byte ",
            "\x1bM",
            "ascii-esc ",
            "\x1b[32mgreen\x1b[0m\n",
            "final line ✓\x1b😀"
        );
        let clean = strip_ansi_and_gitlab_markers(raw);
        assert_eq!(
            clean,
            "before two-byte three-byte four-byte ascii-esc green\nfinal line ✓"
        );
        assert!(!clean.contains('\x1b'));

        // Trailing lone ESC terminates cleanly without corrupting preceding text.
        assert_eq!(strip_ansi_and_gitlab_markers("tail ok\x1b"), "tail ok");
    }
}
