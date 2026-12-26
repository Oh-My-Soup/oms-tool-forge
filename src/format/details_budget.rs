//! Bounded compaction for `ToolOutput::details_json` payloads (`CS-37`).
//!
//! Ensures structured `details_json` payloads returned by `github` and `gitlab` operations honor
//! the same `max_output_bytes` / caller `max_bytes` ceiling as formatted Markdown output while
//! preserving compact operation, pagination, and truncation metadata.

use std::io::{self, Write};

use serde_json::Value;

/// Maximum bytes retained for untrusted string values inside protected metadata keys when
/// compaction is triggered.
const MAX_PROTECTED_STRING_BYTES: usize = 160;

/// Maximum bytes allowed for inline raw `"patch"` / `"diff"` string fields during Stage 1
/// compaction before replacing them with a short placeholder.
const MAX_INLINE_PATCH_BYTES: usize = 256;

/// Progressive string-truncation ceilings applied during Stage 2 compaction.
const STAGE2_STRING_CAPS: [usize; 3] = [1_024, 256, 96];

/// Zero-allocation writer counting exact serialized JSON UTF-8 bytes.
struct ByteCounter(usize);

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Return the exact serialized UTF-8 byte length of `value`.
pub(crate) fn json_encoded_len(value: &Value) -> usize {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, value).is_ok() {
        counter.0
    } else {
        usize::MAX
    }
}

/// Compact `details` in place when its serialized JSON size exceeds `max_bytes` (`CS-37`).
///
/// Returns `true` when `details` was compacted (in which case `"details_truncated": true` and
/// `"details_original_bytes"` are recorded in the top-level object). Compact scalar, pagination,
/// and truncation metadata keys are preserved so callers retain machine-readable diagnostics even
/// under tight `max_bytes` ceilings.
pub(crate) fn bound_details_json(details: &mut Value, max_bytes: usize) -> bool {
    let original_bytes = json_encoded_len(details);
    if original_bytes <= max_bytes {
        return false;
    }

    let Some(root_map) = details.as_object_mut() else {
        *details = serde_json::json!({
            "details_truncated": true,
            "details_original_bytes": original_bytes,
        });
        return true;
    };

    root_map.insert("details_truncated".to_owned(), Value::Bool(true));
    root_map.insert(
        "details_original_bytes".to_owned(),
        Value::from(original_bytes),
    );

    // Cap untrusted server-supplied strings inside protected metadata keys by serialized JSON byte
    // length so a hostile server returning a multi-MiB or control-char-escaped URL, ref, or blob
    // ID cannot bloat the metadata envelope.
    for (key, value) in root_map.iter_mut() {
        if is_protected_metadata_key(key) && !is_local_trusted_metadata_key(key) {
            if let Value::String(text) = value {
                truncate_json_string_in_place(text, MAX_PROTECTED_STRING_BYTES);
            }
        }
    }

    if json_encoded_len(details) <= max_bytes {
        return true;
    }

    // Stage 1: Replace bulky inline raw `"patch"` / `"diff"` blobs inside payload keys.
    if let Some(map) = details.as_object_mut() {
        for (key, value) in map.iter_mut() {
            if !is_protected_metadata_key(key) {
                elide_large_patch_fields(value);
            }
        }
    }
    if json_encoded_len(details) <= max_bytes {
        return true;
    }

    // Stage 2: Progressively truncate long strings across payload keys.
    for string_cap in STAGE2_STRING_CAPS {
        if let Some(map) = details.as_object_mut() {
            for (key, value) in map.iter_mut() {
                if !is_protected_metadata_key(key) {
                    cap_nested_strings(value, string_cap);
                }
            }
        }
        if json_encoded_len(details) <= max_bytes {
            return true;
        }
    }

    // Stage 3: Progressively halve the largest non-empty array inside payload keys (either a
    // top-level payload array or a nested array inside a payload object such as `commit.files`).
    loop {
        if json_encoded_len(details) <= max_bytes {
            return true;
        }
        let shrunk = details
            .as_object_mut()
            .is_some_and(shrink_largest_payload_array);
        if !shrunk {
            break;
        }
    }

    // Stage 4: Drop the largest remaining payload keys one by one until `details` fits (or only
    // compact protected metadata remains).
    loop {
        if json_encoded_len(details) <= max_bytes {
            return true;
        }
        let Some(largest_key) = details.as_object().and_then(find_largest_payload_key) else {
            break;
        };
        if let Some(map) = details.as_object_mut() {
            map.remove(&largest_key);
        }
    }

    true
}

fn is_local_trusted_metadata_key(key: &str) -> bool {
    matches!(
        key,
        "op" | "forge" | "origin" | "details_truncated" | "details_original_bytes"
    )
}

fn is_protected_metadata_key(key: &str) -> bool {
    matches!(
        key,
        "op" | "forge"
            | "origin"
            | "repo"
            | "project"
            | "state"
            | "mode"
            | "kind"
            | "path"
            | "ref"
            | "sha"
            | "size"
            | "blob_id"
            | "is_binary"
            | "url"
            | "pr_number"
            | "mr_iid"
            | "issue_number"
            | "issue_iid"
            | "discussion_id"
            | "review_action"
            | "event"
            | "total_count"
            | "total_entries"
            | "truncated"
            | "used_files_fallback"
            | "returned_lines"
            | "total_lines"
            | "log_truncated"
            | "pagination"
            | "files_pagination"
            | "comments_pagination"
            | "notes_pagination"
            | "discussions_pagination"
            | "jobs_pagination"
            | "output_truncation"
            | "diff_truncation"
            | "details_truncated"
            | "details_original_bytes"
    )
}

fn elide_large_patch_fields(root: &mut Value) {
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        match current {
            Value::Object(map) => {
                for (key, value) in map.iter_mut() {
                    if matches!(key.as_str(), "patch" | "diff") {
                        if let Value::String(text) = value {
                            if text.len() > MAX_INLINE_PATCH_BYTES {
                                let raw_len = text.len();
                                *text = format!("[omitted {raw_len} bytes]");
                                continue;
                            }
                        }
                    }
                    stack.push(value);
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    stack.push(item);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
}

fn cap_nested_strings(root: &mut Value, max_bytes: usize) {
    let mut stack = vec![root];
    while let Some(current) = stack.pop() {
        match current {
            Value::String(text) => truncate_string_in_place(text, max_bytes),
            Value::Object(map) => {
                for value in map.values_mut() {
                    stack.push(value);
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    stack.push(item);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

enum LargestArrayTarget {
    TopLevel(String),
    Nested { parent: String, field: String },
}

fn shrink_largest_payload_array(root_map: &mut serde_json::Map<String, Value>) -> bool {
    let mut best: Option<(usize, LargestArrayTarget)> = None;

    for (key, value) in root_map.iter() {
        if is_protected_metadata_key(key) {
            continue;
        }
        match value {
            Value::Array(items) if !items.is_empty() => {
                let encoded = json_encoded_len(value);
                if best.as_ref().is_none_or(|(size, _)| encoded > *size) {
                    best = Some((encoded, LargestArrayTarget::TopLevel(key.clone())));
                }
            }
            Value::Object(inner) => {
                for (field, field_val) in inner {
                    if let Value::Array(items) = field_val {
                        if !items.is_empty() {
                            let encoded = json_encoded_len(field_val);
                            if best.as_ref().is_none_or(|(size, _)| encoded > *size) {
                                best = Some((
                                    encoded,
                                    LargestArrayTarget::Nested {
                                        parent: key.clone(),
                                        field: field.clone(),
                                    },
                                ));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let Some((_, target)) = best else {
        return false;
    };

    match target {
        LargestArrayTarget::TopLevel(key) => {
            if let Some(Value::Array(items)) = root_map.get_mut(&key) {
                shrink_array_in_place(items);
                return true;
            }
        }
        LargestArrayTarget::Nested { parent, field } => {
            if let Some(Value::Object(inner)) = root_map.get_mut(&parent) {
                if let Some(Value::Array(items)) = inner.get_mut(&field) {
                    shrink_array_in_place(items);
                    return true;
                }
            }
        }
    }
    false
}

fn shrink_array_in_place(items: &mut Vec<Value>) {
    if items.len() <= 1 {
        items.clear();
    } else {
        items.truncate(items.len() / 2);
    }
}

fn find_largest_payload_key(root_map: &serde_json::Map<String, Value>) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for (key, value) in root_map {
        if is_protected_metadata_key(key) {
            continue;
        }
        let encoded = json_encoded_len(value);
        if best.as_ref().is_none_or(|(size, _)| encoded > *size) {
            best = Some((encoded, key.clone()));
        }
    }
    best.map(|(_, key)| key)
}

fn truncate_json_string_in_place(text: &mut String, max_json_bytes: usize) {
    truncate_string_in_place(text, max_json_bytes);
    while serialized_string_len(text) > max_json_bytes {
        let next_cap = text.len().saturating_sub(1).min(text.len() / 2);
        if next_cap == 0 {
            text.clear();
            break;
        }
        truncate_string_in_place(text, next_cap);
    }
}

fn serialized_string_len(text: &str) -> usize {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, text).is_ok() {
        counter.0
    } else {
        usize::MAX
    }
}

fn truncate_string_in_place(text: &mut String, max_bytes: usize) {
    const ELLIPSIS: &str = "…";
    if text.len() <= max_bytes {
        return;
    }
    if max_bytes <= ELLIPSIS.len() {
        let cut = text.floor_char_boundary(max_bytes);
        text.truncate(cut);
        return;
    }
    let body_cap = max_bytes.saturating_sub(ELLIPSIS.len());
    let cut = text.floor_char_boundary(body_cap);
    text.truncate(cut);
    text.push_str(ELLIPSIS);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn bound_details_json_leaves_within_budget_payloads_untouched() {
        let mut details = json!({
            "op": "issue_list",
            "forge": "github",
            "repo": "acme/widget",
            "issues": [{ "number": 1, "title": "small" }]
        });
        let snapshot = details.clone();
        assert!(!bound_details_json(&mut details, 4_096));
        assert_eq!(details, snapshot);
    }

    #[test]
    fn bound_details_json_elides_large_patches_and_enforces_byte_budget() {
        let mut details = json!({
            "op": "pr_get",
            "forge": "github",
            "origin": "https://api.github.com",
            "repo": "acme/widget",
            "files": [
                { "filename": "src/a.rs", "status": "modified", "patch": "a".repeat(20_000) },
                { "filename": "src/b.rs", "status": "modified", "patch": "b".repeat(20_000) }
            ],
            "reviews": [{ "id": 1, "body": "LGTM" }]
        });

        assert!(bound_details_json(&mut details, 2_048));
        assert_eq!(details["details_truncated"], true);
        assert!(json_encoded_len(&details) <= 2_048);
        assert_eq!(details["files"].as_array().unwrap().len(), 2);
        assert_eq!(details["files"][0]["filename"], "src/a.rs");
    }

    #[test]
    fn bound_details_json_truncates_oversized_untrusted_protected_strings_and_drops_huge_objects() {
        let mut details = json!({
            "op": "file_get",
            "forge": "github",
            "origin": "https://api.github.com",
            "repo": "acme/widget",
            "url": format!("https://github.com/{}", "\u{0000}".repeat(5_000)),
            "commit": { "blob": "x".repeat(50_000) }
        });

        assert!(bound_details_json(&mut details, 1_024));
        assert_eq!(details["details_truncated"], true);
        assert!(json_encoded_len(&details) <= 1_024);
        assert!(
            serialized_string_len(details["url"].as_str().unwrap()) <= MAX_PROTECTED_STRING_BYTES
        );
    }
}
