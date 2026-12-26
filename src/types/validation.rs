//! URL path-segment encoding and strict argument validation helpers for forge identifiers.

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use crate::error::ForgeError;

/// Strict URL path-segment percent-encoding set (RFC 3986 unreserved characters left unencoded).
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Percent-encode a single URL path segment (encodes `/` as `%2F` as required by GitLab API v4).
pub(crate) fn encode_path_segment(segment: &str) -> String {
    utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Validate a single Git reference (commit SHA, branch name, or tag) before interpolating it into
/// a URL path segment.
///
/// Rejects empty/oversized values, control bytes, whitespace, backslashes, query/fragment
/// delimiters, leading/trailing/empty slashes, `.` / `..` traversal segments (and any `..`), and
/// percent-encoded traversal sequences (`%2e`, `%2f`, `%5c`, `%00`).
pub(crate) fn validate_git_ref(raw: &str) -> Result<&str, ForgeError> {
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(ForgeError::invalid_argument(format!(
            "invalid git `ref` `{raw}`: must not contain control bytes"
        )));
    }
    let git_ref = raw.trim();
    if git_ref.is_empty() || git_ref.len() > 512 {
        return Err(ForgeError::invalid_argument(
            "`ref` must be between 1 and 512 characters",
        ));
    }
    if git_ref
        .bytes()
        .any(|byte| byte <= 0x20 || matches!(byte, b'\\' | b'?' | b'#'))
    {
        return Err(ForgeError::invalid_argument(format!(
            "invalid git `ref` `{git_ref}`: contains whitespace or forbidden path characters"
        )));
    }
    if git_ref.starts_with('/') || git_ref.ends_with('/') || git_ref.contains("//") {
        return Err(ForgeError::invalid_argument(format!(
            "invalid git `ref` `{git_ref}`: must not contain leading, trailing, or empty slash segments"
        )));
    }
    let lower = git_ref.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return Err(ForgeError::invalid_argument(format!(
            "invalid git `ref` `{git_ref}`: must not contain percent-encoded traversal or separator characters"
        )));
    }
    if git_ref.contains("..")
        || git_ref
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return Err(ForgeError::invalid_argument(format!(
            "invalid git `ref` `{git_ref}`: must not contain `.` or `..` traversal segments"
        )));
    }
    Ok(git_ref)
}

/// Validate a GitLab discussion identifier before interpolating it into a URL path segment.
///
/// Rejects control bytes, empty/oversized values, path separators, traversal segments, and any
/// character outside `[A-Za-z0-9_-]`.
pub(crate) fn validate_gitlab_discussion_id(raw: &str) -> Result<&str, ForgeError> {
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(ForgeError::invalid_argument(format!(
            "invalid GitLab `discussion_id` `{raw}`: must not contain control bytes"
        )));
    }
    let discussion_id = raw.trim();
    if discussion_id.is_empty() || discussion_id.len() > 255 {
        return Err(ForgeError::invalid_argument(
            "`discussion_id` must be between 1 and 255 characters",
        ));
    }
    if discussion_id
        .bytes()
        .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    {
        return Err(ForgeError::invalid_argument(format!(
            "invalid GitLab `discussion_id` `{discussion_id}`: expected ASCII alphanumeric, `-`, or `_` characters only"
        )));
    }
    Ok(discussion_id)
}

pub(super) fn looks_like_host(segment: &str) -> bool {
    segment.contains('.') || segment.contains(':') || segment.eq_ignore_ascii_case("localhost")
}

pub(super) fn validate_repo_segment(segment: &str, label: &str) -> Result<(), ForgeError> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(ForgeError::invalid_argument(format!(
            "{label} `{segment}` is invalid"
        )));
    }
    if segment.len() > 255 {
        return Err(ForgeError::invalid_argument(format!(
            "{label} exceeds maximum length of 255 bytes"
        )));
    }
    let valid = segment
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if !valid {
        return Err(ForgeError::invalid_argument(format!(
            "{label} `{segment}` contains unsupported characters"
        )));
    }
    Ok(())
}

pub(super) fn validate_host_token(host: &str) -> Result<(), ForgeError> {
    if host.is_empty() || host.len() > 255 {
        return Err(ForgeError::invalid_argument(
            "forge host must be between 1 and 255 characters",
        ));
    }
    if host == "."
        || host == ".."
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err(ForgeError::invalid_argument(format!(
            "forge host `{host}` is invalid"
        )));
    }
    let valid_chars = host.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':' | b'[' | b']')
    });
    if !valid_chars || !host.bytes().any(|byte| byte.is_ascii_alphanumeric()) {
        return Err(ForgeError::invalid_argument(format!(
            "forge host `{host}` contains forbidden characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_ref_and_discussion_id_validation_accepts_valid_values_and_rejects_traversal_and_controls()
     {
        for valid_ref in [
            "main",
            "1234567890abcdef1234567890abcdef12345678",
            "feat/forge-tools",
            "release/v1.2.3-rc.1+build.42",
            "refs/heads/main",
            "HEAD~1",
            "HEAD^2",
            "  main  ",
        ] {
            assert_eq!(validate_git_ref(valid_ref).unwrap(), valid_ref.trim());
        }

        for invalid_ref in [
            "",
            "   ",
            ".",
            "..",
            "../../../../admin",
            "feat/../admin",
            "feat/./admin",
            "foo..bar",
            "..%2F..%2Fadmin",
            "..%2fadmin",
            "%2e%2e%2fadmin",
            "%5cadmin",
            "main%00",
            "main\r\n",
            "main\n",
            "main\0",
            "main\x1b[31m",
            "main\tbranch",
            "main branch",
            "main\\..\\admin",
            "/admin",
            "admin/",
            "feat//branch",
            "main?foo=bar",
            "main#frag",
        ] {
            assert!(
                validate_git_ref(invalid_ref).is_err(),
                "expected validate_git_ref to reject `{invalid_ref:?}`"
            );
        }

        let oversized_ref = "a".repeat(513);
        assert!(validate_git_ref(&oversized_ref).is_err());

        let secret_ref = "ghp_SecretRefToken123456/../admin";
        let ref_err = validate_git_ref(secret_ref).unwrap_err().to_string();
        assert!(!ref_err.contains("ghp_SecretRefToken123456"), "{ref_err}");

        for valid_disc in [
            "6a9c1750b37d513a43987b574953fceb50b03ce7",
            "disc12345678",
            "disc_1-alpha",
            "  disc_2  ",
        ] {
            assert_eq!(
                validate_gitlab_discussion_id(valid_disc).unwrap(),
                valid_disc.trim()
            );
        }

        for invalid_disc in [
            "",
            "   ",
            ".",
            "..",
            "../../../../admin",
            "..%2F..%2Fadmin",
            "disc/1",
            "disc\\1",
            "disc.1",
            "disc\r\n",
            "disc\0",
            "disc 1",
            "disc?x=1",
            "disc#frag",
        ] {
            assert!(
                validate_gitlab_discussion_id(invalid_disc).is_err(),
                "expected validate_gitlab_discussion_id to reject `{invalid_disc:?}`"
            );
        }

        let oversized_disc = "d".repeat(256);
        assert!(validate_gitlab_discussion_id(&oversized_disc).is_err());

        let secret_disc = "glpat-SecretDiscToken123456/../../admin";
        let disc_err = validate_gitlab_discussion_id(secret_disc)
            .unwrap_err()
            .to_string();
        assert!(
            !disc_err.contains("glpat-SecretDiscToken123456"),
            "{disc_err}"
        );
    }
}
