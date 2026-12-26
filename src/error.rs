//! Typed errors and credential-scrubbing helpers for `oms-tool-forge` (`CS-54`, `CS-56`, `R19`).

use std::{borrow::Cow, collections::BTreeMap, fmt};

use oms_contracts::ContractError;
use oms_provider_support::{REDACTED_CREDENTIAL, scrub_error_message, scrub_raw_body_excerpt};
use oms_sdk::SdkError;
use thiserror::Error;
use url::Url;

use crate::types::ForgeKind;

/// Category of host, origin, path, or SSRF validation failure enforced fail-closed before I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForgeHostViolationKind {
    /// Scheme is not permitted (`https` required by default; non-HTTP(S) always forbidden).
    DisallowedScheme,
    /// Embedded credentials (`user:pass@host`) in URL authority.
    EmbeddedUserinfo,
    /// Missing or syntactically invalid host, port, or URL authority.
    InvalidAuthority,
    /// Target origin is not present in the configured `ForgeOriginPolicy` allowlist.
    OriginNotAllowed,
    /// Target request path escapes the configured API path prefix.
    PathOutsideApiPrefix,
    /// Request path contains traversal segments (`..`, `%2e`, `%5c`, or control bytes).
    PathTraversal,
    /// Internal or cloud metadata hostname is blocked.
    BlockedHostname,
    /// Loopback IP address (`127.0.0.0/8`, `::1`) is blocked.
    LoopbackAddress,
    /// Private RFC 1918 or IPv6 unique-local address is blocked.
    PrivateAddress,
    /// Link-local or cloud metadata address (`169.254.0.0/16`, `100.100.100.200`, `fe80::/10`,
    /// `fd00:ec2::254`) is blocked.
    LinkLocalOrMetadata,
    /// Carrier-grade NAT range (`100.64.0.0/10`) is blocked.
    CgnatAddress,
    /// Multicast IP address (`224.0.0.0/4`, `ff00::/8`) is blocked.
    MulticastAddress,
    /// Unspecified IP address (`0.0.0.0/8`, `::`) is blocked.
    UnspecifiedAddress,
    /// Reserved, broadcast, documentation, or benchmarking IP range is blocked.
    ReservedAddress,
    /// IPv4-mapped, IPv4-translated, NAT64, 6to4, or Teredo IPv6 bypass is blocked.
    Ipv4MappedIpv6Bypass,
    /// DNS resolution failed or returned zero addresses.
    DnsResolutionFailed,
}

impl fmt::Display for ForgeHostViolationKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::DisallowedScheme => "disallowed_scheme",
            Self::EmbeddedUserinfo => "embedded_userinfo",
            Self::InvalidAuthority => "invalid_authority",
            Self::OriginNotAllowed => "origin_not_allowed",
            Self::PathOutsideApiPrefix => "path_outside_api_prefix",
            Self::PathTraversal => "path_traversal",
            Self::BlockedHostname => "blocked_hostname",
            Self::LoopbackAddress => "loopback_address",
            Self::PrivateAddress => "private_address",
            Self::LinkLocalOrMetadata => "link_local_or_metadata",
            Self::CgnatAddress => "cgnat_address",
            Self::MulticastAddress => "multicast_address",
            Self::UnspecifiedAddress => "unspecified_address",
            Self::ReservedAddress => "reserved_address",
            Self::Ipv4MappedIpv6Bypass => "ipv4_mapped_ipv6_bypass",
            Self::DnsResolutionFailed => "dns_resolution_failed",
        };
        formatter.write_str(label)
    }
}

/// Typed errors returned by `oms-tool-forge` origin guards, transports, and forge operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ForgeError {
    /// Host, origin allowlist, path containment, or SSRF guard blocked a request.
    #[error("forge origin denied ({kind}): {detail}")]
    OriginDenied {
        kind: ForgeHostViolationKind,
        detail: String,
    },

    /// HTTP redirect was rejected under `RedirectPolicy::DenyAll`.
    #[error("forge HTTP redirect denied: {0}")]
    RedirectDenied(String),

    /// Caller supplied invalid or missing arguments.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Requested repository, issue, pull/merge request, file, commit, or CI object was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Upstream forge API returned a non-2xx HTTP status (always credential-scrubbed).
    #[error("{forge} API returned HTTP {status}: {detail}")]
    ApiStatus {
        forge: ForgeKind,
        status: u16,
        retry_after_ms: Option<u64>,
        detail: String,
    },

    /// Upstream response payload was malformed or exceeded a structural/byte bound.
    #[error("malformed forge response: {0}")]
    MalformedResponse(String),

    /// Underlying HTTP transport or broker connection error (always credential-scrubbed).
    #[error("forge transport error: {0}")]
    Transport(String),

    /// Request or DNS lookup exceeded its configured timeout.
    #[error("forge request timed out: {0}")]
    TimedOut(String),

    /// Cooperative cancellation was triggered before or during execution.
    #[error("forge operation cancelled: {0}")]
    Cancelled(String),

    /// Underlying OMS contract error.
    #[error("contract error: {0}")]
    Contract(#[from] ContractError),

    /// Underlying OMS SDK or credential broker error.
    #[error("SDK broker error: {0}")]
    Sdk(#[from] SdkError),
}

impl ForgeError {
    /// Construct a credential-scrubbed [`ForgeError::InvalidArgument`].
    pub fn invalid_argument(detail: impl Into<String>) -> Self {
        Self::InvalidArgument(scrub_forge_error_message(&detail.into()))
    }

    /// Construct a credential-scrubbed [`ForgeError::NotFound`].
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::NotFound(scrub_forge_error_message(&detail.into()))
    }

    /// Construct a credential-scrubbed [`ForgeError::OriginDenied`].
    pub fn origin_denied(kind: ForgeHostViolationKind, detail: impl Into<String>) -> Self {
        Self::OriginDenied {
            kind,
            detail: scrub_forge_error_message(&detail.into()),
        }
    }

    /// Construct a credential-scrubbed [`ForgeError::RedirectDenied`].
    pub fn redirect_denied(detail: impl Into<String>) -> Self {
        Self::RedirectDenied(scrub_forge_error_message(&detail.into()))
    }

    /// Construct a credential-scrubbed [`ForgeError::Transport`].
    pub fn transport(detail: impl Into<String>) -> Self {
        Self::Transport(scrub_forge_error_message(&detail.into()))
    }

    /// Construct a credential-scrubbed [`ForgeError::ApiStatus`].
    pub fn api_status(
        forge: ForgeKind,
        status: u16,
        retry_after_ms: Option<u64>,
        detail: impl Into<String>,
    ) -> Self {
        Self::ApiStatus {
            forge,
            status,
            retry_after_ms,
            detail: scrub_forge_error_message(&detail.into()),
        }
    }

    /// Extract the HTTP status code carried by this error, if any.
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::ApiStatus { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl From<ForgeError> for SdkError {
    fn from(error: ForgeError) -> Self {
        match error {
            ForgeError::OriginDenied { kind, detail } => Self::CapabilityDenied(
                scrub_forge_error_message(&format!("forge origin denied ({kind}): {detail}")),
            ),
            ForgeError::RedirectDenied(reason) => {
                Self::CapabilityDenied(scrub_forge_error_message(&reason))
            }
            ForgeError::InvalidArgument(reason) => {
                Self::InvalidArgument(scrub_forge_error_message(&reason))
            }
            ForgeError::NotFound(reason) => Self::NotFound(scrub_forge_error_message(&reason)),
            ForgeError::ApiStatus {
                forge,
                status: 404,
                detail,
                ..
            } => Self::NotFound(scrub_forge_error_message(&format!(
                "{forge} resource not found (HTTP 404): {detail}"
            ))),
            ForgeError::ApiStatus {
                forge,
                status: status @ (401 | 403),
                detail,
                ..
            } => Self::CapabilityDenied(scrub_forge_error_message(&format!(
                "{forge} API denied (HTTP {status}): {detail}"
            ))),
            ForgeError::TimedOut(reason) => Self::TimedOut(scrub_forge_error_message(&reason)),
            ForgeError::Cancelled(reason) => Self::Cancelled(scrub_forge_error_message(&reason)),
            ForgeError::Contract(contract_err) => Self::Contract(contract_err),
            ForgeError::Sdk(sdk_err) => sdk_err,
            other => Self::Internal(scrub_forge_error_message(&other.to_string())),
        }
    }
}

/// Forge token prefixes paired with the minimum trailing token bytes required to match.
const FORGE_TOKEN_PREFIXES: &[(&[u8], usize)] = &[
    (b"github_pat_", 4),
    (b"ghp_", 4),
    (b"gho_", 4),
    (b"ghu_", 4),
    (b"ghs_", 4),
    (b"ghr_", 4),
    (b"glpat-", 4),
    (b"glrt-", 4),
    (b"gldt-", 4),
    (b"glcbt-", 4),
    (b"glsoat-", 4),
    (b"glimt-", 4),
    (b"gloas-", 4),
    (b"glagent-", 4),
];

const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "private-token",
    "job-token",
    "deploy-token",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
];

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "private_token",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "token",
    "auth",
    "auth_token",
    "authorization",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "job_token",
];

const NAMED_FORGE_SECRET_KEYS: &[&[u8]] = &[
    b"private-token",
    b"private_token",
    b"authorization",
    b"proxy-authorization",
    b"job-token",
    b"job_token",
    b"deploy-token",
    b"access_token",
    b"access-token",
    b"refresh_token",
    b"refresh-token",
    b"client_secret",
    b"cookie",
    b"set-cookie",
];

const EQ_ONLY_FORGE_SECRET_KEYS: &[&[u8]] = &[
    b"auth_token",
    b"auth-token",
    b"token",
    b"password",
    b"passwd",
    b"pwd",
    b"secret",
];

const MAX_FORGE_SCRUB_SCAN_BYTES: usize = 8 * 1024;

/// Returns `true` if `header_name` carries credentials and must be redacted/forbidden from caller maps.
pub(crate) fn is_sensitive_header_name(header_name: &str) -> bool {
    SENSITIVE_HEADER_NAMES
        .iter()
        .any(|sensitive| header_name.eq_ignore_ascii_case(sensitive))
}

/// Redact sensitive headers from a map for safe `Debug` output (`CS-54`).
pub(crate) fn redact_header_map_for_debug(
    headers: &BTreeMap<String, String>,
) -> Vec<(&str, Cow<'_, str>)> {
    headers
        .iter()
        .map(|(name, value)| {
            let safe_value = if is_sensitive_header_name(name) {
                Cow::Borrowed("<REDACTED>")
            } else {
                Cow::Owned(scrub_forge_error_message(value))
            };
            (name.as_str(), safe_value)
        })
        .collect()
}

/// Scrub forge tokens, auth headers, and URL userinfo from error text (`CS-54`, `CS-56`).
pub fn scrub_forge_error_message(raw: &str) -> String {
    let scan_end = raw.floor_char_boundary(raw.len().min(MAX_FORGE_SCRUB_SCAN_BYTES));
    let prefix = raw.get(..scan_end).unwrap_or_default();
    let forge_scrubbed = scrub_forge_secrets(prefix);
    scrub_error_message(&forge_scrubbed)
}

/// Scrub forge tokens and credentials from a bounded raw HTTP error response body excerpt.
pub fn scrub_forge_body_excerpt(body: &[u8]) -> String {
    let trimmed = body.trim_ascii_start();
    let head = trimmed
        .get(..=MAX_FORGE_SCRUB_SCAN_BYTES)
        .unwrap_or(trimmed);
    let lossy = String::from_utf8_lossy(head);
    let forge_scrubbed = scrub_forge_secrets(lossy.trim());
    scrub_raw_body_excerpt(forge_scrubbed.as_bytes())
}

/// Scrub credentials and sensitive query parameters from a URL string for safe diagnostics (`CS-54`).
pub fn scrub_url_for_display(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return scrub_forge_error_message(raw);
    };
    if (!parsed.username().is_empty() || parsed.password().is_some())
        && (parsed.set_username("").is_err() || parsed.set_password(None).is_err())
    {
        return scrub_forge_error_message(raw);
    }
    if parsed.query().is_some() {
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(key, value)| {
                let is_sensitive = SENSITIVE_QUERY_KEYS
                    .iter()
                    .any(|sensitive| key.eq_ignore_ascii_case(sensitive));
                let safe_val = if is_sensitive {
                    REDACTED_CREDENTIAL.to_owned()
                } else {
                    scrub_forge_secrets(&value)
                };
                (key.into_owned(), safe_val)
            })
            .collect();
        parsed.set_query(None);
        {
            let mut serializer = parsed.query_pairs_mut();
            for (key, value) in pairs {
                serializer.append_pair(&key, &value);
            }
        }
    }
    scrub_forge_secrets(parsed.as_str())
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'_' | b'.' | b'+' | b'/' | b'=' | b'~' | b'*' | b':'
        )
}

fn scan_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while bytes.get(end).is_some_and(|&byte| is_token_byte(byte)) {
        end = end.saturating_add(1);
    }
    while end > start
        && bytes
            .get(end.saturating_sub(1))
            .is_some_and(|&byte| matches!(byte, b'.' | b',' | b';' | b':'))
    {
        end = end.saturating_sub(1);
    }
    end
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}

fn skip_spaces(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos = pos.saturating_add(1);
    }
    pos
}

fn skip_optional_quote(bytes: &[u8], start: usize) -> usize {
    let mut pos = start;
    while bytes.get(pos) == Some(&b'\\') {
        pos = pos.saturating_add(1);
    }
    if matches!(bytes.get(pos), Some(b'"' | b'\'')) {
        pos.saturating_add(1)
    } else {
        start
    }
}

fn match_auth_scheme(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    const SCHEMES: &[&[u8]] = &[b"bearer", b"basic", b"token"];
    let rest = bytes.get(start..)?;
    let scheme = SCHEMES
        .iter()
        .find(|candidate| starts_with_ignore_ascii_case(rest, candidate))?;
    let after_scheme = start.saturating_add(scheme.len());
    let token_start = skip_spaces(bytes, after_scheme);
    if token_start == after_scheme {
        return None;
    }
    let token_end = scan_token_end(bytes, token_start);
    (token_end > token_start).then_some((token_start, token_end))
}

fn match_named_forge_secret(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let rest = bytes.get(start..)?;
    let (key_len, allow_colon) = if let Some(key) = NAMED_FORGE_SECRET_KEYS
        .iter()
        .find(|candidate| starts_with_ignore_ascii_case(rest, candidate))
    {
        (key.len(), true)
    } else {
        let key = EQ_ONLY_FORGE_SECRET_KEYS
            .iter()
            .find(|candidate| starts_with_ignore_ascii_case(rest, candidate))?;
        (key.len(), false)
    };
    let sep_pos = skip_spaces(
        bytes,
        skip_optional_quote(bytes, start.saturating_add(key_len)),
    );
    let sep = *bytes.get(sep_pos)?;
    if sep != b'=' && !(allow_colon && sep == b':') {
        return None;
    }
    let value_start = skip_optional_quote(bytes, skip_spaces(bytes, sep_pos.saturating_add(1)));
    if let Some(scheme_span) = match_auth_scheme(bytes, value_start) {
        return Some(scheme_span);
    }
    let value_end = scan_token_end(bytes, value_start);
    (value_end > value_start).then_some((value_start, value_end))
}

fn match_prefixed_forge_token(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = bytes.get(start..)?;
    let (prefix, min_len) = FORGE_TOKEN_PREFIXES
        .iter()
        .find(|(prefix, _)| rest.starts_with(prefix))?;
    let value_start = start.saturating_add(prefix.len());
    let value_end = scan_token_end(bytes, value_start);
    (value_end.saturating_sub(value_start) >= *min_len).then_some(value_end)
}

fn match_embedded_url_userinfo(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let rest = bytes.get(start..)?;
    if !rest.starts_with(b"://") {
        return None;
    }
    let authority_start = start.saturating_add(3);
    let mut scan = authority_start;
    let mut at_pos = None;
    while let Some(&byte) = bytes.get(scan) {
        if matches!(
            byte,
            b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\''
        ) {
            break;
        }
        if byte == b'@' {
            at_pos = Some(scan);
            break;
        }
        scan = scan.saturating_add(1);
    }
    let userinfo_end = at_pos?;
    (userinfo_end > authority_start).then_some((authority_start, userinfo_end))
}

fn scrub_forge_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while let Some(ch) = input.get(pos..).and_then(|rest| rest.chars().next()) {
        if let Some((userinfo_start, userinfo_end)) = match_embedded_url_userinfo(bytes, pos) {
            out.push_str(input.get(pos..userinfo_start).unwrap_or_default());
            out.push_str(REDACTED_CREDENTIAL);
            pos = userinfo_end;
            continue;
        }

        let prev = pos
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .copied();
        let at_prefix_boundary = prev.is_none_or(|byte| !byte.is_ascii_alphanumeric());
        let at_word_boundary = at_prefix_boundary && !matches!(prev, Some(b'_' | b'-'));

        let mut matched = None;
        if at_word_boundary {
            matched =
                match_named_forge_secret(bytes, pos).or_else(|| match_auth_scheme(bytes, pos));
        }
        if matched.is_none() && at_prefix_boundary {
            matched = match_prefixed_forge_token(bytes, pos).map(|end| (pos, end));
        }

        if let Some((secret_start, secret_end)) = matched {
            out.push_str(input.get(pos..secret_start).unwrap_or_default());
            out.push_str(REDACTED_CREDENTIAL);
            pos = secret_end;
        } else {
            out.push(ch);
            pos = pos.saturating_add(ch.len_utf8());
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_forge_error_message_redacts_github_gitlab_tokens_headers_and_userinfo() {
        let sample = concat!(
            "failed calling https://alice:supersecret@ghe.example.com/api/v3 ",
            "with PRIVATE-TOKEN: glpat-AbCdEf1234567890 ",
            "and token ghp_1234567890abcdef123456 ",
            "and github_pat_11ABC_secretvalue999 ",
            "and Authorization: Bearer glrt-xyz987654321"
        );
        let scrubbed = scrub_forge_error_message(sample);
        assert!(!scrubbed.contains("supersecret"), "{scrubbed}");
        assert!(!scrubbed.contains("glpat-"), "{scrubbed}");
        assert!(!scrubbed.contains("ghp_"), "{scrubbed}");
        assert!(!scrubbed.contains("github_pat_"), "{scrubbed}");
        assert!(!scrubbed.contains("glrt-"), "{scrubbed}");
        assert!(scrubbed.contains(REDACTED_CREDENTIAL), "{scrubbed}");
    }

    #[test]
    fn scrub_url_for_display_redacts_userinfo_and_sensitive_query_params() {
        let url = "https://user:pass@gitlab.example.com/api/v4/projects?private_token=glpat-secret123&page=2";
        let scrubbed = scrub_url_for_display(url);
        assert!(!scrubbed.contains("user:pass"), "{scrubbed}");
        assert!(!scrubbed.contains("glpat-secret123"), "{scrubbed}");
        assert!(scrubbed.contains("page=2"), "{scrubbed}");
    }
}
