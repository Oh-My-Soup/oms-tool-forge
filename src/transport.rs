//! Brokered HTTP transport for `oms-tool-forge` (`R19`, `RedirectPolicy::DenyAll`,
//! `oms-provider-support::retry`, `reqwest` with `rustls-tls`).
//!
//! Security & reliability guarantees:
//! - Every outbound URL is validated fail-closed through [`ForgeOriginPolicy`] before every attempt
//!   and dispatched strictly through [`HttpCredentialBroker::execute_http_pinned`] with the
//!   validated [`ValidatedForgeTarget::pinned_addrs`] (failing closed if pinning is unavailable or
//!   `pinned_addrs` is empty, preventing post-validation DNS rebinding).
//! - Caller-supplied credential headers (`authorization`, `private-token`, `cookie`, etc.) are
//!   rejected fail-closed so secrets enter ONLY through [`oms_sdk::HttpCredentialBroker`] /
//!   [`oms_security_runtime::ScopedHttpCredentialBroker`].
//! - Every brokered request specifies [`RedirectPolicy::DenyAll`]; any 3xx reply or nonzero
//!   `redirect_count` is also rejected defensively after receipt.
//! - Idempotent reads (`GET`, `HEAD`) retry transient HTTP statuses (`408`, `424`, `429`, `500`,
//!   `502`, `503`, `504`, `529`) via [`oms_provider_support::retry`] honoring `Retry-After` and
//!   cooperative cancellation; mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) never auto-retry.

use std::{collections::BTreeMap, fmt, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy};
use oms_provider_support::retry::{
    PreDeltaAttemptOutcome, PreDeltaRetryError, RetryPolicy, RetryableHttpOutcome,
    classify_http_response, execute_pre_delta_with_retry,
};
use oms_sdk::{CancelSignal, Clock, HttpCredentialBroker, SdkError, SystemClock};
use oms_security_runtime::ScopedHttpCredentialBroker;
use reqwest::{
    Method,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{HeaderName, HeaderValue},
};
use url::Url;

use crate::{
    error::{
        ForgeError, ForgeHostViolationKind, is_sensitive_header_name, redact_header_map_for_debug,
        scrub_forge_body_excerpt, scrub_forge_error_message, scrub_url_for_display,
    },
    origin::{ForgeOriginPolicy, ValidatedForgeTarget},
    types::{
        DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT_MS, ForgeFencingEpochs, ForgeKind,
        HARD_MAX_REQUEST_TIMEOUT_MS, HARD_MAX_RESPONSE_BYTES, SecretBinding,
    },
};

/// Supported HTTP methods for GitHub and GitLab REST APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForgeHttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl ForgeHttpMethod {
    /// Upper-case HTTP method verb.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    /// Returns `true` only for safe idempotent read methods (`GET`, `HEAD`) eligible for
    /// bounded pre-delta retries (`R9`, `R13`).
    pub const fn is_retry_safe(self) -> bool {
        matches!(self, Self::Get | Self::Head)
    }

    const fn to_reqwest(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Head => Method::HEAD,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Patch => Method::PATCH,
            Self::Delete => Method::DELETE,
        }
    }
}

/// Outbound forge HTTP request carrying only an opaque [`SecretBinding`] (`R19`).
#[derive(Clone)]
pub struct ForgeRequest {
    pub method: ForgeHttpMethod,
    pub url: Url,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub secret: Option<SecretBinding>,
    pub timeout_ms: u64,
    pub epochs: ForgeFencingEpochs,
}

impl fmt::Debug for ForgeRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers = redact_header_map_for_debug(&self.headers);
        let safe_url = scrub_url_for_display(self.url.as_str());
        formatter
            .debug_struct("ForgeRequest")
            .field("method", &self.method)
            .field("url", &safe_url)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .field("secret", &self.secret)
            .field("timeout_ms", &self.timeout_ms)
            .field("epochs", &self.epochs)
            .finish()
    }
}

/// Normalized HTTP response returned by [`ForgeTransport::send`].
#[derive(Clone)]
pub struct ForgeResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub final_url: String,
}

impl fmt::Debug for ForgeResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers = redact_header_map_for_debug(&self.headers);
        let safe_url = scrub_url_for_display(&self.final_url);
        formatter
            .debug_struct("ForgeResponse")
            .field("status", &self.status)
            .field("headers", &safe_headers)
            .field("body_len", &self.body.len())
            .field("final_url", &safe_url)
            .finish()
    }
}

impl ForgeResponse {
    /// Look up a response header value ASCII case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, val)| val.as_str())
    }
}

/// Injectable async sleeper for retry backoff so unit and integration tests run instantaneously.
#[async_trait]
pub trait RetrySleeper: Send + Sync + fmt::Debug {
    /// Sleep for `delay`.
    async fn sleep(&self, delay: Duration);
}

/// Production [`RetrySleeper`] backed by [`tokio::time::sleep`].
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioRetrySleeper;

#[async_trait]
impl RetrySleeper for TokioRetrySleeper {
    async fn sleep(&self, delay: Duration) {
        tokio::time::sleep(delay).await;
    }
}

/// Instant no-op [`RetrySleeper`] for deterministic offline retry tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct InstantRetrySleeper;

#[async_trait]
impl RetrySleeper for InstantRetrySleeper {
    async fn sleep(&self, _delay: Duration) {}
}

struct PinnedDnsResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let requested = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let expected = self.expected_host.clone();
        let addrs = self.addrs.clone();
        Box::pin(async move {
            if requested != expected {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "pinned DNS resolver refused unexpected host `{requested}` (expected `{expected}`)"
                    ),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let boxed: Addrs = Box::new(addrs.into_iter());
            Ok(boxed)
        })
    }
}

/// Keyless-only [`HttpCredentialBroker`] backed directly by `reqwest` (`rustls-tls`) with
/// `Policy::none()`, `no_proxy()`, pinned DNS, and a hard response byte cap.
///
/// Any request specifying `secret_handle: Some(_)` fails closed with [`SdkError::CapabilityDenied`].
#[derive(Debug, Clone)]
pub struct ReqwestKeylessBroker {
    origin_policy: ForgeOriginPolicy,
    max_response_bytes: usize,
}

impl ReqwestKeylessBroker {
    /// Construct a keyless `reqwest` (`rustls-tls`) broker bound to `origin_policy`.
    pub fn new(origin_policy: ForgeOriginPolicy, max_response_bytes: usize) -> Self {
        Self {
            origin_policy,
            max_response_bytes: max_response_bytes.clamp(1, HARD_MAX_RESPONSE_BYTES),
        }
    }

    /// Configured maximum response body size in bytes (`CS-37`).
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    fn validate_keyless_request(req: &HttpBrokerRequest) -> Result<(), SdkError> {
        if let Some(handle) = &req.secret_handle {
            return Err(SdkError::CapabilityDenied(format!(
                "credential broker required to inject secret handle `{handle}`"
            )));
        }
        if req.redirect_policy != RedirectPolicy::DenyAll {
            return Err(SdkError::CapabilityDenied(
                "forge transport permits only RedirectPolicy::DenyAll".to_owned(),
            ));
        }
        Ok(())
    }

    fn parse_request_url(raw_url: &str) -> Result<Url, SdkError> {
        Url::parse(raw_url).map_err(|error| {
            SdkError::InvalidArgument(scrub_forge_error_message(&format!(
                "invalid forge request URL: {error}"
            )))
        })
    }

    async fn execute_validated_pinned(
        &self,
        req: HttpBrokerRequest,
        validated: ValidatedForgeTarget,
    ) -> Result<HttpBrokerResponse, SdkError> {
        if validated.pinned_addrs.is_empty() {
            return Err(SdkError::InvalidArgument(
                "execute_http_pinned requires at least one pinned socket address".to_owned(),
            ));
        }

        let method = parse_reqwest_method(&req.method)?;
        let is_head_request = method == Method::HEAD;
        let timeout_ms = if req.timeout_ms == 0 {
            DEFAULT_REQUEST_TIMEOUT_MS
        } else {
            req.timeout_ms.min(HARD_MAX_REQUEST_TIMEOUT_MS)
        };
        let timeout = Duration::from_millis(timeout_ms);

        let resolver = Arc::new(PinnedDnsResolver {
            expected_host: validated
                .host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            addrs: validated.pinned_addrs,
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(resolver)
            .timeout(timeout)
            .build()
            .map_err(|error| {
                SdkError::Internal(scrub_forge_error_message(&format!(
                    "failed to build rustls-tls reqwest client: {error}"
                )))
            })?;

        let mut builder = client.request(method, validated.url.clone());
        for (raw_name, raw_val) in &req.headers {
            if is_sensitive_header_name(raw_name)
                || raw_name.eq_ignore_ascii_case("host")
                || raw_name.eq_ignore_ascii_case("content-length")
                || raw_name.eq_ignore_ascii_case("transfer-encoding")
            {
                return Err(SdkError::CapabilityDenied(format!(
                    "caller-supplied header `{raw_name}` is forbidden"
                )));
            }
            let header_name = HeaderName::from_bytes(raw_name.as_bytes()).map_err(|error| {
                SdkError::InvalidArgument(scrub_forge_error_message(&format!(
                    "invalid header name `{raw_name}`: {error}"
                )))
            })?;
            let header_value = HeaderValue::from_str(raw_val).map_err(|error| {
                SdkError::InvalidArgument(scrub_forge_error_message(&format!(
                    "invalid header value for `{raw_name}`: {error}"
                )))
            })?;
            builder = builder.header(header_name, header_value);
        }
        if !req.body.is_empty() {
            builder = builder.body(req.body);
        }

        let mut response = builder.send().await.map_err(|error| {
            let message = scrub_forge_error_message(&format!(
                "forge HTTP transport error for {}: {error}",
                validated.canonical_origin
            ));
            if error.is_timeout() {
                SdkError::TimedOut(message)
            } else if error.is_connect() || error.is_builder() {
                SdkError::Internal(message)
            } else {
                SdkError::connection_lost(message)
            }
        })?;

        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Err(SdkError::CapabilityDenied(
                "HTTP redirect denied by RedirectPolicy::DenyAll".to_owned(),
            ));
        }

        let mut headers = BTreeMap::new();
        for (name, value) in response.headers() {
            let text = String::from_utf8_lossy(value.as_bytes());
            headers
                .entry(name.as_str().to_owned())
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&text);
                })
                .or_insert_with(|| text.into_owned());
        }

        if !is_head_request {
            if let Some(content_len) = response.content_length() {
                let exceeds = match usize::try_from(content_len) {
                    Ok(len) => len > self.max_response_bytes,
                    Err(_) => true,
                };
                if exceeds {
                    return Err(SdkError::Internal(format!(
                        "forge HTTP response exceeded limit of {} bytes (Content-Length: {content_len})",
                        self.max_response_bytes
                    )));
                }
            }
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            let message =
                scrub_forge_error_message(&format!("failed reading forge response body: {error}"));
            if error.is_timeout() {
                SdkError::TimedOut(message)
            } else {
                SdkError::connection_lost(message)
            }
        })? {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(SdkError::Internal(format!(
                    "forge HTTP response exceeded limit of {} bytes",
                    self.max_response_bytes
                )));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(HttpBrokerResponse {
            status,
            headers,
            body,
            final_url: validated.url.to_string(),
            redirect_count: 0,
        })
    }
}

#[async_trait]
impl HttpCredentialBroker for ReqwestKeylessBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Self::validate_keyless_request(&req)?;
        let parsed_url = Self::parse_request_url(&req.url)?;
        let validated = self
            .origin_policy
            .validate_and_resolve(&parsed_url)
            .await
            .map_err(SdkError::from)?;
        self.execute_validated_pinned(req, validated).await
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        Self::validate_keyless_request(&req)?;
        if pinned_addrs.is_empty() {
            return Err(SdkError::InvalidArgument(
                "execute_http_pinned requires at least one pinned socket address".to_owned(),
            ));
        }
        let parsed_url = Self::parse_request_url(&req.url)?;
        let validated = self
            .origin_policy
            .validate_with_pinned_addrs(&parsed_url, pinned_addrs)
            .map_err(SdkError::from)?;
        self.execute_validated_pinned(req, validated).await
    }
}

fn parse_reqwest_method(raw: &str) -> Result<Method, SdkError> {
    match raw {
        "GET" => Ok(ForgeHttpMethod::Get.to_reqwest()),
        "HEAD" => Ok(ForgeHttpMethod::Head.to_reqwest()),
        "POST" => Ok(ForgeHttpMethod::Post.to_reqwest()),
        "PUT" => Ok(ForgeHttpMethod::Put.to_reqwest()),
        "PATCH" => Ok(ForgeHttpMethod::Patch.to_reqwest()),
        "DELETE" => Ok(ForgeHttpMethod::Delete.to_reqwest()),
        other => Err(SdkError::InvalidArgument(scrub_forge_error_message(
            &format!("unsupported HTTP method `{other}`"),
        ))),
    }
}

/// Shared brokered HTTP transport for `GitHubTool` and `GitLabTool`.
#[derive(Clone)]
pub struct ForgeTransport {
    broker: Arc<dyn HttpCredentialBroker>,
    is_keyless_broker: bool,
    origin_policy: ForgeOriginPolicy,
    retry_policy: RetryPolicy,
    clock: Arc<dyn Clock>,
    sleeper: Arc<dyn RetrySleeper>,
    max_response_bytes: usize,
    default_timeout_ms: u64,
}

impl fmt::Debug for ForgeTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ForgeTransport")
            .field("origin_policy", &self.origin_policy)
            .field("retry_policy", &self.retry_policy)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("default_timeout_ms", &self.default_timeout_ms)
            .finish_non_exhaustive()
    }
}

impl ForgeTransport {
    /// Construct a [`ForgeTransport`] backed by any [`HttpCredentialBroker`] and
    /// [`ForgeOriginPolicy`].
    pub fn new(broker: Arc<dyn HttpCredentialBroker>, origin_policy: ForgeOriginPolicy) -> Self {
        Self {
            broker,
            is_keyless_broker: false,
            origin_policy,
            retry_policy: RetryPolicy::default(),
            clock: Arc::new(SystemClock),
            sleeper: Arc::new(TokioRetrySleeper),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
        }
    }

    /// Construct a [`ForgeTransport`] backed directly by [`ScopedHttpCredentialBroker`] (`R19`).
    pub fn with_scoped_broker(
        broker: Arc<ScopedHttpCredentialBroker>,
        origin_policy: ForgeOriginPolicy,
    ) -> Self {
        Self::new(broker, origin_policy)
    }

    /// Construct an unauthenticated [`ForgeTransport`] backed by `reqwest` (`rustls-tls`) with
    /// `RedirectPolicy::DenyAll`, `no_proxy()`, and pinned DNS resolution.
    ///
    /// Any attempt to send a credentialed request through this transport fails closed.
    pub fn unauthenticated(origin_policy: ForgeOriginPolicy) -> Self {
        let broker = Arc::new(ReqwestKeylessBroker::new(
            origin_policy.clone(),
            DEFAULT_MAX_RESPONSE_BYTES,
        ));
        let mut transport = Self::new(broker, origin_policy);
        transport.is_keyless_broker = true;
        transport
    }

    /// Override the bounded retry policy for idempotent `GET`/`HEAD` requests.
    pub const fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// Override the [`Clock`] used for `Retry-After` HTTP-date calculation and retry jitter.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Override the [`RetrySleeper`] used between retry attempts (e.g. [`InstantRetrySleeper`]).
    pub fn with_sleeper(mut self, sleeper: Arc<dyn RetrySleeper>) -> Self {
        self.sleeper = sleeper;
        self
    }

    /// Override the maximum response body size in bytes (clamped to [`HARD_MAX_RESPONSE_BYTES`]).
    ///
    /// When constructed via [`Self::unauthenticated`], this also synchronizes the underlying
    /// [`ReqwestKeylessBroker`] response cap so both raised and lowered bounds are enforced
    /// directly during streaming (`CS-37`).
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes.clamp(1, HARD_MAX_RESPONSE_BYTES);
        if self.is_keyless_broker {
            self.broker = Arc::new(ReqwestKeylessBroker::new(
                self.origin_policy.clone(),
                self.max_response_bytes,
            ));
        }
        self
    }

    /// Configured maximum response body size in bytes (`CS-37`).
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Override the default request timeout in milliseconds (clamped to [`HARD_MAX_REQUEST_TIMEOUT_MS`]).
    pub const fn with_default_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.default_timeout_ms = if timeout_ms == 0 {
            DEFAULT_REQUEST_TIMEOUT_MS
        } else if timeout_ms > HARD_MAX_REQUEST_TIMEOUT_MS {
            HARD_MAX_REQUEST_TIMEOUT_MS
        } else {
            timeout_ms
        };
        self
    }

    /// Borrow the active [`ForgeOriginPolicy`].
    pub const fn origin_policy(&self) -> &ForgeOriginPolicy {
        &self.origin_policy
    }

    /// Borrow the active [`RetryPolicy`].
    pub const fn retry_policy(&self) -> RetryPolicy {
        self.retry_policy
    }

    /// Execute one logical forge HTTP request with pre-flight origin/SSRF validation, pinned DNS
    /// dispatch via [`HttpCredentialBroker::execute_http_pinned`] (failing closed if pinning is
    /// unavailable or `pinned_addrs` is empty), `RedirectPolicy::DenyAll`, brokered credential
    /// injection (`R19`), and replay-safe bounded retries via [`oms_provider_support::retry`].
    pub async fn send(
        &self,
        forge: ForgeKind,
        request: ForgeRequest,
        cancel: &CancelSignal,
    ) -> Result<ForgeResponse, ForgeError> {
        if cancel.is_cancelled() {
            return Err(ForgeError::Cancelled(
                "forge request cancelled before execution".to_owned(),
            ));
        }

        // Anti-smuggling: refuse caller-supplied credential or hop-by-hop headers.
        for header_name in request.headers.keys() {
            if is_sensitive_header_name(header_name)
                || header_name.eq_ignore_ascii_case("host")
                || header_name.eq_ignore_ascii_case("content-length")
                || header_name.eq_ignore_ascii_case("transfer-encoding")
            {
                return Err(ForgeError::Sdk(SdkError::CapabilityDenied(format!(
                    "caller-supplied header `{header_name}` is forbidden on forge transport"
                ))));
            }
        }

        let effective_timeout_ms = if request.timeout_ms == 0 {
            self.default_timeout_ms
        } else {
            request.timeout_ms.clamp(1, HARD_MAX_REQUEST_TIMEOUT_MS)
        };
        let timeout_duration = Duration::from_millis(effective_timeout_ms);

        // Pre-flight origin allowlist + SSRF + DNS validation fail-closed before any network I/O.
        let validated = tokio::time::timeout(
            timeout_duration,
            self.origin_policy.validate_and_resolve(&request.url),
        )
        .await
        .map_err(|_| {
            ForgeError::TimedOut(format!(
                "forge origin/DNS validation timed out after {effective_timeout_ms}ms"
            ))
        })??;

        // Fail closed if validation returned zero pinned socket addresses so we NEVER fall back
        // to an unpinned OS DNS lookup inside `HttpCredentialBroker::execute_http`.
        if validated.pinned_addrs.is_empty() {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::DnsResolutionFailed,
                format!(
                    "origin validation returned zero pinned socket addresses for `{}`",
                    validated.host
                ),
            ));
        }

        let effective_secret = request.secret.or(validated.secret);
        let effective_policy = if request.method.is_retry_safe() {
            self.retry_policy
        } else {
            RetryPolicy::no_retry()
        };

        let broker = Arc::clone(&self.broker);
        let clock = Arc::clone(&self.clock);
        let sleeper = Arc::clone(&self.sleeper);
        let max_response_bytes = self.max_response_bytes;
        let url_str = validated.url.to_string();
        let pinned_addrs = validated.pinned_addrs;
        let method_str = request.method.as_str().to_owned();
        let retry_safe = request.method.is_retry_safe();
        let headers = request.headers;
        let body = request.body;
        let epochs = request.epochs;

        let retry_result = execute_pre_delta_with_retry(
            &effective_policy,
            cancel,
            clock.as_ref(),
            |delay| {
                let sleeper_clone = Arc::clone(&sleeper);
                async move { sleeper_clone.sleep(delay).await }
            },
            |_attempt| {
                let broker_handle = Arc::clone(&broker);
                let clock_ref = Arc::clone(&clock);
                let attempt_pinned_addrs = pinned_addrs.clone();
                let broker_req = HttpBrokerRequest {
                    method: method_str.clone(),
                    url: url_str.clone(),
                    headers: headers.clone(),
                    body: body.clone(),
                    secret_handle: effective_secret.as_ref().map(|sec| sec.handle.clone()),
                    credential_header: effective_secret.as_ref().map(|sec| sec.header_name.clone()),
                    credential_prefix: effective_secret.as_ref().and_then(|sec| sec.prefix.clone()),
                    credential_scope: effective_secret.as_ref().and_then(|sec| sec.scope.clone()),
                    redirect_policy: RedirectPolicy::DenyAll,
                    timeout_ms: effective_timeout_ms,
                    lease_epoch: epochs.lease_epoch,
                    policy_epoch: epochs.policy_epoch,
                    capability_epoch: epochs.capability_epoch,
                };
                let mut cancel_watch = cancel.clone();
                async move {
                    let reply = tokio::select! {
                        () = cancel_watch.cancelled() => {
                            return PreDeltaAttemptOutcome::FatalError(ForgeError::Cancelled(
                                "forge request cancelled while awaiting broker response".to_owned(),
                            ));
                        }
                        res = broker_handle.execute_http_pinned(broker_req, &attempt_pinned_addrs) => res,
                    };

                    match reply {
                        Ok(resp) => classify_broker_reply(
                            forge,
                            resp,
                            max_response_bytes,
                            clock_ref.now_unix_ms(),
                            &effective_policy,
                        ),
                        Err(sdk_err) => classify_broker_error(sdk_err, retry_safe),
                    }
                }
            },
        )
        .await;

        match retry_result {
            Ok(resp) => Ok(resp),
            Err(PreDeltaRetryError::Cancelled) => {
                Err(ForgeError::Cancelled("forge request cancelled".to_owned()))
            }
            Err(PreDeltaRetryError::Attempt(err)) => Err(err),
        }
    }
}

fn classify_broker_reply(
    forge: ForgeKind,
    resp: HttpBrokerResponse,
    max_response_bytes: usize,
    now_unix_ms: u64,
    policy: &RetryPolicy,
) -> PreDeltaAttemptOutcome<ForgeResponse, ForgeError> {
    if resp.redirect_count > 0 || matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
        return PreDeltaAttemptOutcome::FatalError(ForgeError::redirect_denied(format!(
            "HTTP redirect (status {}, hops {}) denied by RedirectPolicy::DenyAll",
            resp.status, resp.redirect_count
        )));
    }
    if resp.body.len() > max_response_bytes {
        return PreDeltaAttemptOutcome::FatalError(ForgeError::MalformedResponse(format!(
            "forge response body ({} bytes) exceeded limit of {max_response_bytes} bytes",
            resp.body.len()
        )));
    }

    match classify_http_response(resp.status, &resp.headers, now_unix_ms) {
        RetryableHttpOutcome::Success => PreDeltaAttemptOutcome::Completed(ForgeResponse {
            status: resp.status,
            headers: resp.headers,
            body: resp.body,
            final_url: resp.final_url,
        }),
        RetryableHttpOutcome::Retryable {
            status,
            retry_after,
        } => {
            let retry_after = retry_after.map(|dur| dur.min(policy.max_delay()));
            let retry_after_ms = retry_after.and_then(|dur| u64::try_from(dur.as_millis()).ok());
            let excerpt = scrub_forge_body_excerpt(&resp.body);
            PreDeltaAttemptOutcome::RetryableError {
                error: ForgeError::api_status(forge, status, retry_after_ms, excerpt),
                emitted_any_delta: false,
                retry_after,
            }
        }
        RetryableHttpOutcome::NonRetryable { status } => {
            let excerpt = scrub_forge_body_excerpt(&resp.body);
            PreDeltaAttemptOutcome::FatalError(ForgeError::api_status(forge, status, None, excerpt))
        }
    }
}

fn is_response_size_limit_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("response")
        && lower.contains("exceeded")
        && lower.contains("limit")
        && lower.contains("bytes")
}

fn classify_broker_error(
    error: SdkError,
    retry_safe: bool,
) -> PreDeltaAttemptOutcome<ForgeResponse, ForgeError> {
    match error {
        SdkError::TimedOut(msg) => {
            let scrubbed = ForgeError::TimedOut(scrub_forge_error_message(&msg));
            if retry_safe {
                PreDeltaAttemptOutcome::RetryableError {
                    error: scrubbed,
                    emitted_any_delta: false,
                    retry_after: None,
                }
            } else {
                PreDeltaAttemptOutcome::FatalError(scrubbed)
            }
        }
        SdkError::ConnectionLost(wire_err) => {
            let detail = wire_err.to_string();
            if is_response_size_limit_error(&detail) {
                return PreDeltaAttemptOutcome::FatalError(ForgeError::MalformedResponse(
                    scrub_forge_error_message(&detail),
                ));
            }
            let scrubbed = ForgeError::transport(format!("connection lost: {wire_err}"));
            if retry_safe {
                PreDeltaAttemptOutcome::RetryableError {
                    error: scrubbed,
                    emitted_any_delta: false,
                    retry_after: None,
                }
            } else {
                PreDeltaAttemptOutcome::FatalError(scrubbed)
            }
        }
        SdkError::Internal(msg) if is_response_size_limit_error(&msg) => {
            PreDeltaAttemptOutcome::FatalError(ForgeError::MalformedResponse(
                scrub_forge_error_message(&msg),
            ))
        }
        other => PreDeltaAttemptOutcome::FatalError(ForgeError::Sdk(other)),
    }
}
