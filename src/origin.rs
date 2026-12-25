//! Strict forge host/origin allowlist and fail-closed SSRF guard (`RFC-0001`, `CS-34`, `CS-37`).
//!
//! Every outbound request must target an origin explicitly listed in [`ForgeOriginPolicy`]:
//! - Defaults to `https://api.github.com:443` (GitHub) or `https://gitlab.com:443` (GitLab).
//! - Custom GitHub Enterprise Server and self-hosted GitLab origins are supported strictly via
//!   explicit configuration allowlisting.
//! - Rejects non-HTTP(S) schemes, plaintext `http://` (unless explicitly enabled for local test
//!   servers), embedded URL userinfo (`user:pass@host`), path traversal, internal/metadata
//!   hostnames, loopback, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`,
//!   `100.100.100.200`, `fd00:ec2::254`), multicast, unspecified, non-global/reserved IPv6 and IPv4
//!   ranges, and IPv4-mapped / translated / NAT64 / 6to4 / Teredo IPv6 bypasses.
//! - Private RFC 1918 / IPv6 ULA networks are blocked by default and permitted **only** for a
//!   custom Enterprise/self-hosted origin that explicitly sets `allow_private_network(true)`.

mod ip_guard;

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{CapabilitySpec, NetworkProtocol, RedirectPolicy};
use url::{Host, Url};

use self::ip_guard::{
    normalize_api_base_path, normalize_hostname, validate_api_relative_path,
    validate_path_within_prefix,
};
pub use self::ip_guard::{validate_forge_hostname, validate_forge_ip};
use crate::{
    error::{ForgeError, ForgeHostViolationKind},
    types::SecretBinding,
};

/// Default GitHub REST API base URL.
pub const GITHUB_DEFAULT_API_URL: &str = "https://api.github.com";

/// Default GitHub web hostname mapped to [`GITHUB_DEFAULT_API_URL`].
pub const GITHUB_DEFAULT_WEB_HOST: &str = "github.com";

/// Default GitLab REST API origin URL.
pub const GITLAB_DEFAULT_ORIGIN_URL: &str = "https://gitlab.com";

/// Default GitLab REST API v4 path prefix.
pub const GITLAB_API_V4_PREFIX: &str = "/api/v4";

/// Default GitHub Enterprise Server REST API v3 path prefix.
pub const GITHUB_ENTERPRISE_API_V3_PREFIX: &str = "/api/v3";

/// Maximum DNS addresses accepted per lookup (`CS-37`).
pub const MAX_RESOLVED_ADDRS: usize = 32;

/// Default DNS resolution timeout (`CS-37`).
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on DNS resolution timeout (`CS-37`).
pub const HARD_MAX_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// Async DNS resolver abstraction for deterministic offline SSRF and origin tests.
#[async_trait]
pub trait ForgeDnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` to a bounded non-empty list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ForgeError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with a bounded timeout (`CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioDnsResolver {
    timeout: Duration,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_DNS_TIMEOUT,
        }
    }
}

impl TokioDnsResolver {
    /// Create a [`TokioDnsResolver`] with a custom timeout clamped to [`HARD_MAX_DNS_TIMEOUT`].
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_DNS_TIMEOUT
        } else {
            timeout.min(HARD_MAX_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }

    /// Active DNS lookup timeout.
    pub const fn timeout(self) -> Duration {
        self.timeout
    }
}

#[async_trait]
impl ForgeDnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ForgeError> {
        let iter = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| {
                ForgeError::TimedOut(format!(
                    "DNS resolution timed out for `{host}` after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|error| {
                ForgeError::origin_denied(
                    ForgeHostViolationKind::DnsResolutionFailed,
                    format!("DNS resolution failed for `{host}`: {error}"),
                )
            })?;
        let addrs: Vec<SocketAddr> = iter.take(MAX_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::DnsResolutionFailed,
                format!("DNS resolution returned zero addresses for `{host}`"),
            ));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory DNS resolver for offline tests.
#[derive(Debug, Default, Clone)]
pub struct StaticDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl StaticDnsResolver {
    /// Create an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a hostname (normalized lowercase without trailing dot) to one or more IPs.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        self.records
            .insert(normalize_hostname(host.as_ref()), addrs);
        self
    }
}

#[async_trait]
impl ForgeDnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ForgeError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::DnsResolutionFailed,
                format!("static DNS resolver has no record for `{host}`"),
            ));
        };
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .take(MAX_RESOLVED_ADDRS)
            .map(|ip_addr| SocketAddr::new(*ip_addr, port))
            .collect();
        if addrs.is_empty() {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::DnsResolutionFailed,
                format!("static DNS record for `{host}` is empty"),
            ));
        }
        Ok(addrs)
    }
}

/// Explicitly allowlisted forge API origin, path prefix, network policy, and per-origin secret
/// handle binding (`R19`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedForgeOrigin {
    canonical_origin: String,
    scheme: String,
    host: String,
    port: u16,
    web_host: String,
    api_base_path: String,
    allow_private_network: bool,
    allow_loopback_for_tests: bool,
    secret: Option<SecretBinding>,
}

impl AllowedForgeOrigin {
    /// Standard GitHub.com REST API origin (`https://api.github.com:443`).
    pub fn github_cloud(secret: Option<SecretBinding>) -> Self {
        Self {
            canonical_origin: "https://api.github.com:443".to_owned(),
            scheme: "https".to_owned(),
            host: "api.github.com".to_owned(),
            port: 443,
            web_host: GITHUB_DEFAULT_WEB_HOST.to_owned(),
            api_base_path: String::new(),
            allow_private_network: false,
            allow_loopback_for_tests: false,
            secret,
        }
    }

    /// Explicit GitHub Enterprise Server origin (requires `https://`, normalizes API prefix to
    /// `/api/v3` when no explicit path is provided).
    pub fn github_enterprise(
        base_url: &str,
        secret: Option<SecretBinding>,
    ) -> Result<Self, ForgeError> {
        Self::parse_https_origin(base_url, GITHUB_ENTERPRISE_API_V3_PREFIX, secret)
    }

    /// Standard GitLab.com REST API v4 origin (`https://gitlab.com:443`, prefix `/api/v4`).
    pub fn gitlab_cloud(secret: Option<SecretBinding>) -> Self {
        Self {
            canonical_origin: "https://gitlab.com:443".to_owned(),
            scheme: "https".to_owned(),
            host: "gitlab.com".to_owned(),
            port: 443,
            web_host: "gitlab.com".to_owned(),
            api_base_path: GITLAB_API_V4_PREFIX.to_owned(),
            allow_private_network: false,
            allow_loopback_for_tests: false,
            secret,
        }
    }

    /// Explicit self-hosted GitLab origin (requires `https://`, normalizes API prefix to `/api/v4`
    /// or `<subpath>/api/v4`).
    pub fn gitlab_self_hosted(
        base_url: &str,
        secret: Option<SecretBinding>,
    ) -> Result<Self, ForgeError> {
        let mut origin = Self::parse_https_origin(base_url, GITLAB_API_V4_PREFIX, secret)?;
        if !origin.api_base_path.ends_with(GITLAB_API_V4_PREFIX) {
            let trimmed = origin.api_base_path.trim_end_matches('/');
            origin.api_base_path = format!("{trimmed}{GITLAB_API_V4_PREFIX}");
        }
        Ok(origin)
    }

    /// **Test-only** constructor for offline local mock servers (`http://127.0.0.1:<port>`,
    /// `http://[::1]:<port>`, or `http://localhost:<port>`).
    ///
    /// Rejects non-loopback hosts fail-closed. Permits plaintext `http` strictly to loopback
    /// targets (`127.0.0.0/8`, `::1`, or `localhost` resolving to loopback) while continuing to
    /// block RFC 1918 private networks, link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`),
    /// multicast, unspecified, and IPv4-mapped IPv6 bypasses.
    pub fn for_local_test(
        base_url: &str,
        api_base_path: &str,
        secret: Option<SecretBinding>,
    ) -> Result<Self, ForgeError> {
        let parsed = parse_origin_url(base_url, true)?;
        let is_loopback_host = match parsed.host() {
            Some(Host::Ipv4(addr)) => addr.is_loopback(),
            Some(Host::Ipv6(addr)) => addr.is_loopback(),
            Some(Host::Domain(domain)) => normalize_hostname(domain) == "localhost",
            None => false,
        };
        if !is_loopback_host {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::OriginNotAllowed,
                format!(
                    "local test origin `{base_url}` must target a loopback host (`127.0.0.0/8`, `[::1]`, or `localhost`)"
                ),
            ));
        }
        let host = normalized_url_host(&parsed)?;
        let port = url_port(&parsed)?;
        let scheme = parsed.scheme().to_owned();
        let canonical_origin = format!("{scheme}://{host}:{port}");
        let normalized_prefix = normalize_api_base_path(api_base_path)?;
        let web_host = format_host_authority(&host, port, &scheme);
        Ok(Self {
            canonical_origin,
            scheme,
            host,
            port,
            web_host,
            api_base_path: normalized_prefix,
            allow_private_network: false,
            allow_loopback_for_tests: true,
            secret,
        })
    }

    fn parse_https_origin(
        base_url: &str,
        default_api_prefix: &str,
        secret: Option<SecretBinding>,
    ) -> Result<Self, ForgeError> {
        let parsed = parse_origin_url(base_url, false)?;
        let host = normalized_url_host(&parsed)?;
        let port = url_port(&parsed)?;
        let scheme = parsed.scheme().to_owned();
        let canonical_origin = format!("{scheme}://{host}:{port}");
        let raw_path = parsed.path().trim_end_matches('/');
        let api_base_path = if raw_path.is_empty() {
            normalize_api_base_path(default_api_prefix)?
        } else {
            normalize_api_base_path(raw_path)?
        };
        let web_host = format_host_authority(&host, port, &scheme);
        Ok(Self {
            canonical_origin,
            scheme,
            host,
            port,
            web_host,
            api_base_path,
            allow_private_network: false,
            allow_loopback_for_tests: false,
            secret,
        })
    }

    /// Explicitly opt in to RFC 1918 / IPv6 ULA private addresses for an on-prem Enterprise or
    /// self-hosted forge instance.
    ///
    /// Cloud metadata (`169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, `fd00:ec2::254`),
    /// loopback, unspecified, multicast, non-global/reserved ranges, and IPv4-mapped IPv6 bypasses
    /// remain **unconditionally blocked**.
    pub const fn with_allow_private_network(mut self, allowed: bool) -> Self {
        self.allow_private_network = allowed;
        self
    }

    /// Associate a distinct web hostname alias (e.g. `github.com` for `api.github.com`).
    pub fn with_web_host(mut self, web_host: impl Into<String>) -> Self {
        self.web_host = normalize_hostname(&web_host.into());
        self
    }

    /// Attach or replace the opaque [`SecretBinding`] for this origin (`R19`).
    pub fn with_secret(mut self, secret: Option<SecretBinding>) -> Self {
        self.secret = secret;
        self
    }

    /// Canonical `scheme://host:port` origin string matching `ScopedHttpCredentialBroker`.
    pub fn canonical_origin(&self) -> &str {
        &self.canonical_origin
    }

    /// Normalized hostname (or IP literal without brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Effective TCP port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// URL scheme (`https` or test-only `http`).
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Associated web hostname (e.g. `github.com`).
    pub fn web_host(&self) -> &str {
        &self.web_host
    }

    /// Normalized API path prefix (`""`, `"/api/v3"`, or `"/api/v4"`).
    pub fn api_base_path(&self) -> &str {
        &self.api_base_path
    }

    /// Optional opaque [`SecretBinding`] scoped exclusively to this origin.
    pub fn secret(&self) -> Option<&SecretBinding> {
        self.secret.as_ref()
    }

    /// Whether RFC 1918 / IPv6 ULA private networks are allowed for this origin.
    pub const fn allows_private_network(&self) -> bool {
        self.allow_private_network
    }

    /// Whether direct loopback is allowed (test-only).
    pub const fn allows_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests
    }

    /// Corresponding [`NetworkProtocol`] for capability declarations.
    pub fn network_protocol(&self) -> NetworkProtocol {
        if self.scheme == "https" {
            NetworkProtocol::Https
        } else {
            NetworkProtocol::Http
        }
    }

    /// Build a validated API [`Url`] beneath this origin and its `api_base_path`.
    pub fn build_api_url(
        &self,
        relative_api_path: &str,
        query: &[(&str, String)],
    ) -> Result<Url, ForgeError> {
        if !relative_api_path.starts_with('/') {
            return Err(ForgeError::invalid_argument(format!(
                "API path `{relative_api_path}` must start with '/'"
            )));
        }
        validate_api_relative_path(relative_api_path)?;
        let full_path = format!("{}{relative_api_path}", self.api_base_path);
        let raw_url = format!("{}{full_path}", self.canonical_origin);
        let mut parsed = Url::parse(&raw_url).map_err(|error| {
            ForgeError::invalid_argument(format!("failed to construct forge API URL: {error}"))
        })?;
        if !query.is_empty() {
            let mut pairs = parsed.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(parsed)
    }

    /// Return the [`CapabilitySpec`] list required to access this origin (`RedirectPolicy::DenyAll`).
    pub fn capability_specs(&self, operation: &str) -> Vec<CapabilitySpec> {
        let mut caps = vec![CapabilitySpec::NetworkConnect {
            origin: self.canonical_origin.clone(),
            protocol: self.network_protocol(),
            redirect_policy: RedirectPolicy::DenyAll,
        }];
        if let Some(binding) = &self.secret {
            caps.push(CapabilitySpec::SecretUse {
                secret_handle: binding.handle.clone(),
                destination_origin: self.canonical_origin.clone(),
                operation: operation.to_owned(),
            });
        }
        caps
    }

    /// Check whether a user-supplied host token (e.g. `github.com`, `api.github.com`,
    /// `ghe.corp.example:8443`) matches this allowlisted origin.
    ///
    /// Bare `host` tokens (without an explicit `:port`) match ONLY origins on the scheme's default
    /// port (`443` for `https`, `80` for `http`), preventing port confusion or collisions.
    pub fn matches_host_token(&self, host_token: &str) -> bool {
        let normalized = host_token.trim().trim_end_matches('.').to_ascii_lowercase();
        let is_default_port = (self.scheme == "https" && self.port == 443)
            || (self.scheme == "http" && self.port == 80);
        let host_with_port = format!("{}:{}", self.host, self.port);
        if normalized == host_with_port || normalized == self.web_host {
            return true;
        }
        if is_default_port {
            if normalized == self.host {
                return true;
            }
            if !self.web_host.is_empty() && normalized == format!("{}:{}", self.web_host, self.port)
            {
                return true;
            }
        }
        false
    }
}

/// Validated outbound forge target ready for brokered or pinned transport dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedForgeTarget {
    pub url: Url,
    pub canonical_origin: String,
    pub host: String,
    pub port: u16,
    pub pinned_addrs: Vec<SocketAddr>,
    pub secret: Option<SecretBinding>,
}

/// Strict fail-closed host/origin allowlist and SSRF validation policy.
#[derive(Debug, Clone)]
pub struct ForgeOriginPolicy {
    default_origin: AllowedForgeOrigin,
    allowed_origins: Vec<AllowedForgeOrigin>,
    resolver: Arc<dyn ForgeDnsResolver>,
}

impl ForgeOriginPolicy {
    /// Construct a policy allowing ONLY `default_origin` with [`TokioDnsResolver`].
    pub fn new(default_origin: AllowedForgeOrigin) -> Self {
        let allowed_origins = vec![default_origin.clone()];
        Self {
            default_origin,
            allowed_origins,
            resolver: Arc::new(TokioDnsResolver::default()),
        }
    }

    /// Default GitHub.com policy (`https://api.github.com:443`).
    pub fn github_default(secret: Option<SecretBinding>) -> Self {
        Self::new(AllowedForgeOrigin::github_cloud(secret))
    }

    /// Default GitLab.com policy (`https://gitlab.com:443`, `/api/v4`).
    pub fn gitlab_default(secret: Option<SecretBinding>) -> Self {
        Self::new(AllowedForgeOrigin::gitlab_cloud(secret))
    }

    /// Add an explicitly allowlisted Enterprise or self-hosted origin.
    ///
    /// Replaces an existing entry if the canonical origin matches, keeping `default_origin`
    /// synchronized when the default origin's canonical origin is replaced.
    pub fn with_allowed_origin(mut self, origin: AllowedForgeOrigin) -> Self {
        if self.default_origin.canonical_origin == origin.canonical_origin {
            self.default_origin = origin.clone();
        }
        if let Some(existing) = self
            .allowed_origins
            .iter_mut()
            .find(|entry| entry.canonical_origin == origin.canonical_origin)
        {
            *existing = origin;
        } else {
            self.allowed_origins.push(origin);
        }
        self
    }

    /// Override the [`ForgeDnsResolver`] (for deterministic offline SSRF tests).
    pub fn with_resolver(mut self, resolver: Arc<dyn ForgeDnsResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Borrow the default origin used when callers omit an explicit host.
    pub const fn default_origin(&self) -> &AllowedForgeOrigin {
        &self.default_origin
    }

    /// Borrow all explicitly allowlisted origins.
    pub fn allowed_origins(&self) -> &[AllowedForgeOrigin] {
        &self.allowed_origins
    }

    /// Resolve a host token (`None` -> default origin; `Some(host)` -> allowlisted origin or fail closed).
    pub fn resolve_host(&self, host: Option<&str>) -> Result<&AllowedForgeOrigin, ForgeError> {
        let Some(raw_host) = host else {
            return Ok(&self.default_origin);
        };
        let trimmed = raw_host.trim();
        if trimmed.is_empty() {
            return Ok(&self.default_origin);
        }
        if trimmed.contains("://")
            || trimmed.contains('@')
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::InvalidAuthority,
                format!("malformed forge host `{trimmed}`"),
            ));
        }
        self.allowed_origins
            .iter()
            .find(|origin| origin.matches_host_token(trimmed))
            .ok_or_else(|| {
                ForgeError::origin_denied(
                    ForgeHostViolationKind::OriginNotAllowed,
                    format!("forge host `{trimmed}` is not in the configured origin allowlist"),
                )
            })
    }

    fn validate_url_origin<'a, 'u>(
        &'a self,
        url: &'u Url,
    ) -> Result<(&'a AllowedForgeOrigin, String, String, u16, Host<&'u str>), ForgeError> {
        match url.scheme() {
            "https" | "http" => {}
            other => {
                return Err(ForgeError::origin_denied(
                    ForgeHostViolationKind::DisallowedScheme,
                    format!("URL scheme `{other}` is forbidden; only http and https are allowed"),
                ));
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::EmbeddedUserinfo,
                "embedded URL userinfo (`user:pass@host`) is forbidden",
            ));
        }
        let host_enum = url.host().ok_or_else(|| {
            ForgeError::origin_denied(
                ForgeHostViolationKind::InvalidAuthority,
                "URL is missing a host",
            )
        })?;
        let port = url_port(url)?;
        let host_norm = normalized_url_host(url)?;
        let canonical = format!("{}://{host_norm}:{port}", url.scheme());

        let allowed = self
            .allowed_origins
            .iter()
            .find(|entry| entry.canonical_origin == canonical)
            .ok_or_else(|| {
                ForgeError::origin_denied(
                    ForgeHostViolationKind::OriginNotAllowed,
                    format!("origin `{canonical}` is not present in the forge origin allowlist"),
                )
            })?;

        if url.scheme() == "http" && !allowed.allow_loopback_for_tests {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::DisallowedScheme,
                "plaintext `http://` is refused for non-test forge origins",
            ));
        }

        validate_path_within_prefix(url.path(), &allowed.api_base_path)?;
        Ok((allowed, canonical, host_norm, port, host_enum))
    }

    /// Validate a target [`Url`] against the origin allowlist, path prefix, hostname rules, and
    /// caller-supplied pre-pinned socket addresses fail-closed without performing DNS resolution.
    pub fn validate_with_pinned_addrs(
        &self,
        url: &Url,
        pinned_addrs: &[SocketAddr],
    ) -> Result<ValidatedForgeTarget, ForgeError> {
        let (allowed, canonical, host_norm, port, host_enum) = self.validate_url_origin(url)?;
        if pinned_addrs.is_empty() {
            return Err(ForgeError::InvalidArgument(
                "execute_http_pinned requires at least one pinned socket address".to_owned(),
            ));
        }
        if pinned_addrs.len() > MAX_RESOLVED_ADDRS {
            return Err(ForgeError::InvalidArgument(format!(
                "pinned socket addresses count ({}) exceeds maximum of {MAX_RESOLVED_ADDRS}",
                pinned_addrs.len()
            )));
        }
        if let Host::Domain(domain) = host_enum {
            validate_forge_hostname(domain, allowed.allow_loopback_for_tests)?;
        }
        for addr in pinned_addrs {
            if addr.port() != port {
                return Err(ForgeError::InvalidArgument(format!(
                    "pinned socket address `{addr}` port {} does not match request URL port {port}",
                    addr.port()
                )));
            }
            match host_enum {
                Host::Ipv4(ip4) if addr.ip() != IpAddr::V4(ip4) => {
                    return Err(ForgeError::InvalidArgument(format!(
                        "pinned socket address `{addr}` does not match IPv4 literal URL host `{ip4}`"
                    )));
                }
                Host::Ipv6(ip6) if addr.ip() != IpAddr::V6(ip6) => {
                    return Err(ForgeError::InvalidArgument(format!(
                        "pinned socket address `{addr}` does not match IPv6 literal URL host `{ip6}`"
                    )));
                }
                Host::Domain(_) | Host::Ipv4(_) | Host::Ipv6(_) => {}
            }
            validate_forge_ip(
                addr.ip(),
                allowed.allow_private_network,
                allowed.allow_loopback_for_tests,
            )?;
            if url.scheme() == "http" && !addr.ip().is_loopback() {
                return Err(ForgeError::origin_denied(
                    ForgeHostViolationKind::DisallowedScheme,
                    format!(
                        "plaintext `http://` is permitted only for loopback IP addresses; refused `{}`",
                        addr.ip()
                    ),
                ));
            }
        }

        Ok(ValidatedForgeTarget {
            url: url.clone(),
            canonical_origin: canonical,
            host: host_norm,
            port,
            pinned_addrs: pinned_addrs.to_vec(),
            secret: allowed.secret.clone(),
        })
    }

    /// Validate a target [`Url`] against the origin allowlist, path prefix, hostname rules, and
    /// resolved DNS IP SSRF policy fail-closed.
    pub async fn validate_and_resolve(
        &self,
        url: &Url,
    ) -> Result<ValidatedForgeTarget, ForgeError> {
        let (allowed, canonical, host_norm, port, host_enum) = self.validate_url_origin(url)?;

        let pinned_addrs = match host_enum {
            Host::Ipv4(addr) => {
                let ip_addr = IpAddr::V4(addr);
                validate_forge_ip(
                    ip_addr,
                    allowed.allow_private_network,
                    allowed.allow_loopback_for_tests,
                )?;
                if url.scheme() == "http" && !ip_addr.is_loopback() {
                    return Err(ForgeError::origin_denied(
                        ForgeHostViolationKind::DisallowedScheme,
                        format!(
                            "plaintext `http://` is permitted only for loopback IP addresses; refused `{ip_addr}`"
                        ),
                    ));
                }
                vec![SocketAddr::new(ip_addr, port)]
            }
            Host::Ipv6(addr) => {
                let ip_addr = IpAddr::V6(addr);
                validate_forge_ip(
                    ip_addr,
                    allowed.allow_private_network,
                    allowed.allow_loopback_for_tests,
                )?;
                if url.scheme() == "http" && !ip_addr.is_loopback() {
                    return Err(ForgeError::origin_denied(
                        ForgeHostViolationKind::DisallowedScheme,
                        format!(
                            "plaintext `http://` is permitted only for loopback IP addresses; refused `{ip_addr}`"
                        ),
                    ));
                }
                vec![SocketAddr::new(ip_addr, port)]
            }
            Host::Domain(domain) => {
                validate_forge_hostname(domain, allowed.allow_loopback_for_tests)?;
                let resolved = self.resolver.resolve(domain, port).await?;
                if resolved.is_empty() {
                    return Err(ForgeError::origin_denied(
                        ForgeHostViolationKind::DnsResolutionFailed,
                        format!("DNS resolution returned zero addresses for `{domain}`"),
                    ));
                }
                let bounded: Vec<SocketAddr> =
                    resolved.into_iter().take(MAX_RESOLVED_ADDRS).collect();
                for addr in &bounded {
                    if addr.port() != port {
                        return Err(ForgeError::origin_denied(
                            ForgeHostViolationKind::InvalidAuthority,
                            format!(
                                "DNS resolver returned socket address `{addr}` port {} that does not match target port {port}",
                                addr.port()
                            ),
                        ));
                    }
                    validate_forge_ip(
                        addr.ip(),
                        allowed.allow_private_network,
                        allowed.allow_loopback_for_tests,
                    )?;
                    if url.scheme() == "http" && !addr.ip().is_loopback() {
                        return Err(ForgeError::origin_denied(
                            ForgeHostViolationKind::DisallowedScheme,
                            format!(
                                "plaintext `http://` is permitted only for loopback IP addresses; refused `{}`",
                                addr.ip()
                            ),
                        ));
                    }
                }
                bounded
            }
        };

        Ok(ValidatedForgeTarget {
            url: url.clone(),
            canonical_origin: canonical,
            host: host_norm,
            port,
            pinned_addrs,
            secret: allowed.secret.clone(),
        })
    }
}

fn parse_origin_url(raw: &str, allow_http: bool) -> Result<Url, ForgeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ForgeError::InvalidArgument(
            "forge base URL must not be empty".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|error| {
        ForgeError::invalid_argument(format!("invalid forge base URL `{trimmed}`: {error}"))
    })?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_http => {}
        other => {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::DisallowedScheme,
                format!("forge origin scheme `{other}` is not allowed"),
            ));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::EmbeddedUserinfo,
            "forge base URL must not contain embedded userinfo",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ForgeError::InvalidArgument(
            "forge base URL must not contain query parameters or fragments".to_owned(),
        ));
    }
    Ok(parsed)
}

fn normalized_url_host(url: &Url) -> Result<String, ForgeError> {
    let host = url.host().ok_or_else(|| {
        ForgeError::origin_denied(
            ForgeHostViolationKind::InvalidAuthority,
            "URL is missing a host",
        )
    })?;
    match host {
        Host::Ipv4(addr) => Ok(addr.to_string()),
        Host::Ipv6(addr) => Ok(format!("[{addr}]")),
        Host::Domain(domain) => Ok(normalize_hostname(domain)),
    }
}

fn url_port(url: &Url) -> Result<u16, ForgeError> {
    let port = url.port_or_known_default().ok_or_else(|| {
        ForgeError::origin_denied(
            ForgeHostViolationKind::InvalidAuthority,
            "URL is missing a resolvable port",
        )
    })?;
    if port == 0 {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::InvalidAuthority,
            "URL port 0 is forbidden",
        ));
    }
    Ok(port)
}

fn format_host_authority(host: &str, port: u16, scheme: &str) -> String {
    let is_default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if is_default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn origin_policy_denies_unallowlisted_hosts_and_ssrf_targets() {
        let resolver = StaticDnsResolver::new()
            .with_record(
                "api.github.com",
                vec![IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6))],
            )
            .with_record(
                "evil-rebind.example",
                vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            )
            .with_record(
                "ghe.corp.example",
                vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
            )
            .with_record(
                "ipv6-bypass.example",
                vec![IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())],
            );

        let policy = ForgeOriginPolicy::github_default(None)
            .with_allowed_origin(
                AllowedForgeOrigin::github_enterprise("https://evil-rebind.example", None).unwrap(),
            )
            .with_allowed_origin(
                AllowedForgeOrigin::github_enterprise("https://ghe.corp.example", None).unwrap(),
            )
            .with_allowed_origin(
                AllowedForgeOrigin::github_enterprise("https://ipv6-bypass.example", None).unwrap(),
            )
            .with_resolver(Arc::new(resolver.clone()));

        // Valid allowlisted public GitHub API succeeds.
        let valid_url = Url::parse("https://api.github.com/repos/org/repo").unwrap();
        let validated = policy.validate_and_resolve(&valid_url).await.unwrap();
        assert_eq!(validated.canonical_origin, "https://api.github.com:443");

        // Unallowlisted host is denied.
        let unknown = Url::parse("https://attacker.example/repos/org/repo").unwrap();
        let err = policy.validate_and_resolve(&unknown).await.unwrap_err();
        assert!(matches!(
            err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::OriginNotAllowed,
                ..
            }
        ));

        // Cloud metadata IP is denied even for an allowlisted host.
        let metadata = Url::parse("https://evil-rebind.example/api/v3/repos/a/b").unwrap();
        let err = policy.validate_and_resolve(&metadata).await.unwrap_err();
        assert!(matches!(
            err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::LinkLocalOrMetadata,
                ..
            }
        ));

        // IPv4-mapped IPv6 loopback is denied.
        let bypass = Url::parse("https://ipv6-bypass.example/api/v3/repos/a/b").unwrap();
        let err = policy.validate_and_resolve(&bypass).await.unwrap_err();
        assert!(matches!(
            err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
                ..
            }
        ));

        // Private RFC 1918 enterprise host fails closed unless explicitly opted in.
        let ghe_url = Url::parse("https://ghe.corp.example/api/v3/repos/a/b").unwrap();
        let err = policy.validate_and_resolve(&ghe_url).await.unwrap_err();
        assert!(matches!(
            err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::PrivateAddress,
                ..
            }
        ));

        // Path escaping `/api/v3` fails closed.
        let policy_private = ForgeOriginPolicy::github_default(None)
            .with_allowed_origin(
                AllowedForgeOrigin::github_enterprise("https://ghe.corp.example", None)
                    .unwrap()
                    .with_allow_private_network(true),
            )
            .with_resolver(Arc::new(resolver));
        assert!(policy_private.validate_and_resolve(&ghe_url).await.is_ok());

        let escaped_path = Url::parse("https://ghe.corp.example/admin/secret").unwrap();
        let err = policy_private
            .validate_and_resolve(&escaped_path)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ForgeError::OriginDenied {
                kind: ForgeHostViolationKind::PathOutsideApiPrefix,
                ..
            }
        ));
    }
}
