//! Hostname, path-prefix, and IPv4/IPv6 SSRF validation helpers for [`super::ForgeOriginPolicy`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{ForgeError, ForgeHostViolationKind};

pub(super) fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(super) fn normalize_api_base_path(raw: &str) -> Result<String, ForgeError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if !trimmed.starts_with('/') {
        return Err(ForgeError::invalid_argument(format!(
            "API base path `{raw}` must start with '/'"
        )));
    }
    validate_api_relative_path(trimmed)?;
    Ok(trimmed.to_owned())
}

pub(super) fn validate_api_relative_path(path: &str) -> Result<(), ForgeError> {
    if path.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::PathTraversal,
            "request path contains control bytes",
        ));
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%252e")
        || lower.contains("%255c")
        || lower.contains("%2500")
        || path.contains('\\')
    {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::PathTraversal,
            "request path contains encoded traversal or backslash characters",
        ));
    }
    let normalized = lower.replace("%252f", "/").replace("%2f", "/");
    if normalized.split('/').any(|segment| segment == "..") {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::PathTraversal,
            "request path contains `..` traversal segment",
        ));
    }
    Ok(())
}

pub(super) fn validate_path_within_prefix(
    path: &str,
    api_base_path: &str,
) -> Result<(), ForgeError> {
    validate_api_relative_path(path)?;
    if api_base_path.is_empty() {
        return Ok(());
    }
    let inside = path == api_base_path
        || (path.starts_with(api_base_path)
            && path.as_bytes().get(api_base_path.len()) == Some(&b'/'));
    if !inside {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::PathOutsideApiPrefix,
            format!("path `{path}` escapes configured API prefix `{api_base_path}`"),
        ));
    }
    Ok(())
}

/// Validate a DNS hostname before resolution.
pub fn validate_forge_hostname(domain: &str, allow_loopback: bool) -> Result<(), ForgeError> {
    let normalized = normalize_hostname(domain);
    if normalized.is_empty() {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::InvalidAuthority,
            "hostname must not be empty",
        ));
    }
    if normalized
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || matches!(byte, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::InvalidAuthority,
            format!("hostname `{normalized}` contains forbidden characters"),
        ));
    }
    if let Ok(ip_addr) = normalized.parse::<IpAddr>() {
        return validate_forge_ip(ip_addr, false, allow_loopback);
    }
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        if allow_loopback && normalized == "localhost" {
            return Ok(());
        }
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::BlockedHostname,
            format!("loopback hostname `{normalized}` is blocked"),
        ));
    }
    if matches!(
        normalized.as_str(),
        "localhost.localdomain"
            | "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || normalized.ends_with(".localhost.localdomain")
    {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::BlockedHostname,
            format!("internal or cloud metadata hostname `{normalized}` is blocked"),
        ));
    }
    Ok(())
}

/// Validate an IP address fail-closed against SSRF rules.
pub fn validate_forge_ip(
    ip_addr: IpAddr,
    allow_private_network: bool,
    allow_loopback: bool,
) -> Result<(), ForgeError> {
    match ip_addr {
        IpAddr::V4(v4_addr) => validate_ipv4(v4_addr, allow_private_network, allow_loopback),
        IpAddr::V6(v6_addr) => validate_ipv6(v6_addr, allow_private_network, allow_loopback),
    }
}

fn validate_ipv4(
    addr: Ipv4Addr,
    allow_private_network: bool,
    allow_loopback: bool,
) -> Result<(), ForgeError> {
    let [oct0, oct1, oct2, oct3] = addr.octets();

    if oct0 == 0 {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::UnspecifiedAddress,
            format!("unspecified IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::LoopbackAddress,
            format!("loopback IPv4 address `{addr}` is blocked"),
        ));
    }
    // Link-local & cloud metadata (`169.254.0.0/16`) and Alibaba metadata (`100.100.100.200`)
    // are ALWAYS blocked even when private corporate networks are enabled.
    if addr.is_link_local() || (oct0 == 100 && oct1 == 100 && oct2 == 100 && oct3 == 200) {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::LinkLocalOrMetadata,
            format!("link-local / cloud metadata IPv4 address `{addr}` is blocked"),
        ));
    }
    if addr.is_private() {
        if allow_private_network {
            return Ok(());
        }
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::PrivateAddress,
            format!("RFC 1918 private IPv4 address `{addr}` is blocked"),
        ));
    }
    if oct0 == 100 && (oct1 & 0b1100_0000) == 64 {
        if allow_private_network {
            return Ok(());
        }
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::CgnatAddress,
            format!("CGNAT IPv4 address `{addr}` (100.64.0.0/10) is blocked"),
        ));
    }
    if addr.is_multicast() {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::MulticastAddress,
            format!("multicast IPv4 address `{addr}` is blocked"),
        ));
    }
    let is_ietf_protocol = oct0 == 192 && oct1 == 0 && oct2 == 0;
    let is_benchmarking = oct0 == 198 && (oct1 == 18 || oct1 == 19);
    let is_future_reserved = oct0 >= 240;
    if addr.is_broadcast()
        || addr.is_documentation()
        || is_ietf_protocol
        || is_benchmarking
        || is_future_reserved
    {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::ReservedAddress,
            format!("reserved or non-global IPv4 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}

fn ipv4_from_two_segments(high_seg: u16, low_seg: u16) -> Ipv4Addr {
    let [oct0, oct1] = high_seg.to_be_bytes();
    let [oct2, oct3] = low_seg.to_be_bytes();
    Ipv4Addr::new(oct0, oct1, oct2, oct3)
}

const AWS_EC2_IPV6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

fn validate_ipv6(
    addr: Ipv6Addr,
    allow_private_network: bool,
    allow_loopback: bool,
) -> Result<(), ForgeError> {
    let [seg0, seg1, seg2, seg3, seg4, seg5, seg6, seg7] = addr.segments();

    if addr.is_unspecified() {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::UnspecifiedAddress,
            "unspecified IPv6 address `::` is blocked",
        ));
    }
    if addr.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::LoopbackAddress,
            "loopback IPv6 address `::1` is blocked",
        ));
    }
    // IPv4-mapped IPv6 (`::ffff:0:0/96`): never allow dual-stack bypasses (even for public IPv4).
    if let Some(mapped) = addr.to_ipv4_mapped() {
        if let Err(inner) = validate_ipv4(mapped, false, false) {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
                format!("IPv4-mapped IPv6 `{addr}` wraps blocked IPv4 `{mapped}`: {inner}"),
            ));
        }
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
            format!("IPv4-mapped IPv6 `{addr}` (`{mapped}`) is non-global and blocked"),
        ));
    }
    // IPv4-translated (`::ffff:0:0:0/96`) and deprecated IPv4-compatible (`::a.b.c.d`)
    if seg0 == 0
        && seg1 == 0
        && seg2 == 0
        && seg3 == 0
        && (seg4 == 0xffff || seg4 == 0)
        && seg5 == 0
    {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
            format!("embedded IPv4-in-IPv6 address `{addr}` (`{embedded}`) is blocked"),
        ));
    }
    // NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`)
    if seg0 == 0x0064 && seg1 == 0xff9b {
        let embedded = ipv4_from_two_segments(seg6, seg7);
        if seg2 == 1 || validate_ipv4(embedded, false, false).is_err() {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
                format!("NAT64 IPv6 address `{addr}` targeting `{embedded}` is blocked"),
            ));
        }
    }
    // 6to4 (`2002::/16`)
    if seg0 == 0x2002 {
        let embedded = ipv4_from_two_segments(seg1, seg2);
        if validate_ipv4(embedded, false, false).is_err() {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
                format!("6to4 IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
    }
    // Teredo (`2001:0000::/32`)
    if seg0 == 0x2001 && seg1 == 0x0000 {
        let embedded = ipv4_from_two_segments(!seg6, !seg7);
        if validate_ipv4(embedded, false, false).is_err() {
            return Err(ForgeError::origin_denied(
                ForgeHostViolationKind::Ipv4MappedIpv6Bypass,
                format!("Teredo IPv6 address `{addr}` embeds blocked IPv4 `{embedded}`"),
            ));
        }
    }
    if addr.is_multicast() {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::MulticastAddress,
            format!("multicast IPv6 address `{addr}` is blocked"),
        ));
    }
    // Link-local `fe80::/10` and AWS EC2 IPv6 IMDS (`fd00:ec2::254`) are ALWAYS blocked
    // even when private corporate networks are enabled.
    if (seg0 & 0xffc0) == 0xfe80 || addr == AWS_EC2_IPV6_IMDS {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::LinkLocalOrMetadata,
            format!("link-local / cloud metadata IPv6 address `{addr}` is blocked"),
        ));
    }
    // Deprecated site-local `fec0::/10`
    if (seg0 & 0xffc0) == 0xfec0 {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::PrivateAddress,
            format!("site-local IPv6 address `{addr}` is blocked"),
        ));
    }
    // Unique local `fc00::/7` (AWS EC2 IPv6 IMDS `fd00:ec2::254` excluded above).
    if (seg0 & 0xfe00) == 0xfc00 {
        if allow_private_network {
            return Ok(());
        }
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::PrivateAddress,
            format!("unique-local IPv6 address `{addr}` is blocked"),
        ));
    }
    // Fail closed on all prefixes outside the IANA global unicast range `2000::/3`
    // (blocks `1::1`, RFC 6666 discard-only `100::/64`, `5f00::/16` SRv6, `fe00::/9`,
    // NAT64 `64:ff9b::/96`, etc.).
    if (seg0 & 0xe000) != 0x2000 {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::ReservedAddress,
            format!("non-global IPv6 address `{addr}` outside 2000::/3 is blocked"),
        ));
    }
    // Non-global IETF special-purpose prefixes inside `2000::/3`:
    // - `2001:0000::/23` IETF Protocol Assignments (Teredo `2001::/32`, benchmarking `2001:2::/48`,
    //   ORCHID `2001:10::/28`, ORCHIDv2 `2001:20::/28`, DRIP `2001:30::/28`, etc.)
    // - `2001:0db8::/32` Documentation (RFC 3849)
    // - `3fff::/20` Documentation (RFC 9637)
    let is_ietf_protocol = seg0 == 0x2001 && (seg1 & 0xfe00) == 0x0000;
    let is_doc_rfc3849 = seg0 == 0x2001 && seg1 == 0x0db8;
    let is_doc_rfc9637 = seg0 == 0x3fff && (seg1 & 0xf000) == 0x0000;
    if is_ietf_protocol || is_doc_rfc3849 || is_doc_rfc9637 {
        return Err(ForgeError::origin_denied(
            ForgeHostViolationKind::ReservedAddress,
            format!("reserved or non-global IPv6 address `{addr}` is blocked"),
        ));
    }
    Ok(())
}
