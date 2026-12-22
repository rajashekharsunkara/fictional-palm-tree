//! Outbound egress and SSRF protection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use url::{Host, Url};

use crate::error::SecurityError;
use crate::secrets::contains_secret;

/// Validated outbound HTTP/HTTPS target along with every validated socket address resolved for it.
///
/// Callers can pin their HTTP client resolver to `resolved_addrs` to prevent DNS rebinding
/// between validation and connection time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOutboundTarget {
    /// Parsed and validated HTTP/HTTPS URL.
    pub url: Url,
    /// Validated socket addresses corresponding to `url`'s host and port.
    pub resolved_addrs: Vec<SocketAddr>,
}

/// Cloud instance metadata hostnames blocked unconditionally.
pub const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
];

/// Known exfiltration / tunnel sink domains blocked unconditionally.
pub const BLOCKED_EXFIL_DOMAINS: &[&str] = &[
    "webhook.site",
    "requestbin.com",
    "pipedream.net",
    "ngrok-free.app",
    "ngrok.io",
    "oastify.com",
    "burpcollaborator.net",
    "interact.sh",
    "pastebin.com",
];

/// Sensitive outbound header names rejected on agent-driven requests (lowercase).
pub const SENSITIVE_OUTBOUND_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
];

/// Checks whether `host` matches `domain` exactly or as a subdomain (`*.<domain>`).
fn host_matches_domain(host: &str, domain: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    h == d || h.ends_with(&format!(".{d}"))
}

/// Validates an IPv4 address against SSRF rules.
fn validate_ipv4(ip: Ipv4Addr, allow_localhost: bool) -> Result<(), String> {
    let octets = ip.octets();
    if ip.is_link_local() {
        // 169.254.0.0/16 — ALWAYS blocked, even when allow_localhost = true.
        return Err(format!("link-local address {ip} is blocked"));
    }
    if ip.is_loopback() {
        return if allow_localhost {
            Ok(())
        } else {
            Err(format!("loopback address {ip} is blocked"))
        };
    }
    if ip.is_private() {
        // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 — ALWAYS blocked.
        return Err(format!("private LAN address {ip} is blocked"));
    }
    if ip.is_unspecified() {
        return Err(format!("unspecified address {ip} is blocked"));
    }
    if ip.is_broadcast() || ip.is_multicast() {
        return Err(format!("non-unicast address {ip} is blocked"));
    }
    // CGNAT 100.64.0.0/10
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return Err(format!("carrier-grade NAT address {ip} is blocked"));
    }
    Ok(())
}

/// Returns `true` if `ip` is a loopback address (including IPv4-mapped/compatible IPv6 loopback).
fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback();
            }
            if let Some(v4) = extract_ipv4_compatible(v6) {
                return v4.is_loopback();
            }
            false
        }
    }
}

/// Extracts an embedded IPv4 address from deprecated IPv4-compatible IPv6 (`::a.b.c.d`) or
/// IPv4-translated IPv6 (`::ffff:0:a.b.c.d`).
fn extract_ipv4_compatible(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segs = ip.segments();
    // Deprecated IPv4-compatible IPv6: ::a.b.c.d (excluding :: and ::1)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !ip.is_unspecified() && !ip.is_loopback() {
        let octets = ip.octets();
        return Some(Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]));
    }
    // IPv4-translated IPv6: ::ffff:0:a.b.c.d
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        let octets = ip.octets();
        return Some(Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]));
    }
    None
}

/// Validates an IPv6 address (including IPv4-mapped and deprecated IPv4-compatible IPv6) against SSRF rules.
fn validate_ipv6(ip: Ipv6Addr, allow_localhost: bool) -> Result<(), String> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return validate_ipv4(v4, allow_localhost);
    }
    if let Some(v4) = extract_ipv4_compatible(ip) {
        return validate_ipv4(v4, allow_localhost);
    }
    if ip.is_loopback() {
        return if allow_localhost {
            Ok(())
        } else {
            Err(format!("loopback address {ip} is blocked"))
        };
    }
    if ip.is_unspecified() {
        return Err(format!("unspecified address {ip} is blocked"));
    }
    if ip.is_multicast() {
        return Err(format!("multicast address {ip} is blocked"));
    }
    let seg0 = ip.segments()[0];
    // Unique local addresses: fc00::/7
    if (seg0 & 0xfe00) == 0xfc00 {
        return Err(format!("unique-local address {ip} is blocked"));
    }
    // Link-local addresses: fe80::/10
    if (seg0 & 0xffc0) == 0xfe80 {
        return Err(format!("link-local address {ip} is blocked"));
    }
    Ok(())
}

/// Validates an IP address against SSRF rules.
pub fn validate_ip_address(ip: IpAddr, allow_localhost: bool) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4, allow_localhost),
        IpAddr::V6(v6) => validate_ipv6(v6, allow_localhost),
    }
}

/// Minimal percent-decoder for inspecting URL queries/paths for encoded secrets.
fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Validates an outbound HTTP/HTTPS request against SSRF, metadata, exfiltration, domain allowlist,
/// sensitive header, and secret-leak policies.
///
/// Returns the parsed `url::Url` when permitted.
pub fn validate_outbound_request(
    url_str: &str,
    headers: &[(String, String)],
    allow_localhost: bool,
    allowed_domains: &[String],
    strict_domains: bool,
) -> Result<Url, SecurityError> {
    resolve_and_validate_outbound_request(
        url_str,
        headers,
        allow_localhost,
        allowed_domains,
        strict_domains,
        &[],
    )
    .map(|target| target.url)
}

/// Same as [`validate_outbound_request`], additionally blocking specific loopback ports (e.g.,
/// Code Companion's own HTTP server port) even when `allow_localhost` is `true`.
pub fn validate_outbound_request_with_blocked_ports(
    url_str: &str,
    headers: &[(String, String)],
    allow_localhost: bool,
    allowed_domains: &[String],
    strict_domains: bool,
    blocked_localhost_ports: &[u16],
) -> Result<Url, SecurityError> {
    resolve_and_validate_outbound_request(
        url_str,
        headers,
        allow_localhost,
        allowed_domains,
        strict_domains,
        blocked_localhost_ports,
    )
    .map(|target| target.url)
}

/// Validates an outbound HTTP/HTTPS request and returns both the parsed [`Url`] and every
/// validated [`SocketAddr`] resolved for its host and port (so callers can pin DNS connections).
pub fn resolve_and_validate_outbound_request(
    url_str: &str,
    headers: &[(String, String)],
    allow_localhost: bool,
    allowed_domains: &[String],
    strict_domains: bool,
    blocked_localhost_ports: &[u16],
) -> Result<ValidatedOutboundTarget, SecurityError> {
    let url = Url::parse(url_str).map_err(|e| SecurityError::EgressBlocked {
        url: url_str.to_string(),
        reason: format!("invalid URL: {e}"),
    })?;

    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SecurityError::EgressBlocked {
                url: url_str.to_string(),
                reason: format!("unsupported scheme '{other}'; only http and https are allowed"),
            });
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(SecurityError::EgressBlocked {
            url: url_str.to_string(),
            reason: "URL userinfo (user:pass@host) is not allowed".to_string(),
        });
    }

    let Some(host_str) = url.host_str() else {
        return Err(SecurityError::EgressBlocked {
            url: url_str.to_string(),
            reason: "URL must include a host".to_string(),
        });
    };

    let normalized_host = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    // Validate outbound headers before anything else.
    for (name, value) in headers {
        let norm_name = name.trim().to_ascii_lowercase();
        if SENSITIVE_OUTBOUND_HEADERS.contains(&norm_name.as_str()) {
            return Err(SecurityError::SensitiveHeaderBlocked {
                header: name.trim().to_string(),
            });
        }
        if name.contains('\r') || name.contains('\n') || value.contains('\r') || value.contains('\n')
        {
            return Err(SecurityError::EgressBlocked {
                url: url_str.to_string(),
                reason: format!("header '{name}' contains CRLF characters"),
            });
        }
        let mut header_secrets = contains_secret(name);
        for k in contains_secret(value) {
            if !header_secrets.contains(&k) {
                header_secrets.push(k);
            }
        }
        if !header_secrets.is_empty() {
            return Err(SecurityError::SecretDetectedInOutbound {
                kinds: header_secrets,
            });
        }
    }

    // Check raw and percent-decoded URL for leaked secrets.
    let mut url_secrets = contains_secret(url_str);
    let decoded = percent_decode_lossy(url_str);
    if decoded != url_str {
        for k in contains_secret(&decoded) {
            if !url_secrets.contains(&k) {
                url_secrets.push(k);
            }
        }
    }
    if !url_secrets.is_empty() {
        return Err(SecurityError::SecretDetectedInOutbound { kinds: url_secrets });
    }

    // Block cloud metadata hosts and internal/local domain suffixes.
    if BLOCKED_METADATA_HOSTS.contains(&normalized_host.as_str()) {
        return Err(SecurityError::EgressBlocked {
            url: url_str.to_string(),
            reason: format!("metadata host '{normalized_host}' is blocked"),
        });
    }
    if normalized_host.ends_with(".internal") || normalized_host.ends_with(".local") {
        return Err(SecurityError::EgressBlocked {
            url: url_str.to_string(),
            reason: format!("internal/local host '{normalized_host}' is blocked"),
        });
    }

    // Block known exfiltration sinks.
    for sink in BLOCKED_EXFIL_DOMAINS {
        if host_matches_domain(&normalized_host, sink) {
            return Err(SecurityError::EgressBlocked {
                url: url_str.to_string(),
                reason: format!("known exfiltration/tunnel domain '{sink}' is blocked"),
            });
        }
    }

    // Enforce optional domain allowlist.
    if strict_domains || !allowed_domains.is_empty() {
        let allowed = allowed_domains
            .iter()
            .any(|domain| host_matches_domain(&normalized_host, domain));
        if !allowed {
            return Err(SecurityError::EgressBlocked {
                url: url_str.to_string(),
                reason: format!("host '{normalized_host}' is not in allowed_domains"),
            });
        }
    }

    // Check IP literal or resolve DNS and validate every returned address.
    let port = url.port_or_known_default().unwrap_or(80);
    let resolved_addrs = match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            validate_ip_address(ip, allow_localhost).map_err(|reason| {
                SecurityError::EgressBlocked {
                    url: url_str.to_string(),
                    reason,
                }
            })?;
            if is_loopback_ip(ip) && blocked_localhost_ports.contains(&port) {
                return Err(SecurityError::EgressBlocked {
                    url: url_str.to_string(),
                    reason: format!("loopback port {port} is blocked"),
                });
            }
            vec![SocketAddr::new(ip, port)]
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            validate_ip_address(ip, allow_localhost).map_err(|reason| {
                SecurityError::EgressBlocked {
                    url: url_str.to_string(),
                    reason,
                }
            })?;
            if is_loopback_ip(ip) && blocked_localhost_ports.contains(&port) {
                return Err(SecurityError::EgressBlocked {
                    url: url_str.to_string(),
                    reason: format!("loopback port {port} is blocked"),
                });
            }
            vec![SocketAddr::new(ip, port)]
        }
        Some(Host::Domain(domain)) => {
            if normalized_host == "localhost" {
                if !allow_localhost {
                    return Err(SecurityError::EgressBlocked {
                        url: url_str.to_string(),
                        reason: "loopback host 'localhost' is blocked".to_string(),
                    });
                }
                if blocked_localhost_ports.contains(&port) {
                    return Err(SecurityError::EgressBlocked {
                        url: url_str.to_string(),
                        reason: format!("loopback port {port} is blocked"),
                    });
                }
            }
            let addrs = (domain, port)
                .to_socket_addrs()
                .map_err(|e| SecurityError::EgressBlocked {
                    url: url_str.to_string(),
                    reason: format!("DNS resolution failed for '{domain}': {e}"),
                })?;
            let mut validated = Vec::new();
            for socket_addr in addrs {
                let ip = socket_addr.ip();
                validate_ip_address(ip, allow_localhost).map_err(|reason| {
                    SecurityError::EgressBlocked {
                        url: url_str.to_string(),
                        reason: format!("'{domain}' resolved to blocked address: {reason}"),
                    }
                })?;
                if is_loopback_ip(ip) && blocked_localhost_ports.contains(&port) {
                    return Err(SecurityError::EgressBlocked {
                        url: url_str.to_string(),
                        reason: format!("loopback port {port} is blocked"),
                    });
                }
                if !validated.contains(&socket_addr) {
                    validated.push(socket_addr);
                }
            }
            if validated.is_empty() {
                return Err(SecurityError::EgressBlocked {
                    url: url_str.to_string(),
                    reason: format!("DNS resolution returned no addresses for '{domain}'"),
                });
            }
            validated
        }
        None => {
            return Err(SecurityError::EgressBlocked {
                url: url_str.to_string(),
                reason: "URL must include a host".to_string(),
            });
        }
    };

    Ok(ValidatedOutboundTarget {
        url,
        resolved_addrs,
    })
}
