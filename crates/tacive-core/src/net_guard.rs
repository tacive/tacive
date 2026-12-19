//! Shared outbound URL / host SSRF validation and bounded response readers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;
use http::StatusCode;
use reqwest::Url;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tacive_sdk::HandlerError;
use tokio::time::{Instant, timeout_at};

/// Validate an outbound `http`/`https` URL before registering an upstream origin or endpoint.
pub fn validate_outbound_url(
    raw: &str,
    allow_query: bool,
    block_private: bool,
) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL cannot be empty".to_owned());
    }
    if trimmed.contains('\\') || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err("URL contains disallowed characters".to_owned());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid URL `{trimmed}`: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("URL `{trimmed}` must use http or https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("URL `{trimmed}` must not contain userinfo"));
    }
    if parsed.fragment().is_some() {
        return Err(format!("URL `{trimmed}` must not contain a fragment"));
    }
    if !allow_query && parsed.query().is_some() {
        return Err(format!("URL `{trimmed}` must not contain a query string"));
    }
    validate_url_host(&parsed, block_private)?;
    Ok(parsed)
}

/// Validate an outbound URL that carries credentials or secrets (e.g. OAuth2 `token_url`).
///
/// Requires `https://` for all non-loopback targets; plain `http://` is permitted only for
/// loopback hosts (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`) when `block_private` is
/// `false`.
pub fn validate_secure_outbound_url(
    raw: &str,
    allow_query: bool,
    block_private: bool,
) -> Result<Url, String> {
    let parsed = validate_outbound_url(raw, allow_query, block_private)?;
    if parsed.scheme() != "https" && !is_loopback_url(&parsed) {
        return Err(format!(
            "URL `{}` must use https for non-loopback hosts",
            raw.trim()
        ));
    }
    Ok(parsed)
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Some(url::Host::Domain(domain)) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            lower == "localhost" || lower.ends_with(".localhost")
        }
        None => false,
    }
}

/// Validate a parsed `Url`'s host against cloud-metadata / SSRF blocklists.
pub fn validate_url_host(url: &Url, block_private: bool) -> Result<(), String> {
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "URL must contain a host".to_owned())?;
    validate_host_str(host, block_private)
}

/// Returns `true` when `url` points to a loopback or private/internal address or hostname.
#[allow(dead_code)]
pub(crate) fn is_loopback_or_private_url(url: &Url) -> bool {
    validate_url_host(url, true).is_err()
}

/// Validate a bare hostname or IP literal (for origins, DB hosts, OAuth/JWKS endpoints).
///
/// Unconditionally blocks unspecified addresses (`0.0.0.0/8`, `::`), cloud metadata/link-local
/// (`169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`),
/// and multicast/reserved ranges. When `block_private` is `true`, also blocks loopback,
/// RFC 1918 private networks, CGNAT, and IPv6 ULA (`fc00::/7`).
pub fn validate_host_str(host: &str, block_private: bool) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("host cannot be empty".to_owned());
    }
    if trimmed.contains(['/', '\\', '?', '#', '@'])
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(format!("host `{trimmed}` contains disallowed characters"));
    }

    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return validate_ip_addr(ip, block_private);
    }

    let lower = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.internal"
            | "metadata.aws.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || lower.ends_with(".metadata")
        || lower.ends_with(".metadata.google.internal")
    {
        return Err(format!(
            "host `{trimmed}` targets a blocked metadata domain"
        ));
    }

    if block_private
        && (lower == "localhost"
            || lower.ends_with(".localhost")
            || lower.ends_with(".local")
            || lower.ends_with(".internal"))
    {
        return Err(format!(
            "host `{trimmed}` targets a private or loopback host"
        ));
    }

    Ok(())
}

pub fn validate_ip_addr(ip: IpAddr, block_private: bool) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4, block_private),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_ipv4(mapped, block_private);
            }
            let segs = v6.segments();
            // Deprecated IPv4-compatible IPv6 (::w.x.y.z) must satisfy IPv4 rules too.
            if segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_unspecified() && !v6.is_loopback() {
                let embedded = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return validate_ipv4(embedded, block_private);
            }
            validate_ipv6(v6, block_private)
        }
    }
}

fn validate_ipv4(v4: Ipv4Addr, block_private: bool) -> Result<(), String> {
    let o = v4.octets();
    // Unconditional blocks: unspecified (0.0.0.0/8), link-local/IMDS (169.254.0.0/16),
    // Alibaba metadata (100.100.100.200), multicast (224.0.0.0/4), reserved/broadcast (240.0.0.0/4).
    if o[0] == 0
        || v4.is_link_local()
        || v4 == Ipv4Addr::new(100, 100, 100, 200)
        || v4.is_multicast()
        || o[0] >= 240
    {
        return Err(format!("IPv4 target `{v4}` is blocked"));
    }
    if block_private
        && (v4.is_loopback()
            || v4.is_private()
            || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
            || (o[0] == 198 && matches!(o[1], 18 | 19)))
    {
        return Err(format!("private/loopback IPv4 target `{v4}` is blocked"));
    }
    Ok(())
}

fn validate_ipv6(v6: Ipv6Addr, block_private: bool) -> Result<(), String> {
    let segs = v6.segments();
    // Unconditional: ::, ff00::/8 multicast, fe80::/10 link-local, fec0::/10 site-local,
    // AWS IPv6 IMDS (fd00:ec2::254).
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
    if v6.is_unspecified() || v6.is_multicast() || is_link_local || is_site_local || is_aws_imds_v6
    {
        return Err(format!("IPv6 target `{v6}` is blocked"));
    }
    if block_private && (v6.is_loopback() || (segs[0] & 0xfe00) == 0xfc00) {
        return Err(format!("private/loopback IPv6 target `{v6}` is blocked"));
    }
    Ok(())
}

/// Resolve `host:port` via system DNS (or parse IP literal) and validate every returned IP address.
pub async fn resolve_and_validate_host(
    host: &str,
    port: u16,
    block_private: bool,
) -> Result<Vec<SocketAddr>, String> {
    validate_host_str(host, block_private)?;
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        validate_ip_addr(ip, block_private)?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((unbracketed, port))
        .await
        .map_err(|e| format!("failed resolving host `{trimmed}`: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err(format!("host `{trimmed}` resolved to no IP addresses"));
    }
    for addr in &resolved {
        validate_ip_addr(addr.ip(), block_private)?;
    }
    Ok(resolved)
}

/// How long a successful request-path validation of a database host is reused before re-resolving.
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) const PINNED_HOST_CHECK_TTL: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(any(feature = "postgres", feature = "mysql"))]
#[derive(Default)]
struct PinnedHostState {
    validated: Option<(Vec<IpAddr>, std::time::Instant)>,
    last_error: Option<String>,
}

/// SSRF guard for a database host under `block_private`: resolves and validates its addresses so
/// connections can be pinned to them, caching the last successful validation for the request path.
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub(crate) struct PinnedHost {
    host: String,
    port: u16,
    ttl: std::time::Duration,
    guardrails: Option<std::sync::Arc<crate::tunnel::TunnelGuardrails>>,
    state: std::sync::RwLock<PinnedHostState>,
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
impl PinnedHost {
    pub(crate) fn new(host: &str, port: u16) -> Self {
        Self {
            host: host.trim().to_owned(),
            port,
            ttl: PINNED_HOST_CHECK_TTL,
            guardrails: None,
            state: std::sync::RwLock::new(PinnedHostState::default()),
        }
    }

    pub(crate) fn with_guardrails(
        host: &str,
        port: u16,
        guardrails: std::sync::Arc<crate::tunnel::TunnelGuardrails>,
    ) -> Self {
        Self {
            host: host.trim().to_owned(),
            port,
            ttl: PINNED_HOST_CHECK_TTL,
            guardrails: Some(guardrails),
            state: std::sync::RwLock::new(PinnedHostState::default()),
        }
    }

    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// Resolve the host now, validate every address, and record the outcome.
    pub(crate) async fn resolve(&self) -> Result<Vec<IpAddr>, String> {
        let resolved = if let Some(guardrails) = &self.guardrails {
            guardrails.validate_and_resolve(&self.host, self.port).await
        } else {
            resolve_and_validate_host(&self.host, self.port, true).await
        };
        let result = resolved.map(|addrs| {
            let mut ips: Vec<IpAddr> = Vec::with_capacity(addrs.len());
            for addr in addrs {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
            ips
        });
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &result {
            Ok(ips) => {
                state.validated = Some((ips.clone(), std::time::Instant::now()));
                state.last_error = None;
            }
            Err(msg) => {
                state.validated = None;
                state.last_error = Some(msg.clone());
            }
        }
        result
    }

    /// Validated addresses, reusing the last successful validation while it is younger than the TTL.
    #[cfg_attr(not(feature = "mysql"), allow(dead_code))]
    pub(crate) async fn validated_ips(&self) -> Result<Vec<IpAddr>, String> {
        if let Some(ips) = self.cached_fresh() {
            return Ok(ips);
        }
        self.resolve().await
    }

    /// Message of the most recent failed validation, cleared by the next successful one.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn blocked_reason(&self) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_error
            .clone()
    }

    fn cached_fresh(&self) -> Option<Vec<IpAddr>> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state
            .validated
            .as_ref()
            .filter(|(_, at)| at.elapsed() < self.ttl)
            .map(|(ips, _)| ips.clone())
    }
}

/// `reqwest::dns::Resolve` implementation that rejects DNS responses resolving to blocked IPs.
#[derive(Debug, Clone, Copy)]
pub struct SsrfGuardDnsResolver {
    block_private: bool,
}

impl SsrfGuardDnsResolver {
    pub fn new(block_private: bool) -> Self {
        Self { block_private }
    }
}

impl Resolve for SsrfGuardDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let block_private = self.block_private;
        Box::pin(async move {
            let addrs = resolve_and_validate_host(name.as_str(), 0, block_private)
                .await
                .map_err(|msg| -> Box<dyn std::error::Error + Send + Sync> {
                    Box::new(io::Error::new(io::ErrorKind::PermissionDenied, msg))
                })?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Stream a `reqwest::Response` up to `max_bytes` bounded by an absolute `deadline`.
pub(crate) async fn read_reqwest_bytes_limited(
    mut res: reqwest::Response,
    max_bytes: usize,
    deadline: Instant,
    err_code: &'static str,
) -> Result<Bytes, HandlerError> {
    if let Some(len) = res.content_length()
        && len as usize > max_bytes
    {
        return Err(HandlerError::new(
            StatusCode::BAD_GATEWAY,
            err_code,
            format!("upstream response exceeds {max_bytes} byte limit"),
        ));
    }

    let mut buf = Vec::new();
    loop {
        let next = timeout_at(deadline, res.chunk()).await.map_err(|_| {
            HandlerError::new(
                StatusCode::GATEWAY_TIMEOUT,
                err_code,
                "upstream response body timed out",
            )
        })?;
        let chunk = next.map_err(|_| {
            HandlerError::new(
                StatusCode::BAD_GATEWAY,
                err_code,
                "failed reading upstream response body",
            )
        })?;
        let Some(chunk) = chunk else {
            break;
        };
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(HandlerError::new(
                StatusCode::BAD_GATEWAY,
                err_code,
                format!("upstream response exceeds {max_bytes} byte limit"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_secure_outbound_url_enforces_https_for_non_loopback() {
        assert!(
            validate_secure_outbound_url("https://oauth.example.com/token", true, false).is_ok()
        );
        assert!(
            validate_secure_outbound_url("https://oauth.example.com/token", true, true).is_ok()
        );
        assert!(
            validate_secure_outbound_url("http://oauth.example.com/token", true, false).is_err()
        );
        assert!(validate_secure_outbound_url("http://10.0.0.5/token", true, false).is_err());
        assert!(validate_secure_outbound_url("http://127.0.0.1:8080/token", true, false).is_ok());
        assert!(validate_secure_outbound_url("http://[::1]:8080/token", true, false).is_ok());
        assert!(validate_secure_outbound_url("http://localhost:8080/token", true, false).is_ok());
        assert!(validate_secure_outbound_url("http://127.0.0.1:8080/token", true, true).is_err());
        assert!(validate_secure_outbound_url("http://localhost:8080/token", true, true).is_err());
    }

    #[tokio::test]
    async fn resolve_and_validate_rejects_localhost_and_metadata_when_blocked() {
        assert!(
            resolve_and_validate_host("127.0.0.1", 80, true)
                .await
                .is_err()
        );
        assert!(
            resolve_and_validate_host("[::ffff:169.254.169.254]", 80, true)
                .await
                .is_err()
        );
        assert!(
            resolve_and_validate_host("10.0.0.5", 5432, true)
                .await
                .is_err()
        );
        assert!(
            resolve_and_validate_host("localhost", 80, true)
                .await
                .is_err()
        );
        assert!(
            resolve_and_validate_host("127.0.0.1", 80, false)
                .await
                .is_ok()
        );

        let resolver = SsrfGuardDnsResolver::new(true);
        let name: Name = "localhost".parse().unwrap();
        assert!(resolver.resolve(name).await.is_err());
    }

    #[cfg(any(feature = "postgres", feature = "mysql"))]
    #[tokio::test]
    async fn pinned_host_fails_closed_and_records_the_reason() {
        let guard = PinnedHost::new("127.0.0.1", 5432);
        let err = guard.validated_ips().await.unwrap_err();
        assert!(err.contains("127.0.0.1"));
        assert_eq!(guard.blocked_reason().as_deref(), Some(err.as_str()));
        assert!(guard.cached_fresh().is_none());

        let public = PinnedHost::new(" 203.0.113.7 ", 5432);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(public.validated_ips().await.unwrap(), vec![ip]);
        assert_eq!(public.cached_fresh(), Some(vec![ip]));
        assert!(public.blocked_reason().is_none());
    }

    #[cfg(any(feature = "postgres", feature = "mysql"))]
    #[tokio::test]
    async fn pinned_host_reuses_validation_within_ttl_and_revalidates_when_stale() {
        // Seed a cached validation for a host that fails validation if actually resolved,
        // so a passing check proves the cache answered without resolving.
        let guard = PinnedHost::new("127.0.0.1", 5432);
        let seeded: IpAddr = "203.0.113.9".parse().unwrap();
        guard.state.write().unwrap().validated = Some((vec![seeded], std::time::Instant::now()));
        assert_eq!(guard.validated_ips().await.unwrap(), vec![seeded]);
        assert_eq!(guard.validated_ips().await.unwrap(), vec![seeded]);

        let Some(stale) = std::time::Instant::now()
            .checked_sub(PINNED_HOST_CHECK_TTL + std::time::Duration::from_secs(1))
        else {
            return;
        };
        guard.state.write().unwrap().validated = Some((vec![seeded], stale));
        assert!(guard.validated_ips().await.is_err());
        assert!(guard.cached_fresh().is_none());
        assert!(guard.blocked_reason().is_some());
    }
}
