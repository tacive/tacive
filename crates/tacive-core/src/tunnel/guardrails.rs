//! Local blast-radius guardrails enforced inside `tacive-tunnel` regardless of cloud config.
//!
//! Guarantees:
//! - Cloud metadata / link-local / unspecified / multicast / reserved IPs and metadata hostnames
//!   are ALWAYS blocked, even when `allow_hosts`, `allow_cidrs`, or `allow_loopback` are set.
//! - Loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`) is blocked by default unless
//!   `allow_loopback` is enabled or `allow_hosts` explicitly names that loopback target.
//! - DNS resolution is checked post-lookup on every returned IP to block DNS rebinding.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::net_guard::{validate_host_str, validate_ip_addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    raw: String,
    host: String,
    wildcard: bool,
    port: Option<u16>,
}

impl HostPattern {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("allow_hosts entry cannot be empty".to_owned());
        }
        if trimmed.contains(['/', '\\', '?', '#', '@'])
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(format!("invalid allow_hosts entry `{trimmed}`"));
        }

        let (host_part, port) = split_host_and_port(trimmed)?;
        let (wildcard, host_body) = if let Some(rest) = host_part.strip_prefix("*.") {
            if rest.is_empty() || !rest.contains('.') && rest.eq_ignore_ascii_case("localhost") {
                return Err(format!(
                    "allow_hosts wildcard `{trimmed}` must specify a concrete domain suffix"
                ));
            }
            (true, rest)
        } else if host_part == "*" {
            return Err("allow_hosts entry `*` is not permitted".to_owned());
        } else {
            (false, host_part)
        };

        let normalized = normalize_host(host_body);
        if normalized.is_empty() {
            return Err(format!("invalid allow_hosts entry `{trimmed}`"));
        }
        if wildcard && normalized.parse::<IpAddr>().is_ok() {
            return Err(format!("wildcard not allowed on IP literal `{trimmed}`"));
        }

        Ok(Self {
            raw: trimmed.to_owned(),
            host: normalized,
            wildcard,
            port,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn matches(&self, host: &str, port: Option<u16>) -> bool {
        if let Some(expected_port) = self.port
            && port != Some(expected_port)
        {
            return false;
        }
        let target = normalize_host(host);
        if self.wildcard {
            target.len() > self.host.len() + 1
                && target.ends_with(&self.host)
                && target.as_bytes()[target.len() - self.host.len() - 1] == b'.'
        } else {
            target == self.host
        }
    }

    fn is_explicit_loopback(&self) -> bool {
        !self.wildcard && is_loopback_host_or_ip(&self.host)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpNet {
    raw: String,
    addr: IpAddr,
    prefix_len: u8,
}

impl IpNet {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("CIDR entry cannot be empty".to_owned());
        }
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip_part, len_part)) => {
                let len = len_part
                    .parse::<u8>()
                    .map_err(|_| format!("invalid CIDR prefix `{trimmed}`"))?;
                (ip_part, Some(len))
            }
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR `{trimmed}`"))?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = prefix_opt.unwrap_or(max_bits);
        if prefix_len > max_bits {
            return Err(format!("CIDR prefix length out of range in `{trimmed}`"));
        }
        // Normalize IPv4-mapped IPv6 CIDRs (e.g. `::ffff:10.0.0.0/104`) into IPv4 so
        // `prefix_len` always matches the normalized address family.
        let (addr, prefix_len) = match ip {
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
                if prefix_len < 96 {
                    return Err(format!(
                        "IPv4-mapped IPv6 CIDR `{trimmed}` requires prefix >= 96"
                    ));
                }
                (IpAddr::V4(v6.to_ipv4_mapped().unwrap()), prefix_len - 96)
            }
            other => (other, prefix_len),
        };
        Ok(Self {
            raw: trimmed.to_owned(),
            addr,
            prefix_len,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn contains(&self, candidate: IpAddr) -> bool {
        let candidate = unwrap_ipv4_mapped(candidate);
        let net_addr = unwrap_ipv4_mapped(self.addr);
        match (net_addr, candidate) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix_len)
                };
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix_len)
                };
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TunnelGuardrails {
    pub allow_hosts: Vec<HostPattern>,
    pub allow_cidrs: Vec<IpNet>,
    pub allow_loopback: bool,
    pub read_only: bool,
    pub allow_cloud_secrets: bool,
    pub allow_cloud_identity: bool,
    pub capabilities: Vec<String>,
    pub ca_cert_file: Option<PathBuf>,
    pub max_in_flight: u32,
}

impl Default for TunnelGuardrails {
    fn default() -> Self {
        Self {
            allow_hosts: Vec::new(),
            allow_cidrs: Vec::new(),
            allow_loopback: false,
            read_only: false,
            allow_cloud_secrets: false,
            allow_cloud_identity: false,
            capabilities: vec![
                "postgres".to_owned(),
                "mysql".to_owned(),
                "http".to_owned(),
                "mcp".to_owned(),
            ],
            ca_cert_file: None,
            max_in_flight: 64,
        }
    }
}

impl TunnelGuardrails {
    pub fn allow_hosts_summary(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .allow_hosts
            .iter()
            .map(|h| h.as_str().to_owned())
            .collect();
        for cidr in &self.allow_cidrs {
            out.push(cidr.as_str().to_owned());
        }
        if self.allow_loopback {
            out.push("loopback".to_owned());
        }
        out
    }

    pub fn allows_capability(&self, handler: &str) -> bool {
        self.capabilities
            .iter()
            .any(|cap| cap.eq_ignore_ascii_case(handler.trim()))
    }

    pub async fn validate_and_resolve(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, String> {
        // Unconditionally blocks metadata hostnames, unspecified/multicast/reserved IPs.
        validate_host_str(host, false)?;

        let normalized = normalize_host(host);
        let explicit_loopback = self
            .allow_hosts
            .iter()
            .any(|pat| pat.is_explicit_loopback() && pat.matches(&normalized, Some(port)));
        let host_matched = self
            .allow_hosts
            .iter()
            .any(|pat| pat.matches(&normalized, Some(port)));

        if is_loopback_host_or_ip(&normalized) && !self.allow_loopback && !explicit_loopback {
            return Err(format!(
                "loopback target `{host}:{port}` is blocked (enable `--allow-loopback` or add it to `--allow-hosts`)"
            ));
        }

        if (!self.allow_hosts.is_empty() || !self.allow_cidrs.is_empty())
            && !host_matched
            && self.allow_cidrs.is_empty()
        {
            return Err(format!(
                "target `{host}:{port}` is not permitted by tunnel allow_hosts"
            ));
        }

        let resolved: Vec<SocketAddr> = if let Ok(ip) = normalized.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            tokio::net::lookup_host((normalized.as_str(), port))
                .await
                .map_err(|e| format!("failed resolving target `{host}`: {e}"))?
                .collect()
        };
        if resolved.is_empty() {
            return Err(format!("target `{host}` resolved to no IP addresses"));
        }

        for addr in &resolved {
            // Unconditionally blocks IMDS/link-local/unspecified/multicast/reserved post-DNS.
            validate_ip_addr(addr.ip(), false)?;

            if is_loopback_ip(addr.ip()) && !self.allow_loopback && !explicit_loopback {
                return Err(format!(
                    "target `{host}:{port}` resolved to blocked loopback address `{}`",
                    addr.ip()
                ));
            }

            if !self.allow_hosts.is_empty() || !self.allow_cidrs.is_empty() {
                let cidr_matched = self.allow_cidrs.iter().any(|net| net.contains(addr.ip()));
                if !host_matched && !cidr_matched {
                    return Err(format!(
                        "target `{host}:{port}` (resolved `{}`) is blocked by tunnel allowlist",
                        addr.ip()
                    ));
                }
            }
        }

        Ok(resolved)
    }

    pub async fn validate_url_and_resolve(
        &self,
        raw_url: &str,
    ) -> Result<(reqwest::Url, Vec<SocketAddr>), String> {
        let parsed = crate::net_guard::validate_outbound_url(raw_url, true, false)?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "URL must contain a host".to_owned())?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| "URL must have a known port".to_owned())?;
        let addrs = self.validate_and_resolve(host, port).await?;
        Ok((parsed, addrs))
    }
}

type PinnedAddrMap = HashMap<String, (Vec<SocketAddr>, Instant)>;

/// `reqwest::dns::Resolve` enforcing metadata, loopback, and CIDR/host rules post-DNS,
/// while reusing single-lookup pinned `SocketAddr`s from `resolve_and_pin_url` to avoid
/// double-lookup TOCTOU and preserve port-scoped `allow_hosts` rules.
#[derive(Debug, Clone)]
pub struct TunnelDnsResolver {
    guardrails: Arc<TunnelGuardrails>,
    pinned: Arc<RwLock<PinnedAddrMap>>,
}

impl TunnelDnsResolver {
    pub fn new(guardrails: Arc<TunnelGuardrails>) -> Self {
        Self {
            guardrails,
            pinned: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn validate_and_pin_url(
        &self,
        raw_url: &str,
    ) -> Result<(reqwest::Url, Vec<SocketAddr>), String> {
        let (parsed, addrs) = self.guardrails.validate_url_and_resolve(raw_url).await?;
        if let Some(host) = parsed.host_str() {
            let key = normalize_host(host);
            let now = Instant::now();
            if let Ok(mut map) = self.pinned.write() {
                map.retain(|_, (_, exp)| *exp > now);
                map.insert(key, (addrs.clone(), now + Duration::from_secs(5)));
            }
        }
        Ok((parsed, addrs))
    }
}

impl Resolve for TunnelDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guardrails = Arc::clone(&self.guardrails);
        let pinned = Arc::clone(&self.pinned);
        Box::pin(async move {
            let host = name.as_str();
            let normalized = normalize_host(host);

            if let Ok(guard) = pinned.read()
                && let Some((addrs, exp)) = guard.get(&normalized)
                && *exp > Instant::now()
            {
                let cloned: Vec<SocketAddr> = addrs.clone();
                let iter: Addrs = Box::new(cloned.into_iter());
                return Ok(iter);
            }

            // Fallback when called without `validate_and_pin_url`: deny port-scoped bypasses by
            // requiring port-agnostic match (`port: None`) and full metadata/loopback checks.
            validate_host_str(host, false).map_err(perm_err)?;
            let resolved: Vec<SocketAddr> = if let Ok(ip) = normalized.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((normalized.as_str(), 0))
                    .await
                    .map_err(|e| {
                        Box::new(io::Error::other(format!(
                            "failed resolving host `{host}`: {e}"
                        ))) as Box<dyn std::error::Error + Send + Sync>
                    })?
                    .collect()
            };
            if resolved.is_empty() {
                return Err(perm_err(format!(
                    "host `{host}` resolved to no IP addresses"
                )));
            }
            let explicit_loopback_host = guardrails
                .allow_hosts
                .iter()
                .any(|pat| pat.is_explicit_loopback() && pat.matches(&normalized, None));
            let host_matched = guardrails
                .allow_hosts
                .iter()
                .any(|pat| pat.matches(&normalized, None));
            for addr in &resolved {
                validate_ip_addr(addr.ip(), false).map_err(perm_err)?;
                if is_loopback_ip(addr.ip())
                    && !guardrails.allow_loopback
                    && !explicit_loopback_host
                {
                    return Err(perm_err(format!(
                        "host `{host}` resolved to blocked loopback address `{}`",
                        addr.ip()
                    )));
                }
                if (!guardrails.allow_hosts.is_empty() || !guardrails.allow_cidrs.is_empty())
                    && !host_matched
                    && !guardrails.allow_cidrs.iter().any(|c| c.contains(addr.ip()))
                {
                    return Err(perm_err(format!(
                        "host `{host}` (resolved `{}`) is blocked by tunnel allowlist",
                        addr.ip()
                    )));
                }
            }
            let iter: Addrs = Box::new(resolved.into_iter());
            Ok(iter)
        })
    }
}

pub fn load_ca_certificates(path: &Path) -> Result<Vec<reqwest::Certificate>, String> {
    let pem = std::fs::read(path)
        .map_err(|e| format!("failed reading CA bundle `{}`: {e}", path.display()))?;
    if pem.is_empty() {
        return Err(format!("CA bundle `{}` is empty", path.display()));
    }
    reqwest::Certificate::from_pem_bundle(&pem)
        .map_err(|e| format!("invalid PEM CA certificate in `{}`: {e}", path.display()))
}

fn perm_err(msg: String) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(io::Error::new(io::ErrorKind::PermissionDenied, msg))
}

fn split_host_and_port(raw: &str) -> Result<(&str, Option<u16>), String> {
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(format!("unclosed IPv6 bracket in `{raw}`"));
        };
        if tail.is_empty() {
            return Ok((host, None));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(format!("invalid port syntax in `{raw}`"));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in `{raw}`"))?;
        return Ok((host, Some(port)));
    }

    if raw.matches(':').count() == 1
        && let Some((host, port_str)) = raw.split_once(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in `{raw}`"))?;
        return Ok((host, Some(port)));
    }

    Ok((raw, None))
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn unwrap_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub(crate) fn is_loopback_ip(ip: IpAddr) -> bool {
    match unwrap_ipv4_mapped(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4 == Ipv4Addr::LOCALHOST,
        IpAddr::V6(v6) => v6.is_loopback() || v6 == Ipv6Addr::LOCALHOST,
    }
}

fn is_loopback_host_or_ip(host: &str) -> bool {
    let norm = normalize_host(host);
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return is_loopback_ip(ip);
    }
    norm == "localhost" || norm.ends_with(".localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn always_blocks_metadata_even_with_allowlist_and_loopback() {
        let g = TunnelGuardrails {
            allow_hosts: vec![
                HostPattern::parse("169.254.169.254").unwrap(),
                HostPattern::parse("metadata.google.internal").unwrap(),
            ],
            allow_cidrs: vec![IpNet::parse("169.254.0.0/16").unwrap()],
            allow_loopback: true,
            ..Default::default()
        };

        assert!(g.validate_and_resolve("169.254.169.254", 80).await.is_err());
        assert!(
            g.validate_and_resolve("::ffff:169.254.169.254", 80)
                .await
                .is_err()
        );
        assert!(
            g.validate_and_resolve("metadata.google.internal", 80)
                .await
                .is_err()
        );
        assert!(g.validate_and_resolve("fd00:ec2::254", 80).await.is_err());
    }

    #[tokio::test]
    async fn blocks_loopback_by_default_unless_allowed_explicitly() {
        let default_g = TunnelGuardrails::default();
        assert!(
            default_g
                .validate_and_resolve("127.0.0.1", 11434)
                .await
                .is_err()
        );
        assert!(
            default_g
                .validate_and_resolve("localhost", 5432)
                .await
                .is_err()
        );

        let ollama_g = TunnelGuardrails {
            allow_hosts: vec![HostPattern::parse("127.0.0.1:11434").unwrap()],
            ..Default::default()
        };
        assert!(
            ollama_g
                .validate_and_resolve("127.0.0.1", 11434)
                .await
                .is_ok()
        );
        assert!(
            ollama_g
                .validate_and_resolve("127.0.0.1", 5432)
                .await
                .is_err()
        );
        assert!(
            ollama_g
                .validate_and_resolve("10.0.0.5", 5432)
                .await
                .is_err()
        );

        let loopback_g = TunnelGuardrails {
            allow_loopback: true,
            ..Default::default()
        };
        assert!(
            loopback_g
                .validate_and_resolve("127.0.0.1", 11434)
                .await
                .is_ok()
        );
        assert!(loopback_g.validate_and_resolve("::1", 11434).await.is_ok());
    }

    #[tokio::test]
    async fn allows_private_cidrs_and_wildcard_hosts() {
        let g = TunnelGuardrails {
            allow_hosts: vec![HostPattern::parse("*.prod.internal:5432").unwrap()],
            allow_cidrs: vec![IpNet::parse("10.20.0.0/16").unwrap()],
            ..Default::default()
        };
        assert!(g.validate_and_resolve("10.20.4.12", 5432).await.is_ok());
        assert!(g.validate_and_resolve("10.21.4.12", 5432).await.is_err());

        let pat = &g.allow_hosts[0];
        assert!(pat.matches("orders.prod.internal", Some(5432)));
        assert!(!pat.matches("orders.prod.internal", Some(3306)));
        assert!(!pat.matches("prod.internal", Some(5432)));
    }

    #[test]
    fn ipv4_mapped_cidr_never_underflows_and_rejects_bad_prefix() {
        let net = IpNet::parse("::ffff:10.0.0.0/104").unwrap();
        assert!(net.contains("10.1.2.3".parse().unwrap()));
        assert!(!net.contains("192.168.1.1".parse().unwrap()));
        assert!(IpNet::parse("::ffff:10.0.0.0/8").is_err());
    }

    #[test]
    fn rejects_unsafe_allow_hosts_patterns() {
        assert!(HostPattern::parse("*").is_err());
        assert!(HostPattern::parse("*.localhost").is_err());
        assert!(HostPattern::parse("*.10.0.0.1").is_err());
        assert!(HostPattern::parse("https://10.0.0.1").is_err());
    }
}
