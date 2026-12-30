//! Resolve authentication sources only across explicitly trusted proxy hops.
use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;

const MAX_PROXIES: usize = 64;
const MAX_HEADER_BYTES: usize = 1024;
const MAX_HOPS: usize = 16;

/// Addresses allowed to supply or append to X-Forwarded-For. Empty by default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<IpNet>);

impl TrustedProxies {
    /// Accept individual IPs and network-aligned CIDRs, never a catch-all /0.
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        if entries.len() > MAX_PROXIES {
            return Err(format!(
                "trusted_proxies accepts at most {MAX_PROXIES} entries"
            ));
        }
        let mut networks = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            let network = proxy_network(entry).ok_or_else(|| {
                format!("trusted_proxies[{index}] must be an IP address or aligned nonzero CIDR")
            })?;
            networks.push(network);
        }
        Ok(Self(networks))
    }

    /// Number of configured IPs and networks.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether forwarding headers are always ignored.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|net| net.contains(&ip))
    }

    /// Peel trusted hops from the right. Ambiguous chains use the TCP peer.
    /// Routers without connection information retain an unknown source.
    pub fn resolve(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
        let peer = peer?.to_canonical();
        if self.trusts(peer) {
            self.forwarded_source(headers).or(Some(peer))
        } else {
            Some(peer)
        }
    }

    fn forwarded_source(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut values = headers.get_all("x-forwarded-for").iter();
        let value = values.next()?;
        if values.next().is_some() || value.as_bytes().len() > MAX_HEADER_BYTES {
            return None;
        }
        let mut source = None;
        for (index, hop) in value.to_str().ok()?.rsplit(',').enumerate() {
            if index >= MAX_HOPS {
                return None;
            }
            let ip = hop.trim().parse::<IpAddr>().ok()?.to_canonical();
            // Validate the entire list, but never let a client-supplied prefix
            // override the first untrusted hop recorded by a trusted proxy.
            if source.is_none() && !self.trusts(ip) {
                source = Some(ip);
            }
        }
        source
    }
}

fn proxy_network(entry: &str) -> Option<IpNet> {
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Some(ip.to_canonical().into());
    }
    let net = entry.parse::<IpNet>().ok()?;
    if net.network() != net.addr() || entry.split_once('/')?.1.starts_with('0') {
        return None;
    }
    let canonical = net.addr().to_canonical();
    if canonical != net.addr() {
        // IPv4-mapped IPv6 prefixes include the 96-bit mapping prefix.
        let prefix = net.prefix_len().checked_sub(96)?;
        return IpNet::new(canonical, prefix).ok().filter(|_| prefix > 0);
    }
    Some(net)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted() -> TrustedProxies {
        TrustedProxies::parse(&["192.0.2.10".into(), "2001:db8:1::/48".into()]).unwrap()
    }

    fn ip(addr: &str) -> Option<IpAddr> {
        Some(addr.parse().unwrap())
    }

    fn forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().unwrap());
        headers
    }

    #[test]
    fn unknown_and_untrusted_peers_ignore_forwarding() {
        let headers = forwarded("198.51.100.5");
        let direct = ip("192.0.2.10");
        let empty = TrustedProxies::default();
        assert!(empty.is_empty());
        assert_eq!(empty.resolve(direct, &headers), direct);
        assert_eq!(trusted().resolve(None, &headers), None);
        assert_eq!(
            trusted().resolve(ip("::ffff:192.0.2.11"), &headers),
            ip("192.0.2.11")
        );
    }

    #[test]
    fn first_untrusted_hop_wins_even_with_a_spoofed_prefix() {
        let proxies = trusted();
        assert_eq!(proxies.len(), 2);
        let headers = forwarded("203.0.113.6, ::ffff:198.51.100.5, 2001:db8:1::1");
        assert_eq!(
            proxies.resolve(ip("::ffff:192.0.2.10"), &headers),
            ip("198.51.100.5")
        );
        let headers = forwarded("2001:db8:2::a, 192.0.2.10");
        assert_eq!(
            proxies.resolve(ip("2001:db8:1::1"), &headers),
            ip("2001:db8:2::a")
        );
    }

    #[test]
    fn missing_duplicate_malformed_or_all_trusted_chains_fall_back_to_peer() {
        let peer = ip("192.0.2.10");
        let proxies = trusted();
        let mut headers = HeaderMap::new();
        headers.insert("forwarded", "for=198.51.100.5".parse().unwrap());
        headers.insert("x-real-ip", "198.51.100.6".parse().unwrap());
        assert_eq!(proxies.resolve(peer, &headers), peer);
        headers.append("x-forwarded-for", "198.51.100.7".parse().unwrap());
        headers.append("X-Forwarded-For", "198.51.100.8".parse().unwrap());
        assert_eq!(proxies.resolve(peer, &headers), peer);
        for value in [
            "",
            "198.51.100.5,",
            "unknown, 198.51.100.5",
            "198.51.100.5:80",
            "[2001:db8::1]",
            "2001:db8:1::1, 192.0.2.10",
        ] {
            assert_eq!(proxies.resolve(peer, &forwarded(value)), peer);
        }
    }

    #[test]
    fn chain_limits_include_the_untrusted_prefix() {
        let peer = ip("192.0.2.10");
        let proxies = trusted();
        let source = "198.51.100.5";
        let hops = [source; MAX_HOPS].join(",");
        let bytes = format!("{source:MAX_HEADER_BYTES$}");
        for limit in [hops, bytes] {
            assert_eq!(proxies.resolve(peer, &forwarded(&limit)), ip(source));
            assert_eq!(
                proxies.resolve(peer, &forwarded(&format!("{source},{limit}"))),
                peer
            );
        }
    }

    #[test]
    fn proxy_entries_reject_ambiguous_networks_and_normalize_mapped_ipv4() {
        for invalid in [
            "",
            "unknown",
            "192.0.2.11:80",
            "0.0.0.0/0",
            "::/0",
            "::ffff:0:0/96",
            "192.0.2.1/24",
            "192.0.2.0/33",
            "192.0.2.0/024",
            "2001:db8::1/48",
        ] {
            assert!(TrustedProxies::parse(&[invalid.into()]).is_err());
        }
        assert!(TrustedProxies::parse(&vec!["192.0.2.1".into(); MAX_PROXIES + 1]).is_err());
        let mapped = TrustedProxies::parse(&["::ffff:192.0.2.0/120".into()]).unwrap();
        assert_eq!(
            mapped,
            TrustedProxies::parse(&["192.0.2.0/24".into()]).unwrap()
        );
    }
}
