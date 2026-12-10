//! Outbound endpoint policy for push delivery (SSRF protection).
//!
//! Push endpoints are supplied by receivers, so a transmitter must not let them point
//! at internal services. The default [`EndpointPolicy::strict`] allows only `https`
//! URLs whose host does not resolve to a loopback, private, link-local, CGNAT,
//! unique-local, multicast, unspecified, reserved or cloud-metadata address. The
//! check runs on IP literals when a stream is configured and again on every resolved
//! address at connect time (see `PushClient`), which blocks DNS rebinding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// Which push targets are acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointPolicy {
    /// Allow `http://` endpoints (default false).
    pub allow_http: bool,
    /// Allow loopback/private/link-local and other non-public addresses (default false).
    pub allow_private: bool,
}

impl Default for EndpointPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl EndpointPolicy {
    /// Safe default: https only, public addresses only.
    pub const fn strict() -> Self {
        EndpointPolicy {
            allow_http: false,
            allow_private: false,
        }
    }

    /// Explicit opt-in for local development and tests: allows `http://` and
    /// loopback/private addresses. Never use this for a transmitter that accepts
    /// streams from untrusted receivers.
    pub const fn allow_local_development() -> Self {
        EndpointPolicy {
            allow_http: true,
            allow_private: true,
        }
    }

    /// Whether `ip` may be contacted under this policy.
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        self.allow_private || !is_blocked_ip(ip)
    }

    /// Check a push endpoint URL: scheme, presence of a host, and IP-literal hosts.
    /// Host names are checked after DNS resolution by the push client.
    pub fn check_url(&self, url: &str) -> Result<Url, String> {
        let u = Url::parse(url).map_err(|e| format!("endpoint_url is not a URL: {e}"))?;
        match u.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            s => {
                return Err(format!(
                    "endpoint_url scheme {s:?} is not allowed (https required)"
                ));
            }
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err("endpoint_url must not contain credentials".into());
        }
        let ip = match u.host() {
            None => return Err("endpoint_url has no host".into()),
            Some(Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
            Some(Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
            Some(Host::Domain(_)) => None,
        };
        if let Some(ip) = ip
            && !self.ip_allowed(ip)
        {
            return Err(format!("endpoint_url address {ip} is not a public address"));
        }
        Ok(u)
    }
}

fn v4_blocked(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()                                   // 0.0.0.0
        || o[0] == 0                                      // 0.0.0.0/8 "this network"
        || ip.is_loopback()                               // 127.0.0.0/8
        || ip.is_private()                                // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()                             // 169.254/16 incl. 169.254.169.254 metadata
        || (o[0] == 100 && (o[1] & 0xC0) == 64)           // 100.64/10 CGNAT (incl. 100.100.100.200 metadata)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)        // 192.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)        // 192.0.2/24 documentation
        || (o[0] == 198 && (o[1] & 0xFE) == 18)           // 198.18/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)     // 198.51.100/24 documentation
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)      // 203.0.113/24 documentation
        || ip.is_multicast()                              // 224/4
        || o[0] >= 240 // 240/4 reserved and 255.255.255.255 broadcast
}

fn v6_blocked(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4_blocked(v4); // ::ffff:a.b.c.d
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        // 64:ff9b::/96 NAT64: check the embedded IPv4 address.
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return v4_blocked(v4);
    }
    ip.is_unspecified()                       // ::
        || ip.is_loopback()                   // ::1
        || (s[0] & 0xffc0) == 0xfe80          // fe80::/10 link-local
        || (s[0] & 0xfe00) == 0xfc00          // fc00::/7 unique-local (incl. fd00:ec2::254 metadata)
        || (s[0] & 0xff00) == 0xff00          // ff00::/8 multicast
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) // ::/96 IPv4-compatible
}

/// Whether `ip` is a non-public address that push delivery must not reach by default.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_blocked(v4),
        IpAddr::V6(v6) => v6_blocked(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_non_public_addresses() {
        for a in [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.200",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(is_blocked_ip(a.parse().unwrap()), "{a} should be blocked");
        }
        for a in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1111",
        ] {
            assert!(!is_blocked_ip(a.parse().unwrap()), "{a} should be allowed");
        }
    }

    #[test]
    fn strict_url_checks() {
        let p = EndpointPolicy::strict();
        assert!(p.check_url("https://rp.example.com/events").is_ok());
        assert!(p.check_url("https://8.8.8.8/events").is_ok());
        for bad in [
            "http://rp.example.com/events",
            "https://127.0.0.1/x",
            "https://[::1]/x",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/x",
            "https://[fd00::1]/x",
            "https://[::ffff:10.0.0.1]/x",
            "https://user:pw@rp.example.com/x",
            "ftp://rp.example.com/x",
            "not a url",
        ] {
            assert!(p.check_url(bad).is_err(), "{bad} should be rejected");
        }
        let dev = EndpointPolicy::allow_local_development();
        assert!(dev.check_url("http://127.0.0.1:8081/events").is_ok());
    }
}
