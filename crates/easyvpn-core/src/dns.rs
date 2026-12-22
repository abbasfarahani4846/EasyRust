//! Curated DNS presets and automatic multi-DNS / anti-DPI fallback chains.

use crate::profile::{Profile, Security, Settings};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsPreset {
    pub label: &'static str,
    pub address: &'static str,
}

/// Well-known encrypted (DoH / DoT) and direct remote DNS resolvers routed through the tunnel.
pub const REMOTE_PRESETS: &[DnsPreset] = &[
    DnsPreset { label: "Cloudflare DoH", address: "https://1.1.1.1/dns-query" },
    DnsPreset { label: "Google DoH", address: "https://8.8.8.8/dns-query" },
    DnsPreset { label: "Quad9 DoH", address: "https://9.9.9.9/dns-query" },
    DnsPreset { label: "AdGuard DoH", address: "https://94.140.14.14/dns-query" },
    DnsPreset { label: "Cloudflare Alt", address: "https://1.0.0.1/dns-query" },
    DnsPreset { label: "Cloudflare DoT", address: "tls://1.1.1.1" },
    DnsPreset { label: "Google DoT", address: "tls://8.8.8.8" },
    DnsPreset { label: "Cloudflare UDP", address: "1.1.1.1" },
];

/// Direct DNS resolvers used outside the tunnel (server hostname & local/bypass domains).
/// Includes system ISP DNS plus popular Iranian & global resolvers.
pub const DIRECT_PRESETS: &[DnsPreset] = &[
    DnsPreset { label: "System / ISP", address: "localhost" },
    DnsPreset { label: "Google", address: "8.8.8.8" },
    DnsPreset { label: "Cloudflare", address: "1.1.1.1" },
    DnsPreset { label: "Shecan (IR)", address: "178.22.122.100" },
    DnsPreset { label: "403.online (IR)", address: "10.202.10.202" },
    DnsPreset { label: "Electro (IR)", address: "78.157.42.100" },
    DnsPreset { label: "Radar (IR)", address: "10.202.10.10" },
    DnsPreset { label: "Quad9", address: "9.9.9.9" },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackCandidate {
    pub label: &'static str,
    pub remote_dns: &'static str,
    pub direct_dns: &'static str,
    pub enable_tls_fragment: bool,
    pub enable_fake_dns: bool,
}

impl FallbackCandidate {
    pub fn apply(&self, base: &Settings) -> Settings {
        let mut s = base.clone();
        s.remote_dns = self.remote_dns.to_owned();
        s.direct_dns = self.direct_dns.to_owned();
        if self.enable_tls_fragment {
            s.anti_dpi.tls_fragment = true;
        }
        if self.enable_fake_dns {
            s.anti_dpi.fake_dns = true;
        }
        s
    }
}

/// Builds a deduplicated sequence of fallback DNS + anti-DPI strategies to test
/// automatically in the background whenever the initial connection verification fails.
pub fn build_fallback_chain(base: &Settings, profile: &Profile) -> Vec<FallbackCandidate> {
    if !base.anti_dpi.auto_dns_fallback {
        return Vec::new();
    }
    let mut chain = Vec::new();
    let candidates = [
        FallbackCandidate {
            label: "Google DoH + ISP DNS",
            remote_dns: "https://8.8.8.8/dns-query",
            direct_dns: "localhost",
            enable_tls_fragment: false,
            enable_fake_dns: false,
        },
        FallbackCandidate {
            label: "Cloudflare DoH + ISP DNS",
            remote_dns: "https://1.1.1.1/dns-query",
            direct_dns: "localhost",
            enable_tls_fragment: false,
            enable_fake_dns: false,
        },
        FallbackCandidate {
            label: "Quad9 DoH + Shecan DNS",
            remote_dns: "https://9.9.9.9/dns-query",
            direct_dns: "178.22.122.100",
            enable_tls_fragment: false,
            enable_fake_dns: false,
        },
        FallbackCandidate {
            label: "AdGuard DoH + 403 DNS",
            remote_dns: "https://94.140.14.14/dns-query",
            direct_dns: "10.202.10.202",
            enable_tls_fragment: false,
            enable_fake_dns: false,
        },
        FallbackCandidate {
            label: "Cloudflare UDP + ISP DNS",
            remote_dns: "1.1.1.1",
            direct_dns: "localhost",
            enable_tls_fragment: false,
            enable_fake_dns: false,
        },
    ];

    for c in candidates {
        let same_as_base = c.remote_dns.eq_ignore_ascii_case(base.remote_dns.trim())
            && c.direct_dns.eq_ignore_ascii_case(base.direct_dns.trim());
        if !same_as_base {
            chain.push(c);
        }
    }

    // If TLS SNI filtering is dropping the handshake, automatically test TLS Fragmentation.
    if profile.tls.security == Security::Tls && !base.anti_dpi.tls_fragment {
        chain.push(FallbackCandidate {
            label: "TLS Fragment + Cloudflare DoH",
            remote_dns: "https://1.1.1.1/dns-query",
            direct_dns: "localhost",
            enable_tls_fragment: true,
            enable_fake_dns: false,
        });
    }

    // Final escalation: FakeDNS prevents poisoned/blocked DNS resolution locally.
    if !base.anti_dpi.fake_dns {
        chain.push(FallbackCandidate {
            label: "FakeDNS + Cloudflare DoH",
            remote_dns: "https://1.1.1.1/dns-query",
            direct_dns: "localhost",
            enable_tls_fragment: profile.tls.security == Security::Tls,
            enable_fake_dns: true,
        });
    }

    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_chain_skips_current_dns_and_includes_anti_dpi() {
        let mut p = Profile::default();
        p.tls.security = Security::Tls;
        let s = Settings::default();
        let chain = build_fallback_chain(&s, &p);
        assert!(chain.len() >= 5);
        assert!(chain.iter().any(|c| c.remote_dns == "https://8.8.8.8/dns-query"));
        assert!(chain.iter().any(|c| c.enable_tls_fragment));
        assert!(chain.iter().any(|c| c.enable_fake_dns));

        let mut disabled = s;
        disabled.anti_dpi.auto_dns_fallback = false;
        assert!(build_fallback_chain(&disabled, &p).is_empty());
    }
}
