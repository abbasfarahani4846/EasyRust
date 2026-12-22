//! Xray JSON configuration.

use super::{
    cipher, comma_list, dns_ip, dns_port, listen, put_nonempty, validate, GEO_ASSIST_DOMAINS,
    WEBRTC_STUN_DOMAINS, WEBRTC_STUN_PORTS_XRAY,
};
use crate::profile::{
    CoreKind, Network, Profile, Protocol, RoutingMode, RuleKind, Security, Settings,
};
use crate::rules::RuleEntries;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

pub fn build(p: &Profile, s: &Settings) -> Result<Value> {
    build_with(p, s, &crate::rules::effective_entries(s))
}

pub fn build_with(p: &Profile, s: &Settings, entries: &RuleEntries) -> Result<Value> {
    let protocol = validate(CoreKind::Xray, p, s)?;
    let http_port = s.mixed_port.checked_add(1).context("Xray HTTP port overflows u16")?;
    let stats_port = s.mixed_port.checked_add(2).context("stats port overflows u16")?;
    let use_fragment_dialer = (s.anti_dpi.tls_fragment || s.anti_dpi.dpi_noise)
        && !matches!(protocol, Protocol::Wireguard | Protocol::Custom)
        && !matches!(p.transport.network, Network::Kcp | Network::Quic);
    let proxy = outbound(p, protocol, s, use_fragment_dialer)?;
    let mut rules = Vec::new();
    // Bootstrap exceptions are infrastructure, not user traffic.
    // Scope direct DNS strictly to Xray's own DNS inbound and the exact port of
    // direct_dns so HTTPS/DoH traffic to the same IP (e.g. 8.8.8.8:443) still
    // flows through the proxy instead of leaking or hitting a firewall.
    let direct_ip = dns_ip(&s.direct_dns);
    let backup_direct_ip = if direct_ip.as_deref() == Some("8.8.8.8") {
        "1.1.1.1"
    } else {
        "8.8.8.8"
    };
    if let Some(ref ip) = direct_ip {
        rules.push(json!({
            "type": "field",
            "inboundTag": ["dns-in"],
            "ip": [ip],
            "port": dns_port(&s.direct_dns).to_string(),
            "outboundTag": "direct"
        }));
    }
    rules.push(json!({
        "type": "field",
        "inboundTag": ["dns-in"],
        "ip": [backup_direct_ip],
        "port": "53",
        "outboundTag": "direct"
    }));
    rules.push(json!({
        "type":"field","domain":[format!("full:{}", p.address)],"outboundTag":"direct"
    }));
    for rule in s.rules.iter().filter(|r| r.enabled && !r.value.trim().is_empty()) {
        let value = rule.value.trim();
        let mut field = json!({"type":"field","outboundTag":super::action_tag(rule.action)});
        match rule.kind {
            RuleKind::Domain => field["domain"] = json!([format!("full:{value}")]),
            RuleKind::DomainSuffix => field["domain"] = json!([format!("domain:{value}")]),
            RuleKind::DomainKeyword => field["domain"] = json!([format!("keyword:{value}")]),
            RuleKind::IpCidr => field["ip"] = json!([value]),
            // Xray has no process matcher; the TUN helper applies these.
            RuleKind::Process => continue,
        }
        rules.push(field);
    }
    let domains: Vec<String> = entries.suffixes.iter().map(|v| format!("domain:{v}"))
        .chain(entries.full.iter().map(|v| format!("full:{v}")))
        .chain(entries.keywords.iter().map(|v| format!("keyword:{v}"))).collect();
    if !domains.is_empty() {
        rules.push(json!({"type":"field","domain":domains,"outboundTag":"direct"}));
    }
    if !entries.cidrs.is_empty() {
        rules.push(json!({"type":"field","ip":entries.cidrs,"outboundTag":"direct"}));
    }
    let legacy = crate::rules::legacy_iran(s, entries);
    if legacy {
        rules.push(json!({"type":"field","domain":["domain:ir"],"outboundTag":"direct"}));
        rules.push(json!({"type":"field","ip":["geoip:ir"],"outboundTag":"direct"}));
    }
    if s.routing != RoutingMode::Global {
        rules.push(json!({"type":"field","ip":["geoip:private"],"outboundTag":"direct"}));
    }
    if s.privacy.block_webrtc {
        let stun_domains: Vec<String> = WEBRTC_STUN_DOMAINS
            .iter()
            .map(|d| format!("domain:{d}"))
            .collect();
        rules.push(json!({
            "type": "field",
            "network": "udp",
            "port": WEBRTC_STUN_PORTS_XRAY,
            "outboundTag": "block"
        }));
        rules.push(json!({
            "type": "field",
            "domain": stun_domains,
            "outboundTag": "block"
        }));
    }
    if s.privacy.spoof_gps {
        let geo_domains: Vec<String> = GEO_ASSIST_DOMAINS
            .iter()
            .map(|d| format!("domain:{d}"))
            .collect();
        rules.push(json!({
            "type": "field",
            "domain": geo_domains,
            "outboundTag": "block"
        }));
    }
    rules.push(json!({"type":"field","inboundTag":["dns-in"],"outboundTag":"proxy"}));
    rules.push(json!({"type":"field","network":"tcp,udp","outboundTag":super::final_tag(s)}));

    let mut direct_domains = vec![format!("full:{}", p.address)];
    direct_domains.extend(domains);
    if s.routing != RoutingMode::Global {
        direct_domains.extend(["domain:localhost".into(), "domain:local".into()]);
    }
    if legacy {
        direct_domains.push("domain:ir".into());
    }
    let mut server_and_ir_domains = vec![format!("full:{}", p.address)];
    if legacy {
        server_and_ir_domains.push("domain:ir".into());
    }
    let backup_remote = if s.remote_dns.contains("1.1.1.1") || s.remote_dns.contains("cloudflare") {
        if direct_ip.as_deref() == Some("8.8.8.8") {
            "https://1.0.0.1/dns-query"
        } else {
            "https://8.8.8.8/dns-query"
        }
    } else {
        "https://1.1.1.1/dns-query"
    };
    // Put OS/ISP DNS ("localhost") first for bypass domains and the VPN server
    // hostname: Iranian ISPs and mobile carriers frequently block UDP 8.8.8.8:53
    // while allowing ISP DNS. Keeping the large bypass list on a single server
    // also halves Xray's config size and startup memory on mobile devices.
    // `skipFallback: true` ensures foreign domains never leak to local/direct DNS.
    let mut dns_servers = vec![
        json!({"address":"localhost","domains":direct_domains,"skipFallback":true}),
        json!({"address":s.direct_dns,"domains":server_and_ir_domains,"skipFallback":true}),
        json!({"address":backup_direct_ip,"domains":[format!("full:{}", p.address)],"skipFallback":true}),
    ];
    if s.anti_dpi.fake_dns {
        dns_servers.push(json!("fakedns"));
    }
    dns_servers.push(json!({"address":s.remote_dns}));
    dns_servers.push(json!({"address":backup_remote}));
    let servers = Value::Array(dns_servers);
    let sniffing = json!({
        "enabled":true,
        "destOverride": if s.anti_dpi.fake_dns {
            json!(["http","tls","quic","fakedns"])
        } else {
            json!(["http","tls","quic"])
        },
        "routeOnly":true
    });
    let has_ip_rules = s.routing != RoutingMode::Global
        || legacy
        || !entries.cidrs.is_empty()
        || s.rules.iter().any(|r| r.enabled && r.kind == RuleKind::IpCidr && !r.value.trim().is_empty());
    let domain_strategy = if has_ip_rules { "IPIfNonMatch" } else { "AsIs" };
    let mut outbounds = vec![
        proxy,
        json!({"tag":"direct","protocol":"freedom","settings":{},"streamSettings":{"sockopt":{"domainStrategy":"UseIPv4"}}}),
        json!({"tag":"block","protocol":"blackhole","settings":{}}),
    ];
    if use_fragment_dialer {
        let mut frag_settings = serde_json::Map::new();
        if s.anti_dpi.tls_fragment {
            let packets = if p.tls.security == Security::Tls { "tlshello" } else { "1-3" };
            let length = if s.anti_dpi.fragment_length.trim().is_empty() {
                "10-30"
            } else {
                s.anti_dpi.fragment_length.trim()
            };
            let interval = if s.anti_dpi.fragment_interval.trim().is_empty() {
                "10-20"
            } else {
                s.anti_dpi.fragment_interval.trim()
            };
            frag_settings.insert(
                "fragment".into(),
                json!({"packets":packets,"length":length,"interval":interval}),
            );
        }
        if s.anti_dpi.dpi_noise {
            frag_settings.insert(
                "noises".into(),
                json!([{"type":"rand","packet":"10-20","delay":"10-16"}]),
            );
        }
        outbounds.push(json!({
            "tag":"fragment",
            "protocol":"freedom",
            "settings": Value::Object(frag_settings),
            "streamSettings":{
                "sockopt":{"domainStrategy":"UseIPv4","tcpKeepAliveIdle":30,"tcpNoDelay":true}
            }
        }));
    }
    let mut cfg = json!({
        "log":{"loglevel":s.log_level},
        "stats":{},
        "policy":{
            "levels":{
                "0":{
                    "handshake":8,
                    "connIdle":300,
                    "uplinkOnly":2,
                    "downlinkOnly":5
                }
            },
            "system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}
        },
        "metrics":{"tag":"metrics","listen":format!("127.0.0.1:{stats_port}")},
        "dns":{"tag":"dns-in","servers":servers,"queryStrategy":"UseIPv4"},
        "inbounds":[
            {"tag":"socks-in","listen":listen(s),"port":s.mixed_port,
             "protocol":"socks","settings":{"auth":"noauth","udp":true},"sniffing":sniffing},
            {"tag":"http-in","listen":listen(s),"port":http_port,
             "protocol":"http","settings":{},"sniffing":sniffing}
        ],
        "outbounds": outbounds,
        "routing":{"domainStrategy":domain_strategy,"rules":rules}
    });
    if s.anti_dpi.fake_dns {
        cfg["fakedns"] = json!([{"ipPool":"198.18.0.0/15","poolSize":65535}]);
    }
    Ok(cfg)
}

fn outbound(p: &Profile, protocol: Protocol, s: &Settings, use_fragment_dialer: bool) -> Result<Value> {
    let (name, settings) = match protocol {
        Protocol::Vmess => ("vmess", json!({"vnext":[{
            "address":p.address,"port":p.port,
            "users":[{"id":p.uuid,"alterId":p.alter_id,"security":cipher(p)}]
        }]})),
        Protocol::Vless => {
            let encryption = if p.method.is_empty() { "none" } else { &p.method };
            ("vless", json!({"vnext":[{
                "address":p.address,"port":p.port,
                "users":[{"id":p.uuid,"encryption":encryption,"flow":p.flow}]
            }]}))
        }
        Protocol::Trojan => ("trojan", json!({"servers":[{
            "address":p.address,"port":p.port,"password":p.password
        }]})),
        Protocol::Shadowsocks => {
            if !p.plugin.is_empty() {
                bail!("Xray does not support Shadowsocks SIP003 plugins");
            }
            ("shadowsocks", json!({"servers":[{
                "address":p.address,"port":p.port,"method":p.method,"password":p.password
            }]}))
        }
        Protocol::Socks | Protocol::Http => {
            let mut server = json!({"address":p.address,"port":p.port});
            if !p.username.is_empty() || !p.password.is_empty() {
                server["users"] = json!([{"user":p.username,"pass":p.password}]);
            }
            (if protocol == Protocol::Socks { "socks" } else { "http" },
             json!({"servers":[server]}))
        }
        Protocol::Wireguard => {
            let host = if p.address.contains(':') && !p.address.starts_with('[') {
                format!("[{}]", p.address)
            } else { p.address.clone() };
            let mut peer = json!({
                "publicKey":p.public_key,"endpoint":format!("{host}:{}", p.port),
                "allowedIPs":["0.0.0.0/0","::/0"]
            });
            if !p.pre_shared_key.is_empty() {
                peer["preSharedKey"] = json!(p.pre_shared_key);
            }
            let mut settings = json!({
                "secretKey":p.private_key,"address":p.local_address,"peers":[peer]
            });
            if p.mtu != 0 { settings["mtu"] = json!(p.mtu); }
            if !p.reserved.is_empty() {
                if p.reserved.len() != 3 {
                    bail!("WireGuard reserved must contain exactly three bytes");
                }
                settings["reserved"] = json!(p.reserved);
            }
            return Ok(json!({"tag":"proxy","protocol":"wireguard","settings":settings}));
        }
        Protocol::Custom => bail!("custom configurations must be built through config::build"),
        _ => bail!("Xray does not support {:?}", protocol),
    };
    Ok(json!({
        "tag":"proxy","protocol":name,"settings":settings,
        "streamSettings":stream(p, s, use_fragment_dialer)?,"mux":{"enabled":false}
    }))
}

fn stream(p: &Profile, s: &Settings, use_fragment_dialer: bool) -> Result<Value> {
    let t = &p.transport;
    let mut stream = json!({
        "network":match t.network {
            Network::Tcp => "tcp", Network::Ws => "ws", Network::Grpc => "grpc",
            Network::H2 => "h2", Network::HttpUpgrade => "httpupgrade",
            Network::Xhttp => "xhttp", Network::Kcp => "kcp", Network::Quic => "quic"
        },
        "security":match p.tls.security {
            Security::None => "none", Security::Tls => "tls", Security::Reality => "reality"
        }
    });
    match p.tls.security {
        Security::None => {}
        Security::Tls => {
            let mut tls = json!({"allowInsecure":p.tls.allow_insecure});
            let obj = tls.as_object_mut().context("TLS settings must be an object")?;
            put_nonempty(obj, "serverName", &p.tls.sni);
            let fp = if !p.tls.fingerprint.is_empty() {
                p.tls.fingerprint.as_str()
            } else {
                s.anti_dpi.utls_fingerprint.trim()
            };
            put_nonempty(obj, "fingerprint", fp);
            if !p.tls.alpn.is_empty() { tls["alpn"] = json!(p.tls.alpn); }
            stream["tlsSettings"] = tls;
        }
        Security::Reality => {
            let mut reality = json!({
                "serverName":p.tls.sni,
                "fingerprint":if p.tls.fingerprint.is_empty() {"chrome"} else {&p.tls.fingerprint},
                "publicKey":p.tls.reality_public_key,"shortId":p.tls.reality_short_id,
                "spiderX":p.tls.reality_spider_x
            });
            if !p.tls.reality_mldsa65_verify.is_empty() {
                reality["mldsa65Verify"] = json!(p.tls.reality_mldsa65_verify);
            }
            stream["realitySettings"] = reality;
        }
    }
    match t.network {
        Network::Tcp => {
            if t.header_type == "http" {
                let mut request = json!({
                    "path":if t.path.is_empty() {vec!["/"]} else {comma_list(&t.path)}
                });
                if !t.host.is_empty() {
                    request["headers"] = json!({"Host":comma_list(&t.host)});
                }
                stream["tcpSettings"] = json!({"header":{"type":"http","request":request}});
            } else {
                stream["tcpSettings"] = json!({"header":{"type":"none"}});
            }
        }
        Network::Ws => {
            let mut ws = json!({"path":t.path});
            if !t.host.is_empty() { ws["headers"] = json!({"Host":t.host}); }
            stream["wsSettings"] = ws;
        }
        Network::Grpc => stream["grpcSettings"] = json!({
            "serviceName":t.service_name,"multiMode":t.header_type == "multi"
        }),
        Network::H2 => stream["httpSettings"] = json!({"host":comma_list(&t.host),"path":t.path}),
        Network::HttpUpgrade => stream["httpupgradeSettings"] = json!({"host":t.host,"path":t.path}),
        Network::Xhttp => {
            let mut settings = json!({
                "host":t.host,
                "path":if t.path.is_empty() {"/"} else {&t.path},
                "mode":if t.header_type.is_empty() {"auto"} else {&t.header_type}
            });
            let mut extra_map = match serde_json::from_str::<Value>(&t.extra) {
                Ok(Value::Object(map)) => map,
                _ => serde_json::Map::new(),
            };
            // Ensure HTTP/2 / XHTTP persistent streams send keep-alive pings so
            // NAT routers, reverse proxies, and DPI middleboxes do not silently
            // sever idle connections. Never overwrite an explicit server value.
            let xmux = extra_map
                .entry("xmux")
                .or_insert_with(|| json!({}));
            if let Some(xmux_obj) = xmux.as_object_mut() {
                xmux_obj.entry("hKeepAlivePeriod").or_insert_with(|| json!(30));
            }
            settings["extra"] = Value::Object(extra_map);
            stream["xhttpSettings"] = settings;
        }
        Network::Kcp => stream["kcpSettings"] = json!({
            "seed":t.path,"header":{"type":if t.header_type.is_empty() {"none"} else {&t.header_type}}
        }),
        Network::Quic => stream["quicSettings"] = json!({
            "security":"none","key":t.path,
            "header":{"type":if t.header_type.is_empty() {"none"} else {&t.header_type}}
        }),
    }
    // Keep TCP connections alive through NAT/firewalls and disable Nagle buffering.
    if !matches!(t.network, Network::Kcp | Network::Quic) {
        let mut sockopt = json!({
            "tcpKeepAliveIdle": 30,
            "tcpKeepAliveInterval": 15,
            "tcpNoDelay": true
        });
        if use_fragment_dialer {
            sockopt["dialerProxy"] = json!("fragment");
        }
        stream["sockopt"] = sockopt;
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{routing_settings, samples};

    fn config(p: &Profile, s: &Settings) -> Result<Value> {
        build_with(p, s, &RuleEntries::default())
    }

    #[test]
    fn ordering_block_and_default() {
        let s = routing_settings();
        let e = RuleEntries { suffixes: vec!["bypass.test".into()], ..Default::default() };
        let v = build_with(&samples()[0], &s, &e).expect("config");
        let rules = v["routing"]["rules"].as_array().expect("rules");
        let user = rules.iter().position(|r| r["domain"] == json!(["full:first.test"])).expect("user");
        assert_eq!(rules[user]["outboundTag"], "block");
        assert_eq!(rules[user + 1]["domain"], json!(["domain:second.test"]));
        assert_eq!(rules[user + 2]["domain"], json!(["domain:bypass.test"]));
        assert_eq!(rules[user + 3]["ip"], json!(["geoip:private"]));
        assert_eq!(rules.last().expect("final")["outboundTag"], "direct");
        assert!(!v.to_string().contains("telegram.exe"));
        assert!(!v.to_string().contains("disabled.test"));
        assert_eq!(v["outbounds"][2]["protocol"], "blackhole");
    }

    #[test]
    fn protocols_and_transport() {
        let p = samples();
        let s = Settings::default();
        assert_eq!(build(&p[0], &s).expect("vless")["outbounds"][0]["streamSettings"]
            ["realitySettings"]["publicKey"], "test-public-key");
        assert_eq!(build(&p[1], &s).expect("vmess")["outbounds"][0]["streamSettings"]
            ["wsSettings"]["headers"]["Host"], "cdn.example.com");
        assert_eq!(build(&p[2], &s).expect("trojan")["outbounds"][0]["streamSettings"]
            ["grpcSettings"]["serviceName"], "tunnel");
        assert!(build(&p[3], &s).is_ok());
        assert!(build(&p[4], &s).is_err());
    }

    #[test]
    fn sample_protocols_and_transports() {
        let profiles = samples();
        let s = Settings::default();
        let v = config(&profiles[0], &s).expect("VLESS");
        assert_eq!(v["outbounds"][0]["protocol"], "vless");
        assert_eq!(
            v["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision"
        );
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
            "test-public-key"
        );
        assert_eq!(v["inbounds"][0]["protocol"], "socks");
        assert_eq!(v["inbounds"][1]["port"], s.mixed_port + 1);

        let v = config(&profiles[1], &s).expect("VMess");
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["wsSettings"]["headers"]["Host"],
            "cdn.example.com"
        );
        assert_eq!(v["outbounds"][0]["streamSettings"]["security"], "tls");
        let v = config(&profiles[2], &s).expect("Trojan");
        assert_eq!(v["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"], "tunnel");
        assert_eq!(v["outbounds"][0]["settings"]["servers"][0]["password"], "secret");
        let v = config(&profiles[3], &s).expect("Shadowsocks");
        assert_eq!(v["outbounds"][0]["settings"]["servers"][0]["method"], "aes-128-gcm");
        assert!(config(&profiles[4], &s).is_err());
    }

    #[test]
    fn routing_dns_and_port_validation() {
        let mut s = Settings {
            routing: RoutingMode::BypassIran,
            allow_lan: true,
            tun: true,
            ..Settings::default()
        };
        s.bypass.country = "ir".into();
        let v = config(&samples()[0], &s).expect("configuration");
        assert_eq!(v["inbounds"][0]["listen"], "0.0.0.0");
        assert_eq!(v["inbounds"].as_array().expect("inbounds").len(), 2);
        let rules = v["routing"]["rules"].to_string();
        assert!(rules.contains("geoip:private"));
        assert!(rules.contains("geoip:ir"));
        assert!(rules.contains("domain:ir"));
        assert!(v["dns"]["servers"].to_string().contains(&s.remote_dns));
        assert!(config(&samples()[0], &Settings { mixed_port: u16::MAX, ..s }).is_err());
    }

    #[test]
    fn all_xray_transports() {
        for network in [
            Network::Tcp, Network::Ws, Network::Grpc, Network::H2,
            Network::HttpUpgrade, Network::Xhttp, Network::Kcp, Network::Quic,
        ] {
            let mut p = samples()[1].clone();
            p.transport.network = network;
            assert!(config(&p, &Settings::default()).is_ok());
        }
    }

    #[test]
    fn xhttp_extra_from_share_link() {
        let p = crate::link::parse_link(
            "vless://uuid@example.org:443?type=xhttp&security=tls&mode=stream-up&path=%2Fvpn&host=cdn.example.org&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22xPaddingObfsMode%22%3Atrue%7D",
        )
        .expect("share link");
        let v = config(&p, &Settings::default()).expect("configuration");
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["xhttpSettings"],
            json!({
                "mode": "stream-up",
                "path": "/vpn",
                "host": "cdn.example.org",
                "extra": {
                    "xPaddingBytes": "100-1000",
                    "xPaddingObfsMode": true,
                    "xmux": {"hKeepAlivePeriod": 30}
                }
            })
        );
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["sockopt"]["tcpKeepAliveInterval"],
            15
        );
    }

    #[test]
    fn xhttp_ignores_invalid_or_non_object_extra() {
        let mut p = samples()[0].clone();
        p.transport.network = Network::Xhttp;
        for extra in ["", "{invalid", "null", "[]", "true", "42", "\"text\""] {
            p.transport.extra = extra.into();
            let v = config(&p, &Settings::default()).expect("configuration");
            assert_eq!(
                v["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"],
                json!({"xmux": {"hKeepAlivePeriod": 30}})
            );
        }
        p.transport.header_type.clear();
        p.transport.extra = r#"{"xmux":{"hKeepAlivePeriod":60,"maxConcurrency":8}}"#.into();
        let v = config(&p, &Settings::default()).expect("configuration");
        let settings = &v["outbounds"][0]["streamSettings"]["xhttpSettings"];
        assert_eq!(settings["mode"], "auto");
        assert_eq!(
            settings["extra"],
            json!({"xmux": {"hKeepAlivePeriod": 60, "maxConcurrency": 8}})
        );
    }

    #[test]
    fn vless_encryption_and_reality_pqv_and_privacy_rules() {
        let p = crate::link::parse_link(
            "vless://uuid@example.org:443?type=tcp&security=reality&sni=www.example.com&pbk=pub&sid=abcd&pqv=ml-dsa-key&encryption=mlkem768x25519plus.native.0rtt.test",
        )
        .expect("share link");
        let v = config(&p, &Settings::default()).expect("configuration");
        assert_eq!(
            v["outbounds"][0]["settings"]["vnext"][0]["users"][0]["encryption"],
            "mlkem768x25519plus.native.0rtt.test"
        );
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["realitySettings"]["mldsa65Verify"],
            "ml-dsa-key"
        );
        let rules = v["routing"]["rules"].to_string();
        assert!(rules.contains("3478,5349,19302-19309"));
        assert!(rules.contains("stun.l.google.com"));
        assert!(rules.contains("location.services.mozilla.com"));
        // Direct DNS rule must only match port 53 for plain IP 8.8.8.8, not 443.
        let direct_dns_rule = &v["routing"]["rules"][0];
        assert_eq!(direct_dns_rule["port"], "53");
        assert_eq!(direct_dns_rule["inboundTag"], json!(["dns-in"]));

        let mut no_privacy = Settings::default();
        no_privacy.privacy.block_webrtc = false;
        no_privacy.privacy.spoof_gps = false;
        let v2 = config(&p, &no_privacy).expect("no privacy");
        let rules2 = v2["routing"]["rules"].to_string();
        assert!(!rules2.contains("3478,5349,19302-19309"));
        assert!(!rules2.contains("location.services.mozilla.com"));
    }

    #[test]
    fn unsupported_and_raw_protocols_return_errors() {
        for protocol in [
            Protocol::Ssh, Protocol::AnyTls, Protocol::Hysteria,
            Protocol::Hysteria2, Protocol::Tuic, Protocol::OpenVpn, Protocol::Custom,
        ] {
            let p = Profile {
                protocol: Some(protocol), address: "example.com".into(), port: 443,
                ..Profile::default()
            };
            assert!(config(&p, &Settings::default()).is_err(), "{protocol:?}");
        }
    }

    #[test]
    fn stats_endpoint_is_loopback_only() {
        for allow_lan in [false, true] {
            let s = Settings {
                allow_lan, mixed_port: 12000, ..Settings::default()
            };
            let v = config(&samples()[0], &s).expect("configuration");
            assert_eq!(v["stats"], json!({}));
            assert_eq!(v["policy"]["system"]["statsOutboundUplink"], true);
            assert_eq!(v["policy"]["system"]["statsOutboundDownlink"], true);
            assert_eq!(v["metrics"]["tag"], "metrics");
            assert_eq!(v["metrics"]["listen"], "127.0.0.1:12002");
        }
        let s = Settings {
            mixed_port: u16::MAX - 1, ..Settings::default()
        };
        assert!(config(&samples()[0], &s).is_err());
    }

    #[test]
    fn xray_binary_test_if_installed() {
        let appdata = std::env::var("APPDATA").unwrap_or_default();
        let core_dir = std::path::Path::new(&appdata).join("EasyVpn/cores/xray");
        let exe = core_dir.join("xray.exe");
        if !exe.exists() {
            return;
        }
        let xhttp_profile = crate::link::parse_link(
            "vless://11111111-2222-4333-8444-555555555555@xhttp.example.org:2083?type=xhttp&security=tls&sni=tls.example.org&fp=firefox&mode=stream-up&path=%2F&host=cdn.example.org&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22xPaddingObfsMode%22%3Atrue%7D",
        )
        .expect("xhttp link");
        let mut reality_profile = samples()[0].clone();
        // Valid 32-byte base64url key so Xray validates the full REALITY config.
        reality_profile.tls.reality_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        let settings = Settings {
            routing: RoutingMode::BypassIran,
            ..Settings::default()
        };
        let mut anti_dpi_settings = settings.clone();
        anti_dpi_settings.anti_dpi.fake_dns = true;
        anti_dpi_settings.anti_dpi.tls_fragment = true;
        anti_dpi_settings.anti_dpi.dpi_noise = true;
        for (name, profile, cfg_settings) in [
            ("xhttp", &xhttp_profile, &settings),
            ("reality", &reality_profile, &settings),
            ("anti_dpi", &xhttp_profile, &anti_dpi_settings),
        ] {
            let cfg = config(profile, cfg_settings).expect("generate xray config");
            let cfg_path = std::env::temp_dir().join(format!("easyvpn_test_xray_{name}.json"));
            std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
            let output = std::process::Command::new(&exe)
                .args(["run", "-test", "-c"])
                .arg(&cfg_path)
                .env("XRAY_LOCATION_ASSET", &core_dir)
                .output()
                .expect("run xray -test");
            let _ = std::fs::remove_file(&cfg_path);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "xray -test failed for {name}: stdout={stdout}, stderr={stderr}"
            );
        }
    }
}
