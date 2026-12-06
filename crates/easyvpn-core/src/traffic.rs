//! Traffic counters, connectivity checks, and public-IP discovery.
//!
//! Custom configurations do not have app-managed stats or proxy endpoints.
//! Callers with a profile must exclude Custom profiles before calling `totals`.

use crate::{CoreKind, Profile, Protocol, Settings};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

/// Loopback port of the core's stats endpoint.
pub fn stats_port(s: &Settings) -> u16 {
    s.mixed_port.saturating_add(2)
}

/// Cumulative (upload, download) bytes through the proxy.
///
/// Callers must not invoke this function for Custom configurations.
pub fn totals(kind: CoreKind, s: &Settings) -> Result<(u64, u64)> {
    let path = match kind {
        CoreKind::Xray => "debug/vars",
        CoreKind::SingBox | CoreKind::Mihomo => "connections",
        CoreKind::OpenVpn => bail!("OpenVPN traffic statistics are unsupported"),
    };
    s.mixed_port
        .checked_add(2)
        .context("stats port overflows u16")?;

    let url = format!("http://127.0.0.1:{}/{path}", stats_port(s));
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(1))
        .build();
    let body: Value = agent
        .get(&url)
        .call()
        .context("request core traffic statistics")?
        .into_json()
        .context("decode core traffic statistics")?;

    match kind {
        CoreKind::Xray => parse_xray_totals(&body),
        CoreKind::SingBox | CoreKind::Mihomo => parse_connections_totals(&body),
        CoreKind::OpenVpn => bail!("OpenVPN traffic statistics are unsupported"),
    }
}

fn counter(body: &Value, pointer: &str) -> Result<u64> {
    body.pointer(pointer)
        .and_then(Value::as_u64)
        .with_context(|| format!("missing or invalid traffic counter {pointer}"))
}

fn parse_xray_totals(body: &Value) -> Result<(u64, u64)> {
    Ok((
        counter(body, "/stats/outbound/proxy/uplink")?,
        counter(body, "/stats/outbound/proxy/downlink")?,
    ))
}

fn parse_connections_totals(body: &Value) -> Result<(u64, u64)> {
    Ok((
        counter(body, "/uploadTotal")?,
        counter(body, "/downloadTotal")?,
    ))
}

#[derive(Debug, Clone, PartialEq)]
pub struct IpInfo {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub region: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: String,
    pub utc_offset_seconds: Option<i32>,
}

/// Build a fresh agent with no implicit environment/system proxy.
///
/// In particular, `None` must actually test the OS route, not an HTTP_PROXY
/// environment variable. Redirects are disabled so a captive portal cannot
/// turn a redirect into a successful connectivity check.
fn request_agent(proxy: Option<&str>, timeout: Duration) -> Result<ureq::Agent> {
    anyhow::ensure!(!timeout.is_zero(), "request timeout must be nonzero");
    let mut builder = ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .redirects(0)
        .timeout(timeout);
    if let Some(url) = proxy {
        let parsed = url::Url::parse(url).context("invalid HTTP proxy URL")?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h"),
            "invalid HTTP proxy URL: unsupported scheme"
        );
        anyhow::ensure!(
            parsed.host_str().is_some() && parsed.port_or_known_default().is_some(),
            "invalid HTTP proxy URL: host and port are required"
        );
        builder = builder.proxy(ureq::Proxy::new(url).context("invalid HTTP proxy URL")?);
    }
    Ok(builder.build())
}

/// Well-known endpoints tried in order, with the status each one answers when reachable.
const PROBE_SITES: [(&str, u16); 5] = [
    ("https://www.gstatic.com/generate_204", 204),
    ("https://cp.cloudflare.com/generate_204", 204),
    ("https://www.google.com/generate_204", 204),
    ("https://www.apple.com/library/test/success.html", 200),
    ("https://www.msftconnecttest.com/connecttest.txt", 200),
];

/// Real connectivity test using a new connection on every call.
///
/// `None` tests the OS route, which is required to verify a full-device tunnel.
/// The first endpoint gets a short head start. Fallbacks then run concurrently,
/// so one blocked or hung site cannot multiply the caller's timeout. The whole
/// operation has one deadline and returns as soon as any site proves connectivity.
pub fn probe(via: Option<&str>, timeout: Duration) -> Result<Duration> {
    probe_sites(via, timeout, &PROBE_SITES, Duration::from_millis(200))
}

fn probe_sites(
    via: Option<&str>,
    timeout: Duration,
    sites: &[(&str, u16)],
    stagger: Duration,
) -> Result<Duration> {
    anyhow::ensure!(!sites.is_empty(), "no connectivity test sites configured");
    let agent = request_agent(via, timeout)?;
    let started = Instant::now();
    let cancelled = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel();

    for (index, (url, expected)) in sites.iter().copied().enumerate() {
        let agent = agent.clone();
        let sender = sender.clone();
        let cancelled = Arc::clone(&cancelled);
        let url = url.to_owned();
        thread::spawn(move || {
            let mut delay = stagger.saturating_mul(index as u32);
            while !delay.is_zero() {
                if cancelled.load(Ordering::Acquire) {
                    return;
                }
                let slice = delay.min(Duration::from_millis(20));
                thread::sleep(slice);
                delay = delay.saturating_sub(slice);
            }
            if cancelled.load(Ordering::Acquire) {
                return;
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return;
            }
            let result = agent
                .get(&url)
                .timeout(remaining)
                .set("Cache-Control", "no-cache")
                .set("Connection", "close")
                .call()
                .map_err(anyhow::Error::from)
                .and_then(|response| validate_probe_status(response.status(), expected))
                .map(|()| started.elapsed())
                .map_err(|error| error.context(url.clone()));
            if result.is_ok() {
                cancelled.store(true, Ordering::Release);
            }
            let _ = sender.send(result);
        });
    }
    drop(sender);

    let mut last_error = None;
    for _ in 0..sites.len() {
        let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
            break;
        };
        match receiver.recv_timeout(remaining) {
            Ok(Ok(elapsed)) => return Ok(elapsed),
            Ok(Err(error)) => last_error = Some(error),
            Err(mpsc::RecvTimeoutError::Timeout) => break,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    cancelled.store(true, Ordering::Release);
    Err(last_error.unwrap_or_else(|| {
        anyhow::anyhow!("connectivity test timed out after {} ms", timeout.as_millis())
    })
    .context(format!("connectivity test failed on all {} sites", sites.len())))
}

fn validate_probe_status(status: u16, expected: u16) -> Result<()> {
    anyhow::ensure!(
        status == expected,
        "connectivity test expected HTTP {expected}, received HTTP {status}"
    );
    Ok(())
}

/// Discover the public IP, geolocation, and timezone through an HTTP proxy, or directly for a tunnel.
pub fn public_ip(proxy: Option<&str>) -> Result<IpInfo> {
    let agent = request_agent(proxy, Duration::from_secs(8))?;
    let primary = agent
        .get("https://ipwho.is/")
        .call()
        .context("request public IP")
        .and_then(|resp| resp.into_json::<Value>().context("decode public IP response"))
        .and_then(|body| parse_ip_info(&body));
    if primary.is_ok() {
        return primary;
    }
    if let Ok(resp) = agent
        .get("https://ipapi.co/json/")
        .set("User-Agent", "EasyVpn")
        .call()
    {
        if let Ok(body) = resp.into_json::<Value>() {
            if let Ok(info) = parse_ipapi_info(&body) {
                return Ok(info);
            }
        }
    }
    primary
}

fn parse_ip_info(body: &Value) -> Result<IpInfo> {
    if body.get("success").and_then(Value::as_bool) == Some(false) {
        bail!(
            "public IP lookup failed: {}",
            body.get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
        );
    }
    let field = |key: &str| -> Result<String> {
        body.get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_owned)
            .with_context(|| format!("missing or invalid public IP field {key}"))
    };
    let opt_str = |key: &str| -> String {
        body.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned()
    };
    let ip = field("ip")?;
    ip.parse::<std::net::IpAddr>()
        .context("invalid public IP address")?;
    let latitude = body.get("latitude").and_then(Value::as_f64).filter(|v| v.is_finite());
    let longitude = body.get("longitude").and_then(Value::as_f64).filter(|v| v.is_finite());
    let timezone = body
        .pointer("/timezone/id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let utc_offset_seconds = body
        .pointer("/timezone/offset")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok());
    Ok(IpInfo {
        ip,
        country: field("country")?,
        country_code: field("country_code")?,
        city: opt_str("city"),
        region: opt_str("region"),
        latitude,
        longitude,
        timezone,
        utc_offset_seconds,
    })
}

fn parse_utc_offset_hhmm(raw: &str) -> Option<i32> {
    let raw = raw.trim();
    if raw.len() != 5 {
        return None;
    }
    let sign = match raw.as_bytes()[0] {
        b'+' => 1_i32,
        b'-' => -1_i32,
        _ => return None,
    };
    let hours: i32 = raw[1..3].parse().ok()?;
    let mins: i32 = raw[3..5].parse().ok()?;
    Some(sign * (hours * 3600 + mins * 60))
}

fn parse_ipapi_info(body: &Value) -> Result<IpInfo> {
    if body.get("error").and_then(Value::as_bool) == Some(true) {
        bail!("ipapi.co lookup failed");
    }
    let field = |key: &str| -> Result<String> {
        body.get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .map(str::to_owned)
            .with_context(|| format!("missing or invalid public IP field {key}"))
    };
    let opt_str = |key: &str| -> String {
        body.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned()
    };
    let ip = field("ip")?;
    ip.parse::<std::net::IpAddr>()
        .context("invalid public IP address")?;
    Ok(IpInfo {
        ip,
        country: field("country_name")?,
        country_code: field("country_code")?,
        city: opt_str("city"),
        region: opt_str("region"),
        latitude: body.get("latitude").and_then(Value::as_f64).filter(|v| v.is_finite()),
        longitude: body.get("longitude").and_then(Value::as_f64).filter(|v| v.is_finite()),
        timezone: opt_str("timezone"),
        utc_offset_seconds: body
            .get("utc_offset")
            .and_then(Value::as_str)
            .and_then(parse_utc_offset_hhmm),
    })
}

/// App-managed local HTTP proxy URL, absent for tunnels and raw configurations.
pub fn local_http_proxy(kind: CoreKind, p: &Profile, s: &Settings) -> Option<String> {
    if kind.is_tunnel() || matches!(p.protocol, Some(Protocol::Custom | Protocol::OpenVpn)) {
        return None;
    }
    let port = match kind {
        CoreKind::Xray => s.mixed_port.checked_add(1)?,
        _ => s.mixed_port,
    };
    if port == 0 {
        return None;
    }
    Some(format!("http://127.0.0.1:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_204_proves_connectivity() {
        assert!(validate_probe_status(204, 204).is_ok());
        assert!(validate_probe_status(200, 200).is_ok());
        for status in [200, 201, 301, 302, 307, 400, 403, 500, 503] {
            assert!(validate_probe_status(status, 204).is_err());
        }
    }

    #[test]
    fn invalid_probe_options_fail_without_network_access() {
        assert!(probe(None, Duration::ZERO).is_err());
        assert!(request_agent(Some("not a proxy URL"), Duration::from_secs(1)).is_err());
    }

    #[test]
    fn fallback_probe_does_not_wait_for_a_hung_primary() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };

        let serve = |delay| {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind probe server");
            let url = format!("http://{}/generate_204", listener.local_addr().expect("address"));
            thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut request = [0_u8; 1024];
                    let _ = stream.read(&mut request);
                    thread::sleep(delay);
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            });
            url
        };
        let slow = serve(Duration::from_secs(2));
        let fast = serve(Duration::ZERO);
        let sites = [(slow.as_str(), 204), (fast.as_str(), 204)];
        let started = Instant::now();
        let result = probe_sites(
            None,
            Duration::from_millis(750),
            &sites,
            Duration::from_millis(25),
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(started.elapsed() < Duration::from_millis(700));
    }

    #[test]
    fn xray_counters() {
        let body = json!({
            "stats": {
                "outbound": {
                    "proxy": {"uplink": 1234, "downlink": 9876},
                    "direct": {"uplink": 99999, "downlink": 99999}
                }
            }
        });
        assert_eq!(parse_xray_totals(&body).expect("counters"), (1234, 9876));
        assert_eq!(
            parse_xray_totals(&json!({
                "stats":{"outbound":{"proxy":{"uplink":0,"downlink":u64::MAX}}}
            }))
            .expect("large counters"),
            (0, u64::MAX)
        );
    }

    #[test]
    fn connections_counters() {
        let body = json!({"uploadTotal":42,"downloadTotal":2048,"connections":[]});
        assert_eq!(parse_connections_totals(&body).expect("counters"), (42, 2048));
    }

    #[test]
    fn invalid_counters_are_errors() {
        for body in [
            json!({}),
            json!({"uploadTotal": -1, "downloadTotal": 0}),
            json!({"uploadTotal": "1", "downloadTotal": 0}),
            json!({"uploadTotal": 1.5, "downloadTotal": 0}),
            json!({"uploadTotal": 1}),
        ] {
            assert!(parse_connections_totals(&body).is_err());
        }
        assert!(parse_xray_totals(&json!({})).is_err());
        assert!(parse_xray_totals(&json!({
            "stats":{"outbound":{"proxy":{"uplink":0,"downlink":null}}}
        }))
        .is_err());
    }

    #[test]
    fn public_ip_response() {
        let info = parse_ip_info(&json!({
            "success":true,
            "ip":"203.0.113.10",
            "country":"Germany",
            "country_code":"DE",
            "city":"Frankfurt",
            "region":"Hesse",
            "latitude":50.1109,
            "longitude":8.6821,
            "timezone":{"id":"Europe/Berlin","offset":3600}
        }))
        .expect("IP info");
        assert_eq!(info.ip, "203.0.113.10");
        assert_eq!(info.country, "Germany");
        assert_eq!(info.country_code, "DE");
        assert_eq!(info.city, "Frankfurt");
        assert_eq!(info.timezone, "Europe/Berlin");
        assert_eq!(info.utc_offset_seconds, Some(3600));
        assert_eq!(info.latitude, Some(50.1109));
        assert_eq!(info.longitude, Some(8.6821));

        let fallback = parse_ipapi_info(&json!({
            "ip":"198.51.100.7",
            "country_name":"United States",
            "country_code":"US",
            "city":"New York",
            "latitude":40.7128,
            "longitude":-74.0060,
            "timezone":"America/New_York",
            "utc_offset":"-0500"
        }))
        .expect("ipapi fallback");
        assert_eq!(fallback.timezone, "America/New_York");
        assert_eq!(fallback.utc_offset_seconds, Some(-18000));
        assert_eq!(fallback.latitude, Some(40.7128));

        assert!(parse_ip_info(&json!({"success":false,"message":"rate limited"})).is_err());
        assert!(parse_ip_info(&json!({})).is_err());
        assert!(parse_ip_info(&json!({
            "ip":"not an IP","country":"Example","country_code":"EX"
        }))
        .is_err());
    }

    #[test]
    fn endpoint_ports_and_proxy_urls() {
        let s = Settings::default();
        let mut p = Profile {
            protocol: Some(Protocol::Vless),
            ..Profile::default()
        };
        assert_eq!(stats_port(&s), s.mixed_port + 2);
        assert_eq!(
            local_http_proxy(CoreKind::Xray, &p, &s),
            Some(format!("http://127.0.0.1:{}", s.mixed_port + 1))
        );
        for kind in [CoreKind::SingBox, CoreKind::Mihomo] {
            assert_eq!(
                local_http_proxy(kind, &p, &s),
                Some(format!("http://127.0.0.1:{}", s.mixed_port))
            );
        }
        assert!(local_http_proxy(CoreKind::OpenVpn, &p, &s).is_none());
        p.protocol = Some(Protocol::Custom);
        for kind in CoreKind::ALL {
            assert!(local_http_proxy(kind, &p, &s).is_none());
        }
        assert!(totals(CoreKind::OpenVpn, &s).is_err());
        let overflow = Settings {
            mixed_port: u16::MAX,
            ..s
        };
        assert_eq!(stats_port(&overflow), u16::MAX);
        p.protocol = Some(Protocol::Vless);
        assert!(local_http_proxy(CoreKind::Xray, &p, &overflow).is_none());
        assert!(totals(CoreKind::Xray, &overflow).is_err());
    }
}
