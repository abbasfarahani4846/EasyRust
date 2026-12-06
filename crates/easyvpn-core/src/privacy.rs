//! Timezone, GPS, and WebRTC privacy protection.
//!
//! When connected, EasyVpn synchronizes the host OS timezone via `crate::systz`
//! (when `spoof_timezone` is enabled, automatically restored on disconnect/exit)
//! while keeping the underlying UTC clock accurate, and exposes the exit node's
//! location/timezone/WebRTC policy via:
//! 1. A loopback-only HTTP bridge (`http://127.0.0.1:<port>/privacy` and `/env`)
//!    and `data_dir()/privacy.json` for external tools and scripts.
//! 2. A bundled Manifest V3 Chromium browser extension (`data_dir()/browser-extension`)
//!    that overrides browser Timezone (`Intl`/`Date`), Geolocation (`navigator.geolocation`),
//!    and WebRTC IP handling (`chrome.privacy.network.webRTCIPHandlingPolicy` + ICE filter).
//! 3. A one-click Protected Browser launcher that starts Chrome/Edge/Brave with
//!    the extension, WebRTC policy, and `TZ` environment variable preloaded.

use crate::profile::PrivacySettings;
use crate::traffic::IpInfo;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_BRIDGE_PORT: u16 = 10815;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacySnapshot {
    pub connected: bool,
    pub spoof_timezone: bool,
    pub spoof_gps: bool,
    pub block_webrtc: bool,
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub region: String,
    pub timezone: String,
    pub utc_offset_seconds: Option<i32>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy: f64,
    pub updated_at: u64,
}

impl Default for PrivacySnapshot {
    fn default() -> Self {
        Self {
            connected: false,
            spoof_timezone: true,
            spoof_gps: true,
            block_webrtc: true,
            ip: String::new(),
            country: String::new(),
            country_code: String::new(),
            city: String::new(),
            region: String::new(),
            timezone: String::new(),
            utc_offset_seconds: None,
            latitude: None,
            longitude: None,
            accuracy: 35.0,
            updated_at: 0,
        }
    }
}

impl PrivacySnapshot {
    /// Build a snapshot from the active connection state, privacy toggles, and exit IP info.
    pub fn from_state(connected: bool, settings: &PrivacySettings, info: Option<&IpInfo>) -> Self {
        let updated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut snap = Self {
            connected,
            spoof_timezone: settings.spoof_timezone,
            spoof_gps: settings.spoof_gps,
            block_webrtc: settings.block_webrtc,
            accuracy: 35.0,
            updated_at,
            ..Self::default()
        };
        if connected {
            if let Some(info) = info {
                snap.ip = info.ip.clone();
                snap.country = info.country.clone();
                snap.country_code = info.country_code.clone();
                snap.city = info.city.clone();
                snap.region = info.region.clone();
                snap.timezone = info.timezone.clone();
                snap.utc_offset_seconds = info.utc_offset_seconds;
                snap.latitude = info.latitude;
                snap.longitude = info.longitude;
            }
        }
        snap
    }

    /// Format shell-compatible environment lines for external CLI tools and scripts.
    pub fn env_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("EASYVPN_CONNECTED={}", if self.connected { "1" } else { "0" }));
        lines.push(format!(
            "EASYVPN_WEBRTC_BLOCK={}",
            if self.connected && self.block_webrtc { "1" } else { "0" }
        ));
        if self.connected && self.spoof_timezone && !self.timezone.is_empty() {
            lines.push(format!("TZ={}", self.timezone));
            lines.push(format!("EASYVPN_TZ={}", self.timezone));
        }
        if self.connected && self.spoof_gps {
            if let (Some(lat), Some(lon)) = (self.latitude, self.longitude) {
                lines.push(format!("EASYVPN_LAT={lat:.6}"));
                lines.push(format!("EASYVPN_LON={lon:.6}"));
            }
        }
        if self.connected && !self.country_code.is_empty() {
            lines.push(format!("EASYVPN_COUNTRY={}", self.country_code));
        }
        lines.join("\n") + "\n"
    }

    /// Short human-readable summary for the UI.
    pub fn summary(&self) -> String {
        if !self.connected {
            return "Inactive (connect to simulate)".into();
        }
        let mut parts = Vec::new();
        if self.spoof_timezone {
            if !self.timezone.is_empty() {
                parts.push(format!("TZ: {}", self.timezone));
            } else {
                parts.push("TZ: detecting…".into());
            }
        }
        if self.spoof_gps {
            if let (Some(lat), Some(lon)) = (self.latitude, self.longitude) {
                parts.push(format!("GPS: {lat:.4}, {lon:.4}"));
            } else {
                parts.push("GPS: detecting…".into());
            }
        }
        if self.block_webrtc {
            parts.push("WebRTC: protected".into());
        }
        if parts.is_empty() {
            "All privacy shields off".into()
        } else {
            parts.join(" · ")
        }
    }
}

/// Directory where EasyVpn writes its Manifest V3 browser shield extension.
pub fn extension_dir() -> PathBuf {
    crate::store::data_dir().join("browser-extension")
}

/// Path to the JSON state snapshot for external tools.
pub fn state_file_path() -> PathBuf {
    crate::store::data_dir().join("privacy.json")
}

/// Loopback-only HTTP bridge serving simulated Timezone/GPS/WebRTC state to browsers & tools.
pub struct PrivacyBridge {
    state: Arc<Mutex<PrivacySnapshot>>,
    port: u16,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl PrivacyBridge {
    /// Start the loopback privacy bridge on `preferred_port` (or the next free port nearby).
    pub fn start(preferred_port: u16) -> Result<Self> {
        let mut bound = None;
        let base = if preferred_port == 0 { DEFAULT_BRIDGE_PORT } else { preferred_port };
        for offset in 0..32_u16 {
            let Some(port) = base.checked_add(offset) else { break };
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
                bound = Some((port, listener));
                break;
            }
        }
        let (port, listener) = bound
            .with_context(|| format!("could not bind privacy bridge near port {base}"))?;
        listener
            .set_nonblocking(true)
            .context("configuring privacy bridge listener")?;

        let state = Arc::new(Mutex::new(PrivacySnapshot::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let worker_state = Arc::clone(&state);
        let worker_stop = Arc::clone(&stop);

        let worker = thread::Builder::new()
            .name("easyvpn-privacy-bridge".into())
            .spawn(move || serve_loop(listener, worker_state, worker_stop))
            .context("spawning privacy bridge worker")?;

        let bridge = Self {
            state,
            port,
            stop,
            worker: Some(worker),
        };
        let _ = install_extension(port);
        let _ = bridge.write_state_file();
        Ok(bridge)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn snapshot(&self) -> PrivacySnapshot {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn update(&self, connected: bool, settings: &PrivacySettings, info: Option<&IpInfo>) {
        let next = PrivacySnapshot::from_state(connected, settings, info);
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = next;
        let _ = self.write_state_file();
    }

    fn write_state_file(&self) -> Result<()> {
        let snap = self.snapshot();
        let path = state_file_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(&snap)?;
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

impl Drop for PrivacyBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Reset state file to disconnected so tools know the tunnel stopped.
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.connected = false;
        }
        let _ = self.write_state_file();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn serve_loop(listener: TcpListener, state: Arc<Mutex<PrivacySnapshot>>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let snap = state.lock().unwrap_or_else(|e| e.into_inner()).clone();
                handle_client(stream, &snap);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn handle_client(mut stream: TcpStream, snap: &PrivacySnapshot) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0_u8; 2048];
    let n = match stream.read(&mut buf) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    if method == "OPTIONS" {
        let resp = "HTTP/1.1 204 No Content\r\n\
                    Access-Control-Allow-Origin: *\r\n\
                    Access-Control-Allow-Methods: GET, OPTIONS\r\n\
                    Access-Control-Allow-Headers: *\r\n\
                    Connection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    if method != "GET" {
        let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    let (status, content_type, body) = match path.split('?').next().unwrap_or("/") {
        "/" | "/privacy" => match serde_json::to_string(snap) {
            Ok(json) => ("200 OK", "application/json; charset=utf-8", json),
            Err(_) => ("500 Internal Server Error", "text/plain", "serialization error".into()),
        },
        "/env" => ("200 OK", "text/plain; charset=utf-8", snap.env_text()),
        _ => ("404 Not Found", "text/plain; charset=utf-8", "not found".into()),
    };

    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

/// Write the bundled Manifest V3 Browser Shield Extension into `data_dir()/browser-extension`.
pub fn install_extension(bridge_port: u16) -> Result<PathBuf> {
    install_extension_in(&extension_dir(), bridge_port)
}

/// Write the bundled Manifest V3 Browser Shield Extension into a specific directory.
pub fn install_extension_in(dir: &std::path::Path, bridge_port: u16) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating browser extension dir {}", dir.display()))?;

    let config_js = format!(
        "// Generated automatically by EasyVpn — do not edit manually.\n\
         self.EASYVPN_BRIDGE_URL = 'http://127.0.0.1:{bridge_port}/privacy';\n"
    );

    for (name, content) in [
        ("manifest.json", EXT_MANIFEST_JSON),
        ("config.js", config_js.as_str()),
        ("background.js", EXT_BACKGROUND_JS),
        ("bridge.js", EXT_BRIDGE_JS),
        ("inject.js", EXT_INJECT_JS),
        ("popup.html", EXT_POPUP_HTML),
        ("popup.js", EXT_POPUP_JS),
    ] {
        std::fs::write(dir.join(name), content)
            .with_context(|| format!("writing extension file {name}"))?;
    }
    Ok(dir.to_path_buf())
}

/// Locate an installed Chromium-based browser on desktop platforms.
#[cfg(not(target_os = "android"))]
pub fn find_chromium_browser() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut candidates = Vec::new();
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                let base = PathBuf::from(base);
                candidates.push(base.join(r"Google\Chrome\Application\chrome.exe"));
                candidates.push(base.join(r"Microsoft\Edge\Application\msedge.exe"));
                candidates.push(base.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"));
                candidates.push(base.join(r"Vivaldi\Application\vivaldi.exe"));
                candidates.push(base.join(r"Chromium\Application\chrome.exe"));
            }
        }
        return candidates.into_iter().find(|p| p.is_file());
    }
    #[cfg(target_os = "macos")]
    {
        let candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ];
        return candidates.into_iter().map(PathBuf::from).find(|p| p.is_file());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let names = [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "brave-browser",
        ];
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                for name in names {
                    let candidate = dir.join(name);
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
        None
    }
}

/// Launch a protected Chromium-based browser with EasyVpn's extension, WebRTC
/// policy, and simulated `TZ` environment variable — without touching OS settings.
#[cfg(not(target_os = "android"))]
pub fn launch_protected_browser(
    bridge_port: u16,
    proxy_url: Option<&str>,
    snap: &PrivacySnapshot,
) -> Result<String> {
    let browser = find_chromium_browser()
        .context("No Chromium browser (Chrome, Edge, Brave, Chromium) was found")?;
    let ext_dir = install_extension(bridge_port)?;
    let profile_dir = crate::store::data_dir().join("browser-profile");
    std::fs::create_dir_all(&profile_dir)?;

    let mut cmd = std::process::Command::new(&browser);
    cmd.arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg(format!("--load-extension={}", ext_dir.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check");

    if snap.block_webrtc {
        cmd.arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
    }
    if let Some(proxy) = proxy_url {
        cmd.arg(format!("--proxy-server={proxy}"));
    }
    if snap.connected && snap.spoof_timezone && !snap.timezone.is_empty() {
        cmd.env("TZ", &snap.timezone);
    }

    cmd.spawn()
        .with_context(|| format!("launching protected browser {}", browser.display()))?;

    let name = browser
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Browser")
        .to_owned();
    Ok(name)
}

#[cfg(target_os = "android")]
pub fn launch_protected_browser(
    _bridge_port: u16,
    _proxy_url: Option<&str>,
    _snap: &PrivacySnapshot,
) -> Result<String> {
    anyhow::bail!("Protected browser launcher is only available on desktop");
}

const EXT_MANIFEST_JSON: &str = r#"{
  "manifest_version": 3,
  "name": "EasyVpn Privacy Shield",
  "version": "1.0.0",
  "description": "Simulates browser Timezone and GPS to match EasyVpn's server location and prevents WebRTC IP leaks without changing OS settings.",
  "permissions": [
    "privacy",
    "storage",
    "alarms",
    "scripting",
    "webNavigation"
  ],
  "host_permissions": [
    "http://127.0.0.1/*",
    "<all_urls>"
  ],
  "background": {
    "service_worker": "background.js"
  },
  "action": {
    "default_title": "EasyVpn Privacy Shield",
    "default_popup": "popup.html"
  },
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "js": ["inject.js"],
      "run_at": "document_start",
      "world": "MAIN",
      "all_frames": true
    },
    {
      "matches": ["<all_urls>"],
      "js": ["bridge.js"],
      "run_at": "document_start",
      "world": "ISOLATED",
      "all_frames": true
    }
  ]
}
"#;

const EXT_BACKGROUND_JS: &str = r#"importScripts('config.js');

const DEFAULT_STATE = {
  connected: false,
  spoof_timezone: true,
  spoof_gps: true,
  block_webrtc: true,
  ip: '',
  country: '',
  country_code: '',
  city: '',
  timezone: '',
  utc_offset_seconds: null,
  latitude: null,
  longitude: null,
  accuracy: 35.0
};

let cachedState = Object.assign({}, DEFAULT_STATE);
let lastWebRtcPolicy = null;

function applyWebRtcPolicy(state) {
  if (!chrome.privacy || !chrome.privacy.network || !chrome.privacy.network.webRTCIPHandlingPolicy) {
    return;
  }
  const desired = (state.connected && state.block_webrtc)
    ? 'disable_non_proxied_udp'
    : 'default';
  if (desired === lastWebRtcPolicy) return;
  lastWebRtcPolicy = desired;
  chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: desired }, () => {
    void chrome.runtime.lastError;
  });
}

function updateBadge(state) {
  if (!chrome.action) return;
  if (state.connected) {
    const code = (state.country_code || 'ON').toUpperCase().slice(0, 3);
    chrome.action.setBadgeText({ text: code });
    chrome.action.setBadgeBackgroundColor({ color: '#22c55e' });
  } else {
    chrome.action.setBadgeText({ text: '' });
  }
}

async function pushToTab(tabId, state) {
  if (!chrome.scripting || typeof tabId !== 'number') return;
  try {
    await chrome.scripting.executeScript({
      target: { tabId, allFrames: true },
      world: 'MAIN',
      injectImmediately: true,
      func: (s) => {
        window.__EASYVPN_PRIVACY__ = s;
        window.dispatchEvent(new CustomEvent('__easyvpn_privacy__', { detail: s }));
      },
      args: [state]
    });
  } catch (_) {
    // Restricted pages (chrome://, edge://, etc.) cannot be injected.
  }
}

async function pollBridge() {
  const url = self.EASYVPN_BRIDGE_URL || 'http://127.0.0.1:10815/privacy';
  let next = Object.assign({}, DEFAULT_STATE);
  try {
    const resp = await fetch(url, { cache: 'no-store' });
    if (resp.ok) {
      const data = await resp.json();
      if (data && typeof data === 'object') {
        next = Object.assign({}, DEFAULT_STATE, data);
      }
    }
  } catch (_) {
    // EasyVpn is closed or bridge unreachable -> stay cleanly inactive.
  }

  const changed = JSON.stringify(next) !== JSON.stringify(cachedState);
  cachedState = next;
  applyWebRtcPolicy(cachedState);
  updateBadge(cachedState);

  if (changed) {
    await chrome.storage.local.set({ easyvpnPrivacy: cachedState });
    try {
      const tabs = await chrome.tabs.query({});
      for (const tab of tabs) {
        if (tab.id && tab.url && /^https?:\/\//i.test(tab.url)) {
          pushToTab(tab.id, cachedState);
        }
      }
    } catch (_) {}
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('easyvpn-poll', { periodInMinutes: 0.1 });
  pollBridge();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create('easyvpn-poll', { periodInMinutes: 0.1 });
  pollBridge();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'easyvpn-poll') {
    pollBridge();
  }
});

if (chrome.webNavigation && chrome.webNavigation.onCommitted) {
  chrome.webNavigation.onCommitted.addListener((details) => {
    if (details.url && /^https?:\/\//i.test(details.url)) {
      pushToTab(details.tabId, cachedState);
    }
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === 'GET_PRIVACY_STATE') {
    pollBridge().then(() => sendResponse(cachedState));
    return true;
  }
});

// High-frequency poll while worker is awake so connect/disconnect reflects within ~2s.
setInterval(pollBridge, 2000);
pollBridge();
"#;

const EXT_BRIDGE_JS: &str = r#"(() => {
  function forward(state) {
    if (!state) return;
    try {
      document.documentElement.dataset.easyvpnPrivacy = JSON.stringify(state);
    } catch (_) {}
    window.dispatchEvent(new CustomEvent('__easyvpn_privacy__', { detail: state }));
  }

  chrome.storage.local.get(['easyvpnPrivacy'], (res) => {
    if (res && res.easyvpnPrivacy) {
      forward(res.easyvpnPrivacy);
    }
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes.easyvpnPrivacy && changes.easyvpnPrivacy.newValue) {
      forward(changes.easyvpnPrivacy.newValue);
    }
  });
})();
"#;

const EXT_INJECT_JS: &str = r#"(() => {
  if (window.__EASYVPN_SHIELD_INSTALLED__) return;
  window.__EASYVPN_SHIELD_INSTALLED__ = true;

  let state = window.__EASYVPN_PRIVACY__ || null;
  let stateReadyResolvers = [];

  function setState(next) {
    if (!next || typeof next !== 'object') return;
    state = next;
    window.__EASYVPN_PRIVACY__ = next;
    while (stateReadyResolvers.length > 0) {
      const fn = stateReadyResolvers.shift();
      try { fn(state); } catch (_) {}
    }
  }

  try {
    const raw = document.documentElement && document.documentElement.dataset && document.documentElement.dataset.easyvpnPrivacy;
    if (raw) setState(JSON.parse(raw));
  } catch (_) {}

  window.addEventListener('__easyvpn_privacy__', (ev) => {
    if (ev && ev.detail) setState(ev.detail);
  });

  function waitForState(timeoutMs) {
    if (state) return Promise.resolve(state);
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(state), timeoutMs);
      stateReadyResolvers.push((s) => {
        clearTimeout(timer);
        resolve(s);
      });
    });
  }

  function activeTimezone() {
    if (state && state.connected && state.spoof_timezone && state.timezone) {
      return state.timezone;
    }
    return null;
  }

  function activeCoords() {
    if (
      state &&
      state.connected &&
      state.spoof_gps &&
      typeof state.latitude === 'number' &&
      typeof state.longitude === 'number'
    ) {
      return {
        latitude: state.latitude,
        longitude: state.longitude,
        accuracy: typeof state.accuracy === 'number' ? state.accuracy : 35.0
      };
    }
    return null;
  }

  function activeWebRtcBlock() {
    return Boolean(state && state.connected && state.block_webrtc);
  }

  // ---------- 1. TIMEZONE SIMULATION ----------
  const OrigDateTimeFormat = Intl.DateTimeFormat;
  const origResolvedOptions = OrigDateTimeFormat.prototype.resolvedOptions;
  const origGetTimezoneOffset = Date.prototype.getTimezoneOffset;
  const origToString = Date.prototype.toString;
  const origToDateString = Date.prototype.toDateString;
  const origToTimeString = Date.prototype.toTimeString;
  const origToLocaleString = Date.prototype.toLocaleString;
  const origToLocaleDateString = Date.prototype.toLocaleDateString;
  const origToLocaleTimeString = Date.prototype.toLocaleTimeString;

  function computeOffsetMinutes(date, tz) {
    try {
      const fmt = new OrigDateTimeFormat('en-US', {
        timeZone: tz,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hourCycle: 'h23'
      });
      const parts = fmt.formatToParts(date);
      const map = {};
      for (const p of parts) {
        if (p.type !== 'literal') map[p.type] = Number(p.value);
      }
      const asUtc = Date.UTC(
        map.year,
        map.month - 1,
        map.day,
        map.hour === 24 ? 0 : map.hour,
        map.minute,
        map.second
      );
      const actualUtc = Date.UTC(
        date.getUTCFullYear(),
        date.getUTCMonth(),
        date.getUTCDate(),
        date.getUTCHours(),
        date.getUTCMinutes(),
        date.getUTCSeconds()
      );
      return Math.round((actualUtc - asUtc) / 60000);
    } catch (_) {
      return origGetTimezoneOffset.call(date);
    }
  }

  function formatGmtOffset(offsetMinutes) {
    // JS getTimezoneOffset returns negative for UTC+ (e.g. -60 for UTC+01:00).
    const sign = offsetMinutes <= 0 ? '+' : '-';
    const abs = Math.abs(offsetMinutes);
    const hh = String(Math.floor(abs / 60)).padStart(2, '0');
    const mm = String(abs % 60).padStart(2, '0');
    return `GMT${sign}${hh}${mm}`;
  }

  function formatDateParts(date, tz) {
    const fmt = new OrigDateTimeFormat('en-US', {
      timeZone: tz,
      weekday: 'short',
      month: 'short',
      day: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
      timeZoneName: 'long'
    });
    const map = {};
    for (const p of fmt.formatToParts(date)) {
      map[p.type] = p.value;
    }
    return map;
  }

  const PatchedDateTimeFormat = function DateTimeFormat(locales, options) {
    const tz = activeTimezone();
    const explicitTz = Boolean(options && options.timeZone);
    let opts = options;
    if (tz && !explicitTz) {
      opts = Object.assign({}, opts, { timeZone: tz });
    }
    const instance = new OrigDateTimeFormat(locales, opts);
    try {
      if (explicitTz) {
        Object.defineProperty(instance, '__easyvpn_explicit_tz__', { value: true, enumerable: false });
      } else if (tz) {
        Object.defineProperty(instance, '__easyvpn_tz__', { value: tz, enumerable: false });
      }
    } catch (_) {}
    return instance;
  };
  PatchedDateTimeFormat.prototype = OrigDateTimeFormat.prototype;
  PatchedDateTimeFormat.supportedLocalesOf = OrigDateTimeFormat.supportedLocalesOf.bind(OrigDateTimeFormat);
  try {
    Intl.DateTimeFormat = PatchedDateTimeFormat;
  } catch (_) {}

  OrigDateTimeFormat.prototype.resolvedOptions = function resolvedOptions() {
    const res = origResolvedOptions.call(this);
    const tz = this.__easyvpn_tz__ || activeTimezone();
    if (tz && res && !this.__easyvpn_explicit_tz__) {
      res.timeZone = tz;
    }
    return res;
  };

  Date.prototype.getTimezoneOffset = function getTimezoneOffset() {
    const tz = activeTimezone();
    if (!tz || Number.isNaN(this.getTime())) {
      return origGetTimezoneOffset.call(this);
    }
    return computeOffsetMinutes(this, tz);
  };

  Date.prototype.toDateString = function toDateString() {
    const tz = activeTimezone();
    if (!tz || Number.isNaN(this.getTime())) return origToDateString.call(this);
    try {
      const m = formatDateParts(this, tz);
      return `${m.weekday} ${m.month} ${m.day} ${m.year}`;
    } catch (_) {
      return origToDateString.call(this);
    }
  };

  Date.prototype.toTimeString = function toTimeString() {
    const tz = activeTimezone();
    if (!tz || Number.isNaN(this.getTime())) return origToTimeString.call(this);
    try {
      const m = formatDateParts(this, tz);
      const off = formatGmtOffset(computeOffsetMinutes(this, tz));
      const tzName = m.timeZoneName || tz;
      const hh = m.hour === '24' ? '00' : m.hour;
      return `${hh}:${m.minute}:${m.second} ${off} (${tzName})`;
    } catch (_) {
      return origToTimeString.call(this);
    }
  };

  Date.prototype.toString = function toString() {
    const tz = activeTimezone();
    if (!tz || Number.isNaN(this.getTime())) return origToString.call(this);
    try {
      return `${this.toDateString()} ${this.toTimeString()}`;
    } catch (_) {
      return origToString.call(this);
    }
  };

  function withTz(options, tz) {
    if (!tz || (options && options.timeZone)) return options;
    return Object.assign({}, options, { timeZone: tz });
  }

  Date.prototype.toLocaleString = function toLocaleString(locales, options) {
    return origToLocaleString.call(this, locales, withTz(options, activeTimezone()));
  };
  Date.prototype.toLocaleDateString = function toLocaleDateString(locales, options) {
    return origToLocaleDateString.call(this, locales, withTz(options, activeTimezone()));
  };
  Date.prototype.toLocaleTimeString = function toLocaleTimeString(locales, options) {
    return origToLocaleTimeString.call(this, locales, withTz(options, activeTimezone()));
  };

  // ---------- 2. GPS / GEOLOCATION SIMULATION ----------
  if (navigator.geolocation) {
    const origGetCurrent = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation);
    const origWatch = navigator.geolocation.watchPosition.bind(navigator.geolocation);
    const origClear = navigator.geolocation.clearWatch.bind(navigator.geolocation);
    let nextWatchId = 900000;
    const fakeWatches = new Map();

    function makePosition(coords) {
      // Tiny deterministic-scale jitter (~10m) so repeated readings look natural.
      const jitterLat = (Math.random() - 0.5) * 0.00018;
      const jitterLon = (Math.random() - 0.5) * 0.00018;
      return {
        coords: {
          latitude: Number((coords.latitude + jitterLat).toFixed(6)),
          longitude: Number((coords.longitude + jitterLon).toFixed(6)),
          accuracy: coords.accuracy,
          altitude: null,
          altitudeAccuracy: null,
          heading: null,
          speed: null
        },
        timestamp: Date.now()
      };
    }

    navigator.geolocation.getCurrentPosition = function getCurrentPosition(success, error, options) {
      waitForState(150).then(() => {
        const coords = activeCoords();
        if (coords && typeof success === 'function') {
          setTimeout(() => success(makePosition(coords)), 10);
        } else {
          origGetCurrent(success, error, options);
        }
      });
    };

    navigator.geolocation.watchPosition = function watchPosition(success, error, options) {
      const coords = activeCoords();
      if (coords && typeof success === 'function') {
        const id = ++nextWatchId;
        const timer = setInterval(() => {
          const cur = activeCoords();
          if (cur) success(makePosition(cur));
        }, 5000);
        fakeWatches.set(id, timer);
        setTimeout(() => success(makePosition(coords)), 10);
        return id;
      }
      return origWatch(success, error, options);
    };

    navigator.geolocation.clearWatch = function clearWatch(id) {
      if (fakeWatches.has(id)) {
        clearInterval(fakeWatches.get(id));
        fakeWatches.delete(id);
        return;
      }
      origClear(id);
    };
  }

  // ---------- 3. WEBRTC IP LEAK PROTECTION ----------
  function isLeakyCandidate(candidateStr) {
    if (!candidateStr || typeof candidateStr !== 'string') return false;
    // Allow only explicit relay candidates when WebRTC protection is enabled.
    return !/\btyp\s+relay\b/i.test(candidateStr);
  }

  function sanitizeSdp(sdp) {
    if (!sdp || typeof sdp !== 'string') return sdp;
    return sdp
      .split('\r\n')
      .filter((line) => {
        if (/^a=candidate:/i.test(line) && isLeakyCandidate(line)) {
          return false;
        }
        return true;
      })
      .join('\r\n');
  }

  function wrapPeerConnection(OrigPC) {
    if (!OrigPC) return OrigPC;
    const Wrapped = function RTCPeerConnection(config, constraints) {
      let nextConfig = config;
      if (activeWebRtcBlock()) {
        nextConfig = Object.assign({}, config || {}, {
          iceTransportPolicy: 'relay',
          iceServers: []
        });
      }
      const pc = new OrigPC(nextConfig, constraints);

      const origAddListener = pc.addEventListener.bind(pc);
      pc.addEventListener = function addEventListener(type, listener, options) {
        if (type === 'icecandidate' && typeof listener === 'function') {
          const filtered = function (ev) {
            if (activeWebRtcBlock() && ev && ev.candidate && isLeakyCandidate(ev.candidate.candidate)) {
              return;
            }
            return listener.call(this, ev);
          };
          return origAddListener(type, filtered, options);
        }
        return origAddListener(type, listener, options);
      };

      const desc = Object.getOwnPropertyDescriptor(OrigPC.prototype, 'onicecandidate');
      if (desc && desc.set) {
        Object.defineProperty(pc, 'onicecandidate', {
          configurable: true,
          get() { return desc.get ? desc.get.call(this) : null; },
          set(fn) {
            if (typeof fn !== 'function') {
              desc.set.call(this, fn);
              return;
            }
            desc.set.call(this, function (ev) {
              if (activeWebRtcBlock() && ev && ev.candidate && isLeakyCandidate(ev.candidate.candidate)) {
                return;
              }
              return fn.call(this, ev);
            });
          }
        });
      }

      const origCreateOffer = pc.createOffer.bind(pc);
      pc.createOffer = async function createOffer(...args) {
        const offer = await origCreateOffer(...args);
        if (activeWebRtcBlock() && offer && offer.sdp) {
          return { type: offer.type, sdp: sanitizeSdp(offer.sdp) };
        }
        return offer;
      };

      const origCreateAnswer = pc.createAnswer.bind(pc);
      pc.createAnswer = async function createAnswer(...args) {
        const answer = await origCreateAnswer(...args);
        if (activeWebRtcBlock() && answer && answer.sdp) {
          return { type: answer.type, sdp: sanitizeSdp(answer.sdp) };
        }
        return answer;
      };

      return pc;
    };
    Wrapped.prototype = OrigPC.prototype;
    return Wrapped;
  }

  if (typeof window.RTCPeerConnection === 'function') {
    window.RTCPeerConnection = wrapPeerConnection(window.RTCPeerConnection);
  }
  if (typeof window.webkitRTCPeerConnection === 'function') {
    window.webkitRTCPeerConnection = wrapPeerConnection(window.webkitRTCPeerConnection);
  }
})();
"#;

const EXT_POPUP_HTML: &str = r#"<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <style>
    body {
      margin: 0; padding: 14px; width: 270px;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      background: #0f172a; color: #e2e8f0; font-size: 13px;
    }
    h1 { margin: 0 0 8px 0; font-size: 15px; display: flex; align-items: center; gap: 8px; }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: #64748b; display: inline-block; }
    .dot.on { background: #22c55e; }
    .row { display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid #1e293b; gap: 8px; }
    .row:last-child { border-bottom: none; }
    .k { color: #94a3b8; }
    .v { font-weight: 600; text-align: right; word-break: break-all; }
    .note { margin-top: 8px; font-size: 11px; color: #94a3b8; }
  </style>
</head>
<body>
  <h1><span id="dot" class="dot"></span>EasyVpn Privacy Shield</h1>
  <div class="row"><span class="k">Status</span><span id="status" class="v">Checking…</span></div>
  <div class="row"><span class="k">Location</span><span id="loc" class="v">—</span></div>
  <div class="row"><span class="k">Timezone</span><span id="tz" class="v">—</span></div>
  <div class="row"><span class="k">GPS</span><span id="gps" class="v">—</span></div>
  <div class="row"><span class="k">WebRTC</span><span id="webrtc" class="v">—</span></div>
  <div class="note">System timezone syncs with EasyVpn; GPS &amp; WebRTC are shielded in-browser.</div>
  <script src="popup.js"></script>
</body>
</html>
"#;

const EXT_POPUP_JS: &str = r#"chrome.runtime.sendMessage({ type: 'GET_PRIVACY_STATE' }, (s) => {
  const dot = document.getElementById('dot');
  const status = document.getElementById('status');
  const loc = document.getElementById('loc');
  const tz = document.getElementById('tz');
  const gps = document.getElementById('gps');
  const webrtc = document.getElementById('webrtc');
  if (!s || !s.connected) {
    dot.classList.remove('on');
    status.textContent = 'Disconnected';
    loc.textContent = '—';
    tz.textContent = 'Passthrough';
    gps.textContent = 'Passthrough';
    webrtc.textContent = 'Default';
    return;
  }
  dot.classList.add('on');
  status.textContent = 'Active';
  loc.textContent = [s.city, s.country_code].filter(Boolean).join(', ') || s.country || s.ip || 'Connected';
  tz.textContent = s.spoof_timezone ? (s.timezone || 'Detecting…') : 'Disabled';
  gps.textContent = s.spoof_gps
    ? (typeof s.latitude === 'number' && typeof s.longitude === 'number'
        ? `${s.latitude.toFixed(4)}, ${s.longitude.toFixed(4)}`
        : 'Detecting…')
    : 'Disabled';
  webrtc.textContent = s.block_webrtc ? 'Protected' : 'Disabled';
});
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn snapshot_tracks_connection_and_toggles() {
        let settings = PrivacySettings::default();
        assert!(settings.spoof_timezone && settings.spoof_gps && settings.block_webrtc);

        let info = IpInfo {
            ip: "203.0.113.10".into(),
            country: "Germany".into(),
            country_code: "DE".into(),
            city: "Frankfurt".into(),
            region: "Hesse".into(),
            latitude: Some(50.1109),
            longitude: Some(8.6821),
            timezone: "Europe/Berlin".into(),
            utc_offset_seconds: Some(3600),
        };
        let connected = PrivacySnapshot::from_state(true, &settings, Some(&info));
        assert!(connected.connected);
        assert_eq!(connected.timezone, "Europe/Berlin");
        assert_eq!(connected.latitude, Some(50.1109));
        assert!(connected.env_text().contains("TZ=Europe/Berlin"));
        assert!(connected.env_text().contains("EASYVPN_LAT=50.110900"));
        assert!(connected.env_text().contains("EASYVPN_WEBRTC_BLOCK=1"));
        assert!(connected.summary().contains("Europe/Berlin"));

        let disconnected = PrivacySnapshot::from_state(false, &settings, Some(&info));
        assert!(!disconnected.connected);
        assert!(disconnected.timezone.is_empty());
        assert!(disconnected.latitude.is_none());
        assert!(!disconnected.env_text().contains("TZ="));
    }

    #[test]
    fn bridge_serves_privacy_json_and_env() -> Result<()> {
        let bridge = PrivacyBridge::start(0)?;
        let port = bridge.port();
        assert_ne!(port, 0);

        let info = IpInfo {
            ip: "198.51.100.5".into(),
            country: "Netherlands".into(),
            country_code: "NL".into(),
            city: "Amsterdam".into(),
            region: "North Holland".into(),
            latitude: Some(52.3676),
            longitude: Some(4.9041),
            timezone: "Europe/Amsterdam".into(),
            utc_offset_seconds: Some(3600),
        };
        bridge.update(true, &PrivacySettings::default(), Some(&info));

        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.write_all(b"GET /privacy HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
        let mut resp = String::new();
        stream.read_to_string(&mut resp)?;
        assert!(resp.contains("200 OK"), "{resp}");
        assert!(resp.contains("Europe/Amsterdam"), "{resp}");
        assert!(resp.contains("52.3676"), "{resp}");

        let mut stream2 = TcpStream::connect(("127.0.0.1", port))?;
        stream2.write_all(b"GET /env HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")?;
        let mut env_resp = String::new();
        stream2.read_to_string(&mut env_resp)?;
        assert!(env_resp.contains("TZ=Europe/Amsterdam"), "{env_resp}");

        // Verify extension files materialize cleanly into an isolated temp dir.
        let dir = std::env::temp_dir().join(format!("easyvpn-ext-test-{}", crate::store::new_id()));
        install_extension_in(&dir, port)?;
        assert!(dir.join("manifest.json").is_file());
        assert!(dir.join("inject.js").is_file());
        assert!(dir.join("background.js").is_file());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
