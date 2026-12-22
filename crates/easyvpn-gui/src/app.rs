use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use anyhow::{Context, Result};
use easyvpn_core::{
    core::{self, Connection},
    diagnostics, dns, download, import, link, ping, privacy,
    rules::{self, BypassSource},
    store::{self, Store, CURRENT_PARSER_VERSION},
    subscription, sysproxy, systz, traffic, update, CoreKind, DefaultRoute, Profile, Protocol, ProxyMode,
    RoutingMode, Rule, RuleAction, RuleKind, Settings,
};
use eframe::egui;
use crate::{
    flags::FlagCache, pages, platform::{self, Platform, VpnStatus},
    text::display_name, theme, tray::{TrayAction, TrayIcon, TrayStatus}, window::WindowState,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home, Servers, Subscriptions, Settings, Logs, About, Import, AddSubscription,
    Editor, Rules, Sources,
}
impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Self::Home => "EasyVpn", Self::Servers => "Servers", Self::Subscriptions => "Subscriptions",
            Self::Settings => "Settings", Self::Logs => "Logs", Self::About => "About",
            Self::Import => "Import", Self::AddSubscription => "Add subscription",
            Self::Editor => "Add config", Self::Rules => "Rules", Self::Sources => "Bypass sources",
        }
    }
}
#[derive(Debug, Clone)]
pub enum ConnState {
    Disconnected, Connecting { since: Instant }, Verifying { attempt: usize },
    Connected { rtt_ms: u128 }, Lost { since: Instant }, Failed,
}
impl ConnState {
    pub fn verified(&self) -> bool { matches!(self, Self::Connected { .. }) }
    pub fn busy(&self) -> bool { matches!(self, Self::Connecting { .. } | Self::Verifying { .. }) }
}
fn health_transition(state: &ConnState, failures: &mut u8, result: &std::result::Result<u128, String>, now: Instant) -> ConnState {
    if !matches!(state, ConnState::Connected { .. } | ConnState::Lost { .. }) { return state.clone(); }
    match result {
        Ok(rtt_ms) => { *failures = 0; ConnState::Connected { rtt_ms: *rtt_ms } }
        Err(_) => {
            *failures = failures.saturating_add(1);
            if *failures >= LOST_AFTER_FAILURES {
                match state {
                    ConnState::Lost { since } => ConnState::Lost { since: *since },
                    _ => ConnState::Lost { since: now },
                }
            } else { state.clone() }
        }
    }
}
type ProbeResult = std::result::Result<u128, String>;
// Gentle health probes avoid turning transient Iranian ISP / CDN latency
// spikes into destructive core restarts that drop every open connection.
const HEALTH_INTERVAL: Duration = Duration::from_secs(20);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(8);
const LOST_AFTER_FAILURES: u8 = 3;
const RECONNECT_AFTER_FAILURES: u8 = 8;
const MAX_RECONNECT_ATTEMPTS: u32 = 6;
const VERIFY_TIMEOUTS: [u64; 4] = [6, 6, 8, 10];
enum Event {
    Progress(String),
    Installed(std::result::Result<String, String>),
    Imported(Vec<Profile>, Vec<String>),
    Subscriptions(Vec<(String, std::result::Result<Store, String>)>),
    Pings(Vec<(String, Option<u128>)>, usize),
    Started(u64, std::result::Result<(Connection, Settings, Profile), String>),
    Verifying(u64, usize), Verified(u64, ProbeResult), Health(u64, ProbeResult),
    Speed(u64, f64, f64),
    Location(u64, u64, std::result::Result<traffic::IpInfo, String>),
    Country(u64, std::result::Result<String, String>),
    SourceProgress(String),
    SourceUpdated(BypassSource, std::result::Result<BypassSource, String>),
    CleanupError(String),
    SystemTimezoneLog(String),
    BackgroundRestarted(u64),
    BackgroundMessage(u64, String),
    Retired(u64),
    UpdateChecked(std::result::Result<Option<update::Update>, String>),
    UpdateProgress(String),
    UpdateDownloaded(std::result::Result<PathBuf, String>),
}
struct Toast {
    message: String, since: Instant, color: egui::Color32, restart_as_admin: bool, see_logs: bool,
}
type ProxyOwner = Arc<Mutex<Option<u64>>>;
type SharedProcess = Arc<Mutex<Option<Connection>>>;
fn process_is_running(process: &SharedProcess) -> bool {
    process.lock().unwrap_or_else(|e| e.into_inner())
        .as_mut().is_some_and(Connection::is_running)
}
fn stop_shared_process(process: &SharedProcess) {
    let current = process.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut current) = current { current.stop(); }
}
fn release_proxy(owner: &ProxyOwner, generation: u64) -> Result<()> {
    let mut guard = owner.lock().unwrap_or_else(|e| e.into_inner());
    if *guard == Some(generation) {
        sysproxy::disable().context("Could not disable system proxy")?;
        *guard = None;
    }
    Ok(())
}
fn acquire_proxy(owner: &ProxyOwner, generation: u64, cancel: &AtomicBool, profile: &Profile, settings: &Settings) -> Result<()> {
    if !uses_system_proxy(profile, settings) { return Ok(()); }
    let mut guard = owner.lock().unwrap_or_else(|e| e.into_inner());
    if cancel.load(Ordering::Acquire) { anyhow::bail!("Connection cancelled"); }
    let host = if settings.allow_lan || matches!(settings.listen.as_str(), "0.0.0.0" | "::") {
        "127.0.0.1"
    } else { &settings.listen };
    let port = if settings.core == CoreKind::Xray { settings.mixed_port.checked_add(1) }
        else { Some(settings.mixed_port) }.context("HTTP proxy port overflows u16")?;
    *guard = Some(generation);
    sysproxy::enable(host, port).context("System proxy setup failed")
}
fn retire_connection(process: Option<Connection>, owner: ProxyOwner, generation: u64, sender: Sender<Event>, ctx: egui::Context) {
    thread::spawn(move || {
        let cleanup = release_proxy(&owner, generation);
        if let Some(mut process) = process { process.stop(); }
        if let Err(error) = cleanup { let _ = sender.send(Event::CleanupError(format!("{error:#}"))); }
        let _ = sender.send(Event::Retired(generation));
        ctx.request_repaint();
    });
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProbeRoute { proxy: Option<String>, tunnel: bool, require_proxy: bool }
fn probe_route(kind: CoreKind, profile: &Profile, settings: &Settings) -> ProbeRoute {
    let tunnel = kind.is_tunnel() || settings.mode == ProxyMode::Tun;
    let proxy = traffic::local_http_proxy(kind, profile, settings).or_else(|| {
        (profile.protocol == Some(Protocol::Custom) && !tunnel && settings.mixed_port != 0)
            .then(|| format!("http://127.0.0.1:{}", settings.mixed_port))
    });
    // In "only selected via VPN" mode a direct HTTP probe deliberately bypasses
    // the server, so it cannot prove that the VPN itself is healthy.
    let require_proxy = tunnel && settings.default_route == DefaultRoute::Direct && proxy.is_some();
    ProbeRoute { proxy, tunnel, require_proxy }
}
fn active_probe_route(mobile: bool, kind: CoreKind, profile: &Profile, settings: &Settings) -> ProbeRoute {
    if mobile {
        let local = Settings { mode: ProxyMode::Local, ..settings.clone() };
        probe_route(kind, profile, &local)
    } else { probe_route(kind, profile, settings) }
}
fn android_app_lists(settings: &Settings) -> (Vec<String>, Vec<String>) {
    let mut allowed = Vec::new();
    let mut disallowed = Vec::new();
    for rule in &settings.rules {
        if !rule.enabled || rule.kind != RuleKind::Process { continue; }
        let value = rule.value.trim();
        if value.is_empty() { continue; }
        let destination = match rule.action {
            RuleAction::Direct => &mut disallowed,
            RuleAction::Proxy if settings.default_route == DefaultRoute::Direct => &mut allowed,
            _ => continue,
        };
        if !destination.iter().any(|existing| existing == value) { destination.push(value.to_owned()); }
    }
    (allowed, disallowed)
}
fn process_settings(settings: &Settings, mobile: bool) -> Settings {
    let mut result = settings.clone();
    if mobile {
        result.mode = ProxyMode::Local;
        result.system_proxy = false;
        result.tun = false;
        result.rules.retain(|rule| rule.kind != RuleKind::Process);
        if settings.mode == ProxyMode::Tun { result.default_route = DefaultRoute::Proxy; }
    }
    result
}
fn tunnel_result(direct: ProbeResult, proxy_worked: Option<bool>, require_proxy: bool) -> ProbeResult {
    match direct {
        Ok(_) if require_proxy && proxy_worked == Some(false) => {
            Err("Direct network works but the VPN server proxy is not responding — see Logs".into())
        }
        Ok(rtt) => Ok(rtt),
        Err(error) if proxy_worked == Some(true) => {
            Err(format!("Server works but TUN is not routing traffic — see Logs. {error}"))
        }
        Err(error) => Err(error),
    }
}
fn run_probe(route: &ProbeRoute, timeout: Duration) -> ProbeResult {
    if !route.tunnel {
        return match route.proxy.as_deref() {
            Some(proxy) => traffic::probe(Some(proxy), timeout).map(|rtt| rtt.as_millis()).map_err(|e| format!("{e:#}")),
            None => Err("Cannot verify this config: no local HTTP proxy is known — see Logs".into()),
        };
    }
    let direct = traffic::probe(None, timeout).map(|rtt| rtt.as_millis()).map_err(|e| format!("{e:#}"));
    if direct.is_ok() && !route.require_proxy {
        // The OS route already proved the full tunnel; do not make a successful
        // connection wait for a second, auxiliary request.
        return direct;
    }
    let proxy_worked = route.proxy.as_deref().map(|proxy| {
        traffic::probe(Some(proxy), timeout).is_ok()
    });
    tunnel_result(direct, proxy_worked, route.require_proxy)
}
fn reconnect_delay(attempt: u32) -> Duration {
    let seconds = match attempt {
        0 | 1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        _ => 15,
    };
    Duration::from_secs(seconds)
}
fn reconnect_attempt_exhausted(attempt: u32) -> bool {
    attempt > MAX_RECONNECT_ATTEMPTS
}
/// Turn the noisiest core errors into a one-line cause the home screen can show.
fn connection_hint(logs: &[String]) -> Option<&'static str> {
    for line in logs.iter().rev().take(80) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("x509:")
            || lower.contains("failed to find an available destination")
            || lower.contains("reality")
        {
            return Some(
                "REALITY/TLS handshake was rejected — the server key may have rotated; update the subscription",
            );
        }
        if lower.contains("invalid user")
            || lower.contains("unknown user")
            || lower.contains("authentication failed")
            || lower.contains("unauthorized")
        {
            return Some("the server rejected the account — update the subscription");
        }
        if lower.contains("dns: exchange failed")
            || lower.contains("read response: eof")
            || lower.contains("unexpected eof")
            || lower.ends_with(": eof")
        {
            return Some(
                "the server closed the connection (EOF) — server encryption or settings may have changed; update the subscription",
            );
        }
        if lower.contains("connection refused")
            || lower.contains("no route to host")
            || lower.contains("i/o timeout")
            || lower.contains("connection timed out")
        {
            return Some("the server is unreachable — check the address and your network");
        }
    }
    None
}

struct RestartingGuard<'a>(&'a AtomicBool);
impl Drop for RestartingGuard<'_> {
    fn drop(&mut self) { self.0.store(false, Ordering::Release); }
}

fn restart_background_core(
    process: &SharedProcess,
    restarting: &AtomicBool,
    stop: &AtomicBool,
    kind: CoreKind,
    profile: &Profile,
    settings: &Settings,
    generation: u64,
    sender: &Sender<Event>,
) -> std::result::Result<(), String> {
    restarting.store(true, Ordering::Release);
    let _restarting = RestartingGuard(restarting);
    let previous = process.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut previous) = previous { previous.stop(); }
    let result = if stop.load(Ordering::Acquire) {
        Err("Connection cancelled".into())
    } else {
        let core_settings = process_settings(settings, true);
        Connection::start(kind, profile, &core_settings)
            .map_err(|error| format!("{error:#}"))
    };
    let result = match result {
        Ok(mut started) => {
            let mut slot = process.lock().unwrap_or_else(|e| e.into_inner());
            if stop.load(Ordering::Acquire) {
                drop(slot);
                started.stop();
                Err("Connection cancelled".into())
            } else {
                *slot = Some(started);
                Ok(())
            }
        }
        Err(error) => Err(error),
    };
    if let Err(error) = &result {
        let _ = sender.send(Event::BackgroundMessage(
            generation,
            format!("[warn] Background reconnect failed: {error}"),
        ));
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn mobile_supervisor(
    generation: u64,
    kind: CoreKind,
    profile: Profile,
    settings: Settings,
    process: SharedProcess,
    restarting: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    platform: Arc<dyn Platform>,
    sender: Sender<Event>,
    ctx: egui::Context,
) {
    let route = active_probe_route(true, kind, &profile, &settings);
    let mut failures = 0_u8;
    let mut attempt = 0_u32;
    let mut next_probe = Instant::now() + HEALTH_INTERVAL;
    loop {
        if wait_cancelled(&stop, Duration::from_secs(1)) {
            return;
        }
        match platform.vpn_status() {
            VpnStatus::Stopped | VpnStatus::PermissionDenied | VpnStatus::Failed(_) | VpnStatus::Idle => {
                // The platform tunnel is gone or the user stopped it. The UI
                // handles full-session recovery on resume; do not keep a core.
                stop_shared_process(&process);
                return;
            }
            VpnStatus::Starting | VpnStatus::AwaitingPermission | VpnStatus::Running => {}
        }
        if process_is_running(&process) {
            if Instant::now() < next_probe {
                continue;
            }
            next_probe = Instant::now() + HEALTH_INTERVAL;
            let result = match route.proxy.as_deref() {
                Some(proxy) => traffic::probe(Some(proxy), HEALTH_TIMEOUT)
                    .map(|rtt| rtt.as_millis()).map_err(|error| format!("{error:#}")),
                None => Err("No local proxy is available for background health checks".into()),
            };
            let healthy = result.is_ok();
            let _ = sender.send(Event::Health(generation, result));
            ctx.request_repaint();
            if healthy {
                failures = 0;
                attempt = 0;
                continue;
            }
            failures = failures.saturating_add(1);
            if failures < RECONNECT_AFTER_FAILURES || platform.is_foreground() {
                continue;
            }
        } else if platform.is_foreground() || restarting.load(Ordering::Acquire) {
            // The UI owns recovery while visible.
            continue;
        }
        failures = 0;
        loop {
            attempt = attempt.saturating_add(1);
            if wait_cancelled(&stop, reconnect_delay(attempt)) {
                return;
            }
            if platform.is_foreground() {
                break;
            }
            if restart_background_core(
                &process, &restarting, &stop, kind, &profile, &settings,
                generation, &sender,
            ).is_ok() {
                let _ = sender.send(Event::BackgroundRestarted(generation));
                ctx.request_repaint();
                next_probe = Instant::now() + Duration::from_secs(2);
                break;
            }
        }
    }
}

fn wait_cancelled(cancel: &AtomicBool, duration: Duration) -> bool {
    let until = Instant::now() + duration;
    while Instant::now() < until {
        if cancel.load(Ordering::Acquire) { return true; }
        thread::sleep(Duration::from_millis(50));
    }
    cancel.load(Ordering::Acquire)
}
fn probe_worker(
    generation: u64,
    route: ProbeRoute,
    cancel: Arc<AtomicBool>,
    sender: Sender<Event>,
    ctx: egui::Context,
    managed_mobile_health: bool,
) {
    thread::spawn(move || {
        let mut last_error = "Connectivity test failed".to_owned();
        let mut proxy_only_error = None;
        let mut verified = false;
        for (index, seconds) in VERIFY_TIMEOUTS.into_iter().enumerate() {
            // A refused connection fails instantly; give a slow-starting core time to open its port.
            if index > 0 && wait_cancelled(&cancel, Duration::from_millis(1500)) { return; }
            if cancel.load(Ordering::Acquire) { return; }
            if sender.send(Event::Verifying(generation, index + 1)).is_err() { return; }
            ctx.request_repaint();
            let result = run_probe(&route, Duration::from_secs(seconds));
            if cancel.load(Ordering::Acquire) { return; }
            match result {
                Ok(rtt) => {
                    if sender.send(Event::Verified(generation, Ok(rtt))).is_err() { return; }
                    ctx.request_repaint();
                    verified = true;
                    break;
                }
                Err(error) => {
                    if error.contains("Server works but TUN") { proxy_only_error = Some(error.clone()); }
                    last_error = error;
                }
            }
        }
        if !verified {
            let _ = sender.send(Event::Verified(generation, Err(proxy_only_error.unwrap_or(last_error))));
            ctx.request_repaint();
            return;
        }
        // Android VPN mode has a process-wide supervisor that keeps probing and
        // can restart the core while egui is paused in the background.
        if managed_mobile_health { return; }
        let interval = HEALTH_INTERVAL;
        let mut next = Instant::now() + interval;
        loop {
            if wait_cancelled(&cancel, next.saturating_duration_since(Instant::now())) { return; }
            let result = run_probe(&route, HEALTH_TIMEOUT);
            if cancel.load(Ordering::Acquire) { return; }
            if sender.send(Event::Health(generation, result)).is_err() { return; }
            ctx.request_repaint();
            // Keep a real pause after failures too; slow probes must not turn
            // into a tight loop that drains battery and hammers the server.
            next = Instant::now() + interval;
        }
    });
}

pub struct App {
    pub store: Store,
    pub window: WindowState,
    pub platform: Arc<dyn Platform>,
    sender: Sender<Event>,
    receiver: Receiver<Event>,
    pub process: Arc<Mutex<Option<Connection>>>,
    background_restarting: Arc<AtomicBool>,
    supervisor_stop: Option<Arc<AtomicBool>>,
    proxy_owner: ProxyOwner,
    pub connecting: bool,
    pub conn_state: ConnState,
    pub failed_at: Option<Instant>,
    health_failures: u8,
    connection_cancel: Option<Arc<AtomicBool>>,
    active_config: Option<(CoreKind, Profile, Settings)>,
    pending_vpn: Option<(Instant, u128)>,
    platform_vpn_active: bool,
    starting_generation: Option<u64>,
    cleanup_generation: Option<u64>,
    retired_generation: Option<u64>,
    queued_connect: bool,
    quick_hide: bool,
    retry_config: Option<(CoreKind, Profile, Settings)>,
    retry_at: Option<Instant>,
    reconnect_attempt: u32,
    pub installing: bool,
    pub installing_core: Option<CoreKind>,
    pub install_progress: String,
    pub importing_files: bool,
    pub updating_subscriptions: bool,
    pub updating_ids: Vec<String>,
    queued_subscription_ids: Vec<String>,
    smart_subscription_ids: Vec<String>,
    qr_pending: bool,
    pub update: Option<update::Update>,
    pub update_busy: bool,
    pub update_status: String,
    pub pinging: bool,
    pub pings: HashMap<String, Option<u128>>,
    pub logs: Vec<String>,
    last_core_logs: Vec<String>,
    pub status: String,
    toast: Option<Toast>,
    pub page: Page,
    pub editor: Option<crate::pages::profile_editor::EditorState>,
    pub rule_draft: Rule,
    pub source_draft: BypassSource,
    pub detecting_country: bool,
    pub updating_sources: Vec<String>,
    country_request: u64,
    automatic_country_attempted: bool,
    location_request: u64,
    pub search: String,
    pub server_filter: String,
    pub log_filter: String,
    pub log_autoscroll: bool,
    pub confirm_delete: Option<(String, Instant)>,
    pub import_text: String,
    pub subscription_name: String,
    pub subscription_url: String,
    pub session_start: Option<Instant>,
    pub upload_speed: f64,
    pub download_speed: f64,
    pub location: String,
    pub location_detail: String,
    pub location_country_code: String,
    pub location_info: Option<traffic::IpInfo>,
    pub privacy_bridge: Option<privacy::PrivacyBridge>,
    pub flags: FlagCache,
    tray: Option<TrayIcon>,
    really_quit: bool,
    last_error: String,
    fallback_base: Option<(Profile, Settings)>,
    fallback_queue: Vec<dns::FallbackCandidate>,
    fallback_pending: Option<(Profile, Settings, &'static str)>,
    fallback_active_label: Option<&'static str>,
    generation: u64,
    telemetry_stop: Option<Arc<AtomicBool>>,
    context: egui::Context,
}
impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, platform: Box<dyn Platform>) -> Self {
        theme::setup(&cc.egui_ctx);
        let mobile = platform.is_mobile();
        let first_run = !easyvpn_core::store::data_dir().join("store.json").exists();
        let (mut store, status) = match Store::load() {
            Ok(store) => (store, String::new()),
            Err(error) => (Store::default(), format!("Could not load store: {error:#}")),
        };
        if mobile && (first_run || store.settings.mode == ProxyMode::System) {
            store.settings.mode = ProxyMode::Tun;
            store.settings.system_proxy = false;
            store.settings.tun = false;
        }
        let window = if mobile { WindowState::default() } else { WindowState::load() };
        let (sender, receiver) = mpsc::channel();
        let tray = if !mobile {
            let wake_ctx = cc.egui_ctx.clone();
            TrayIcon::start(Arc::new(move || wake_ctx.request_repaint()))
        } else {
            None
        };
        let mut app = Self {
            store, window, platform: Arc::from(platform), sender, receiver,
            process: Arc::new(Mutex::new(None)),
            background_restarting: Arc::new(AtomicBool::new(false)), supervisor_stop: None,
            proxy_owner: Arc::new(Mutex::new(None)),
            connecting: false, conn_state: ConnState::Disconnected, failed_at: None,
            health_failures: 0, connection_cancel: None, active_config: None,
            pending_vpn: None, platform_vpn_active: false,
            starting_generation: None, cleanup_generation: None, retired_generation: None,
            queued_connect: false, quick_hide: false, retry_config: None, retry_at: None, reconnect_attempt: 0,
            installing: false, installing_core: None, install_progress: String::new(),
            importing_files: false, updating_subscriptions: false, updating_ids: Vec::new(),
            queued_subscription_ids: Vec::new(), smart_subscription_ids: Vec::new(), qr_pending: false,
            update: None, update_busy: false, update_status: String::new(),
            pinging: false, pings: HashMap::new(), logs: Vec::new(), last_core_logs: Vec::new(),
            status, toast: None, page: Page::Home, editor: None,
            rule_draft: Rule::default(), source_draft: BypassSource::default(),
            detecting_country: false, updating_sources: Vec::new(), country_request: 0,
            automatic_country_attempted: false, location_request: 0,
            search: String::new(), server_filter: "all".into(),
            log_filter: "All".into(), log_autoscroll: true,
            confirm_delete: None, import_text: String::new(),
            subscription_name: String::new(), subscription_url: String::new(),
            session_start: None, upload_speed: 0.0_f64, download_speed: 0.0_f64,
            location: "Disconnected".into(), location_detail: String::new(),
            location_country_code: String::new(),
            location_info: None,
            privacy_bridge: privacy::PrivacyBridge::start(privacy::DEFAULT_BRIDGE_PORT).ok(),
            flags: FlagCache::default(),
            tray,
            really_quit: false,
            last_error: String::new(),
            fallback_base: None,
            fallback_queue: Vec::new(),
            fallback_pending: None,
            fallback_active_label: None,
            generation: 0, telemetry_stop: None, context: cc.egui_ctx.clone(),
        };
        platform::install_clipboard(&cc.egui_ctx, app.platform.clone());
        update::cleanup();
        let wake_ctx = cc.egui_ctx.clone();
        app.platform.set_wake(Arc::new(move || wake_ctx.request_repaint()));
        app.sync_core();
        let reclaimed = core::reclaim_stale_cores();
        if reclaimed > 0 {
            app.logs.push(format!(
                "[info] Cleaned up {reclaimed} leftover EasyVpn core process(es) from a previous session"
            ));
            diagnostics::append_log("INFO", "recovery", &format!("Reclaimed {reclaimed} stale core process(es)"));
        }
        if !mobile {
            if sysproxy::restore_if_stale() {
                app.logs.push("[info] Restored stale system proxy from a previous session".into());
                diagnostics::append_log("INFO", "recovery", "Cleared stale system proxy");
            }
            if let Ok(Some(tz)) = systz::restore_if_stale() {
                app.logs.push(format!("[info] Restored system timezone from previous session: {tz}"));
            }
        }
        if let Some((path, _)) = diagnostics::latest_crash_summary() {
            app.logs.push(format!(
                "[warn] Previous crash log found ({}). Use Logs → Report Bug (GitHub) to share it.",
                path.file_name().and_then(|n| n.to_str()).unwrap_or("crash.log")
            ));
        }
        app.sync_privacy_bridge();
        if app.store.needs_subscription_refresh() {
            app.logs.push(
                "[info] Parser updated for new protocol features — refreshing subscriptions automatically…".into(),
            );
            diagnostics::append_log("INFO", "migration", "Auto-refreshing subscriptions after parser upgrade");
            app.update_subscriptions(None, &cc.egui_ctx);
        } else if app.store.parser_version < CURRENT_PARSER_VERSION {
            app.store.parser_version = CURRENT_PARSER_VERSION;
            if !first_run {
                app.save();
            }
        }
        if mobile && first_run { app.save(); }
        app.ensure_bypass_country(&cc.egui_ctx);
        app
    }
    pub fn sync_privacy_bridge(&self) {
        if let Some(bridge) = &self.privacy_bridge {
            let connected = self.conn_state.verified();
            bridge.update(connected, &self.store.settings.privacy, self.location_info.as_ref());
        }
        self.sync_system_timezone();
    }
    pub fn sync_system_timezone(&self) {
        if self.platform.is_mobile() {
            return;
        }
        let sender = self.sender.clone();
        let ctx = self.context.clone();
        if self.conn_state.verified() && self.store.settings.privacy.spoof_timezone {
            let Some(info) = self.location_info.as_ref() else { return; };
            if info.timezone.is_empty() && info.utc_offset_seconds.is_none() {
                return;
            }
            let tz = info.timezone.clone();
            let offset = info.utc_offset_seconds;
            let gen = systz::next_generation();
            thread::spawn(move || {
                match systz::apply_iana_for_generation(gen, &tz, offset) {
                    Ok(systz::ApplyOutcome::Changed { from, to, iana }) => {
                        let _ = sender.send(Event::SystemTimezoneLog(format!(
                            "[info] System timezone changed: {from} -> {to} ({iana})"
                        )));
                        ctx.request_repaint();
                    }
                    Ok(_) => {
                        ctx.request_repaint();
                    }
                    Err(error) => {
                        let _ = sender.send(Event::SystemTimezoneLog(format!(
                            "[warn] Could not change system timezone: {error:#}"
                        )));
                        ctx.request_repaint();
                    }
                }
            });
        } else if !self.store.settings.privacy.spoof_timezone
            || matches!(self.conn_state, ConnState::Disconnected | ConnState::Failed)
        {
            systz::next_generation();
            if systz::status().active || systz::backup_file_path().is_file() {
                thread::spawn(move || {
                    match systz::restore() {
                        Ok(Some(tz)) => {
                            let _ = sender.send(Event::SystemTimezoneLog(format!(
                                "[info] System timezone restored: {tz}"
                            )));
                            ctx.request_repaint();
                        }
                        Ok(None) => {
                            ctx.request_repaint();
                        }
                        Err(error) => {
                            let _ = sender.send(Event::SystemTimezoneLog(format!(
                                "[warn] Could not restore system timezone: {error:#}"
                            )));
                            ctx.request_repaint();
                        }
                    }
                });
            }
        }
    }
    pub fn launch_protected_browser(&mut self) {
        let port = self
            .privacy_bridge
            .as_ref()
            .map(privacy::PrivacyBridge::port)
            .unwrap_or(privacy::DEFAULT_BRIDGE_PORT);
        let snap = self
            .privacy_bridge
            .as_ref()
            .map(privacy::PrivacyBridge::snapshot)
            .unwrap_or_else(|| {
                privacy::PrivacySnapshot::from_state(
                    self.conn_state.verified(),
                    &self.store.settings.privacy,
                    self.location_info.as_ref(),
                )
            });
        let proxy_url = self.active_config.as_ref().and_then(|(kind, profile, settings)| {
            if settings.mode == ProxyMode::Local {
                traffic::local_http_proxy(*kind, profile, settings)
            } else {
                None
            }
        });
        match privacy::launch_protected_browser(port, proxy_url.as_deref(), &snap) {
            Ok(name) => self.status = format!("Launched protected {name}"),
            Err(error) => self.status = format!("Could not launch protected browser: {error:#}"),
        }
    }
    pub fn save(&mut self) {
        if let Err(error) = self.store.save() { self.status = format!("Could not save store: {error:#}"); }
    }
    pub fn has_process(&self) -> bool {
        self.process.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }
    fn running_process(&self) -> bool {
        process_is_running(&self.process)
    }
    fn take_process(&self) -> Option<Connection> {
        self.process.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
    fn process_logs(&self) -> Vec<String> {
        self.process.lock().unwrap_or_else(|e| e.into_inner())
            .as_ref().map(Connection::logs).unwrap_or_default()
    }
    fn reset_supervisor(&mut self) {
        if let Some(stop) = self.supervisor_stop.take() {
            stop.store(true, Ordering::Release);
        }
    }

    fn start_mobile_supervisor(&mut self, kind: CoreKind, profile: Profile, settings: Settings, ctx: &egui::Context) {
        if !self.platform.is_mobile() || settings.mode != ProxyMode::Tun { return; }
        self.reset_supervisor();
        let stop = Arc::new(AtomicBool::new(false));
        self.supervisor_stop = Some(stop.clone());
        let generation = self.generation;
        let process = self.process.clone();
        let restarting = self.background_restarting.clone();
        let platform = self.platform.clone();
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        thread::spawn(move || mobile_supervisor(
            generation, kind, profile, settings, process, restarting, stop,
            platform, sender, ctx,
        ));
    }
    pub fn sync_core(&mut self) {
        let mut changed = false;
        if self.store.selected_profile().is_none() {
            let selected = self.store.profiles.first().map(|p| p.id.clone());
            if selected != self.store.selected { self.store.selected = selected; changed = true; }
        }
        if let Some(kind) = self.store.selected_profile().and_then(|p| p.pick_core(self.store.settings.core)) {
            if kind != self.store.settings.core { self.store.settings.core = kind; changed = true; }
        }
        if changed { self.save(); }
    }
    pub fn ensure_bypass_country(&mut self, ctx: &egui::Context) {
        if !self.store.settings.bypass.enabled { self.automatic_country_attempted = false; return; }
        if self.store.settings.bypass.country.is_empty() && !self.automatic_country_attempted && !self.detecting_country {
            self.detect_bypass_country(ctx);
        }
    }
    pub fn detect_bypass_country(&mut self, ctx: &egui::Context) {
        if self.detecting_country { return; }
        self.detecting_country = true;
        self.automatic_country_attempted = true;
        self.country_request = self.country_request.wrapping_add(1);
        let request = self.country_request;
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        self.status = "Detecting bypass country directly…".into();
        thread::spawn(move || {
            let result = rules::detect_country().map_err(|e| format!("{e:#}"));
            let _ = sender.send(Event::Country(request, result));
            ctx.request_repaint();
        });
    }
    pub fn update_bypass_sources(&mut self, id: Option<String>, ctx: &egui::Context) {
        let sources: Vec<_> = self.store.settings.bypass.sources.iter()
            .filter(|source| match id.as_deref() { Some(id) => source.id == id, None => source.enabled })
            .filter(|source| !self.updating_sources.contains(&source.id)).cloned().collect();
        if sources.is_empty() { return; }
        self.updating_sources.extend(sources.iter().map(|source| source.id.clone()));
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            for source in sources {
                let _ = sender.send(Event::SourceProgress(format!("Downloading {}…", source.name)));
                ctx.request_repaint();
                let mut updated = source.clone();
                let result = rules::update_source(&mut updated).map(|_| updated).map_err(|e| format!("{e:#}"));
                if sender.send(Event::SourceUpdated(source, result)).is_err() { return; }
                ctx.request_repaint();
            }
        });
    }
    pub fn copy_text(&mut self, text: String) {
        self.platform.clipboard_set(&text);
        self.status = "Copied to clipboard".into();
    }
    fn diagnostic_context(&self) -> diagnostics::DiagnosticContext {
        let s = &self.store.settings;
        diagnostics::DiagnosticContext {
            app_version: env!("CARGO_PKG_VERSION").into(),
            core: s.core.name().into(),
            mode: format!("{:?}", s.mode).to_ascii_lowercase(),
            routing: format!("{:?}", s.routing).to_ascii_lowercase(),
            privacy_summary: format!(
                "tz={}, gps={}, webrtc={}",
                s.privacy.spoof_timezone, s.privacy.spoof_gps, s.privacy.block_webrtc
            ),
            last_error: self.last_error.clone(),
            recent_logs: self.logs.clone(),
        }
    }
    pub fn export_diagnostics(&mut self) {
        let ctx = self.diagnostic_context();
        match diagnostics::export_report(&ctx) {
            Ok(path) => {
                self.platform.clipboard_set(&path.display().to_string());
                if !self.platform.is_mobile() {
                    self.platform.open_folder(&diagnostics::logs_dir());
                }
                self.status = format!("Diagnostic report saved: {}", path.display());
            }
            Err(error) => {
                self.status = format!("Could not export report: {error:#}");
            }
        }
    }
    pub fn report_bug_on_github(&mut self) {
        let ctx = self.diagnostic_context();
        let report = diagnostics::build_report(&ctx);
        self.platform.clipboard_set(&report);
        let title = if self.last_error.trim().is_empty() {
            format!("[Bug] EasyVpn v{} ({})", env!("CARGO_PKG_VERSION"), std::env::consts::OS)
        } else {
            let short: String = diagnostics::sanitize_text(self.last_error.trim())
                .chars()
                .take(72)
                .collect();
            format!("[Bug] {short}")
        };
        let url = diagnostics::github_issue_url(&title, &report);
        self.platform.open_url(&url);
        self.status = "Opened GitHub issue (sanitized report copied to clipboard)".into();
    }
    pub fn copy_profile(&mut self, profile: &Profile) {
        match link::to_link(profile) {
            Ok(text) => self.copy_text(text),
            Err(error) => self.status = format!("Could not copy link: {error:#}"),
        }
    }
    pub fn paste(&mut self) {
        match self.platform.clipboard_get() {
            Some(text) => { self.smart_import(&text); }
            None => self.status = "Clipboard doesn't contain a config or subscription link".into(),
        }
    }

    /// All interactive text imports use the same classification path.
    /// Returns true when the input was accepted, including an asynchronous
    /// subscription update.
    pub fn smart_import(&mut self, text: &str) -> bool {
        match import::classify(text) {
            import::Classified::Subscription(url) => {
                let id = if let Some(existing) = self.store.subscriptions.iter().find(|sub| sub.url == url) {
                    existing.id.clone()
                } else {
                    let name = url::Url::parse(&url).ok()
                        .and_then(|parsed| parsed.host_str().map(str::to_owned))
                        .unwrap_or_else(|| "Subscription".into());
                    self.store.add_subscription(&name, &url)
                };
                if !self.smart_subscription_ids.contains(&id) { self.smart_subscription_ids.push(id.clone()); }
                self.save();
                let ctx = self.context.clone();
                if self.updating_subscriptions {
                    // An update already in flight for this URL also satisfies
                    // the import. Otherwise queue it, never silently drop it.
                    if !self.updating_ids.contains(&id) && !self.queued_subscription_ids.contains(&id) {
                        self.queued_subscription_ids.push(id);
                    }
                } else {
                    self.update_subscriptions(Some(id), &ctx);
                }
                self.status = "Updating subscription…".into();
                true
            }
            import::Classified::Configs(profiles) if !profiles.is_empty() => {
                self.add_imported(profiles, Vec::new());
                true
            }
            import::Classified::Configs(_) | import::Classified::Nothing => {
                self.status = "Clipboard doesn't contain a config or subscription link".into();
                false
            }
        }
    }
    fn start_qr_scan(&mut self) {
        if self.qr_pending { return; }
        match self.platform.start_qr_scan() {
            Ok(()) => { self.qr_pending = true; }
            Err(error) => self.status = format!("QR scan failed: {error:#}"),
        }
    }
    fn poll_qr_scan(&mut self, ctx: &egui::Context) {
        if !self.qr_pending { return; }
        match self.platform.take_qr_result() {
            Some(result) => {
                self.qr_pending = false;
                match result {
                    Ok(text) => {
                        if self.smart_import(&text) { self.page = Page::Home; }
                    }
                    Err(message) if message == "cancelled" => {}
                    Err(message) => self.status = format!("QR scan failed: {message}"),
                }
            }
            None => ctx.request_repaint_after(Duration::from_millis(100)),
        }
    }
    pub fn add_imported(&mut self, profiles: Vec<Profile>, errors: Vec<String>) {
        let count = profiles.len();
        for profile in profiles {
            let id = self.store.add_profile(profile);
            if self.store.selected_profile().is_none() { self.store.selected = Some(id); }
        }
        self.status = if errors.is_empty() {
            if count == 0 { "No supported configurations found".into() } else { format!("{count} configs imported") }
        } else { format!("{count} configs imported; error: {}", errors.join("; ")) };
        if count > 0 { self.sync_core(); self.save(); }
    }
    pub fn import_files(&mut self, paths: Option<Vec<PathBuf>>, ctx: &egui::Context) {
        if paths.is_none() && self.platform.is_mobile() { self.page = Page::Import; return; }
        self.importing_files = true;
        let sender = self.sender.clone();
        let platform = self.platform.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let paths = paths.or_else(|| platform.pick_import_file().map(|path| vec![path]));
            let mut profiles = Vec::new();
            let mut errors = Vec::new();
            if let Some(paths) = paths {
                for path in paths {
                    match import::import_file(&path) {
                        Ok(found) => profiles.extend(found),
                        Err(error) => errors.push(format!("{}: {error:#}", path.display())),
                    }
                }
            }
            let _ = sender.send(Event::Imported(profiles, errors));
            ctx.request_repaint();
        });
    }
    pub fn select_profile(&mut self, id: String) {
        self.store.selected = Some(id); self.sync_core(); self.save(); self.page = Page::Home;
    }
    pub fn delete_profile(&mut self, id: &str) {
        if self.store.remove_profile(id) {
            if self.store.selected.as_deref() == Some(id) { self.store.selected = None; }
            self.pings.remove(id); self.sync_core(); self.save(); self.status = "Server deleted".into();
        }
    }
    pub fn start_ping(&mut self, ctx: &egui::Context) {
        if self.pinging { return; }
        self.pinging = true; self.pings.clear();
        let profiles = self.store.profiles.clone();
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let skipped = profiles.iter().filter(|p| tcp_ping_skipped(p)).count();
            let results = ping::ping_all(&profiles, Duration::from_secs(3));
            let _ = sender.send(Event::Pings(results, skipped));
            ctx.request_repaint();
        });
    }
    /// While connected, our own traffic is outside the tunnel on Android, so go through the local proxy.
    fn tunnel_proxy(&self) -> Option<String> {
        if !matches!(self.conn_state, ConnState::Connected { .. }) { return None; }
        let (kind, profile, settings) = self.active_config.as_ref()?;
        active_probe_route(self.platform.is_mobile(), *kind, profile, settings).proxy
    }
    pub fn check_update(&mut self, ctx: &egui::Context) {
        if self.update_busy { return; }
        self.update_busy = true; self.update = None; self.update_status = "Checking for updates…".into();
        let (proxy, sender, ctx) = (self.tunnel_proxy(), self.sender.clone(), ctx.clone());
        thread::spawn(move || {
            let result = update::check(proxy.as_deref()).map_err(|e| format!("{e:#}"));
            let _ = sender.send(Event::UpdateChecked(result)); ctx.request_repaint();
        });
    }
    pub fn download_update(&mut self, ctx: &egui::Context) {
        let Some(found) = self.update.clone() else { return; };
        if self.update_busy { return; }
        self.update_busy = true; self.update_status = "Downloading update…".into();
        let (proxy, sender, ctx) = (self.tunnel_proxy(), self.sender.clone(), ctx.clone());
        thread::spawn(move || {
            let dest = update::staging_path(&store::data_dir());
            let result = update::download(&found.url, &dest, proxy.as_deref(), &mut |message| {
                let _ = sender.send(Event::UpdateProgress(message)); ctx.request_repaint();
            }).map(|()| dest).map_err(|e| format!("{e:#}"));
            let _ = sender.send(Event::UpdateDownloaded(result)); ctx.request_repaint();
        });
    }
    pub fn install_core(&mut self, kind: CoreKind, ctx: &egui::Context) {
        if self.platform.is_mobile() { self.status = "Cores are bundled with the Android app".into(); return; }
        if self.installing || self.connecting || self.has_process() { return; }
        if kind.is_tunnel() { self.status = openvpn_install_hint().into(); return; }
        self.installing = true; self.installing_core = Some(kind); self.install_progress = "Starting download…".into();
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let result = download::install(kind, &mut |message| {
                let _ = sender.send(Event::Progress(message)); ctx.request_repaint();
            }).map(|path| format!("Installed {} at {}", kind.name(), path.display())).map_err(|e| format!("{e:#}"));
            let _ = sender.send(Event::Installed(result)); ctx.request_repaint();
        });
    }
    pub fn update_subscriptions(&mut self, id: Option<String>, ctx: &egui::Context) {
        if self.updating_subscriptions { return; }
        let ids = id.map(|id| vec![id]).unwrap_or_else(|| self.store.subscriptions.iter().map(|s| s.id.clone()).collect());
        if ids.is_empty() { self.status = "No subscriptions to update".into(); return; }
        self.updating_subscriptions = true;
        self.updating_ids = ids.clone();
        let mut snapshot = self.store.clone();
        let proxy = self.tunnel_proxy();
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let mut results = Vec::new();
            for id in ids {
                let result = subscription::update_with_proxy(&mut snapshot, &id, proxy.as_deref())
                    .map(|_| snapshot.clone())
                    .map_err(|e| format!("{e:#}"));
                results.push((id, result));
            }
            let _ = sender.send(Event::Subscriptions(results)); ctx.request_repaint();
        });
    }
    fn merge_subscription(&mut self, id: &str, updated: Store) -> usize {
        let Some(index) = self.store.subscriptions.iter().position(|s| s.id == id) else { return 0; };
        let selected_key = self.store.selected_profile().filter(|p| p.subscription_id.as_deref() == Some(id))
            .map(|p| (p.name.clone(), p.address.clone()));
        let last_key = self.store.last_connected_profile().filter(|p| p.subscription_id.as_deref() == Some(id))
            .map(|p| (p.name.clone(), p.address.clone()));
        let replacements: Vec<_> = updated.profiles.into_iter().filter(|p| p.subscription_id.as_deref() == Some(id)).collect();
        let count = replacements.len();
        if let Some((name, address)) = selected_key {
            self.store.selected = replacements.iter().find(|p| p.name == name && p.address == address).map(|p| p.id.clone());
        }
        if let Some((name, address)) = last_key {
            self.store.last_connected = replacements.iter()
                .find(|p| p.name == name && p.address == address).map(|p| p.id.clone());
        }
        self.store.profiles.retain(|p| p.subscription_id.as_deref() != Some(id));
        self.store.profiles.extend(replacements);
        if let Some(sub) = updated.subscriptions.into_iter().find(|s| s.id == id) { self.store.subscriptions[index] = sub; }
        count
    }
    pub fn add_subscription(&mut self) {
        let name = self.subscription_name.trim();
        let url = self.subscription_url.trim();
        if name.is_empty() || url.is_empty() { return; }
        self.store.add_subscription(name, url);
        self.subscription_name.clear(); self.subscription_url.clear();
        self.status = "Subscription added".into(); self.save(); self.page = Page::Subscriptions;
    }
    pub fn remove_subscription(&mut self, id: &str) {
        self.store.remove_subscription(id);
        self.queued_subscription_ids.retain(|queued| queued != id);
        self.smart_subscription_ids.retain(|queued| queued != id);
        if self.store.selected_profile().is_none() { self.store.selected = None; }
        if self.server_filter == id { self.server_filter = "all".into(); }
        self.confirm_delete = None; self.sync_core(); self.save(); self.status = "Subscription deleted".into();
    }
    pub fn toggle_connection(&mut self, ctx: &egui::Context) {
        if self.connecting || self.has_process() { self.disconnect(); } else { self.connect(ctx); }
    }
    fn quick_connect(&mut self, ctx: &egui::Context) {
        if self.connecting || self.has_process() {
            return;
        }
        let Some(profile) = self.store.last_connected_profile().cloned()
            .or_else(|| self.store.selected_profile().cloned())
        else {
            self.status = "No previous server to reconnect".into();
            return;
        };
        self.store.selected = Some(profile.id);
        self.sync_core();
        self.save();
        self.page = Page::Home;
        self.connect(ctx);
        if self.connecting || self.has_process() {
            // Return to the previous app once the Android VPN is verified.
            self.quick_hide = true;
        }
    }
    fn connect(&mut self, ctx: &egui::Context) {
        if self.installing { return; }
        if self.cleanup_generation.is_some() || self.starting_generation.is_some()
            || self.background_restarting.load(Ordering::Acquire)
        {
            // A new core must never overlap the previous start/stop operation.
            self.queued_connect = true; self.connecting = true;
            self.conn_state = ConnState::Connecting { since: Instant::now() };
            self.status = "Finishing the previous connection…".into();
            return;
        }
        self.queued_connect = false; self.retry_config = None; self.retry_at = None;
        self.reconnect_attempt = 0;
        self.fallback_pending = None;
        self.fallback_active_label = None;
        self.sync_core();
        let Some(profile) = self.store.selected_profile().cloned() else {
            self.status = "Add and select a configuration first".into(); return;
        };
        let settings = self.store.settings.clone();
        if profile.protocol != Some(Protocol::Custom) && !settings.core.is_tunnel() {
            self.fallback_queue = dns::build_fallback_chain(&settings, &profile);
            self.fallback_base = Some((profile.clone(), settings.clone()));
        } else {
            self.fallback_queue.clear();
            self.fallback_base = None;
        }
        self.start_connection(profile, settings, ctx);
    }
    fn start_connection(&mut self, profile: Profile, mut settings: Settings, ctx: &egui::Context) {
        let mobile = self.platform.is_mobile();
        if !profile.supported_cores().contains(&settings.core) {
            self.status = "No supported core is configured for this profile".into(); return;
        }
        if mobile && settings.core.is_tunnel() { self.status = "OpenVPN is not supported on Android".into(); return; }
        if mobile && settings.mode == ProxyMode::System { settings.mode = ProxyMode::Tun; }
        if !core::is_installed(settings.core) {
            self.status = if mobile {
                format!("Bundled {} core is missing — reinstall the app", settings.core.name())
            } else if settings.core.is_tunnel() { openvpn_install_hint().into() }
            else { format!("Install {} in Settings first", settings.core.name()) };
            return;
        }
        settings.system_proxy = false; settings.tun = false;
        if settings.core.is_tunnel() { settings.mode = ProxyMode::Local; }
        // Another VPN/proxy client commonly holds the default 10808–10810
        // trio. Move the whole session to the next free port instead of failing.
        let configured_port = settings.mixed_port;
        match core::resolve_mixed_port(settings.core, &profile, &settings) {
            Ok(port) => settings.mixed_port = port,
            Err(error) => {
                let message = format!("{error:#}");
                self.logs.push(format!("[error] {message}"));
                self.status = message;
                self.connecting = false;
                self.conn_state = ConnState::Failed;
                self.failed_at = Some(Instant::now());
                return;
            }
        }
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        self.starting_generation = Some(generation);
        let cancel = Arc::new(AtomicBool::new(false));
        self.connection_cancel = Some(cancel.clone());
        self.pending_vpn = None; self.platform_vpn_active = false; self.connecting = true;
        self.conn_state = ConnState::Connecting { since: Instant::now() };
        self.failed_at = None; self.health_failures = 0; self.active_config = None;
        if self.retry_config.is_none() && self.fallback_active_label.is_none() {
            self.logs.clear();
            self.last_core_logs.clear();
        }
        self.location = "Checking…".into();
        self.location_detail.clear(); self.location_country_code.clear(); self.status.clear();
        if settings.mixed_port != configured_port {
            self.logs.push(format!(
                "[warn] Local port {configured_port} is in use by another program; using {} for this connection",
                settings.mixed_port
            ));
            self.status = format!("Port {configured_port} is busy — using {}", settings.mixed_port);
        }
        let sender = self.sender.clone();
        let owner = self.proxy_owner.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let result = (|| -> Result<(Connection, Settings, Profile)> {
                if !mobile && (settings.mode == ProxyMode::Tun || settings.core.is_tunnel()) && !core::is_elevated() {
                    anyhow::bail!(if settings.core.is_tunnel() { "OpenVPN needs Administrator/root" } else { "TUN mode needs Administrator/root" });
                }
                if cancel.load(Ordering::Acquire) { anyhow::bail!("Connection cancelled"); }
                let core_settings = process_settings(&settings, mobile);
                let process = Connection::start(settings.core, &profile, &core_settings)?;
                if cancel.load(Ordering::Acquire) { anyhow::bail!("Connection cancelled"); }
                if !mobile { acquire_proxy(&owner, generation, &cancel, &profile, &settings)?; }
                if cancel.load(Ordering::Acquire) { anyhow::bail!("Connection cancelled"); }
                Ok((process, settings, profile))
            })().map_err(|e| format!("{e:#}"));
            let cancelled = cancel.load(Ordering::Acquire);
            if result.is_err() || cancelled { let _ = release_proxy(&owner, generation); }
            let result = if cancelled {
                // Do not make cleanup completion visible until a core created
                // during cancellation has actually been stopped and reaped.
                if let Ok((mut process, _, _)) = result { process.stop(); }
                Err("Connection cancelled".into())
            } else { result };
            // Always settle the start worker, including cancellation. The UI's
            // cleanup barrier waits for this event before starting another core.
            let _ = sender.send(Event::Started(generation, result)); ctx.request_repaint();
        });
    }
    pub fn disconnect(&mut self) {
        self.fallback_base = None;
        self.fallback_queue.clear();
        self.fallback_pending = None;
        self.fallback_active_label = None;
        self.disconnect_internal();
    }
    fn disconnect_internal(&mut self) {
        self.queued_connect = false; self.quick_hide = false;
        self.retry_config = None; self.retry_at = None;
        self.reconnect_attempt = 0;
        self.reset_supervisor();
        if self.platform.is_mobile() { self.platform.stop_vpn(); }
        self.pending_vpn = None; self.platform_vpn_active = false;
        let old_generation = self.generation;
        self.generation = self.generation.wrapping_add(1);
        self.connecting = false; self.conn_state = ConnState::Disconnected; self.failed_at = None;
        if let Some(cancel) = self.connection_cancel.take() { cancel.store(true, Ordering::Release); }
        if let Some(stop) = self.telemetry_stop.take() { stop.store(true, Ordering::Release); }
        let process = self.take_process();
        if let Some(process) = &process { self.append_logs(process.logs()); }
        if self.cleanup_generation.is_none() {
            self.cleanup_generation = Some(old_generation);
            self.retired_generation = None;
            retire_connection(process, self.proxy_owner.clone(), old_generation, self.sender.clone(), self.context.clone());
        }
        self.active_config = None; self.session_start = None;
        self.upload_speed = 0.0_f64; self.download_speed = 0.0_f64;
        self.location = "Disconnected".into(); self.location_detail.clear(); self.location_country_code.clear();
        self.location_info = None;
        self.sync_privacy_bridge();
        self.status.clear();
    }
    fn try_next_fallback(&mut self, reason: &str) -> bool {
        if self.fallback_queue.is_empty() {
            return false;
        }
        let Some((profile, base_settings)) = self.fallback_base.clone() else {
            return false;
        };
        let candidate = self.fallback_queue.remove(0);
        let next_settings = candidate.apply(&base_settings);
        let label = candidate.label;
        self.logs.push(format!(
            "[warn] {reason} — auto-testing fallback: {label} (remote={}, direct={}, fragment={}, fakedns={})",
            next_settings.remote_dns,
            next_settings.direct_dns,
            next_settings.anti_dpi.tls_fragment,
            next_settings.anti_dpi.fake_dns,
        ));
        diagnostics::append_log("INFO", "fallback", &format!("{reason} -> trying {label}"));
        self.disconnect_internal();
        self.fallback_active_label = Some(label);
        self.fallback_pending = Some((profile, next_settings, label));
        self.connecting = true;
        self.conn_state = ConnState::Connecting { since: Instant::now() };
        self.location = format!("Trying {label}…");
        self.status = format!("Retrying with {label}…");
        true
    }
    fn fail_connection(&mut self, error: String) {
        self.last_error = error.clone();
        diagnostics::append_log("ERROR", "connect", &error);
        self.logs.push(format!("[error] {error}")); self.disconnect();
        self.conn_state = ConnState::Failed; self.failed_at = Some(Instant::now());
        let hint = connection_hint(&self.logs);
        if let Some(hint) = hint {
            diagnostics::append_log("INFO", "hint", hint);
            self.logs.push(format!("[error] Likely cause: {hint}"));
            self.status = format!("Connection failed: {hint} — see Logs");
        } else {
            self.status = format!("Connection failed: {error} — see Logs");
        }
    }
    fn schedule_reconnect(&mut self, config: (CoreKind, Profile, Settings), reason: &str) {
        let attempt = self.reconnect_attempt.saturating_add(1);
        if reconnect_attempt_exhausted(attempt) {
            // Endless reconnect cycles look like a working app that keeps
            // dropping; surface the failure and let the user retry manually.
            self.fail_connection(format!(
                "{reason} — gave up after {MAX_RECONNECT_ATTEMPTS} automatic reconnect attempts"
            ));
            return;
        }
        self.logs.push(format!("[warn] {reason}; reconnecting (attempt {attempt})"));
        self.disconnect();
        self.reconnect_attempt = attempt;
        self.retry_at = Some(Instant::now() + reconnect_delay(attempt));
        self.retry_config = Some(config);
        self.connecting = true; self.failed_at = None;
        self.conn_state = ConnState::Connecting { since: Instant::now() };
        self.location = "Reconnecting…".into();
        self.status = format!("Connection interrupted — reconnecting (attempt {attempt})");
    }
    fn recover_connection(&mut self, reason: &str) {
        let config = self.active_config.clone().or_else(|| self.retry_config.clone());
        if let Some(config) = config {
            self.schedule_reconnect(config, reason);
        } else {
            self.fail_connection(reason.to_owned());
        }
    }
    fn poll_connection_lifecycle(&mut self, ctx: &egui::Context) {
        let cleanup_done = self.cleanup_generation.is_some()
            && self.retired_generation == self.cleanup_generation
            && self.starting_generation.is_none()
            && !self.background_restarting.load(Ordering::Acquire);
        if cleanup_done {
            self.cleanup_generation = None; self.retired_generation = None;
        }
        if self.cleanup_generation.is_some() || self.starting_generation.is_some()
            || self.background_restarting.load(Ordering::Acquire)
        {
            return;
        }
        if let Some((profile, settings, label)) = self.fallback_pending.take() {
            self.fallback_active_label = Some(label);
            self.start_connection(profile, settings, ctx);
            if self.starting_generation.is_none() {
                self.connecting = false;
                self.conn_state = ConnState::Failed;
                self.failed_at = Some(Instant::now());
            }
        } else if let Some(config) = self.retry_config.clone() {
            if self.retry_at.is_some_and(|at| Instant::now() < at) {
                ctx.request_repaint_after(Duration::from_millis(100));
            } else if self.retry_at.take().is_some() {
                self.start_connection(config.1, config.2, ctx);
                if self.starting_generation.is_none() {
                    // A permanent validation error (missing core, unsupported
                    // profile) must not leave the UI stuck in "Connecting".
                    self.retry_config = None;
                    self.connecting = false;
                    self.conn_state = ConnState::Failed;
                    self.failed_at = Some(Instant::now());
                }
            }
        } else if self.queued_connect {
            self.queued_connect = false;
            self.connect(ctx);
        }
    }
    fn complete_verification(&mut self, rtt_ms: u128, ctx: &egui::Context) {
        if !self.running_process() { self.recover_connection("Core stopped — see Logs"); return; }
        self.pending_vpn = None; self.connecting = false; self.conn_state = ConnState::Connected { rtt_ms };
        self.retry_config = None; self.retry_at = None; self.queued_connect = false;
        self.session_start = Some(Instant::now());
        self.logs.push(format!("[info] Connection verified: {rtt_ms} ms"));
        if let Some(label) = self.fallback_active_label.take() {
            self.logs.push(format!("[info] Connected automatically via fallback: {label}"));
            self.status = format!("Connected via {label}");
        }
        self.fallback_queue.clear();
        self.fallback_base = None;
        self.fallback_pending = None;
        self.sync_privacy_bridge();
        if let Some((kind, profile, settings)) = self.active_config.clone() {
            if self.store.last_connected.as_deref() != Some(&profile.id) {
                self.store.last_connected = Some(profile.id.clone());
                self.save();
            }
            self.start_telemetry(kind, profile.clone(), settings.clone(), ctx);
            self.start_mobile_supervisor(kind, profile, settings, ctx);
        }
        if std::mem::take(&mut self.quick_hide) {
            self.platform.move_to_background();
        }
    }
    fn begin_platform_vpn(&mut self, rtt_ms: u128) {
        let Some((kind, profile, settings)) = &self.active_config else { return; };
        let (allowed, disallowed) = android_app_lists(settings);
        let port = settings.mixed_port;
        let stats_port = settings.mixed_port.saturating_add(2);
        let server = if profile.name.trim().is_empty() { "VPN".into() } else { profile.name.clone() };
        let detail = format!("{} · {}", protocol_name(profile.protocol), address(profile));
        self.pending_vpn = Some((Instant::now(), rtt_ms)); self.platform_vpn_active = true;
        self.logs.push("[info] Requesting Android VPN permission and starting VPN".into());
        if let Err(error) = self.platform.start_vpn(
            port, &allowed, &disallowed, &server, &detail, kind.name(), stats_port,
        ) {
            self.fail_connection(format!("Could not start Android VPN: {error:#}"));
        }
    }
    fn poll_platform_vpn(&mut self, ctx: &egui::Context) {
        if !self.platform.is_mobile() || !self.platform_vpn_active { return; }
        let status = self.platform.vpn_status();
        if let Some((since, rtt_ms)) = self.pending_vpn {
            match status {
                VpnStatus::Running => self.complete_verification(rtt_ms, ctx),
                VpnStatus::Stopped => {
                    self.disconnect();
                    self.status = "VPN stopped".into();
                }
                VpnStatus::PermissionDenied => self.fail_connection("VPN permission denied".into()),
                VpnStatus::Failed(message) if self.retry_config.is_some() => {
                    self.recover_connection(&format!("Android VPN: {message}"));
                }
                VpnStatus::Failed(message) => self.fail_connection(format!("Android VPN: {message}")),
                VpnStatus::AwaitingPermission => {
                    // Give the user generous time in the system dialog, but do
                    // not hang forever if its result is lost (activity rebuild).
                    if since.elapsed() >= Duration::from_secs(180) {
                        self.fail_connection("VPN permission dialog was not completed".into());
                    } else {
                        ctx.request_repaint_after(Duration::from_millis(250));
                    }
                }
                VpnStatus::Idle | VpnStatus::Starting => {
                    if since.elapsed() >= Duration::from_secs(15) {
                        self.fail_connection("Android VPN did not start within 15 seconds".into());
                    } else { ctx.request_repaint_after(Duration::from_millis(50)); }
                }
            }
        } else {
            match status {
                VpnStatus::Stopped => {
                    self.disconnect();
                    self.status = "VPN stopped".into();
                }
                VpnStatus::PermissionDenied => self.fail_connection("VPN permission denied".into()),
                VpnStatus::Failed(message) => self.recover_connection(&format!("Android VPN: {message}")),
                VpnStatus::Idle => self.recover_connection("Android VPN stopped — see Logs"),
                VpnStatus::Starting | VpnStatus::AwaitingPermission | VpnStatus::Running => {}
            }
        }
    }
    fn refresh_location(&mut self, ctx: &egui::Context) {
        let Some((kind, profile, settings)) = &self.active_config else { return; };
        let route = active_probe_route(self.platform.is_mobile(), *kind, profile, settings);
        let proxy = if route.tunnel { None } else { route.proxy };
        self.location_request = self.location_request.wrapping_add(1);
        let request = self.location_request;
        let generation = self.generation;
        let cancel = self.connection_cancel.clone();
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        self.location = "Checking…".into(); self.location_detail.clear(); self.location_country_code.clear();
        thread::spawn(move || {
            let result = traffic::public_ip(proxy.as_deref()).map_err(|e| format!("{e:#}"));
            if cancel.as_ref().is_some_and(|cancel| cancel.load(Ordering::Acquire)) { return; }
            let _ = sender.send(Event::Location(generation, request, result)); ctx.request_repaint();
        });
    }
    fn start_telemetry(&mut self, kind: CoreKind, profile: Profile, settings: Settings, ctx: &egui::Context) {
        self.refresh_location(ctx);
        let generation = self.generation;
        let stop = Arc::new(AtomicBool::new(false));
        self.telemetry_stop = Some(stop.clone());
        if kind.is_tunnel() || profile.protocol == Some(Protocol::Custom) { return; }
        let sender = self.sender.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let mut previous: Option<(Instant, u64, u64)> = None;
            let mut next = Instant::now();
            while !stop.load(Ordering::Acquire) {
                if Instant::now() < next { thread::sleep(Duration::from_millis(50)); continue; }
                let now = Instant::now();
                next = now + Duration::from_secs(1);
                let (upload, download) = match traffic::totals(kind, &settings) {
                    Ok((up, down)) => {
                        let speeds = previous.map(|(time, old_up, old_down)| {
                            let seconds = now.duration_since(time).as_secs_f64().max(0.001_f64);
                            (up.saturating_sub(old_up) as f64 / seconds, down.saturating_sub(old_down) as f64 / seconds)
                        }).unwrap_or((0.0_f64, 0.0_f64));
                        previous = Some((now, up, down)); speeds
                    }
                    Err(_) => { previous = None; (0.0_f64, 0.0_f64) }
                };
                if stop.load(Ordering::Acquire) { break; }
                if sender.send(Event::Speed(generation, upload, download)).is_err() { break; }
                ctx.request_repaint();
            }
        });
    }
    fn receive_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.receiver.try_recv() {
            match event {
                Event::Progress(message) => self.install_progress = message,
                Event::Installed(result) => {
                    self.installing = false; self.installing_core = None; self.install_progress.clear();
                    self.status = result.unwrap_or_else(|e| format!("Install failed: {e}"));
                }
                Event::UpdateProgress(message) => self.update_status = message,
                Event::UpdateChecked(result) => {
                    self.update_busy = false;
                    self.update_status = match result {
                        Ok(Some(found)) => { let text = format!("Version {} is available", found.version); self.update = Some(found); text }
                        Ok(None) => "You are on the latest version".into(),
                        Err(error) => format!("Update check failed: {error}"),
                    };
                }
                Event::UpdateDownloaded(result) => {
                    self.update_busy = false;
                    let installed = result.and_then(|path| self.platform.install_update(&path).map_err(|e| format!("{e:#}")));
                    if installed.is_ok() && !self.platform.is_mobile() {
                        self.really_quit = true;
                    }
                    self.update_status = match installed {
                        Ok(()) => "Installing update… confirm in the system dialog".into(),
                        Err(error) => {
                            diagnostics::append_log("ERROR", "update", &error);
                            format!("Update failed: {error}")
                        }
                    };
                }
                Event::Imported(profiles, errors) => { self.importing_files = false; self.add_imported(profiles, errors); }
                Event::Pings(results, skipped) => {
                    self.pinging = false; self.pings = results.into_iter().collect(); self.status = ping_complete_message(skipped);
                }
                Event::Country(request, result) if request == self.country_request => {
                    self.detecting_country = false;
                    match result {
                        Ok(country) => {
                            let bypass = &mut self.store.settings.bypass;
                            let changed_country = bypass.country != country;
                            bypass.country = country;
                            if changed_country || bypass.sources.is_empty() {
                                let custom: Vec<_> = bypass.sources.iter().filter(|source| !source.builtin).cloned().collect();
                                bypass.sources = rules::recommended_sources(&bypass.country); bypass.sources.extend(custom);
                            }
                            self.status = format!("Detected bypass country: {}", bypass.country.to_ascii_uppercase());
                            self.save(); self.update_bypass_sources(None, ctx);
                        }
                        Err(error) => {
                            self.status = format!("Country detection failed: {error}"); self.logs.push(format!("[error] {}", self.status));
                        }
                    }
                }
                Event::Country(..) => {}
                Event::SourceProgress(message) => { self.logs.push(format!("[info] {message}")); self.status = message; }
                Event::SourceUpdated(original, result) => {
                    self.updating_sources.retain(|id| id != &original.id);
                    let current = self.store.settings.bypass.sources.iter_mut().find(|source| {
                        source.id == original.id && source.url == original.url && source.format == original.format
                    });
                    if let Some(current) = current {
                        match result {
                            Ok(updated) => {
                                current.entries = updated.entries; current.updated_at = updated.updated_at;
                                self.status = format!("Updated {}: {} entries", current.name, current.entries);
                                self.logs.push(format!("[info] {}", self.status)); self.save();
                            }
                            Err(error) => {
                                self.status = format!("Source update failed ({}): {error}", current.name);
                                self.logs.push(format!("[error] {}", self.status));
                            }
                        }
                    }
                }
                Event::Subscriptions(results) => {
                    self.updating_subscriptions = false; self.updating_ids.clear();
                    let mut count = 0;
                    let mut smart = false;
                    let mut errors = Vec::new();
                    for (id, result) in results {
                        smart |= self.smart_subscription_ids.contains(&id);
                        self.smart_subscription_ids.retain(|pending| pending != &id);
                        match result {
                            Ok(updated) => count += self.merge_subscription(&id, updated),
                            Err(e) => errors.push(format!("{id}: {e}")),
                        }
                    }
                    self.status = if smart { format!("Subscription added · {count} servers") } else { format!("Updated {count} servers") };
                    if errors.is_empty() && count > 0 {
                        self.store.parser_version = CURRENT_PARSER_VERSION;
                    }
                    if !errors.is_empty() {
                        diagnostics::append_log("ERROR", "subscription", &errors.join("; "));
                        self.status.push_str(&format!("; error: {}", errors.join("; ")));
                    }
                    self.sync_core(); self.save();
                    self.queued_subscription_ids.retain(|id| self.store.subscriptions.iter().any(|sub| &sub.id == id));
                    if !self.queued_subscription_ids.is_empty() {
                        let next = self.queued_subscription_ids.remove(0);
                        self.update_subscriptions(Some(next), ctx);
                    }
                }
                Event::Started(generation, result) => {
                    if self.starting_generation == Some(generation) {
                        self.starting_generation = None;
                    }
                    if generation != self.generation {
                        // Defensive only: cancelled workers stop their own core
                        // before sending this event. Never let a stale core live.
                        if let Ok((mut process, _, _)) = result { process.stop(); }
                        continue;
                    }
                    match result {
                        Ok((mut process, settings, profile)) => {
                            if !process.is_running() {
                                self.append_logs(process.logs());
                                drop(process);
                                if self.retry_config.is_some() {
                                    self.recover_connection("Core stopped during startup");
                                } else {
                                    self.fail_connection("Core stopped — see Logs".into());
                                }
                                continue;
                            }
                            let kind = process.kind();
                            let managed_mobile = self.platform.is_mobile() && settings.mode == ProxyMode::Tun;
                            let route = active_probe_route(self.platform.is_mobile(), kind, &profile, &settings);
                            self.active_config = Some((kind, profile, settings));
                            *self.process.lock().unwrap_or_else(|e| e.into_inner()) = Some(process);
                            self.conn_state = ConnState::Verifying { attempt: 1 };
                            if let Some(cancel) = &self.connection_cancel {
                                probe_worker(generation, route, cancel.clone(), self.sender.clone(), ctx.clone(), managed_mobile);
                            }
                        }
                        Err(error) => self.fail_connection(error),
                    }
                }
                Event::Verifying(generation, attempt) if generation == self.generation => self.conn_state = ConnState::Verifying { attempt },
                Event::Verified(generation, result) if generation == self.generation => {
                    match result {
                        Ok(rtt_ms) => {
                            if !self.running_process() {
                                self.recover_connection("Core stopped — see Logs"); continue;
                            }
                            let needs_vpn = self.platform.is_mobile()
                                && self.active_config.as_ref().is_some_and(|(_, _, settings)| settings.mode == ProxyMode::Tun);
                            if needs_vpn { self.begin_platform_vpn(rtt_ms); } else { self.complete_verification(rtt_ms, ctx); }
                        }
                        Err(error) if self.retry_config.is_some() => {
                            self.recover_connection(&format!("Server verification failed: {error}"));
                        }
                        Err(error) => {
                            if !self.try_next_fallback(&error) {
                                let final_msg = if self.fallback_active_label.is_some() {
                                    format!("{error} (tested all fallback DNS & anti-DPI options)")
                                } else {
                                    error
                                };
                                self.fail_connection(final_msg);
                            }
                        }
                    }
                }
                Event::Health(generation, result) if generation == self.generation => {
                    if self.pending_vpn.is_some() || self.conn_state.busy() { continue; }
                    // Active proxy traffic proves the tunnel is alive even if a probe timed out under load.
                    let active_traffic = self.upload_speed > 512.0 || self.download_speed > 512.0;
                    if result.is_err() && active_traffic && self.conn_state.verified() {
                        self.health_failures = 0;
                        continue;
                    }
                    let was_lost = matches!(self.conn_state, ConnState::Lost { .. });
                    if let Err(error) = &result { self.logs.push(format!("[warn] Health check failed: {error}")); }
                    self.conn_state = health_transition(&self.conn_state, &mut self.health_failures, &result, Instant::now());
                    if !was_lost && matches!(self.conn_state, ConnState::Lost { .. }) {
                        diagnostics::append_log("WARN", "health", "Connection lost — retrying");
                        self.location_request = self.location_request.wrapping_add(1); self.location = "Connection lost".into();
                        self.location_detail.clear(); self.location_country_code.clear(); self.location_info = None;
                        self.sync_privacy_bridge();
                        self.upload_speed = 0.0_f64; self.download_speed = 0.0_f64;
                        self.status = "CONNECTION LOST — retrying; see Logs".into();
                    } else if was_lost && self.conn_state.verified() {
                        self.status = "Connection recovered".into(); self.refresh_location(ctx);
                    }
                    if result.is_ok()
                        && self.session_start.is_some_and(|since| since.elapsed() >= Duration::from_secs(60))
                    {
                        self.reconnect_attempt = 0;
                    }
                    if self.health_failures >= RECONNECT_AFTER_FAILURES && matches!(self.conn_state, ConnState::Lost { .. }) {
                        self.recover_connection("Server did not respond to repeated health checks");
                        continue;
                    }
                }
                Event::Speed(generation, upload, download) if generation == self.generation => {
                    if !matches!(self.conn_state, ConnState::Lost { .. }) { self.upload_speed = upload; self.download_speed = download; }
                }
                Event::Location(generation, request, result) if generation == self.generation && request == self.location_request => {
                    match result {
                        Ok(info) => {
                            self.location = format!("{} · {}", info.country_code.to_uppercase(), info.ip);
                            self.location_country_code = info.country_code.to_ascii_lowercase();
                            let mut detail = if info.city.is_empty() {
                                info.country.clone()
                            } else {
                                format!("{}, {}", info.city, info.country)
                            };
                            if self.store.settings.privacy.spoof_timezone && !info.timezone.is_empty() {
                                detail.push_str(&format!(" · TZ {}", info.timezone));
                            }
                            if self.store.settings.privacy.spoof_gps {
                                if let (Some(lat), Some(lon)) = (info.latitude, info.longitude) {
                                    detail.push_str(&format!(" · GPS {lat:.4}, {lon:.4}"));
                                }
                            }
                            self.location_detail = detail;
                            self.location_info = Some(info);
                            self.sync_privacy_bridge();
                        }
                        Err(e) => {
                            self.location = "Unavailable".into();
                            self.location_detail = e;
                            self.location_country_code.clear();
                            self.location_info = None;
                            self.sync_privacy_bridge();
                        }
                    }
                }
                Event::CleanupError(error) => self.status = error,
                Event::SystemTimezoneLog(message) => self.logs.push(message),
                Event::BackgroundRestarted(generation) if generation == self.generation => {
                    let rtt_ms = match self.conn_state {
                        ConnState::Connected { rtt_ms } => rtt_ms,
                        _ => 0,
                    };
                    self.health_failures = 0;
                    self.retry_config = None; self.retry_at = None;
                    if !self.conn_state.busy() {
                        self.conn_state = ConnState::Connected { rtt_ms };
                        self.session_start = Some(Instant::now());
                        self.status = "Connection recovered in the background".into();
                        self.logs.push("[info] Core restarted by background supervisor".into());
                    }
                }
                Event::BackgroundMessage(generation, message) if generation == self.generation => {
                    self.logs.push(message);
                }
                Event::Retired(generation) => {
                    if self.cleanup_generation == Some(generation) {
                        self.retired_generation = Some(generation);
                    }
                }
                Event::Verifying(..) | Event::Verified(..) | Event::Health(..) | Event::Speed(..)
                | Event::Location(..) | Event::BackgroundRestarted(..) | Event::BackgroundMessage(..) => {}
            }
            self.capture_toast();
        }
    }
    fn append_logs(&mut self, current: Vec<String>) {
        let overlap = (0..=self.last_core_logs.len().min(current.len())).rev()
            .find(|&n| self.last_core_logs[self.last_core_logs.len() - n..] == current[..n]).unwrap_or(0);
        self.logs.extend_from_slice(&current[overlap..]);
        if self.logs.len() > 1000 { self.logs.drain(..self.logs.len() - 1000); }
        self.last_core_logs = current;
    }
    fn capture_toast(&mut self) {
        if self.status.is_empty() { return; }
        let message = std::mem::take(&mut self.status);
        let lower = message.to_lowercase();
        let needs_admin = lower.contains("needs administrator/root");
        let color = if needs_admin || ["failed", "error", "could not", "no supported", "connection lost", "permission denied"].iter().any(|s| lower.contains(s)) {
            theme::RED
        } else if ["imported", "updated", "installed", "copied", "deleted", "added", "complete", "recovered"].iter().any(|s| lower.contains(s)) {
            theme::GREEN
        } else { theme::BLUE };
        self.toast = Some(Toast {
            message: display_name(&message).text, since: Instant::now(), color,
            restart_as_admin: cfg!(windows) && !self.platform.is_mobile() && needs_admin,
            see_logs: lower.contains("see logs"),
        });
    }
    #[cfg(windows)]
    fn restart_as_admin(&mut self, ctx: &egui::Context) {
        match launch_elevated() {
            Ok(()) => {
                self.really_quit = true;
                self.save();
                self.disconnect();
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(error) => self.status = format!("Could not restart as administrator: {error:#}"),
        }
    }
    fn hide_to_tray(&self, ctx: &egui::Context) -> bool {
        if self.platform.is_mobile() || !self.store.settings.minimize_to_tray || self.really_quit {
            return false;
        }
        let Some(tray) = &self.tray else { return false; };
        if !tray.hide_main_window() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        true
    }
    fn poll_tray(&mut self, ctx: &egui::Context) {
        let mut actions = Vec::new();
        let mut quit_flag = false;
        if let Some(tray) = &self.tray {
            tray.capture_main_window();
            quit_flag = tray.quit_requested();
            while let Some(action) = tray.poll() {
                actions.push(action);
            }
        }
        if quit_flag {
            self.really_quit = true;
        }
        for action in actions {
            match action {
                TrayAction::Show => {
                    if let Some(tray) = &self.tray {
                        tray.show_main_window();
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::ToggleConnect => {
                    self.toggle_connection(ctx);
                }
                TrayAction::Quit => {
                    self.really_quit = true;
                    self.save();
                    self.disconnect();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        if let Some(tray) = &self.tray {
            let server = self
                .store
                .selected_profile()
                .map(|p| p.name.as_str())
                .filter(|n| !n.trim().is_empty())
                .unwrap_or("EasyVpn");
            let (status, tip) = match self.conn_state {
                ConnState::Connected { rtt_ms } => (
                    TrayStatus::Connected,
                    format!("EasyVpn — Connected ({server}, {rtt_ms} ms)"),
                ),
                ConnState::Connecting { .. } | ConnState::Verifying { .. } => (
                    TrayStatus::Connecting,
                    format!("EasyVpn — Connecting ({server})"),
                ),
                ConnState::Lost { .. } => (
                    TrayStatus::Lost,
                    format!("EasyVpn — Connection lost ({server})"),
                ),
                ConnState::Disconnected | ConnState::Failed => (
                    TrayStatus::Disconnected,
                    "EasyVpn — Disconnected".to_owned(),
                ),
            };
            tray.update(status, &tip);
        }
    }
    fn window_controls(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let close_tip = if self.store.settings.minimize_to_tray && self.tray.is_some() {
            "Minimize to tray"
        } else {
            "Close"
        };
        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 30.0_f32), egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 4.0_f32;
            if theme::window_control(ui, true).on_hover_text(close_tip).clicked() {
                if !self.hide_to_tray(ctx) {
                    self.really_quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
            if theme::window_control(ui, false).on_hover_text("Minimize").clicked() { ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)); }
            if theme::expand_control(ui).on_hover_text("Mini mode").clicked() { self.window.toggle(ctx); }
        });
    }
    fn go_back(&mut self) {
        self.page = match self.page { Page::Rules | Page::Sources => Page::Settings, _ => Page::Home };
    }
    /// Hardware Back: step out of a sub-page, or hide the app (VPN keeps running) from Home.
    fn handle_back(&mut self) {
        if !self.platform.take_back_press() { return; }
        if self.page == Page::Home { self.platform.move_to_background(); } else { self.go_back(); }
    }
    fn navigation(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if self.page != Page::Home {
            let right = match self.page {
                Page::Servers => Some(theme::Icon::Lightning), Page::Subscriptions => Some(theme::Icon::Refresh), _ => None,
            };
            let (back, action) = theme::top_bar(ui, self.page.title(), right);
            if back.clicked() { self.go_back(); }
            if let Some(action) = action {
                let busy = match self.page { Page::Servers => self.pinging, Page::Subscriptions => self.updating_subscriptions, _ => false };
                if busy {
                    let t = ui.input(|i| i.time) as f32 * 4.0_f32;
                    ui.painter().circle_filled(action.rect.center(), 15.0_f32, theme::GLASS);
                    theme::arc(ui.painter(), action.rect.center(), 9.0_f32, t, t + 4.5_f32, egui::Stroke::new(2.0_f32, theme::BLUE));
                    ctx.request_repaint();
                }
                if action.on_hover_text(if self.page == Page::Servers { "Ping all" } else { "Update all" }).clicked() && !busy {
                    match self.page { Page::Servers => self.start_ping(ctx), Page::Subscriptions => self.update_subscriptions(None, ctx), _ => {} }
                }
            }
            ui.add_space(16.0_f32); return;
        }
        let (bar, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 44.0_f32), egui::Sense::hover());
        if !self.platform.is_mobile() {
            let drag = ui.interact(bar, ui.id().with("title-drag"), egui::Sense::drag());
            if drag.drag_started_by(egui::PointerButton::Primary) && WindowState::can_drag(ctx) {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
        }
        let left = egui::Rect::from_min_size(bar.min, egui::vec2(44.0_f32, 44.0_f32));
        let right = egui::Rect::from_min_size(egui::pos2(bar.right() - 44.0_f32, bar.top()), egui::vec2(44.0_f32, 44.0_f32));
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(left), |ui| {
            let response = theme::round_button(ui, theme::Icon::Plus);
            theme::dropdown(ui, ui.make_persistent_id("add-menu"), &response, |ui| {
                for (icon, label, action) in [
                    (theme::Icon::Clipboard, "Paste from clipboard", 0),
                    (theme::Icon::File, "Import file…", 1),
                    (theme::Icon::Text, "Import text…", 2),
                    (theme::Icon::Link, "Add subscription…", 3),
                    (theme::Icon::Plus, "Add manually…", 4),
                    (theme::Icon::Camera, "Scan QR code", 5),
                ] {
                    if action == 1 && self.platform.is_mobile() { continue; }
                    if action == 5 && !self.platform.can_scan_qr() { continue; }
                    if theme::menu_row(ui, icon, label, false).clicked() {
                        match action {
                            0 => self.paste(), 1 => self.import_files(None, ctx),
                            2 => self.page = Page::Import, 3 => self.page = Page::AddSubscription,
                            5 => self.start_qr_scan(),
                            _ => { self.editor = Some(pages::profile_editor::EditorState::new(None)); self.page = Page::Editor; }
                        }
                        ui.close_menu();
                    }
                }
            });
        });
        let painter = ui.painter();
        let easy = painter.layout_no_wrap("Easy".into(), theme::bold_font(20.0_f32), theme::TEXT);
        let vpn = painter.layout_no_wrap("Vpn".into(), theme::bold_font(20.0_f32), theme::BLUE);
        let width = 17.0_f32 + easy.size().x + vpn.size().x;
        let start = bar.center().x - width / 2.0_f32;
        let dot = if self.conn_state.verified() { egui::Color32::from_rgb(34, 197, 94) }
            else if matches!(self.conn_state, ConnState::Lost { .. }) { egui::Color32::from_rgb(239, 68, 68) }
            else { theme::MUTED };
        painter.circle_filled(egui::pos2(start + 4.0_f32, bar.center().y), 4.0_f32, dot);
        let x = start + 17.0_f32;
        let vpn_x = x + easy.size().x;
        painter.galley(egui::pos2(x, bar.center().y - easy.size().y / 2.0_f32), easy, theme::TEXT);
        painter.galley(egui::pos2(vpn_x, bar.center().y - vpn.size().y / 2.0_f32), vpn, theme::BLUE);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(right), |ui| {
            let response = theme::round_button(ui, theme::Icon::Menu);
            theme::dropdown(ui, ui.make_persistent_id("nav-menu"), &response, |ui| {
                for (page, icon) in [
                    (Page::Servers, theme::Icon::Server), (Page::Subscriptions, theme::Icon::Link),
                    (Page::Settings, theme::Icon::Gear), (Page::Logs, theme::Icon::Terminal), (Page::About, theme::Icon::Info),
                ] {
                    if theme::menu_row(ui, icon, page.title(), false).clicked() { self.page = page; ui.close_menu(); }
                }
            });
        });
        ui.add_space(16.0_f32);
    }
}
impl eframe::App for App {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] { [0.0_f32; 4] }
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        if self.platform.is_mobile() { platform::drain_edit_events(ctx, raw_input); }
    }
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mobile = self.platform.is_mobile();
        platform::install_clipboard(ctx, self.platform.clone());
        if !mobile {
            self.window.begin_frame(ctx);
            self.poll_tray(ctx);
            if ctx.input(|i| i.viewport().close_requested()) {
                if !self.really_quit && self.hide_to_tray(ctx) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                } else {
                    self.really_quit = true;
                }
            }
        }
        self.receive_events(ctx);
        if self.platform.take_quick_connect() { self.quick_connect(ctx); }
        self.poll_connection_lifecycle(ctx); self.handle_back(); self.poll_qr_scan(ctx); self.poll_platform_vpn(ctx); self.ensure_bypass_country(ctx);
        let paths: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !paths.is_empty() { self.import_files(Some(paths), ctx); }
        let mut exited = false;
        if self.has_process() {
            let logs = self.process_logs();
            exited = !self.running_process();
            self.append_logs(logs);
        }
        if exited {
            if self.retry_config.is_some() || matches!(self.conn_state, ConnState::Connected { .. } | ConnState::Lost { .. }) {
                self.recover_connection("Core stopped — see Logs");
            } else if self.conn_state.busy() {
                self.fail_connection("Core stopped — see Logs".into());
            } else {
                self.disconnect(); self.status = "Core stopped — see Logs".into();
            }
        }
        if self.logs.len() > 1000 { self.logs.drain(..self.logs.len() - 1000); }
        if self.confirm_delete.as_ref().is_some_and(|(_, time)| time.elapsed() > Duration::from_secs(3)) { self.confirm_delete = None; }
        let size = ctx.screen_rect().size();
        let mini = !mobile && self.window.is_mini(size);
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        if mini && (escape || self.page != Page::Home) { self.window.restore(ctx); }
        let (safe_top, safe_bottom) = if mobile {
            let (top, bottom) = self.platform.safe_area();
            let sanitize = |value: f32| if value.is_finite() { value.clamp(0.0_f32, size.y.max(0.0_f32) / 2.0_f32) } else { 0.0_f32 };
            (sanitize(top), sanitize(bottom))
        } else { (0.0_f32, 0.0_f32) };
        theme::set_mobile(ctx, mobile, safe_top, safe_bottom);
        self.capture_toast();
        let layout = pages::home::layout_for(size);
        egui::CentralPanel::default().frame(egui::Frame::none()).show(ctx, |ui| {
            let window = ui.max_rect();
            theme::background(ui.painter(), window);
            if !mobile {
                let drag = ui.interact(window, ui.id().with("background-drag"), egui::Sense::drag());
                if drag.drag_started_by(egui::PointerButton::Primary) && WindowState::can_drag(ctx) { ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag); }
            }
            if mini && self.page == Page::Home { pages::home::mini(self, ui, ctx); return; }
            let column = egui::Rect::from_min_size(
                egui::pos2(window.center().x - layout.column_width / 2.0_f32, window.top() + 6.0_f32 + safe_top),
                egui::vec2(layout.column_width, (window.height() - 26.0_f32 - safe_top - safe_bottom).max(0.0_f32)));
            ui.allocate_new_ui(egui::UiBuilder::new().max_rect(column), |ui| {
                if !mobile { self.window_controls(ui, ctx); }
                self.navigation(ui, ctx);
                if self.page == Page::Home { pages::home::show(self, ui, ctx); }
                else {
                    egui::ScrollArea::vertical().id_salt("page-body").auto_shrink([false, false]).show(ui, |ui| {
                        match self.page {
                            Page::Home => {}, Page::Servers => pages::servers::show(self, ui, ctx),
                            Page::Subscriptions => pages::subscriptions::show(self, ui, ctx),
                            Page::Settings => pages::settings::show(self, ui, ctx),
                            Page::Logs => pages::logs::show(self, ui), Page::About => pages::about::show(self, ui),
                            Page::Import => pages::import::show(self, ui),
                            Page::AddSubscription => pages::subscriptions::add_form(self, ui),
                            Page::Editor => pages::profile_editor::show(self, ui, ctx),
                            Page::Rules => pages::rules::show(self, ui, ctx), Page::Sources => pages::sources::show(self, ui, ctx),
                        }
                    });
                }
            });
        });
        self.capture_toast();
        if let Some(toast) = &self.toast {
            // The admin-elevation action stays visible until clicked (or another
            // status replaces it), so a missed 3-second toast is not a dead end.
            let sticky_admin = toast.restart_as_admin;
            if sticky_admin || toast.since.elapsed() < Duration::from_secs(3) {
                let restart = toast.restart_as_admin;
                let see_logs = toast.see_logs;
                let action = if restart { Some("Restart as admin") } else if see_logs { Some("See Logs") } else { None };
                let clicked = theme::toast(ctx, &toast.message, toast.color, action);
                if clicked {
                    if see_logs && !restart { if mini { self.window.restore(ctx); } self.page = Page::Logs; }
                    #[cfg(windows)]
                    if restart { self.restart_as_admin(ctx); }
                }
                if !sticky_admin { ctx.request_repaint_after(Duration::from_millis(100)); }
            } else { self.toast = None; }
        }
        if mobile {
            let copied = ctx.output(|output| output.copied_text.clone());
            if !copied.is_empty() { self.platform.clipboard_set(&copied); }
        }
        if self.has_process() || self.connecting || self.installing || self.confirm_delete.is_some()
            || self.detecting_country || !self.updating_sources.is_empty() || self.qr_pending
        {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }
}
impl Drop for App {
    fn drop(&mut self) {
        self.reset_supervisor();
        if self.platform.is_mobile() { self.platform.stop_vpn(); } else { self.window.save(); }
        if let Some(cancel) = self.connection_cancel.take() { cancel.store(true, Ordering::Release); }
        if let Some(stop) = self.telemetry_stop.take() { stop.store(true, Ordering::Release); }
        let mut owner = self.proxy_owner.lock().unwrap_or_else(|e| e.into_inner());
        if owner.is_some() { let _ = sysproxy::disable(); *owner = None; }
        drop(owner);
        if !self.platform.is_mobile() { let _ = systz::restore(); }
        if let Some(mut process) = self.take_process() { process.stop(); }
        while let Ok(event) = self.receiver.try_recv() {
            if let Event::Started(_, Ok((mut process, _, _))) = event { process.stop(); }
        }
    }
}
fn uses_system_proxy(profile: &Profile, settings: &Settings) -> bool {
    settings.mode == ProxyMode::System && !settings.core.is_tunnel() && profile.protocol != Some(Protocol::Custom)
}
#[cfg(windows)]
fn launch_elevated() -> Result<()> {
    use std::{ffi::c_void, os::windows::ffi::OsStrExt};
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(window: *mut c_void, operation: *const u16, file: *const u16,
            parameters: *const u16, directory: *const u16, show: i32) -> *mut c_void;
    }
    let executable = std::env::current_exe().context("Finding current executable")?;
    let file: Vec<u16> = executable.as_os_str().encode_wide().chain(Some(0)).collect();
    let operation: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
    // Keep the original user's profiles/cores even when UAC elevates with a
    // different administrator account and %APPDATA% changes.
    let data_dir = easyvpn_core::store::data_dir();
    let params_text = format!("--takeover --data-dir \"{}\"", data_dir.display());
    let params: Vec<u16> = std::ffi::OsStr::new(&params_text).encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        ShellExecuteW(std::ptr::null_mut(), operation.as_ptr(), file.as_ptr(), params.as_ptr(), std::ptr::null(), 1)
    } as isize;
    anyhow::ensure!(result > 32, "Windows elevation was cancelled or failed (code {result})");
    Ok(())
}
fn tcp_ping_skipped(profile: &Profile) -> bool {
    match profile.protocol {
        Some(Protocol::Hysteria | Protocol::Hysteria2 | Protocol::Tuic | Protocol::Wireguard | Protocol::Custom) => true,
        Some(Protocol::OpenVpn) => {
            let mut global_proto = None;
            let mut remote_proto = None;
            let mut found_remote = false;
            for line in profile.raw_config.lines() {
                let mut words = line.split_whitespace();
                match words.next() {
                    Some("proto") => global_proto = words.next(),
                    Some("remote") if !found_remote => { found_remote = true; remote_proto = words.nth(2); }
                    _ => {}
                }
            }
            !matches!(remote_proto.or(global_proto), Some("tcp" | "tcp-client"))
        }
        _ => false,
    }
}
fn ping_complete_message(skipped: usize) -> String {
    if skipped == 0 { "Ping complete".into() } else {
        let noun = if skipped == 1 { "profile" } else { "profiles" };
        format!("Ping complete; {skipped} {noun} skipped (UDP-only or raw config)")
    }
}
pub fn openvpn_install_hint() -> &'static str {
    if cfg!(target_os = "windows") { "Install OpenVPN: winget install OpenVPNTechnologies.OpenVPN" }
    else if cfg!(target_os = "macos") { "Install OpenVPN: brew install openvpn" }
    else { "Install OpenVPN: sudo apt install openvpn (Debian/Ubuntu), or sudo dnf install openvpn (Fedora)" }
}
pub fn mode_name(mode: ProxyMode) -> &'static str {
    match mode { ProxyMode::Local => "Local proxy", ProxyMode::System => "System proxy", ProxyMode::Tun => "TUN" }
}
pub fn routing_name(mode: RoutingMode) -> &'static str {
    match mode { RoutingMode::Global => "Global", RoutingMode::BypassLan => "Bypass LAN", RoutingMode::BypassIran => "Bypass country" }
}
pub fn protocol_name(protocol: Option<Protocol>) -> &'static str {
    match protocol {
        Some(Protocol::Vmess) => "VMess", Some(Protocol::Vless) => "VLESS", Some(Protocol::Trojan) => "Trojan",
        Some(Protocol::Shadowsocks) => "Shadowsocks", Some(Protocol::Socks) => "SOCKS", Some(Protocol::Http) => "HTTP",
        Some(Protocol::Hysteria2) => "Hysteria2", Some(Protocol::Tuic) => "TUIC", Some(Protocol::Wireguard) => "WireGuard",
        Some(Protocol::Ssh) => "SSH", Some(Protocol::AnyTls) => "AnyTLS", Some(Protocol::Hysteria) => "Hysteria",
        Some(Protocol::OpenVpn) => "OpenVPN", Some(Protocol::Custom) => "Custom", None => "Unknown",
    }
}
pub fn address(profile: &Profile) -> String {
    if profile.address.is_empty() { return "Raw configuration".into(); }
    if profile.address.contains(':') { format!("[{}]:{}", profile.address, profile.port) }
    else { format!("{}:{}", profile.address, profile.port) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn health_requires_three_consecutive_failures_and_recovers() {
        let now = Instant::now();
        let mut failures = 0;
        let connected = ConnState::Connected { rtt_ms: 42 };
        let first = health_transition(&connected, &mut failures, &Err("timeout".into()), now);
        assert!(first.verified()); assert_eq!(failures, 1);
        let recovered = health_transition(&first, &mut failures, &Ok(25), now);
        assert!(matches!(recovered, ConnState::Connected { rtt_ms: 25 })); assert_eq!(failures, 0);
        let first = health_transition(&recovered, &mut failures, &Err("timeout".into()), now);
        let second = health_transition(&first, &mut failures, &Err("timeout".into()), now);
        assert!(second.verified(), "one dropped probe must not show the app as lost");
        assert_eq!(failures, 2);
        let lost = health_transition(&second, &mut failures, &Err("timeout".into()), now);
        assert!(matches!(lost, ConnState::Lost { since } if since == now));
        let later = now + Duration::from_secs(5);
        let still = health_transition(&lost, &mut failures, &Err("timeout".into()), later);
        assert!(matches!(still, ConnState::Lost { since } if since == now));
        let recovered = health_transition(&still, &mut failures, &Ok(18), later);
        assert!(matches!(recovered, ConnState::Connected { rtt_ms: 18 })); assert_eq!(failures, 0);
    }
    #[test]
    fn failure_counter_saturates() {
        let mut failures = u8::MAX;
        let state = ConnState::Lost { since: Instant::now() };
        let next = health_transition(&state, &mut failures, &Err("timeout".into()), Instant::now());
        assert!(matches!(next, ConnState::Lost { .. })); assert_eq!(failures, u8::MAX);
    }
    #[test]
    fn health_cannot_connect_an_unverified_or_cancelled_session() {
        let now = Instant::now();
        for state in [ConnState::Disconnected, ConnState::Connecting { since: now }, ConnState::Verifying { attempt: 2 }, ConnState::Failed] {
            let mut failures = 0;
            let next = health_transition(&state, &mut failures, &Ok(1), now);
            assert!(!next.verified());
            assert_eq!(std::mem::discriminant(&state), std::mem::discriminant(&next));
        }
    }
    #[test]
    fn tunnel_requires_direct_success_even_when_proxy_works() {
        assert_eq!(tunnel_result(Ok(12), Some(false), false), Ok(12));
        assert_eq!(tunnel_result(Ok(12), Some(true), false), Ok(12));
        assert!(tunnel_result(Err("timeout".into()), Some(true), false).expect_err("direct failed").contains("Server works but TUN is not routing"));
        assert_eq!(tunnel_result(Err("timeout".into()), Some(false), false), Err("timeout".into()));
    }
    #[test]
    fn split_tunnel_does_not_hide_a_dead_proxy_behind_direct_access() {
        assert!(tunnel_result(Ok(12), Some(false), true).expect_err("proxy must be checked").contains("VPN server proxy"));
        assert_eq!(tunnel_result(Ok(12), Some(true), true), Ok(12));
    }
    #[test]
    fn verification_routes_follow_active_mode_and_core() {
        let p = Profile { protocol: Some(Protocol::Vless), ..Default::default() };
        for mode in [ProxyMode::Local, ProxyMode::System, ProxyMode::Tun] {
            let s = Settings { mode, ..Default::default() };
            let route = probe_route(CoreKind::Xray, &p, &s);
            assert_eq!(route.tunnel, mode == ProxyMode::Tun);
            assert_eq!(route.proxy, Some(format!("http://127.0.0.1:{}", s.mixed_port + 1)));
        }
        let s = Settings::default();
        let route = probe_route(CoreKind::OpenVpn, &p, &s);
        assert!(route.tunnel); assert!(route.proxy.is_none());
        let custom = Profile { protocol: Some(Protocol::Custom), ..Default::default() };
        assert_eq!(probe_route(CoreKind::Xray, &custom, &s).proxy, Some(format!("http://127.0.0.1:{}", s.mixed_port)));
        let s = Settings { mode: ProxyMode::Tun, ..s };
        let route = probe_route(CoreKind::Xray, &custom, &s);
        assert!(route.tunnel); assert!(route.proxy.is_none());
        let split = Settings {
            mode: ProxyMode::Tun,
            default_route: DefaultRoute::Direct,
            ..Settings::default()
        };
        assert!(probe_route(CoreKind::Xray, &p, &split).require_proxy);
        let global = Settings { mode: ProxyMode::Tun, ..Settings::default() };
        assert!(!probe_route(CoreKind::Xray, &p, &global).require_proxy);
    }
    #[test]
    fn mobile_probes_use_proxy_even_in_tun_mode() {
        let p = Profile { protocol: Some(Protocol::Vless), ..Default::default() };
        let s = Settings { mode: ProxyMode::Tun, ..Default::default() };
        let route = active_probe_route(true, CoreKind::Xray, &p, &s);
        assert!(!route.tunnel);
        assert_eq!(route.proxy, Some(format!("http://127.0.0.1:{}", s.mixed_port + 1)));
        assert!(active_probe_route(false, CoreKind::Xray, &p, &s).tunnel);
    }
    #[test]
    fn mobile_process_does_not_start_a_helper_or_apply_package_rules() {
        let s = Settings {
            mode: ProxyMode::Tun, default_route: DefaultRoute::Direct,
            rules: vec![
                Rule { kind: RuleKind::Process, value: "org.telegram.messenger".into(), ..Default::default() },
                Rule { kind: RuleKind::DomainSuffix, value: "example.com".into(), ..Default::default() },
            ], ..Default::default()
        };
        let local = process_settings(&s, true);
        assert_eq!(local.mode, ProxyMode::Local); assert_eq!(local.default_route, DefaultRoute::Proxy);
        assert_eq!(local.rules.len(), 1); assert_eq!(local.rules[0].kind, RuleKind::DomainSuffix);
        assert_eq!(process_settings(&s, false), s);
    }
    #[test]
    fn package_filters_ignore_disabled_block_and_nonprocess_rules() {
        let make = |value: &str, action| Rule { kind: RuleKind::Process, value: value.into(), action, ..Default::default() };
        let mut s = Settings {
            rules: vec![
                make("org.direct", RuleAction::Direct), make("org.proxy", RuleAction::Proxy),
                make("org.block", RuleAction::Block), make("org.direct", RuleAction::Direct),
                Rule { enabled: false, ..make("org.disabled", RuleAction::Direct) },
                Rule { kind: RuleKind::Domain, ..make("example.com", RuleAction::Direct) },
            ], ..Default::default()
        };
        let (allowed, disallowed) = android_app_lists(&s);
        assert!(allowed.is_empty()); assert_eq!(disallowed, ["org.direct"]);
        s.default_route = DefaultRoute::Direct;
        let (allowed, disallowed) = android_app_lists(&s);
        assert_eq!(allowed, ["org.proxy"]); assert_eq!(disallowed, ["org.direct"]);
    }
    #[test]
    fn reconnect_backoff_is_bounded() {
        assert_eq!(reconnect_delay(0), Duration::from_secs(1));
        assert_eq!(reconnect_delay(1), Duration::from_secs(1));
        assert_eq!(reconnect_delay(2), Duration::from_secs(2));
        assert_eq!(reconnect_delay(3), Duration::from_secs(4));
        assert_eq!(reconnect_delay(4), Duration::from_secs(8));
        assert_eq!(reconnect_delay(5), Duration::from_secs(15));
        assert_eq!(reconnect_delay(u32::MAX), Duration::from_secs(15));
    }
    #[test]
    fn automatic_reconnects_stop_after_the_cap() {
        assert!(!reconnect_attempt_exhausted(0));
        assert!(!reconnect_attempt_exhausted(MAX_RECONNECT_ATTEMPTS));
        assert!(reconnect_attempt_exhausted(MAX_RECONNECT_ATTEMPTS + 1));
        assert!(reconnect_attempt_exhausted(u32::MAX));
    }
    #[test]
    fn failure_hints_name_the_actual_cause() {
        let reality = vec![
            "[info] core started".into(),
            "[Warning] proxy/vless/outbound: x509: certificate is valid for *.google.com, not amp-api-edge.apps.apple.com".into(),
        ];
        assert!(connection_hint(&reality).is_some_and(|hint| hint.contains("REALITY")));
        assert!(connection_hint(&["dial tcp: connection refused".into()])
            .is_some_and(|hint| hint.contains("unreachable")));
        assert!(connection_hint(&["[warn] health check failed: timeout".into(), "authentication failed".into()])
            .is_some_and(|hint| hint.contains("account")));
        assert!(connection_hint(&["[info] Connection verified: 40 ms".into()]).is_none());
    }
    #[test]
    fn cancellation_interrupts_health_wait() { assert!(wait_cancelled(&AtomicBool::new(true), Duration::from_secs(5))); }
    #[test]
    fn all_extended_protocols_have_names() {
        for (protocol, name) in [(Protocol::Ssh, "SSH"), (Protocol::AnyTls, "AnyTLS"), (Protocol::Hysteria, "Hysteria"), (Protocol::OpenVpn, "OpenVPN"), (Protocol::Custom, "Custom")] {
            assert_eq!(protocol_name(Some(protocol)), name);
        }
    }
    #[test]
    fn ipv6_address_is_bracketed() {
        let profile = Profile { address: "::1".into(), port: 443, ..Default::default() };
        assert_eq!(address(&profile), "[::1]:443");
    }
    #[test]
    fn only_system_mode_enables_os_proxy() {
        let profile = Profile { protocol: Some(Protocol::Vless), ..Default::default() };
        for mode in [ProxyMode::Local, ProxyMode::System, ProxyMode::Tun] {
            let settings = Settings { mode, system_proxy: true, tun: true, ..Default::default() };
            assert_eq!(uses_system_proxy(&profile, &settings), mode == ProxyMode::System);
        }
        let settings = Settings { mode: ProxyMode::System, ..Default::default() };
        let custom = Profile { protocol: Some(Protocol::Custom), ..Default::default() };
        assert!(!uses_system_proxy(&custom, &settings));
        let settings = Settings { core: CoreKind::OpenVpn, ..settings };
        assert!(!uses_system_proxy(&profile, &settings));
    }
    #[test]
    fn ping_message_only_mentions_actual_skips() {
        assert_eq!(ping_complete_message(0), "Ping complete");
        assert_eq!(ping_complete_message(1), "Ping complete; 1 profile skipped (UDP-only or raw config)");
        assert_eq!(ping_complete_message(3), "Ping complete; 3 profiles skipped (UDP-only or raw config)");
    }
    #[test]
    fn tcp_profiles_are_not_counted_as_skipped() {
        for protocol in [Protocol::Vless, Protocol::Vmess, Protocol::Trojan, Protocol::Shadowsocks, Protocol::Socks, Protocol::Http, Protocol::Ssh, Protocol::AnyTls] {
            assert!(!tcp_ping_skipped(&Profile { protocol: Some(protocol), ..Default::default() }));
        }
        for protocol in [Protocol::Hysteria, Protocol::Hysteria2, Protocol::Tuic, Protocol::Wireguard, Protocol::Custom] {
            assert!(tcp_ping_skipped(&Profile { protocol: Some(protocol), ..Default::default() }));
        }
    }
    #[test]
    fn openvpn_ping_eligibility_uses_transport() {
        for (raw_config, skipped) in [
            ("client\nremote example.com 1194\n", true), ("proto udp\nremote example.com 1194\n", true),
            ("proto tcp\nremote example.com 443\n", false), ("proto tcp-client\nremote example.com 443\n", false),
            ("proto udp\nremote example.com 443 tcp-client\n", false), ("proto tcp\nremote example.com 1194 udp\n", true),
        ] {
            let profile = Profile { protocol: Some(Protocol::OpenVpn), raw_config: raw_config.into(), ..Default::default() };
            assert_eq!(tcp_ping_skipped(&profile), skipped, "{raw_config}");
        }
    }
}
