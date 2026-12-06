//! Operating-system timezone synchronization for VPN privacy.
//!
//! When connected to a VPN server and `spoof_timezone` is enabled, EasyVpn
//! switches the host operating system's timezone to match the exit node's
//! IANA timezone (e.g. `America/New_York` -> `Eastern Standard Time` on
//! Windows) so every browser and application natively reports the server's
//! timezone without changing the underlying UTC clock.
//!
//! The user's original OS timezone (and Windows automatic timezone update
//! setting, if elevated) is persisted to `data_dir()/timezone-backup.json`
//! before any change is made, and is automatically restored on disconnect,
//! toggle-off, exit, or next startup after a crash.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemTzStatus {
    pub active: bool,
    pub original_os_tz: Option<String>,
    pub applied_os_tz: Option<String>,
    pub applied_iana: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    Changed {
        from: String,
        to: String,
        iana: String,
    },
    Unchanged(String),
    Unsupported,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TimezoneBackup {
    original_os_tz: String,
    applied_os_tz: String,
    applied_iana: String,
    #[serde(default)]
    windows_auto_tz_start: Option<u32>,
}

static TZ_LOCK: OnceLock<Mutex<SystemTzStatus>> = OnceLock::new();
static TZ_GENERATION: AtomicU64 = AtomicU64::new(1);

fn state_lock() -> &'static Mutex<SystemTzStatus> {
    TZ_LOCK.get_or_init(|| Mutex::new(SystemTzStatus::default()))
}

/// Path to the crash-recovery backup storing the user's original OS timezone.
pub fn backup_file_path() -> PathBuf {
    crate::store::data_dir().join("timezone-backup.json")
}

/// Current snapshot of OS timezone synchronization status.
pub fn status() -> SystemTzStatus {
    state_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Advance the synchronization generation so any in-flight background apply
/// calls from an older session or toggle state become no-ops.
pub fn next_generation() -> u64 {
    TZ_GENERATION.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
}

/// Read the current synchronization generation.
pub fn current_generation() -> u64 {
    TZ_GENERATION.load(Ordering::Acquire)
}

/// Apply the host OS timezone matching `iana` (with optional `utc_offset_seconds` fallback).
pub fn apply_iana(iana: &str, utc_offset_seconds: Option<i32>) -> Result<ApplyOutcome> {
    let gen = current_generation();
    apply_iana_for_generation(gen, iana, utc_offset_seconds)
}

/// Apply the host OS timezone only if `generation` is still current.
pub fn apply_iana_for_generation(
    generation: u64,
    iana: &str,
    utc_offset_seconds: Option<i32>,
) -> Result<ApplyOutcome> {
    #[cfg(target_os = "android")]
    {
        let _ = (generation, iana, utc_offset_seconds);
        return Ok(ApplyOutcome::Unsupported);
    }

    #[cfg(not(target_os = "android"))]
    {
        let iana = iana.trim();
        if iana.is_empty() && utc_offset_seconds.is_none() {
            bail!("no timezone or UTC offset available from VPN exit IP");
        }

        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        if TZ_GENERATION.load(Ordering::Acquire) != generation {
            return Ok(ApplyOutcome::Stale);
        }

        let result = apply_locked(&mut guard, iana, utc_offset_seconds);
        if let Err(ref err) = result {
            guard.last_error = Some(format!("{err:#}"));
        } else {
            guard.last_error = None;
        }
        result
    }
}

/// Restore the user's original OS timezone from backup (if EasyVpn changed it).
pub fn restore() -> Result<Option<String>> {
    next_generation();

    #[cfg(target_os = "android")]
    {
        return Ok(None);
    }

    #[cfg(not(target_os = "android"))]
    {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        let result = restore_locked(&mut guard);
        if let Err(ref err) = result {
            guard.last_error = Some(format!("{err:#}"));
        } else {
            guard.last_error = None;
        }
        result
    }
}

/// Restore a leftover timezone backup left behind by an unexpected crash.
pub fn restore_if_stale() -> Result<Option<String>> {
    if !backup_file_path().is_file() {
        return Ok(None);
    }
    restore()
}

#[cfg(not(target_os = "android"))]
fn read_backup() -> Option<TimezoneBackup> {
    let bytes = std::fs::read(backup_file_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(not(target_os = "android"))]
fn write_backup(backup: &TimezoneBackup) -> Result<()> {
    let path = backup_file_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(backup)?;
    std::fs::write(&path, bytes).with_context(|| format!("writing {}", path.display()))
}

#[cfg(not(target_os = "android"))]
fn remove_backup() {
    let _ = std::fs::remove_file(backup_file_path());
}

#[cfg(not(target_os = "android"))]
fn apply_locked(
    status: &mut SystemTzStatus,
    iana: &str,
    utc_offset_seconds: Option<i32>,
) -> Result<ApplyOutcome> {
    let target = platform::resolve_target(iana, utc_offset_seconds)
        .with_context(|| format!("could not map timezone '{iana}' to an OS timezone"))?;
    let current = platform::get_os_timezone().context("reading current OS timezone")?;

    if current.eq_ignore_ascii_case(&target) {
        if let Some(mut backup) = read_backup() {
            backup.applied_os_tz = target.clone();
            backup.applied_iana = iana.to_owned();
            let _ = write_backup(&backup);
            status.active = true;
            status.original_os_tz = Some(backup.original_os_tz);
            status.applied_os_tz = Some(target.clone());
            status.applied_iana = Some(iana.to_owned());
        } else {
            status.active = true;
            status.original_os_tz = Some(current);
            status.applied_os_tz = Some(target.clone());
            status.applied_iana = Some(iana.to_owned());
        }
        return Ok(ApplyOutcome::Unchanged(target));
    }

    let existing_backup = read_backup();
    let original_os_tz = existing_backup
        .as_ref()
        .map(|b| b.original_os_tz.clone())
        .or_else(|| status.original_os_tz.clone())
        .unwrap_or_else(|| current.clone());
    let saved_auto_tz = existing_backup
        .as_ref()
        .and_then(|b| b.windows_auto_tz_start)
        .or_else(platform::disable_auto_timezone_if_needed);

    let backup = TimezoneBackup {
        original_os_tz: original_os_tz.clone(),
        applied_os_tz: target.clone(),
        applied_iana: iana.to_owned(),
        windows_auto_tz_start: saved_auto_tz,
    };
    // Persist the original timezone BEFORE mutating the OS so crashes always recover.
    write_backup(&backup)?;

    let applied = match platform::set_os_timezone(&target) {
        Ok(()) => target,
        Err(primary_err) => {
            // Fallback for older OS builds missing a recently added zone name.
            if let Some(fallback) = platform::offset_fallback(utc_offset_seconds) {
                if !fallback.eq_ignore_ascii_case(&target)
                    && platform::set_os_timezone(fallback).is_ok()
                {
                    fallback.to_owned()
                } else {
                    if existing_backup.is_none() {
                        platform::restore_auto_timezone(saved_auto_tz);
                        remove_backup();
                    }
                    return Err(primary_err);
                }
            } else {
                if existing_backup.is_none() {
                    platform::restore_auto_timezone(saved_auto_tz);
                    remove_backup();
                }
                return Err(primary_err);
            }
        }
    };

    let updated = TimezoneBackup {
        original_os_tz: original_os_tz.clone(),
        applied_os_tz: applied.clone(),
        applied_iana: iana.to_owned(),
        windows_auto_tz_start: saved_auto_tz,
    };
    let _ = write_backup(&updated);

    status.active = true;
    status.original_os_tz = Some(original_os_tz.clone());
    status.applied_os_tz = Some(applied.clone());
    status.applied_iana = Some(iana.to_owned());

    Ok(ApplyOutcome::Changed {
        from: current,
        to: applied,
        iana: iana.to_owned(),
    })
}

#[cfg(not(target_os = "android"))]
fn restore_locked(status: &mut SystemTzStatus) -> Result<Option<String>> {
    let backup = read_backup();
    let original = backup
        .as_ref()
        .map(|b| b.original_os_tz.clone())
        .or_else(|| status.original_os_tz.clone());
    let auto_tz = backup.as_ref().and_then(|b| b.windows_auto_tz_start);

    let Some(original_tz) = original else {
        status.active = false;
        status.applied_os_tz = None;
        status.applied_iana = None;
        remove_backup();
        return Ok(None);
    };

    let current = platform::get_os_timezone().ok();
    let mut restored = None;
    if current
        .as_deref()
        .is_none_or(|cur| !cur.eq_ignore_ascii_case(&original_tz))
    {
        platform::set_os_timezone(&original_tz)
            .with_context(|| format!("restoring OS timezone to '{original_tz}'"))?;
        restored = Some(original_tz);
    }

    platform::restore_auto_timezone(auto_tz);
    remove_backup();

    status.active = false;
    status.original_os_tz = None;
    status.applied_os_tz = None;
    status.applied_iana = None;
    Ok(restored)
}

/// Map an IANA timezone identifier (e.g. `"America/New_York"`) to its Windows
/// timezone key name (e.g. `"Eastern Standard Time"`), falling back to
/// `utc_offset_seconds` if the IANA ID is unknown or empty.
pub fn iana_to_windows(iana: &str, utc_offset_seconds: Option<i32>) -> Option<&'static str> {
    let normalized = iana.trim();
    if !normalized.is_empty() {
        if let Some(win) = lookup_iana_windows(normalized) {
            return Some(win);
        }
        // Handle `Etc/GMT+X` / `Etc/GMT-X` (note POSIX inverted sign convention).
        if let Some(rest) = normalized
            .strip_prefix("Etc/GMT")
            .or_else(|| normalized.strip_prefix("ETC/GMT"))
        {
            if rest.is_empty() || rest == "0" || rest == "+0" || rest == "-0" {
                return Some("UTC");
            }
            if let Ok(posix_hours) = rest.parse::<i32>() {
                return windows_tz_for_offset(-posix_hours * 3600);
            }
        }
    }
    utc_offset_seconds.and_then(windows_tz_for_offset)
}

/// Fallback Windows timezone ID for a UTC offset in seconds (e.g. `-18000` -> UTC-05:00).
pub fn windows_tz_for_offset(offset_seconds: i32) -> Option<&'static str> {
    // Round to nearest 15 minutes (900 seconds).
    let minutes = ((offset_seconds as f64) / 900.0).round() as i32 * 15;
    Some(match minutes {
        -720 => "Dateline Standard Time",
        -660 => "UTC-11",
        -600 => "Hawaiian Standard Time",
        -570 => "Marquesas Standard Time",
        -540 => "UTC-09",
        -480 => "UTC-08",
        -420 => "US Mountain Standard Time",
        -360 => "Central America Standard Time",
        -300 => "SA Pacific Standard Time",
        -240 => "SA Western Standard Time",
        -210 => "Newfoundland Standard Time",
        -180 => "SA Eastern Standard Time",
        -120 => "UTC-02",
        -60 => "Cape Verde Standard Time",
        0 => "UTC",
        60 => "W. Central Africa Standard Time",
        120 => "South Africa Standard Time",
        180 => "Arab Standard Time",
        210 => "Iran Standard Time",
        240 => "Arabian Standard Time",
        270 => "Afghanistan Standard Time",
        300 => "West Asia Standard Time",
        330 => "India Standard Time",
        345 => "Nepal Standard Time",
        360 => "Central Asia Standard Time",
        390 => "Myanmar Standard Time",
        420 => "SE Asia Standard Time",
        480 => "Singapore Standard Time",
        525 => "Aus Central W. Standard Time",
        540 => "Tokyo Standard Time",
        570 => "AUS Central Standard Time",
        600 => "E. Australia Standard Time",
        630 => "Lord Howe Standard Time",
        660 => "Central Pacific Standard Time",
        720 => "UTC+12",
        765 => "Chatham Islands Standard Time",
        780 => "UTC+13",
        840 => "Line Islands Standard Time",
        _ => return None,
    })
}

fn lookup_iana_windows(iana: &str) -> Option<&'static str> {
    IANA_TO_WINDOWS
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(iana))
        .map(|(_, v)| *v)
}

/// Validate an IANA timezone string before passing it to macOS/Linux system tools.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn is_valid_iana_name(iana: &str) -> bool {
    !iana.is_empty()
        && iana.len() <= 64
        && !iana.starts_with('-')
        && !iana.starts_with('/')
        && !iana.contains("..")
        && iana
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
}

#[cfg(windows)]
mod platform {
    use super::{iana_to_windows, windows_tz_for_offset};
    use anyhow::{bail, Context, Result};
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE};
    use winreg::RegKey;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const HWND_BROADCAST: isize = 0xFFFF;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const WM_TIMECHANGE: u32 = 0x001E;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;

    #[link(name = "user32")]
    extern "system" {
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
    }

    pub fn resolve_target(iana: &str, utc_offset_seconds: Option<i32>) -> Result<String> {
        iana_to_windows(iana, utc_offset_seconds)
            .map(str::to_owned)
            .with_context(|| format!("unknown IANA timezone '{iana}'"))
    }

    pub fn offset_fallback(utc_offset_seconds: Option<i32>) -> Option<&'static str> {
        utc_offset_seconds.and_then(windows_tz_for_offset)
    }

    pub fn get_os_timezone() -> Result<String> {
        let output = Command::new("tzutil")
            .arg("/g")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("running tzutil /g")?;
        if !output.status.success() {
            bail!(
                "tzutil /g failed: {}{}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let tz = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        anyhow::ensure!(!tz.is_empty(), "tzutil /g returned an empty timezone");
        Ok(tz)
    }

    pub fn set_os_timezone(win_tz: &str) -> Result<()> {
        let output = Command::new("tzutil")
            .args(["/s", win_tz])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .with_context(|| format!("running tzutil /s \"{win_tz}\""))?;
        if !output.status.success() {
            let detail = format!(
                "{} {}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
            bail!(
                "tzutil /s \"{win_tz}\" failed ({}): {}",
                output.status,
                detail.trim()
            );
        }
        notify_timezone_change();
        Ok(())
    }

    /// Broadcast WM_TIMECHANGE and WM_SETTINGCHANGE("intl") so running browsers
    /// (Chrome, Edge, Firefox) and desktop apps immediately pick up the new timezone.
    fn notify_timezone_change() {
        let mut result: usize = 0;
        let intl: Vec<u16> = "intl".encode_utf16().chain(Some(0)).collect();
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_TIMECHANGE,
                0,
                0,
                SMTO_ABORTIFHUNG,
                500,
                &mut result,
            );
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                intl.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                500,
                &mut result,
            );
        }
    }

    /// If Windows "Set time zone automatically" (`tzautoupdate`) is enabled and we
    /// have permission to modify HKLM, pause it so Windows Location Service cannot
    /// snap the timezone back to the user's physical location while connected.
    pub fn disable_auto_timezone_if_needed() -> Option<u32> {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(
                r"SYSTEM\CurrentControlSet\Services\tzautoupdate",
                KEY_QUERY_VALUE | KEY_SET_VALUE,
            )
            .ok()?;
        let start: u32 = key.get_value("Start").ok()?;
        if start == 4 {
            return None;
        }
        key.set_value("Start", &4u32).ok()?;
        Some(start)
    }

    pub fn restore_auto_timezone(previous_start: Option<u32>) {
        let Some(start) = previous_start else {
            return;
        };
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Services\tzautoupdate",
            KEY_SET_VALUE,
        ) {
            let _ = key.set_value("Start", &start);
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::is_valid_iana_name;
    use anyhow::{bail, Context, Result};
    use std::process::Command;

    pub fn resolve_target(iana: &str, _utc_offset_seconds: Option<i32>) -> Result<String> {
        anyhow::ensure!(is_valid_iana_name(iana), "invalid IANA timezone '{iana}'");
        Ok(iana.to_owned())
    }

    pub fn offset_fallback(_utc_offset_seconds: Option<i32>) -> Option<&'static str> {
        None
    }

    pub fn get_os_timezone() -> Result<String> {
        let output = Command::new("systemsetup")
            .arg("-gettimezone")
            .output()
            .context("running systemsetup -gettimezone")?;
        if !output.status.success() {
            bail!(
                "systemsetup -gettimezone failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let tz = text
            .split_once(':')
            .map(|(_, rhs)| rhs.trim())
            .unwrap_or(text.trim())
            .to_owned();
        anyhow::ensure!(!tz.is_empty(), "empty macOS timezone");
        Ok(tz)
    }

    pub fn set_os_timezone(iana: &str) -> Result<()> {
        let output = Command::new("systemsetup")
            .args(["-settimezone", iana])
            .output()
            .with_context(|| format!("running systemsetup -settimezone {iana}"))?;
        if !output.status.success() {
            bail!(
                "systemsetup -settimezone failed (needs root): {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    pub fn disable_auto_timezone_if_needed() -> Option<u32> {
        None
    }

    pub fn restore_auto_timezone(_previous: Option<u32>) {}
}

#[cfg(target_os = "linux")]
mod platform {
    use super::is_valid_iana_name;
    use anyhow::{bail, Context, Result};
    use std::process::Command;

    pub fn resolve_target(iana: &str, _utc_offset_seconds: Option<i32>) -> Result<String> {
        anyhow::ensure!(is_valid_iana_name(iana), "invalid IANA timezone '{iana}'");
        Ok(iana.to_owned())
    }

    pub fn offset_fallback(_utc_offset_seconds: Option<i32>) -> Option<&'static str> {
        None
    }

    pub fn get_os_timezone() -> Result<String> {
        if let Ok(output) = Command::new("timedatectl")
            .args(["show", "-p", "Timezone", "--value"])
            .output()
        {
            if output.status.success() {
                let tz = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                if !tz.is_empty() {
                    return Ok(tz);
                }
            }
        }
        if let Ok(link) = std::fs::read_link("/etc/localtime") {
            let s = link.to_string_lossy();
            if let Some((_, rhs)) = s.split_once("zoneinfo/") {
                if !rhs.is_empty() {
                    return Ok(rhs.to_owned());
                }
            }
        }
        if let Ok(text) = std::fs::read_to_string("/etc/timezone") {
            let tz = text.trim().to_owned();
            if !tz.is_empty() {
                return Ok(tz);
            }
        }
        bail!("could not determine Linux system timezone")
    }

    pub fn set_os_timezone(iana: &str) -> Result<()> {
        let output = Command::new("timedatectl")
            .args(["set-timezone", iana])
            .output()
            .with_context(|| format!("running timedatectl set-timezone {iana}"))?;
        if !output.status.success() {
            bail!(
                "timedatectl set-timezone failed (needs root): {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    pub fn disable_auto_timezone_if_needed() -> Option<u32> {
        None
    }

    pub fn restore_auto_timezone(_previous: Option<u32>) {}
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux", target_os = "android")))]
mod platform {
    use anyhow::{bail, Result};

    pub fn resolve_target(iana: &str, _utc_offset_seconds: Option<i32>) -> Result<String> {
        Ok(iana.to_owned())
    }

    pub fn offset_fallback(_utc_offset_seconds: Option<i32>) -> Option<&'static str> {
        None
    }

    pub fn get_os_timezone() -> Result<String> {
        bail!("system timezone sync is not supported on this platform")
    }

    pub fn set_os_timezone(_tz: &str) -> Result<()> {
        bail!("system timezone sync is not supported on this platform")
    }

    pub fn disable_auto_timezone_if_needed() -> Option<u32> {
        None
    }

    pub fn restore_auto_timezone(_previous: Option<u32>) {}
}

/// Complete Unicode CLDR IANA -> Windows timezone mapping (including common legacy aliases).
const IANA_TO_WINDOWS: &[(&str, &str)] = &[
    // UTC / GMT
    ("UTC", "UTC"),
    ("Etc/UTC", "UTC"),
    ("Etc/UCT", "UTC"),
    ("Etc/Universal", "UTC"),
    ("Etc/Zulu", "UTC"),
    ("GMT", "UTC"),
    ("Etc/GMT", "UTC"),
    ("Etc/GMT0", "UTC"),
    ("Etc/Greenwich", "UTC"),
    ("Universal", "UTC"),
    ("Zulu", "UTC"),

    // Africa
    ("Africa/Abidjan", "Greenwich Standard Time"),
    ("Africa/Accra", "Greenwich Standard Time"),
    ("Africa/Addis_Ababa", "E. Africa Standard Time"),
    ("Africa/Algiers", "W. Central Africa Standard Time"),
    ("Africa/Asmara", "E. Africa Standard Time"),
    ("Africa/Asmera", "E. Africa Standard Time"),
    ("Africa/Bamako", "Greenwich Standard Time"),
    ("Africa/Bangui", "W. Central Africa Standard Time"),
    ("Africa/Banjul", "Greenwich Standard Time"),
    ("Africa/Bissau", "Greenwich Standard Time"),
    ("Africa/Blantyre", "South Africa Standard Time"),
    ("Africa/Brazzaville", "W. Central Africa Standard Time"),
    ("Africa/Bujumbura", "South Africa Standard Time"),
    ("Africa/Cairo", "Egypt Standard Time"),
    ("Africa/Casablanca", "Morocco Standard Time"),
    ("Africa/Ceuta", "Romance Standard Time"),
    ("Africa/Conakry", "Greenwich Standard Time"),
    ("Africa/Dakar", "Greenwich Standard Time"),
    ("Africa/Dar_es_Salaam", "E. Africa Standard Time"),
    ("Africa/Djibouti", "E. Africa Standard Time"),
    ("Africa/Douala", "W. Central Africa Standard Time"),
    ("Africa/El_Aaiun", "Morocco Standard Time"),
    ("Africa/Freetown", "Greenwich Standard Time"),
    ("Africa/Gaborone", "South Africa Standard Time"),
    ("Africa/Harare", "South Africa Standard Time"),
    ("Africa/Johannesburg", "South Africa Standard Time"),
    ("Africa/Juba", "South Sudan Standard Time"),
    ("Africa/Kampala", "E. Africa Standard Time"),
    ("Africa/Khartoum", "Sudan Standard Time"),
    ("Africa/Kigali", "South Africa Standard Time"),
    ("Africa/Kinshasa", "W. Central Africa Standard Time"),
    ("Africa/Lagos", "W. Central Africa Standard Time"),
    ("Africa/Libreville", "W. Central Africa Standard Time"),
    ("Africa/Lome", "Greenwich Standard Time"),
    ("Africa/Luanda", "W. Central Africa Standard Time"),
    ("Africa/Lubumbashi", "South Africa Standard Time"),
    ("Africa/Lusaka", "South Africa Standard Time"),
    ("Africa/Malabo", "W. Central Africa Standard Time"),
    ("Africa/Maputo", "South Africa Standard Time"),
    ("Africa/Maseru", "South Africa Standard Time"),
    ("Africa/Mbabane", "South Africa Standard Time"),
    ("Africa/Mogadishu", "E. Africa Standard Time"),
    ("Africa/Monrovia", "Greenwich Standard Time"),
    ("Africa/Nairobi", "E. Africa Standard Time"),
    ("Africa/Ndjamena", "W. Central Africa Standard Time"),
    ("Africa/Niamey", "W. Central Africa Standard Time"),
    ("Africa/Nouakchott", "Greenwich Standard Time"),
    ("Africa/Ouagadougou", "Greenwich Standard Time"),
    ("Africa/Porto-Novo", "W. Central Africa Standard Time"),
    ("Africa/Sao_Tome", "Sao Tome Standard Time"),
    ("Africa/Timbuktu", "Greenwich Standard Time"),
    ("Africa/Tripoli", "Libya Standard Time"),
    ("Africa/Tunis", "W. Central Africa Standard Time"),
    ("Africa/Windhoek", "Namibia Standard Time"),

    // America
    ("America/Adak", "Aleutian Standard Time"),
    ("America/Anchorage", "Alaskan Standard Time"),
    ("America/Anguilla", "SA Western Standard Time"),
    ("America/Antigua", "SA Western Standard Time"),
    ("America/Araguaina", "Tocantins Standard Time"),
    ("America/Argentina/Buenos_Aires", "Argentina Standard Time"),
    ("America/Argentina/Catamarca", "Argentina Standard Time"),
    ("America/Argentina/Cordoba", "Argentina Standard Time"),
    ("America/Argentina/Jujuy", "Argentina Standard Time"),
    ("America/Argentina/La_Rioja", "Argentina Standard Time"),
    ("America/Argentina/Mendoza", "Argentina Standard Time"),
    ("America/Argentina/Rio_Gallegos", "Argentina Standard Time"),
    ("America/Argentina/Salta", "Argentina Standard Time"),
    ("America/Argentina/San_Juan", "Argentina Standard Time"),
    ("America/Argentina/San_Luis", "Argentina Standard Time"),
    ("America/Argentina/Tucuman", "Argentina Standard Time"),
    ("America/Argentina/Ushuaia", "Argentina Standard Time"),
    ("America/Aruba", "SA Western Standard Time"),
    ("America/Asuncion", "Paraguay Standard Time"),
    ("America/Atikokan", "SA Pacific Standard Time"),
    ("America/Bahia", "Bahia Standard Time"),
    ("America/Bahia_Banderas", "Central Standard Time (Mexico)"),
    ("America/Barbados", "SA Western Standard Time"),
    ("America/Belem", "SA Eastern Standard Time"),
    ("America/Belize", "Central America Standard Time"),
    ("America/Blanc-Sablon", "SA Western Standard Time"),
    ("America/Boa_Vista", "SA Western Standard Time"),
    ("America/Bogota", "SA Pacific Standard Time"),
    ("America/Boise", "Mountain Standard Time"),
    ("America/Buenos_Aires", "Argentina Standard Time"),
    ("America/Cambridge_Bay", "Mountain Standard Time"),
    ("America/Campo_Grande", "Central Brazilian Standard Time"),
    ("America/Cancun", "Eastern Standard Time (Mexico)"),
    ("America/Caracas", "Venezuela Standard Time"),
    ("America/Cayenne", "SA Eastern Standard Time"),
    ("America/Cayman", "SA Pacific Standard Time"),
    ("America/Chicago", "Central Standard Time"),
    ("America/Chihuahua", "Central Standard Time (Mexico)"),
    ("America/Ciudad_Juarez", "Mountain Standard Time"),
    ("America/Coral_Harbour", "SA Pacific Standard Time"),
    ("America/Costa_Rica", "Central America Standard Time"),
    ("America/Creston", "US Mountain Standard Time"),
    ("America/Cuiaba", "Central Brazilian Standard Time"),
    ("America/Curacao", "SA Western Standard Time"),
    ("America/Danmarkshavn", "Greenwich Standard Time"),
    ("America/Dawson", "Yukon Standard Time"),
    ("America/Dawson_Creek", "US Mountain Standard Time"),
    ("America/Denver", "Mountain Standard Time"),
    ("America/Detroit", "Eastern Standard Time"),
    ("America/Dominica", "SA Western Standard Time"),
    ("America/Edmonton", "Mountain Standard Time"),
    ("America/Eirunepe", "SA Pacific Standard Time"),
    ("America/El_Salvador", "Central America Standard Time"),
    ("America/Fort_Nelson", "US Mountain Standard Time"),
    ("America/Fortaleza", "SA Eastern Standard Time"),
    ("America/Glace_Bay", "Atlantic Standard Time"),
    ("America/Godthab", "Greenland Standard Time"),
    ("America/Goose_Bay", "Atlantic Standard Time"),
    ("America/Grand_Turk", "Turks And Caicos Standard Time"),
    ("America/Grenada", "SA Western Standard Time"),
    ("America/Guadeloupe", "SA Western Standard Time"),
    ("America/Guatemala", "Central America Standard Time"),
    ("America/Guayaquil", "SA Pacific Standard Time"),
    ("America/Guyana", "SA Western Standard Time"),
    ("America/Halifax", "Atlantic Standard Time"),
    ("America/Havana", "Cuba Standard Time"),
    ("America/Hermosillo", "US Mountain Standard Time"),
    ("America/Indiana/Indianapolis", "US Eastern Standard Time"),
    ("America/Indiana/Knox", "Central Standard Time"),
    ("America/Indiana/Marengo", "US Eastern Standard Time"),
    ("America/Indiana/Petersburg", "Eastern Standard Time"),
    ("America/Indiana/Tell_City", "Central Standard Time"),
    ("America/Indiana/Vevay", "US Eastern Standard Time"),
    ("America/Indiana/Vincennes", "Eastern Standard Time"),
    ("America/Indiana/Winamac", "Eastern Standard Time"),
    ("America/Indianapolis", "US Eastern Standard Time"),
    ("America/Inuvik", "Mountain Standard Time"),
    ("America/Iqaluit", "Eastern Standard Time"),
    ("America/Jamaica", "SA Pacific Standard Time"),
    ("America/Juneau", "Alaskan Standard Time"),
    ("America/Kentucky/Louisville", "Eastern Standard Time"),
    ("America/Kentucky/Monticello", "Eastern Standard Time"),
    ("America/Kralendijk", "SA Western Standard Time"),
    ("America/La_Paz", "SA Western Standard Time"),
    ("America/Lima", "SA Pacific Standard Time"),
    ("America/Los_Angeles", "Pacific Standard Time"),
    ("America/Louisville", "Eastern Standard Time"),
    ("America/Lower_Princes", "SA Western Standard Time"),
    ("America/Maceio", "SA Eastern Standard Time"),
    ("America/Managua", "Central America Standard Time"),
    ("America/Manaus", "SA Western Standard Time"),
    ("America/Marigot", "SA Western Standard Time"),
    ("America/Martinique", "SA Western Standard Time"),
    ("America/Matamoros", "Central Standard Time"),
    ("America/Mazatlan", "Mountain Standard Time (Mexico)"),
    ("America/Menominee", "Central Standard Time"),
    ("America/Merida", "Central Standard Time (Mexico)"),
    ("America/Metlakatla", "Alaskan Standard Time"),
    ("America/Mexico_City", "Central Standard Time (Mexico)"),
    ("America/Miquelon", "Saint Pierre Standard Time"),
    ("America/Moncton", "Atlantic Standard Time"),
    ("America/Monterrey", "Central Standard Time (Mexico)"),
    ("America/Montevideo", "Montevideo Standard Time"),
    ("America/Montreal", "Eastern Standard Time"),
    ("America/Montserrat", "SA Western Standard Time"),
    ("America/Nassau", "Eastern Standard Time"),
    ("America/New_York", "Eastern Standard Time"),
    ("America/Nipigon", "Eastern Standard Time"),
    ("America/Nome", "Alaskan Standard Time"),
    ("America/Noronha", "UTC-02"),
    ("America/North_Dakota/Beulah", "Central Standard Time"),
    ("America/North_Dakota/Center", "Central Standard Time"),
    ("America/North_Dakota/New_Salem", "Central Standard Time"),
    ("America/Nuuk", "Greenland Standard Time"),
    ("America/Ojinaga", "Central Standard Time"),
    ("America/Panama", "SA Pacific Standard Time"),
    ("America/Pangnirtung", "Eastern Standard Time"),
    ("America/Paramaribo", "SA Eastern Standard Time"),
    ("America/Phoenix", "US Mountain Standard Time"),
    ("America/Port-au-Prince", "Haiti Standard Time"),
    ("America/Port_of_Spain", "SA Western Standard Time"),
    ("America/Porto_Velho", "SA Western Standard Time"),
    ("America/Puerto_Rico", "SA Western Standard Time"),
    ("America/Punta_Arenas", "Magallanes Standard Time"),
    ("America/Rainy_River", "Central Standard Time"),
    ("America/Rankin_Inlet", "Central Standard Time"),
    ("America/Recife", "SA Eastern Standard Time"),
    ("America/Regina", "Canada Central Standard Time"),
    ("America/Resolute", "Central Standard Time"),
    ("America/Rio_Branco", "SA Pacific Standard Time"),
    ("America/Santa_Isabel", "Pacific Standard Time (Mexico)"),
    ("America/Santarem", "SA Eastern Standard Time"),
    ("America/Santiago", "Pacific SA Standard Time"),
    ("America/Santo_Domingo", "SA Western Standard Time"),
    ("America/Sao_Paulo", "E. South America Standard Time"),
    ("America/Scoresbysund", "Azores Standard Time"),
    ("America/Sitka", "Alaskan Standard Time"),
    ("America/St_Barthelemy", "SA Western Standard Time"),
    ("America/St_Johns", "Newfoundland Standard Time"),
    ("America/St_Kitts", "SA Western Standard Time"),
    ("America/St_Lucia", "SA Western Standard Time"),
    ("America/St_Thomas", "SA Western Standard Time"),
    ("America/St_Vincent", "SA Western Standard Time"),
    ("America/Swift_Current", "Canada Central Standard Time"),
    ("America/Tegucigalpa", "Central America Standard Time"),
    ("America/Thule", "Atlantic Standard Time"),
    ("America/Thunder_Bay", "Eastern Standard Time"),
    ("America/Tijuana", "Pacific Standard Time (Mexico)"),
    ("America/Toronto", "Eastern Standard Time"),
    ("America/Tortola", "SA Western Standard Time"),
    ("America/Vancouver", "Pacific Standard Time"),
    ("America/Whitehorse", "Yukon Standard Time"),
    ("America/Winnipeg", "Central Standard Time"),
    ("America/Yakutat", "Alaskan Standard Time"),
    ("America/Yellowknife", "Mountain Standard Time"),

    // US / Canada legacy aliases
    ("US/Alaska", "Alaskan Standard Time"),
    ("US/Aleutian", "Aleutian Standard Time"),
    ("US/Arizona", "US Mountain Standard Time"),
    ("US/Central", "Central Standard Time"),
    ("US/East-Indiana", "US Eastern Standard Time"),
    ("US/Eastern", "Eastern Standard Time"),
    ("US/Hawaii", "Hawaiian Standard Time"),
    ("US/Mountain", "Mountain Standard Time"),
    ("US/Pacific", "Pacific Standard Time"),
    ("Canada/Atlantic", "Atlantic Standard Time"),
    ("Canada/Central", "Central Standard Time"),
    ("Canada/Eastern", "Eastern Standard Time"),
    ("Canada/Mountain", "Mountain Standard Time"),
    ("Canada/Newfoundland", "Newfoundland Standard Time"),
    ("Canada/Pacific", "Pacific Standard Time"),
    ("Canada/Saskatchewan", "Canada Central Standard Time"),
    ("Canada/Yukon", "Yukon Standard Time"),

    // Antarctica
    ("Antarctica/Casey", "Central Pacific Standard Time"),
    ("Antarctica/Davis", "SE Asia Standard Time"),
    ("Antarctica/DumontDUrville", "West Pacific Standard Time"),
    ("Antarctica/Macquarie", "Tasmania Standard Time"),
    ("Antarctica/Mawson", "West Asia Standard Time"),
    ("Antarctica/McMurdo", "New Zealand Standard Time"),
    ("Antarctica/Palmer", "Magallanes Standard Time"),
    ("Antarctica/Rothera", "SA Eastern Standard Time"),
    ("Antarctica/Syowa", "E. Africa Standard Time"),
    ("Antarctica/Troll", "Greenwich Standard Time"),
    ("Antarctica/Vostok", "Central Asia Standard Time"),

    // Arctic
    ("Arctic/Longyearbyen", "W. Europe Standard Time"),

    // Asia
    ("Asia/Aden", "Arab Standard Time"),
    ("Asia/Almaty", "West Asia Standard Time"),
    ("Asia/Amman", "Jordan Standard Time"),
    ("Asia/Anadyr", "Russia Time Zone 11"),
    ("Asia/Aqtau", "West Asia Standard Time"),
    ("Asia/Aqtobe", "West Asia Standard Time"),
    ("Asia/Ashgabat", "West Asia Standard Time"),
    ("Asia/Atyrau", "West Asia Standard Time"),
    ("Asia/Baghdad", "Arabic Standard Time"),
    ("Asia/Bahrain", "Arab Standard Time"),
    ("Asia/Baku", "Azerbaijan Standard Time"),
    ("Asia/Bangkok", "SE Asia Standard Time"),
    ("Asia/Barnaul", "Altai Standard Time"),
    ("Asia/Beirut", "Middle East Standard Time"),
    ("Asia/Bishkek", "Central Asia Standard Time"),
    ("Asia/Brunei", "Singapore Standard Time"),
    ("Asia/Calcutta", "India Standard Time"),
    ("Asia/Chita", "Transbaikal Standard Time"),
    ("Asia/Choibalsan", "Ulaanbaatar Standard Time"),
    ("Asia/Chongqing", "China Standard Time"),
    ("Asia/Colombo", "Sri Lanka Standard Time"),
    ("Asia/Damascus", "Syria Standard Time"),
    ("Asia/Dhaka", "Bangladesh Standard Time"),
    ("Asia/Dili", "Tokyo Standard Time"),
    ("Asia/Dubai", "Arabian Standard Time"),
    ("Asia/Dushanbe", "West Asia Standard Time"),
    ("Asia/Famagusta", "GTB Standard Time"),
    ("Asia/Gaza", "West Bank Standard Time"),
    ("Asia/Harbin", "China Standard Time"),
    ("Asia/Hebron", "West Bank Standard Time"),
    ("Asia/Ho_Chi_Minh", "SE Asia Standard Time"),
    ("Asia/Hong_Kong", "China Standard Time"),
    ("Asia/Hovd", "W. Mongolia Standard Time"),
    ("Asia/Irkutsk", "North Asia East Standard Time"),
    ("Asia/Istanbul", "Turkey Standard Time"),
    ("Asia/Jakarta", "SE Asia Standard Time"),
    ("Asia/Jayapura", "Tokyo Standard Time"),
    ("Asia/Jerusalem", "Israel Standard Time"),
    ("Asia/Kabul", "Afghanistan Standard Time"),
    ("Asia/Kamchatka", "Russia Time Zone 11"),
    ("Asia/Karachi", "Pakistan Standard Time"),
    ("Asia/Kathmandu", "Nepal Standard Time"),
    ("Asia/Katmandu", "Nepal Standard Time"),
    ("Asia/Khandyga", "Yakutsk Standard Time"),
    ("Asia/Kolkata", "India Standard Time"),
    ("Asia/Krasnoyarsk", "North Asia Standard Time"),
    ("Asia/Kuala_Lumpur", "Singapore Standard Time"),
    ("Asia/Kuching", "Singapore Standard Time"),
    ("Asia/Kuwait", "Arab Standard Time"),
    ("Asia/Macau", "China Standard Time"),
    ("Asia/Magadan", "Magadan Standard Time"),
    ("Asia/Makassar", "Singapore Standard Time"),
    ("Asia/Manila", "Singapore Standard Time"),
    ("Asia/Muscat", "Arabian Standard Time"),
    ("Asia/Nicosia", "GTB Standard Time"),
    ("Asia/Novokuznetsk", "North Asia Standard Time"),
    ("Asia/Novosibirsk", "N. Central Asia Standard Time"),
    ("Asia/Omsk", "Omsk Standard Time"),
    ("Asia/Oral", "West Asia Standard Time"),
    ("Asia/Phnom_Penh", "SE Asia Standard Time"),
    ("Asia/Pontianak", "SE Asia Standard Time"),
    ("Asia/Pyongyang", "North Korea Standard Time"),
    ("Asia/Qatar", "Arab Standard Time"),
    ("Asia/Qostanay", "West Asia Standard Time"),
    ("Asia/Qyzylorda", "Qyzylorda Standard Time"),
    ("Asia/Rangoon", "Myanmar Standard Time"),
    ("Asia/Riyadh", "Arab Standard Time"),
    ("Asia/Saigon", "SE Asia Standard Time"),
    ("Asia/Sakhalin", "Sakhalin Standard Time"),
    ("Asia/Samarkand", "West Asia Standard Time"),
    ("Asia/Seoul", "Korea Standard Time"),
    ("Asia/Shanghai", "China Standard Time"),
    ("Asia/Singapore", "Singapore Standard Time"),
    ("Asia/Srednekolymsk", "Russia Time Zone 10"),
    ("Asia/Taipei", "Taipei Standard Time"),
    ("Asia/Tashkent", "West Asia Standard Time"),
    ("Asia/Tbilisi", "Georgian Standard Time"),
    ("Asia/Tehran", "Iran Standard Time"),
    ("Asia/Tel_Aviv", "Israel Standard Time"),
    ("Asia/Thimphu", "Bangladesh Standard Time"),
    ("Asia/Tokyo", "Tokyo Standard Time"),
    ("Asia/Tomsk", "Tomsk Standard Time"),
    ("Asia/Ulaanbaatar", "Ulaanbaatar Standard Time"),
    ("Asia/Urumqi", "Central Asia Standard Time"),
    ("Asia/Ust-Nera", "Vladivostok Standard Time"),
    ("Asia/Vientiane", "SE Asia Standard Time"),
    ("Asia/Vladivostok", "Vladivostok Standard Time"),
    ("Asia/Yakutsk", "Yakutsk Standard Time"),
    ("Asia/Yangon", "Myanmar Standard Time"),
    ("Asia/Yekaterinburg", "Ekaterinburg Standard Time"),
    ("Asia/Yerevan", "Caucasus Standard Time"),

    // Atlantic
    ("Atlantic/Azores", "Azores Standard Time"),
    ("Atlantic/Bermuda", "Atlantic Standard Time"),
    ("Atlantic/Canary", "GMT Standard Time"),
    ("Atlantic/Cape_Verde", "Cape Verde Standard Time"),
    ("Atlantic/Faeroe", "GMT Standard Time"),
    ("Atlantic/Faroe", "GMT Standard Time"),
    ("Atlantic/Madeira", "GMT Standard Time"),
    ("Atlantic/Reykjavik", "Greenwich Standard Time"),
    ("Atlantic/South_Georgia", "UTC-02"),
    ("Atlantic/St_Helena", "Greenwich Standard Time"),
    ("Atlantic/Stanley", "SA Eastern Standard Time"),

    // Australia
    ("Australia/Adelaide", "Cen. Australia Standard Time"),
    ("Australia/Brisbane", "E. Australia Standard Time"),
    ("Australia/Broken_Hill", "Cen. Australia Standard Time"),
    ("Australia/Canberra", "AUS Eastern Standard Time"),
    ("Australia/Currie", "Tasmania Standard Time"),
    ("Australia/Darwin", "AUS Central Standard Time"),
    ("Australia/Eucla", "Aus Central W. Standard Time"),
    ("Australia/Hobart", "Tasmania Standard Time"),
    ("Australia/Lindeman", "E. Australia Standard Time"),
    ("Australia/Lord_Howe", "Lord Howe Standard Time"),
    ("Australia/Melbourne", "AUS Eastern Standard Time"),
    ("Australia/Perth", "W. Australia Standard Time"),
    ("Australia/Sydney", "AUS Eastern Standard Time"),

    // Europe
    ("Europe/Amsterdam", "W. Europe Standard Time"),
    ("Europe/Andorra", "W. Europe Standard Time"),
    ("Europe/Astrakhan", "Astrakhan Standard Time"),
    ("Europe/Athens", "GTB Standard Time"),
    ("Europe/Belfast", "GMT Standard Time"),
    ("Europe/Belgrade", "Central Europe Standard Time"),
    ("Europe/Berlin", "W. Europe Standard Time"),
    ("Europe/Bratislava", "Central Europe Standard Time"),
    ("Europe/Brussels", "Romance Standard Time"),
    ("Europe/Bucharest", "GTB Standard Time"),
    ("Europe/Budapest", "Central Europe Standard Time"),
    ("Europe/Busingen", "W. Europe Standard Time"),
    ("Europe/Chisinau", "E. Europe Standard Time"),
    ("Europe/Copenhagen", "Romance Standard Time"),
    ("Europe/Dublin", "GMT Standard Time"),
    ("Europe/Gibraltar", "W. Europe Standard Time"),
    ("Europe/Guernsey", "GMT Standard Time"),
    ("Europe/Helsinki", "FLE Standard Time"),
    ("Europe/Isle_of_Man", "GMT Standard Time"),
    ("Europe/Istanbul", "Turkey Standard Time"),
    ("Europe/Jersey", "GMT Standard Time"),
    ("Europe/Kaliningrad", "Kaliningrad Standard Time"),
    ("Europe/Kiev", "FLE Standard Time"),
    ("Europe/Kirov", "Russian Standard Time"),
    ("Europe/Kyiv", "FLE Standard Time"),
    ("Europe/Lisbon", "GMT Standard Time"),
    ("Europe/Ljubljana", "Central Europe Standard Time"),
    ("Europe/London", "GMT Standard Time"),
    ("Europe/Luxembourg", "W. Europe Standard Time"),
    ("Europe/Madrid", "Romance Standard Time"),
    ("Europe/Malta", "W. Europe Standard Time"),
    ("Europe/Mariehamn", "FLE Standard Time"),
    ("Europe/Minsk", "Belarus Standard Time"),
    ("Europe/Monaco", "W. Europe Standard Time"),
    ("Europe/Moscow", "Russian Standard Time"),
    ("Europe/Nicosia", "GTB Standard Time"),
    ("Europe/Oslo", "W. Europe Standard Time"),
    ("Europe/Paris", "Romance Standard Time"),
    ("Europe/Podgorica", "Central Europe Standard Time"),
    ("Europe/Prague", "Central Europe Standard Time"),
    ("Europe/Riga", "FLE Standard Time"),
    ("Europe/Rome", "W. Europe Standard Time"),
    ("Europe/Samara", "Russia Time Zone 3"),
    ("Europe/San_Marino", "W. Europe Standard Time"),
    ("Europe/Sarajevo", "Central European Standard Time"),
    ("Europe/Saratov", "Saratov Standard Time"),
    ("Europe/Simferopol", "Russian Standard Time"),
    ("Europe/Skopje", "Central European Standard Time"),
    ("Europe/Sofia", "FLE Standard Time"),
    ("Europe/Stockholm", "W. Europe Standard Time"),
    ("Europe/Tallinn", "FLE Standard Time"),
    ("Europe/Tirane", "Central Europe Standard Time"),
    ("Europe/Ulyanovsk", "Astrakhan Standard Time"),
    ("Europe/Uzhgorod", "FLE Standard Time"),
    ("Europe/Vaduz", "W. Europe Standard Time"),
    ("Europe/Vatican", "W. Europe Standard Time"),
    ("Europe/Vienna", "W. Europe Standard Time"),
    ("Europe/Vilnius", "FLE Standard Time"),
    ("Europe/Volgograd", "Volgograd Standard Time"),
    ("Europe/Warsaw", "Central European Standard Time"),
    ("Europe/Zagreb", "Central European Standard Time"),
    ("Europe/Zaporozhye", "FLE Standard Time"),
    ("Europe/Zurich", "W. Europe Standard Time"),

    // Indian Ocean
    ("Indian/Antananarivo", "E. Africa Standard Time"),
    ("Indian/Chagos", "Central Asia Standard Time"),
    ("Indian/Christmas", "SE Asia Standard Time"),
    ("Indian/Cocos", "Myanmar Standard Time"),
    ("Indian/Comoro", "E. Africa Standard Time"),
    ("Indian/Kerguelen", "West Asia Standard Time"),
    ("Indian/Mahe", "Mauritius Standard Time"),
    ("Indian/Maldives", "West Asia Standard Time"),
    ("Indian/Mauritius", "Mauritius Standard Time"),
    ("Indian/Mayotte", "E. Africa Standard Time"),
    ("Indian/Reunion", "Mauritius Standard Time"),

    // Pacific
    ("Pacific/Apia", "Samoa Standard Time"),
    ("Pacific/Auckland", "New Zealand Standard Time"),
    ("Pacific/Bougainville", "Bougainville Standard Time"),
    ("Pacific/Chatham", "Chatham Islands Standard Time"),
    ("Pacific/Chuuk", "West Pacific Standard Time"),
    ("Pacific/Easter", "Easter Island Standard Time"),
    ("Pacific/Efate", "Central Pacific Standard Time"),
    ("Pacific/Enderbury", "UTC+13"),
    ("Pacific/Fakaofo", "UTC+13"),
    ("Pacific/Fiji", "Fiji Standard Time"),
    ("Pacific/Funafuti", "UTC+12"),
    ("Pacific/Galapagos", "Central America Standard Time"),
    ("Pacific/Gambier", "UTC-09"),
    ("Pacific/Guadalcanal", "Central Pacific Standard Time"),
    ("Pacific/Guam", "West Pacific Standard Time"),
    ("Pacific/Honolulu", "Hawaiian Standard Time"),
    ("Pacific/Johnston", "Hawaiian Standard Time"),
    ("Pacific/Kanton", "UTC+13"),
    ("Pacific/Kiritimati", "Line Islands Standard Time"),
    ("Pacific/Kosrae", "Central Pacific Standard Time"),
    ("Pacific/Kwajalein", "UTC+12"),
    ("Pacific/Majuro", "UTC+12"),
    ("Pacific/Marquesas", "Marquesas Standard Time"),
    ("Pacific/Midway", "UTC-11"),
    ("Pacific/Nauru", "UTC+12"),
    ("Pacific/Niue", "UTC-11"),
    ("Pacific/Norfolk", "Norfolk Standard Time"),
    ("Pacific/Noumea", "Central Pacific Standard Time"),
    ("Pacific/Pago_Pago", "UTC-11"),
    ("Pacific/Palau", "Tokyo Standard Time"),
    ("Pacific/Pitcairn", "UTC-08"),
    ("Pacific/Pohnpei", "Central Pacific Standard Time"),
    ("Pacific/Ponape", "Central Pacific Standard Time"),
    ("Pacific/Port_Moresby", "West Pacific Standard Time"),
    ("Pacific/Rarotonga", "Hawaiian Standard Time"),
    ("Pacific/Saipan", "West Pacific Standard Time"),
    ("Pacific/Tahiti", "Hawaiian Standard Time"),
    ("Pacific/Tarawa", "UTC+12"),
    ("Pacific/Tongatapu", "Tonga Standard Time"),
    ("Pacific/Truk", "West Pacific Standard Time"),
    ("Pacific/Wake", "UTC+12"),
    ("Pacific/Wallis", "UTC+12"),

    // Common legacy single-word aliases
    ("Iran", "Iran Standard Time"),
    ("Turkey", "Turkey Standard Time"),
    ("Israel", "Israel Standard Time"),
    ("Egypt", "Egypt Standard Time"),
    ("Japan", "Tokyo Standard Time"),
    ("Hongkong", "China Standard Time"),
    ("Singapore", "Singapore Standard Time"),
    ("Poland", "Central European Standard Time"),
    ("Portugal", "GMT Standard Time"),
    ("GB", "GMT Standard Time"),
    ("GB-Eire", "GMT Standard Time"),
    ("Eire", "GMT Standard Time"),
    ("Iceland", "Greenwich Standard Time"),
    ("CET", "W. Europe Standard Time"),
    ("EET", "FLE Standard Time"),
    ("WET", "GMT Standard Time"),
    ("MET", "W. Europe Standard Time"),
    ("EST", "SA Pacific Standard Time"),
    ("EST5EDT", "Eastern Standard Time"),
    ("CST6CDT", "Central Standard Time"),
    ("MST7MDT", "Mountain Standard Time"),
    ("PST8PDT", "Pacific Standard Time"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_vpn_iana_timezones_to_windows() {
        for (iana, expected) in [
            ("America/New_York", "Eastern Standard Time"),
            ("America/Los_Angeles", "Pacific Standard Time"),
            ("America/Chicago", "Central Standard Time"),
            ("Europe/Berlin", "W. Europe Standard Time"),
            ("Europe/Amsterdam", "W. Europe Standard Time"),
            ("Europe/London", "GMT Standard Time"),
            ("Europe/Paris", "Romance Standard Time"),
            ("Europe/Istanbul", "Turkey Standard Time"),
            ("Europe/Helsinki", "FLE Standard Time"),
            ("Europe/Warsaw", "Central European Standard Time"),
            ("Asia/Tehran", "Iran Standard Time"),
            ("Asia/Dubai", "Arabian Standard Time"),
            ("Asia/Singapore", "Singapore Standard Time"),
            ("Asia/Tokyo", "Tokyo Standard Time"),
            ("Australia/Sydney", "AUS Eastern Standard Time"),
            ("UTC", "UTC"),
            ("Etc/GMT+5", "SA Pacific Standard Time"),
            ("Etc/GMT-3", "Arab Standard Time"),
        ] {
            assert_eq!(iana_to_windows(iana, None), Some(expected), "for {iana}");
        }
        // Unknown IANA falls back to UTC offset.
        assert_eq!(
            iana_to_windows("Mars/Olympus_Mons", Some(-18000)),
            Some("SA Pacific Standard Time")
        );
        assert_eq!(
            iana_to_windows("", Some(3600)),
            Some("W. Central Africa Standard Time")
        );
    }

    #[test]
    fn validates_iana_names_for_unix_tools() {
        assert!(is_valid_iana_name("America/New_York"));
        assert!(is_valid_iana_name("Europe/Berlin"));
        assert!(is_valid_iana_name("Etc/GMT+5"));
        assert!(!is_valid_iana_name(""));
        assert!(!is_valid_iana_name("../etc/passwd"));
        assert!(!is_valid_iana_name("-flag"));
        assert!(!is_valid_iana_name("Europe/Berlin; rm -rf /"));
    }

    #[cfg(windows)]
    #[test]
    fn every_mapped_windows_timezone_exists_on_windows() {
        use std::collections::HashSet;
        use std::os::windows::process::CommandExt;
        let output = std::process::Command::new("tzutil")
            .arg("/l")
            .creation_flags(0x0800_0000)
            .output()
            .expect("tzutil /l");
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        let valid: HashSet<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('('))
            .map(|l| l.to_ascii_lowercase())
            .collect();
        for (iana, win) in IANA_TO_WINDOWS {
            assert!(
                valid.contains(&win.to_ascii_lowercase()),
                "IANA '{iana}' maps to '{win}' which is not in `tzutil /l`"
            );
        }
    }
}
