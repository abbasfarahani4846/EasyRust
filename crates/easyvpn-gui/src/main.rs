#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(target_os = "android"))]
fn load_app_icon() -> Option<eframe::egui::IconData> {
    let bytes = include_bytes!("../assets/icons/easyvpn.png");
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(eframe::egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

/// Preserve the original user's data directory when an elevated instance is
/// started via UAC with different administrator credentials (Windows would
/// otherwise resolve a different %APPDATA% and appear empty).
#[cfg(not(target_os = "android"))]
fn apply_data_dir_argument() {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--data-dir" {
            if let Some(path) = args.next() {
                if !path.is_empty() {
                    std::env::set_var("EASYVPN_HOME", path);
                }
            }
        } else if let Some(text) = arg.to_str() {
            if let Some(path) = text.strip_prefix("--data-dir=") {
                if !path.is_empty() {
                    std::env::set_var("EASYVPN_HOME", path);
                }
            }
        }
    }
}

#[cfg(not(target_os = "android"))]
fn main() -> eframe::Result<()> {
    use easyvpn_gui::{platform::DesktopPlatform, tray, window::WindowState};
    use eframe::egui;

    apply_data_dir_argument();
    easyvpn_core::diagnostics::install_panic_hook();
    // Single-instance handoff: wakes an existing tray/running window or
    // cleanly recovers if a previous instance was frozen.
    let _instance_guard = match tray::acquire_single_instance() {
        Some(guard) => guard,
        None => return Ok(()),
    };

    let state = WindowState::load();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(state.startup_size())
        .with_min_inner_size([300.0_f32, 190.0_f32])
        .with_resizable(true)
        .with_decorations(false)
        .with_transparent(true);
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }
    if let Some(position) = state.startup_position() {
        viewport = viewport.with_position(position);
    }
    if state.mini {
        viewport = viewport.with_always_on_top();
    }
    easyvpn_gui::run_app(
        eframe::NativeOptions {
            viewport,
            centered: state.startup_position().is_none(),
            ..Default::default()
        },
        Box::new(DesktopPlatform),
    )
}

#[cfg(target_os = "android")]
fn main() {}
