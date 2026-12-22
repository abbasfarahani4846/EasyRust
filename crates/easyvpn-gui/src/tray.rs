//! Native Windows system tray (notification area) icon & menu.
//!
//! Zero external dependencies: uses Win32 `Shell_NotifyIconW`, `CreateIconIndirect`,
//! and a dedicated hidden message window thread so closing (`X`) hides EasyVpn
//! cleanly into the system tray while keeping the VPN tunnel active.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Disconnected,
    Connecting,
    Connected,
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    ToggleConnect,
    Quit,
}

#[cfg(windows)]
mod imp {
    use super::{TrayAction, TrayStatus};
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread::{self, JoinHandle};

    const WM_DESTROY: u32 = 0x0002;
    const WM_CLOSE: u32 = 0x0010;
    const WM_NULL: u32 = 0x0000;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_CONTEXTMENU: u32 = 0x007B;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_UPDATE: u32 = WM_APP + 2;
    const WM_TRAY_EXIT: u32 = WM_APP + 3;
    const WM_TRAY_SHOW_EXISTING: u32 = WM_APP + 4;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    const ERROR_ALREADY_EXISTS: u32 = 183;

    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIM_DELETE: u32 = 0x0000_0002;

    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;

    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;

    const TPM_LEFTALIGN: u32 = 0x0000;
    const TPM_BOTTOMALIGN: u32 = 0x0020;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_NONOTIFY: u32 = 0x0080;
    const TPM_RETURNCMD: u32 = 0x0100;

    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;

    const ID_SHOW: u32 = 1001;
    const ID_TOGGLE: u32 = 1002;
    const ID_QUIT: u32 = 1003;

    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;

    #[repr(C)]
    struct WNDCLASSW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct MSG {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: POINT,
    }

    #[repr(C)]
    pub(super) struct NOTIFYICONDATAW {
        cb_size: u32,
        hwnd: isize,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: isize,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: [u32; 4],
        h_balloon_icon: isize,
    }

    #[repr(C)]
    struct BITMAPINFOHEADER {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BITMAPINFO {
        bmi_header: BITMAPINFOHEADER,
        bmi_colors: [u32; 1],
    }

    #[repr(C)]
    struct ICONINFO {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: isize,
        hbm_color: isize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(module_name: *const u16) -> isize;
        fn CreateMutexW(attrs: *const c_void, initial_owner: i32, name: *const u16) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn TerminateProcess(process: *mut c_void, exit_code: u32) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn QueryFullProcessImageNameW(
            process: *mut c_void,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(wnd_class: *const WNDCLASSW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *mut c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn GetMessageW(msg: *mut MSG, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const MSG) -> i32;
        fn DispatchMessageW(msg: *const MSG) -> isize;
        fn PostQuitMessage(exit_code: i32);
        fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn SendMessageTimeoutW(
            hwnd: isize,
            msg: u32,
            w_param: usize,
            l_param: isize,
            flags: u32,
            timeout_ms: u32,
            result: *mut usize,
        ) -> isize;
        fn RegisterWindowMessageW(string: *const u16) -> u32;
        fn CreatePopupMenu() -> isize;
        fn AppendMenuW(menu: isize, flags: u32, id_new_item: usize, new_item: *const u16) -> i32;
        fn SetMenuDefaultItem(menu: isize, item: u32, by_pos: u32) -> i32;
        fn TrackPopupMenuEx(
            menu: isize,
            flags: u32,
            x: i32,
            y: i32,
            hwnd: isize,
            lptpm: *const c_void,
        ) -> i32;
        fn DestroyMenu(menu: isize) -> i32;
        fn GetCursorPos(point: *mut POINT) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
        fn IsWindow(hwnd: isize) -> i32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> isize;
        fn GetWindowThreadProcessId(hwnd: isize, process_id: *mut u32) -> u32;
        fn EnumWindows(
            callback: unsafe extern "system" fn(isize, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn GetWindowTextW(hwnd: isize, text: *mut u16, max_count: i32) -> i32;
        fn CreateIconIndirect(icon_info: *const ICONINFO) -> isize;
        fn DestroyIcon(icon: isize) -> i32;
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateDIBSection(
            hdc: isize,
            pbmi: *const BITMAPINFO,
            usage: u32,
            ppv_bits: *mut *mut c_void,
            section: isize,
            offset: u32,
        ) -> isize;
        fn CreateBitmap(
            width: i32,
            height: i32,
            planes: u32,
            bit_count: u32,
            bits: *const c_void,
        ) -> isize;
        fn DeleteObject(obj: isize) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(message: u32, data: *mut NOTIFYICONDATAW) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn status_to_u8(s: TrayStatus) -> u8 {
        match s {
            TrayStatus::Disconnected => 0,
            TrayStatus::Connecting => 1,
            TrayStatus::Connected => 2,
            TrayStatus::Lost => 3,
        }
    }

    fn status_from_u8(v: u8) -> TrayStatus {
        match v {
            1 => TrayStatus::Connecting,
            2 => TrayStatus::Connected,
            3 => TrayStatus::Lost,
            _ => TrayStatus::Disconnected,
        }
    }

    struct SharedState {
        actions: Sender<TrayAction>,
        wake: Arc<dyn Fn() + Send + Sync>,
        status: AtomicU8,
        tooltip: Mutex<String>,
        main_hwnd: AtomicIsize,
        quit_requested: AtomicBool,
    }

    static SHARED: OnceLock<Mutex<Option<Arc<SharedState>>>> = OnceLock::new();
    static TASKBAR_CREATED_MSG: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(0);
    static ICONS: OnceLock<Mutex<[isize; 4]>> = OnceLock::new();

    fn shared_slot() -> &'static Mutex<Option<Arc<SharedState>>> {
        SHARED.get_or_init(|| Mutex::new(None))
    }

    fn icon_slot() -> &'static Mutex<[isize; 4]> {
        ICONS.get_or_init(|| Mutex::new([0; 4]))
    }

    fn create_status_icon(status: TrayStatus) -> isize {
        const SIZE: i32 = 32;
        // Sleek two-tone squircle gradient per connection state (top, bottom, glow)
        let (top, bot, glow): ((f32, f32, f32), (f32, f32, f32), (f32, f32, f32)) = match status {
            TrayStatus::Disconnected => ((35.0, 96.0, 236.0), (13.0, 27.0, 74.0), (12.0, 186.0, 242.0)),
            TrayStatus::Connecting => ((245.0, 158.0, 11.0), (146.0, 64.0, 14.0), (253.0, 224.0, 71.0)),
            TrayStatus::Connected => ((16.0, 185.0, 129.0), (6.0, 78.0, 59.0), (52.0, 211.0, 153.0)),
            TrayStatus::Lost => ((239.0, 68.0, 68.0), (127.0, 29.0, 29.0), (252.0, 165.0, 165.0)),
        };

        let mut pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
        let inv = 2.0_f32 / SIZE as f32;
        for y in 0..SIZE {
            for x in 0..SIZE {
                let u = (x as f32 + 0.5) * inv - 1.0;
                let v = (y as f32 + 0.5) * inv - 1.0;
                let idx = ((y * SIZE + x) * 4) as usize;

                // Smooth superellipse squircle matching the app icon
                let half = 0.90_f32;
                let sq = ((u.abs() / half).powf(4.6) + (v.abs() / half).powf(4.6)).powf(1.0 / 4.6);
                let d_sq = (sq - 1.0) * half;
                let alpha = (0.04 - d_sq).clamp(0.0, 0.08) / 0.08;
                if alpha <= 0.0 {
                    continue;
                }

                let gt = ((v + 0.9) / 1.8).clamp(0.0, 1.0);
                let mut pr = top.0 + (bot.0 - top.0) * gt;
                let mut pg = top.1 + (bot.1 - top.1) * gt;
                let mut pb = top.2 + (bot.2 - top.2) * gt;

                let gd = ((u - 0.45).powi(2) + (v + 0.50).powi(2)).sqrt();
                let g = (-gd * gd * 2.2).exp() * 0.45;
                pr += (glow.0 - pr) * g;
                pg += (glow.1 - pg) * g;
                pb += (glow.2 - pb) * g;

                // Minimalist crisp power glyph in center
                let dist = (u * u + (v - 0.04).powi(2)).sqrt();
                let ring = (dist - 0.46).abs() <= 0.105 && !(v < -0.08 && u.abs() < 0.22);
                let stem = u.abs() <= 0.105 && v >= -0.52 && v <= 0.05;
                if ring || stem {
                    pr = 248.0;
                    pg = 252.0;
                    pb = 255.0;
                }

                let a = (alpha * 255.0).round() as u8;
                let af = a as f32 / 255.0;
                pixels[idx] = (pb.clamp(0.0, 255.0) * af) as u8;
                pixels[idx + 1] = (pg.clamp(0.0, 255.0) * af) as u8;
                pixels[idx + 2] = (pr.clamp(0.0, 255.0) * af) as u8;
                pixels[idx + 3] = a;
            }
        }

        unsafe {
            let mut bmi: BITMAPINFO = zeroed();
            bmi.bmi_header.bi_size = size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmi_header.bi_width = SIZE;
            bmi.bmi_header.bi_height = -SIZE; // top-down
            bmi.bmi_header.bi_planes = 1;
            bmi.bmi_header.bi_bit_count = 32;
            bmi.bmi_header.bi_compression = BI_RGB;

            let hdc = GetDC(0);
            let mut bits: *mut c_void = null_mut();
            let hbm_color = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
            ReleaseDC(0, hdc);
            if hbm_color == 0 || bits.is_null() {
                return 0;
            }
            std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u8, pixels.len());

            // Empty 1-bpp mask bitmap; alpha channel in hbm_color provides transparency.
            let mask_bytes = vec![0u8; ((SIZE * SIZE) / 8) as usize];
            let hbm_mask = CreateBitmap(SIZE, SIZE, 1, 1, mask_bytes.as_ptr() as *const c_void);
            if hbm_mask == 0 {
                DeleteObject(hbm_color);
                return 0;
            }
            let info = ICONINFO {
                f_icon: 1,
                x_hotspot: 0,
                y_hotspot: 0,
                hbm_mask,
                hbm_color,
            };
            let hicon = CreateIconIndirect(&info);
            DeleteObject(hbm_color);
            DeleteObject(hbm_mask);
            hicon
        }
    }

    fn build_nid(hwnd: isize, status: TrayStatus, tooltip: &str) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
        nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hwnd = hwnd;
        nid.u_id = 1;
        nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.u_callback_message = WM_TRAY_CALLBACK;
        let icons = icon_slot().lock().unwrap_or_else(|e| e.into_inner());
        nid.h_icon = icons[status_to_u8(status) as usize];
        let tip: Vec<u16> = tooltip.encode_utf16().take(127).collect();
        for (i, &ch) in tip.iter().enumerate() {
            nid.sz_tip[i] = ch;
        }
        nid
    }

    fn trigger_show(state: &SharedState) {
        let main = state.main_hwnd.load(Ordering::Acquire);
        if main != 0 {
            unsafe {
                if IsWindow(main) != 0 {
                    ShowWindow(main, SW_SHOW);
                    ShowWindow(main, SW_RESTORE);
                    SetForegroundWindow(main);
                }
            }
        }
        let _ = state.actions.send(TrayAction::Show);
        (state.wake)();
    }

    fn trigger_quit(state: &SharedState) {
        state.quit_requested.store(true, Ordering::Release);
        let _ = state.actions.send(TrayAction::Quit);
        let main = state.main_hwnd.load(Ordering::Acquire);
        if main != 0 {
            unsafe {
                if IsWindow(main) != 0 {
                    // Posting WM_CLOSE wakes eframe/winit even when the window is hidden.
                    PostMessageW(main, WM_CLOSE, 0, 0);
                }
            }
        }
        (state.wake)();
    }

    fn show_context_menu(tray_hwnd: isize, state: &SharedState) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu == 0 {
                return;
            }
            let show_label = wide("Show EasyVpn");
            let status = status_from_u8(state.status.load(Ordering::Acquire));
            let toggle_label = wide(match status {
                TrayStatus::Disconnected => "Connect",
                TrayStatus::Connecting => "Cancel Connecting",
                TrayStatus::Connected | TrayStatus::Lost => "Disconnect",
            });
            let quit_label = wide("Quit EasyVpn");

            AppendMenuW(menu, MF_STRING, ID_SHOW as usize, show_label.as_ptr());
            SetMenuDefaultItem(menu, ID_SHOW, 0);
            AppendMenuW(menu, MF_STRING, ID_TOGGLE as usize, toggle_label.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, ID_QUIT as usize, quit_label.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(tray_hwnd);
            let cmd = TrackPopupMenuEx(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
                pt.x,
                pt.y,
                tray_hwnd,
                null(),
            ) as u32;
            PostMessageW(tray_hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);

            match cmd {
                ID_SHOW => trigger_show(state),
                ID_TOGGLE => {
                    let main = state.main_hwnd.load(Ordering::Acquire);
                    if main != 0 && IsWindow(main) != 0 && IsWindowVisible(main) == 0 {
                        // Hidden Win32 windows do not receive WM_PAINT; bring the
                        // window up so eframe processes the toggle immediately.
                        ShowWindow(main, SW_SHOW);
                        ShowWindow(main, SW_RESTORE);
                        SetForegroundWindow(main);
                    }
                    let _ = state.actions.send(TrayAction::ToggleConnect);
                    (state.wake)();
                }
                ID_QUIT => trigger_quit(state),
                _ => {}
            }
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        let taskbar_msg = TASKBAR_CREATED_MSG.load(Ordering::Acquire);
        if taskbar_msg != 0 && msg == taskbar_msg {
            let state = shared_slot().lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(state) = state {
                let status = status_from_u8(state.status.load(Ordering::Acquire));
                let tip = state.tooltip.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let mut nid = build_nid(hwnd, status, &tip);
                Shell_NotifyIconW(NIM_ADD, &mut nid);
            }
            return 0;
        }
        match msg {
            WM_TRAY_CALLBACK => {
                let event = (l_param as u32) & 0xFFFF;
                let state = shared_slot().lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(state) = state {
                    match event {
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => trigger_show(&state),
                        WM_RBUTTONUP | WM_CONTEXTMENU => show_context_menu(hwnd, &state),
                        _ => {}
                    }
                }
                0
            }
            WM_TRAY_UPDATE => {
                let state = shared_slot().lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(state) = state {
                    let status = status_from_u8(state.status.load(Ordering::Acquire));
                    let tip = state.tooltip.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let mut nid = build_nid(hwnd, status, &tip);
                    Shell_NotifyIconW(NIM_MODIFY, &mut nid);
                }
                0
            }
            WM_TRAY_EXIT => {
                let mut nid: NOTIFYICONDATAW = zeroed();
                nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
                nid.hwnd = hwnd;
                nid.u_id = 1;
                Shell_NotifyIconW(NIM_DELETE, &mut nid);
                DestroyWindow(hwnd);
                0
            }
            WM_TRAY_SHOW_EXISTING => {
                let state = shared_slot().lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(state) = state {
                    trigger_show(&state);
                    return 1;
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    struct EnumTarget {
        pid: u32,
        found: isize,
    }

    unsafe extern "system" fn enum_find_main(hwnd: isize, l_param: isize) -> i32 {
        let target = &mut *(l_param as *mut EnumTarget);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != target.pid {
            return 1;
        }
        let mut buf = [0u16; 64];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            if title == "EasyVpn" {
                target.found = hwnd;
                return 0;
            }
        }
        1
    }

    fn find_process_main_window() -> isize {
        unsafe {
            let title = wide("EasyVpn");
            let direct = FindWindowW(null(), title.as_ptr());
            if direct != 0 {
                let mut pid = 0u32;
                GetWindowThreadProcessId(direct, &mut pid);
                if pid == std::process::id() {
                    return direct;
                }
            }
            let mut target = EnumTarget {
                pid: std::process::id(),
                found: 0,
            };
            EnumWindows(enum_find_main, (&mut target as *mut EnumTarget) as isize);
            target.found
        }
    }

    pub struct SingleInstanceGuard(*mut c_void);

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
                self.0 = null_mut();
            }
        }
    }

    fn terminate_hung_other_gui_instances() {
        let Ok(my_exe) = std::env::current_exe().and_then(|p| p.canonicalize()) else {
            return;
        };
        let me = std::process::id();
        unsafe {
            let snap = CreateToolhelp32Snapshot(0x0000_0002, 0);
            if snap.is_null() || snap as isize == -1 {
                return;
            }
            let mut entry: ProcessEntry32W = zeroed();
            entry.dw_size = size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32_process_id;
                    if pid != 0 && pid != me {
                        let proc = OpenProcess(0x1001, 0, pid);
                        if !proc.is_null() {
                            let mut buf = vec![0u16; 32768];
                            let mut len = buf.len() as u32;
                            if QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut len) != 0 {
                                buf.truncate(len as usize);
                                let path = std::path::PathBuf::from(
                                    <std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(&buf),
                                );
                                if path.canonicalize().is_ok_and(|p| p == my_exe) {
                                    TerminateProcess(proc, 1);
                                }
                            }
                            CloseHandle(proc);
                        }
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        easyvpn_core::core::reclaim_stale_cores();
        thread::sleep(std::time::Duration::from_millis(250));
    }

    /// Ensures only one EasyVpn GUI instance runs at a time.
    /// - If another healthy instance is already running (even minimized in tray),
    ///   brings it to the foreground and returns `None` so this process exits.
    /// - If the previous instance is hung/unresponsive, cleanly terminates it,
    ///   reclaims stale cores/tunnels, and returns `Some(guard)` to take over.
    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        let takeover = std::env::args().any(|arg| arg == "--takeover");
        let name = wide("Local\\EasyVpnSingleInstanceMutex");
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Some(SingleInstanceGuard(null_mut()));
        }
        let already = unsafe { GetLastError() == ERROR_ALREADY_EXISTS };
        if !already {
            return Some(SingleInstanceGuard(handle));
        }
        if takeover {
            // Admin elevation / self-update restart: let the old instance finish exiting,
            // and force-reclaim if it lingers.
            unsafe { CloseHandle(handle) };
            for _ in 0..15 {
                thread::sleep(std::time::Duration::from_millis(100));
                let retry = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
                if !retry.is_null() && unsafe { GetLastError() != ERROR_ALREADY_EXISTS } {
                    return Some(SingleInstanceGuard(retry));
                }
                if !retry.is_null() {
                    unsafe { CloseHandle(retry) };
                }
            }
            terminate_hung_other_gui_instances();
            let fresh = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
            return Some(SingleInstanceGuard(fresh));
        }

        // Another instance holds the mutex — try to wake it via its tray window.
        let tray_class = wide("EasyVpnTrayHiddenWindow");
        let existing_tray = unsafe { FindWindowW(tray_class.as_ptr(), null()) };
        if existing_tray != 0 {
            let mut result: usize = 0;
            let ok = unsafe {
                SendMessageTimeoutW(
                    existing_tray,
                    WM_TRAY_SHOW_EXISTING,
                    0,
                    0,
                    SMTO_ABORTIFHUNG,
                    2000,
                    &mut result,
                )
            };
            if ok != 0 && result == 1 {
                unsafe { CloseHandle(handle) };
                return None;
            }
        } else {
            // Maybe still starting up without tray window yet: try finding main window.
            let title = wide("EasyVpn");
            let main_win = unsafe { FindWindowW(null(), title.as_ptr()) };
            if main_win != 0 {
                let mut pid = 0u32;
                unsafe { GetWindowThreadProcessId(main_win, &mut pid) };
                if pid != 0 && pid != std::process::id() {
                    let mut result: usize = 0;
                    let responsive = unsafe {
                        SendMessageTimeoutW(
                            main_win,
                            WM_NULL,
                            0,
                            0,
                            SMTO_ABORTIFHUNG,
                            1500,
                            &mut result,
                        )
                    };
                    if responsive != 0 {
                        unsafe {
                            ShowWindow(main_win, SW_SHOW);
                            ShowWindow(main_win, SW_RESTORE);
                            SetForegroundWindow(main_win);
                            CloseHandle(handle);
                        }
                        return None;
                    }
                }
            }
        }

        // Previous instance is hung or zombie — terminate it and take over cleanly.
        unsafe { CloseHandle(handle) };
        terminate_hung_other_gui_instances();
        let fresh = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        Some(SingleInstanceGuard(fresh))
    }

    pub struct TrayIcon {
        tray_hwnd: isize,
        shared: Arc<SharedState>,
        actions: Receiver<TrayAction>,
        thread: Option<JoinHandle<()>>,
        last_status: Mutex<(TrayStatus, String)>,
    }

    impl TrayIcon {
        pub fn start(wake: Arc<dyn Fn() + Send + Sync>) -> Option<Self> {
            let (action_tx, action_rx) = mpsc::channel();
            let shared = Arc::new(SharedState {
                actions: action_tx,
                wake,
                status: AtomicU8::new(status_to_u8(TrayStatus::Disconnected)),
                tooltip: Mutex::new("EasyVpn — Disconnected".into()),
                main_hwnd: AtomicIsize::new(0),
                quit_requested: AtomicBool::new(false),
            });
            *shared_slot().lock().unwrap_or_else(|e| e.into_inner()) = Some(shared.clone());

            let (ready_tx, ready_rx) = mpsc::channel::<isize>();
            let handle = thread::Builder::new()
                .name("easyvpn-tray".into())
                .spawn(move || unsafe {
                    let mut icons = icon_slot().lock().unwrap_or_else(|e| e.into_inner());
                    icons[0] = create_status_icon(TrayStatus::Disconnected);
                    icons[1] = create_status_icon(TrayStatus::Connecting);
                    icons[2] = create_status_icon(TrayStatus::Connected);
                    icons[3] = create_status_icon(TrayStatus::Lost);
                    drop(icons);

                    let tb_name = wide("TaskbarCreated");
                    TASKBAR_CREATED_MSG.store(RegisterWindowMessageW(tb_name.as_ptr()), Ordering::Release);

                    let hinstance = GetModuleHandleW(null());
                    let class_name = wide("EasyVpnTrayHiddenWindow");
                    let wc = WNDCLASSW {
                        style: 0,
                        lpfn_wnd_proc: wnd_proc,
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: hinstance,
                        h_icon: 0,
                        h_cursor: 0,
                        hbr_background: 0,
                        lpsz_menu_name: null(),
                        lpsz_class_name: class_name.as_ptr(),
                    };
                    RegisterClassW(&wc);

                    let title = wide("EasyVpnTray");
                    let hwnd = CreateWindowExW(
                        0,
                        class_name.as_ptr(),
                        title.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        hinstance,
                        null_mut(),
                    );
                    if hwnd == 0 {
                        let _ = ready_tx.send(0);
                        return;
                    }
                    let mut nid = build_nid(hwnd, TrayStatus::Disconnected, "EasyVpn — Disconnected");
                    let added = Shell_NotifyIconW(NIM_ADD, &mut nid);
                    let _ = ready_tx.send(if added != 0 { hwnd } else { 0 });
                    if added == 0 {
                        DestroyWindow(hwnd);
                        return;
                    }

                    let mut msg: MSG = zeroed();
                    while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }

                    let mut icons = icon_slot().lock().unwrap_or_else(|e| e.into_inner());
                    for icon in icons.iter_mut() {
                        if *icon != 0 {
                            DestroyIcon(*icon);
                            *icon = 0;
                        }
                    }
                })
                .ok()?;

            let tray_hwnd = ready_rx.recv().ok().unwrap_or(0);
            if tray_hwnd == 0 {
                let _ = handle.join();
                return None;
            }
            Some(Self {
                tray_hwnd,
                shared,
                actions: action_rx,
                thread: Some(handle),
                last_status: Mutex::new((TrayStatus::Disconnected, "EasyVpn — Disconnected".into())),
            })
        }

        pub fn capture_main_window(&self) {
            let current = self.shared.main_hwnd.load(Ordering::Acquire);
            if current != 0 && unsafe { IsWindow(current) } != 0 {
                return;
            }
            let hwnd = find_process_main_window();
            if hwnd != 0 {
                self.shared.main_hwnd.store(hwnd, Ordering::Release);
            }
        }

        pub fn hide_main_window(&self) -> bool {
            self.capture_main_window();
            let hwnd = self.shared.main_hwnd.load(Ordering::Acquire);
            if hwnd != 0 && unsafe { IsWindow(hwnd) } != 0 {
                unsafe { ShowWindow(hwnd, SW_HIDE) };
                true
            } else {
                false
            }
        }

        pub fn show_main_window(&self) {
            self.capture_main_window();
            let hwnd = self.shared.main_hwnd.load(Ordering::Acquire);
            if hwnd != 0 && unsafe { IsWindow(hwnd) } != 0 {
                unsafe {
                    ShowWindow(hwnd, SW_SHOW);
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
            }
        }

        pub fn quit_requested(&self) -> bool {
            self.shared.quit_requested.load(Ordering::Acquire)
        }

        pub fn poll(&self) -> Option<TrayAction> {
            self.actions.try_recv().ok()
        }

        pub fn update(&self, status: TrayStatus, tooltip: &str) {
            let mut last = self.last_status.lock().unwrap_or_else(|e| e.into_inner());
            if last.0 == status && last.1 == tooltip {
                return;
            }
            last.0 = status;
            last.1 = tooltip.to_owned();
            drop(last);

            self.shared.status.store(status_to_u8(status), Ordering::Release);
            *self.shared.tooltip.lock().unwrap_or_else(|e| e.into_inner()) = tooltip.to_owned();
            unsafe {
                PostMessageW(self.tray_hwnd, WM_TRAY_UPDATE, 0, 0);
            }
        }
    }

    impl Drop for TrayIcon {
        fn drop(&mut self) {
            if self.tray_hwnd != 0 {
                unsafe {
                    PostMessageW(self.tray_hwnd, WM_TRAY_EXIT, 0, 0);
                }
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
            *shared_slot().lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn notifyicondata_size_matches_win32_v4() {
            #[cfg(target_pointer_width = "64")]
            assert_eq!(size_of::<NOTIFYICONDATAW>(), 976);
            #[cfg(target_pointer_width = "32")]
            assert_eq!(size_of::<NOTIFYICONDATAW>(), 956);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{TrayAction, TrayStatus};
    use std::sync::Arc;

    pub struct SingleInstanceGuard;

    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        Some(SingleInstanceGuard)
    }

    pub struct TrayIcon;

    impl TrayIcon {
        pub fn start(_wake: Arc<dyn Fn() + Send + Sync>) -> Option<Self> {
            None
        }
        pub fn capture_main_window(&self) {}
        pub fn hide_main_window(&self) -> bool {
            false
        }
        pub fn show_main_window(&self) {}
        pub fn quit_requested(&self) -> bool {
            false
        }
        pub fn poll(&self) -> Option<TrayAction> {
            None
        }
        pub fn update(&self, _status: TrayStatus, _tooltip: &str) {}
    }
}

pub use imp::{acquire_single_instance, SingleInstanceGuard, TrayIcon};
