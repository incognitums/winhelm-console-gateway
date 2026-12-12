#![windows_subsystem = "windows"]

mod dpapi;
mod supervisor;

use std::cell::RefCell;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::ptr;
use std::time::Instant;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleBitmap, CreateCompatibleDC, CreatePen, CreateSolidBrush, DeleteDC,
    DeleteObject, Ellipse, GetDC, ReleaseDC, SelectObject, PS_SOLID,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    HICON, HMENU, ICONINFO, IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTSIZE, LR_LOADFROMFILE,
    LoadIconW, LoadImageW, MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING,
    MF_UNCHECKED, MSG, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SetForegroundWindow, SetTimer, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu,
    ChangeWindowMessageFilterEx, MSGFLT_ALLOW, TranslateMessage, WM_APP, WM_COMMAND,
    WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_TIMER, WNDCLASSW, WS_POPUP,
};

const WM_TRAY_ICON: u32 = WM_APP + 1;
const TIMER_POLL_ID: usize = 1;

const IDM_OPEN_CONSOLE: usize = 1001;
const IDM_START_ALL: usize = 1002;
const IDM_STOP_ALL: usize = 1003;
const IDM_START_CORE: usize = 1004;
const IDM_STOP_CORE: usize = 1005;
const IDM_START_GW: usize = 1006;
const IDM_STOP_GW: usize = 1007;
const IDM_START_BRIDGES: usize = 1008;
const IDM_STOP_BRIDGES: usize = 1009;
const IDM_COPY_INVITE: usize = 1010;
const IDM_OPEN_CONFIG: usize = 1011;
const IDM_OPEN_LOGS: usize = 1012;
const IDM_TOGGLE_AUTOSTART: usize = 1013;
const IDM_TOGGLE_WATCHDOG: usize = 1014;
const IDM_EXIT: usize = 1099;

const IDM_COPY_CLIENT_ID_BASE: usize = 2000;
const IDM_COPY_CLIENT_SECRET_BASE: usize = 3000;

struct AppState {
    root: PathBuf,
    hwnd: HWND,
    msg_taskbar_created: u32,
    icon_stopped: HICON,
    icon_running: HICON,
    icon_added: bool,
    last_running: Option<bool>,
    watchdog_enabled: bool,
    desired_running: bool,
    last_heal: Instant,
    cached_clients: Vec<String>,
}

thread_local! {
    static STATE: RefCell<Option<AppState>> = const { RefCell::new(None) };
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_wide_slice(dst: &mut [u16], text: &str) {
    dst.fill(0);
    for (i, ch) in text.encode_utf16().take(dst.len().saturating_sub(1)).enumerate() {
        dst[i] = ch;
    }
}

fn create_dot_icon(r: u8, g: u8, b: u8) -> HICON {
    unsafe {
        let hdc_screen = GetDC(ptr::null_mut());
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        let hbm_color = CreateCompatibleBitmap(hdc_screen, 32, 32);
        let hbm_mask = CreateCompatibleBitmap(hdc_screen, 32, 32);

        let old_bm = SelectObject(hdc_mem, hbm_color as _);
        let color_ref = (r as u32) | ((g as u32) << 8) | ((b as u32) << 16);
        let brush = CreateSolidBrush(color_ref);
        let pen = CreatePen(PS_SOLID, 1, color_ref);
        let old_br = SelectObject(hdc_mem, brush as _);
        let old_pen = SelectObject(hdc_mem, pen as _);
        Ellipse(hdc_mem, 2, 2, 30, 30);
        SelectObject(hdc_mem, old_pen);
        SelectObject(hdc_mem, old_br);
        DeleteObject(pen as _);
        DeleteObject(brush as _);
        SelectObject(hdc_mem, old_bm);

        let mut info = ICONINFO {
            fIcon: 1,
            xHotspot: 16,
            yHotspot: 16,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&mut info);
        DeleteObject(hbm_color as _);
        DeleteObject(hbm_mask as _);
        DeleteDC(hdc_mem);
        ReleaseDC(ptr::null_mut(), hdc_screen);
        icon
    }
}

fn log_tray(root: &PathBuf, msg: &str) {
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(root.join("tray.log")) {
        let _ = writeln!(f, "{}", msg);
    }
}

fn load_tray_icons(root: &PathBuf) -> (HICON, HICON) {
    let embedded_ico = unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        LoadImageW(hinst, 1usize as *const u16, IMAGE_ICON, 16, 16, 0) as HICON
    };
    let ico_path = root.join("tray").join("winhelm.ico");
    let custom_ico = if !embedded_ico.is_null() {
        embedded_ico
    } else if ico_path.exists() {
        let w = to_wide(&ico_path.to_string_lossy());
        unsafe { LoadImageW(ptr::null_mut(), w.as_ptr(), IMAGE_ICON, 16, 16, LR_LOADFROMFILE) as HICON }
    } else {
        ptr::null_mut()
    };

    let running = if !custom_ico.is_null() {
        custom_ico
    } else {
        let dot = create_dot_icon(34, 197, 94);
        if !dot.is_null() {
            dot
        } else {
            unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) }
        }
    };

    let stopped = if !custom_ico.is_null() {
        custom_ico
    } else {
        let dot = create_dot_icon(148, 163, 184);
        if !dot.is_null() {
            dot
        } else {
            running
        }
    };

    log_tray(root, &format!("icons: embedded={:?} custom={:?} running={:?} stopped={:?}", embedded_ico, custom_ico, running, stopped));
    (stopped, running)
}

fn build_nid(hwnd: HWND, icon: HICON, tip: &str, balloon: Option<(&str, &str)>) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_ICON;
    nid.hIcon = icon;
    copy_wide_slice(&mut nid.szTip, tip);
    if let Some((title, msg)) = balloon {
        nid.uFlags |= NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        copy_wide_slice(&mut nid.szInfoTitle, title);
        copy_wide_slice(&mut nid.szInfo, msg);
    }
    nid
}

unsafe fn try_notify_icon(msg: u32, nid: &mut NOTIFYICONDATAW) -> (i32, u32) {
    let full_size = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    for sz in [full_size, 952u32, 936u32] {
        nid.cbSize = sz;
        let ok = Shell_NotifyIconW(msg, nid);
        if ok != 0 {
            return (ok, 0);
        }
    }
    nid.cbSize = full_size;
    (0, GetLastError())
}

unsafe fn ensure_tray_icon_added(state: &mut AppState, icon: HICON, tip: &str, balloon: Option<(&str, &str)>) {
    let mut nid = build_nid(state.hwnd, icon, tip, balloon);
    if !state.icon_added {
        let _ = try_notify_icon(NIM_DELETE, &mut nid);
        let (ok, err) = try_notify_icon(NIM_ADD, &mut nid);
        log_tray(&state.root, &format!("NIM_ADD ok={} last_err={} cbSize={} hwnd={:?} icon={:?}", ok, err, nid.cbSize, state.hwnd, icon));
        if ok != 0 {
            state.icon_added = true;
        }
    } else {
        let (mod_ok, _) = try_notify_icon(NIM_MODIFY, &mut nid);
        if mod_ok == 0 {
            let _ = try_notify_icon(NIM_DELETE, &mut nid);
            let (ok, err) = try_notify_icon(NIM_ADD, &mut nid);
            log_tray(&state.root, &format!("NIM_READD ok={} last_err={} cbSize={}", ok, err, nid.cbSize));
            if ok != 0 {
                state.icon_added = true;
            } else {
                state.icon_added = false;
            }
        }
    }
}

fn notify_balloon(state: &AppState, title: &str, msg: &str) {
    let icon = if state.last_running.unwrap_or(false) {
        state.icon_running
    } else {
        state.icon_stopped
    };
    let mut nid = build_nid(state.hwnd, icon, "WinHelm Supervisor & Tray", Some((title, msg)));
    unsafe {
        let _ = try_notify_icon(NIM_MODIFY, &mut nid);
    }
}

fn refresh_tray_status(state: &mut AppState) {
    if state.watchdog_enabled {
        supervisor::watchdog_heal(&state.root, state.desired_running, &mut state.last_heal);
    }
    let snap = supervisor::collect_snapshot(&state.root);
    let running = snap.core_up && snap.gateway_up;
    let tip = format!(
        "WinHelm — Core:{} Gw:{} Bridges:{} Grants:{}",
        if snap.core_up { "ON" } else { "OFF" },
        if snap.gateway_up { "ON" } else { "OFF" },
        if snap.bridges_up { "ON" } else { "OFF" },
        snap.active_grants
    );
    let icon = if running { state.icon_running } else { state.icon_stopped };
    unsafe {
        ensure_tray_icon_added(state, icon, &tip, None);
    }
    state.last_running = Some(running);
}

fn find_latest_invite_dpapi(root: &PathBuf) -> Option<PathBuf> {
    let entries = fs::read_dir(root).ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if name.starts_with("invite-") && name.ends_with(".dpapi") {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if best.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
                best = Some((mtime, path));
            }
        }
    }
    best.map(|(_, p)| p)
}

unsafe fn show_context_menu(hwnd: HWND, state: &mut AppState) {
    let snap = supervisor::collect_snapshot(&state.root);
    let hmenu: HMENU = CreatePopupMenu();
    if hmenu.is_null() {
        return;
    }

    let add_item = |menu: HMENU, id: usize, label: &str, enabled: bool, checked: Option<bool>| {
        let w = to_wide(label);
        let mut flags = MF_STRING;
        if !enabled {
            flags |= MF_GRAYED;
        }
        if let Some(c) = checked {
            flags |= if c { MF_CHECKED } else { MF_UNCHECKED };
        }
        AppendMenuW(menu, flags, id, w.as_ptr());
    };

    add_item(hmenu, IDM_OPEN_CONSOLE, "Open WinHelm Control Console", true, None);
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

    let status_line = format!(
        "Core:{} ({}) | Gw:{} ({}) | Admin:{}",
        if snap.core_up { "ON" } else { "OFF" },
        snap.core_port,
        if snap.gateway_up { "ON" } else { "OFF" },
        snap.gw_port,
        if snap.admin_up { "ON" } else { "OFF" },
    );
    add_item(hmenu, 0, &status_line, false, None);

    if !snap.bridge_summary.is_empty() {
        let br_line = format!(
            "Bridges: {} ({})",
            snap.bridge_summary,
            if snap.bridges_up { "ON" } else { "OFF" }
        );
        add_item(hmenu, 0, &br_line, false, None);
    }
    let grant_line = format!("Active OAuth Grants: {}", snap.active_grants);
    add_item(hmenu, 0, &grant_line, false, None);
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

    add_item(hmenu, IDM_START_ALL, "Start All Services (Core + Gateway + Bridges)", !(snap.core_up && snap.gateway_up), None);
    add_item(hmenu, IDM_STOP_ALL, "Stop All Services", snap.core_up || snap.gateway_up || snap.bridges_up, None);
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

    add_item(hmenu, IDM_START_CORE, "Start WinHelm Core (18790)", !snap.core_up, None);
    add_item(hmenu, IDM_STOP_CORE, "Stop WinHelm Core", snap.core_up, None);
    add_item(hmenu, IDM_START_GW, "Start Gateway (18788)", !snap.gateway_up, None);
    add_item(hmenu, IDM_STOP_GW, "Stop Gateway", snap.gateway_up, None);
    add_item(hmenu, IDM_START_BRIDGES, "Start Local Bridges", !snap.bridges_up && !snap.bridge_summary.is_empty(), None);
    add_item(hmenu, IDM_STOP_BRIDGES, "Stop Local Bridges", snap.bridges_up, None);
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

    // Copy submenu (Native DPAPI decryption — zero PowerShell/Node overhead!)
    let hcopy = CreatePopupMenu();
    state.cached_clients.clear();
    if snap.clients.is_empty() {
        add_item(hcopy, 0, "(no active OAuth client)", false, None);
    } else {
        for (idx, c) in snap.clients.iter().enumerate() {
            state.cached_clients.push(c.client_id.clone());
            let id_label = format!("Copy Client ID: {}", c.client_id);
            add_item(hcopy, IDM_COPY_CLIENT_ID_BASE + idx, &id_label, true, None);
            let dpapi_exists = state
                .root
                .join(format!("client-secret-{}.dpapi", c.client_id))
                .exists()
                || state.root.join("gemini-client-secret.dpapi").exists();
            if dpapi_exists {
                let sec_label = format!("Copy Client Secret (DPAPI): {}", c.client_id);
                add_item(hcopy, IDM_COPY_CLIENT_SECRET_BASE + idx, &sec_label, true, None);
            }
        }
        AppendMenuW(hcopy, MF_SEPARATOR, 0, ptr::null());
    }
    add_item(hcopy, IDM_COPY_INVITE, "Copy Latest Invite Code (DPAPI)", true, None);
    let w_copy = to_wide("Copy Credentials (DPAPI)");
    AppendMenuW(hmenu, MF_POPUP, hcopy as usize, w_copy.as_ptr());

    add_item(hmenu, IDM_OPEN_CONFIG, "Open config.json", true, None);
    add_item(hmenu, IDM_OPEN_LOGS, "Open gateway.stdout.log", true, None);
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

    add_item(
        hmenu,
        IDM_TOGGLE_WATCHDOG,
        "Self-Healing Supervisor Watchdog",
        true,
        Some(state.watchdog_enabled),
    );
    add_item(
        hmenu,
        IDM_TOGGLE_AUTOSTART,
        "Auto-Start on Windows Login",
        true,
        Some(supervisor::autostart_enabled()),
    );
    AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
    add_item(hmenu, IDM_EXIT, "Exit Tray (leave services running)", true, None);

    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(hmenu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, ptr::null());
    DestroyMenu(hmenu);
}

fn handle_command(cmd_id: usize, state: &mut AppState) {
    match cmd_id {
        IDM_OPEN_CONSOLE => {
            let msg = supervisor::open_console(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_START_ALL => {
            state.desired_running = true;
            let msg = supervisor::start_all(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_STOP_ALL => {
            state.desired_running = false;
            let msg = supervisor::stop_all(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_START_CORE => {
            let msg = supervisor::start_core(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_STOP_CORE => {
            state.desired_running = false;
            let msg = supervisor::stop_core(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_START_GW => {
            let msg = supervisor::start_gateway(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_STOP_GW => {
            state.desired_running = false;
            let msg = supervisor::stop_gateway(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_START_BRIDGES => {
            let msg = supervisor::start_bridges(&state.root);
            if !msg.is_empty() {
                notify_balloon(state, "WinHelm", &msg);
            }
        }
        IDM_STOP_BRIDGES => {
            let msg = supervisor::stop_bridges(&state.root);
            notify_balloon(state, "WinHelm", &msg);
        }
        IDM_COPY_INVITE => {
            if let Some(p) = find_latest_invite_dpapi(&state.root) {
                match dpapi::unprotect_hex_file(&p).and_then(|s| dpapi::set_clipboard_text(s.trim())) {
                    Ok(()) => notify_balloon(state, "Clipboard", "Latest invite code copied (DPAPI)."),
                    Err(e) => notify_balloon(state, "Clipboard Error", &e),
                }
            } else {
                notify_balloon(state, "Clipboard", "No invite-*.dpapi file found.");
            }
        }
        IDM_OPEN_CONFIG => {
            let _ = std::process::Command::new("notepad.exe")
                .arg(state.root.join("config.json"))
                .spawn();
        }
        IDM_OPEN_LOGS => {
            let _ = std::process::Command::new("notepad.exe")
                .arg(state.root.join("gateway.stdout.log"))
                .spawn();
        }
        IDM_TOGGLE_WATCHDOG => {
            state.watchdog_enabled = !state.watchdog_enabled;
            let msg = if state.watchdog_enabled {
                "Self-Healing Supervisor Watchdog: ON"
            } else {
                "Self-Healing Supervisor Watchdog: OFF"
            };
            notify_balloon(state, "Supervisor", msg);
        }
        IDM_TOGGLE_AUTOSTART => {
            let msg = supervisor::toggle_autostart();
            notify_balloon(state, "Auto-Start", &msg);
        }
        IDM_EXIT => unsafe {
            DestroyWindow(state.hwnd);
        },
        id if (IDM_COPY_CLIENT_ID_BASE..IDM_COPY_CLIENT_SECRET_BASE).contains(&id) => {
            let idx = id - IDM_COPY_CLIENT_ID_BASE;
            if let Some(cid) = state.cached_clients.get(idx) {
                match dpapi::set_clipboard_text(cid) {
                    Ok(()) => notify_balloon(state, "Clipboard", &format!("Client ID copied: {}", cid)),
                    Err(e) => notify_balloon(state, "Clipboard Error", &e),
                }
            }
        }
        id if id >= IDM_COPY_CLIENT_SECRET_BASE => {
            let idx = id - IDM_COPY_CLIENT_SECRET_BASE;
            if let Some(cid) = state.cached_clients.get(idx) {
                let specific = state.root.join(format!("client-secret-{}.dpapi", cid));
                let fallback = state.root.join("gemini-client-secret.dpapi");
                let target = if specific.exists() { specific } else { fallback };
                match dpapi::unprotect_hex_file(&target).and_then(|s| dpapi::set_clipboard_text(s.trim())) {
                    Ok(()) => notify_balloon(state, "Clipboard", &format!("Client secret copied: {}", cid)),
                    Err(e) => notify_balloon(state, "Clipboard Error", &e),
                }
            }
        }
        _ => {}
    }
    refresh_tray_status(state);
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY_ICON => {
            let event = (lparam as u32) & 0xFFFF;
            if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                STATE.with(|cell| {
                    if let Some(ref mut st) = *cell.borrow_mut() {
                        show_context_menu(hwnd, st);
                    }
                });
            } else if event == WM_LBUTTONDBLCLK {
                STATE.with(|cell| {
                    if let Some(ref mut st) = *cell.borrow_mut() {
                        let m = supervisor::open_console(&st.root);
                        notify_balloon(st, "WinHelm", &m);
                    }
                });
            }
            0
        }
        WM_COMMAND => {
            let cmd_id = (wparam & 0xFFFF) as usize;
            STATE.with(|cell| {
                if let Some(ref mut st) = *cell.borrow_mut() {
                    handle_command(cmd_id, st);
                }
            });
            0
        }
        WM_TIMER => {
            if wparam == TIMER_POLL_ID {
                STATE.with(|cell| {
                    if let Some(ref mut st) = *cell.borrow_mut() {
                        refresh_tray_status(st);
                    }
                });
            }
            0
        }
        WM_DESTROY => {
            STATE.with(|cell| {
                if let Some(ref st) = *cell.borrow() {
                    let nid = build_nid(hwnd, st.icon_stopped, "", None);
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    if !st.icon_stopped.is_null() {
                        DestroyIcon(st.icon_stopped);
                    }
                    if !st.icon_running.is_null() && st.icon_running != st.icon_stopped {
                        DestroyIcon(st.icon_running);
                    }
                }
            });
            PostQuitMessage(0);
            0
        }
        m => {
            let mut handled = false;
            STATE.with(|cell| {
                if let Some(ref mut st) = *cell.borrow_mut() {
                    if st.msg_taskbar_created != 0 && m == st.msg_taskbar_created {
                        st.icon_added = false;
                        refresh_tray_status(st);
                        handled = true;
                    }
                }
            });
            if handled { 0 } else { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = supervisor::resolve_root();

    if args.iter().any(|a| a == "--validate") {
        let snap = supervisor::collect_snapshot(&root);
        println!(
            "root={} core={}({}) gw={}({}) admin={}({}) bridges={} grants={} clients={}",
            root.display(),
            snap.core_up,
            snap.core_port,
            snap.gateway_up,
            snap.gw_port,
            snap.admin_up,
            snap.admin_port,
            snap.bridges_up,
            snap.active_grants,
            snap.clients.len()
        );
        return;
    }

    // Single-instance guard: if winhelm-tray.exe is already running, open the Control Console
    // instead of silently spawning duplicate background instances.
    let mutex_name = to_wide("Local\\WinHelmTraySupervisorMutex_v1");
    let hmutex = unsafe { CreateMutexW(ptr::null(), 1, mutex_name.as_ptr()) };
    if !hmutex.is_null() && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let _ = supervisor::open_console(&root);
        unsafe { CloseHandle(hmutex); }
        return;
    }

    if args.iter().any(|a| a == "--autostart-services") {
        let _ = supervisor::start_all(&root);
    }

    unsafe {
        let hinstance = GetModuleHandleW(ptr::null());
        let class_name = to_wide("WinHelmTraySupervisorWindow");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let taskbar_msg_name = to_wide("TaskbarCreated");
        let msg_taskbar_created = RegisterWindowMessageW(taskbar_msg_name.as_ptr());

        let title = to_wide("WinHelm Tray");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        );
        if hwnd.is_null() {
            return;
        }

        if msg_taskbar_created != 0 {
            ChangeWindowMessageFilterEx(hwnd, msg_taskbar_created, MSGFLT_ALLOW, ptr::null_mut());
        }
        ChangeWindowMessageFilterEx(hwnd, WM_TRAY_ICON, MSGFLT_ALLOW, ptr::null_mut());

        let (icon_stopped, icon_running) = load_tray_icons(&root);
        let initial_snap = supervisor::collect_snapshot(&root);
        let desired_running = initial_snap.core_up || initial_snap.gateway_up || args.iter().any(|a| a == "--autostart-services");
        let init_icon = if initial_snap.core_up && initial_snap.gateway_up { icon_running } else { icon_stopped };

        let mut app_state = AppState {
            root,
            hwnd,
            msg_taskbar_created,
            icon_stopped,
            icon_running,
            icon_added: false,
            last_running: None,
            watchdog_enabled: true,
            desired_running,
            last_heal: Instant::now(),
            cached_clients: Vec::new(),
        };
        ensure_tray_icon_added(
            &mut app_state,
            init_icon,
            "WinHelm Supervisor & Tray",
            Some(("WinHelm Tray (Rust)", "Native Tray & Self-Healing Supervisor is active.")),
        );

        STATE.with(|cell| {
            *cell.borrow_mut() = Some(app_state);
        });

        STATE.with(|cell| {
            if let Some(ref mut st) = *cell.borrow_mut() {
                refresh_tray_status(st);
            }
        });

        SetTimer(hwnd, TIMER_POLL_ID, 3000, None);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

