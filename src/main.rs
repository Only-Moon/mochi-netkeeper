#![windows_subsystem = "windows"]
//! Mochi - tiny std-only native Win32 launcher for the author's
//! maintenance scripts (v2: native rewrite).
//!
//! Format follows komo (WaitForMeKomorebi): one frameless, custom-painted
//! window - no WebView2, no Electron, no crates. Every action runs natively
//! in Rust (ipconfig, registry, netsh, plain HTTP to AdGuard/Porkbun/Gotify,
//! UDP DNS probe); no PowerShell is spawned.
//! No secrets in the app: the .env file is read locally, values never logged.

use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

type HWND = *mut c_void;
type HINSTANCE = *mut c_void;
type HANDLE = *mut c_void;
type HRESULT = i32;
const S_OK: HRESULT = 0;
const E_NOINTERFACE: HRESULT = -2147461262;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_ABANDONED: u32 = 0x80;
const WAIT_TIMEOUT: u32 = 0x102;
const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;
const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_TIMER: u32 = 0x0113;
const SW_SHOWNORMAL: i32 = 1;
const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const WM_KEYDOWN: u32 = 0x0100;
const WM_TRAYICON: u32 = 0x0401;
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_NULL: u32 = 0x0000;
const WM_COMMAND: u32 = 0x0111;
const WM_SETFONT: u32 = 0x0030;
const LB_ADDSTRING: u32 = 0x0180;
const LB_RESETCONTENT: u32 = 0x0184;
const LB_GETCURSEL: u32 = 0x0188;
const LB_GETTEXT: u32 = 0x0189;
const WS_OVERLAPPED: u32 = 0x0000_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const ES_AUTOHSCROLL: u32 = 0x0080;
const LBS_NOTIFY: u32 = 0x0001;
const NIM_ADD: u32 = 0;
const NIM_MODIFY: u32 = 1;
const NIM_DELETE: u32 = 2;
const NIF_MESSAGE: u32 = 0x1;
const NIF_ICON: u32 = 0x2;
const NIF_TIP: u32 = 0x4;
const NIF_INFO: u32 = 0x10;
const TIMER_ID: usize = 1;

#[repr(C)]
#[derive(Default)]
struct Size {
    cx: i32,
    cy: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
struct WNDCLASSEXW {
    size: u32,
    style: u32,
    lpfn_wnd_proc: usize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: *mut c_void,
    h_icon: *mut c_void,
    h_cursor: *mut c_void,
    hbr_background: *mut c_void,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: *mut c_void,
}

#[repr(C)]
struct MSG {
    hwnd: *mut c_void,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
    l_private: u32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegisterClassExW(wcx: *const WNDCLASSEXW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: HWND,
        menu: *mut c_void,
        instance: *mut c_void,
        param: *mut c_void,
    ) -> HWND;
    fn DefWindowProcW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn GetMessageW(msg: *mut MSG, hwnd: HWND, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const MSG) -> i32;
    fn DispatchMessageW(msg: *const MSG) -> isize;
    fn PostQuitMessage(exit_code: i32);
    fn LoadCursorW(instance: *mut c_void, name: *const u16) -> *mut c_void;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn SetTimer(hwnd: HWND, id: usize, elapse: u32, proc: *mut c_void) -> usize;
    fn KillTimer(hwnd: HWND, id: usize) -> i32;
    fn ShowWindow(hwnd: HWND, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: HWND) -> i32;
    fn GetClientRect(hwnd: HWND, rect: *mut RECT) -> i32;
    fn MessageBoxW(hwnd: HWND, text: *const u16, caption: *const u16, typ: u32) -> i32;
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn RegOpenKeyExW(
        key: *mut c_void,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut *mut c_void,
    ) -> i32;
    fn RegEnumKeyExW(
        key: *mut c_void,
        index: u32,
        name: *mut u16,
        name_len: *mut u32,
        reserved: *mut u32,
        class: *mut u16,
        class_len: *mut u32,
        last_write: *mut i64,
    ) -> i32;
    fn RegQueryValueExW(
        key: *mut c_void,
        value_name: *const u16,
        reserved: *mut u32,
        value_type: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegCloseKey(key: *mut c_void) -> i32;
    fn RegCreateKeyExW(
        key: *mut c_void,
        subkey: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam: u32,
        security: *mut c_void,
        result: *mut *mut c_void,
        disposition: *mut u32,
    ) -> i32;
    fn RegSetValueExW(
        key: *mut c_void,
        value_name: *const u16,
        reserved: u32,
        ty: u32,
        data: *const u8,
        len: u32,
    ) -> i32;
    fn RegDeleteKeyW(key: *mut c_void, subkey: *const u16) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn CreateMutexW(attrs: *mut c_void, initial_owner: i32, name: *const u16) -> *mut c_void;
    fn ReleaseMutex(mutex: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        job: *mut c_void,
        info_class: u32,
        info: *const c_void,
        len: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn ResumeThread(thread: *mut c_void) -> u32;
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> *mut c_void;
    fn Thread32First(snapshot: *mut c_void, entry: *mut ThreadEntry32) -> i32;
    fn Thread32Next(snapshot: *mut c_void, entry: *mut ThreadEntry32) -> i32;
    fn OpenThread(desired_access: u32, inherit_handle: i32, thread_id: u32) -> *mut c_void;
}

#[repr(C)]
struct ThreadEntry32 {
    size: u32,
    cnt_usage: u32,
    thread_id: u32,
    owner_process_id: u32,
    base_pri: i32,
    delta_pri: i32,
    flags: u32,
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: HWND,
        op: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
}


#[link(name = "user32")]
unsafe extern "system" {
    fn ReleaseCapture() -> i32;
    fn SendMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn PostMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn LoadImageW(hinst: HINSTANCE, lpszname: *const u16, utype: u32, cxdesired: i32, cydesired: i32, fu_load: u32) -> HANDLE;
    fn SetProcessDpiAwarenessContext(ctx: *mut c_void) -> i32;
    fn GetDpiForSystem() -> u32;
    fn GetDpiForWindow(hwnd: HWND) -> u32;
    fn SetWindowPos(hwnd: HWND, after: *mut c_void, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
    fn SetCursor(cursor: *mut c_void) -> *mut c_void;
    fn RegisterWindowMessageW(name: *const u16) -> u32;
    fn DestroyWindow(hwnd: HWND) -> i32;
    fn GetDlgItem(hwnd: HWND, id: usize) -> HWND;
    fn SetWindowTextW(hwnd: HWND, text: *const u16) -> i32;
    fn GetWindowTextW(hwnd: HWND, buf: *mut u16, len: i32) -> i32;
    fn GetWindowTextLengthW(hwnd: HWND) -> i32;
    fn IsWindow(hwnd: HWND) -> i32;
    fn SetFocus(hwnd: HWND) -> HWND;
    fn GetWindowRect(hwnd: HWND, rect: *mut RECT) -> i32;
    fn GetCursorPos(pt: *mut POINT) -> i32;
    fn ScreenToClient(hwnd: HWND, pt: *mut POINT) -> i32;
}

unsafe extern "system" {
    fn IsWindowVisible(hwnd: HWND) -> i32;
    fn SetForegroundWindow(hwnd: HWND) -> i32;
    fn CreatePopupMenu() -> *mut c_void;
    fn AppendMenuW(menu: *mut c_void, flags: u32, item: usize, text: *const u16) -> i32;
    fn TrackPopupMenu(menu: *mut c_void, flags: u32, x: i32, y: i32, reserved: i32, hwnd: HWND, rect: *const RECT) -> u32;
    fn DestroyMenu(menu: *mut c_void) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn Shell_NotifyIconW(msg: u32, data: *mut NotifyIconDataW) -> i32;
}

// mingw-w64 here ships no dwmapi import library, so resolve the call at
// runtime. Absent on pre-Win11, where rounded corners are simply skipped.
unsafe fn set_round_corners(hwnd: HWND) { unsafe {
    let lib = LoadLibraryW(wide("dwmapi.dll").as_ptr());
    if lib.is_null() {
        return;
    }
    let sym = GetProcAddress(lib, b"DwmSetWindowAttribute\0".as_ptr());
    if sym.is_null() {
        FreeLibrary(lib);
        return;
    }
    type F = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
    let f: F = std::mem::transmute(sym);
    let round = DWMWCP_ROUND;
    f(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        &round as *const i32 as *const c_void,
        std::mem::size_of::<i32>() as u32,
    );
    // Called once at startup; release the module again.
    FreeLibrary(lib);
}}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// Debug trace is opt-in (DMC_NETAPP_DEBUG=1) plus always on for the headless
// --fixports/--fixdns runs, so normal use never grows a log file in %TEMP%.
fn dbglog(msg: &str) {
    use std::io::Write;
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    let on = *ENABLED.get_or_init(|| {
        std::env::var_os("DMC_NETAPP_DEBUG").is_some()
            || std::env::args().any(|a| a == "--fixports" || a == "--fixdns" || a == "--revertdns" || a == "--ddns" || a == "--watcher" || a == "--event-watcher" || a == "--poll-watcher")
    });
    if !on {
        return;
    }
    let path = std::env::temp_dir().join("mochi-debug.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{secs}] {msg}");
    }
}


// Long-lived statics must survive a poisoned lock (a panic while held) on
// the UI/timer paths: recover the guard instead of unwrapping into a panic.
fn lock_or_recover<'a, T>(m: &'a Mutex<T>) -> MutexGuard<'a, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

static HWND_MAIN: Mutex<usize> = Mutex::new(0);
static BUSY_WARNED: AtomicBool = AtomicBool::new(false);
static FORCE_CLOSE: AtomicBool = AtomicBool::new(false);
static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);


// ---------- app state / messaging ----------
enum Msg {
    Log(String),
    Done(u64, i32),
    Status(Status),
}

#[derive(Default, Clone)]
struct Status {
    lan: String,
    wsl: String,
    dns: String,
    nrpt: String,
    record_host: String,
    portproxy_ok: bool,
}

static TX: Mutex<Option<Sender<Msg>>> = Mutex::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);
static BUSY_SINCE: Mutex<Option<Instant>> = Mutex::new(None);
static ACTION_GEN: AtomicU64 = AtomicU64::new(0);
static CURRENT_GEN: AtomicU64 = AtomicU64::new(0);
static REFRESHING: AtomicBool = AtomicBool::new(false);
static LAST_LABEL: Mutex<String> = Mutex::new(String::new());
// ---------- native Win32 GUI (v2: custom-painted, zero crates) ----------
// One frameless window, everything owner-drawn with GDI: komo maroon
// palette, pixel cat, health pill, six status tiles, action buttons, and a
// streaming activity pane. No WebView2, no JS bridge - the Msg channel feeds
// UI_STATE directly, so a click can never vanish silently.

type HDC = *mut c_void;
type HGDIOBJ = *mut c_void;

#[repr(C)]
struct PaintStruct {
    hdc: HDC,
    f_erase: i32,
    rc_paint: RECT,
    f_restore: i32,
    f_inc_update: i32,
    reserved: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemTime {
    year: u16,
    month: u16,
    day_of_week: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    milliseconds: u16,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn BeginPaint(hwnd: HWND, ps: *mut PaintStruct) -> HDC;
    fn EndPaint(hwnd: HWND, ps: *const PaintStruct) -> i32;
    fn InvalidateRect(hwnd: HWND, rect: *const RECT, erase: i32) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike_out: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face: *const u16,
    ) -> HGDIOBJ;
    fn CreateSolidBrush(color: u32) -> HGDIOBJ;
    fn CreatePen(style: u32, width: i32, color: u32) -> HGDIOBJ;
    fn GetStockObject(index: i32) -> HGDIOBJ;
    fn DeleteObject(obj: HGDIOBJ) -> i32;
    fn SelectObject(hdc: HDC, obj: HGDIOBJ) -> HGDIOBJ;
    fn SetBkMode(hdc: HDC, mode: i32) -> i32;
    fn SetTextColor(hdc: HDC, color: u32) -> u32;
    fn FillRect(hdc: HDC, rect: *const RECT, brush: HGDIOBJ) -> i32;
    fn RoundRect(hdc: HDC, x1: i32, y1: i32, x2: i32, y2: i32, ew: i32, eh: i32) -> i32;
    fn Ellipse(hdc: HDC, x1: i32, y1: i32, x2: i32, y2: i32) -> i32;
    fn Arc(hdc: HDC, x1: i32, y1: i32, x2: i32, y2: i32, x3: i32, y3: i32, x4: i32, y4: i32) -> i32;
    fn DrawTextW(hdc: HDC, text: *const u16, len: i32, rect: *mut RECT, format: u32) -> i32;
    fn GetTextExtentPoint32W(hdc: HDC, text: *const u16, count: i32, size: *mut Size) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLocalTime(time: *mut SystemTime);
}

const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | (g << 8) | (b << 16)
}

// komo palette (same values as the retired ui.html :root).
const C_BG: u32 = rgb(0x33, 0x20, 0x25);
const C_PANEL: u32 = rgb(0x3b, 0x26, 0x2c);
const C_PANEL2: u32 = rgb(0x2c, 0x1b, 0x20);
const C_TILE: u32 = rgb(0x40, 0x2a, 0x32);
const C_PLAIN: u32 = rgb(0xf3, 0xe7, 0xe9);
const C_MUTED: u32 = rgb(0xab, 0x90, 0x98);
const C_FAINT: u32 = rgb(0x7e, 0x66, 0x6c);
const C_CORAL: u32 = rgb(0xf0, 0x8f, 0x8f);
const C_CORAL_DIM: u32 = rgb(0xb0, 0x71, 0x71);
const C_GREEN: u32 = rgb(0x93, 0xd3, 0xa9);
const C_GREEN_TXT: u32 = rgb(0xa9, 0xd9, 0xba);
const C_RED_TXT: u32 = rgb(0xec, 0xab, 0xab);
const C_BAD_DOT: u32 = rgb(0xe2, 0x82, 0x82);
const C_LINE: u32 = rgb(0x4a, 0x36, 0x3d);
const C_LINE2: u32 = rgb(0x57, 0x42, 0x49);
const C_BTN_TXT: u32 = rgb(0xe9, 0xc9, 0xcd);
const C_BTN_DIM: u32 = rgb(0x8a, 0x70, 0x76);
const C_LOG: u32 = rgb(0xc9, 0xb4, 0xb8);
const C_LOG_OK: u32 = rgb(0x9f, 0xd8, 0xb1);
const C_LOG_FAIL: u32 = rgb(0xee, 0x9b, 0x9b);

const DT_LEFT: u32 = 0x0000;
const DT_CENTER: u32 = 0x0001;
const DT_RIGHT: u32 = 0x0002;
const DT_VCENTER: u32 = 0x0004;
const DT_WORDBREAK: u32 = 0x0010;
const DT_SINGLELINE: u32 = 0x0020;
const DT_NOPREFIX: u32 = 0x0800;
const DT_END_ELLIPSIS: u32 = 0x8000;
const TRANSPARENT_BK: i32 = 1;
const NULL_BRUSH: i32 = 5;
const NULL_PEN: i32 = 9;

const WIN_W: i32 = 434;
const WIN_H: i32 = 690;


const R_HIDE: RECT = RECT { left: 346, top: 8, right: 378, bottom: 30 };
const R_END: RECT = RECT { left: 382, top: 8, right: 408, bottom: 30 };

// Action buttons: (label, command, rect). Indices 0..6 are actions;
// hide/end use R_HIDE/R_END and are not in this list.
const ACTIONS: [(&str, &str, RECT); 7] = [
    ("fix ports", "fixports", RECT { left: 18, top: 356, right: 113, bottom: 382 }),
    ("fix dns", "fixdns", RECT { left: 119, top: 356, right: 214, bottom: 382 }),
    ("watcher", "watcher", RECT { left: 220, top: 356, right: 315, bottom: 382 }),
    ("ddns", "ddns", RECT { left: 321, top: 356, right: 416, bottom: 382 }),
    ("revert dns", "revert", RECT { left: 18, top: 394, right: 113, bottom: 420 }),
    ("refresh", "refresh", RECT { left: 119, top: 394, right: 214, bottom: 420 }),
    ("ports", "ports", RECT { left: 220, top: 394, right: 315, bottom: 420 }),
];

#[repr(C)]
struct NotifyIconDataW {
    cb_size: u32,
    hwnd: HWND,
    id: u32,
    flags: u32,
    callback: u32,
    icon: HANDLE,
    tip: [u16; 128],
    state: u32,
    state_mask: u32,
    info: [u16; 256],
    version: u32,
    info_title: [u16; 64],
    info_flags: u32,
    guid: [u8; 16],
    balloon_icon: HANDLE,
}

fn copy_wide(dst: &mut [u16], text: &str) {
    let src = wide(text);
    let n = src.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

struct UiState {
    lines: Vec<String>,
    busy: bool,
    status: Status,
    checked: String,
    hover: Option<usize>,
    pressed: Option<usize>,
    tick: u64,
    idle_tick: u64,
    blink: bool,
    scale: i32,
}

static UI_STATE: Mutex<UiState> = Mutex::new(UiState {
    lines: Vec::new(),
    busy: false,
    status: Status {
        lan: String::new(),
        wsl: String::new(),
        dns: String::new(),
        nrpt: String::new(),
        record_host: String::new(),
        portproxy_ok: false,
    },
    checked: String::new(),
    hover: None,
    pressed: None,
    tick: 0,
    idle_tick: 0,
    blink: false,
    scale: 100,
});

// Layout is authored at 100% (434x690). Everything drawn or hit-tested is
// multiplied by the DPI scale percent so the window stays crisp and
// correctly proportioned on scaled displays.
fn sc(v: i32, s: i32) -> i32 {
    ((v as i64 * s as i64 + 50) / 100) as i32
}

fn sc_rect(r: RECT, s: i32) -> RECT {
    RECT {
        left: sc(r.left, s),
        top: sc(r.top, s),
        right: sc(r.right, s),
        bottom: sc(r.bottom, s),
    }
}

fn ui_scale() -> i32 {
    let s = lock_or_recover(&UI_STATE).scale;
    if s <= 0 { 100 } else { s }
}

fn local_hms() -> String {
    let mut t = SystemTime {
        year: 0,
        month: 0,
        day_of_week: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    unsafe { GetLocalTime(&mut t) };
    format!("{:02}:{:02}:{:02}", t.hour, t.minute, t.second)
}

fn ui_invalidate() {
    let hwnd = *lock_or_recover(&HWND_MAIN) as HWND;
    if !hwnd.is_null() {
        unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
    }
}

fn ui_invalidate_rect(logical: RECT) {
    let hwnd = *lock_or_recover(&HWND_MAIN) as HWND;
    if !hwnd.is_null() {
        let r = sc_rect(logical, ui_scale());
        unsafe { InvalidateRect(hwnd, &r, 0) };
    }
}

// Invalidate one hit-target (action button or hide/end), inflated 2px
// (logical) so its border is fully repainted. Hover/press feedback only
// repaints the affected button instead of the whole window.
fn invalidate_hit(i: usize) {
    let r = if i < 7 { ACTIONS[i].2 } else if i == 7 { R_HIDE } else { R_END };
    ui_invalidate_rect(RECT {
        left: r.left - 2,
        top: r.top - 2,
        right: r.right + 2,
        bottom: r.bottom + 2,
    });
}

fn set_ui_busy(busy: bool) {
    lock_or_recover(&UI_STATE).busy = busy;
    ui_invalidate();
}

fn ui_append_log(line: String) {
    let mut st = lock_or_recover(&UI_STATE);
    st.lines.push(line);
    if st.lines.len() > 600 {
        let drop = st.lines.len() - 600;
        st.lines.drain(0..drop);
    }
    drop(st);
    ui_invalidate();
}

fn in_rect(x: i32, y: i32, r: &RECT) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

// Hit test: 0..6 actions, 7 = hide, 8 = end, None = drag area.
// Mouse coordinates arrive physical (DPI-aware); convert to logical first.
fn hit_test(x: i32, y: i32) -> Option<usize> {
    let s = ui_scale();
    let x = x * 100 / s;
    let y = y * 100 / s;
    for (i, (_, _, r)) in ACTIONS.iter().enumerate() {
        if in_rect(x, y, r) {
            return Some(i);
        }
    }
    if in_rect(x, y, &R_HIDE) {
        return Some(7);
    }
    if in_rect(x, y, &R_END) {
        return Some(8);
    }
    None
}

fn make_font(size: i32, weight: i32, face: &str) -> HGDIOBJ {
    let f = wide(face);
    unsafe {
        CreateFontW(
            -size, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, f.as_ptr(),
        )
    }
}

struct Painter {
    hdc: HDC,
    s: i32,
}

impl Painter {
    fn fill(&self, r: RECT, color: u32) {
        unsafe {
            let b = CreateSolidBrush(color);
            FillRect(self.hdc, &sc_rect(r, self.s), b);
            DeleteObject(b);
        }
    }

    fn round_fill(&self, r: RECT, radius: i32, color: u32) {
        let r = sc_rect(r, self.s);
        let rad = sc(radius, self.s) * 2;
        unsafe {
            let b = CreateSolidBrush(color);
            let old = SelectObject(self.hdc, b);
            let old_pen = SelectObject(self.hdc, GetStockObject(NULL_PEN));
            RoundRect(self.hdc, r.left, r.top, r.right - 1, r.bottom - 1, rad, rad);
            SelectObject(self.hdc, old_pen);
            SelectObject(self.hdc, old);
            DeleteObject(b);
        }
    }

    fn round_outline(&self, r: RECT, radius: i32, color: u32) {
        let r = sc_rect(r, self.s);
        let rad = sc(radius, self.s) * 2;
        unsafe {
            let pen = CreatePen(0, sc(1, self.s).max(1), color);
            let old_pen = SelectObject(self.hdc, pen);
            let old_brush = SelectObject(self.hdc, GetStockObject(NULL_BRUSH));
            RoundRect(self.hdc, r.left, r.top, r.right - 1, r.bottom - 1, rad, rad);
            SelectObject(self.hdc, old_brush);
            SelectObject(self.hdc, old_pen);
            DeleteObject(pen);
        }
    }

    fn text(&self, s: &str, r: RECT, font: HGDIOBJ, color: u32, format: u32) {
        unsafe {
            let w = wide(s);
            let mut rect = sc_rect(r, self.s);
            let old = SelectObject(self.hdc, font);
            SetBkMode(self.hdc, TRANSPARENT_BK);
            SetTextColor(self.hdc, color);
            DrawTextW(self.hdc, w.as_ptr(), w.len() as i32 - 1, &mut rect, format);
            SelectObject(self.hdc, old);
        }
    }

    // Logical (unscaled) pixel width of `s` in `font`, for centering an
    // icon+label group as one unit.
    fn text_width(&self, s: &str, font: HGDIOBJ) -> i32 {
        unsafe {
            let w = wide(s);
            let mut size = Size { cx: 0, cy: 0 };
            let old = SelectObject(self.hdc, font);
            GetTextExtentPoint32W(self.hdc, w.as_ptr(), w.len() as i32 - 1, &mut size);
            SelectObject(self.hdc, old);
            (size.cx * 100 / self.s.max(1)).max(0)
        }
    }

    fn dot(&self, cx: i32, cy: i32, radius: i32, color: u32) {
        let cx = sc(cx, self.s);
        let cy = sc(cy, self.s);
        let radius = sc(radius, self.s).max(1);
        unsafe {
            let b = CreateSolidBrush(color);
            let old = SelectObject(self.hdc, b);
            let old_pen = SelectObject(self.hdc, GetStockObject(NULL_PEN));
            Ellipse(self.hdc, cx - radius, cy - radius, cx + radius, cy + radius);
            SelectObject(self.hdc, old_pen);
            SelectObject(self.hdc, old);
            DeleteObject(b);
        }
    }

    // Pixel cat from the v1 SVG (16x16 viewBox), scaled to `size` px.
    fn pixel_cat(&self, cx: i32, top: i32, size: i32, unit: i32, blink: bool) {
        // All coordinates stay logical: fill() applies the DPI scale.
        // (Scaling here as well double-scaled the cat off-center.)
        let plain: [(i32, i32, i32, i32); 6] = [
            (3, 4, 10, 8),
            (3, 3, 2, 1),
            (11, 3, 2, 1),
            (2, 5, 1, 3),
            (13, 5, 1, 3),
            (4, 12, 8, 1),
        ];
        let dark: [(i32, i32, i32, i32); 3] = if blink {
            [(5, 7, 2, 1), (9, 7, 2, 1), (7, 9, 2, 1)]
        } else {
            [(5, 7, 1, 1), (10, 7, 1, 1), (7, 9, 2, 1)]
        };
        let coral: [(i32, i32, i32, i32); 2] = [(4, 9, 1, 1), (11, 9, 1, 1)];
        let x0 = cx - size / 2;
        let draw = |rects: &[(i32, i32, i32, i32)], color: u32| {
            for (x, y, w, h) in rects {
                self.fill(
                    RECT {
                        left: x0 + x * unit,
                        top: top + y * unit,
                        right: x0 + (x + w) * unit,
                        bottom: top + (y + h) * unit,
                    },
                    color,
                );
            }
        };
        draw(&plain, C_PLAIN);
        draw(&dark, C_BG);
        draw(&coral, C_CORAL);
    }

    // 7x7 pixel glyphs, one per action button (index matches ACTIONS).
    fn button_icon(&self, kind: usize, x: i32, y: i32, color: u32) {
        const GLYPHS: [[&str; 7]; 7] = [
            // fix ports: plug (prongs, body, cable)
            [".#...#.", ".#...#.", ".#####.", "..###..", "...#...", "..###..", "......."],
            // fix dns: globe (outline, meridian, equator)
            [".#####.", "#..#..#", "#..#..#", "#######", "#..#..#", "#..#..#", ".#####."],
            // watcher: eye (outline + pupil)
            [".......", ".#####.", "#.....#", "#.###.#", "#.....#", ".#####.", "......."],
            // ddns: upload arrow into a tray
            ["...#...", "..###..", ".#####.", "...#...", "...#...", "...#...", ".#####."],
            // revert dns: download arrow out of a tray
            [".#####.", "...#...", "...#...", "...#...", ".#####.", "..###..", "...#..."],
            // refresh: open circle with arrowhead
            [".####.#", "#....##", "#......", "#......", "#......", "#....#.", ".####.."],
            // ports: plus sign in a box (add/remove forwards)
            [".#####.", "#.....#", "#..#..#", "#.#.#.#", "#..#..#", "#.....#", ".#####."],
        ];
        let rows = GLYPHS[kind.min(6)];
        for (row, line) in rows.iter().enumerate() {
            for (col, ch) in line.chars().enumerate() {
                if ch == '#' {
                    let px = x + col as i32 * 2;
                    let py = y + row as i32 * 2;
                    self.fill(RECT { left: px, top: py, right: px + 2, bottom: py + 2 }, color);
                }
            }
        }
    }
}

fn tile_values(st: &Status) -> [(String, String, bool); 6] {
    let dns_ok = !st.wsl.is_empty() && st.dns.split(',').any(|s| s.trim() == st.wsl);
    let nrpt_ok = !st.wsl.is_empty() && st.nrpt.split(',').any(|s| s.trim() == st.wsl);
    let fq = fqdn();
    let record_label = if fq.is_empty() {
        "DDNS record".to_string()
    } else {
        fq.to_uppercase()
    };
    [
        ("LAN IP".to_string(), if st.lan.is_empty() { "(none)".into() } else { st.lan.clone() }, !st.lan.is_empty()),
        ("WSL IP".to_string(), if st.wsl.is_empty() { "(not running)".into() } else { st.wsl.clone() }, !st.wsl.is_empty()),
        ("ADAPTER DNS".to_string(), if st.dns.is_empty() { "(DHCP)".into() } else { st.dns.clone() }, dns_ok),
        ("NRPT \".\"".to_string(), if st.nrpt.is_empty() { "(not set)".into() } else { st.nrpt.clone() }, nrpt_ok),
        ("PORTPROXY 443".to_string(), if st.portproxy_ok { "present".into() } else { "missing".into() }, st.portproxy_ok),
        (record_label, if st.record_host.is_empty() { "(unresolved)".into() } else { st.record_host.clone() }, !st.lan.is_empty() && st.record_host == st.lan),
    ]
}

fn log_color(line: &str) -> u32 {
    if line.contains("[OK]") || line.contains("=== Done (OK") {
        C_LOG_OK
    } else if line.contains("[FAIL]") || line.contains("FAIL") || line.contains("FAILED") {
        C_LOG_FAIL
    } else if line.contains("===") {
        C_PLAIN
    } else {
        C_LOG
    }
}

// Fonts are created once per DPI scale and reused across repaints
// (creating 9 fonts per paint was pure overhead on every hover/tick).
static FONT_CACHE: Mutex<Option<(i32, [usize; 9])>> = Mutex::new(None);

fn cached_fonts(scale: i32) -> [HGDIOBJ; 9] {
    let mut cache = lock_or_recover(&FONT_CACHE);
    if let Some((s, fonts)) = *cache {
        if s == scale {
            return fonts.map(|f| f as HGDIOBJ);
        }
        for f in fonts {
            unsafe { DeleteObject(f as HGDIOBJ) };
        }
    }
    let fs = |b: i32| sc(b, scale).max(1);
    let fonts = [
        make_font(fs(10), 600, "Segoe UI"),  // brand
        make_font(fs(22), 300, "Segoe UI"),  // title
        make_font(fs(10), 400, "Segoe UI"),  // sub
        make_font(fs(10), 600, "Segoe UI"),  // label
        make_font(fs(12), 400, "Consolas"),  // value
        make_font(fs(11), 400, "Segoe UI"),  // button
        make_font(fs(11), 400, "Consolas"),  // log
        make_font(fs(10), 600, "Segoe UI"),   // small
        make_font(fs(10), 400, "Segoe UI"),  // url
    ];
    *cache = Some((scale, fonts.map(|f| f as usize)));
    fonts
}

// Blink: eyes closed ~150ms every 4s (timer ticks are 16ms).
fn blink_now(idle_tick: u64) -> bool {
    idle_tick % 250 < 9
}

fn paint_window(hwnd: HWND) {
    let (status, lines, busy, checked, hover, pressed, tick, idle_tick, scale) = {
        let st = lock_or_recover(&UI_STATE);
        (
            st.status.clone(),
            st.lines.clone(),
            st.busy,
            st.checked.clone(),
            st.hover,
            st.pressed,
            st.tick,
            st.idle_tick,
            if st.scale <= 0 { 100 } else { st.scale },
        )
    };

    unsafe {
        let mut ps = PaintStruct {
            hdc: std::ptr::null_mut(),
            f_erase: 0,
            rc_paint: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            f_restore: 0,
            f_inc_update: 0,
            reserved: [0; 32],
        };
        let hdc = BeginPaint(hwnd, &mut ps);
        let p = Painter { hdc, s: scale };
        let [f_brand, f_title, f_sub, f_label, f_value, f_button, f_log, f_small, _f_url] =
            cached_fonts(scale);

        // Background (flat komo maroon).
        p.fill(
            RECT { left: 0, top: 0, right: WIN_W, bottom: WIN_H },
            C_BG,
        );

        // Topbar: brand left, hide/end right.
        p.text(
            "mochi",
            RECT { left: 18, top: 8, right: 200, bottom: 30 },
            f_brand,
            C_MUTED,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        for (idx, (label, r)) in [("hide", R_HIDE), ("end", R_END)].iter().enumerate() {
            let hit = if idx == 0 { 6 } else { 7 };
            let col = if hover == Some(hit) { C_CORAL } else { C_CORAL_DIM };
            p.text(
                label,
                *r,
                f_small,
                col,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        }

        // Cat, title, sub.
        p.pixel_cat(WIN_W / 2, 38, 64, 4, blink_now(idle_tick));
        p.text(
            "Mochi",
            RECT { left: 18, top: 104, right: 416, bottom: 130 },
            f_title,
            C_PLAIN,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        let sub = if checked.is_empty() {
            "network keeper".to_string()
        } else {
            format!("network keeper  .  {checked}")
        };
        p.text(
            &sub,
            RECT { left: 18, top: 132, right: 416, bottom: 148 },
            f_sub,
            C_FAINT,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        // Health pill.
        let tiles = tile_values(&status);
        let bad = tiles.iter().filter(|t| !t.2).count();
        let (health_text, health_col, health_border) = if checked.is_empty() {
            ("checking".to_string(), C_FAINT, C_LINE2)
        } else if bad == 0 {
            ("all nominal".to_string(), C_GREEN_TXT, C_GREEN)
        } else {
            (format!("{bad} check(s) failing"), C_RED_TXT, C_CORAL)
        };
        let pill = RECT { left: 157, top: 154, right: 277, bottom: 174 };
        p.round_fill(pill, 10, C_PANEL2);
        p.round_outline(pill, 10, health_border);
        let pulse = if bad > 0 && (idle_tick / 16) % 2 == 0 { 4 } else { 3 };
        p.dot(172, 164, pulse, health_col);
        p.text(
            &health_text,
            RECT { left: 182, top: 154, right: 277, bottom: 174 },
            f_small,
            health_col,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        // Status tiles (2 cols x 3 rows).
        for (i, (label, value, ok)) in tiles.iter().enumerate() {
            let col = i % 2;
            let row = i / 2;
            let x = (18 + col * 202) as i32;
            let y = (186 + row * 55) as i32;
            let r = RECT { left: x, top: y, right: x + 195, bottom: y + 48 };
            p.round_fill(r, 9, C_TILE);
            p.round_outline(r, 9, rgb(0x56, 0x3f, 0x48));
            let dot_col = if *ok { C_GREEN } else { C_BAD_DOT };
            p.dot(r.right - 12, r.top + 12, 3, dot_col);
            p.text(
                label,
                RECT { left: x + 10, top: y + 7, right: r.right - 10, bottom: y + 20 },
                f_label,
                C_FAINT,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
            let (vcol, vfont) = if value.starts_with('(') {
                (C_FAINT, f_sub)
            } else {
                (C_PLAIN, f_value)
            };
            p.text(
                value,
                RECT { left: x + 10, top: y + 22, right: r.right - 10, bottom: r.bottom - 6 },
                vfont,
                vcol,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
        }

        // Divider between the two button rows.
        p.fill(RECT { left: 18, top: 387, right: 416, bottom: 388 }, C_LINE);

        // Action buttons.
        for (i, (label, _cmd, r)) in ACTIONS.iter().enumerate() {
            let is_hover = hover == Some(i);
            let is_pressed = pressed == Some(i);
            let border = if busy {
                C_LINE
            } else if is_pressed || is_hover {
                C_CORAL
            } else {
                C_LINE2
            };
            let bg = if !busy && is_hover {
                rgb(0x41, 0x28, 0x2e)
            } else if is_pressed {
                rgb(0x5a, 0x30, 0x37)
            } else {
                C_BG
            };
            p.round_fill(*r, 9, bg);
            p.round_outline(*r, 9, border);
            if !busy && is_hover {
                p.fill(
                    RECT { left: r.left + 7, top: r.bottom - 5, right: r.right - 7, bottom: r.bottom - 3 },
                    C_CORAL,
                );
            }
            // Coral text is reserved for the destructive action only.
            let danger = *label == "revert dns";
            let col = if busy {
                C_BTN_DIM
            } else if danger {
                C_CORAL
            } else {
                C_BTN_TXT
            };
            // Icon + label form one centered group (measured), so every
            // button aligns optically regardless of label length.
            let tw = p.text_width(label, f_button);
            let group_w = 14 + 7 + tw;
            let start_x = (r.left + r.right - group_w) / 2;
            let cy = (r.top + r.bottom) / 2;
            p.button_icon(i, start_x, cy - 7, col);
            p.text(
                label,
                RECT { left: start_x + 21, top: r.top, right: r.right, bottom: r.bottom },
                f_button,
                col,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        }

        // Activity pane.
        let log_r = RECT { left: 18, top: 428, right: 416, bottom: 650 };
        p.round_fill(log_r, 10, C_PANEL2);
        p.round_outline(log_r, 10, C_LINE);
        p.text(
            "ACTIVITY",
            RECT { left: 30, top: 428, right: 200, bottom: 452 },
            f_small,
            C_FAINT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        let state_txt = if busy { "running" } else { "idle" };
        let state_col = if busy { C_CORAL } else { C_FAINT };
        p.text(
            state_txt,
            RECT { left: 300, top: 428, right: (if busy { 392 } else { 404 }), bottom: 452 },
            f_small,
            state_col,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        if busy {
            // Spinner: rotating arc, 8 steps.
            let cx = sc(404, scale);
            let cy = sc(440, scale);
            let rad = sc(10, scale).max(1);
            let start = (tick as f64) * 0.12;
            let a1 = start;
            let a2 = start + std::f64::consts::PI * 1.5;
            let x = |a: f64| cx + (rad as f64 * a.cos()) as i32;
            let y = |a: f64| cy + (rad as f64 * a.sin()) as i32;
            let pen = CreatePen(0, sc(2, scale).max(1), C_CORAL);
            let old_pen = SelectObject(hdc, pen);
            let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
            Arc(hdc, cx - rad, cy - rad, cx + rad, cy + rad, x(a1), y(a1), x(a2), y(a2));
            SelectObject(hdc, old_brush);
            SelectObject(hdc, old_pen);
            DeleteObject(pen);
        }

        p.fill(RECT { left: 30, top: 452, right: 404, bottom: 453 }, C_LINE);
        if busy {
            let span = 374i32;
            let w = 90i32;
            let x0 = 30 + (((tick as i32) * 3) % (span + w));
            let x1 = (x0 + w).min(404);
            if x1 > x0 {
                p.fill(RECT { left: x0, top: 452, right: x1, bottom: 454 }, C_CORAL);
            }
        }

        // Log lines (last ones that fit).
        let area_top = 456;
        let line_h = 18;
        let max_lines = ((648 - area_top) / line_h) as usize;
        let visible: Vec<&String> = lines.iter().rev().take(max_lines).collect();
        for (i, line) in visible.iter().rev().enumerate() {
            let short: String = if line.chars().count() > 56 {
                let t: String = line.chars().take(55).collect();
                format!("{t}..")
            } else {
                (*line).clone()
            };
            p.text(
                &short,
                RECT {
                    left: 30,
                    top: area_top + (i as i32) * line_h,
                    right: 404,
                    bottom: area_top + (i as i32 + 1) * line_h,
                },
                f_log,
                log_color(line),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        }
        if lines.is_empty() {
            p.text(
                "(no activity yet - pick an action above)",
                RECT { left: 30, top: area_top, right: 404, bottom: area_top + line_h },
                f_log,
                C_FAINT,
                DT_LEFT | DT_SINGLELINE | DT_NOPREFIX,
            );
        }

        // Overflow scrollbar: appears only when the log exceeds the pane.
        if lines.len() > max_lines {
            let track_t = area_top;
            let track_b = 648;
            let track_h = (track_b - track_t) as usize;
            let thumb_h = (track_h * max_lines / lines.len()).max(18) as i32;
            let thumb_y = track_b - thumb_h;
            p.round_fill(RECT { left: 406, top: track_t, right: 411, bottom: track_b }, 2, C_PANEL2);
            p.round_fill(RECT { left: 406, top: thumb_y, right: 411, bottom: track_b }, 2, C_FAINT);
        }

        // Footer.
        p.text(
            "mochi",
            RECT { left: 18, top: 660, right: 200, bottom: 678 },
            f_small,
            C_FAINT,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );
        p.text(
            "auto-refresh 15s",
            RECT { left: 216, top: 660, right: 416, bottom: 678 },
            f_small,
            C_FAINT,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        EndPaint(hwnd, &ps);
    }
}

const WM_DPICHANGED: u32 = 0x02E0;
const WM_PAINT: u32 = 0x000F;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_SETCURSOR: u32 = 0x0020;

// Job Object bookkeeping for run_output: KILL_ON_JOB_CLOSE makes sure
// grandchildren (e.g. a distro shell spawned by wsl.exe that inherits the
// output pipe) die with the job instead of outliving a timed-out parent.
// JobObjectExtendedLimitInformation is class 9.
#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_session_user_time_limit: i64,
    flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;

// Creates the job and arms KILL_ON_JOB_CLOSE. Returns null on failure
// (caller then runs unjobbed, exactly as before). The handle must stay
// open until the child has exited/been killed, then be closed.
unsafe fn create_kill_job() -> *mut c_void { unsafe {
    let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
    if job.is_null() {
        return job;
    }
    let info = JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation {
            per_process_user_time_limit: 0,
            per_session_user_time_limit: 0,
            flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            minimum_working_set_size: 0,
            maximum_working_set_size: 0,
            active_process_limit: 0,
            affinity: 0,
            priority_class: 0,
            scheduling_class: 0,
        },
        io_info: IoCounters {
            read_operation_count: 0,
            write_operation_count: 0,
            other_operation_count: 0,
            read_transfer_count: 0,
            write_transfer_count: 0,
            other_transfer_count: 0,
        },
        process_memory_limit: 0,
        job_memory_limit: 0,
        peak_process_memory_used: 0,
        peak_job_memory_used: 0,
    };
    if SetInformationJobObject(
        job,
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        &info as *const _ as *const c_void,
        std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
    ) == 0
    {
        CloseHandle(job);
        return std::ptr::null_mut();
    }
    job
}}

// RAII for the job handle: closing it (incl. on panic unwinding through
// run_output) kills any jobbed children via KILL_ON_JOB_CLOSE. Null-safe.
struct JobGuard(*mut c_void);

impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

// Bounded reap: kill, then poll try_wait for up to 2s. Proceeds (with a
// dbglog) even if the child is somehow still alive after that.
fn kill_and_reap_bounded(child: &mut std::process::Child) {
    if let Err(e) = child.kill() {
        dbglog(&format!(
            "kill_and_reap_bounded: kill() failed ({e}); may be already exited, polling try_wait to deadline"
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut err_logged = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Err(e) => {
                if !err_logged {
                    err_logged = true;
                    dbglog(&format!(
                        "kill_and_reap_bounded: try_wait failed ({e}); continuing to deadline"
                    ));
                }
            }
            Ok(None) => {}
        }
        if Instant::now() >= deadline {
            // Still alive: child is detached on drop (documented tradeoff).
            // JobGuard covers the assigned case in run_output.
            dbglog("kill_and_reap_bounded: child still alive 2s after kill");
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

// Success-path reap: the pipe already hit EOF, so give the exiting child a
// 2s grace polling try_wait; only then kill + bounded-reap as above. Never
// an unbounded wait().
fn reap_bounded(child: &mut std::process::Child) {
    let grace = Instant::now() + Duration::from_secs(2);
    let mut err_logged = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Err(e) => {
                // Log once and keep polling till grace end; JobGuard is the
                // backstop if try_wait keeps failing.
                if !err_logged {
                    err_logged = true;
                    dbglog(&format!(
                        "reap_bounded: try_wait failed ({e}); continuing to grace deadline"
                    ));
                }
                if Instant::now() >= grace {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                if Instant::now() >= grace {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    kill_and_reap_bounded(child);
}

// A CREATE_SUSPENDED child has run no user code yet, so its primary thread
// is the only thread it owns: find it via a Toolhelp snapshot and resume it.
// Returns the ResumeThread result (u32::MAX on any failure, dbglogged).
unsafe fn resume_primary_thread(pid: u32) -> u32 { unsafe {
    let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    let invalid = -1isize as *mut c_void;
    if snapshot.is_null() || snapshot == invalid {
        dbglog(&format!("ResumeThread: snapshot failed for pid {pid}"));
        return u32::MAX;
    }
    let mut entry = ThreadEntry32 {
        size: std::mem::size_of::<ThreadEntry32>() as u32,
        cnt_usage: 0,
        thread_id: 0,
        owner_process_id: 0,
        base_pri: 0,
        delta_pri: 0,
        flags: 0,
    };
    let mut thread_id = 0u32;
    if Thread32First(snapshot, &mut entry) != 0 {
        loop {
            if entry.owner_process_id == pid {
                thread_id = entry.thread_id;
                break;
            }
            if Thread32Next(snapshot, &mut entry) == 0 {
                break;
            }
        }
    }
    CloseHandle(snapshot);
    if thread_id == 0 {
        dbglog(&format!("ResumeThread: no thread found for pid {pid}"));
        return u32::MAX;
    }
    let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, thread_id);
    if thread.is_null() {
        dbglog(&format!("ResumeThread: OpenThread failed for pid {pid}"));
        return u32::MAX;
    }
    let result = ResumeThread(thread);
    if result == u32::MAX {
        let err = GetLastError();
        dbglog(&format!("ResumeThread failed (error {err}) for pid {pid}"));
    }
    CloseHandle(thread);
    result
}}

// Timed spawn+wait used by the netsh helpers: poll try_wait so a wedged
// netsh.exe can never hang the calling action (or a headless run) forever.
// On deadline the child is killed and reaped. Returns None on timeout /
// spawn failure, Some(status) otherwise.
fn run_timed_status(program: &str, args: &[String], timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_and_reap_bounded(&mut child);
                    dbglog(&format!("{program} timed out after {timeout:?}: {args:?}"));
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                kill_and_reap_bounded(&mut child);
                return None;
            }
        }
    }
}

// External tools (wsl.exe in particular) can wedge and never exit. Run each
// one on a helper thread with a hard deadline so a stuck tool can never freeze
// an action silently and leave the UI in "running" forever.
fn run_output(program: &str, args: &[&str]) -> String {
    // Job Object (KILL_ON_JOB_CLOSE) so grandchildren inheriting the pipe
    // die with the child on timeout instead of surviving the parent kill.
    // The child is spawned CREATE_SUSPENDED, assigned to the job, and only
    // then resumed - so it can never exit (or spawn grandchildren) before
    // assignment. JobGuard closes the job on every exit path, incl. panic.
    let job_guard = JobGuard(unsafe { create_kill_job() });
    let job = job_guard.0;
    let mut creation_flags = CREATE_NO_WINDOW;
    // Jobless spawn (job creation failed): child runs unassigned/unresumed-
    // gated. Residual: a grandchild holding inherited stdout can block the
    // reader thread after the timeout return; JobGuard only covers assigned
    // children.
    if !job.is_null() {
        creation_flags |= CREATE_SUSPENDED;
    }
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(creation_flags)
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return String::new(), // JobGuard drop closes the job
    };
    if !job.is_null() {
        // ChildHandle via std::os::windows::io::AsRawHandle equivalent:
        // raw_handle() lives on Child behind AsRawHandle (stable in std).
        use std::os::windows::io::AsRawHandle;
        let assigned =
            unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as *mut c_void) };
        if assigned == 0 {
            let err = unsafe { GetLastError() };
            dbglog(&format!(
                "AssignProcessToJobObject failed (error {err}) for {program}"
            ));
            // Assign-failure residual: child runs jobless. A grandchild
            // holding inherited stdout can block the reader thread after the
            // timeout return; JobGuard only covers assigned children.
        }
        // Always resume, even if assignment failed. Retry while the previous
        // suspend count is still > 1 (externally double-suspended child);
        // on failure kill+reap at once rather than entering the read loop
        // with a still-suspended child.
        let mut resume_result = unsafe { resume_primary_thread(child.id()) };
        let mut iterations = 0;
        while resume_result > 1 && iterations < 4 {
            iterations += 1;
            resume_result = unsafe { resume_primary_thread(child.id()) };
        }
        if resume_result == u32::MAX {
            kill_and_reap_bounded(&mut child);
            return String::new(); // JobGuard drop then closes the job
        }
    }
    let mut pipe = child.stdout.take();
    let child = std::sync::Arc::new(Mutex::new(child));
    let (tx, rx) = channel::<Vec<u8>>();
    std::thread::spawn(move || {
        // Cap stored output at 1 MiB but keep draining (discarding) so a
        // chatty child never blocks on a full pipe.
        const CAP: usize = 1024 * 1024;
        let mut bytes = Vec::new();
        if let Some(mut p) = pipe.take() {
            let mut buf = [0u8; 8192];
            loop {
                match p.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if bytes.len() < CAP {
                            let take = (CAP - bytes.len()).min(n);
                            bytes.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        let _ = tx.send(bytes);
    });
    // JobGuard (above) closes the job at return, after the reap below.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(bytes) => {
                if let Ok(mut c) = child.lock() {
                    reap_bounded(&mut c);
                }
                return decode_console_bytes(&bytes);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(mut c) = child.lock() {
                    kill_and_reap_bounded(&mut c);
                }
                dbglog(&format!("run_output timeout: {program}"));
                return String::new();
            }
        }
        if Instant::now() >= deadline {
            if let Ok(mut c) = child.lock() {
                kill_and_reap_bounded(&mut c);
            }
            dbglog(&format!("run_output timeout: {program}"));
            return String::new();
        }
    }
}

// Some Windows tools (notably wsl.exe) emit UTF-16LE, while ipconfig and
// netsh emit the OEM/UTF-8-ish codepage. Detect UTF-16LE by its zero high
// bytes and decode accordingly, so callers always get a normal UTF-8 string.
fn decode_console_bytes(bytes: &[u8]) -> String {
    let pairs = bytes.len() / 2;
    if pairs > 0 {
        let ascii_units = bytes
            .chunks_exact(2)
            .filter(|c| c[1] == 0 && c[0] != 0)
            .count();
        if ascii_units * 10 >= pairs * 6 {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

// ipconfig prints "<ip>(Preferred)"; keep just the address.
fn clean_ip_token(raw: &str) -> String {
    raw.split('(').next().unwrap_or(raw).trim().to_string()
}

// Native status (no pwsh): UDP-connect trick for the primary LAN IPv4,
// ipconfig.exe parsing for that adapter's DNS servers, registry for
// NRPT, system resolver (getaddrinfo via std) for the DDNS record, wsl.exe and
// netsh.exe child processes for WSL IP / portproxy presence.
fn load_status() -> Status {
    dbglog("load_status start");
    let mut st = Status::default();
    // primary LAN IPv4 (UDP probe, ipconfig fallback when offline)
    let lan_ip = primary_lan_ip();
    st.lan = lan_ip.clone();
    st.dns = adapter_dns_for(&lan_ip);
    dbglog("load_status after adapter_dns_for");
    st.nrpt = nrpt_dot_servers();
    dbglog("load_status after nrpt");
    let fq = fqdn();
    st.record_host = if fq.is_empty() {
        String::new()
    } else {
        std::net::ToSocketAddrs::to_socket_addrs(&(fq.as_str(), 443))
            .ok()
            .and_then(|mut it| {
                it.find_map(|a| match a.ip() {
                    std::net::IpAddr::V4(v4) => Some(v4.to_string()),
                    _ => None,
                })
            })
            .unwrap_or_default()
    };
    st.wsl = wsl_ip();
    dbglog(&format!("load_status wsl='{}'", st.wsl));
    if !st.lan.is_empty() {
        let pp = run_output("netsh", &["interface", "portproxy", "show", "v4tov4"]);
        st.portproxy_ok = pp.lines().any(|l| l.contains(&st.lan) && l.contains("443"));
    }
    st
}

// `ipconfig /all` prints one block per adapter. Split it into
// (header, body) pairs so callers can find the adapter that owns an address.
// Plain `ipconfig` omits the DNS Servers lines entirely, hence /all.
fn ipconfig_blocks() -> Vec<(String, String)> {
    let out = run_output("ipconfig", &["/all"]);
    let mut blocks: Vec<(String, String)> = Vec::new();
    let mut header = String::new();
    let mut body = String::new();
    for line in out.lines() {
        if line.ends_with(':') && line.to_lowercase().contains("adapter") {
            if !body.is_empty() {
                blocks.push((std::mem::take(&mut header), std::mem::take(&mut body)));
            }
            header = line.to_string();
        } else {
            body.push_str(line);
            body.push('\n');
        }
    }
    if !body.is_empty() {
        blocks.push((header, body));
    }
    blocks
}

// "Wireless LAN adapter Wi-Fi:" -> "Wi-Fi" (the name netsh wants).
fn alias_from_header(header: &str) -> String {
    // ASCII-case-insensitive search for " adapter " on the ORIGINAL string
    // (lowercasing can change byte lengths for some non-ASCII text, which
    // would make slicing the original at a lowercased index panic). The
    // needle is pure ASCII, so a match starts/ends on char boundaries.
    let needle = b" adapter ";
    let bytes = header.as_bytes();
    let at = if bytes.len() >= needle.len() {
        (0..=bytes.len() - needle.len()).find(|&i| {
            header.is_char_boundary(i)
                && bytes[i..i + needle.len()].eq_ignore_ascii_case(needle)
        })
    } else {
        None
    };
    match at {
        Some(i) => header[i + needle.len()..].trim().trim_end_matches(':').trim().to_string(),
        None => header.trim().trim_end_matches(':').trim().to_string(),
    }
}

fn adapter_ips_and_dns(body: &str) -> (Vec<String>, Vec<String>) {
    let mut ips: Vec<String> = Vec::new();
    let mut dnss: Vec<String> = Vec::new();
    let mut in_dns = false;
    for line in body.lines() {
        let t = line.trim();
        if t.starts_with("IPv4 Address") || t.starts_with("Autoconfiguration IPv4 Address") {
            if let Some(ip) = t.split(':').nth(1) {
                ips.push(clean_ip_token(ip));
            }
            in_dns = false;
        } else if t.starts_with("DNS Servers") {
            in_dns = true;
            if let Some(first) = t.split(':').nth(1) {
                let f = clean_ip_token(first);
                if !f.is_empty() && f.parse::<IpAddr>().is_ok() {
                    dnss.push(f);
                }
            }
        } else if in_dns {
            let tok: Vec<&str> = t.split_whitespace().collect();
            if tok.len() == 1 && tok[0].parse::<IpAddr>().is_ok() {
                dnss.push(clean_ip_token(tok[0]));
            } else {
                in_dns = false;
            }
        }
    }
    (ips, dnss)
}

fn adapter_dns_for(want_ip: &str) -> String {
    // Native ipconfig.exe parsing (no pwsh): find the adapter block that
    // carries want_ip and read its DNS Servers lines from it.
    dbglog("adapter_dns_for ipconfig start");
    for (_, body) in ipconfig_blocks() {
        let (ips, dnss) = adapter_ips_and_dns(&body);
        if ips.iter().any(|x| x == want_ip) {
            dbglog("adapter_dns_for matched adapter block");
            return dnss.join(",");
        }
    }
    // No matching adapter: report no DNS rather than another adapter's.
    dbglog("adapter_dns_for done (no match)");
    String::new()
}

fn adapter_alias_for(want_ip: &str) -> String {
    for (header, body) in ipconfig_blocks() {
        let (ips, _) = adapter_ips_and_dns(&body);
        if ips.iter().any(|x| x == want_ip) {
            return alias_from_header(&header);
        }
    }
    String::new()
}

fn adapter_dns4(want_ip: &str) -> Vec<String> {
    adapter_dns_for(want_ip)
        .split(',')
        .filter(|s| s.parse::<Ipv4Addr>().is_ok())
        .map(|s| s.to_string())
        .collect()
}

fn adapter_dns6(want_ip: &str) -> Vec<String> {
    adapter_dns_for(want_ip)
        .split(',')
        .filter(|s| s.parse::<Ipv6Addr>().is_ok())
        .map(|s| s.to_string())
        .collect()
}

// Gate: probing with wsl.exe would boot a stopped distro, so check the
// running list first and skip the probe entirely when it is not running.
fn wsl_distro_running() -> bool {
    let out = run_output("wsl.exe", &["--list", "--running", "--quiet"]);
    let clean = out.replace('\0', "");
    let distro = env_secret("MOCHI_WSL_DISTRO").filter(|d| !d.trim().is_empty());
    match distro {
        Some(d) => clean.lines().any(|l| l.trim().eq_ignore_ascii_case(d.trim())),
        None => clean.lines().any(|l| !l.trim().is_empty()),
    }
}

fn wsl_networking_mode() -> String {
    let mut args: Vec<String> = Vec::new();
    if let Some(d) = env_secret("MOCHI_WSL_DISTRO").filter(|d| !d.trim().is_empty()) {
        args.push("-d".to_string());
        args.push(d);
    }
    args.push("--exec".to_string());
    args.push("wslinfo".to_string());
    args.push("--networking-mode".to_string());
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run_output("wsl.exe", &arg_refs);
    let clean = out.replace('\0', "");
    clean.trim().lines().next().unwrap_or("").trim().to_lowercase()
}

// WSL guest IPv4: `hostname -I` is quickest, but print an exploit-safe
// fallback through `ip` when the distro does not answer it. wsl.exe emits
// UTF-16 for its own output, so decode_console_bytes handles both forms.
fn wsl_ip() -> String {
    if !wsl_distro_running() {
        dbglog("wsl distro not running; skipping probe (not booting it)");
        return String::new();
    }
    let distro = env_secret("MOCHI_WSL_DISTRO");
    let mut cmd1: Vec<String> = Vec::new();
    let mut cmd2: Vec<String> = Vec::new();
    if let Some(d) = &distro {
        cmd1.push("-d".to_string());
        cmd1.push(d.clone());
        cmd2.push("-d".to_string());
        cmd2.push(d.clone());
    }
    cmd1.push("--".to_string());
    cmd1.push("ip".to_string());
    cmd1.push("-4".to_string());
    cmd1.push("-o".to_string());
    cmd1.push("addr".to_string());
    cmd1.push("show".to_string());
    cmd1.push("eth0".to_string());
    cmd2.push("hostname".to_string());
    cmd2.push("-I".to_string());
    let attempts: Vec<Vec<String>> = vec![cmd1, cmd2];
    for args_owned in &attempts {
        let args: Vec<&str> = args_owned.iter().map(|s| s.as_str()).collect();
        let out = run_output("wsl.exe", &args);
        let mut tokens = out.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "inet" || tok.ends_with("inet") {
                if let Some(next) = tokens.next() {
                    let cand = clean_ip_token(next);
                    let ip = cand.split('/').next().unwrap_or("").to_string();
                    if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                        return ip;
                    }
                }
                continue;
            }
            let cand = clean_ip_token(tok);
            let ip = cand.split('/').next().unwrap_or("");
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                return ip.to_string();
            }
        }
    }
    String::new()
}

fn reg_string(key: *mut c_void, name: &str) -> Option<String> {
    unsafe {
        let mut ty: u32 = 0;
        let mut bytes = vec![0u8; 8192];
        let mut len: u32 = bytes.len() as u32;
        let n = wide(name);
        let rc = RegQueryValueExW(key, n.as_ptr(), std::ptr::null_mut(), &mut ty, bytes.as_mut_ptr(), &mut len);
        if rc != 0 {
            return None;
        }
        bytes.truncate(len as usize);
        if ty == 7 {
            // REG_MULTI_SZ -> comma join
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let s = String::from_utf16_lossy(&units);
            Some(s.split('\0').filter(|x| !x.is_empty()).collect::<Vec<_>>().join(","))
        } else {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units).trim_matches('\0').to_string())
        }
    }
}

// NRPT rules are written by the repair script through the DnsClient policy
// API, which lands under Dnscache\Parameters\DnsPolicyConfig (the
// Policies\...\DnsPolicyConfig path only exists if a GPO wrote it). Read
// both, and use the value names the OS actually stores.
fn nrpt_dot_servers() -> String {
    unsafe {
        let root = 0x8000_0002usize as *mut c_void; // HKEY_LOCAL_MACHINE
        let paths = [
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
            r"SOFTWARE\Policies\Microsoft\Windows NT\DnsClient\DnsPolicyConfig",
        ];
        for rel in paths {
            let path = wide(rel);
            let mut key: *mut c_void = std::ptr::null_mut();
            if RegOpenKeyExW(root, path.as_ptr(), 0, 0x20019, &mut key) != 0 {
                continue;
            }
            let mut out = String::new();
            let mut idx = 0u32;
            loop {
                let mut name_buf = vec![0u16; 512];
                let mut name_len: u32 = name_buf.len() as u32;
                let rc = RegEnumKeyExW(
                    key,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if rc != 0 {
                    break;
                }
                idx += 1;
                let sub_name =
                    String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
                let mut sub: *mut c_void = std::ptr::null_mut();
                let sub_w = wide(&sub_name);
                if RegOpenKeyExW(key, sub_w.as_ptr(), 0, 0x20019, &mut sub) != 0 {
                    continue;
                }
                let ns_name = reg_string(sub, "Name");
                let servers = reg_string(sub, "GenericDNSServers")
                    .or_else(|| reg_string(sub, "NameServers"));
                RegCloseKey(sub);
                let is_root = matches!(ns_name.as_deref(), Some(".") | Some(""));
                if is_root {
                    if let Some(srv) = servers {
                        out = srv
                            .split(|c| c == ';' || c == ',' || c == ' ')
                            .map(|x| x.trim().to_string())
                            .filter(|x| !x.is_empty())
                            .collect::<Vec<_>>()
                            .join(",");
                    }
                    if !out.is_empty() {
                        break;
                    }
                }
            }
            RegCloseKey(key);
            if !out.is_empty() {
                return out;
            }
        }
        String::new()
    }
}

// RAII latch: REFRESHING clears on drop however the refresh thread ends
// (including a panic inside load_status), so it can never stick on.
struct RefreshGuard;

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        REFRESHING.store(false, Ordering::SeqCst);
    }
}

fn refresh_status() {
    if REFRESHING.swap(true, Ordering::SeqCst) {
        return;
    }
    let Some(tx) = lock_or_recover(&TX).as_ref().cloned() else {
        REFRESHING.store(false, Ordering::SeqCst);
        return;
    };
    if let Err(e) = std::thread::Builder::new().spawn(move || {
        let _guard = RefreshGuard;
        let st = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(load_status)) {
            Ok(st) => st,
            Err(_) => {
                dbglog("load_status panicked in refresh thread");
                Status::default()
            }
        };
        let _ = tx.send(Msg::Status(st));
    }) {
        REFRESHING.store(false, Ordering::SeqCst);
        dbglog(&format!("refresh_status spawn failed: {e}"));
    }
}

// ---- native portproxy repair (no PowerShell) -------------------------------
// Mirrors Repair-DmcPortProxy.ps1 -Mode PortProxy: the six managed forwards
// live on the primary LAN IPv4 and point at the WSL guest; stale legacy ports
// and old-listen-address rules are pruned, missing/wrong rules recreated, then
// config + listener reachability are verified.

const MANAGED_PORTS: [(u16, u16); 6] = [
    (80, 80),
    (443, 443),
    (853, 853),
    (2222, 22),
    (33242, 33242),
    (8080, 8080),
];
const PRUNE_PORTS: [u16; 7] = [3000, 6881, 8443, 9443, 7547, 7557, 7567];

// Managed/prune port lists live in %LOCALAPPDATA%\mochi\ports.conf (edited
// from the GUI "ports" dialog). Missing file -> compiled-in defaults above.
// Format: "listen:connect" lines, then a "[prune]" section with plain ports
// to delete on the current LAN address (GUI removals land there).
fn ports_conf_path() -> std::path::PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(base) if !base.is_empty() => {
            std::path::PathBuf::from(base).join("mochi").join("ports.conf")
        }
        _ => std::env::temp_dir().join("mochi-ports.conf"),
    }
}

#[derive(Clone)]
struct PortsConfig {
    managed: Vec<(u16, u16)>,
    prune: Vec<u16>,
}

fn default_ports_config() -> PortsConfig {
    PortsConfig {
        managed: MANAGED_PORTS.to_vec(),
        prune: PRUNE_PORTS.to_vec(),
    }
}

fn load_ports_config() -> PortsConfig {
    let path = ports_conf_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return default_ports_config();
    };
    let mut managed: Vec<(u16, u16)> = Vec::new();
    let mut prune: Vec<u16> = Vec::new();
    let mut in_prune = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[prune]" {
            in_prune = true;
            continue;
        }
        if line == "[managed]" {
            in_prune = false;
            continue;
        }
        if in_prune {
            let num = line.split(':').next().unwrap_or("").trim();
            match num.parse::<u16>() {
                Ok(port) if port != 0 && !prune.contains(&port) => prune.push(port),
                _ => dbglog(&format!("ports.conf: skipping bad prune line '{line}'")),
            }
            continue;
        }
        let bad = |line: &str| dbglog(&format!("ports.conf: skipping bad line '{line}'"));
        let Some((a, b)) = line.split_once(':') else {
            bad(line);
            continue;
        };
        match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
            (Ok(listen), Ok(connect)) if listen != 0 && connect != 0 => {
                if managed.iter().any(|(l, _)| *l == listen) {
                    dbglog(&format!("ports.conf: duplicate listen {listen} skipped"));
                } else if managed.len() < 64 {
                    managed.push((listen, connect));
                }
            }
            _ => bad(line),
        }
    }
    managed.sort_by_key(|(l, _)| *l);
    PortsConfig { managed, prune }
}

fn managed_ports() -> Vec<(u16, u16)> {
    load_ports_config().managed
}

fn prune_ports() -> Vec<u16> {
    load_ports_config().prune
}

fn save_ports_config(cfg: &PortsConfig) -> Result<(), String> {
    let path = ports_conf_path();
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create state dir {}: {e}", dir.display()))?;
    let mut out = String::from("# mochi managed ports: listen:connect\n[managed]\n");
    for (l, c) in &cfg.managed {
        out.push_str(&format!("{l}:{c}\n"));
    }
    out.push_str("[prune]\n");
    for port in &cfg.prune {
        out.push_str(&format!("{port}\n"));
    }
    let tmp = dir.join(format!(".mochi-ports.tmp{}", std::process::id()));
    std::fs::write(&tmp, &out).map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("could not save {}: {e}", path.display()))
}

#[derive(Clone)]
struct PpRule {
    listen: String,
    lport: u16,
    connect: String,
    cport: u16,
}

fn pp_rows(family: &str) -> Vec<PpRule> {
    let out = run_output("netsh", &["interface", "portproxy", "show", family]);
    let mut rules = Vec::new();
    for line in out.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() != 4 {
            continue;
        }
        let (lport, cport) = match (t[1].parse::<u16>(), t[3].parse::<u16>()) {
            (Ok(a), Ok(b)) => (a, b),
            _ => continue,
        };
        if t[0].parse::<IpAddr>().is_err() {
            continue;
        }
        rules.push(PpRule {
            listen: t[0].to_string(),
            lport,
            connect: t[2].to_string(),
            cport,
        });
    }
    rules
}

fn netsh_pp(args: Vec<String>) -> bool {
    run_timed_status("netsh", &args, Duration::from_secs(30))
        .map(|s| s.success())
        .unwrap_or(false)
}

fn pp_delete(family: &str, r: &PpRule) -> bool {
    netsh_pp(vec![
        "interface".into(),
        "portproxy".into(),
        "delete".into(),
        family.into(),
        format!("listenaddress={}", r.listen),
        format!("listenport={}", r.lport),
    ])
}

fn pp_set(r: &PpRule, wsl: &str, cport: u16) -> bool {
    netsh_pp(vec![
        "interface".into(),
        "portproxy".into(),
        "set".into(),
        "v4tov4".into(),
        format!("listenaddress={}", r.listen),
        format!("listenport={}", r.lport),
        format!("connectaddress={wsl}"),
        format!("connectport={cport}"),
    ])
}

fn pp_add(lan: &str, lport: u16, wsl: &str, cport: u16) -> bool {
    netsh_pp(vec![
        "interface".into(),
        "portproxy".into(),
        "add".into(),
        "v4tov4".into(),
        format!("listenaddress={lan}"),
        format!("listenport={lport}"),
        format!("connectaddress={wsl}"),
        format!("connectport={cport}"),
    ])
}

// Report-only: portproxy needs IP Helper, but never start/stop it here.
fn iphlpsvc_running() -> bool {
    run_output("sc", &["query", "iphlpsvc"]).contains("RUNNING")
}

fn port_open(ip: &str, port: u16) -> bool {
    let addr: SocketAddr = match format!("{ip}:{port}").parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(700)).is_ok()
}

fn is_known_virtual(alias: &str) -> bool {
    let a = alias.to_lowercase();
    a.contains("wsl")
        || a.contains("hyper-v")
        || a.contains("vmware")
        || a.contains("virtualbox")
        || a.contains("docker")
        || a.contains("tailscale")
}

fn primary_lan_ip() -> String {
    // Fast path: UDP-connect picks the egress adapter Windows would use.
    // Works with no route to the internet? No — with no Wi-Fi/Ethernet link
    // the connect fails, so fall back to reading the configured IPv4 off the
    // physical adapter via ipconfig. That keeps status + repairs usable
    // offline (the "not connected to any wifi" failure).
    let via_udp = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    if usable_ipv4(&via_udp) {
        let phys = physical_adapters();
        if phys.is_empty() {
            return via_udp;
        }
        let owner_physical = ipconfig_blocks().iter().any(|(header, body)| {
            let alias = alias_from_header(header);
            let (ips, _) = adapter_ips_and_dns(body);
            ips.iter().any(|ip| ip == &via_udp)
                && phys.iter().any(|p| p.eq_ignore_ascii_case(&alias))
        });
        if owner_physical {
            return via_udp;
        }
    }
    fallback_lan_ip_from_ipconfig()
}

// Pick the first usable IPv4 belonging to a physical adapter. Physical =
// `netsh interface show interface` type "Dedicated" (Wi-Fi/Ethernet);
// virtual switches (WSL/Hyper-V/VMware/Tailscale) report Internal/Loopback.
// Two passes: physical adapters first, then any adapter except known
// virtual ones, so a netsh failure still yields an answer.
fn fallback_lan_ip_from_ipconfig() -> String {
    let blocks = ipconfig_blocks();
    let physical = physical_adapters();
    let first_usable = |want_physical: bool| -> String {
        for (header, body) in &blocks {
            let alias = alias_from_header(header);
            let is_physical = physical.iter().any(|p| p.eq_ignore_ascii_case(&alias));
            if want_physical {
                if !physical.is_empty() && !is_physical {
                    continue;
                }
                if physical.is_empty() {
                    // No netsh answer: skip obviously virtual adapters.
                    if is_known_virtual(&alias) {
                        continue;
                    }
                }
            } else if is_physical || is_known_virtual(&alias) {
                continue; // physical covered by pass 1; virtual never picked here
            }
            let (ips, _) = adapter_ips_and_dns(body);
            if let Some(ip) = ips.into_iter().find(|ip| usable_ipv4(ip)) {
                return ip;
            }
        }
        String::new()
    };
    let ip = first_usable(true);
    if !ip.is_empty() {
        return ip;
    }
    first_usable(false)
}

fn managed_connect_port(lport: u16) -> u16 {
    managed_ports()
        .iter()
        .find(|(p, _)| *p == lport)
        .map(|(_, c)| *c)
        .unwrap_or(lport)
}

// Cross-process repair lock: named mutex "mochi-repair" so a GUI action and
// a headless --fixports/--watcher (or two instances) can never repair at the
// same time. Depth-counted RAII: acquire_repair_lock returns a RepairGuard
// held for the whole native repair; same-thread re-entry (watcher ->
// fix-ports/fix-dns/ddns) just bumps the depth. When the outermost guard
// drops, the mutex is released and its handle closed, so a tray-resident
// GUI holds "mochi-repair" only while actually repairing - a scheduled
// headless run in another process can proceed the moment it finishes.
// Fail-fast (0ms wait): None (already logged) when another process/thread
// holds it. Ownership is proven with WaitForSingleObject(handle, 0), not
// GetLastError()==183: CreateMutexW also succeeds (existing handle) when
// another process holds it, and on a second in-process thread the depth is
// 0, so the 0ms wait times out and we fail fast exactly as cross-process.
// "Global\mochi-repair" only, deliberately fail-closed: a session-local
// fallback would be a different mutex in another session/privilege level
// (split-brain: two repairs at once), so creation failure returns None.
thread_local! {
    static REPAIR_LOCAL: std::cell::RefCell<(usize, i32)> = std::cell::RefCell::new((0, 0));
}

// !Send via *mut (): guards must drop on the acquiring thread (the mutex
// depth/handle live in thread_local REPAIR_LOCAL).
struct RepairGuard(std::marker::PhantomData<*mut ()>);

impl Drop for RepairGuard {
    fn drop(&mut self) {
        let _ = REPAIR_LOCAL.try_with(|local| {
            let mut local = local.borrow_mut();
            if local.1 > 0 {
                local.1 -= 1;
            }
            if local.1 == 0 {
                let handle = std::mem::take(&mut local.0);
                if handle != 0 {
                    unsafe {
                        ReleaseMutex(handle as *mut c_void);
                        CloseHandle(handle as *mut c_void);
                    }
                }
            }
        });
    }
}

fn acquire_repair_lock<F: Fn(String)>(log: &F) -> Option<RepairGuard> {
    let already_owned = REPAIR_LOCAL.with(|local| {
        let mut local = local.borrow_mut();
        if local.1 > 0 {
            local.1 += 1; // this thread already owns it
            true
        } else {
            false
        }
    });
    if already_owned {
        return Some(RepairGuard(std::marker::PhantomData));
    }
    unsafe {
        let handle =
            CreateMutexW(std::ptr::null_mut(), 0, wide(r"Global\mochi-repair").as_ptr());
        if handle.is_null() {
            let err = GetLastError();
            dbglog(&format!("Global\\mochi-repair create failed (error {err})"));
            log(format!(
                "  [FAIL] could not create Global\\mochi-repair mutex (error {err})"
            ));
            return None;
        }
        dbglog(&format!(
            "repair mutex namespace: {}",
            r"Global\mochi-repair"
        ));
        match WaitForSingleObject(handle, 0) {
            WAIT_OBJECT_0 => {}
            WAIT_ABANDONED => {
                dbglog("repair mutex abandoned: previous holder died, ownership taken");
            }
            WAIT_TIMEOUT => {
                CloseHandle(handle);
                log("  [FAIL] another mochi repair is already running (mochi-repair mutex held)".into());
                return None;
            }
            other => {
                let err = GetLastError();
                CloseHandle(handle);
                log(format!(
                    "  [FAIL] WaitForSingleObject on mochi-repair mutex failed ({other}, error {err})"
                ));
                return None;
            }
        }
        REPAIR_LOCAL.with(|local| {
            let mut local = local.borrow_mut();
            local.0 = handle as usize;
            local.1 = 1;
        });
        Some(RepairGuard(std::marker::PhantomData))
    }
}

fn native_fix_ports<F: Fn(String)>(log: F) -> i32 {
    let _repair_guard = match acquire_repair_lock(&log) {
        Some(g) => g,
        None => return 1,
    };
    let lan = primary_lan_ip();
    let wsl = wsl_ip();
    if lan.is_empty() || wsl.is_empty() {
        log(format!(
            "[FAIL] cannot resolve addresses (lan='{lan}' wsl='{wsl}')"
        ));
        return 1;
    }
    log(format!("host {lan} -> wsl {wsl}"));
    if !iphlpsvc_running() {
        log("  [warn] IP Helper service (iphlpsvc) is not running - portproxy rules will not listen".into());
    }
    if wsl_networking_mode() == "mirrored" {
        log("  [warn] WSL networkingMode=mirrored detected - portproxy is usually unnecessary in mirrored mode; applying anyway".into());
    }

    let managed = managed_ports();
    let prune = prune_ports();
    let mut prune_failures = 0;

    // 1. drop legacy ports left by older setups on the current listen address
    for r in pp_rows("v4tov4") {
        if r.listen == lan && prune.contains(&r.lport) {
            if pp_delete("v4tov4", &r) {
                log(format!("  pruned legacy {lan}:{}", r.lport));
            } else {
                prune_failures += 1;
                log(format!("  [FAIL] could not prune {lan}:{}", r.lport));
            }
        }
    }

    // 2. drop managed rules that listen elsewhere or point at a stale guest
    for r in pp_rows("v4tov4") {
        if !managed.iter().any(|(p, _)| *p == r.lport) {
            continue;
        }
        let expect_cport = managed.iter().find(|(p, _)| *p == r.lport).map(|(_, c)| *c).unwrap_or(r.lport);
        if r.listen != lan {
            if pp_delete("v4tov4", &r) {
                log(format!(
                    "  removed stale listen {}:{}",
                    r.listen, r.lport
                ));
            } else {
                prune_failures += 1;
                log(format!(
                    "  [FAIL] could not remove stale listen {}:{}",
                    r.listen, r.lport
                ));
            }
        } else if r.connect != wsl || r.cport != expect_cport {
            if pp_set(&r, &wsl, expect_cport) {
                log(format!(
                    "  rewired {lan}:{} in place (was {}:{})",
                    r.lport, r.connect, r.cport
                ));
            } else {
                prune_failures += 1;
                log(format!(
                    "  [FAIL] could not rewire {}:{}",
                    r.listen, r.lport
                ));
            }
        }
    }

    // 3. legacy IPv6 seed listener
    for r in pp_rows("v6tov4") {
        if r.lport == 6881 {
            if pp_delete("v6tov4", &r) {
                log(format!("  pruned legacy v6 [{}]:6881", r.listen));
            } else {
                prune_failures += 1;
                log(format!("  [FAIL] could not prune legacy v6 [{}]:6881", r.listen));
            }
        }
    }

    // 4. ensure every managed rule exists
    let current = pp_rows("v4tov4");
    for &(lport, cport) in &managed {
        let ok = current.iter().any(|r| {
            r.listen == lan && r.lport == lport && r.connect == wsl && r.cport == cport
        });
        if ok {
            continue;
        }
        if pp_add(&lan, lport, &wsl, cport) {
            log(format!("  added {lan}:{lport} -> {wsl}:{cport}"));
        } else {
            log(format!(
                "  [FAIL] could not add {lan}:{lport} -> {wsl}:{cport}"
            ));
        }
    }

    // 5. verify config and live listener
    let final_rules = pp_rows("v4tov4");
    let mut failures = 0;
    for &(lport, cport) in &managed {
        let cfg = final_rules.iter().any(|r| {
            r.listen == lan && r.lport == lport && r.connect == wsl && r.cport == cport
        });
        let reach = port_open(&lan, lport);
        if !cfg || !reach {
            failures += 1;
        }
        log(format!(
            "  {:>5}  config {:<6}  reachable {}",
            lport,
            if cfg { "ok" } else { "BAD" },
            if reach { "yes" } else { "no" }
        ));
    }

    let total_failures = failures + prune_failures;
    if total_failures == 0 {
        log("[OK] all managed forwards present and reachable".into());
        0
    } else {
        log(format!("[FAIL] {total_failures} forward(s) need attention"));
        1
    }
}

fn start_native_fixports() {
    run_action("Fix Ports", "port repair", Box::new(|log| {
        native_fix_ports(|line| log(line))
    }));
}

// ---------------------------------------------------------------------------
// Native Fix DNS (AdGuard mode). Replaces the PowerShell repair script's DNS
// half: adapter DNS via netsh, NRPT rules via the registry, AdGuard rewrites
// over plain HTTP, a real UDP DNS probe, and a cache flush. No pwsh involved.
// ---------------------------------------------------------------------------

const NRPT_ROOT: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const HKLM: usize = 0x8000_0002;
const KEY_ALL_ACCESS: u32 = 0x000F_003F;

struct NrptRule {
    guid: String,
    servers: Vec<String>,
}

fn nrpt_dot_rules() -> Vec<NrptRule> {
    let mut rules = Vec::new();
    unsafe {
        let mut key: *mut c_void = std::ptr::null_mut();
        let path = wide(NRPT_ROOT);
        if RegOpenKeyExW(HKLM as *mut c_void, path.as_ptr(), 0, 0x20019, &mut key) != 0 {
            return rules;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let rc = RegEnumKeyExW(
                key,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if rc != 0 {
                break;
            }
            idx += 1;
            let guid =
                String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
            let mut sub: *mut c_void = std::ptr::null_mut();
            let sub_w = wide(&guid);
            if RegOpenKeyExW(key, sub_w.as_ptr(), 0, 0x20019, &mut sub) != 0 {
                continue;
            }
            let ns_name = reg_string(sub, "Name");
            let servers =
                reg_string(sub, "GenericDNSServers").or_else(|| reg_string(sub, "NameServers"));
            RegCloseKey(sub);
            let is_root = matches!(ns_name.as_deref(), Some(".") | Some(""));
            if !is_root {
                continue;
            }
            if let Some(srv) = servers {
                let list: Vec<String> = srv
                    .split(|c| c == ';' || c == ',' || c == ' ')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect();
                rules.push(NrptRule { guid, servers: list });
            }
        }
        RegCloseKey(key);
    }
    rules
}

fn nrpt_delete(guid: &str) -> bool {
    unsafe {
        let mut key: *mut c_void = std::ptr::null_mut();
        let path = wide(NRPT_ROOT);
        if RegOpenKeyExW(HKLM as *mut c_void, path.as_ptr(), 0, KEY_ALL_ACCESS, &mut key) != 0 {
            return false;
        }
        let sub = wide(guid);
        let rc = RegDeleteKeyW(key, sub.as_ptr());
        RegCloseKey(key);
        rc == 0
    }
}

unsafe fn reg_set_multi_sz(key: *mut c_void, name: &str, values: &[&str]) -> bool { unsafe {
    let mut data: Vec<u16> = Vec::new();
    for v in values {
        data.extend(v.encode_utf16());
        data.push(0);
    }
    data.push(0);
    let bytes = std::slice::from_raw_parts(data.as_ptr() as *const u8, data.len() * 2);
    let n = wide(name);
    RegSetValueExW(key, n.as_ptr(), 0, 7, bytes.as_ptr(), bytes.len() as u32) == 0
}}

unsafe fn reg_set_sz(key: *mut c_void, name: &str, value: &str) -> bool { unsafe {
    let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = std::slice::from_raw_parts(data.as_ptr() as *const u8, data.len() * 2);
    let n = wide(name);
    RegSetValueExW(key, n.as_ptr(), 0, 1, bytes.as_ptr(), bytes.len() as u32) == 0
}}

unsafe fn reg_set_dword(key: *mut c_void, name: &str, value: u32) -> bool { unsafe {
    let n = wide(name);
    RegSetValueExW(
        key,
        n.as_ptr(),
        0,
        4,
        &value as *const u32 as *const u8,
        4,
    ) == 0
}}

// Writes one '.' NRPT rule pointing at `wsl` under a fresh GUID.
fn nrpt_write(wsl: &str) -> bool {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let x = nanos ^ ((std::process::id() as u128) << 64) ^ 0x9E37_79B9_7F4A_7C15;
    let guid = format!(
        "{{{:08X}-{:04X}-{:04X}-{:04X}-{:012X}}}",
        (x & 0xFFFF_FFFF) as u32,
        ((x >> 32) & 0xFFFF) as u16,
        (((x >> 48) & 0x0FFF) as u16) | 0x4000,
        (((x >> 60) & 0x3FFF) as u16) | 0x8000,
        ((x >> 76) & 0xFFFF_FFFF_FFFF) as u64
    );
    unsafe {
        let mut root: *mut c_void = std::ptr::null_mut();
        let path = wide(NRPT_ROOT);
        let mut disp = 0u32;
        if RegCreateKeyExW(
            HKLM as *mut c_void,
            path.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            std::ptr::null_mut(),
            &mut root,
            &mut disp,
        ) != 0
        {
            return false;
        }
        let mut key: *mut c_void = std::ptr::null_mut();
        let sub = wide(&guid);
        if RegCreateKeyExW(
            root,
            sub.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_ALL_ACCESS,
            std::ptr::null_mut(),
            &mut key,
            &mut disp,
        ) != 0
        {
            RegCloseKey(root);
            return false;
        }
        let mut ok = true;
        ok &= reg_set_multi_sz(key, "Name", &["."]);
        ok &= reg_set_sz(key, "GenericDNSServers", wsl);
        ok &= reg_set_sz(key, "Comment", "AdGuard (WSL)");
        ok &= reg_set_sz(key, "DisplayName", "");
        ok &= reg_set_sz(key, "IPSECCARestriction", "");
        ok &= reg_set_dword(key, "ConfigOptions", 8);
        ok &= reg_set_dword(key, "Version", 2);
        RegCloseKey(key);
        RegCloseKey(root);
        if !ok {
            // Do not orphan a partially-written GUID subkey.
            nrpt_delete(&guid);
        }
        dbglog(&format!("nrpt_write {} -> {} ok={}", guid, wsl, ok));
        ok
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn dechunk(input: &str) -> String {
    // Work on bytes throughout: slicing a &str at a chunk-size offset panics
    // when the size lands inside a multibyte character. Decode once, lossily.
    let mut s: &[u8] = input.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    loop {
        let line_end = match s.windows(2).position(|w| w == b"\r\n") {
            Some(i) => i,
            None => break,
        };
        let size_line = String::from_utf8_lossy(&s[..line_end]);
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("").trim(), 16)
            .unwrap_or(0);
        if size == 0 {
            break;
        }
        let rest = &s[line_end + 2..];
        if rest.len() < size {
            out.extend_from_slice(rest);
            break;
        }
        out.extend_from_slice(&rest[..size]);
        let after = &rest[size..];
        s = if after.starts_with(b"\r\n") { &after[2..] } else { after };
    }
    String::from_utf8_lossy(&out).into_owned()
}

// Minimal plain-HTTP client: AdGuard's control API listens on
// http://wsl:5080, so the app needs no TLS stack at all.
fn http_request(
    ip: &str,
    port: u16,
    method: &str,
    path: &str,
    auth: &str,
    body: Option<&str>,
) -> Option<(u16, String)> {
    let addr: SocketAddr = format!("{ip}:{port}").parse().ok()?;
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nAuthorization: Basic {auth}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let split = text.find("\r\n\r\n")?;
    let head = &text[..split];
    let rest = &text[split + 4..];
    let status = head.lines().next()?.split_whitespace().nth(1)?.parse::<u16>().ok()?;
    let chunked = head.to_lowercase().contains("transfer-encoding: chunked");
    Some((status, if chunked { dechunk(rest) } else { rest.to_string() }))
}

fn json_value(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str(text).ok()
}

fn val_str(v: &serde_json::Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_string()
    } else if v.is_number() || v.is_boolean() {
        v.to_string()
    } else {
        String::new()
    }
}

fn val_field(root: &serde_json::Value, key: &str) -> Option<String> {
    root.get(key).map(val_str).filter(|s| !s.is_empty())
}

fn json_field(chunk: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let at = chunk.find(&needle)?;
    let after = &chunk[at + needle.len()..];
    let colon = after.find(':')?;
    let rest = after[colon + 1..].trim_start();
    if let Some(quoted) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    if let Some(esc) = chars.next() {
                        match esc {
                            'n' => out.push('\n'),
                            't' => out.push('\t'),
                            'u' => {
                                for _ in 0..4 {
                                    chars.next();
                                }
                                out.push('?');
                            }
                            other => out.push(other),
                        }
                    }
                }
                '"' => break,
                other => out.push(other),
            }
        }
        Some(out)
    } else {
        let end = rest.find(|c| c == ',' || c == '}').unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

// Never logs values; returns None when the credentials are absent.
fn adguard_creds() -> Option<(String, String)> {
    // Same parser as everywhere else: trimmed key, optional `export `,
    // unquoted inline-comment stripping, first non-empty value wins.
    let paths = dotenv_candidates();
    let user = paths
        .iter()
        .find_map(|p| dotenv_get(p, "ADGUARDHOME_USERNAME"));
    let pass = paths
        .iter()
        .find_map(|p| dotenv_get(p, "ADGUARDHOME_PASSWORD"));
    match (user, pass) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => Some((u, p)),
        _ => None,
    }
}

fn adguard_sync<F: Fn(String)>(wsl: &str, lan: &str, log: &F) -> bool {
    let domain = mochi_domain();
    let fq = fqdn();
    if fq.is_empty() {
        // Domain unconfigured: nothing was synced - callers must not claim
        // rewrites are in place. True = "not a failure", not "rewrites done".
        log("  [warn] skipping rewrite sync: MOCHI_DOMAIN/MOCHI_DDNS_RECORD not set (no rewrites written)".into());
        return true;
    }
    let Some((user, pass)) = adguard_creds() else {
        log("  [warn] AdGuard credentials not found; rewrites skipped".into());
        return false;
    };
    let auth = base64(format!("{user}:{pass}").as_bytes());
    let Some((status, body)) = http_request(wsl, 5080, "GET", "/control/rewrite/list", &auth, None)
    else {
        log("  [warn] rewrite list failed (no response from AdGuard)".into());
        return false;
    };
    if status != 200 {
        log(format!("  [warn] rewrite list failed (HTTP {status})"));
        return false;
    }
    let mut parsed_list: Option<Vec<(String, String)>> = None;
    if let Some(root) = json_value(&body) {
        let arr = root
            .as_array()
            .or_else(|| root.get("rewrites").and_then(|v| v.as_array()));
        if let Some(arr) = arr {
            parsed_list = Some(
                arr.iter()
                    .filter_map(|obj| {
                        let d = obj.get("domain").map(val_str).filter(|s| !s.is_empty())?;
                        let a = obj.get("answer").map(val_str).filter(|s| !s.is_empty())?;
                        Some((d, a))
                    })
                    .collect(),
            );
        }
    }
    let list: Vec<(String, String)> = parsed_list.unwrap_or_else(|| {
        body.split('}')
            .filter_map(|obj| {
                let d = json_field(obj, "domain")?;
                let a = json_field(obj, "answer")?;
                Some((d, a))
            })
            .collect()
    });
    let mut ok = true;
    let domains: Vec<String> = vec![fq.clone(), format!("*.{domain}")];
    for domain in &domains {
        let domain = domain.as_str();
        let mut already = false;
        for (d, answer) in &list {
            if d != domain {
                continue;
            }
            if answer == lan {
                log(format!("  rewrite ok {domain} -> {lan}"));
                already = true;
                continue;
            }
            let req = format!("{{\"domain\":\"{domain}\",\"answer\":\"{answer}\"}}");
            match http_request(wsl, 5080, "POST", "/control/rewrite/delete", &auth, Some(&req)) {
                Some((s, _)) if s == 200 => log(format!("  rewrite removed {domain} -> {answer}")),
                _ => {
                    ok = false;
                    log(format!("  [warn] rewrite remove failed {domain} (was {answer})"));
                }
            }
        }
        if already {
            continue;
        }
        let req = format!("{{\"domain\":\"{domain}\",\"answer\":\"{lan}\",\"enabled\":true}}");
        match http_request(wsl, 5080, "POST", "/control/rewrite/add", &auth, Some(&req)) {
            Some((s, _)) if s == 200 => log(format!("  rewrite set {domain} -> {lan}")),
            Some((s, _)) => {
                ok = false;
                log(format!("  [warn] rewrite add failed {domain} (HTTP {s})"));
            }
            None => {
                ok = false;
                log(format!("  [warn] rewrite add failed {domain} (no response)"));
            }
        }
    }
    ok
}

// ---------------------------------------------------------------------------
// Native DDNS (Porkbun) over WinHTTP: HTTPS + JSON without a TLS crate.
// Mirrors Update-PorkbunDDNS.ps1: the DDNS record is a CNAME to
// <lan-ip>.nip.io, and any A record still holding the old IP is updated too.
// Secrets come from the process env or %USERPROFILE%\.env; never logged.
// ---------------------------------------------------------------------------

const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access_type: u32,
        proxy: *const u16,
        bypass: *const u16,
        flags: u32,
    ) -> *mut c_void;
    fn WinHttpConnect(
        session: *mut c_void,
        host: *const u16,
        port: u16,
        reserved: u32,
    ) -> *mut c_void;
    fn WinHttpOpenRequest(
        connect: *mut c_void,
        verb: *const u16,
        object: *const u16,
        version: *const u16,
        referrer: *const u16,
        accept_types: *const *const u16,
        flags: u32,
    ) -> *mut c_void;
    fn WinHttpSendRequest(
        request: *mut c_void,
        headers: *const u16,
        headers_len: u32,
        optional: *const c_void,
        optional_len: u32,
        total_len: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        request: *mut c_void,
        info_level: u32,
        name: *const u16,
        buffer: *mut c_void,
        buffer_len: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        request: *mut c_void,
        buffer: *mut c_void,
        to_read: u32,
        read: *mut u32,
    ) -> i32;
    fn WinHttpSetTimeouts(
        session: *mut c_void,
        resolve: i32,
        connect: i32,
        send: i32,
        receive: i32,
    ) -> i32;
    fn WinHttpCloseHandle(handle: *mut c_void) -> i32;
}

fn split_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("unsupported URL (only http/https)".into());
    };
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if secure { 443 } else { 80 };
    // Bracketed IPv6 literal: [::1] or [::1]:8443. A bare rsplit(':') would
    // chop the address itself. Invalid/overflowing ports are an error, never
    // silently replaced with the default.
    let parse_port = |p: &str| -> Result<u16, String> {
        p.parse::<u16>()
            .map_err(|_| format!("invalid port '{p}' in URL"))
    };
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| "unterminated '[' in IPv6 URL host".to_string())?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(format!("unexpected '{after}' after ']' in URL host"));
        };
        (h.to_string(), port)
    } else if host_port.matches(':').count() == 1 {
        let (h, p) = host_port.rsplit_once(':').expect("one colon");
        (h.to_string(), parse_port(p)?)
    } else {
        // No port (or a bare unbracketed IPv6 literal, taken whole).
        (host_port.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("empty host in URL".into());
    }
    Ok((secure, host, port, path.to_string()))
}

// Small blocking HTTPS/HTTP client. Returns (status, body); status 0 means the
// request never reached the server.
fn winhttp_request(
    method: &str,
    url: &str,
    headers: &str,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let (secure, host, port, path) = split_url(url)?;
    unsafe {
        let session = WinHttpOpen(
            wide("mochi/0.1").as_ptr(),
            0, // WINHTTP_ACCESS_TYPE_DEFAULT_PROXY
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        WinHttpSetTimeouts(session, 10_000, 10_000, 30_000, 60_000);

        let connect = WinHttpConnect(session, wide(&host).as_ptr(), port, 0);
        if connect.is_null() {
            WinHttpCloseHandle(session);
            return Err(format!("cannot connect to {host}"));
        }

        let request = WinHttpOpenRequest(
            connect,
            wide(method).as_ptr(),
            wide(&path).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            if secure { WINHTTP_FLAG_SECURE } else { 0 },
        );
        if request.is_null() {
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest failed".into());
        }

        let header_block = if headers.is_empty() {
            "\r\n".to_string()
        } else {
            format!("{headers}\r\n")
        };
        let header_w = wide(&header_block);
        let body_bytes = body.unwrap_or("").as_bytes();
        let body_ptr = if body_bytes.is_empty() {
            std::ptr::null()
        } else {
            body_bytes.as_ptr() as *const c_void
        };

        // dwHeadersLength/dwOptionalLength = -1 means "null terminated" for
        // headers; the body length is explicit.
        let sent = WinHttpSendRequest(
            request,
            header_w.as_ptr(),
            u32::MAX,
            body_ptr,
            body_bytes.len() as u32,
            body_bytes.len() as u32,
            0,
        );
        if sent == 0 {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("request failed (DNS, TLS or timeout)".into());
        }
        if WinHttpReceiveResponse(request, std::ptr::null_mut()) == 0 {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("no response from server".into());
        }

        let mut status = 0u32;
        let mut size = 4u32;
        let mut index = 0u32;
        if WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status as *mut u32 as *mut c_void,
            &mut size,
            &mut index,
        ) == 0
        {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);
            return Err("WinHttpQueryHeaders failed".into());
        }

        let mut out = Vec::new();
        loop {
            let mut buf = [0u8; 8192];
            let mut read = 0u32;
            let ok = WinHttpReadData(
                request,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut read,
            );
            if ok == 0 {
                // Error after a partial body is a failure, not a short
                // success: callers must not act on a truncated response.
                WinHttpCloseHandle(request);
                WinHttpCloseHandle(connect);
                WinHttpCloseHandle(session);
                return Err("WinHttpReadData failed".into());
            }
            if read == 0 {
                break; // EOF: ok != 0 and nothing read
            }
            // Cap the accumulated body at 1 MiB.
            let room = (1024 * 1024usize).saturating_sub(out.len());
            let take = (read as usize).min(room).min(buf.len());
            out.extend_from_slice(&buf[..take]);
            if take < read as usize {
                break;
            }
        }

        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        Ok((status as u16, String::from_utf8_lossy(&out).into_owned()))
    }
}

fn json_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", json_escape(s)))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn home_path() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
}

// Value half of a `key=value` line: quoted values keep their inner text
// verbatim; unquoted values lose a trailing ` #...` comment (only when the
// `#` is preceded by a space, so `val#x` survives intact).
fn dotenv_value(raw: &str) -> String {
    let v = raw.trim();
    if let Some(rest) = v.strip_prefix('"') {
        // Double-quoted: \" is an escaped quote (does not end the value);
        // unescape \" -> " and \\ -> \. Other backslashes stay verbatim.
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                },
                '"' => {
                    closed = true;
                    break;
                }
                _ => out.push(c),
            }
        }
        let _ = closed; // unterminated: leading quote stripped, same text
        return out;
    }
    if v.len() >= 2 {
        let first = v.as_bytes()[0];
        if first == b'\'' {
            if let Some(end) = v[1..].find('\'') {
                return v[1..1 + end].to_string();
            }
            return v[1..].to_string();
        }
    }
    let v = match v.find(" #") {
        Some(i) => &v[..i],
        None => v,
    };
    v.trim().to_string()
}

// One dotenv line -> (key, value) if it is an assignment. Trims the key
// before '=', tolerates an optional `export ` prefix, skips blanks/comments.
fn parse_env_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let line = match line.strip_prefix("export") {
        Some(rest)
            if rest
                .chars()
                .next()
                .map_or(false, |c| c.is_whitespace()) =>
        {
            rest.trim_start()
        }
        _ => line,
    };
    let (k, v) = line.split_once('=')?;
    let k = k.trim();
    if k.is_empty() {
        return None;
    }
    Some((k.to_string(), dotenv_value(v)))
}

fn dotenv_get(path: &std::path::Path, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some((k, v)) = parse_env_line(line) {
            if k == key && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

// Extra dotenv file named by MOCHI_EXTRA_ENV_FILE, looked up only in the
// process env and %USERPROFILE%\.env, so env_secret never recurses.
fn home_is_set() -> bool {
    std::env::var_os("USERPROFILE").map_or(false, |v| !v.is_empty())
}

fn extra_env_file() -> Option<std::path::PathBuf> {
    if let Ok(v) = std::env::var("MOCHI_EXTRA_ENV_FILE") {
        let v = v.trim();
        if !v.is_empty() {
            return Some(std::path::PathBuf::from(v));
        }
    }
    // Without USERPROFILE, home_path().join(".env") would be a bare relative
    // ".env" in the cwd - refuse to read that.
    if !home_is_set() {
        return None;
    }
    dotenv_get(&home_path().join(".env"), "MOCHI_EXTRA_ENV_FILE")
        .map(|v| std::path::PathBuf::from(v.trim()))
}

// %USERPROFILE%\.env first, then the configured extra dotenv file (if any).
fn dotenv_candidates() -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();
    if home_is_set() {
        candidates.push(home_path().join(".env"));
    }
    if let Some(extra) = extra_env_file() {
        if !candidates.contains(&extra) {
            candidates.push(extra);
        }
    }
    // With no USERPROFILE, never fall back to a relative candidate (cwd .env).
    if !home_is_set() {
        candidates.retain(|p| p.is_absolute());
    }
    candidates
}

// Process env wins, then %USERPROFILE%\.env, then MOCHI_EXTRA_ENV_FILE.
// Hits are memoized per process for 60s: tile_values/paint consults this
// every frame and must not re-read .env from disk each time; rotation/
// revocation of a cached key is picked up within 60s. Misses are NOT
// cached, so creation/rotation of a missing key is picked up on the next
// call (process-env reads for missing keys are cheap; missing file keys
// re-read the file - intended). Semantics (trim, first non-empty wins)
// are otherwise identical to the uncached lookup.
fn env_secret(key: &str) -> Option<String> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, String)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = lock_or_recover(cache);
        if let Some((at, v)) = guard.get(key) {
            if at.elapsed() < Duration::from_secs(60) {
                return Some(v.clone());
            }
        }
    }
    let found = env_secret_uncached(key);
    if let Some(v) = &found {
        lock_or_recover(cache).insert(key.to_string(), (Instant::now(), v.clone()));
    }
    found
}

fn env_secret_uncached(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key) {
        let v = v.trim();
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    dotenv_candidates().iter().find_map(|p| dotenv_get(p, key))
}

fn mochi_domain() -> String {
    env_secret("MOCHI_DOMAIN").unwrap_or_default()
}

fn ddns_record() -> String {
    env_secret("MOCHI_DDNS_RECORD").unwrap_or_default()
}

fn fqdn() -> String {
    let domain = mochi_domain();
    let record = ddns_record();
    if domain.is_empty() || record.is_empty() {
        String::new()
    } else {
        format!("{record}.{domain}")
    }
}

fn gotify_config() -> Option<(String, String)> {
    let mut url = env_secret("GOTIFY_URL");
    let mut token = env_secret("GOTIFY_TOKEN").or_else(|| env_secret("GOTIFY_CLIENT_TOKEN"));

    // ~/gotify-notify.conf uses "server-url = ..." / "access-token = ...".
    if let Ok(text) = std::fs::read_to_string(home_path().join("gotify-notify.conf")) {
        for line in text.lines() {
            let line = line.trim();
            // Only assign non-empty values: a blank `server-url =` line must
            // not shadow a real value on a later line (mirror dotenv_get).
            if url.is_none() {
                if let Some(v) = line.strip_prefix("server-url") {
                    if let Some(v) = v.trim_start().strip_prefix('=') {
                        let v = dotenv_value(v);
                        if !v.is_empty() {
                            url = Some(v);
                        }
                    }
                }
            }
            if token.is_none() {
                if let Some(v) = line.strip_prefix("access-token") {
                    if let Some(v) = v.trim_start().strip_prefix('=') {
                        let v = dotenv_value(v);
                        if !v.is_empty() {
                            token = Some(v);
                        }
                    }
                }
            }
        }
    }
    let token = token?;
    let url = url?;
    Some((url, token))
}

// Best effort: a failed notification never fails the caller.
fn gotify_send(title: &str, message: &str, priority: u8) -> bool {
    let Some((url, token)) = gotify_config() else {
        return false;
    };
    let body = format!(
        "{{\"title\":{},\"message\":{},\"priority\":{},\"extras\":{{\"client::display\":{{\"contentType\":\"text/markdown\"}}}}}}",
        json_quote(title),
        json_quote(message),
        priority
    );
    let headers = format!("X-Gotify-Key: {token}\r\nContent-Type: application/json");
    matches!(
        winhttp_request("POST", &format!("{}/message", url.trim_end_matches('/')), &headers, Some(&body)),
        Ok((status, _)) if (200..300).contains(&status)
    )
}

struct PorkbunAuth {
    key: String,
    secret: String,
}

struct DnsRecord {
    id: String,
    name: String,
    rtype: String,
    content: String,
    ttl: String,
}

fn parse_records(body: &str) -> Vec<DnsRecord> {
    if let Some(root) = json_value(body) {
        if let Some(records) = root.get("records").and_then(|v| v.as_array()) {
            return records
                .iter()
                .filter_map(|obj| {
                    let id = obj.get("id").map(val_str).filter(|s| !s.is_empty())?;
                    let name = obj.get("name").map(val_str).filter(|s| !s.is_empty())?;
                    let rtype = obj.get("type").map(val_str).filter(|s| !s.is_empty())?;
                    let content = obj.get("content").map(val_str).filter(|s| !s.is_empty())?;
                    let ttl = obj
                        .get("ttl")
                        .map(val_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "600".to_string());
                    Some(DnsRecord { id, name, rtype, content, ttl })
                })
                .collect();
        }
    }
    body.split('}')
        .filter_map(|chunk| {
            Some(DnsRecord {
                id: json_field(chunk, "id")?,
                name: json_field(chunk, "name")?,
                rtype: json_field(chunk, "type")?,
                content: json_field(chunk, "content")?,
                ttl: json_field(chunk, "ttl").unwrap_or_else(|| "600".to_string()),
            })
        })
        .collect()
}

fn usable_ipv4(ip: &str) -> bool {
    matches!(ip.parse::<Ipv4Addr>(), Ok(a) if !a.is_loopback() && !a.is_link_local())
}

fn json_warnings(text: &str) -> Vec<String> {
    if let Some(root) = json_value(text) {
        if let Some(warnings) = root.get("warnings").and_then(|v| v.as_array()) {
            return warnings
                .iter()
                .map(val_str)
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    let Some(w) = text.find("\"warnings\"") else {
        return Vec::new();
    };
    let rest = &text[w..];
    let Some(start) = rest.find('[') else {
        return Vec::new();
    };
    let rest = &rest[start + 1..];
    let seg = &rest[..rest.find(']').unwrap_or(rest.len())];
    let mut out = Vec::new();
    let mut chars = seg.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut s = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        s.push(next);
                    }
                } else if ch == '"' {
                    break;
                } else {
                    s.push(ch);
                }
            }
            out.push(s);
        }
    }
    out
}

fn porkbun_post(auth: &PorkbunAuth, path: &str, extra: &str) -> Result<String, String> {
    let mut body = format!(
        "{{\"apikey\":{},\"secretapikey\":{}",
        json_quote(&auth.key),
        json_quote(&auth.secret)
    );
    if !extra.is_empty() {
        body.push(',');
        body.push_str(extra);
    }
    body.push('}');

    let url = format!("https://api.porkbun.com/api/json/v3{path}");
    let headers = "Content-Type: application/json\r\nAccept: application/json";
    let delays = [2u64, 6u64];
    let mut last = String::new();

    for attempt in 0..3 {
        match winhttp_request("POST", &url, headers, Some(&body)) {
            Ok((status, text)) if (200..300).contains(&status) => {
                let parsed = json_value(&text);
                let state = parsed
                    .as_ref()
                    .and_then(|root| val_field(root, "status"))
                    .or_else(|| json_field(&text, "status"))
                    .unwrap_or_default();
                if state.eq_ignore_ascii_case("SUCCESS") {
                    // Porkbun returns SUCCESS+warnings when the zone is
                    // delegated elsewhere and the record resolves nothing.
                    let warns = json_warnings(&text);
                    if !warns.is_empty() {
                        return Err(format!("Porkbun API warning ({path}): {}", warns.join("; ")));
                    }
                    return Ok(text);
                }
                let msg = parsed
                    .as_ref()
                    .and_then(|root| val_field(root, "message"))
                    .or_else(|| json_field(&text, "message"))
                    .unwrap_or_default();
                return Err(format!("Porkbun API error ({path}): {state} {msg}"));
            }
            Ok((status, text)) => {
                let msg = json_value(&text)
                    .as_ref()
                    .and_then(|root| val_field(root, "message"))
                    .or_else(|| json_field(&text, "message"))
                    .unwrap_or_default();
                last = format!("HTTP {status} {msg}");
                // Auth/4xx fail fast; 429 and 5xx are worth retrying.
                if !(status == 429 || status >= 500) || attempt == 2 {
                    return Err(format!("Porkbun API call failed ({path}): {last}"));
                }
            }
            Err(e) => {
                last = e;
                if attempt == 2 {
                    return Err(format!("Porkbun API call failed ({path}): {last}"));
                }
            }
        }
        std::thread::sleep(Duration::from_secs(delays[attempt]));
        dbglog(&format!("porkbun {path} transient failure, retrying"));
    }
    Err(format!("Porkbun API call failed ({path}): {last}"))
}

fn ddns_run<F: Fn(String)>(log: &F) -> Result<String, String> {
    let domain = mochi_domain();
    if domain.is_empty() {
        return Err("MOCHI_DOMAIN is not set (see README)".into());
    }
    let record = ddns_record();
    if record.is_empty() {
        return Err("MOCHI_DDNS_RECORD is not set (see README)".into());
    }
    let (Some(key), Some(secret)) = (env_secret("PORKBUN_API_KEY"), env_secret("PORKBUN_SECRET_API_KEY"))
    else {
        return Err("PORKBUN_API_KEY / PORKBUN_SECRET_API_KEY missing".into());
    };
    let auth = PorkbunAuth { key, secret };

    let ip = primary_lan_ip();
    if !usable_ipv4(&ip) {
        return Err("no usable LAN IPv4 found".into());
    }
    let alias = adapter_alias_for(&ip);
    log(format!("adapter '{alias}'  current IP {ip}"));

    let listing = porkbun_post(&auth, &format!("/dns/retrieve/{domain}"), "")?;
    let records = parse_records(&listing);

    let record_name = fqdn();
    let found = records
        .iter()
        .find(|r| r.rtype == "CNAME" && r.name == record_name);
    if found.is_none() {
        log(format!("{record_name} CNAME missing; creating it ..."));
        let wanted0 = format!("{ip}.nip.io");
        let extra = format!(
            "\"name\":{},\"type\":\"CNAME\",\"content\":{},\"ttl\":\"600\"",
            json_quote(&record),
            json_quote(&wanted0)
        );
        porkbun_post(&auth, &format!("/dns/create/{domain}"), &extra)?;
        log("flushing DNS cache ...".into());
        flush_dns();
        return Ok(format!("**{domain}** created: {record_name} CNAME {wanted0}"));
    }
    let rec = found.unwrap();

    let current = rec.content.clone();
    log(format!("current: {record_name} CNAME {current}"));

    let old_ip = current
        .split('.')
        .take(4)
        .collect::<Vec<_>>()
        .join(".");
    let old_ip_valid = usable_ipv4(&old_ip);
    if !old_ip_valid {
        log(format!(
            "recorded content '{current}' does not start with a valid IPv4; A-record matching skipped"
        ));
    }

    // Plan: the DDNS record CNAME, plus any A record still pointing at the old IP.
    let mut plan: Vec<(String, String, String, String, String)> = Vec::new();
    let wanted = format!("{ip}.nip.io");
    if current != wanted {
        plan.push((
            rec.id.clone(),
            record.clone(),
            "CNAME".to_string(),
            wanted.clone(),
            rec.ttl.clone(),
        ));
    }
    if old_ip_valid && old_ip != ip {
        for r in &records {
            if r.rtype == "A" && r.content == old_ip {
                let short = r.name.split('.').next().unwrap_or(&r.name).to_string();
                plan.push((
                    r.id.clone(),
                    short,
                    "A".to_string(),
                    ip.clone(),
                    r.ttl.clone(),
                ));
            }
        }
    }

    if plan.is_empty() {
        log("[OK] already up to date".into());
        return Ok("no changes".into());
    }
    for (_, name, rtype, content, ttl) in &plan {
        log(format!("plan: {name} {rtype} {content} ttl={ttl}"));
    }

    for (id, name, rtype, content, ttl) in &plan {
        let extra = format!(
            "\"name\":{},\"type\":{},\"content\":{},\"ttl\":{}",
            json_quote(name),
            json_quote(rtype),
            json_quote(content),
            json_quote(ttl)
        );
        porkbun_post(&auth, &format!("/dns/edit/{domain}/{id}"), &extra)?;
        log(format!("updated {name}.{domain} {rtype} {content}"));
    }

    let listing2 = porkbun_post(&auth, &format!("/dns/retrieve/{domain}"), "")?;
    let records2 = parse_records(&listing2);
    for (id, name, rtype, content, _ttl) in &plan {
        if !records2.iter().any(|r| &r.id == id && &r.content == content) {
            return Err(format!("verify failed: {name} {rtype} content is not {content} after edit"));
        }
    }
    log("verified: Porkbun record(s) match plan".into());

    log("flushing DNS cache ...".into());
    flush_dns();

    Ok(format!(
        "**{domain}** updated: {old_ip} -> {ip}\n\n{} record(s) edited ({})",
        plan.len(),
        plan.iter().map(|p| p.1.clone()).collect::<Vec<_>>().join(", ")
    ))
}

fn native_ddns<F: Fn(String)>(log: F, notify: bool) -> i32 {
    let _repair_guard = match acquire_repair_lock(&log) {
        Some(g) => g,
        None => return 1,
    };
    match ddns_run(&log) {
        Ok(summary) => {
            log(format!("[OK] {summary}"));
            if notify {
                gotify_send("Porkbun DDNS updated", &summary, 5);
            }
            0
        }
        Err(e) => {
            log(format!("[FAIL] {e}"));
            if notify {
                let domain = mochi_domain();
                let label = if domain.is_empty() { "DDNS".to_string() } else { domain };
                gotify_send(
                    "Porkbun DDNS failed",
                    &format!("**{label}** update failed:\n\n{e}"),
                    8,
                );
            }
            1
        }
    }
}

fn start_native_ddns() {
    // Button runs stay silent in Gotify (same as -NoNotify in the script).
    run_action("Update DDNS", "DDNS update", Box::new(|log| {
        native_ddns(|line| log(line), false)
    }));
}

// ---------------------------------------------------------------------------
// Native network-change watcher: same order and state file as
// Update-OnNetworkChange.ps1 (portproxy -> conditional AdGuard -> DDNS ->
// flush -> "LANIP|WSLIP"), with exactly one Gotify summary per changed run.
// ---------------------------------------------------------------------------

fn watcher_state_path() -> std::path::PathBuf {
    if let Some(v) = env_secret("MOCHI_STATE_FILE") {
        let v = v.trim();
        if !v.is_empty() {
            return std::path::PathBuf::from(v);
        }
    }
    match std::env::var_os("LOCALAPPDATA") {
        Some(base) if !base.is_empty() => {
            std::path::PathBuf::from(base).join("mochi").join("state.txt")
        }
        _ => std::env::temp_dir().join("mochi-state.txt"),
    }
}

// Atomic state write: tmp file in the same directory, then rename over the
// target, so a crash mid-write can never leave a truncated state file.
// Directory/write/rename errors are surfaced, never swallowed.
fn write_state_atomic(path: &std::path::Path, contents: &str) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create state dir {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(
        ".mochi-state.tmp{}",
        std::process::id()
    ));
    std::fs::write(&tmp, contents.as_bytes())
        .map_err(|e| format!("could not write state tmp {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("could not rename state tmp into {}: {e}", path.display())
    })
}

fn dns_points_at_wsl(lan: &str, wsl: &str) -> bool {
    if adapter_dns4(lan).iter().any(|s| s == wsl) {
        return true;
    }
    nrpt_dot_rules()
        .iter()
        .any(|r| r.servers.iter().any(|s| s == wsl))
}

fn native_watcher<F: Fn(String)>(log: F, notify: bool, force: bool, quiet_detect: bool) -> i32 {
    let _repair_guard = match acquire_repair_lock(&log) {
        Some(g) => g,
        None => return 1,
    };
    let fail = |step: &str, reason: &str| -> i32 {
        log(format!(
            "[FAIL] {step} failed: {reason} State NOT updated; will retry on next network change."
        ));
        if notify {
            gotify_send(
                "Network watcher failed",
                &format!("**{step}** failed:\n\n{reason}"),
                8,
            );
        }
        1
    };
    // Detect-stage only: periodic polling stays quiet (no Gotify, exit 0)
    // when the network/WSL is simply down; repair failures still use fail().
    let detect_fail = |step: &str, reason: &str| -> i32 {
        if quiet_detect {
            log(format!("[warn] {step} - skipped quietly (poll): {reason}"));
            0
        } else {
            fail(step, reason)
        }
    };

    log("checking LAN and WSL addresses ...".into());
    let lan = primary_lan_ip();
    if !usable_ipv4(&lan) {
        return detect_fail("Detect LAN IP", "no usable IPv4 on a physical adapter");
    }
    let alias = adapter_alias_for(&lan);
    if alias.is_empty() {
        return detect_fail("Detect LAN adapter", "no adapter owns the LAN IP");
    }
    let mut wsl = String::new();
    for attempt in 0..3 {
        wsl = wsl_ip();
        if usable_ipv4(&wsl) {
            break;
        }
        if attempt < 2 {
            log(format!("WSL IP not ready yet; waiting 4s to settle (attempt {} of 3) ...", attempt + 1));
            std::thread::sleep(Duration::from_secs(4));
        }
    }
    if !usable_ipv4(&wsl) {
        return detect_fail("Detect WSL IP", "could not determine the WSL eth0 IPv4");
    }

    let current = format!("{lan}|{wsl}");
    log(format!("detected: LAN {lan} ({alias})  WSL {wsl}"));

    let state_path = watcher_state_path();
    let previous = std::fs::read_to_string(&state_path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if previous == current && !force {
        log(format!("IP unchanged ({current}). Nothing to do."));
        return 0;
    }
    if previous == current {
        log(format!(
            "network change event; IPs unchanged ({current}), verifying and repairing anyway ..."
        ));
    } else {
        log(format!("IP changed: '{previous}' -> '{current}'"));
    }

    // 1) portproxy repair (native).
    log("running portproxy repair ...".into());
    if native_fix_ports(|line| log(format!("  {line}"))) != 0 {
        return fail("PortProxy repair", "the native port repair returned a failure");
    }

    // 2) AdGuard rewrites, only when Windows DNS still points at the WSL IP.
    let adguard_outcome;
    if dns_points_at_wsl(&lan, &wsl) {
        log("DNS points to the WSL IP -> updating AdGuard rewrites ...".into());
        let code = native_fix_dns(|line| log(format!("  {line}")));
        if code == 0 {
            adguard_outcome = "updated";
        } else if dns_points_at_wsl(&lan, &wsl) {
            return fail("AdGuard rewrites", "native fix-dns failed and DNS still points at WSL");
        } else {
            adguard_outcome = "moot-adguard-down";
            log("AdGuard not answering; DNS was reset, rewrites are moot while it is down".into());
        }
    } else {
        adguard_outcome = "skipped-dns-not-pointing";
        log("DNS does not point at the WSL IP; AdGuard rewrites skipped".into());
    }

    // 3) Porkbun DDNS (native).
    log("updating Porkbun DDNS ...".into());
    let ddns_summary = match ddns_run(&|line| log(format!("  {line}"))) {
        Ok(summary) => summary,
        Err(e) => return fail("Porkbun DDNS", &e),
    };
    log(format!("DDNS: {ddns_summary}"));

    // Moot path: AdGuard was down and fix-dns reset DNS away from it, so the
    // rewrite half of this run never landed. Do NOT persist state - saving
    // would suppress the retry on the next network-change event.
    if adguard_outcome == "moot-adguard-down" {
        log("  [warn] AdGuard was down (moot) - state NOT saved; will retry on next network change".into());
        return fail("Save state", "AdGuard down; not persisting state so the next event retries");
    }

    // 4) flush, then persist the IP pair only after everything succeeded.
    log("flushing DNS cache ...".into());
    flush_dns();
    if let Err(e) = write_state_atomic(&state_path, &current) {
        return fail("Save state", &e);
    }
    log(format!("[OK] done. State saved: {current}"));

    if notify {
        let heading = if previous == current {
            "**Network verified**"
        } else {
            "**Network changed**"
        };
        gotify_send(
            "Network change handled",
            &format!(
                "{heading} ({previous} -> {current})\n\n- PortProxy: ok\n- AdGuard: {adguard_outcome}\n- DDNS: {ddns_summary}"
            ),
            5,
        );
    }
    0
}

fn start_native_watcher() {
    // Button runs stay silent in Gotify; the scheduled event task runs
    // --event-watcher with notify=true and sends one Gotify summary.
    run_action("Run Watcher", "network watcher", Box::new(|log| {
        native_watcher(|line| log(line), false, false, false)
    }));
}

// Real DNS query (example.com A) against a specific server. nslookup returns
// exit code 0 on timeouts, so a full UDP query is the only trustworthy probe.
fn dns_probe(server: &str) -> bool {
    let Ok(addr) = format!("{server}:53").parse::<SocketAddr>() else {
        return false;
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    if sock.connect(addr).is_err() {
        return false;
    }
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let id = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(1)
        & 0xFFFF) as u16;
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    for label in "example.com".split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]);
    if sock.send(&q).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(n) = sock.recv(&mut buf) else {
        return false;
    };
    if n < 12 || buf[0..2] != id.to_be_bytes() {
        return false;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    flags & 0x8000 != 0 && flags & 0x000F == 0 && u16::from_be_bytes([buf[6], buf[7]]) > 0
}

fn netsh_dns(args: Vec<String>) -> bool {
    run_timed_status("netsh", &args, Duration::from_secs(30))
        .map(|s| s.success())
        .unwrap_or(false)
}

fn set_adapter_dns4(alias: &str, server: &str) -> bool {
    netsh_dns(vec![
        "interface".into(),
        "ip".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={alias}"),
        "static".into(),
        server.into(),
        "primary".into(),
        "validate=no".into(),
    ])
}

fn reset_adapter_dns4(alias: &str) -> bool {
    netsh_dns(vec![
        "interface".into(),
        "ip".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={alias}"),
        "dhcp".into(),
    ])
}

fn reset_adapter_dns6(alias: &str) -> bool {
    netsh_dns(vec![
        "interface".into(),
        "ipv6".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={alias}"),
        "dhcp".into(),
    ])
}

fn flush_dns() {
    // Clear-DnsClientCache equivalent, then the ipconfig pass the scripts used.
    // Resolve DnsFlushResolverCache once per process (fn ptr stored as
    // usize); the dnsapi handle intentionally stays loaded for our lifetime.
    static FLUSH_FN: OnceLock<usize> = OnceLock::new();
    let addr = *FLUSH_FN.get_or_init(|| unsafe {
        let lib = LoadLibraryW(wide("dnsapi.dll").as_ptr());
        if lib.is_null() {
            return 0;
        }
        GetProcAddress(lib, b"DnsFlushResolverCache\0".as_ptr()) as usize
    });
    if addr != 0 {
        unsafe {
            let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(addr);
            let _ = flush();
        }
    }
    run_output("ipconfig", &["/flushdns"]);
}

fn is_wsl_range(addr: &str) -> bool {
    match addr.parse::<Ipv4Addr>() {
        Ok(v4) => {
            let o = v4.octets();
            o[0] == 172 && (16..=31).contains(&o[1])
        }
        Err(_) => false,
    }
}

fn native_fix_dns<F: Fn(String)>(log: F) -> i32 {
    let _repair_guard = match acquire_repair_lock(&log) {
        Some(g) => g,
        None => return 1,
    };
    let lan = primary_lan_ip();
    let wsl = wsl_ip();
    if lan.is_empty() || wsl.is_empty() {
        log(format!(
            "[FAIL] cannot resolve addresses (lan='{lan}' wsl='{wsl}')"
        ));
        return 1;
    }
    let alias = adapter_alias_for(&lan);
    if alias.is_empty() {
        log(format!("[FAIL] no network adapter found for {lan}"));
        return 1;
    }
    log(format!("adapter '{alias}'  host {lan}  wsl {wsl}"));

    let mut changed = false;

    // 1. Drop stale '.' NRPT rules before probing, so the probe cannot be
    //    redirected at a dead server. A correct rule is left alone.
    for r in nrpt_dot_rules() {
        let current = r.servers.len() == 1 && r.servers[0] == wsl;
        if current {
            continue;
        }
        log(format!(
            "  removed stale NRPT {} -> {}",
            r.guid,
            r.servers.join(",")
        ));
        if nrpt_delete(&r.guid) {
            changed = true;
        }
    }

    // 2. Wait for AdGuard DNS inside WSL.
    log("waiting up to 45s for AdGuard DNS at wsl:53 ...".into());
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut ready = false;
    loop {
        if dns_probe(&wsl) {
            ready = true;
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    let dns_ok;
    let mut rewrites_ok = true;

    if ready {
        log("  AdGuard answered example.com".into());

        // Adapter DNS: exactly the WSL IP. No public fallback, otherwise
        // Windows can bypass AdGuard entirely.
        let before = adapter_dns4(&lan);
        if before.len() == 1 && before[0] == wsl {
            log(format!("  adapter DNS already {wsl}"));
        } else {
            log(format!(
                "  setting adapter DNS to {wsl} (was {})",
                before.join(",")
            ));
            if set_adapter_dns4(&alias, &wsl) {
                changed = true;
            }
        }
        let after = adapter_dns4(&lan);
        let adapter_ok = after.len() == 1 && after[0] == wsl;
        if adapter_ok {
            log(format!("  adapter DNS ok -> {wsl}"));
        } else {
            log(format!("  [FAIL] adapter DNS is {}", after.join(",")));
        }

        // NRPT: exactly one '.' rule pointed at the WSL IP.
        let rules = nrpt_dot_rules();
        let already = rules.len() == 1 && rules[0].servers.len() == 1 && rules[0].servers[0] == wsl;
        if already {
            log(format!("  NRPT already 1 rule -> {wsl}"));
        } else {
            log(format!("  replacing {} '.' NRPT rule(s)", rules.len()));
            for r in &rules {
                if nrpt_delete(&r.guid) {
                    changed = true;
                }
            }
            if nrpt_write(&wsl) {
                changed = true;
            }
        }
        let rules = nrpt_dot_rules();
        let nrpt_ok = rules.len() == 1 && rules[0].servers.len() == 1 && rules[0].servers[0] == wsl;
        if nrpt_ok {
            log(format!("  NRPT ok -> {wsl}"));
        } else {
            let shown = rules
                .iter()
                .map(|r| r.servers.join(","))
                .collect::<Vec<_>>()
                .join("; ");
            log(format!("  [FAIL] NRPT is '{shown}'"));
        }

        dns_ok = adapter_ok && nrpt_ok;

        // Point *.<domain> at the current LAN IP inside AdGuard itself,
        // so LAN devices that use AdGuard resolve local names here.
        if dns_ok {
            log("  syncing AdGuard rewrites ...".into());
            rewrites_ok = adguard_sync(&wsl, &lan, &log);
        }
    } else {
        // AdGuard never answered: never point DNS at it, and drop stale rules
        // so the machine falls back to ISP/DHCP DNS instead of breaking.
        log("  [warn] AdGuard did not answer within 45s".into());
        let rules = nrpt_dot_rules();
        if !rules.is_empty() {
            log(format!(
                "  removing {} stale '.' NRPT rule(s) so DNS can fall back",
                rules.len()
            ));
            for r in &rules {
                if nrpt_delete(&r.guid) {
                    changed = true;
                }
            }
        }
        let before = adapter_dns4(&lan);
        if before.iter().any(|s| is_wsl_range(s)) {
            log("  resetting adapter DNS to DHCP (stale WSL DNS)".into());
            if reset_adapter_dns4(&alias) {
                changed = true;
            }
        }
        dns_ok = false;
    }

    // Pick up the new DNS/NRPT settings immediately.
    if changed {
        log("  flushing DNS cache ...".into());
        flush_dns();
    }

    // IPv6 DNS stays on DHCP; the NRPT '.' rule covers name resolution while
    // AdGuard is active, and ISP IPv6 DNS keeps the box online when it is not.
    let dns6 = adapter_dns6(&lan);
    let mut ipv6_ok = true;
    if !dns6.iter().any(|s| s == "::1") {
        if reset_adapter_dns6(&alias) {
            log("  IPv6 DNS reset to DHCP".into());
        } else {
            ipv6_ok = false;
            log("  [FAIL] IPv6 DNS reset to DHCP failed".into());
        }
    } else {
        log("  IPv6 DNS left unchanged (::1 present)".into());
    }

    if dns_ok && rewrites_ok && ipv6_ok {
        if fqdn().is_empty() {
            log("[OK] DNS and NRPT point at AdGuard; rewrites not configured (skipped)".into());
        } else {
            log("[OK] DNS and NRPT point at AdGuard; rewrites are in place".into());
        }
        0
    } else if !ipv6_ok && dns_ok && rewrites_ok {
        log("[FAIL] IPv6 DNS could not be reset to DHCP".into());
        1
    } else if !dns_ok {
        log("[FAIL] DNS/NRPT not applied (AdGuard unavailable or adapter mismatch)".into());
        1
    } else {
        log("[FAIL] AdGuard rewrites could not be fully updated".into());
        1
    }
}

fn start_native_fixdns() {
    run_action("Fix DNS", "DNS repair", Box::new(|log| {
        native_fix_dns(|line| log(line))
    }));
}

// ---------------------------------------------------------------------------
// Native "Revert DNS" (emergency): DHCP-reset every adapter that points at an
// AdGuard IP, strip those IPs out of the '.' NRPT rule, flush the cache.
// No pwsh involved.
// ---------------------------------------------------------------------------

// (alias, IPv4 DNS servers) for every adapter that has at least one.
fn adapters_with_dns4() -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for (header, body) in ipconfig_blocks() {
        let alias = alias_from_header(&header);
        if alias.is_empty() {
            continue;
        }
        let (_, dns) = adapter_ips_and_dns(&body);
        let v4: Vec<String> = dns
            .into_iter()
            .filter(|s| s.parse::<Ipv4Addr>().is_ok())
            .collect();
        if !v4.is_empty() {
            out.push((alias, v4));
        }
    }
    out
}

fn adapter_dns4_by_alias(alias: &str) -> Vec<String> {
    for (a, dns) in adapters_with_dns4() {
        if a.eq_ignore_ascii_case(alias) {
            return dns;
        }
    }
    Vec::new()
}

// Physical adapters only (netsh reports them as type "Dedicated"; virtual
// switches, WSL and Tailscale report "Internal"/"Loopback").
fn physical_adapters() -> Vec<String> {
    let out = run_output("netsh", &["interface", "show", "interface"]);
    let mut names = Vec::new();
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() || !t.starts_with("Enabled") && !t.starts_with("Disabled") {
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let kind = parts[2];
        if !kind.eq_ignore_ascii_case("Dedicated") {
            continue;
        }
        // Everything after the three state columns is the interface name,
        // which can contain spaces ("vEthernet (WSL)").
        let name = parts[3..].join(" ");
        names.push(name);
    }
    names
}

// Rewrites the server list of an existing '.' NRPT rule in place.
fn nrpt_set_servers(guid: &str, servers: &[String]) -> bool {
    unsafe {
        let mut root: *mut c_void = std::ptr::null_mut();
        let path = wide(NRPT_ROOT);
        if RegOpenKeyExW(HKLM as *mut c_void, path.as_ptr(), 0, KEY_ALL_ACCESS, &mut root) != 0 {
            return false;
        }
        let mut key: *mut c_void = std::ptr::null_mut();
        let sub = wide(guid);
        if RegOpenKeyExW(root, sub.as_ptr(), 0, KEY_ALL_ACCESS, &mut key) != 0 {
            RegCloseKey(root);
            return false;
        }
        let joined = servers.join(";");
        let ok = reg_set_sz(key, "GenericDNSServers", &joined);
        RegCloseKey(key);
        RegCloseKey(root);
        dbglog(&format!("nrpt_set_servers {} -> {} ok={}", guid, joined, ok));
        ok
    }
}

fn native_revert_dns<F: Fn(String)>(log: F) -> i32 {
    let _repair_guard = match acquire_repair_lock(&log) {
        Some(g) => g,
        None => return 1,
    };
    let lan = primary_lan_ip();
    let wsl = wsl_ip();

    // Current AdGuard endpoints only (current WSL and LAN IPs).
    let mut adguard: Vec<String> = Vec::new();
    for ip in [wsl.as_str(), lan.as_str()] {
        if !ip.is_empty() && !adguard.iter().any(|x| x == ip) {
            adguard.push(ip.to_string());
        }
    }

    let all = adapters_with_dns4();
    log(format!(
        "looking for adapters on {} ...",
        adguard.join(", ")
    ));

    let mut targets: Vec<String> = all
        .iter()
        .filter(|(_, dns)| dns.iter().any(|s| adguard.contains(s)))
        .map(|(alias, _)| alias.clone())
        .collect();

    if targets.is_empty() {
        let physical = physical_adapters();
        log("no adapter is pointing at AdGuard".into());
        if !physical.is_empty() {
            log(format!(
                "  falling back to every physical adapter ({})",
                physical.join(", ")
            ));
        }
        targets = all
            .iter()
            .filter(|(alias, _)| physical.iter().any(|p| p.eq_ignore_ascii_case(alias)))
            .map(|(alias, _)| alias.clone())
            .collect();
    }

    let mut nrpt_touched = false;
    let rules = nrpt_dot_rules();
    // A '.' server counts as ours if it is in the WSL range or equals the
    // current LAN/WSL (AdGuard) endpoints - a stale WSL-range rule left
    // behind by an address change must not produce a false [OK].
    let is_ours = |s: &str| {
        is_wsl_range(s) || s == lan || s == wsl || adguard.iter().any(|x| x == s)
    };
    let nrpt_needs_fix = rules
        .iter()
        .any(|r| r.servers.iter().any(|s| is_ours(s)));

    if targets.is_empty() && !nrpt_needs_fix {
        log("[OK] nothing to revert - no adapter or NRPT rule uses AdGuard DNS".into());
        return 0;
    }

    let mut ok = true;
    for alias in &targets {
        let was = adapter_dns4_by_alias(alias);
        if reset_adapter_dns4(alias) {
            log(format!("  '{alias}': DHCP (was {})", was.join(",")));
        } else {
            log(format!("  [FAIL] '{alias}': could not reset DNS"));
            ok = false;
            continue;
        }
        let now = adapter_dns4_by_alias(alias);
        if now.iter().any(|s| adguard.contains(s)) {
            log(format!("  [FAIL] '{alias}' still uses {}", now.join(",")));
            ok = false;
        }
    }

    // The '.' rule can be the only thing pointing at AdGuard, so it is not
    // enough to fix the adapters.
    for r in &rules {
        let remaining: Vec<String> = r
            .servers
            .iter()
            .filter(|s| !is_ours(s))
            .cloned()
            .collect();
        if remaining.len() == r.servers.len() {
            continue;
        }
        let next = if remaining.is_empty() {
            vec!["1.1.1.1".to_string()]
        } else {
            remaining
        };
        if nrpt_set_servers(&r.guid, &next) {
            nrpt_touched = true;
            log(format!("  NRPT '.': {} -> {}", r.servers.join(","), next.join(",")));
        } else {
            log(format!("  [FAIL] NRPT '.': could not update {}", r.guid));
            ok = false;
        }
    }
    if !nrpt_touched && !nrpt_needs_fix {
        log("  NRPT '.': already free of AdGuard IPs".into());
    }

    log("  flushing DNS cache ...".into());
    flush_dns();

    let after = adapters_with_dns4()
        .into_iter()
        .map(|(a, d)| format!("{a}={}", d.join(",")))
        .collect::<Vec<_>>()
        .join("  ");
    log(format!("  adapters now: {after}"));
    let nrpt_after = nrpt_dot_rules()
        .iter()
        .map(|r| r.servers.join(","))
        .collect::<Vec<_>>()
        .join("; ");
    log(format!("  NRPT '.' now: {nrpt_after}"));

    // Re-read after the rewrite: exit 0 only if no '.' rule still points at
    // a WSL-range / current LAN / WSL server.
    let still_ours = nrpt_dot_rules()
        .iter()
        .any(|r| r.servers.iter().any(|s| is_ours(s)));
    if still_ours {
        log("  [FAIL] NRPT '.' still points at AdGuard after revert".into());
        ok = false;
    }

    if ok {
        log("[OK] this PC no longer uses AdGuard for DNS".into());
        0
    } else {
        log("[FAIL] revert incomplete - see the lines above".into());
        1
    }
}

fn start_native_revertdns() {
    run_action("Revert DNS", "DNS revert", Box::new(|log| {
        native_revert_dns(|line| log(line))
    }));
}

fn panic_text(e: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = e.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = e.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

// Claims the single action slot and echoes a header into the activity pane, so
// a click always produces visible feedback. Refusing because another action is
// running is logged too - never a silent return.
fn begin_action(label: &str) -> Option<(u64, Sender<Msg>)> {
    if BUSY.swap(true, Ordering::SeqCst) {
        let waited = lock_or_recover(&BUSY_SINCE)
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        if let Some(tx) = lock_or_recover(&TX).as_ref() {
            let _ = tx.send(Msg::Log(format!(
                "[WARN] {label} ignored - still running ({waited}s)"
            )));
        }
        return None;
    }
    let r#gen = ACTION_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    CURRENT_GEN.store(r#gen, Ordering::SeqCst);
    BUSY_WARNED.store(false, Ordering::SeqCst);
    FORCE_CLOSE.store(false, Ordering::SeqCst);
    *lock_or_recover(&BUSY_SINCE) = Some(Instant::now());
    *lock_or_recover(&LAST_LABEL) = label.to_string();
    let tx = match lock_or_recover(&TX).as_ref().cloned() {
        Some(tx) => tx,
        None => {
            BUSY.store(false, Ordering::SeqCst);
            *lock_or_recover(&BUSY_SINCE) = None;
            BUSY_WARNED.store(false, Ordering::SeqCst);
            return None;
        }
    };
    set_ui_busy(true);
    let _ = tx.send(Msg::Log(format!("=== {label} ===")));
    Some((r#gen, tx))
}

// Runs one native action on a worker thread. A panic becomes a visible [FAIL]
// line and still sends Msg::Done, so BUSY can never latch on.
fn run_action(
    label: &str,
    what: &str,
    work: Box<dyn FnOnce(&dyn Fn(String)) -> i32 + Send>,
) {
    let (r#gen, tx) = match begin_action(label) {
        Some(v) => v,
        None => return,
    };
    let label = label.to_string();
    let what = what.to_string();
    std::thread::spawn(move || {
        dbglog(&format!("action started: {label}"));
        let t = tx.clone();
        let log = move |line: String| {
            let _ = t.send(Msg::Log(line));
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&log)));
        match result {
            Ok(code) => {
                dbglog(&format!("action done: {label} exit={code}"));
                let _ = tx.send(Msg::Done(r#gen, code));
            }
            Err(e) => {
                let msg = format!("[FAIL] {what} crashed: {}", panic_text(e));
                dbglog(&msg);
                let _ = tx.send(Msg::Log(msg));
                let _ = tx.send(Msg::Done(r#gen, 1));
            }
        }
    });
}

// ---- ports editor dialog ---------------------------------------------------
// Small standard-controls popup listing managed forwards. Add/remove persist
// to ports.conf and apply/remove the live netsh rule immediately when the
// last known status snapshot has both IPs (no subprocess stalls on the GUI
// thread); otherwise the change applies on the next Fix Ports/watcher run.
static PORTS_DLG: Mutex<usize> = Mutex::new(0);
static PORTS_CLASS_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static PORTS_FONT: Mutex<usize> = Mutex::new(0);

const ID_PORTS_LIST: usize = 101;
const ID_PORTS_LISTEN: usize = 102;
const ID_PORTS_CONNECT: usize = 103;
const ID_PORTS_ADD: usize = 104;
const ID_PORTS_REMOVE: usize = 105;
const ID_PORTS_CLOSE: usize = 106;
const ID_PORTS_STATUS: usize = 107;

fn ports_status(hwnd: HWND, text: &str) {
    unsafe {
        let h = GetDlgItem(hwnd, ID_PORTS_STATUS);
        if !h.is_null() {
            SetWindowTextW(h, wide(text).as_ptr());
        }
    }
}

fn ports_dlg_text(hwnd: HWND, id: usize) -> String {
    unsafe {
        let h = GetDlgItem(hwnd, id);
        if h.is_null() {
            return String::new();
        }
        let len = GetWindowTextLengthW(h).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let got = GetWindowTextW(h, buf.as_mut_ptr(), (len + 1) as i32).max(0) as usize;
        String::from_utf16_lossy(&buf[..got])
    }
}

fn ports_dlg_refresh_list(hwnd: HWND) {
    unsafe {
        let list = GetDlgItem(hwnd, ID_PORTS_LIST);
        if list.is_null() {
            return;
        }
        SendMessageW(list, LB_RESETCONTENT, 0, 0);
        for (l, c) in managed_ports() {
            let t = wide(&format!("{l} -> {c}"));
            SendMessageW(list, LB_ADDSTRING, 0, t.as_ptr() as isize);
        }
    }
}

fn ports_dialog_add(hwnd: HWND) {
    let listen_s = ports_dlg_text(hwnd, ID_PORTS_LISTEN);
    let connect_s = ports_dlg_text(hwnd, ID_PORTS_CONNECT);
    let listen: u16 = match listen_s.trim().parse() {
        Ok(v) if v != 0 => v,
        _ => {
            ports_status(hwnd, "enter a listen port (1-65535)");
            return;
        }
    };
    let connect: u16 = match connect_s.trim().parse() {
        Ok(v) if v != 0 => v,
        _ => listen,
    };
    let mut cfg = load_ports_config();
    if cfg.managed.iter().any(|(l, _)| *l == listen) {
        ports_status(hwnd, &format!("{listen} is already in the list"));
        return;
    }
    if cfg.managed.len() >= 64 {
        ports_status(hwnd, "port list is full (64 max)");
        return;
    }
    cfg.managed.push((listen, connect));
    cfg.managed.sort_by_key(|(l, _)| *l);
    cfg.prune.retain(|p| *p != listen);
    if let Err(e) = save_ports_config(&cfg) {
        ports_status(hwnd, &format!("[FAIL] {e}"));
        return;
    }
    ports_dlg_refresh_list(hwnd);
    // Live-apply from the cached status snapshot only (no subprocesses here).
    let (lan, wsl) = {
        let st = lock_or_recover(&UI_STATE);
        (st.status.lan.clone(), st.status.wsl.clone())
    };
    if usable_ipv4(&lan) && usable_ipv4(&wsl) {
        if pp_add(&lan, listen, &wsl, connect) {
            ports_status(hwnd, &format!("added {lan}:{listen} -> {wsl}:{connect}"));
            ui_append_log(format!("ports: added {lan}:{listen} -> {wsl}:{connect}"));
        } else {
            let msg = format!("saved {listen}->{connect}; live add failed (needs admin?) - Fix Ports will retry");
            ports_status(hwnd, &msg);
            ui_append_log(format!("[FAIL] ports: {msg}"));
        }
    } else {
        ports_status(hwnd, "saved; applies on next Fix Ports / watcher run");
        ui_append_log(format!("ports: saved {listen}->{connect} (applies on next Fix Ports)"));
    }
}

fn ports_dialog_remove(hwnd: HWND) {
    let (listen, lutext) = unsafe {
        let list = GetDlgItem(hwnd, ID_PORTS_LIST);
        if list.is_null() {
            return;
        }
        let sel = SendMessageW(list, LB_GETCURSEL, 0, 0);
        if sel < 0 {
            ports_status(hwnd, "select a port in the list first");
            return;
        }
        let mut buf = vec![0u16; 64];
        let got = SendMessageW(list, LB_GETTEXT, sel as usize, buf.as_mut_ptr() as isize).max(0) as usize;
        let text = String::from_utf16_lossy(&buf[..got.min(63)]).to_string();
        let lp: u16 = match text.split(" -> ").next().unwrap_or("").trim().parse() {
            Ok(v) => v,
            Err(_) => {
                ports_status(hwnd, "could not read selected port");
                return;
            }
        };
        (lp, text)
    };
    let _ = lutext;
    let mut cfg = load_ports_config();
    cfg.managed.retain(|(l, _)| *l != listen);
    if !cfg.prune.contains(&listen) {
        cfg.prune.push(listen);
    }
    if let Err(e) = save_ports_config(&cfg) {
        ports_status(hwnd, &format!("[FAIL] {e}"));
        return;
    }
    ports_dlg_refresh_list(hwnd);
    let (lan, wsl) = {
        let st = lock_or_recover(&UI_STATE);
        (st.status.lan.clone(), st.status.wsl.clone())
    };
    let mut live = "saved".to_string();
    if usable_ipv4(&lan) {
        for r in pp_rows("v4tov4") {
            if r.listen == lan && r.lport == listen {
                if pp_delete("v4tov4", &r) {
                    live = format!("removed live {lan}:{listen}");
                } else {
                    live = format!("[FAIL] could not remove live {lan}:{listen}");
                }
            }
        }
    }
    let _ = wsl;
    ports_status(hwnd, &format!("removed {listen}: {live}"));
    ui_append_log(format!("ports: removed {listen} ({live})"));
}

extern "system" fn ports_dlg_proc(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> isize {
    match msg {
        WM_CREATE => {
            let scale = ui_scale();
            let s = |v: i32| sc(v, scale);
            let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
            let mut font = *lock_or_recover(&PORTS_FONT) as HGDIOBJ;
            if font.is_null() {
                font = make_font(s(11), 400, "Segoe UI");
                *lock_or_recover(&PORTS_FONT) = font as usize;
            }
            let child = |class: &str, text: &str, style: u32, x: i32, y: i32, w: i32, h: i32, id: usize| -> HWND {
                unsafe {
                    let c = CreateWindowExW(
                        0,
                        wide(class).as_ptr(),
                        wide(text).as_ptr(),
                        WS_CHILD | WS_VISIBLE | style,
                        s(x), s(y), s(w), s(h),
                        hwnd,
                        id as *mut c_void,
                        instance,
                        std::ptr::null_mut(),
                    );
                    if !c.is_null() {
                        SendMessageW(c, WM_SETFONT, font as usize, 1);
                    }
                    c
                }
            };
            child("STATIC", "managed forwards (listen -> connect):", 0, 12, 10, 276, 20, 0);
            child(
                "LISTBOX", "",
                WS_BORDER | WS_VSCROLL | WS_TABSTOP | LBS_NOTIFY,
                12, 34, 276, 186, ID_PORTS_LIST,
            );
            child("STATIC", "listen port", 0, 12, 230, 120, 18, 0);
            child("STATIC", "connect port (blank = same)", 0, 146, 230, 142, 18, 0);
            child("EDIT", "", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 12, 250, 118, 26, ID_PORTS_LISTEN);
            child("EDIT", "", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 146, 250, 130, 26, ID_PORTS_CONNECT);
            child("BUTTON", "add", WS_TABSTOP, 12, 288, 84, 28, ID_PORTS_ADD);
            child("BUTTON", "remove", WS_TABSTOP, 104, 288, 84, 28, ID_PORTS_REMOVE);
            child("BUTTON", "close", WS_TABSTOP, 196, 288, 92, 28, ID_PORTS_CLOSE);
            child("STATIC", "", 0, 12, 322, 276, 18, ID_PORTS_STATUS);
            ports_dlg_refresh_list(hwnd);
            0
        }
        WM_COMMAND => {
            let id = wp & 0xffff;
            let notify = (wp >> 16) & 0xffff;
            match id {
                ID_PORTS_ADD if notify == 0 => ports_dialog_add(hwnd),
                ID_PORTS_REMOVE if notify == 0 => ports_dialog_remove(hwnd),
                ID_PORTS_CLOSE if notify == 0 => unsafe { DestroyWindow(hwnd); },
                ID_PORTS_LIST if notify == 2 => {
                    // LBN_SELCHANGE: fill the edit boxes from the selection.
                    unsafe {
                        let list = GetDlgItem(hwnd, ID_PORTS_LIST);
                        let sel = SendMessageW(list, LB_GETCURSEL, 0, 0);
                        if sel >= 0 {
                            let mut buf = vec![0u16; 64];
                            let got = SendMessageW(list, LB_GETTEXT, sel as usize, buf.as_mut_ptr() as isize).max(0) as usize;
                            let text = String::from_utf16_lossy(&buf[..got.min(63)]).to_string();
                            if let Some((a, b)) = text.split_once(" -> ") {
                                let eh = GetDlgItem(hwnd, ID_PORTS_LISTEN);
                                if !eh.is_null() {
                                    SetWindowTextW(eh, wide(a.trim()).as_ptr());
                                }
                                let eh = GetDlgItem(hwnd, ID_PORTS_CONNECT);
                                if !eh.is_null() {
                                    SetWindowTextW(eh, wide(b.trim()).as_ptr());
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            *lock_or_recover(&PORTS_DLG) = 0;
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

fn open_ports_dialog() {
    unsafe {
        let existing = *lock_or_recover(&PORTS_DLG) as HWND;
        if !existing.is_null() && IsWindow(existing) != 0 {
            SetForegroundWindow(existing);
            return;
        }
        let instance = GetModuleHandleW(std::ptr::null());
        if !PORTS_CLASS_OK.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let cn = wide("MochiPortsDlg");
            let wcx = WNDCLASSEXW {
                size: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_DROPSHADOW,
                lpfn_wnd_proc: ports_dlg_proc as *const () as usize,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: instance,
                h_icon: std::ptr::null_mut(),
                h_cursor: LoadCursorW(instance, 32512 as *const u16),
                // COLOR_BTNFACE + 1 is the stock dialog background brush.
                hbr_background: (15usize + 1) as *mut c_void,
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: cn.as_ptr(),
                h_icon_sm: std::ptr::null_mut(),
            };
            if RegisterClassExW(&wcx) == 0 {
                PORTS_CLASS_OK.store(false, std::sync::atomic::Ordering::SeqCst);
                ui_append_log("[FAIL] ports: could not create dialog class".into());
                return;
            }
        }
        let scale = ui_scale();
        let w = sc(300, scale);
        let h = sc(352, scale);
        let sw = GetSystemMetrics(0);
        let sh = GetSystemMetrics(1);
        let mother = *lock_or_recover(&HWND_MAIN) as HWND;
        let mut mx = 0i32;
        let mut my = 0i32;
        if !mother.is_null() {
            GetCursorPos(&mut POINT { x: 0, y: 0 });
            let mut r = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            if GetWindowRect(mother, &mut r) != 0 {
                mx = r.left;
                my = r.top;
            }
        }
        let x = (mx + ((sw - w) / 2 - mx).max(0)).max(0);
        let y = (my + ((sh - h) / 2 - my).max(0)).max(0);
        dbglog(&format!("ports dialog create x={x} y={y} w={w} h={h} scale={scale} sw={sw} sh={sh}"));
        let hwnd = CreateWindowExW(
            0,
            wide("MochiPortsDlg").as_ptr(),
            wide("Mochi - ports").as_ptr(),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x, y, w, h,
            mother,
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            ui_append_log("[FAIL] ports: could not open dialog".into());
            return;
        }
        *lock_or_recover(&PORTS_DLG) = hwnd as usize;
        SetForegroundWindow(hwnd);
    }
}

fn handle_command(cmd: &str) {
    let cmd = cmd.trim().trim_matches('"');
    // Actions that touch portproxy/DNS/registry need admin. When the window
    // is not elevated, refuse up front instead of failing obscurely.
    let needs_admin = matches!(cmd, "fixports" | "fixdns" | "watcher" | "ddns" | "revert");
    if needs_admin && !is_admin() {
        let tx = lock_or_recover(&TX).as_ref().cloned();
        if let Some(tx) = tx {
            let _ = tx.send(Msg::Log(
                "[FAIL] not elevated - rerun as administrator"
                    .to_string(),
            ));
        }
        return;
    }
    match cmd {
        "fixports" => start_native_fixports(),
        "fixdns" => start_native_fixdns(),
        "watcher" => start_native_watcher(),
        "ddns" => start_native_ddns(),
        "revert" => start_native_revertdns(),
        "refresh" | "ready" => refresh_status(),
        "ports" => open_ports_dialog(),
        // Frameless shell controls (komo-style text buttons).
        "drag" => unsafe {
            let hwnd = *lock_or_recover(&HWND_MAIN) as HWND;
            ReleaseCapture();
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        },
        "win-min" => unsafe {
            // Hide to tray (komo-style): the app keeps running in the
            // background; double-click the tray icon to bring it back.
            let hwnd = *lock_or_recover(&HWND_MAIN) as HWND;
            ShowWindow(hwnd, SW_HIDE);
        },
        "win-close" => unsafe {
            let hwnd = *lock_or_recover(&HWND_MAIN) as HWND;
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        },
        _ => {}
    }
}

fn handle_status(st: &Status) {
    let mut ui = lock_or_recover(&UI_STATE);
    ui.status = st.clone();
    ui.checked = format!("checked {}", local_hms());
    drop(ui);
    ui_invalidate();
}

// --- Tray -----------------------------------------------------------------
// Resident mode: icon in the notification area, window hides to tray,
// right-click menu runs the core actions without opening the window.

static TRAY_ICON: Mutex<usize> = Mutex::new(0);

fn tray_icon_handle() -> HANDLE {
    let mut slot = lock_or_recover(&TRAY_ICON);
    if *slot == 0 {
        unsafe {
            let inst = GetModuleHandleW(std::ptr::null_mut());
            let h = LoadImageW(inst, 1 as *const u16, 1, 16, 16, 0);
            *slot = h as usize;
        }
    }
    *slot as HANDLE
}

fn nid_base(hwnd: HWND) -> NotifyIconDataW {
    let mut d: NotifyIconDataW = unsafe { std::mem::zeroed() };
    d.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
    d.hwnd = hwnd;
    d.id = 1;
    d.callback = WM_TRAYICON;
    d.icon = tray_icon_handle();
    d.flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    copy_wide(&mut d.tip, "mochi - network keeper");
    d
}

fn tray_add(hwnd: HWND) {
    let mut d = nid_base(hwnd);
    unsafe {
        Shell_NotifyIconW(NIM_ADD, &mut d);
    }
    dbglog("tray icon added");
}

fn tray_remove(hwnd: HWND) {
    let mut d = nid_base(hwnd);
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &mut d);
    }
}

fn tray_balloon(title: &str, info: &str) {
    let hwnd = *lock_or_recover(&HWND_MAIN) as HWND;
    if hwnd.is_null() {
        return;
    }
    let mut d = nid_base(hwnd);
    d.flags |= NIF_INFO;
    copy_wide(&mut d.info_title, title);
    copy_wide(&mut d.info, info);
    d.info_flags = 1; // NIIF_INFO
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &mut d);
    }
}

unsafe fn tray_restore(hwnd: HWND) { unsafe {
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);
}}

unsafe fn tray_menu(hwnd: HWND) { unsafe {
    let mut pt = POINT { x: 0, y: 0 };
    GetCursorPos(&mut pt);
    // Required so the menu dismisses correctly on selection.
    SetForegroundWindow(hwnd);
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let mf_string = 0x0000u32;
    let mf_separator = 0x0800u32;
    let items: [(u32, usize, &str); 7] = [
        (mf_string, 1001, "Restore"),
        (mf_separator, 0, ""),
        (mf_string, 1002, "Run Watcher"),
        (mf_string, 1003, "Fix DNS"),
        (mf_string, 1004, "Refresh"),
        (mf_separator, 0, ""),
        (mf_string, 1005, "Exit"),
    ];
    for (flags, id, text) in items {
        let w = wide(text);
        AppendMenuW(menu, flags, id, w.as_ptr());
    }
    // TPM_RETURNCMD | TPM_RIGHTBUTTON
    let cmd = TrackPopupMenu(menu, 0x0102, pt.x, pt.y, 0, hwnd, std::ptr::null());
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
    match cmd as usize {
        1001 => tray_restore(hwnd),
        1002 => handle_command("watcher"),
        1003 => handle_command("fixdns"),
        1004 => handle_command("refresh"),
        1005 => {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        _ => {}
    }
}}

fn drain_channel() {
    let mut msgs = Vec::new();
    {
        let guard = lock_or_recover(&RX);
        if let Some(rx) = guard.as_ref() {
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
        }
    }
    for m in msgs {
        match m {
            Msg::Log(line) => ui_append_log(line),
            Msg::Done(r#gen, code) => {
                let is_current = r#gen == CURRENT_GEN.load(Ordering::SeqCst);
                if is_current {
                    BUSY.store(false, Ordering::SeqCst);
                    BUSY_WARNED.store(false, Ordering::SeqCst);
                    FORCE_CLOSE.store(false, Ordering::SeqCst);
                    *lock_or_recover(&BUSY_SINCE) = None;
                    set_ui_busy(false);
                }
                let word = if code == 0 { "OK" } else { "FAIL" };
                ui_append_log(format!("=== Done ({word}, exit {code}) ==="));
                if !is_current {
                    ui_append_log(format!(
                        "[stale] previous action (exit {code}) finished late - ignored"
                    ));
                }
                refresh_status();
                let visible = unsafe {
                    IsWindowVisible(*lock_or_recover(&HWND_MAIN) as HWND)
                } != 0;
                if is_current && !visible {
                    let label = lock_or_recover(&LAST_LABEL).clone();
                    let text = if label.is_empty() {
                        format!("Done ({word})")
                    } else {
                        format!("{label}: {word}")
                    };
                    tray_balloon("mochi", &text);
                }
            }
            Msg::Status(st) => handle_status(&st),
        }
    }
}
static RX: Mutex<Option<Receiver<Msg>>> = Mutex::new(None);
static LAST_REFRESH: Mutex<Option<Instant>> = Mutex::new(None);

const WS_VISIBLE: u32 = 0x1000_0000;
const WS_POPUP: u32 = 0x8000_0000;
const WS_EX_APPWINDOW: u32 = 0x0004_0000;
const WM_CLOSE: u32 = 0x0010;
const WM_NCLBUTTONDOWN: u32 = 0x00A1;
const WM_SETICON: u32 = 0x0080;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const HTCAPTION: usize = 2;
const SW_MINIMIZE: i32 = 6;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWCP_ROUND: i32 = 2;
const CS_DROPSHADOW: u32 = 0x0002_0000;

extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> isize {
    match msg {
        WM_CREATE => unsafe {
            let dpi = GetDpiForWindow(hwnd);
            if dpi > 0 {
                lock_or_recover(&UI_STATE).scale = ((dpi * 100) / 96) as i32;
            }
            SetTimer(hwnd, TIMER_ID, 16, std::ptr::null_mut());
            tray_add(hwnd);
            0
        },
        WM_DPICHANGED => unsafe {
            let dpi = (wp & 0xFFFF) as u32;
            if dpi > 0 {
                lock_or_recover(&UI_STATE).scale = ((dpi * 100) / 96) as i32;
            }
            let r = &*(lp as *const RECT);
            // SWP_NOZORDER | SWP_NOACTIVATE: take the suggested rect as-is.
            SetWindowPos(hwnd, std::ptr::null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, 0x0004 | 0x0020);
            0
        },
        WM_PAINT => {
            paint_window(hwnd);
            0
        }
        WM_LBUTTONDOWN => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            match hit_test(x, y) {
                Some(7) => {
                    handle_command("win-min");
                    0
                }
                Some(8) => {
                    handle_command("win-close");
                    0
                }
                Some(i) => {
                    let busy = lock_or_recover(&UI_STATE).busy;
                    if !busy {
                        lock_or_recover(&UI_STATE).pressed = Some(i);
                        invalidate_hit(i);
                    }
                    0
                }
                None => unsafe {
                    // Drag the frameless window by its empty areas.
                    ReleaseCapture();
                    SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                    0
                },
            }
        }
        WM_LBUTTONUP => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let pressed = lock_or_recover(&UI_STATE).pressed.take();
            if let Some(i) = pressed {
                if hit_test(x, y) == Some(i) {
                    let cmd = ACTIONS[i].1;
                    handle_command(cmd);
                }
                invalidate_hit(i);
            }
            0
        }
        WM_MOUSEMOVE => {
            let x = (lp & 0xFFFF) as i16 as i32;
            let y = ((lp >> 16) & 0xFFFF) as i16 as i32;
            let hit = hit_test(x, y);
            let old = lock_or_recover(&UI_STATE).hover;
            if old != hit {
                lock_or_recover(&UI_STATE).hover = hit;
                if let Some(i) = old {
                    invalidate_hit(i);
                }
                if let Some(i) = hit {
                    invalidate_hit(i);
                }
            }
            0
        }
        WM_SETCURSOR => unsafe {
            // Own the cursor explicitly: hand over buttons, arrow elsewhere.
            // (Relying on the class cursor through DefWindowProc is what the
            // busy-cursor complaints traced back to on some displays.)
            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            ScreenToClient(hwnd, &mut pt);
            let over_button = hit_test(pt.x, pt.y).is_some();
            let id = if over_button { 32649 } else { 32512 }; // IDC_HAND / IDC_ARROW
            let cur = LoadCursorW(std::ptr::null_mut(), id as *const u16);
            SetCursor(cur);
            1
        },
        WM_TRAYICON => unsafe {
            match lp as u32 {
                x if x == WM_LBUTTONDBLCLK => tray_restore(hwnd),
                x if x == WM_RBUTTONUP => tray_menu(hwnd),
                _ => {}
            }
            0
        },
        WM_KEYDOWN => {
            // 1-6 run the action buttons in order; R refreshes; Esc hides.
            match wp {
                0x31..=0x37 => handle_command(ACTIONS[wp - 0x31].1),
                0x52 => handle_command("refresh"),
                0x1B => unsafe {
                    ShowWindow(hwnd, SW_HIDE);
                },
                _ => {}
            }
            0
        },
        WM_TIMER => {
            drain_channel();
            // Spinner animation while an action runs.
            let mut ticked = false;
            let mut blink_redraw = false;
            {
                let mut st = lock_or_recover(&UI_STATE);
                st.idle_tick = st.idle_tick.wrapping_add(1);
                let now_blink = blink_now(st.idle_tick);
                blink_redraw = now_blink != st.blink;
                st.blink = now_blink;
                if st.busy {
                    st.tick = st.tick.wrapping_add(1);
                    ticked = true;
                }
            }
            if ticked {
                ui_invalidate_rect(RECT { left: 28, top: 424, right: 416, bottom: 456 });
            }
            if blink_redraw {
                ui_invalidate_rect(RECT { left: 182, top: 36, right: 252, bottom: 102 });
            }
            // Watchdog: if an action never reports back (dead external tool,
            // lost message), warn once but keep controls locked - unlocking
            // here let a late Done clobber a newer action's busy state.
            let stuck_for = {
                // Separate warned flag: BUSY_SINCE keeps its timestamp so a
                // later refusal still reports the true elapsed seconds.
                let since = lock_or_recover(&BUSY_SINCE);
                match *since {
                    Some(t) if BUSY.load(Ordering::SeqCst) && t.elapsed().as_secs() >= 240 => {
                        if BUSY_WARNED.swap(true, Ordering::SeqCst) {
                            None
                        } else {
                            Some(t.elapsed().as_secs())
                        }
                    }
                    _ => None,
                }
            };
            if let Some(secs) = stuck_for {
                ui_append_log(format!(
                    "[WARN] action still running after {secs}s - leaving controls locked; check the lines above."
                ));
                dbglog(&format!("busy watchdog fired after {secs}s"));
            }
            let do_refresh = {
                let mut last = lock_or_recover(&LAST_REFRESH);
                let due = match *last {
                    None => true,
                    Some(t) => t.elapsed() >= std::time::Duration::from_secs(15),
                };
                if due {
                    *last = Some(Instant::now());
                }
                due
            };
            if do_refresh && !BUSY.load(Ordering::SeqCst) {
                refresh_status();
            }
            0
        }
        WM_CLOSE => {
            // Closing mid-action would kill the worker thread mid-repair.
            // First close (window button or tray Exit) is deferred with a
            // log line; a second close forces it.
            if BUSY.load(Ordering::SeqCst) && !FORCE_CLOSE.swap(true, Ordering::SeqCst) {
                ui_append_log("action running - close again to force".to_string());
                dbglog("close deferred: action running");
                0
            } else {
                unsafe { DestroyWindow(hwnd) };
                0
            }
        }
        WM_DESTROY => unsafe {
            tray_remove(hwnd);
            KillTimer(hwnd, TIMER_ID);
            PostQuitMessage(0);
            0
        },
        // Explorer restart (TaskbarCreated): tray icon was destroyed with
        // the old shell, re-add it.
        _ if msg != 0 && msg == TASKBAR_CREATED_MSG.load(Ordering::SeqCst) => {
            tray_add(hwnd);
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

fn is_admin() -> bool {
    let out = run_output("whoami", &["/groups"]);
    out.contains("S-1-16-12288")
}

fn relaunch_elevated() -> bool {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return false,
    };
    let exe_w = wide(&exe.to_string_lossy());
    let op = wide("runas");
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            exe_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    r > 32
}

fn main() {
    // Per-monitor DPI aware v2 (-4): paint at real resolution instead of
    // letting Windows upscale a 96-DPI bitmap (blurry on scaled displays).
    unsafe {
        SetProcessDpiAwarenessContext(-4isize as *mut c_void);
    }
    std::panic::set_hook(Box::new(|info| {
        dbglog(&format!("PANIC: {info}"));
    }));
    dbglog(&format!("main start admin={}", is_admin()));
    // Headless modes for verification: run the native operation and exit.
    // Exactly one headless flag at a time; each body is panic-guarded so a
    // crash is a logged [FAIL] + exit 1, never an abort mid-repair.
    const HEADLESS: [&str; 7] = [
        "--fixports",
        "--fixdns",
        "--revertdns",
        "--ddns",
        "--watcher",
        "--event-watcher",
        "--poll-watcher",
    ];
    let argv: Vec<String> = std::env::args().collect();
    let present: Vec<&str> = HEADLESS
        .iter()
        .copied()
        .filter(|f| argv.iter().any(|a| a == f))
        .collect();
    if present.len() > 1 {
        dbglog(&format!(
            "usage: mochi [{}] (only one headless flag allowed; got {})",
            HEADLESS.join("|"),
            present.join(" ")
        ));
        std::process::exit(2);
    }
    fn run_headless<F: FnOnce() -> i32>(f: F) -> i32 {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(code) => code,
            Err(e) => {
                dbglog(&format!("[FAIL] crashed: {}", panic_text(e)));
                1
            }
        }
    }
    if argv.iter().any(|a| a == "--fixports") {
        let code = run_headless(|| native_fix_ports(|line| dbglog(&format!("CLI {line}"))));
        std::process::exit(code);
    }
    if argv.iter().any(|a| a == "--fixdns") {
        let code = run_headless(|| native_fix_dns(|line| dbglog(&format!("CLI {line}"))));
        std::process::exit(code);
    }
    if argv.iter().any(|a| a == "--revertdns") {
        let code = run_headless(|| native_revert_dns(|line| dbglog(&format!("CLI {line}"))));
        std::process::exit(code);
    }
    if argv.iter().any(|a| a == "--ddns") {
        let code = run_headless(|| native_ddns(|line| dbglog(&format!("CLI {line}")), false));
        std::process::exit(code);
    }
    if argv.iter().any(|a| a == "--watcher") {
        let code = run_headless(|| native_watcher(|line| dbglog(&format!("CLI {line}")), false, false, false));
        std::process::exit(code);
    }
    if argv.iter().any(|a| a == "--event-watcher") {
        let code = run_headless(|| native_watcher(|line| dbglog(&format!("CLI {line}")), true, true, false));
        std::process::exit(code);
    }
    if argv.iter().any(|a| a == "--poll-watcher") {
        // Periodic backstop: notifies only on real repairs/failures, silent
        // no-op when network/WSL is down or unchanged.
        let code = run_headless(|| native_watcher(|line| dbglog(&format!("CLI {line}")), true, false, true));
        std::process::exit(code);
    }
    // Normal launch is elevated: fixing portproxy/DNS needs admin. Set
    // DMC_NETAPP_NO_ELEVATE=1 to keep the window unelevated (read-only mode;
    // actions are refused with a log message).
    let no_elevate = std::env::var_os("DMC_NETAPP_NO_ELEVATE").is_some();
    if !no_elevate && !is_admin() && relaunch_elevated() {
        return;
    }
    let (tx, rx) = channel::<Msg>();
    *lock_or_recover(&TX) = Some(tx);
    *lock_or_recover(&RX) = Some(rx);
    // Explorer broadcasts this after a shell restart; wnd_proc re-adds the
    // tray icon then. Must be registered before any window exists.
    unsafe {
        let msg = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        if msg == 0 {
            dbglog(&format!(
                "RegisterWindowMessageW(TaskbarCreated) returned 0 (error {})",
                GetLastError()
            ));
        }
        TASKBAR_CREATED_MSG.store(msg, Ordering::SeqCst);
    }

    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("DmcNetAppWin");
        let icon = {
            let mut handle = std::ptr::null_mut();
            let candidates: Vec<std::path::PathBuf> = vec![
                std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("mochi.ico"))),
                std::env::current_dir().ok().map(|d| d.join("mochi.ico")),
                std::env::var_os("USERPROFILE").map(|p| std::path::PathBuf::from(p).join("git-repos/dmc-netapp/mochi.ico")),
            ].into_iter().flatten().collect();
            for ico in candidates {
                if ico.exists() {
                    handle = LoadImageW(instance, wide(&ico.to_string_lossy()).as_ptr(), 1, 0, 0, 0x00000010);
                    if !handle.is_null() {
                        dbglog(&format!("icon loaded from {}", ico.display()));
                        break;
                    }
                }
            }
            handle
        };
        let wcx = WNDCLASSEXW {
            size: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_DROPSHADOW,
            lpfn_wnd_proc: wnd_proc as *const () as usize,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: instance,
            h_icon: icon,
            h_cursor: LoadCursorW(instance, 32512 as *const u16),
            hbr_background: std::ptr::null_mut(),
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: icon,
        };
        if RegisterClassExW(&wcx) == 0 {
            std::process::exit(1);
        }
        let title = wide("Mochi");
        // Frameless komo-style shell: WS_POPUP, taskbar presence via
        // WS_EX_APPWINDOW, centered on the primary work area.
        let dpi_pct = ((GetDpiForSystem() * 100) / 96) as i32;
        let win_w = sc(WIN_W, dpi_pct);
        let win_h = sc(WIN_H, dpi_pct);
        let sw = GetSystemMetrics(0);
        let sh = GetSystemMetrics(1);
        let win_x = ((sw - win_w) / 2).max(0);
        let win_y = ((sh - win_h) / 2).max(0);
        let hwnd = CreateWindowExW(
            WS_EX_APPWINDOW,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            win_x,
            win_y,
            win_w,
            win_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            std::process::exit(1);
        }
        // Windows 11 rounded corners on the frameless shell.
        set_round_corners(hwnd);
        *lock_or_recover(&HWND_MAIN) = hwnd as usize;
        // Set window icons as fallback (in case class icon didn't take).
        if !icon.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, icon as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, icon as isize);
        }
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        let mut msg = MSG {
            hwnd: std::ptr::null_mut(),
            message: 0,
            w_param: 0,
            l_param: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
            l_private: 0,
        };
        loop {
            let r = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
            if r <= 0 {
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
