#![windows_subsystem = "windows"]
//! DMC Network Scripts — tiny std-only Win32 + WebView2 launcher for the
//! network maintenance scripts in %USERPROFILE%\scripts.
//!
//! Format follows komo (WaitForMeKomorebi): a single embedded HTML/CSS/JS
//! page (dark, status dots, action buttons, streaming log pane, CSS
//! spinner) hosted in the OS WebView2 runtime — no Electron, no crates.
//! The Rust side does status natively (GetAdaptersAddresses, registry
//! NRPT, getaddrinfo) and spawns the existing .ps1 scripts for the
//! actual multi-step operations (pwsh is their runtime, nothing more).
//! No secrets in the app: scripts load %USERPROFILE%\.env themselves.

use std::ffi::c_void;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Mutex;
use std::time::Instant;

type HWND = *mut c_void;
type HRESULT = i32;
const S_OK: HRESULT = 0;
const E_NOINTERFACE: HRESULT = -2147461262;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_TIMER: u32 = 0x0113;
const SW_SHOWNORMAL: i32 = 1;
const TIMER_ID: usize = 1;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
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

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}
const IID_UNKNOWN: Guid = Guid {
    d1: 0,
    d2: 0,
    d3: 0,
    d4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
// Handler interface IIDs (from WebView2.h). QI must answer these or the
// loader treats our handlers as invalid objects.
const IID_ENV_COMPLETED: Guid = Guid { d1: 0x4e8a3389, d2: 0xc9d8, d3: 0x4bd2, d4: [0xb6, 0xb5, 0x12, 0x4f, 0xee, 0x6c, 0xc1, 0x4d] };
const IID_CTRL_COMPLETED: Guid = Guid { d1: 0x6c4819f3, d2: 0xc9b7, d3: 0x4260, d4: [0x81, 0x27, 0xc9, 0xf5, 0xbd, 0xe7, 0xf6, 0x8c] };
const IID_WEBMSG_RECEIVED: Guid = Guid { d1: 0x57213f19, d2: 0x00e6, d3: 0x49fa, d4: [0x8e, 0x07, 0x89, 0x8e, 0xa0, 0x1e, 0xcb, 0xd2] };
const IID_NAV_COMPLETED: Guid = Guid { d1: 0xd33a35bf, d2: 0x1c49, d3: 0x4f98, d4: [0x93, 0xab, 0x00, 0x6e, 0x05, 0x33, 0xfe, 0x1c] };
const IID_NAV_STARTING: Guid = Guid { d1: 0x9adbe429, d2: 0xf36d, d3: 0x432b, d4: [0x9d, 0xdc, 0xf8, 0x88, 0x1f, 0xbd, 0x76, 0xe3] };
const IID_PROCESS_FAILED: Guid = Guid { d1: 0x79e0aea4, d2: 0x990b, d3: 0x42d9, d4: [0xaa, 0x1d, 0x0f, 0xcc, 0x2e, 0x5b, 0xc7, 0xf1] };

#[link(name = "advapi32")]
extern "system" {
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
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: HWND,
        op: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> HRESULT;
    fn CoTaskMemFree(ptr: *mut c_void);
}

#[link(name = "user32")]
extern "system" {
    fn ReleaseCapture() -> i32;
    fn SendMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn PostMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
}

// mingw-w64 here ships no dwmapi import library, so resolve the call at
// runtime. Absent on pre-Win11, where rounded corners are simply skipped.
unsafe fn set_round_corners(hwnd: HWND) {
    let lib = LoadLibraryW(wide("dwmapi.dll").as_ptr());
    if lib.is_null() {
        return;
    }
    let sym = GetProcAddress(lib, b"DwmSetWindowAttribute\0".as_ptr());
    if sym.is_null() {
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
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// Debug trace is opt-in (DMC_NETAPP_DEBUG=1) plus always on for the
// --fixports CLI run, so normal use never grows a log file in %TEMP%.
fn dbglog(msg: &str) {
    use std::io::Write;
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    let on = *ENABLED.get_or_init(|| {
        std::env::var_os("DMC_NETAPP_DEBUG").is_some()
            || std::env::args().any(|a| a == "--fixports")
    });
    if !on {
        return;
    }
    let path = std::env::temp_dir().join("dmc-netapp-debug.log");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{secs}] {msg}");
    }
}

// ---------- COM helpers ----------
unsafe fn vtbl_call(this: *mut c_void, idx: usize) -> *const c_void {
    let vtbl = *(this as *const *const c_void);
    *((vtbl as *const *const c_void).add(idx))
}

// IUnknown::AddRef (vtable idx 1) on a raw COM pointer.
unsafe fn add_ref_obj(obj: *mut c_void) -> u32 {
    type F = unsafe extern "system" fn(*mut c_void) -> u32;
    let f: F = std::mem::transmute(vtbl_call(obj, 1));
    f(obj)
}

// All handler objects share the layout { vtbl, refs }: vtbl is one pointer,
// so the AtomicU32 refcount always sits at offset 8.
fn refs_of(this: *mut c_void) -> &'static std::sync::atomic::AtomicU32 {
    unsafe { &*((this as *const u8).add(8) as *const std::sync::atomic::AtomicU32) }
}
unsafe extern "system" fn add_ref(this: *mut c_void) -> u32 {
    refs_of(this).fetch_add(1, Ordering::SeqCst) + 1
}
unsafe extern "system" fn release(this: *mut c_void) -> u32 {
    // Handlers are leaked for the process lifetime, so never free here —
    // but report a truthful count (a constant 0 tells the loader the
    // object died while it may still hold and call it).
    refs_of(this).fetch_sub(1, Ordering::SeqCst).saturating_sub(1)
}
fn qi_for(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void, own_iid: &Guid) -> HRESULT {
    unsafe {
        if *riid == IID_UNKNOWN || *riid == *own_iid {
            *ppv = this;
            add_ref(this);
            0
        } else {
            *ppv = std::ptr::null_mut();
            E_NOINTERFACE
        }
    }
}
unsafe extern "system" fn qi_env(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> HRESULT {
    qi_for(this, riid, ppv, &IID_ENV_COMPLETED)
}
unsafe extern "system" fn qi_ctrl(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> HRESULT {
    qi_for(this, riid, ppv, &IID_CTRL_COMPLETED)
}
unsafe extern "system" fn qi_msg(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> HRESULT {
    qi_for(this, riid, ppv, &IID_WEBMSG_RECEIVED)
}
unsafe extern "system" fn qi_nav(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> HRESULT {
    qi_for(this, riid, ppv, &IID_NAV_COMPLETED)
}
unsafe extern "system" fn qi_navstart(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> HRESULT {
    qi_for(this, riid, ppv, &IID_NAV_STARTING)
}
unsafe extern "system" fn qi_procfail(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> HRESULT {
    qi_for(this, riid, ppv, &IID_PROCESS_FAILED)
}
unsafe extern "system" fn invoke_env(_this: *mut c_void, hr: HRESULT, env: *mut c_void) -> HRESULT {
    dbglog(&format!("invoke_env hr={hr:#x} env_null={}", env.is_null()));
    if hr == 0 && !env.is_null() {
        // COM lifetime contract: the environment handed to this handler is
        // borrowed for the callback only. Without our own AddRef the loader
        // releases it right after return, tearing the browser down cleanly
        // (~1s, no ProcessFailed, white window).
        let refs = add_ref_obj(env);
        dbglog(&format!("env AddRef refs={refs}"));
        *ENV_PTR.lock().unwrap() = env as usize;
        let hwnd = *HWND_MAIN.lock().unwrap();
        let handler = leak_handler_ctrl();
        // ICoreWebView2Environment::CreateCoreWebView2Controller (idx 3)
        type F = unsafe extern "system" fn(*mut c_void, HWND, *mut c_void) -> HRESULT;
        let f: F = std::mem::transmute(vtbl_call(env, 3));
        f(env, hwnd as *mut c_void, handler);
    }
    S_OK
}

// Controller completed: Invoke(this, hr, controller)
unsafe extern "system" fn invoke_ctrl(_this: *mut c_void, hr: HRESULT, ctrl: *mut c_void) -> HRESULT {
    dbglog(&format!("invoke_ctrl hr={hr:#x} ctrl_null={}", ctrl.is_null()));
    if hr == 0 && !ctrl.is_null() {
        // Same COM lifetime contract as the environment: AddRef or the
        // loader drops the controller after this callback and the browser
        // shuts down gracefully behind our white window.
        let refs = add_ref_obj(ctrl);
        dbglog(&format!("ctrl AddRef refs={refs}"));
        *CTRL_PTR.lock().unwrap() = ctrl as usize;
        // put_IsVisible (idx 4) = TRUE explicitly
        type FPutVis = unsafe extern "system" fn(*mut c_void, i32) -> HRESULT;
        let put_vis: FPutVis = std::mem::transmute(vtbl_call(ctrl, 4));
        let vhr = put_vis(ctrl, 1);
        dbglog(&format!("put_IsVisible hr={vhr:#x}"));
        // get_CoreWebView2 (idx 25)
        type FGet = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;
        let get_f: FGet = std::mem::transmute(vtbl_call(ctrl, 25));
        let mut webview: *mut c_void = std::ptr::null_mut();
        let ghr = get_f(ctrl, &mut webview);
        dbglog(&format!("get_CoreWebView2 hr={ghr:#x} wv_null={}", webview.is_null()));
        if ghr == 0 && !webview.is_null() {
            *WV_PTR.lock().unwrap() = webview as usize;
            setup_webview(ctrl, webview);
        }
    }
    S_OK
}

// WebMessageReceived: Invoke(this, sender(webview), args)
unsafe extern "system" fn invoke_msg(_this: *mut c_void, _sender: *mut c_void, args: *mut c_void) -> HRESULT {
    if !args.is_null() {
        // ICoreWebView2WebMessageReceivedEventArgs::TryGetWebMessageAsString (idx 5)
        type FTry = unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> HRESULT;
        let f: FTry = std::mem::transmute(vtbl_call(args, 5));
        let mut pwstr: *mut u16 = std::ptr::null_mut();
        if f(args, &mut pwstr) == 0 && !pwstr.is_null() {
            let s = pwstr_to_string(pwstr);
            dbglog(&format!("js_msg received len={} head={:.40}", s.len(), s));
            CoTaskMemFree(pwstr as *mut c_void);
            handle_js_command(&s);
        }
    }
    S_OK
}

// NavigationCompleted: Invoke(this, sender(webview), args)
unsafe extern "system" fn invoke_nav(_this: *mut c_void, _sender: *mut c_void, args: *mut c_void) -> HRESULT {
    if args.is_null() {
        dbglog("nav_completed args NULL");
        return S_OK;
    }
    // get_IsSuccess (idx 3), get_WebErrorStatus (idx 4)
    type FGet = unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT;
    let gf: FGet = std::mem::transmute(vtbl_call(args, 3));
    let mut ok: i32 = 0;
    gf(args, &mut ok);
    let ef: FGet = std::mem::transmute(vtbl_call(args, 4));
    let mut err: i32 = 0;
    ef(args, &mut err);
    dbglog(&format!("nav_completed isSuccess={ok} webErrorStatus={err}"));
    S_OK
}

// NavigationStarting: Invoke(this, sender, args); args get_Uri (idx 3)
unsafe extern "system" fn invoke_navstart(_this: *mut c_void, _sender: *mut c_void, args: *mut c_void) -> HRESULT {
    if args.is_null() {
        dbglog("nav_starting args NULL");
        return S_OK;
    }
    type FGetUri = unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> HRESULT;
    let gf: FGetUri = std::mem::transmute(vtbl_call(args, 3));
    let mut uri: *mut u16 = std::ptr::null_mut();
    let hr = gf(args, &mut uri);
    if hr == 0 && !uri.is_null() {
        let s = pwstr_to_string(uri);
        dbglog(&format!("nav_starting hr={hr:#x} uri={:.80}", &s[..s.len().min(80)]));
        CoTaskMemFree(uri as *mut c_void);
    } else {
        dbglog(&format!("nav_starting hr={hr:#x} uri_null={}", uri.is_null()));
    }
    S_OK
}

// ProcessFailed: Invoke(this, sender, args); get_ProcessFailedKind (3),
// get_Reason (4), get_ExitCode (5), get_ProcessDescription (6)
unsafe extern "system" fn invoke_procfail(_this: *mut c_void, _sender: *mut c_void, args: *mut c_void) -> HRESULT {
    if args.is_null() {
        dbglog("process_failed args NULL");
        return S_OK;
    }
    type FGetI32 = unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT;
    let mut kind: i32 = -1;
    let mut reason: i32 = -1;
    let mut exit_code: i32 = 0;
    let kf: FGetI32 = std::mem::transmute(vtbl_call(args, 3));
    kf(args, &mut kind);
    let rf: FGetI32 = std::mem::transmute(vtbl_call(args, 4));
    rf(args, &mut reason);
    let xf: FGetI32 = std::mem::transmute(vtbl_call(args, 5));
    xf(args, &mut exit_code);
    type FGetUri = unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> HRESULT;
    let df: FGetUri = std::mem::transmute(vtbl_call(args, 6));
    let mut desc: *mut u16 = std::ptr::null_mut();
    df(args, &mut desc);
    let dstr = if desc.is_null() {
        String::from("(null)")
    } else {
        let s = pwstr_to_string(desc);
        CoTaskMemFree(desc as *mut c_void);
        s
    };
    dbglog(&format!("PROCESS_FAILED kind={kind} reason={reason} exitCode={exit_code:#x} desc={:.120}", &dstr[..dstr.len().min(120)]));
    S_OK
}

#[repr(C)]
struct EnvVtbl {
    qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HRESULT,
    addref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    invoke: unsafe extern "system" fn(*mut c_void, HRESULT, *mut c_void) -> HRESULT,
}
#[repr(C)]
struct CtrlVtbl {
    qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HRESULT,
    addref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    invoke: unsafe extern "system" fn(*mut c_void, HRESULT, *mut c_void) -> HRESULT,
}
#[repr(C)]
struct MsgVtbl {
    qi: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HRESULT,
    addref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT,
}
#[repr(C)]
struct EnvHandler {
    vtbl: *const EnvVtbl,
    refs: std::sync::atomic::AtomicU32,
}
#[repr(C)]
struct CtrlHandler {
    vtbl: *const CtrlVtbl,
    refs: std::sync::atomic::AtomicU32,
}
#[repr(C)]
struct MsgHandler {
    vtbl: *const MsgVtbl,
    refs: std::sync::atomic::AtomicU32,
}

static ENV_VTBL: EnvVtbl = EnvVtbl { qi: qi_env, addref: add_ref, release, invoke: invoke_env };
static CTRL_VTBL: CtrlVtbl = CtrlVtbl { qi: qi_ctrl, addref: add_ref, release, invoke: invoke_ctrl };
static MSG_VTBL: MsgVtbl = MsgVtbl { qi: qi_msg, addref: add_ref, release, invoke: invoke_msg };
static NAV_VTBL: MsgVtbl = MsgVtbl { qi: qi_nav, addref: add_ref, release, invoke: invoke_nav };
static NAVSTART_VTBL: MsgVtbl = MsgVtbl { qi: qi_navstart, addref: add_ref, release, invoke: invoke_navstart };
static PROCFAIL_VTBL: MsgVtbl = MsgVtbl { qi: qi_procfail, addref: add_ref, release, invoke: invoke_procfail };

static ENV_PTR: Mutex<usize> = Mutex::new(0);
static CTRL_PTR: Mutex<usize> = Mutex::new(0);
static WV_PTR: Mutex<usize> = Mutex::new(0);
static HWND_MAIN: Mutex<usize> = Mutex::new(0);

fn leak_handler_env() -> *mut c_void {
    Box::leak(Box::new(EnvHandler { vtbl: &ENV_VTBL, refs: std::sync::atomic::AtomicU32::new(1) })) as *mut EnvHandler as *mut c_void
}
fn leak_handler_ctrl() -> *mut c_void {
    Box::leak(Box::new(CtrlHandler { vtbl: &CTRL_VTBL, refs: std::sync::atomic::AtomicU32::new(1) })) as *mut CtrlHandler as *mut c_void
}
fn leak_handler_msg() -> *mut c_void {
    Box::leak(Box::new(MsgHandler { vtbl: &MSG_VTBL, refs: std::sync::atomic::AtomicU32::new(1) })) as *mut MsgHandler as *mut c_void
}
fn leak_handler_nav() -> *mut c_void {
    Box::leak(Box::new(MsgHandler { vtbl: &NAV_VTBL, refs: std::sync::atomic::AtomicU32::new(1) })) as *mut MsgHandler as *mut c_void
}
fn leak_handler_navstart() -> *mut c_void {
    Box::leak(Box::new(MsgHandler { vtbl: &NAVSTART_VTBL, refs: std::sync::atomic::AtomicU32::new(1) })) as *mut MsgHandler as *mut c_void
}
fn leak_handler_procfail() -> *mut c_void {
    Box::leak(Box::new(MsgHandler { vtbl: &PROCFAIL_VTBL, refs: std::sync::atomic::AtomicU32::new(1) })) as *mut MsgHandler as *mut c_void
}

fn pwstr_to_string(p: *const u16) -> String {
    let mut units = Vec::new();
    let mut i = 0usize;
    loop {
        let c = unsafe { *p.add(i) };
        if c == 0 {
            break;
        }
        units.push(c);
        i += 1;
        if i > 1_000_000 {
            break;
        }
    }
    String::from_utf16_lossy(&units)
}

fn set_bounds(ctrl: *mut c_void) {
    let hwnd = *HWND_MAIN.lock().unwrap() as HWND;
    let mut r = RECT::default();
    unsafe {
        GetClientRect(hwnd, &mut r);
        // ICoreWebView2Controller::put_Bounds (idx 6)
        type F = unsafe extern "system" fn(*mut c_void, RECT) -> HRESULT;
        let f: F = std::mem::transmute(vtbl_call(ctrl, 6));
        let hr = f(ctrl, r);
        dbglog(&format!("set_bounds rect={}x{}@{},{} hr={hr:#x}", r.right - r.left, r.bottom - r.top, r.left, r.top));
    }
}

fn setup_webview(ctrl: *mut c_void, webview: *mut c_void) {
    unsafe {
        set_bounds(ctrl);
        // get_Settings (idx 3)
        type FGet = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT;
        let get_f: FGet = std::mem::transmute(vtbl_call(webview, 3));
        let mut settings: *mut c_void = std::ptr::null_mut();
        let shr = get_f(webview, &mut settings);
        dbglog(&format!("get_Settings hr={shr:#x} settings_null={}", settings.is_null()));
        if shr == 0 && !settings.is_null() {
            // put_IsWebMessageEnabled (idx 6) = TRUE
            type FPut = unsafe extern "system" fn(*mut c_void, i32) -> HRESULT;
            let put_enable: FPut = std::mem::transmute(vtbl_call(settings, 6));
            let ehr = put_enable(settings, 1);
            dbglog(&format!("put_IsWebMessageEnabled hr={ehr:#x}"));
            // put_IsZoomControlEnabled (idx 18) = FALSE
            let put_zoom: FPut = std::mem::transmute(vtbl_call(settings, 18));
            let zhr = put_zoom(settings, 0);
            dbglog(&format!("put_IsZoomControlEnabled hr={zhr:#x}"));
        }
        // add_WebMessageReceived (idx 34)
        type FAdd = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut i64) -> HRESULT;
        let add_f: FAdd = std::mem::transmute(vtbl_call(webview, 34));
        let mut token: i64 = 0;
        let ahr = add_f(webview, leak_handler_msg(), &mut token);
        dbglog(&format!("add_WebMessageReceived hr={ahr:#x}"));
        // add_NavigationCompleted (idx 15)
        let add_nav_f: FAdd = std::mem::transmute(vtbl_call(webview, 15));
        let mut ntoken: i64 = 0;
        let navhr = add_nav_f(webview, leak_handler_nav(), &mut ntoken);
        dbglog(&format!("add_NavigationCompleted hr={navhr:#x}"));
        // add_NavigationStarting (idx 7)
        let add_ns_f: FAdd = std::mem::transmute(vtbl_call(webview, 7));
        let mut nstoken: i64 = 0;
        let nshr = add_ns_f(webview, leak_handler_navstart(), &mut nstoken);
        dbglog(&format!("add_NavigationStarting hr={nshr:#x}"));
        // add_ProcessFailed (idx 25)
        let add_pf_f: FAdd = std::mem::transmute(vtbl_call(webview, 25));
        let mut pftoken: i64 = 0;
        let pfhr = add_pf_f(webview, leak_handler_procfail(), &mut pftoken);
        dbglog(&format!("add_ProcessFailed hr={pfhr:#x}"));
        // NavigateToString (idx 6)
        type FNav = unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT;
        let nav_f: FNav = std::mem::transmute(vtbl_call(webview, 6));
        let html = wide(HTML);
        let nhr = nav_f(webview, html.as_ptr());
        dbglog(&format!("NavigateToString hr={nhr:#x} html_chars={}", HTML.len()));
    }
}

fn post_to_js(text: &str) {
    let wv = *WV_PTR.lock().unwrap();
    if wv == 0 {
        return;
    }
    unsafe {
        // ICoreWebView2::PostWebMessageAsString (idx 33)
        type F = unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT;
        let f: F = std::mem::transmute(vtbl_call(wv as *mut c_void, 33));
        let w = wide(text);
        f(wv as *mut c_void, w.as_ptr());
    }
}

// ---------- app state / messaging ----------
enum Msg {
    Log(String),
    Done(i32),
    Status(Status),
}

#[derive(Default, Clone)]
struct Status {
    lan: String,
    wsl: String,
    dns: String,
    nrpt: String,
    dmc: String,
    portproxy_ok: bool,
}

static TX: Mutex<Option<Sender<Msg>>> = Mutex::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);
static CHILD_PID: Mutex<Option<u32>> = Mutex::new(None);

fn run_output(program: &str, args: &[&str]) -> String {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => decode_console_bytes(&o.stdout),
        Err(_) => String::new(),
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

// ipconfig prints "<lan-ip>(Preferred)"; keep just the address.
fn clean_ip_token(raw: &str) -> String {
    raw.split('(').next().unwrap_or(raw).trim().to_string()
}

// Native status (no pwsh): UDP-connect trick for the primary LAN IPv4,
// ipconfig.exe parsing for that adapter's DNS servers, registry for
// NRPT, system resolver (getaddrinfo via std) for dmc, wsl.exe and
// netsh.exe child processes for WSL IP / portproxy presence.
fn load_status() -> Status {
    dbglog("load_status start");
    let mut st = Status::default();
    // primary LAN IPv4 via UDP socket (no packets leave the host)
    let lan_ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    st.lan = lan_ip.clone();
    st.dns = adapter_dns_for(&lan_ip);
    dbglog("load_status after adapter_dns_for");
    st.nrpt = nrpt_dot_servers();
    dbglog("load_status after nrpt");
    st.dmc = std::net::ToSocketAddrs::to_socket_addrs(&("home.example.com", 443))
        .ok()
        .and_then(|mut it| it.find_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) => Some(v4.to_string()),
            _ => None,
        }))
        .unwrap_or_default();
    st.wsl = wsl_ip();
    dbglog(&format!("load_status wsl='{}'", st.wsl));
    if !st.lan.is_empty() {
        let pp = run_output("netsh", &["interface", "portproxy", "show", "v4tov4"]);
        st.portproxy_ok = pp.lines().any(|l| l.contains(&st.lan) && l.contains("443"));
    }
    st
}

fn adapter_dns_for(want_ip: &str) -> String {
    // Native ipconfig.exe parsing (no pwsh): find the adapter block that
    // carries want_ip and read its DNS Servers lines from it.
    dbglog("adapter_dns_for ipconfig start");
    // ipconfig without /all omits the DNS Servers lines entirely.
    let out = run_output("ipconfig", &["/all"]);
    let mut blocks: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in out.lines() {
        if line.ends_with(':') && line.to_lowercase().contains("adapter") {
            if !cur.is_empty() {
                blocks.push(std::mem::take(&mut cur));
            }
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.is_empty() {
        blocks.push(cur);
    }
    let mut fallback = String::new();
    for b in &blocks {
        let mut ips: Vec<String> = Vec::new();
        let mut dnss: Vec<String> = Vec::new();
        let mut in_dns = false;
        for line in b.lines() {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("IPv4 Address") {
                if let Some(ip) = v.split(':').nth(1) {
                    ips.push(clean_ip_token(ip));
                }
                in_dns = false;
            } else if let Some(v) = t.strip_prefix("Autoconfiguration IPv4 Address") {
                if let Some(ip) = v.split(':').nth(1) {
                    ips.push(clean_ip_token(ip));
                }
                in_dns = false;
            } else if t.starts_with("DNS Servers") {
                in_dns = true;
                if let Some(first) = t.split(':').nth(1) {
                    let f = clean_ip_token(first);
                    if f.parse::<IpAddr>().is_ok() {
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
        if ips.iter().any(|x| x == want_ip) {
            dbglog("adapter_dns_for matched adapter block");
            return dnss.join(",");
        }
        if fallback.is_empty() && !ips.is_empty() && !dnss.is_empty() {
            fallback = dnss.join(",");
        }
    }
    dbglog("adapter_dns_for done (fallback)");
    fallback
}

// WSL guest IPv4: `hostname -I` is quickest, but print an exploit-safe
// fallback through `ip` when the distro does not answer it. wsl.exe emits
// UTF-16 for its own output, so decode_console_bytes handles both forms.
fn wsl_ip() -> String {
    let attempts: [&[&str]; 2] = [
        &["-d", "Ubuntu", "hostname", "-I"],
        &["-d", "Ubuntu", "--", "ip", "-4", "-o", "addr", "show", "eth0"],
    ];
    for args in attempts {
        let out = run_output("wsl.exe", args);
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
                let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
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

fn scripts_dir() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
        .join("scripts")
        .join("scripts")
}

fn desktop_revert() -> std::path::PathBuf {
    std::env::var_os("USERPROFILE")
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
        .join("Desktop")
        .join("revert-adguard-dns.ps1")
}

struct Action {
    label: &'static str,
    script: std::path::PathBuf,
    args: &'static [&'static str],
}

fn spawn_child(tx: Sender<Msg>, action: Action) {
    let mut cmd = Command::new("pwsh");
    cmd.arg("-NoProfile")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-File")
        .arg(&action.script)
        .args(action.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id();
            *CHILD_PID.lock().unwrap() = Some(pid);
            let _ = tx.send(Msg::Log(format!("=== {} ({}) ===", action.label, pid)));
            let mut threads = Vec::new();
            if let Some(out) = child.stdout.take() {
                let t = tx.clone();
                threads.push(std::thread::spawn(move || {
                    for line in BufReader::new(out).lines() {
                        if let Ok(l) = line {
                            let _ = t.send(Msg::Log(l));
                        }
                    }
                }));
            }
            if let Some(err) = child.stderr.take() {
                let t = tx.clone();
                threads.push(std::thread::spawn(move || {
                    for line in BufReader::new(err).lines() {
                        if let Ok(l) = line {
                            let _ = t.send(Msg::Log(format!("[stderr] {l}")));
                        }
                    }
                }));
            }
            std::thread::spawn(move || {
                for th in threads {
                    let _ = th.join();
                }
                let code = match child.wait() {
                    Ok(s) => s.code().unwrap_or(-1),
                    Err(_) => -1,
                };
                let _ = tx.send(Msg::Done(code));
            });
        }
        Err(e) => {
            let _ = tx.send(Msg::Log(format!("=== {} FAILED to start: {e} ===", action.label)));
            let _ = tx.send(Msg::Done(-1));
        }
    }
}

fn start_action(action: Action) {
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let tx = TX.lock().unwrap().as_ref().expect("tx set").clone();
    post_to_js("BUSY|1");
    post_to_js(&format!("LOG|=== {} ===\n", action.label));
    std::thread::spawn(move || spawn_child(tx, action));
}

fn refresh_status() {
    let tx = TX.lock().unwrap().as_ref().expect("tx set").clone();
    std::thread::spawn(move || {
        let st = load_status();
        let _ = tx.send(Msg::Status(st));
    });
}

fn kill_child() {
    if let Some(pid) = CHILD_PID.lock().unwrap().take() {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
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
    match Command::new("netsh")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
    {
        Ok(s) => s.success(),
        Err(_) => false,
    }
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

fn port_open(ip: &str, port: u16) -> bool {
    let addr: SocketAddr = match format!("{ip}:{port}").parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(700)).is_ok()
}

fn primary_lan_ip() -> String {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("8.8.8.8:80")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_default()
}

fn managed_connect_port(lport: u16) -> u16 {
    MANAGED_PORTS
        .iter()
        .find(|(p, _)| *p == lport)
        .map(|(_, c)| *c)
        .unwrap_or(lport)
}

fn native_fix_ports<F: Fn(String)>(log: F) -> i32 {
    let lan = primary_lan_ip();
    let wsl = wsl_ip();
    if lan.is_empty() || wsl.is_empty() {
        log(format!(
            "[FAIL] cannot resolve addresses (lan='{lan}' wsl='{wsl}')"
        ));
        return 1;
    }
    log(format!("host {lan} -> wsl {wsl}"));

    // 1. drop legacy ports left by older setups on the current listen address
    for r in pp_rows("v4tov4") {
        if r.listen == lan && PRUNE_PORTS.contains(&r.lport) {
            if pp_delete("v4tov4", &r) {
                log(format!("  pruned legacy {lan}:{}", r.lport));
            } else {
                log(format!("  [FAIL] could not prune {lan}:{}", r.lport));
            }
        }
    }

    // 2. drop managed rules that listen elsewhere or point at a stale guest
    for r in pp_rows("v4tov4") {
        if !MANAGED_PORTS.iter().any(|(p, _)| *p == r.lport) {
            continue;
        }
        let expect_cport = managed_connect_port(r.lport);
        if r.listen != lan {
            if pp_delete("v4tov4", &r) {
                log(format!(
                    "  removed stale listen {}:{}",
                    r.listen, r.lport
                ));
            }
        } else if r.connect != wsl || r.cport != expect_cport {
            if pp_delete("v4tov4", &r) {
                log(format!(
                    "  rewiring {}:{} (was {}:{})",
                    r.listen, r.lport, r.connect, r.cport
                ));
            }
        }
    }

    // 3. legacy IPv6 seed listener
    for r in pp_rows("v6tov4") {
        if r.lport == 6881 && pp_delete("v6tov4", &r) {
            log(format!("  pruned legacy v6 [{}]:6881", r.listen));
        }
    }

    // 4. ensure every managed rule exists
    let current = pp_rows("v4tov4");
    for (lport, cport) in MANAGED_PORTS {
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
    for (lport, cport) in MANAGED_PORTS {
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

    if failures == 0 {
        log("[OK] all managed forwards present and reachable".into());
        0
    } else {
        log(format!("[FAIL] {failures} forward(s) need attention"));
        1
    }
}

fn start_native_fixports() {
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let tx = TX.lock().unwrap().as_ref().expect("tx set").clone();
    post_to_js("BUSY|1");
    std::thread::spawn(move || {
        let t = tx.clone();
        let code = native_fix_ports(move |line| {
            let _ = t.send(Msg::Log(line));
        });
        let _ = tx.send(Msg::Done(code));
    });
}

fn handle_js_command(cmd: &str) {
    let cmd = cmd.trim().trim_matches('"');
    let dir = scripts_dir();
    // Actions that touch portproxy/DNS/registry need admin. When the window is
    // not elevated, the .ps1 helpers would relaunch themselves through a
    // visible PowerShell/UAC prompt, so refuse up front instead.
    let needs_admin = matches!(cmd, "fixports" | "fixdns" | "watcher" | "ddns" | "revert");
    if needs_admin && !is_admin() {
        let tx = TX.lock().unwrap().as_ref().cloned();
        if let Some(tx) = tx {
            let _ = tx.send(Msg::Log(
                "[FAIL] this window is not elevated - close it and rerun dmc-netapp.exe (accept the UAC prompt)"
                    .to_string(),
            ));
        }
        return;
    }
    match cmd {
        "fixports" => start_native_fixports(),
        "fixdns" => start_action(Action {
            label: "Fix DNS",
            script: dir.join("Repair-DmcPortProxy.ps1"),
            args: &["-Mode", "AdGuard", "-NoNotify"],
        }),
        "watcher" => start_action(Action {
            label: "Run Watcher",
            script: dir.join("Update-OnNetworkChange.ps1"),
            args: &["-Hidden", "-NoNotify"],
        }),
        "ddns" => start_action(Action {
            label: "Update DDNS",
            script: dir.join("Update-PorkbunDDNS.ps1"),
            args: &["-NoNotify"],
        }),
        "revert" => start_action(Action {
            label: "Revert DNS",
            script: desktop_revert(),
            args: &["-Force"],
        }),
        "refresh" | "ready" => refresh_status(),
        "kill" => kill_child(),
        // Frameless shell controls (komo-style text buttons).
        "drag" => unsafe {
            let hwnd = *HWND_MAIN.lock().unwrap() as HWND;
            ReleaseCapture();
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        },
        "win-min" => unsafe {
            let hwnd = *HWND_MAIN.lock().unwrap() as HWND;
            ShowWindow(hwnd, SW_MINIMIZE);
        },
        "win-close" => unsafe {
            let hwnd = *HWND_MAIN.lock().unwrap() as HWND;
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        },
        _ => {}
    }
}

fn handle_status(st: &Status) {
    let payload = format!(
        "STATUS|{}|{}|{}|{}|{}|{}",
        st.lan, st.wsl, st.dns, st.nrpt, if st.portproxy_ok { "1" } else { "0" }, st.dmc
    );
    post_to_js(&payload);
}

fn drain_channel() {
    let mut msgs = Vec::new();
    {
        let guard = RX.lock().unwrap();
        if let Some(rx) = guard.as_ref() {
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
        }
    }
    for m in msgs {
        match m {
            Msg::Log(line) => post_to_js(&format!("LOG|{line}")),
            Msg::Done(code) => {
                BUSY.store(false, Ordering::SeqCst);
                *CHILD_PID.lock().unwrap() = None;
                post_to_js("BUSY|0");
                let word = if code == 0 { "OK" } else { "FAIL" };
                post_to_js(&format!("LOG|=== Done ({word}, exit {code}) ==="));
                refresh_status();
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
const HTCAPTION: usize = 2;
const SW_MINIMIZE: i32 = 6;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWCP_ROUND: i32 = 2;
const CS_DROPSHADOW: u32 = 0x0002_0000;

extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> isize {
    match msg {
        WM_CREATE => unsafe {
            SetTimer(hwnd, TIMER_ID, 200, std::ptr::null_mut());
            0
        },
        WM_SIZE => {
            let ctrl = *CTRL_PTR.lock().unwrap();
            if ctrl != 0 {
                set_bounds(ctrl as *mut c_void);
            }
            0
        }
        WM_TIMER => {
            drain_channel();
            let do_refresh = {
                let mut last = LAST_REFRESH.lock().unwrap();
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
        WM_DESTROY => unsafe {
            KillTimer(hwnd, TIMER_ID);
            PostQuitMessage(0);
            0
        },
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

type FnCreateEnv = unsafe extern "system" fn(
    *const u16,
    *const u16,
    *mut c_void,
    *mut c_void,
) -> HRESULT;

fn main() {
    std::panic::set_hook(Box::new(|info| {
        dbglog(&format!("PANIC: {info}"));
    }));
    dbglog(&format!("main start admin={}", is_admin()));
    // Headless mode for verification: run the native portproxy repair and exit.
    if std::env::args().any(|a| a == "--fixports") {
        let code = native_fix_ports(|line| dbglog(&format!("CLI {line}")));
        std::process::exit(code);
    }
    // Normal launch is elevated: fixing portproxy/DNS needs admin. Set
    // DMC_NETAPP_NO_ELEVATE=1 to keep the window unelevated (read-only mode;
    // actions are refused with a log message).
    let no_elevate = std::env::var_os("DMC_NETAPP_NO_ELEVATE").is_some();
    if !no_elevate && !is_admin() && relaunch_elevated() {
        return;
    }
    unsafe {
        let hr_co = CoInitializeEx(std::ptr::null_mut(), 2); // COINIT_APARTMENTTHREADED
        dbglog(&format!("CoInitializeEx hr={hr_co:#x}"));
    }
    let (tx, rx) = channel::<Msg>();
    *TX.lock().unwrap() = Some(tx);
    *RX.lock().unwrap() = Some(rx);

    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("DmcNetAppWin");
        let wcx = WNDCLASSEXW {
            size: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_DROPSHADOW,
            lpfn_wnd_proc: wnd_proc as *const () as usize,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: instance,
            h_icon: std::ptr::null_mut(),
            h_cursor: LoadCursorW(instance, 32512 as *const u16),
            hbr_background: std::ptr::null_mut(),
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: std::ptr::null_mut(),
        };
        if RegisterClassExW(&wcx) == 0 {
            std::process::exit(1);
        }
        let title = wide("DMC Network");
        // Frameless komo-style shell: WS_POPUP, taskbar presence via
        // WS_EX_APPWINDOW, centered on the primary work area.
        let win_w = 434;
        let win_h = 690;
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
        *HWND_MAIN.lock().unwrap() = hwnd as usize;
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);

        // Load WebView2Loader.dll beside the exe, resolve the factory.
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_default();
        let loader_path = exe_dir.join("WebView2Loader.dll");
        let loader_w = wide(&loader_path.to_string_lossy());
        let loader = LoadLibraryW(loader_w.as_ptr());
        if loader.is_null() {
            dbglog("loader load FAILED");
            let t = wide("WebView2Loader.dll not found next to the exe. Copy it beside dmc-netapp.exe.");
            let c = wide("DMC Network Scripts");
            MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), 0x10);
            std::process::exit(1);
        }
        let proc_name = b"CreateCoreWebView2EnvironmentWithOptions\0";
        let proc = GetProcAddress(loader, proc_name.as_ptr());
        if proc.is_null() {
            let t = wide("CreateCoreWebView2EnvironmentWithOptions not found in WebView2Loader.dll.");
            let c = wide("DMC Network Scripts");
            MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), 0x10);
            std::process::exit(1);
        }
        let create_env: FnCreateEnv = std::mem::transmute(proc);
        let handler = leak_handler_env();
        // Explicit standard user-data folder (like other WebView2 apps):
        // %LOCALAPPDATA%\dmc-netapp — default (<exe>.WebView2 beside exe in
        // the repo dir) correlated with the browser child exiting ~1s after
        // spawn (white screen). A/B test 2026-12-11.
        let udf_dir = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("dmc-netapp");
        let _ = std::fs::create_dir_all(&udf_dir);
        let udf_w = wide(&udf_dir.to_string_lossy());
        dbglog(&format!("userDataFolder={}", udf_dir.display()));
        let fhr = create_env(std::ptr::null(), udf_w.as_ptr(), std::ptr::null_mut(), handler);
        dbglog(&format!("CreateEnvironment returned hr={fhr:#x}"));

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

const HTML: &str = include_str!("../ui.html");
