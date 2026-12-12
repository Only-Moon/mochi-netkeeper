#![windows_subsystem = "windows"]
//! Mochi — tiny std-only Win32 + WebView2 launcher for the
//! network maintenance scripts in %USERPROFILE%\scripts.
//!
//! Format follows komo (WaitForMeKomorebi): a single embedded HTML/CSS/JS
//! page hosted in the OS WebView2 runtime — no Electron, no crates.
//! Every action runs natively in Rust (ipconfig, registry, netsh, plain HTTP
//! to AdGuard/Porkbun/Gotify, UDP DNS probe); no PowerShell is spawned.
//! No secrets in the app: the .env file is read locally, values never logged.

use std::ffi::c_void;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Mutex;
use std::time::{Duration, Instant};

type HWND = *mut c_void;
type HINSTANCE = *mut c_void;
type HANDLE = *mut c_void;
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
    fn LoadImageW(hinst: HINSTANCE, lpszname: *const u16, utype: u32, cxdesired: i32, cydesired: i32, fu_load: u32) -> HANDLE;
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

// Debug trace is opt-in (DMC_NETAPP_DEBUG=1) plus always on for the headless
// --fixports/--fixdns runs, so normal use never grows a log file in %TEMP%.
fn dbglog(msg: &str) {
    use std::io::Write;
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    let on = *ENABLED.get_or_init(|| {
        std::env::var_os("DMC_NETAPP_DEBUG").is_some()
            || std::env::args().any(|a| a == "--fixports" || a == "--fixdns" || a == "--revertdns" || a == "--ddns" || a == "--watcher")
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
static BUSY_SINCE: Mutex<Option<Instant>> = Mutex::new(None);

// External tools (wsl.exe in particular) can wedge and never exit. Run each
// one on a helper thread with a hard deadline so a stuck tool can never freeze
// an action silently and leave the UI in "running" forever.
fn run_output(program: &str, args: &[&str]) -> String {
    let program = program.to_string();
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (tx, rx) = channel::<String>();
    let name = program.clone();
    std::thread::spawn(move || {
        let out = Command::new(&program)
            .args(&args)
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| decode_console_bytes(&o.stdout))
            .unwrap_or_default();
        let _ = tx.send(out);
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(out) => out,
        Err(_) => {
            dbglog(&format!("run_output timeout: {name}"));
            String::new()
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
    // primary LAN IPv4 (UDP probe, ipconfig fallback when offline)
    let lan_ip = primary_lan_ip();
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
    let at = header
        .find(" adapter ")
        .or_else(|| header.to_lowercase().find(" adapter "));
    match at {
        Some(i) => header[i + 9..].trim().trim_end_matches(':').trim().to_string(),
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
    let mut fallback = String::new();
    for (_, body) in ipconfig_blocks() {
        let (ips, dnss) = adapter_ips_and_dns(&body);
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


fn refresh_status() {
    let tx = TX.lock().unwrap().as_ref().expect("tx set").clone();
    std::thread::spawn(move || {
        let st = load_status();
        let _ = tx.send(Msg::Status(st));
    });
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
        return via_udp;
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
                    let a = alias.to_lowercase();
                    if a.contains("wsl")
                        || a.contains("hyper-v")
                        || a.contains("vmware")
                        || a.contains("virtualbox")
                        || a.contains("docker")
                        || a.contains("tailscale")
                    {
                        continue;
                    }
                }
            } else if is_physical {
                continue; // already covered by the first pass when list known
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
            let guid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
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

unsafe fn reg_set_multi_sz(key: *mut c_void, name: &str, values: &[&str]) -> bool {
    let mut data: Vec<u16> = Vec::new();
    for v in values {
        data.extend(v.encode_utf16());
        data.push(0);
    }
    data.push(0);
    let bytes = std::slice::from_raw_parts(data.as_ptr() as *const u8, data.len() * 2);
    let n = wide(name);
    RegSetValueExW(key, n.as_ptr(), 0, 7, bytes.as_ptr(), bytes.len() as u32) == 0
}

unsafe fn reg_set_sz(key: *mut c_void, name: &str, value: &str) -> bool {
    let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = std::slice::from_raw_parts(data.as_ptr() as *const u8, data.len() * 2);
    let n = wide(name);
    RegSetValueExW(key, n.as_ptr(), 0, 1, bytes.as_ptr(), bytes.len() as u32) == 0
}

unsafe fn reg_set_dword(key: *mut c_void, name: &str, value: u32) -> bool {
    let n = wide(name);
    RegSetValueExW(
        key,
        n.as_ptr(),
        0,
        4,
        &value as *const u32 as *const u8,
        4,
    ) == 0
}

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

fn dechunk(mut s: &str) -> String {
    let mut out = String::new();
    loop {
        let (size_line, rest) = match s.find("\r\n") {
            Some(i) => (&s[..i], &s[i + 2..]),
            None => break,
        };
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        if rest.len() < size {
            out.push_str(rest);
            break;
        }
        out.push_str(&rest[..size]);
        s = rest[size..].trim_start_matches("\r\n");
    }
    out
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
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("USERPROFILE") {
        paths.push(std::path::PathBuf::from(home).join(".env"));
    }
    paths.push(std::path::PathBuf::from(
        r"",
    ));
    let mut user: Option<String> = None;
    let mut pass: Option<String> = None;
    for p in paths {
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("ADGUARDHOME_USERNAME=") {
                if user.is_none() {
                    user = Some(v.trim().trim_matches('"').trim_matches('\'').to_string());
                }
            } else if let Some(v) = line.strip_prefix("ADGUARDHOME_PASSWORD=") {
                if pass.is_none() {
                    pass = Some(v.trim().trim_matches('"').trim_matches('\'').to_string());
                }
            }
        }
        if user.is_some() && pass.is_some() {
            break;
        }
    }
    match (user, pass) {
        (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => Some((u, p)),
        _ => None,
    }
}

fn adguard_sync<F: Fn(String)>(wsl: &str, lan: &str, log: &F) -> bool {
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
    let list: Vec<(String, String)> = body
        .split('}')
        .filter_map(|obj| {
            let d = json_field(obj, "domain")?;
            let a = json_field(obj, "answer")?;
            Some((d, a))
        })
        .collect();
    let mut ok = true;
    for domain in ["home.example.com", "*.example.com"] {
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
// Mirrors Update-PorkbunDDNS.ps1: home.example.com is a CNAME to
// <lan-ip>.nip.io, and any A record still holding the old IP is updated too.
// Secrets come from the process env or %USERPROFILE%\.env; never logged.
// ---------------------------------------------------------------------------

const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

#[link(name = "winhttp")]
extern "system" {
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
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(default_port)),
        None => (host_port.to_string(), default_port),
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
            wide("dmc-netapp/0.1").as_ptr(),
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
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status as *mut u32 as *mut c_void,
            &mut size,
            &mut index,
        );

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
            if ok == 0 || read == 0 {
                break;
            }
            out.extend_from_slice(&buf[..read as usize]);
        }

        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        Ok((status as u16, String::from_utf8_lossy(&out).into_owned()))
    }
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

fn dotenv_get(path: &std::path::Path, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix(key) {
            if let Some(v) = v.strip_prefix('=') {
                let v = v.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

// Process env wins, then %USERPROFILE%\.env, then the WSL compose env files.
fn env_secret(key: &str) -> Option<String> {
    if let Ok(v) = std::env::var(key) {
        if !v.is_empty() {
            return Some(v);
        }
    }
    let candidates = [
        home_path().join(".env"),
        std::path::PathBuf::from(
            r"",
        ),
        std::path::PathBuf::from(
            r"",
        ),
    ];
    candidates.iter().find_map(|p| dotenv_get(p, key))
}

fn gotify_config() -> Option<(String, String)> {
    let mut url = env_secret("GOTIFY_URL");
    let mut token = env_secret("GOTIFY_TOKEN").or_else(|| env_secret("GOTIFY_CLIENT_TOKEN"));

    // ~/gotify-notify.conf uses "server-url = ..." / "access-token = ...".
    if let Ok(text) = std::fs::read_to_string(home_path().join("gotify-notify.conf")) {
        for line in text.lines() {
            let line = line.trim();
            if url.is_none() {
                if let Some(v) = line.strip_prefix("server-url") {
                    if let Some(v) = v.trim_start().strip_prefix('=') {
                        url = Some(v.trim().trim_matches('"').to_string());
                    }
                }
            }
            if token.is_none() {
                if let Some(v) = line.strip_prefix("access-token") {
                    if let Some(v) = v.trim_start().strip_prefix('=') {
                        token = Some(v.trim().trim_matches('"').to_string());
                    }
                }
            }
        }
    }
    let token = token?;
    Some((
        url.unwrap_or_else(|| "https://gotify.example.com".to_string()),
        token,
    ))
}

// Best effort: a failed notification never fails the caller.
fn gotify_send(title: &str, message: &str, priority: u8) -> bool {
    let Some((url, token)) = gotify_config() else {
        return false;
    };
    let body = format!(
        "{{\"title\":\"{}\",\"message\":\"{}\",\"priority\":{},\"extras\":{{\"client::display\":{{\"contentType\":\"text/markdown\"}}}}}}",
        json_escape(title),
        json_escape(message),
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

fn porkbun_post(auth: &PorkbunAuth, path: &str, extra: &str) -> Result<String, String> {
    let mut body = format!(
        "{{\"apikey\":\"{}\",\"secretapikey\":\"{}\"",
        json_escape(&auth.key),
        json_escape(&auth.secret)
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
                let state = json_field(&text, "status").unwrap_or_default();
                if state.eq_ignore_ascii_case("SUCCESS") {
                    return Ok(text);
                }
                let msg = json_field(&text, "message").unwrap_or_default();
                return Err(format!("Porkbun API error ({path}): {state} {msg}"));
            }
            Ok((status, text)) => {
                let msg = json_field(&text, "message").unwrap_or_default();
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

    let domain = "example.com";
    let listing = porkbun_post(&auth, &format!("/dns/retrieve/{domain}"), "")?;
    let records = parse_records(&listing);

    let dmc_name = format!("dmc.{domain}");
    let Some(dmc) = records
        .iter()
        .find(|r| r.rtype == "CNAME" && r.name == dmc_name)
    else {
        return Err(format!("{dmc_name} CNAME not found"));
    };

    let current = dmc.content.clone();
    log(format!("current: {dmc_name} CNAME {current}"));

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

    // Plan: the dmc CNAME, plus any A record still pointing at the old IP.
    let mut plan: Vec<(String, String, String, String, String)> = Vec::new();
    let wanted = format!("{ip}.nip.io");
    if current != wanted {
        plan.push((
            dmc.id.clone(),
            "dmc".to_string(),
            "CNAME".to_string(),
            wanted.clone(),
            dmc.ttl.clone(),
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
            "\"name\":\"{}\",\"type\":\"{}\",\"content\":\"{}\",\"ttl\":\"{}\"",
            json_escape(name),
            json_escape(rtype),
            json_escape(content),
            json_escape(ttl)
        );
        porkbun_post(&auth, &format!("/dns/edit/{domain}/{id}"), &extra)?;
        log(format!("updated {name}.{domain} {rtype} {content}"));
    }

    log("flushing DNS cache ...".into());
    flush_dns();

    Ok(format!(
        "**example.com** updated: {old_ip} -> {ip}\n\n{} record(s) edited ({})",
        plan.len(),
        plan.iter().map(|p| p.1.clone()).collect::<Vec<_>>().join(", ")
    ))
}

fn native_ddns<F: Fn(String)>(log: F, notify: bool) -> i32 {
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
                gotify_send(
                    "Porkbun DDNS failed",
                    &format!("**example.com** update failed:\n\n{e}"),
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
    scripts_dir().join("state.txt")
}

fn dns_points_at_wsl(lan: &str, wsl: &str) -> bool {
    if adapter_dns4(lan).iter().any(|s| s == wsl) {
        return true;
    }
    nrpt_dot_rules()
        .iter()
        .any(|r| r.servers.iter().any(|s| s == wsl))
}

fn native_watcher<F: Fn(String)>(log: F, notify: bool) -> i32 {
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

    log("checking LAN and WSL addresses ...".into());
    let lan = primary_lan_ip();
    if !usable_ipv4(&lan) {
        return fail("Detect LAN IP", "no usable IPv4 on a physical adapter");
    }
    let alias = adapter_alias_for(&lan);
    if alias.is_empty() {
        return fail("Detect LAN adapter", "no adapter owns the LAN IP");
    }
    let wsl = wsl_ip();
    if !usable_ipv4(&wsl) {
        return fail("Detect WSL IP", "could not determine the WSL eth0 IPv4");
    }

    let current = format!("{lan}|{wsl}");
    log(format!("detected: LAN {lan} ({alias})  WSL {wsl}"));

    let state_path = watcher_state_path();
    let previous = std::fs::read_to_string(&state_path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if previous == current {
        log(format!("IP unchanged ({current}). Nothing to do."));
        return 0;
    }
    log(format!("IP changed: '{previous}' -> '{current}'"));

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

    // 4) flush, then persist the IP pair only after everything succeeded.
    log("flushing DNS cache ...".into());
    flush_dns();
    if let Some(dir) = state_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&state_path, current.as_bytes()) {
        return fail("Save state", &e.to_string());
    }
    log(format!("[OK] done. State saved: {current}"));

    if notify {
        gotify_send(
            "Network change handled",
            &format!(
                "**Network changed** ({previous} -> {current})\n\n- PortProxy: ok\n- AdGuard: {adguard_outcome}\n- DDNS: {ddns_summary}"
            ),
            5,
        );
    }
    0
}

fn start_native_watcher() {
    // Button runs stay silent in Gotify; the scheduled watcher script owns its
    // own summary and keeps using the .ps1 until the task is switched.
    run_action("Run Watcher", "network watcher", Box::new(|log| {
        native_watcher(|line| log(line), false)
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
    let mut cmd = Command::new("netsh");
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    cmd.status().map(|s| s.success()).unwrap_or(false)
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
    unsafe {
        let lib = LoadLibraryW(wide("dnsapi.dll").as_ptr());
        if !lib.is_null() {
            let proc = GetProcAddress(lib, b"DnsFlushResolverCache\0".as_ptr());
            if !proc.is_null() {
                let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc);
                let _ = flush();
            }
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

        // Point *.example.com at the current LAN IP inside AdGuard itself,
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
    if !dns6.iter().any(|s| s == "::1") {
        reset_adapter_dns6(&alias);
        log("  IPv6 DNS reset to DHCP".into());
    } else {
        log("  IPv6 DNS left unchanged (::1 present)".into());
    }

    if dns_ok && rewrites_ok {
        log("[OK] DNS and NRPT point at AdGuard; rewrites are in place".into());
        0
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
    let lan = primary_lan_ip();
    let wsl = wsl_ip();

    // Current AdGuard endpoints plus the historical pair the script hardcodes,
    // so an adapter left over from an older LAN/WSL IP is still reverted.
    let mut adguard: Vec<String> = Vec::new();
    for ip in [
        wsl.as_str(),
        lan.as_str(),
        "<wsl-ip>",
        "<lan-ip>",
    ] {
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
    let nrpt_needs_fix = rules
        .iter()
        .any(|r| r.servers.iter().any(|s| adguard.contains(s)));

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
            .filter(|s| !adguard.contains(s))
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
fn begin_action(label: &str) -> Option<Sender<Msg>> {
    if BUSY.swap(true, Ordering::SeqCst) {
        let waited = BUSY_SINCE
            .lock()
            .unwrap()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        if let Some(tx) = TX.lock().unwrap().as_ref() {
            let _ = tx.send(Msg::Log(format!(
                "[WARN] {label} ignored - another action is still running ({waited}s). \
                 Wait for it to finish, or close and reopen the app if it looks stuck."
            )));
        }
        return None;
    }
    *BUSY_SINCE.lock().unwrap() = Some(Instant::now());
    let tx = TX.lock().unwrap().as_ref().expect("tx set").clone();
    post_to_js("BUSY|1");
    let _ = tx.send(Msg::Log(format!("=== {label} ===")));
    Some(tx)
}

// Runs one native action on a worker thread. A panic becomes a visible [FAIL]
// line and still sends Msg::Done, so BUSY can never latch on.
fn run_action(
    label: &str,
    what: &str,
    work: Box<dyn FnOnce(&dyn Fn(String)) -> i32 + Send>,
) {
    let tx = match begin_action(label) {
        Some(t) => t,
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
                let _ = tx.send(Msg::Done(code));
            }
            Err(e) => {
                let msg = format!("[FAIL] {what} crashed: {}", panic_text(e));
                dbglog(&msg);
                let _ = tx.send(Msg::Log(msg));
                let _ = tx.send(Msg::Done(1));
            }
        }
    });
}

fn handle_js_command(cmd: &str) {
    let cmd = cmd.trim().trim_matches('"');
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
        "fixdns" => start_native_fixdns(),
        "watcher" => start_native_watcher(),
        "ddns" => start_native_ddns(),
        "revert" => start_native_revertdns(),
        "refresh" | "ready" => refresh_status(),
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
                *BUSY_SINCE.lock().unwrap() = None;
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
            // Watchdog: if an action never reports back (dead external tool,
            // lost message), unlock the UI instead of staying "running" forever.
            let stuck_for = {
                let mut since = BUSY_SINCE.lock().unwrap();
                match *since {
                    Some(t) if BUSY.load(Ordering::SeqCst) && t.elapsed().as_secs() >= 240 => {
                        *since = None;
                        Some(t.elapsed().as_secs())
                    }
                    _ => None,
                }
            };
            if let Some(secs) = stuck_for {
                BUSY.store(false, Ordering::SeqCst);
                post_to_js("LOG|[WARN] previous action gave no result after 240s; controls unlocked. Check the lines above.");
                post_to_js("BUSY|0");
                dbglog(&format!("busy watchdog fired after {secs}s"));
            }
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
    // Headless modes for verification: run the native operation and exit.
    if std::env::args().any(|a| a == "--fixports") {
        let code = native_fix_ports(|line| dbglog(&format!("CLI {line}")));
        std::process::exit(code);
    }
    if std::env::args().any(|a| a == "--fixdns") {
        let code = native_fix_dns(|line| dbglog(&format!("CLI {line}")));
        std::process::exit(code);
    }
    if std::env::args().any(|a| a == "--revertdns") {
        let code = native_revert_dns(|line| dbglog(&format!("CLI {line}")));
        std::process::exit(code);
    }
    if std::env::args().any(|a| a == "--ddns") {
        let code = native_ddns(|line| dbglog(&format!("CLI {line}")), false);
        std::process::exit(code);
    }
    if std::env::args().any(|a| a == "--watcher") {
        let code = native_watcher(|line| dbglog(&format!("CLI {line}")), false);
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
        // Set window icons as fallback (in case class icon didn't take).
        if !icon.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, icon as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, icon as isize);
        }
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
            let t = wide("WebView2Loader.dll not found next to the exe. Copy it beside mochi.exe.");
            let c = wide("Mochi");
            MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), 0x10);
            std::process::exit(1);
        }
        let proc_name = b"CreateCoreWebView2EnvironmentWithOptions\0";
        let proc = GetProcAddress(loader, proc_name.as_ptr());
        if proc.is_null() {
            let t = wide("CreateCoreWebView2EnvironmentWithOptions not found in WebView2Loader.dll.");
            let c = wide("Mochi");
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
            .join("mochi");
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
