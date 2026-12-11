//! DMC Network Scripts — tiny std-only Win32 launcher for the network
//! maintenance scripts in %USERPROFILE%\scripts.
//!
//! No crates: hand-written Win32 FFI, single file. The app relaunches
//! itself elevated, shows live status (LAN / WSL / DNS / NRPT /
//! portproxy / Porkbun resolution) and runs the existing scripts,
//! streaming their output into the log pane. Secrets stay in the
//! scripts' own loaders (%USERPROFILE%\.env) — nothing secret here.

#![windows_subsystem = "windows"]
use std::ffi::c_void;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Mutex;
use std::time::Instant;

type HWND = *mut c_void;

const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const WS_VSCROLL: u32 = 0x0020_0000;
const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;
const COLOR_WINDOW: usize = 5;

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_COMMAND: u32 = 0x0111;
const WM_TIMER: u32 = 0x0113;

const LB_ADDSTRING: usize = 0x0180;
const LB_SETTOPINDEX: usize = 0x0197;
const LB_GETCOUNT: usize = 0x018B;

const ID_FIX_PORTS: usize = 1001;
const ID_FIX_DNS: usize = 1002;
const ID_WATCHER: usize = 1003;
const ID_DDNS: usize = 1004;
const ID_REVERT: usize = 1005;
const ID_REFRESH: usize = 1006;
const ID_KILL: usize = 1007;
const ID_STATUS: usize = 1008;
const ID_LOG: usize = 1009;
const ID_SPIN: usize = 1010;

const TIMER_ID: usize = 1;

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

#[link(name = "shell32")]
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
    fn SendMessageW(hwnd: HWND, msg: usize, w_param: usize, l_param: isize) -> isize;
    fn SetWindowTextW(hwnd: HWND, text: *const u16) -> i32;
    fn EnableWindow(hwnd: HWND, enable: i32) -> i32;
    fn LoadCursorW(instance: *mut c_void, name: *const u16) -> *mut c_void;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn SetTimer(hwnd: HWND, id: usize, elapse: u32, proc: *mut c_void) -> usize;
    fn KillTimer(hwnd: HWND, id: usize) -> i32;
    fn ShowWindow(hwnd: HWND, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: HWND) -> i32;
    fn ShellExecuteW(
        hwnd: HWND,
        op: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---------- shared UI state (single UI thread touches these) ----------
struct UiState {
    hwnd_log: HWND,
    hwnd_status: HWND,
    hwnd_spin: HWND,
    buttons: Vec<HWND>,
    rx: Receiver<Msg>,
    busy: bool,
    child_pid: Option<u32>,
    last_status: Instant,
    tick: u32,
}

// HWNDs are only ever used on the UI thread (window proc + timer holding
// this mutex); the marker just satisfies Mutex<T>: Sync for the static.
unsafe impl Send for UiState {}

enum Msg {
    Log(String),
    Done(i32),
    Status(Status),
}

#[derive(Default, Clone)]
struct Status {
    lan: String,
    iface: String,
    dns: String,
    nrpt: String,
    dmc: String,
    wsl: String,
    portproxy_ok: bool,
}

static UI: Mutex<Option<UiState>> = Mutex::new(None);
static TX: Mutex<Option<Sender<Msg>>> = Mutex::new(None);

fn set_text(hwnd: HWND, text: &str) {
    let w = wide(text);
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

fn add_log(hwnd_log: HWND, line: &str) {
    let w = wide(line);
    unsafe {
        SendMessageW(hwnd_log, LB_ADDSTRING, 0, w.as_ptr() as isize);
        let count = SendMessageW(hwnd_log, LB_GETCOUNT, 0, 0);
        if count > 0 {
            SendMessageW(hwnd_log, LB_SETTOPINDEX, (count - 1) as usize, 0);
        }
    }
}

fn dot(ok: bool) -> &'static str {
    if ok { "[OK] " } else { "[--] " }
}

fn status_text(s: &Status) -> String {
    let dns_ok = !s.wsl.is_empty() && s.dns.split(',').any(|d| d.trim() == s.wsl);
    let nrpt_ok = !s.wsl.is_empty() && s.nrpt.split(',').any(|d| d.trim() == s.wsl);
    format!(
        "{0}LAN {1} ({2})\r\n{3}WSL {4}\r\n{5}Adapter DNS: {6}\r\n{7}NRPT '.': {8}\r\n{9}Portproxy on LAN IP: {10}\r\n{11}home.example.com @1.1.1.1: {12}",
        dot(!s.lan.is_empty()),
        s.lan,
        s.iface,
        dot(!s.wsl.is_empty()),
        s.wsl,
        dot(dns_ok),
        s.dns,
        dot(nrpt_ok),
        s.nrpt,
        dot(s.portproxy_ok),
        if s.portproxy_ok { "present" } else { "MISSING" },
        dot(!s.dmc.is_empty() && s.dmc == s.lan),
        s.dmc
    )
}

fn run_output(program: &str, args: &[&str]) -> String {
    match Command::new(program)
        .args(args)
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => String::new(),
    }
}

fn load_status() -> Status {
    let ps = "$ad=Get-NetAdapter -Physical|Where-Object Status -eq 'Up'|Select-Object -First 1;\
$ip=Get-NetIPAddress -InterfaceAlias $ad.Name -AddressFamily IPv4|Where-Object {$_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1'}|Select-Object -First 1;\
$dns=(Get-DnsClientServerAddress -InterfaceAlias $ad.Name -AddressFamily IPv4).ServerAddresses -join ',';\
$nrpt=((Get-DnsClientNrptRule|Where-Object {$_.Namespace -eq '.'}).NameServers)-join ',';\
$dmc=((Resolve-DnsName home.example.com -Server 1.1.1.1 -Type A -DnsOnly -ErrorAction SilentlyContinue).IPAddress)-join ',';\
\"LAN=$($ip.IPAddress)\";\"IFACE=$($ad.Name)\";\"DNS=$dns\";\"NRPT=$nrpt\";\"DMC=$dmc\"";
    let out = run_output("pwsh", &["-NoProfile", "-Command", ps]);
    let mut st = Status::default();
    for line in out.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "LAN" => st.lan = v.trim().to_string(),
                "IFACE" => st.iface = v.trim().to_string(),
                "DNS" => st.dns = v.trim().to_string(),
                "NRPT" => st.nrpt = v.trim().to_string(),
                "DMC" => st.dmc = v.trim().to_string(),
                _ => {}
            }
        }
    }
    let wsl_out = run_output("wsl.exe", &["-d", "Ubuntu", "hostname", "-I"]);
    st.wsl = wsl_out.split_whitespace().next().unwrap_or("").to_string();
    if !st.lan.is_empty() {
        let pp = run_output("netsh", &["interface", "portproxy", "show", "v4tov4"]);
        st.portproxy_ok = pp.lines().any(|l| l.contains(&st.lan) && l.contains("443"));
    }
    st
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
        .creation_flags(0x0800_0000);
    match cmd.spawn() {
        Ok(mut child) => {
            let pid = child.id();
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
            // pid is reported to the UI thread via the Log line above;
            // Kill uses the pid parsed there. Store it globally:
            CHILD_PID.lock().unwrap().replace(pid);
        }
        Err(e) => {
            let _ = tx.send(Msg::Log(format!("=== {} FAILED to start: {e} ===", action.label)));
            let _ = tx.send(Msg::Done(-1));
        }
    }
}

static CHILD_PID: Mutex<Option<u32>> = Mutex::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);

fn start_action(action: Action) {
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let tx = TX.lock().unwrap().as_ref().expect("tx set").clone();
    if let Some(ui) = UI.lock().unwrap().as_mut() {
        ui.busy = true;
        for b in &ui.buttons {
            unsafe { EnableWindow(*b, 0) };
        }
        set_text(ui.hwnd_spin, "Running...");
    }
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
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn drain(ui: &mut UiState) {
    let mut msgs = Vec::new();
    while let Ok(m) = ui.rx.try_recv() {
        msgs.push(m);
    }
    for m in msgs {
        match m {
            Msg::Log(line) => add_log(ui.hwnd_log, &line),
            Msg::Done(code) => {
                BUSY.store(false, Ordering::SeqCst);
                ui.busy = false;
                ui.child_pid = None;
                CHILD_PID.lock().unwrap().take();
                for b in &ui.buttons {
                    unsafe { EnableWindow(*b, 1) };
                }
                set_text(ui.hwnd_spin, "");
                let word = if code == 0 { "OK" } else { "FAIL" };
                add_log(ui.hwnd_log, &format!("=== Done ({word}, exit {code}) ==="));
                refresh_status();
            }
            Msg::Status(st) => {
                let t = status_text(&st);
                set_text(ui.hwnd_status, &t);
                ui.last_status = Instant::now();
            }
        }
    }
}

fn make_control(
    class: &str,
    text: &str,
    style: u32,
    ex: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: HWND,
    id: usize,
) -> HWND {
    let c = wide(class);
    let t = wide(text);
    unsafe {
        CreateWindowExW(
            ex,
            c.as_ptr(),
            t.as_ptr(),
            style,
            x,
            y,
            w,
            h,
            parent,
            id as *mut c_void,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    }
}

extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: usize, lp: isize) -> isize {
    match msg {
        WM_CREATE => {
            let child_visible = WS_CHILD | WS_VISIBLE;
            let hwnd_status = make_control(
                "STATIC",
                "Loading status...",
                child_visible,
                0,
                10,
                8,
                780,
                118,
                hwnd,
                ID_STATUS,
            );
            let labels: [(&str, usize); 7] = [
                ("Fix Ports", ID_FIX_PORTS),
                ("Fix DNS", ID_FIX_DNS),
                ("Run Watcher", ID_WATCHER),
                ("Update DDNS", ID_DDNS),
                ("Revert DNS", ID_REVERT),
                ("Refresh", ID_REFRESH),
                ("Kill", ID_KILL),
            ];
            let mut buttons = Vec::new();
            for (i, (text, id)) in labels.iter().enumerate() {
                let b = make_control(
                    "BUTTON",
                    text,
                    child_visible,
                    0,
                    10 + (i as i32) * 112,
                    134,
                    104,
                    28,
                    hwnd,
                    *id,
                );
                buttons.push(b);
            }
            let hwnd_spin = make_control(
                "STATIC",
                "",
                child_visible,
                0,
                10,
                168,
                780,
                18,
                hwnd,
                ID_SPIN,
            );
            let hwnd_log = make_control(
                "LISTBOX",
                "",
                child_visible | WS_VSCROLL,
                WS_EX_CLIENTEDGE,
                10,
                190,
                780,
                360,
                hwnd,
                ID_LOG,
            );
            if let Some(ui) = UI.lock().unwrap().as_mut() {
                ui.hwnd_status = hwnd_status;
                ui.hwnd_spin = hwnd_spin;
                ui.hwnd_log = hwnd_log;
                ui.buttons = buttons;
            }
            unsafe {
                SetTimer(hwnd, TIMER_ID, 200, std::ptr::null_mut());
            }
            add_log(hwnd_log, "DMC Network Scripts — pick an action. Scripts run with -NoNotify (no duplicate Gotify pushes).");
            refresh_status();
            0
        }
        WM_COMMAND => {
            let id = wp & 0xFFFF;
            let dir = scripts_dir();
            match id {
                ID_FIX_PORTS => start_action(Action {
                    label: "Fix Ports",
                    script: dir.join("Repair-DmcPortProxy.ps1"),
                    args: &["-Mode", "PortProxy", "-NoNotify"],
                }),
                ID_FIX_DNS => start_action(Action {
                    label: "Fix DNS",
                    script: dir.join("Repair-DmcPortProxy.ps1"),
                    args: &["-Mode", "AdGuard", "-NoNotify"],
                }),
                ID_WATCHER => start_action(Action {
                    label: "Run Watcher",
                    script: dir.join("Update-OnNetworkChange.ps1"),
                    args: &["-Hidden", "-NoNotify"],
                }),
                ID_DDNS => start_action(Action {
                    label: "Update DDNS",
                    script: dir.join("Update-PorkbunDDNS.ps1"),
                    args: &["-NoNotify"],
                }),
                ID_REVERT => start_action(Action {
                    label: "Revert DNS",
                    script: desktop_revert(),
                    args: &["-Force"],
                }),
                ID_REFRESH => refresh_status(),
                ID_KILL => kill_child(),
                _ => {}
            }
            0
        }
        WM_TIMER => {
            if let Some(ui) = UI.lock().unwrap().as_mut() {
                drain(ui);
                ui.tick += 1;
                if ui.tick >= 75 && !ui.busy {
                    ui.tick = 0;
                    refresh_status();
                }
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                KillTimer(hwnd, TIMER_ID);
                PostQuitMessage(0);
            }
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
    let op = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    r > 32
}

fn main() {
    if !is_admin() && relaunch_elevated() {
        return;
    }
    let (tx, rx) = channel::<Msg>();
    *TX.lock().unwrap() = Some(tx);
    {
        let mut guard = UI.lock().unwrap();
        *guard = Some(UiState {
            hwnd_log: std::ptr::null_mut(),
            hwnd_status: std::ptr::null_mut(),
            hwnd_spin: std::ptr::null_mut(),
            buttons: Vec::new(),
            rx,
            busy: false,
            child_pid: None,
            last_status: Instant::now(),
            tick: 0,
        });
    }
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("DmcNetAppWin");
        let wcx = WNDCLASSEXW {
            size: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: wnd_proc as usize,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: instance,
            h_icon: std::ptr::null_mut(),
            h_cursor: LoadCursorW(instance, 32512 as *const u16),
            hbr_background: (COLOR_WINDOW + 1) as *mut c_void,
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: std::ptr::null_mut(),
        };
        if RegisterClassExW(&wcx) == 0 {
            std::process::exit(1);
        }
        let title = wide("DMC Network Scripts");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            100,
            100,
            800,
            580,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            std::process::exit(1);
        }
        ShowWindow(hwnd, 1);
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
