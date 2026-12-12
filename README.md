# Mochi

Tiny Windows launcher (std-only Rust, native Win32 owner-drawn GUI,
zero crates) for the network maintenance in `%USERPROFILE%\scripts`.
One flat dark komo-style window — status tiles, action buttons, streaming
activity pane — painted directly with GDI. No WebView2, no Electron,
no Chromium. Per-monitor DPI aware (crisp at any scaling).

> **v2-native branch.** The previous WebView2 build is preserved intact
> on `master`, tagged `v1-webview2`. v2 reuses the same native backend
> (portproxy / DNS / NRPT / DDNS / watcher) behind a native window.

## Build

Uses the existing gnu toolchain (its self-contained `rust-lld` links
without a system gcc/MinGW):

```powershell
$env:PATH = "$HOME\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin;$env:PATH"
cargo build --release
python embed_icon.py target\release\mochi.exe assets\mochi.ico target\release\mochi_icon.exe
Copy-Item target\release\mochi_icon.exe .\mochi.exe -Force
```

Output: `mochi.exe` at the repo root (~1.0 MB with the pixel-cat icon
embedded). It is a single self-contained file — no `WebView2Loader.dll`
or runtime needed. `mochi.exe` is gitignored (build artifact).

## Behaviour

- Relaunches itself elevated (UAC once). If the window is not elevated,
  actions are refused with a log message instead of spawning a visible
  PowerShell elevation prompt.
- Status tiles (refreshed on open, Refresh button, every 15 s idle):
  LAN IP, WSL guest IP (`hostname -I`), adapter DNS (`ipconfig /all`),
  NRPT `.` servers (registry), portproxy presence for the current LAN IP,
  and `home.example.com` as resolved by the system resolver. Each tile has
  a state dot, plus an overall health pill.
- **Fix Ports is fully native** (no PowerShell): parses
  `netsh interface portproxy show`, prunes legacy ports (3000, 6881, 8443,
  9443, 7547, 7557, 7567) and stale listen addresses, recreates the six
  managed forwards against the WSL IP, then verifies config + TCP
  reachability. `mochi.exe --fixports` runs it headless and exits
  with 0/1 (log in `%TEMP%\mochi-debug.log`).
- **Fix DNS is fully native** (no PowerShell): removes stale `.` NRPT
  rules, probes AdGuard on `<wsl>:53` for up to 45 s, sets the adapter DNS
  to the WSL IP via `netsh`, rewrites the `.` NRPT rule in the registry
  (Name/GenericDNSServers/Comment/ConfigOptions/Version), syncs the
  `home.example.com` and `*.example.com` AdGuard rewrites over plain HTTP
  to `<wsl>:5080`, then flushes the cache (`DnsFlushResolverCache` +
  `ipconfig /flushdns`). If AdGuard is down it falls back: drops the `.`
  NRPT rules and DHCP-resets a WSL-range adapter DNS. `mochi.exe --fixdns`
  runs it headless and exits 0/1.
- **Revert DNS is fully native** (no PowerShell): finds every adapter whose
  IPv4 DNS is an AdGuard IP (current WSL/LAN plus the historical pair),
  resets those adapters to DHCP, strips AdGuard IPs out of the `.` NRPT
  rule (falling back to `1.1.1.1` when nothing is left), and flushes the
  cache. If no adapter matches, it resets physical adapters only
  (`netsh interface show interface` type `Dedicated`). `mochi.exe
  --revertdns` runs it headless and exits 0/1.
- **Update DDNS is fully native** (no PowerShell): a WinHTTP client posts
  JSON to the Porkbun v3 API (3 attempts, only network/429/5xx retried),
  reads the `home.example.com` CNAME, points it at `<lan>.nip.io`, fixes
  any A record still holding the old IP, and flushes the cache.
  `mochi.exe --ddns` runs it headless and exits 0/1. Button runs stay
  silent in Gotify.
- **Run Watcher is fully native** (no PowerShell): detects LAN + WSL IPs,
  compares them with `scripts\state.txt`, and only on a
  change runs portproxy repair, conditional AdGuard rewrite sync (only
  when DNS points at the WSL IP), then DDNS, flushes, and saves the state
  pair. The state file is written only after every step succeeds, so a
  failed run retries on the next network event. `mochi.exe --watcher`
  runs it headless and exits 0/1. The scheduled task still calls
  `Update-OnNetworkChange.ps1`; the app's button uses the native path.
- **Every click gives feedback.** All five actions go through one runner:
  it prints `=== <action> ===` immediately, streams progress lines, and
  always ends with `=== Done (OK|FAIL, exit N) ===`. A second click while
  busy logs a warning instead of being ignored silently, a crashed worker
  is caught (`catch_unwind`) and reported, and a watchdog unlocks the
  controls after 240 s without a result. External tools (`wsl.exe`,
  `netsh`, `ipconfig`, `nslookup`) run with a 20 s timeout, so a wedged
  helper can no longer freeze an action with an empty activity pane.
- No secrets in the app: `%USERPROFILE%\.env` is read in-process for the
  AdGuard, Porkbun and Gotify calls and never logged; values are only sent
  to their own endpoints.
- Firefox keeps its own DNS cache — clearing it
  (`about:networking#dns`) is still manual, no script can reach it.
