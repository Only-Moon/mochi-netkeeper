# DMC Network Scripts

Tiny Windows launcher (std-only Rust + OS WebView2, zero crates) for
the network maintenance scripts in `%USERPROFILE%\scripts`.
The front-end is one HTML/CSS/JS page (`ui.html`, compiled into the exe)
with a komo-style flat dark UI — status tiles, action buttons, streaming
activity pane — hosted in the system WebView2 runtime. No Electron, no
Chromium download.

## Build

Uses the existing gnu toolchain (its self-contained `rust-lld` links
without a system gcc/MinGW):

```powershell
$env:PATH = "$HOME\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin;$env:PATH"
cargo build --release
```

Output: `target\release\dmc-netapp.exe` (~0.5 MB). Copy it anywhere
alongside `WebView2Loader.dll` (x64, from the NuGet package
`Microsoft.Web.WebView2`, `build\native\x64\`) — the app loads it
dynamically; the Win11 WebView2 runtime itself is already installed.
The repo copies (`dmc-netapp.exe`, `WebView2Loader.dll`) are gitignored.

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
  reachability. `dmc-netapp.exe --fixports` runs it headless and exits
  with 0/1 (log in `%TEMP%\dmc-netapp-debug.log`).
- **Fix DNS is fully native** (no PowerShell): removes stale `.` NRPT
  rules, probes AdGuard on `<wsl>:53` for up to 45 s, sets the adapter DNS
  to the WSL IP via `netsh`, rewrites the `.` NRPT rule in the registry
  (Name/GenericDNSServers/Comment/ConfigOptions/Version), syncs the
  `home.example.com` and `*.example.com` AdGuard rewrites over plain HTTP
  to `<wsl>:5080`, then flushes the cache (`DnsFlushResolverCache` +
  `ipconfig /flushdns`). If AdGuard is down it falls back: drops the `.`
  NRPT rules and DHCP-resets a WSL-range adapter DNS. `dmc-netapp.exe
  --fixdns` runs it headless and exits 0/1.
- **Revert DNS is fully native** (no PowerShell): finds every adapter whose
  IPv4 DNS is an AdGuard IP (current WSL/LAN plus the historical pair),
  resets those adapters to DHCP, strips AdGuard IPs out of the `.` NRPT
  rule (falling back to `1.1.1.1` when nothing is left), and flushes the
  cache. If no adapter matches, it resets physical adapters only
  (`netsh interface show interface` type `Dedicated`). `dmc-netapp.exe
  --revertdns` runs it headless and exits 0/1.
- **Update DDNS is fully native** (no PowerShell): a WinHTTP client posts
  JSON to the Porkbun v3 API (3 attempts, only network/429/5xx retried),
  reads the `home.example.com` CNAME, points it at `<lan>.nip.io`, fixes
  any A record still holding the old IP, and flushes the cache.
  `dmc-netapp.exe --ddns` runs it headless and exits 0/1. Button runs stay
  silent in Gotify.
- **Run Watcher is fully native** (no PowerShell): detects LAN + WSL IPs,
  compares them with `scripts\state.txt`, and only on a
  change runs portproxy repair, conditional AdGuard rewrite sync (only
  when DNS points at the WSL IP), then DDNS, flushes, and saves the state
  pair. The state file is written only after every step succeeds, so a
  failed run retries on the next network event. `dmc-netapp.exe --watcher`
  runs it headless and exits 0/1. The scheduled task still calls
  `Update-OnNetworkChange.ps1`; the app's button uses the native path.
- **Kill** — `taskkill /T /F` on a running child (kept for compatibility;
  native actions run in-process, so there is usually nothing to kill).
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
