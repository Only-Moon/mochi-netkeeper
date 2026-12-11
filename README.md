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
- The remaining buttons still run the existing scripts, all with
  `-NoNotify` (no consoles: `CREATE_NO_WINDOW`; watcher always passes it
  to children; the watcher sends its own single Gotify summary, button
  runs stay silent in Gotify):
  - **Run Watcher** — `Update-OnNetworkChange.ps1 -Hidden -NoNotify`
  - **Update DDNS** — `Update-PorkbunDDNS.ps1 -NoNotify`
  - **Kill** — `taskkill /T /F` on the running child
- No secrets in the app: `%USERPROFILE%\.env` is read in-process for the
  AdGuard rewrite calls and never logged; the scripts load it themselves.
- Firefox keeps its own DNS cache — clearing it
  (`about:networking#dns`) is still manual, no script can reach it.
