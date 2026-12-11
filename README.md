# DMC Network Scripts

Tiny single-binary Windows launcher (std-only Rust, hand-written Win32
controls, zero crates) for the network maintenance scripts in
`%USERPROFILE%\scripts`.

## Build

Uses the existing gnu toolchain (its self-contained `rust-lld` links
without a system gcc/MinGW):

```powershell
$env:PATH = "$HOME\.rustup\toolchains\stable-x86_64-pc-windows-gnu\bin;$env:PATH"
cargo build --release
```

Output: `target\release\dmc-netapp.exe` (~1-2 MB). Copy it anywhere;
the repo copy at the project root (`dmc-netapp.exe`) is gitignored.

## Behaviour

- Relaunches itself elevated (UAC once) so child scripts run directly
  and their output streams into the log pane — no hidden windows.
- Status header (refreshed on open, Refresh button, every 15 s idle):
  LAN IP/adapter, WSL IP, adapter DNS, NRPT `.` servers, portproxy
  presence for the current LAN IP, `home.example.com` as resolved via
  1.1.1.1. Green `[OK]` / `[--]` per row.
- Buttons run the existing scripts unchanged, all with `-NoNotify`
  (watcher always passes it to children; the watcher sends its own
  single Gotify summary, button runs stay silent in Gotify):
  - **Fix Ports** — `Repair-DmcPortProxy.ps1 -Mode PortProxy -NoNotify`
  - **Fix DNS** — `Repair-DmcPortProxy.ps1 -Mode AdGuard -NoNotify`
  - **Run Watcher** — `Update-OnNetworkChange.ps1 -Hidden -NoNotify`
  - **Update DDNS** — `Update-PorkbunDDNS.ps1 -NoNotify`
  - **Revert DNS** — `Desktop\revert-adguard-dns.ps1 -Force`
  - **Kill** — `taskkill /T /F` on the running child
- No secrets in the app: scripts load `%USERPROFILE%\.env` themselves.
- Firefox keeps its own DNS cache — clearing it
  (`about:networking#dns`) is still manual, no script can reach it.
