# flowprobe-windows

Windows-native C++20 passive DNS network analyzer and explainable DNS exfiltration detector for Windows 10/11.

## Architecture

- **Thread 1 (Capture)**: Opens `\Device\NPF_Loopback` (by default) via Npcap `Packet.dll`, copies raw Ethernet frames into a static BSS-backed `8192`-slot `PacketPool` (`CaptureMeta` + 2048-byte buffer), and pushes `uint32_t` slot indexes into a lock-free SPSC `ready_queue`.
- **Thread 2 (Processing)**: Pops `uint32_t` slot indexes, parses `Ethernet II -> IPv4 -> UDP -> DNS`, tracks bounded 5-tuple flows in `std::unordered_map` with `steady_clock` expiry, evaluates deterministic rules **D0** (leftmost-label Shannon entropy) and **D1** (leftmost-label length > 50, <= 63), recycles slot indexes to `free_queue`, and publishes `DashboardSnapshot` to a second bounded SPSC queue.
- **Thread 3 (Dashboard, main thread)**: Refreshes at **10 Hz** (100 ms `CreateWaitableTimerExW`) using the Windows Console API / ANSI escape sequences, reading only `DashboardSnapshot`.

---

## 1. Installing Npcap

1. Download the Npcap installer from <https://npcap.com/#download>.
2. Run the installer as **Administrator**.
3. Ensure these options are checked:
   - **Install Npcap in WinPcap API-compatible Mode** (optional for `Packet.dll`, recommended for ecosystem compatibility)
   - **Support loopback traffic ("Npcap Loopback Adapter")** (required for `\Device\NPF_Loopback`)

## 2. Installing the Npcap SDK

1. Download the **Npcap SDK** `.zip` from <https://npcap.com/#download>.
2. Extract it to a local folder, e.g. `C:\Npcap\SDK`.
3. Verify it contains `Include\Packet32.h` and `Lib\x64\Packet.lib`.

## 3. Setting `NPCAP_SDK`

In PowerShell (current session):

```powershell
$env:NPCAP_SDK = "C:\Npcap\SDK"
```

Verify your Npcap runtime and SDK setup:

```powershell
.\scripts\setup_npcap.ps1
```

## 4. Building with Visual Studio Developer PowerShell & CMake

Open **Developer PowerShell for VS 2022** (or any PowerShell with CMake 3.24+ and MSVC 2022 / `clang-cl` on `PATH`):

```powershell
$env:NPCAP_SDK = "C:\Npcap\SDK"
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
```

For `clang-cl` + Ninja:

```powershell
cmake --preset clang-cl-x64-release
cmake --build --preset clang-cl-x64-release
```

Or using the helper script:

```powershell
.\scripts\build.ps1 -Configuration Release -Toolchain msvc
```

## 5. Listing Npcap Adapters

```powershell
.\build\Release\flowprobe-windows.exe --list-interfaces
```

## 6. Generating the Test PCAP

```powershell
.\build\tools\Release\flowprobe_pcap_gen.exe --output .\captures\flowprobe_test_suite.pcap
```

Or via script:

```powershell
.\scripts\generate_pcap.ps1
```

## 7. Starting `flowprobe-windows`

By default, `flowprobe-windows` captures on `\Device\NPF_Loopback` (never a physical NIC unless `--interface` is specified):

```powershell
.\build\Release\flowprobe-windows.exe --interface \Device\NPF_Loopback
```

## 8. Running the Windows Replay Tool

In a second PowerShell window, inject the generated PCAP into `\Device\NPF_Loopback` (default 100 pps):

```powershell
.\build\tools\Release\flowprobe_pcap_replay.exe --pcap .\captures\flowprobe_test_suite.pcap --interface \Device\NPF_Loopback --pps 100
```

Or via script:

```powershell
.\scripts\run_replay.ps1 -Pps 100 -Loop 1
```

## 9. Running Unit Tests

```powershell
ctest --test-dir build -C Release --output-on-failure
```

Or via script:

```powershell
.\scripts\test.ps1
```

## 10. Running Integration Tests

```powershell
.\scripts\run_integration_test.ps1
```

## 11. Stopping with `Ctrl+C`

Press `Ctrl+C` (or `q` / `Esc` in the dashboard) at any time. The console control handler sets an atomic shutdown flag, `Engine::stop()` joins all worker threads cleanly, and `WindowsConsole::shutdown()` restores the original console mode and cursor visibility.

---

## Troubleshooting

### Missing `Packet.dll`
- Ensure Npcap runtime is installed (`C:\Windows\System32\Npcap\Packet.dll`).
- CMake copies `Packet.dll` beside built executables if found during configure; if missing, add `C:\Windows\System32\Npcap` to `PATH` or re-run `.\scripts\setup_npcap.ps1`.

### Missing Npcap Permissions
- If `PacketOpenAdapter` fails with `Access Denied` (Win32 error `5`), re-run your PowerShell terminal **As Administrator** or reinstall Npcap without restricting capture to Administrators.

### Missing Npcap Loopback Adapter (`\Device\NPF_Loopback`)
- Run `.\build\Release\flowprobe-windows.exe --list-interfaces` and verify `\Device\NPF_Loopback` is listed.
- If it is absent, re-run the Npcap installer and enable **Support loopback traffic ("Npcap Loopback Adapter")**, then reboot if prompted.
