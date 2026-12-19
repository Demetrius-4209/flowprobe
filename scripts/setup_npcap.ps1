param(
    [string]$SdkPath = $env:NPCAP_SDK
)

$ErrorActionPreference = "Stop"

Write-Host "Checking Npcap runtime and SDK configuration..."

$runtimeDll = "C:\Windows\System32\Npcap\Packet.dll"
if (Test-Path $runtimeDll) {
    Write-Host "[OK] Npcap runtime found: $runtimeDll"
} else {
    Write-Warning "Npcap runtime not found at $runtimeDll. Install Npcap with WinPcap API-compatible Mode and Npcap Loopback Adapter enabled."
}

if ([string]::IsNullOrWhiteSpace($SdkPath)) {
    if (Test-Path "C:\npcap-sdk") {
        $SdkPath = "C:\npcap-sdk"
    }
}

if ([string]::IsNullOrWhiteSpace($SdkPath) -or -not (Test-Path $SdkPath)) {
    Write-Error "Npcap SDK not found. Download Npcap SDK and set `$env:NPCAP_SDK = 'C:\npcap-sdk'."
}

$header = Join-Path $SdkPath "Include\Packet32.h"
$lib = Join-Path $SdkPath "Lib\x64\Packet.lib"

if (-not (Test-Path $header)) {
    Write-Error "Missing Packet32.h at $header"
}
if (-not (Test-Path $lib)) {
    Write-Error "Missing Packet.lib at $lib"
}

Write-Host "[OK] NPCAP_SDK verified: $SdkPath"
Write-Host "     Header: $header"
Write-Host "     Library: $lib"
