param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [string]$BuildDir = "build/msvc-x64",
    [int]$Pps = 100
)

$ErrorActionPreference = "Stop"

& "$PSScriptRoot\generate_pcap.ps1" -Configuration $Configuration -BuildDir $BuildDir

$probeExe = Join-Path $BuildDir "$Configuration\flowprobe-windows.exe"
if (-not (Test-Path $probeExe)) {
    $probeExe = Join-Path $BuildDir "flowprobe-windows.exe"
}
if (-not (Test-Path $probeExe)) {
    Write-Error "flowprobe-windows.exe not found. Run .\scripts\build.ps1 first."
}

Write-Host "Starting flowprobe-windows on \Device\NPF_Loopback..."
$proc = Start-Process -FilePath $probeExe -ArgumentList @("--interface", "\Device\NPF_Loopback") -PassThru -NoNewWindow

try {
    Start-Sleep -Milliseconds 500
    & "$PSScriptRoot\run_replay.ps1" -Pps $Pps -Loop 1 -Configuration $Configuration -BuildDir $BuildDir
    Start-Sleep -Milliseconds 300
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force
    }
}

Write-Host "Integration test run completed."
