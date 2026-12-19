param(
    [string]$Pcap = "captures/flowprobe_test_suite.pcap",
    [string]$Interface = "\Device\NPF_Loopback",
    [int]$Pps = 100,
    [int]$Loop = 1,
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [string]$BuildDir = "build/msvc-x64"
)

$ErrorActionPreference = "Stop"

$replayExe = Join-Path $BuildDir "tools\$Configuration\flowprobe_pcap_replay.exe"
if (-not (Test-Path $replayExe)) {
    $replayExe = Join-Path $BuildDir "tools\flowprobe_pcap_replay.exe"
}
if (-not (Test-Path $replayExe)) {
    Write-Error "flowprobe_pcap_replay.exe not found. Run .\scripts\build.ps1 first."
}

& $replayExe --pcap $Pcap --interface $Interface --pps $Pps --loop $Loop
