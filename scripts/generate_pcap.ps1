param(
    [string]$Output = "captures/flowprobe_test_suite.pcap",
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [string]$BuildDir = "build/msvc-x64"
)

$ErrorActionPreference = "Stop"

$genExe = Join-Path $BuildDir "tools\$Configuration\flowprobe_pcap_gen.exe"
if (-not (Test-Path $genExe)) {
    $genExe = Join-Path $BuildDir "tools\flowprobe_pcap_gen.exe"
}
if (-not (Test-Path $genExe)) {
    Write-Error "flowprobe_pcap_gen.exe not found. Run .\scripts\build.ps1 first."
}

$outDir = Split-Path -Parent $Output
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

& $genExe --output $Output
