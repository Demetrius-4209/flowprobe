param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [string]$BuildDir = "build/msvc-x64"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BuildDir)) {
    Write-Error "Build directory '$BuildDir' does not exist. Run .\scripts\build.ps1 first."
}

ctest --test-dir $BuildDir -C $Configuration --output-on-failure
