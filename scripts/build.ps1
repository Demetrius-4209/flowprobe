param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [ValidateSet("msvc", "clang-cl")]
    [string]$Toolchain = "msvc",
    [string]$BuildDir = ""
)

$ErrorActionPreference = "Stop"

if (-not $env:NPCAP_SDK -and -not (Test-Path "C:\npcap-sdk")) {
    Write-Error "NPCAP_SDK environment variable is not set. Set `$env:NPCAP_SDK = 'C:\path\to\npcap-sdk' before building."
}

if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    $BuildDir = if ($Toolchain -eq "clang-cl") { "build/clang-cl-$($Configuration.ToLower())" } else { "build/msvc-x64" }
}

if ($Toolchain -eq "clang-cl") {
    cmake -S . -B $BuildDir -G "Ninja" -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl -DCMAKE_BUILD_TYPE=$Configuration
    cmake --build $BuildDir
} else {
    cmake -S . -B $BuildDir -G "Visual Studio 17 2022" -A x64
    cmake --build $BuildDir --config $Configuration
}
