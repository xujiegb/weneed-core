# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

param(
    [Parameter(Mandatory)][string]$CoreRoot,
    [Parameter(Mandatory)][string]$CargoHome,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ToolchainVersion = '1.100.1'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = (Resolve-Path -LiteralPath "$PSScriptRoot/../../..").Path
$core = (Resolve-Path -LiteralPath $CoreRoot).Path
$cache = (Resolve-Path -LiteralPath $CargoHome).Path
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw "Build output already exists: $output" }

function Get-SourceIdentity {
    $identity = @(& git -C $repo rev-parse HEAD 'HEAD^{tree}')
    if ($LASTEXITCODE -ne 0 -or $identity.Count -ne 2) { throw 'Git source identity unavailable' }
    $dirty = @(& git -C $repo status --porcelain --untracked-files=all)
    if ($LASTEXITCODE -ne 0 -or $dirty.Count -ne 0) { throw 'Build requires a clean candidate checkout' }
    return $identity
}

$identity = Get-SourceIdentity
$dist = "$output/dist"
$temp = "$output/tmp"
New-Item -ItemType Directory -Path $dist, $temp | Out-Null
$env:TEMP = $temp
$env:TMP = $temp

$vswhere = "${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or -not $vs) { throw 'MSVC x64 build tools not found' }
$devcmd = Join-Path $vs 'Common7/Tools/VsDevCmd.bat'
$command = 'call "{0}" -arch=x64 -host_arch=x64 >nul && set' -f $devcmd
$variables = & "$env:SystemRoot/System32/cmd.exe" /d /c $command
if ($LASTEXITCODE -ne 0) { throw 'VsDevCmd failed' }
foreach ($assignment in $variables) {
    if ($assignment -match '^(PATH|INCLUDE|LIB|LIBPATH|WindowsSdkDir|WindowsSDKVersion|UniversalCRTSdkDir|UCRTVersion|VCINSTALLDIR|VCToolsInstallDir|VCToolsVersion|VSINSTALLDIR|VisualStudioVersion|VSCMD_[A-Z_]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
    }
}
$toolchain = Join-Path $core "toolchains/rust/$ToolchainVersion-x86_64-pc-windows-msvc/bin"
if (-not (Test-Path -LiteralPath $toolchain)) { throw "Toolchain directory not found: $toolchain" }
$env:PATH = "$toolchain;$env:PATH"
$env:RUSTC = "$toolchain/rustc.exe"
$env:RUSTDOC = "$toolchain/rustdoc.exe"
$env:CARGO_HOME = $cache
$env:CARGO_TARGET_DIR = "$output/target"
$env:CARGO_INCREMENTAL = '0'
$env:VSLANG = '1033'

$rustArgs = @('build', '--release', '--locked', '--offline', '-p', 'weneed-core-ffi')
$include = (Resolve-Path -LiteralPath "$PSScriptRoot/../include").Path
$cArgs = @('/nologo', '/std:c17', '/W4', '/WX', '/O2', '/MT', '/utf-8', "/I$include",
    "/Fo$output/win_host.obj", "/Fe$dist/weneed_core_host.exe", "$PSScriptRoot/win_host.c", 'ws2_32.lib')
$rustVersion = @(& $env:RUSTC -Vv)
if ($LASTEXITCODE -ne 0) { throw 'Rust compiler identity unavailable' }
$cargoVersion = & "$toolchain/cargo.exe" -V
if ($LASTEXITCODE -ne 0) { throw 'Cargo identity unavailable' }
$commandReceipt = [ordered]@{
    schema = 'weneed-stage22-build-v2'
    source_commit = $identity[0]; source_tree = $identity[1]; checkout = $repo
    rustc = $rustVersion; cargo = $cargoVersion
    msvc = (Get-Item -LiteralPath (Get-Command cl.exe).Source).VersionInfo.FileVersion
    windows_sdk = $env:WindowsSDKVersion; architecture = 'x86_64-pc-windows-msvc'
    aws_lc_sys_target_cflags = $env:AWS_LC_SYS_TARGET_CFLAGS
    cargo_home = $cache; target_dir = $env:CARGO_TARGET_DIR
    rust_args = $rustArgs; c_args = $cArgs
    started_utc = [DateTime]::UtcNow.ToString('o')
}
$commandReceipt | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$output/COMMAND.json" -Encoding utf8

Push-Location -LiteralPath $repo
try {
    & "$toolchain/cargo.exe" @rustArgs 1> "$output/rust.stdout.log" 2> "$output/rust.stderr.log"
    $rustExit = $LASTEXITCODE
} finally { Pop-Location }
Set-Content -LiteralPath "$output/rust.exit.txt" -Value $rustExit
if ($rustExit -ne 0) {
    Get-Content -LiteralPath "$output/rust.stderr.log" -Tail 25
    throw "Cargo exited $rustExit"
}

Push-Location -LiteralPath $output
try {
    & cl.exe @cArgs 1> "$output/c.stdout.log" 2> "$output/c.stderr.log"
    $cExit = $LASTEXITCODE
} finally { Pop-Location }
Set-Content -LiteralPath "$output/c.exit.txt" -Value $cExit
if ($cExit -ne 0) {
    Get-Content -LiteralPath "$output/c.stdout.log", "$output/c.stderr.log" -Tail 25
    throw "MSVC exited $cExit"
}

Copy-Item -LiteralPath "$output/target/release/weneed_core_ffi.dll" -Destination "$dist/weneed_core_ffi.dll"
Copy-Item -LiteralPath "$include/weneed_core.h" -Destination "$dist/weneed_core.h"
& dumpbin.exe /headers /exports /dependents "$dist/weneed_core_ffi.dll" 1> "$output/dll.pe.txt" 2> "$output/dll.pe.stderr.log"
if ($LASTEXITCODE -ne 0) { throw 'DLL export inspection failed' }
& dumpbin.exe /headers /dependents "$dist/weneed_core_host.exe" 1> "$output/host.pe.txt" 2> "$output/host.pe.stderr.log"
if ($LASTEXITCODE -ne 0) { throw 'Host PE inspection failed' }
$endIdentity = Get-SourceIdentity
if ($endIdentity[0] -ne $identity[0] -or $endIdentity[1] -ne $identity[1]) { throw 'Source changed during the build' }

$products = [ordered]@{}
foreach ($name in 'weneed_core_ffi.dll', 'weneed_core_host.exe', 'weneed_core.h') {
    $products[$name] = [ordered]@{
        sha256 = (Get-FileHash -LiteralPath "$dist/$name" -Algorithm SHA256).Hash.ToLowerInvariant()
        bytes = (Get-Item -LiteralPath "$dist/$name").Length
    }
}
$commandReceipt['products'] = $products
$commandReceipt['finished_utc'] = [DateTime]::UtcNow.ToString('o')
$commandReceipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$output/BUILD.json" -Encoding utf8
Write-Output "$($identity[0]) $dist"
