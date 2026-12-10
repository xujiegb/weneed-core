# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

param(
    [Parameter(Mandatory)][string]$CoreRoot,
    [Parameter(Mandatory)][string]$CargoHome,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('Build', 'Validate')][string]$Mode = 'Build',
    [string]$TargetDirectory,
    [string]$ToolchainVersion = '1.100.1'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$source = (Resolve-Path -LiteralPath "$PSScriptRoot/../../../..").Path
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw "Output already exists: $output" }

function Get-Identity {
    $identity = @(& git -C $source rev-parse HEAD 'HEAD^{tree}')
    if ($LASTEXITCODE -ne 0 -or $identity.Count -ne 2) { throw 'Git identity unavailable' }
    $dirty = @(& git -C $source status --porcelain --untracked-files=all)
    if ($LASTEXITCODE -ne 0 -or $dirty.Count -ne 0) { throw 'Use a clean checked-out commit' }
    return $identity
}

$identity = Get-Identity
$bin = (Resolve-Path -LiteralPath "$CoreRoot/toolchains/rust/$ToolchainVersion-x86_64-pc-windows-msvc/bin").Path
$env:CARGO_HOME = (Resolve-Path -LiteralPath $CargoHome).Path
$env:CARGO_TARGET_DIR = if ($TargetDirectory) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TargetDirectory)
} else { "$output/target" }
New-Item -ItemType Directory -Path "$output/tmp" | Out-Null
$env:TEMP = "$output/tmp"
$env:TMP = $env:TEMP
$vswhere = "${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or -not $vs) { throw 'MSVC x64 tools unavailable' }
$devcmd = Join-Path $vs 'Common7/Tools/VsDevCmd.bat'
$setup = & "$env:SystemRoot/System32/cmd.exe" /d /c ('call "{0}" -arch=x64 -host_arch=x64 >nul && set' -f $devcmd)
if ($LASTEXITCODE -ne 0) { throw 'VsDevCmd failed' }
foreach ($assignment in $setup) {
    if ($assignment -match '^(PATH|INCLUDE|LIB|LIBPATH|WindowsSdkDir|WindowsSDKVersion|UniversalCRTSdkDir|UCRTVersion|VCINSTALLDIR|VCToolsInstallDir|VCToolsVersion|VSINSTALLDIR|VisualStudioVersion|VSCMD_[A-Z_]+)=(.*)$') {
        [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
    }
}
$env:PATH = "$bin;$env:PATH"
$env:RUSTC = "$bin/rustc.exe"
$env:RUSTDOC = "$bin/rustdoc.exe"
$env:CARGO_INCREMENTAL = '0'
$env:VSLANG = '1033'
Remove-Item -LiteralPath Env:AWS_LC_SYS_TARGET_CFLAGS -ErrorAction SilentlyContinue

$rustc = @(& $env:RUSTC -Vv)
if ($LASTEXITCODE -ne 0) { throw 'Rust compiler identity unavailable' }
$cargo = & "$bin/cargo.exe" -V
if ($LASTEXITCODE -ne 0) { throw 'Cargo identity unavailable' }
$compiler = (Get-Command cl.exe).Source
$receipt = [ordered]@{
    schema = 'weneed-stage23-build-v1'; mode = $Mode; source_commit = $identity[0]; source_tree = $identity[1]
    checkout = $source; architecture = 'x86_64-pc-windows-msvc'; rustc = $rustc; cargo = $cargo
    compiler = $compiler; msvc = (Get-Item -LiteralPath $compiler).VersionInfo.FileVersion
    windows_sdk = $env:WindowsSDKVersion; cargo_home = $env:CARGO_HOME; target_dir = $env:CARGO_TARGET_DIR
    started_utc = [DateTime]::UtcNow.ToString('o'); commands = [ordered]@{}
}

function Invoke-Recorded([string]$Name, [string]$Program, [string[]]$Argv, [string]$WorkingDirectory) {
    $command = [ordered]@{ program = $Program; argv = $Argv; cwd = $WorkingDirectory }
    $receipt.commands[$Name] = $command
    $receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$output/COMMAND.json" -Encoding utf8NoBOM
    Push-Location -LiteralPath $WorkingDirectory
    try {
        & $Program @Argv 1> "$output/$Name.stdout.log" 2> "$output/$Name.stderr.log"
        $code = $LASTEXITCODE
    } finally { Pop-Location }
    $command['exit'] = $code
    Set-Content -LiteralPath "$output/$Name.exit.txt" -Value $code
    if ($code -ne 0) {
        Get-Content -LiteralPath "$output/$Name.stderr.log","$output/$Name.stdout.log" -Tail 25
        throw "$Name exited $code"
    }
}

$cargoExe = "$bin/cargo.exe"
if ($Mode -eq 'Build') {
    $dist = "$output/dist"
    New-Item -ItemType Directory -Path $dist | Out-Null
    $header = (Resolve-Path -LiteralPath "$PSScriptRoot/../../include/weneed_core.h").Path
    $include = Split-Path -Parent $header
    $cSource = "$PSScriptRoot/win_packet_host.c"
    $exe = "$dist/weneed_packet_host.exe"
    $dll = "$dist/weneed_core_ffi.dll"
    Invoke-Recorded rust $cargoExe @('build','--release','--locked','--offline','-p','weneed-core-ffi','-j','8') $source
    Invoke-Recorded c $compiler @('/nologo','/std:c17','/W4','/WX','/O2','/MT','/utf-8',"/I$include",
        "/Fo$output/win_packet_host.obj","/Fe$exe",$cSource,'ws2_32.lib') $output
    Copy-Item -LiteralPath "$env:CARGO_TARGET_DIR/release/weneed_core_ffi.dll" -Destination $dll
    Copy-Item -LiteralPath $header,$cSource -Destination $dist
    $dumpbin = (Get-Command dumpbin.exe).Source
    Invoke-Recorded dll-pe $dumpbin @('/headers','/exports','/dependents',$dll) $output
    Invoke-Recorded host-pe $dumpbin @('/headers','/dependents',$exe) $output
    $receipt['products'] = [ordered]@{}
    foreach ($name in 'weneed_core_ffi.dll','weneed_packet_host.exe','weneed_core.h','win_packet_host.c') {
        $file = "$dist/$name"
        $receipt.products[$name] = [ordered]@{
            bytes = (Get-Item -LiteralPath $file).Length
            sha256 = (Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant()
        }
    }
} else {
    Invoke-Recorded fmt $cargoExe @('fmt','-p','weneed-core-ffi','--','--check') $source
    Invoke-Recorded ffi-clippy $cargoExe @('clippy','--release','--locked','--offline','-j','8','-p','weneed-core-ffi',
        '--lib','--no-deps','--','-D','warnings') $source
    Invoke-Recorded packet-stack $cargoExe @('test','--release','--locked','--offline','-j','8','-p','weneed-tun-tcp','--lib') $source
    Invoke-Recorded runtime-tun $cargoExe @('test','--release','--locked','--offline','-j','8','-p','weneed-runtime',
        '--features','tun-tcp','--lib','tun_','--','--test-threads=1') $source
}
if (Compare-Object $identity (Get-Identity) -SyncWindow 0) { throw 'Source changed during build/validation' }
$receipt['finished_utc'] = [DateTime]::UtcNow.ToString('o')
$receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$output/$(if ($Mode -eq 'Build') {'BUILD'} else {'RESULT'}).json" -Encoding utf8NoBOM
Write-Output "$Mode completed for $($identity[0]) in $output"
