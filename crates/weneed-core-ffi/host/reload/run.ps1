# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw "Run output already exists: $output" }

$receipt = Get-Content -LiteralPath "$build/BUILD.json" -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
if ($receipt.schema -ne 'weneed-ffi-reload-build-v1') { throw 'Unexpected reload build schema' }
$exe = (Resolve-Path -LiteralPath "$build/dist/weneed_reload_host.exe").Path
$dll = (Resolve-Path -LiteralPath "$build/dist/weneed_core_ffi.dll").Path
function Get-RunHashes {
    return [ordered]@{
        exe = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
        dll = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$before = Get-RunHashes
if ($before.exe -ne $receipt.products['weneed_reload_host.exe'].sha256 -or
    $before.dll -ne $receipt.products['weneed_core_ffi.dll'].sha256) { throw 'Build product digest mismatch' }

New-Item -ItemType Directory -Path $output | Out-Null
$run = [ordered]@{
    schema = 'weneed-ffi-reload-run-v1'
    source_commit = $receipt.source_commit
    build_receipt_sha256 = (Get-FileHash -LiteralPath "$build/BUILD.json").Hash.ToLowerInvariant()
    os = [Environment]::OSVersion.VersionString
    address = '127.0.0.1'; dll = $dll; exe = $exe; before = $before
    started_utc = [DateTime]::UtcNow.ToString('o')
    host_pid = $null; peer_pid = $null; host_exit = $null; peer_exit = $null
    killed = @(); failure = $null
}
$peer = $null
$hostProc = $null
try {
    $peer = Start-Process -FilePath $exe -ArgumentList '--peer' -WorkingDirectory $output -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$output/peer.jsonl" -RedirectStandardError "$output/peer.stderr.log"
    $run.peer_pid = $peer.Id
    $ready = $null
    $deadline = [DateTime]::UtcNow.AddSeconds(8)
    while (-not $peer.HasExited -and [DateTime]::UtcNow -lt $deadline) {
        $line = Get-Content -LiteralPath "$output/peer.jsonl" -Encoding UTF8 -TotalCount 1
        if ($line -and $line.EndsWith('}')) {
            $ready = $line | ConvertFrom-Json -AsHashtable
            break
        }
        Start-Sleep -Milliseconds 20
    }
    if ($ready.event -ne 'peer_ready' -or $ready.ip -ne $run.address -or $ready.pid -ne $peer.Id -or
        $ready.tcp_port -lt 1 -or $ready.udp_port -lt 1) { throw 'Reload peer did not publish listeners' }
    $run.tcp_port = $ready.tcp_port
    $run.udp_port = $ready.udp_port
    $hostProc = Start-Process -FilePath $exe -ArgumentList @('--host', ('"{0}"' -f $dll), "$($ready.tcp_port)", "$($ready.udp_port)") `
        -WorkingDirectory $output -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$output/host.jsonl" -RedirectStandardError "$output/host.stderr.log"
    $run.host_pid = $hostProc.Id
    if (-not $hostProc.WaitForExit(30000)) { throw 'Reload C host watchdog expired' }
    Set-Content -LiteralPath "$output/peer.stop" -Value $hostProc.ExitCode -Encoding utf8NoBOM
    if (-not $peer.WaitForExit(8000)) { throw 'Reload peer watchdog expired' }
    if ($hostProc.ExitCode -ne 0) { throw "Reload C host exited $($hostProc.ExitCode)" }
    if ($peer.ExitCode -ne 0) { throw "Reload peer exited $($peer.ExitCode)" }
} catch {
    $run.failure = $_.Exception.Message
    throw
} finally {
    foreach ($child in @($hostProc, $peer)) {
        if ($null -ne $child -and -not $child.HasExited) {
            Stop-Process -InputObject $child -ErrorAction SilentlyContinue
            $run.killed += $child.Id
            [void]$child.WaitForExit(2000)
        }
    }
    if ($null -ne $hostProc -and $hostProc.HasExited) { $run.host_exit = $hostProc.ExitCode }
    if ($null -ne $peer -and $peer.HasExited) { $run.peer_exit = $peer.ExitCode }
    $run['after'] = Get-RunHashes
    $raw = [ordered]@{}
    foreach ($file in 'host.jsonl', 'host.stderr.log', 'peer.jsonl', 'peer.stderr.log', 'peer.stop') {
        if (Test-Path -LiteralPath "$output/$file" -PathType Leaf) {
            $raw[$file] = (Get-FileHash -LiteralPath "$output/$file" -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    $run['raw_sha256'] = $raw
    $run['finished_utc'] = [DateTime]::UtcNow.ToString('o')
    $run | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$output/RUN.json" -Encoding utf8
}
if ($run.before.exe -ne $run.after.exe -or $run.before.dll -ne $run.after.dll) {
    throw 'Product digest changed during reload run'
}
Write-Output "Reload Host PID $($run.host_pid), peer PID $($run.peer_pid), evidence $output"
