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
$receipt = Get-Content -LiteralPath "$build/BUILD.json" -Raw | ConvertFrom-Json -AsHashtable
if ($receipt.schema -ne 'weneed-stage23-build-v1') { throw 'Unexpected packet build receipt' }
$exe = (Resolve-Path -LiteralPath "$build/dist/weneed_packet_host.exe").Path
$dll = (Resolve-Path -LiteralPath "$build/dist/weneed_core_ffi.dll").Path

function Get-RunHashes {
    $hashes = [ordered]@{}
    foreach ($name in $receipt.products.Keys) {
        $hashes[$name] = (Get-FileHash -LiteralPath "$build/dist/$name").Hash.ToLowerInvariant()
    }
    return $hashes
}

$before = Get-RunHashes
foreach ($name in $before.Keys) {
    if ($before[$name] -cne $receipt.products[$name].sha256) { throw "Build digest mismatch for $name" }
}
New-Item -ItemType Directory -Path $output | Out-Null
$run = [ordered]@{
    schema = 'weneed-stage23-run-v1'; source_commit = $receipt.source_commit
    build_receipt_sha256 = (Get-FileHash -LiteralPath "$build/BUILD.json").Hash.ToLowerInvariant()
    os = [Environment]::OSVersion.VersionString; address = '127.0.0.1'; exe = $exe; dll = $dll
    before = $before; started_utc = [DateTime]::UtcNow.ToString('o')
    host_pid = $null; peer_pid = $null; host_exit = $null; peer_exit = $null; killed = @(); failure = $null
    peer_stop_after_host_exit = $false
}
$peer = $null
$client = $null
try {
    $peer = Start-Process -FilePath $exe -ArgumentList '--peer' -WorkingDirectory $output -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$output/peer.jsonl" -RedirectStandardError "$output/peer.stderr.log"
    $run.peer_pid = $peer.Id
    $ready = $null
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while (-not $peer.HasExited -and [DateTime]::UtcNow -lt $deadline) {
        $line = Get-Content -LiteralPath "$output/peer.jsonl" -Encoding UTF8 -TotalCount 1
        if ($line -and $line.EndsWith('}')) {
            $ready = $line | ConvertFrom-Json -AsHashtable
            break
        }
        Start-Sleep -Milliseconds 15
    }
    if ($ready.event -ne 'peer_ready' -or $ready.ip -ne $run.address -or $ready.pid -ne $run.peer_pid -or
        $ready.port -lt 1 -or $ready.port -gt 65535) { throw 'Peer did not publish a loopback socket' }
    $run['peer_port'] = $ready.port
    $client = Start-Process -FilePath $exe -ArgumentList @('--host', ('"{0}"' -f $dll), "$($ready.port)") `
        -WorkingDirectory $output -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$output/host.jsonl" -RedirectStandardError "$output/host.stderr.log"
    $run.host_pid = $client.Id
    if (-not $client.WaitForExit(25000)) { throw 'C host watchdog expired' }
    Set-Content -LiteralPath "$output/peer.stop" -Value $client.ExitCode -Encoding utf8NoBOM
    $run.peer_stop_after_host_exit = $true
    if (-not $peer.WaitForExit(3000)) { throw 'UDP peer watchdog expired' }
    if ($client.ExitCode -ne 0) { throw "C host exited $($client.ExitCode)" }
    if ($peer.ExitCode -ne 0) { throw "UDP peer exited $($peer.ExitCode)" }
} catch {
    $run.failure = $_.Exception.Message
    throw
} finally {
    foreach ($child in @($client, $peer)) {
        if ($null -ne $child -and -not $child.HasExited) {
            Stop-Process -InputObject $child -ErrorAction SilentlyContinue
            $run.killed += $child.Id
            [void]$child.WaitForExit(2000)
        }
    }
    if ($null -ne $client -and $client.HasExited) { $run.host_exit = $client.ExitCode }
    if ($null -ne $peer -and $peer.HasExited) { $run.peer_exit = $peer.ExitCode }
    $run['after'] = Get-RunHashes
    $run['raw_sha256'] = [ordered]@{}
    foreach ($name in 'host.jsonl','peer.jsonl','host.stderr.log','peer.stderr.log','peer.stop') {
        if (Test-Path -LiteralPath "$output/$name" -PathType Leaf) {
            $run.raw_sha256[$name] = (Get-FileHash -LiteralPath "$output/$name").Hash.ToLowerInvariant()
        }
    }
    $run['finished_utc'] = [DateTime]::UtcNow.ToString('o')
    $run | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$output/RUN.json" -Encoding utf8NoBOM
}
foreach ($name in $before.Keys) {
    if ($run.after[$name] -cne $before[$name]) { throw "Product changed during the run: $name" }
}
Write-Output "Host PID $($run.host_pid); UDP peer PID $($run.peer_pid); $output"
