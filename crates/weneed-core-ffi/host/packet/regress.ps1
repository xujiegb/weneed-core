# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

param(
    [Parameter(Mandatory)][string]$Stage22Directory,
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$previous = (Resolve-Path -LiteralPath $Stage22Directory).Path
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw "Regression output already exists: $output" }
$old = Get-Content -LiteralPath "$previous/ADOPTION_RECEIPT.json" -Raw | ConvertFrom-Json -AsHashtable
$new = Get-Content -LiteralPath "$build/BUILD.json" -Raw | ConvertFrom-Json -AsHashtable
if ($old.commit -cne '8b88531ba5e7a793c9fc7270aa66ce16f7bb7f7d' -or
    $new.schema -cne 'weneed-stage23-build-v1') { throw 'Unexpected build provenance' }

$dist = "$output/build/dist"
New-Item -ItemType Directory -Path $dist | Out-Null
$receipt = [ordered]@{
    schema = 'weneed-stage22-build-v2'; architecture = $new.architecture
    source_commit = $new.source_commit; source_tree = $new.source_tree
    mode = 'adopted-stage22-exe-with-stage23-dll'
    stage22_receipt_sha256 = (Get-FileHash -LiteralPath "$previous/ADOPTION_RECEIPT.json").Hash.ToLowerInvariant()
    stage23_build_sha256 = (Get-FileHash -LiteralPath "$build/BUILD.json").Hash.ToLowerInvariant()
    products = [ordered]@{}
}
foreach ($name in 'weneed_core_host.exe','weneed_core.h','weneed_core_ffi.dll') {
    if ($name -eq 'weneed_core_ffi.dll') {
        $file = "$build/dist/$name"
        $id = $new.products[$name]
        $commit = $new.source_commit
    } else {
        $file = "$previous/host/dist/$name"
        $id = $old.products[$name]
        $commit = $id.source_commit
    }
    Copy-Item -LiteralPath $file -Destination "$dist/$name"
    if ((Get-FileHash -LiteralPath "$dist/$name").Hash -ne $id.sha256 -or
        (Get-Item -LiteralPath "$dist/$name").Length -ne $id.bytes) { throw "Regression digest mismatch: $name" }
    $receipt.products[$name] = [ordered]@{ bytes = $id.bytes; sha256 = $id.sha256; source_commit = $commit }
}
$receipt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$output/build/BUILD.json" -Encoding utf8NoBOM
& "$PSScriptRoot/../run.ps1" -BuildDirectory "$output/build" -OutputDirectory "$output/run"
