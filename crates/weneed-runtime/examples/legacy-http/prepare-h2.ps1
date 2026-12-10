# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$OpenSsl = 'C:/Program Files/Git/mingw64/bin/openssl.exe',
    [ValidateRange(1,65535)][int]$SocksPort = 26292,
    [ValidateRange(1,65535)][int]$ServerPort = 26293
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $root) { throw "Choose a new output directory: $root" }
if ($SocksPort -eq $ServerPort) { throw 'Client and server require distinct listener ports' }
$null = New-Item -ItemType Directory -Path $root
$cnf = Join-Path $root 'openssl.cnf'
@'
[req]
distinguished_name = dn
[dn]
[leaf]
subjectAltName = DNS:cert.legacy-http.test
extendedKeyUsage = serverAuth
keyUsage = digitalSignature
basicConstraints = critical,CA:FALSE
'@ | Set-Content -LiteralPath $cnf -Encoding ascii

$ca = Join-Path $root 'ca.pem'
$caKey = Join-Path $root 'ca.key'
$leaf = Join-Path $root 'leaf.pem'
$key = Join-Path $root 'leaf.key'
$csr = Join-Path $root 'leaf.csr'
$chain = Join-Path $root 'chain.pem'
& $OpenSsl req -config $cnf -x509 -newkey rsa:2048 -nodes -sha256 -days 30 -subj '/CN=Weneed Legacy HTTP Loopback CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout $caKey -out $ca
& $OpenSsl req -config $cnf -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=cert.legacy-http.test' -keyout $key -out $csr
& $OpenSsl x509 -req -sha256 -days 30 -in $csr -CA $ca -CAkey $caKey -CAcreateserial -extfile $cnf -extensions leaf -out $leaf
& $OpenSsl verify -CAfile $ca -verify_hostname cert.legacy-http.test $leaf | Out-Host
([IO.File]::ReadAllText($leaf) + [IO.File]::ReadAllText($ca)) | Set-Content -LiteralPath $chain -NoNewline -Encoding ascii

$client = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'h1-client.json') | ConvertFrom-Json -AsHashtable
$server = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'h1-server.json') | ConvertFrom-Json -AsHashtable
$client.inbounds[0].port = $SocksPort
$client.outbounds[0].settings.port = $ServerPort
$server.inbounds[0].port = $ServerPort
foreach ($stream in @($client.outbounds[0].streamSettings, $server.inbounds[0].streamSettings)) {
    $stream.network = 'h2'
    $stream.security = 'tls'
}
$client.outbounds[0].streamSettings.tlsSettings = @{serverName='cert.legacy-http.test'; rootCertificates=@($ca)}
$server.inbounds[0].streamSettings.tlsSettings = @{certificates=@(@{certificateFile=$chain; keyFile=$key})}
$client | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'h2-client.json')
$server | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $root 'h2-server.json')
$root
