param(
    [Parameter(Mandatory=$true)][string]$BinaryPath,
    [string]$ExpectedSha256 = "",
    [string]$SwapBinaryPath = "",
    [switch]$AllowUnverified
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $BinaryPath)) {
    throw "Binary not found: $BinaryPath"
}

if (-not $AllowUnverified) {
    if ($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "ExpectedSha256 must be a 64-hex SHA-256 digest (or pass -AllowUnverified explicitly)."
    }
    $actual = (Get-FileHash -Path $BinaryPath -Algorithm SHA256).Hash.ToLower()
    $want = $ExpectedSha256.ToLower()
    if ($actual -ne $want) {
        throw "SHA-256 mismatch: got $actual want $want"
    }
}

$installDir = "C:\Program Files\nlkfw"
$dataDir = "C:\ProgramData\nlkfw"
New-Item -ItemType Directory -Force -Path $installDir, $dataDir, "$dataDir\logs" | Out-Null

# Restrict C:\ProgramData\nlkfw strictly to SYSTEM and Administrators (mirroring Linux 0750/0600).
icacls $dataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

Copy-Item -Force $BinaryPath "$installDir\nlkfw.exe"
if ($SwapBinaryPath -and (Test-Path $SwapBinaryPath)) {
    Copy-Item -Force $SwapBinaryPath "$installDir\nlkfw-swap.exe"
}

$cfgPath = "$dataDir\nlkfw.yaml"
if (-not (Test-Path $cfgPath)) {
    @"
schema: nlkfw.config.v1
extends: windows_server
mode: block_only
dry_run: true
bans:
  direction: both
  default_ttl: 1h
  subnet_auto_ban: false
"@ | Set-Content -Path $cfgPath -Encoding UTF8
}

& "$installDir\nlkfw.exe" discover
& "$installDir\nlkfw.exe" config validate --config $cfgPath
Write-Host "nlkfw installed to $installDir (dry_run=true by default). Review $cfgPath before enabling live mode."
