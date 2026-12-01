# start-direct-relay.ps1 — Launch the Secure Chat Direct LAN/Wi-Fi Relay Server (No Tor required)
param(
    [string]$ListenAddr = "0.0.0.0:8080"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$serverExe = Join-Path $scriptDir "server.exe"
$adbExe = "D:\DFIRTOOLS\Sdk\platform-tools\adb.exe"

if (-not (Test-Path $serverExe)) {
    Write-Host "[*] Building Go relay server..."
    Push-Location $scriptDir
    go build -o server.exe ./cmd/server
    Pop-Location
}

$wifiIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -eq "Wi-Fi" } |
    Select-Object -First 1).IPAddress

Write-Host "================================================================"
Write-Host " Secure Chat Direct LAN Relay (Tor skipped)"
if ($wifiIp) {
    Write-Host " Friends on same Wi-Fi URL : http://$($wifiIp):8080"
}
Write-Host " Listen address            : $ListenAddr"
Write-Host " (If Windows Firewall prompts, click 'Allow access' for Private network)"
Write-Host "================================================================"

if (Test-Path $adbExe) {
    $devices = & $adbExe devices 2>$null | Select-String "\tdevice$"
    if ($devices) {
        Write-Host "[*] USB device detected -> mapping adb reverse tcp:8080 -> tcp:8080"
        & $adbExe reverse tcp:8080 tcp:8080
    }
}

& $serverExe -addr $ListenAddr
