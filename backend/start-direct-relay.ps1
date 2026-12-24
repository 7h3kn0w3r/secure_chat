# start-direct-relay.ps1 - Launch the Secure Chat Direct LAN/Wi-Fi Relay Server (No Tor required)
# Note: On the same Wi-Fi network, ADB is NOT required. Use -EnableUsbReverse only for USB port forwarding.
param(
    [string]$ListenAddr = "0.0.0.0:8080",
    [switch]$EnableUsbReverse,
    [string]$AdbPath = "",
    [switch]$NoStartServer
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$serverExe = Join-Path $scriptDir "server.exe"

function Resolve-AdbExecutable {
    param([string]$RequestedPath)
    if ($RequestedPath) {
        if (Test-Path $RequestedPath) { return $RequestedPath }
        return $null
    }
    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $sdkAdb = if ($env:ANDROID_HOME) { Join-Path $env:ANDROID_HOME "platform-tools\adb.exe" } else { $null }
    if ($sdkAdb -and (Test-Path $sdkAdb)) { return $sdkAdb }
    $fallback = "D:\DFIRTOOLS\Sdk\platform-tools\adb.exe"
    if (Test-Path $fallback) { return $fallback }
    return $null
}

function Invoke-AdbCommand {
    param(
        [string]$Executable,
        [string[]]$Arguments
    )
    # Windows PowerShell 5.1 turns native stderr (e.g., "* daemon not running; starting now...")
    # into terminating ErrorRecords when $ErrorActionPreference is "Stop".
    # Capture stdout+stderr safely and rely on $LASTEXITCODE for genuine failures.
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $raw = & $Executable @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $lines = @($raw | ForEach-Object { $_.ToString() })
    return [pscustomobject]@{
        ExitCode = $exitCode
        Lines    = $lines
        Output   = ($lines -join [Environment]::NewLine)
    }
}

if (-not $NoStartServer -and -not (Test-Path $serverExe)) {
    Write-Host "[*] Building Go relay server..."
    Push-Location $scriptDir
    try {
        go build -o server.exe ./cmd/server
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$wifiIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -eq "Wi-Fi" } |
    Select-Object -First 1).IPAddress
if (-not $wifiIp) {
    $wifiIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -like "*Wi-Fi*" -or $_.InterfaceAlias -like "*WLAN*" } |
        Select-Object -First 1).IPAddress
}

Write-Host "================================================================"
Write-Host " Secure Chat Direct LAN Relay (Tor skipped)"
if ($wifiIp) {
    Write-Host " Friends on same Wi-Fi URL : http://$($wifiIp):8080"
} else {
    Write-Host " Wi-Fi IPv4 not detected   : check 'ipconfig' for your LAN IP"
}
Write-Host " Listen address            : $ListenAddr"
Write-Host " (If Windows Firewall prompts, click 'Allow access' for Private network)"
Write-Host "================================================================"

if ($EnableUsbReverse) {
    $adbExe = Resolve-AdbExecutable -RequestedPath $AdbPath
    if (-not $adbExe) {
        Write-Host "[!] ADB not found (required only for -EnableUsbReverse). For USB testing, install Android platform-tools or pass -AdbPath."
    } else {
        $res = Invoke-AdbCommand -Executable $adbExe -Arguments @("devices")
        if ($res.ExitCode -ne 0) {
            Write-Host "[!] ADB command failed (exit $($res.ExitCode)): $($res.Output)"
        } else {
            $deviceLines = @($res.Lines | Where-Object { $_ -match "\tdevice\s*$" })
            $unauthLines = @($res.Lines | Where-Object { $_ -match "\tunauthorized\s*$" })
            if ($deviceLines.Count -gt 0) {
                Write-Host "[*] USB device detected ($($deviceLines.Count)) -> mapping adb reverse tcp:8080 -> tcp:8080"
                $rev = Invoke-AdbCommand -Executable $adbExe -Arguments @("reverse", "tcp:8080", "tcp:8080")
                if ($rev.ExitCode -ne 0) {
                    Write-Host "[!] adb reverse failed (exit $($rev.ExitCode)): $($rev.Output)"
                } else {
                    Write-Host "[+] USB reverse active -> http://127.0.0.1:8080"
                }
            } elseif ($unauthLines.Count -gt 0) {
                Write-Host "[!] USB device detected but unauthorized. Accept the USB debugging prompt on the phone (Wi-Fi LAN still works)."
            } else {
                Write-Host "[*] No USB Android device connected (not needed for Wi-Fi LAN)."
            }
        }
    }
} else {
    Write-Host "[*] ADB skipped (not required when phones are on the same Wi-Fi LAN). Pass -EnableUsbReverse for USB port forwarding."
}

if ($NoStartServer) {
    Write-Host "[*] -NoStartServer specified; skipping relay launch."
    return
}

& $serverExe -addr $ListenAddr
