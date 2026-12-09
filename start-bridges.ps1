#Requires -Version 5.1
param(
    [switch]$Foreground
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Definition
$cfgPath = Join-Path $root 'config.json'
$scriptPath = Join-Path $root 'local-bridges.mjs'
$pidFile = Join-Path $root 'bridges.pid'
$log = Join-Path $root 'bridges.stdout.log'
$err = Join-Path $root 'bridges.stderr.log'

if (-not (Test-Path -LiteralPath $cfgPath) -or -not (Test-Path -LiteralPath $scriptPath)) {
    exit 0
}

$cfg = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
$bridges = @($cfg.localBridges | Where-Object { $_ -and $_.enabled -ne $false -and [int]$_.listenPort -gt 0 })
if ($bridges.Count -eq 0) {
    exit 0
}

# Check if already running via pid file
if (Test-Path -LiteralPath $pidFile) {
    $rawPid = (Get-Content -LiteralPath $pidFile -Raw -ErrorAction SilentlyContinue).Trim()
    if ($rawPid -match '^\d+$') {
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$rawPid" -ErrorAction SilentlyContinue
        if ($cim -and $cim.Name -match '^node(\.exe)?$' -and $cim.CommandLine -match 'local-bridges\.mjs') {
            Write-Host "[WinHelm Bridges] Already running (PID: $rawPid)" -ForegroundColor Green
            exit 0
        }
    }
}

# Ensure tailscale serve mappings only for ports not already configured
if (Get-Command tailscale -ErrorAction SilentlyContinue) {
    $configuredTsPorts = @{}
    try {
        $tsJson = & tailscale serve status --json 2>$null | Out-String
        if ($tsJson) {
            $tsObj = $tsJson | ConvertFrom-Json
            if ($tsObj.TCP) {
                $tsObj.TCP.PSObject.Properties | ForEach-Object { $configuredTsPorts[$_.Name] = $true }
            }
        }
    } catch { }
    foreach ($b in $bridges) {
        $tsPort = 0
        if ($b.tailscaleServePort) { $tsPort = [int]$b.tailscaleServePort }
        if ($tsPort -gt 0 -and -not $configuredTsPorts.ContainsKey("$tsPort")) {
            & tailscale serve --bg --https=$tsPort "http://127.0.0.1:$($b.listenPort)" 2>$null | Out-Null
        }
    }
}

if ($Foreground) {
    Write-Host "[WinHelm Bridges] Starting local bridges (foreground)..." -ForegroundColor Cyan
    & node $scriptPath
} else {
    $p = Start-Process -FilePath 'node' `
        -ArgumentList @($scriptPath) `
        -WorkingDirectory $root -WindowStyle Hidden `
        -RedirectStandardOutput $log `
        -RedirectStandardError $err -PassThru
    Set-Content -LiteralPath $pidFile -Value $p.Id -NoNewline -Encoding ascii
    Write-Host "[WinHelm Bridges] Started background bridges (PID: $($p.Id))" -ForegroundColor Green
    Start-Sleep -Milliseconds 500
}
