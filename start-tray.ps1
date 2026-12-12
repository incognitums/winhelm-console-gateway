[CmdletBinding()]
param()

$root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $root) { $root = (Get-Location).Path }
# Clean up any existing tray process (both Rust exe and legacy PowerShell tray)
Get-Process -Name 'winhelm-tray' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe' or Name='pwsh.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match 'winhelm-tray\.ps1' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 300

$rustExe = "$root\winhelm-tray.exe"
if (Test-Path -LiteralPath $rustExe) {
    Start-Process -FilePath $rustExe -WorkingDirectory $root
    Write-Host "[WinHelm Tray] Launched native Rust System Tray & Supervisor (winhelm-tray.exe)." -ForegroundColor Green
    exit 0
}

$script = "$root\tray\winhelm-tray.ps1"
if (-not (Test-Path -LiteralPath $script)) {
    Write-Error "Cannot find winhelm-tray.exe or tray script at: $script"
    exit 1
}

$psExe = 'powershell.exe'
$psArgs = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $script)

Start-Process -FilePath $psExe -ArgumentList $psArgs
Write-Host "[WinHelm Tray] Launched fallback PowerShell System Tray (NotifyIcon)." -ForegroundColor Green
Write-Host "[WinHelm Tray] Look for the 'W' icon in the Windows taskbar tray (bottom right corner)." -ForegroundColor Cyan
