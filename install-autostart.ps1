<#
    install-autostart.ps1 -- register a Windows logon scheduled task for AgentRouter Unified Proxy.
#>

[CmdletBinding()]
param(
    [string]$TaskName = 'AgentRouterProxy',
    [int]$Port = 8787,
    [int]$DelaySeconds = 6,
    [int]$MaxLogKB = 2048,
    [switch]$WhatIf_
)

$ErrorActionPreference = 'Stop'
$root   = Split-Path -Parent $MyInvocation.MyCommand.Path
$script = Join-Path $root 'service.py'

if (-not (Test-Path $script)) {
    Write-Host "[fail ] service.py not found in $root" -ForegroundColor Red
    exit 1
}

$account = "$env:USERDOMAIN\$env:USERNAME"
$launcher = Join-Path $root '.venv\Scripts\pythonw.exe'
if (-not (Test-Path $launcher)) { $launcher = Join-Path $root '.venv\Scripts\python.exe' }
if (-not (Test-Path $launcher)) { $launcher = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source }
if (-not $launcher -or -not (Test-Path $launcher)) {
    Write-Host '[fail ] pythonw.exe not found in .venv\Scripts or PATH.' -ForegroundColor Red
    exit 1
}

$arguments = '"{0}" --port {1} --max-log-kb {2}' -f $script, $Port, $MaxLogKB

if ($WhatIf_) {
    Write-Host "Would register task '$TaskName': $launcher $arguments (port $Port)" -ForegroundColor Yellow
    exit 0
}

$action = New-ScheduledTaskAction -Execute $launcher -Argument $arguments -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account
$trigger.Delay = "PT${DelaySeconds}S"
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero)
$settings.Hidden = $true

Register-ScheduledTask -TaskName $TaskName `
    -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description "Unified AgentRouter Proxy (Claude + Codex) on port $Port (loopback only)." `
    -Force | Out-Null

$stored = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
$storedAction = @($stored.Actions)[0]
if ("$($storedAction.Execute)" -ne "$launcher" -or "$($storedAction.Arguments)" -ne "$arguments") {
    Write-Host '[fail ] Scheduled task settings did not verify after registration.' -ForegroundColor Red
    exit 1
}

Write-Host "[ ok  ] Registered scheduled task '$TaskName' ($account, Interactive, Limited)" -ForegroundColor Green
Start-ScheduledTask -TaskName $TaskName

$up = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 400
    try {
        $h = Invoke-RestMethod "http://127.0.0.1:${Port}/_health" -TimeoutSec 3 -ErrorAction Stop
        if ($h.status -eq 'ok' -and $h.proxy -eq 'agentrouter-proxy') { $up = $true; break }
    } catch { }
}

if ($up) {
    Write-Host "[ ok  ] AgentRouter Unified Proxy is answering on http://127.0.0.1:${Port}/_health" -ForegroundColor Green
} else {
    Write-Host '[warn ] Task started; proxy not answering /_health yet. Check logs\proxy.log.' -ForegroundColor Yellow
}
