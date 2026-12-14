<#
    uninstall-autostart.ps1 -- stop and remove the AgentRouterProxy scheduled task.
#>

[CmdletBinding()]
param(
    [string]$TaskName = 'AgentRouterProxy',
    [int]$Port = 8787,
    [switch]$KeepRunning
)

$ErrorActionPreference = 'Stop'

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Host "[ ok  ] no scheduled task named '$TaskName'" -ForegroundColor Green
} else {
    try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "[ ok  ] removed scheduled task '$TaskName'" -ForegroundColor Green
}

if ($KeepRunning) { exit 0 }

$conns = $null
try { $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue } catch { }
if (-not $conns) {
    Write-Host "[ ok  ] nothing listening on 127.0.0.1:$Port" -ForegroundColor Green
    exit 0
}

$isOurs = $false
try {
    $h = Invoke-RestMethod "http://127.0.0.1:${Port}/_health" -TimeoutSec 3 -ErrorAction Stop
    if ($h.status -eq 'ok' -and $h.proxy -eq 'agentrouter-proxy') { $isOurs = $true }
} catch { }

$ownerPids = @($conns | Select-Object -ExpandProperty OwningProcess -Unique)
if (-not $isOurs) {
    Write-Host "[warn ] port $Port is held by another process (PID $($ownerPids -join ', ')); leaving untouched." -ForegroundColor Yellow
    exit 0
}

foreach ($procId in $ownerPids) {
    try {
        $procInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction SilentlyContinue
        if ($procInfo -and $procInfo.ParentProcessId) {
            $parentInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $($procInfo.ParentProcessId)" -ErrorAction SilentlyContinue
            if ($parentInfo -and "$($parentInfo.CommandLine)" -match 'service\.py|start-proxy\.ps1') {
                Stop-Process -Id $parentInfo.ProcessId -Force -ErrorAction SilentlyContinue
            }
        }
        Stop-Process -Id $procId -Force -ErrorAction Stop
        Write-Host "[ ok  ] stopped proxy process PID $procId" -ForegroundColor Green
    } catch { }
}
