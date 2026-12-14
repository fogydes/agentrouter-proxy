<#
    start-proxy.ps1 -- launch the unified AgentRouter Proxy (Claude + Codex).
#>

[CmdletBinding()]
param(
    [int]$Port = 8787,
    [string]$BindHost = '127.0.0.1',
    [switch]$Verbose_,
    [switch]$Background,
    [int]$MaxLogKB = 2048
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

if ([string]::IsNullOrWhiteSpace($BindHost)) { $BindHost = '127.0.0.1' } else { $BindHost = $BindHost.Trim() }

function Test-OurProxy {
    param([int]$OnPort, [string]$OnHost = '127.0.0.1')
    $probeHost = if ($OnHost -in @('0.0.0.0', '*')) { '127.0.0.1' } elseif ($OnHost -in @('::', '[::]')) { '[::1]' } else { $OnHost }
    try {
        $h = Invoke-RestMethod "http://${probeHost}:${OnPort}/_health" -TimeoutSec 3 -ErrorAction Stop
        return ($h.status -eq 'ok' -and $h.proxy -eq 'agentrouter-proxy')
    } catch {
        return $false
    }
}

$conns = $null
try { $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue } catch { }
if ($conns) {
    if (Test-OurProxy -OnPort $Port -OnHost $BindHost) {
        $h = Invoke-RestMethod "http://${BindHost}:${Port}/_health" -TimeoutSec 3
        Write-Host "[ALREADY RUNNING] AgentRouter Unified Proxy is healthy on http://${BindHost}:$Port (upstream: $($h.upstream))" -ForegroundColor Green
        Write-Host "Logs: $root\logs\proxy.log" -ForegroundColor Gray
        exit 0
    }
    $pids = @($conns | Select-Object -ExpandProperty OwningProcess -Unique) -join ', '
    Write-Host "[fail ] Port $Port is occupied by another process (PID $pids). Leaving untouched." -ForegroundColor Red
    exit 2
}

$envFile = Join-Path $root '.env'
if (Test-Path $envFile) {
    foreach ($line in (Get-Content -LiteralPath $envFile -ErrorAction SilentlyContinue)) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#') -or $t.IndexOf('=') -lt 1) { continue }
        $idx = $t.IndexOf('=')
        $k = $t.Substring(0, $idx).Trim()
        $v = $t.Substring($idx + 1).Trim().Trim('"').Trim("'")
        if ($k -and $v) { Set-Item -Path "Env:$k" -Value $v }
    }
}

$python = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) {
    $python = (Get-Command python -ErrorAction SilentlyContinue).Source
}
if (-not $python -or -not (Test-Path $python)) {
    Write-Host '[fail ] Python not found in .venv\Scripts or on PATH.' -ForegroundColor Red
    exit 1
}

if ($Verbose_) { $env:PROXY_VERBOSE = '1' }
$env:PROXY_PORT = "$Port"
$env:PYTHONIOENCODING = 'utf-8:replace'

if ($Background) {
    $pythonw = Join-Path (Split-Path -Parent $python) 'pythonw.exe'
    if (-not (Test-Path $pythonw)) { $pythonw = $python }
    $serviceScript = Join-Path $root 'service.py'
    $svcArgs = "`"$serviceScript`" --host `"$BindHost`" --port $Port --max-log-kb $MaxLogKB"
    if ($Verbose_) { $svcArgs += ' --verbose' }
    Write-Host "Starting AgentRouter Unified Proxy in background on http://${BindHost}:$Port ..." -ForegroundColor Cyan
    Start-Process -FilePath $pythonw -ArgumentList $svcArgs -WorkingDirectory $root -WindowStyle Hidden
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 300
        if (Test-OurProxy -OnPort $Port -OnHost $BindHost) { $ready = $true; break }
    }
    if ($ready) {
        Write-Host "[ ok  ] AgentRouter Unified Proxy running cleanly in background! Logs: $root\logs\proxy.log" -ForegroundColor Green
    } else {
        Write-Host "[warn ] Background supervisor launched; check $root\logs\proxy.log if /_health is not up yet." -ForegroundColor Yellow
    }
    exit 0
}

Write-Host "Starting AgentRouter Unified Proxy in foreground on http://${BindHost}:$Port ..." -ForegroundColor Cyan
& $python -m uvicorn proxy:app --host $BindHost --port $Port --timeout-keep-alive 600 --log-level warning --no-access-log
