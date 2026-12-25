param([switch]$NoVoice, [switch]$NoVoiceReply)

$ErrorActionPreference = 'Stop'

# Prevent PYTHONPATH / user-site injection and unsafe opt-in env flags; enforce offline mode unconditionally.
Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
Remove-Item Env:CASIO_ALLOW_LEGACY_MCP_TOOLS -ErrorAction SilentlyContinue
Remove-Item Env:CASIO_AUTO_LOW_RISK -ErrorAction SilentlyContinue
$env:PYTHONNOUSERSITE = '1'
$env:PYTHONSAFEPATH = '1'
$env:HF_HUB_OFFLINE = '1'
$env:CASIO_ROOT = 'F:\Casio'
$python = 'F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe'
$daemonScript = Join-Path $PSScriptRoot 'skydive_daemon.py'
$hudScript = Join-Path $PSScriptRoot 'hud_app.py'

foreach ($required in @($python, $daemonScript, $hudScript)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Casio launch requires this file: $required"
    }
    $item = Get-Item -LiteralPath $required -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to launch through symlink/reparse point: $required"
    }
}

if (-not (Test-Path -LiteralPath $env:CASIO_ROOT -PathType Container)) {
    Write-Warning "USB storage ($env:CASIO_ROOT) not detected. Casio will use local fallback under $env:LOCALAPPDATA\Casio\fallback."
}

$pidFile = Join-Path $env:TEMP 'casio_pids.json'
if (Test-Path -LiteralPath $pidFile) {
    try {
        $previous = Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json
        foreach ($entry in (@($previous.hud, $previous.daemon) + @($previous.hudChildren) + @($previous.daemonChildren))) {
            if ($null -eq $entry) { continue }
            $existing = Get-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue
            if ($existing -and $existing.StartTime.ToUniversalTime().Ticks.ToString() -eq $entry.startedUtcTicks) {
                throw 'Casio is already running. Use Stop Casio before restarting.'
            }
        }
    }
    catch [System.ArgumentException], [System.Management.Automation.RuntimeException] {
        if ($_.Exception.Message -like 'Casio is already running*') { throw }
        Write-Warning "Removing stale or unreadable PID file: $pidFile"
    }
    Remove-Item -LiteralPath $pidFile -ErrorAction SilentlyContinue
}

function Get-CasioProcessRecord($process) {
    @{
        pid = $process.Id
        startedUtcTicks = $process.StartTime.ToUniversalTime().Ticks.ToString()
    }
}

function Get-CasioPythonChildren($process) {
    # The Windows venv redirector can start a second Python process.
    Get-CimInstance Win32_Process -Filter "ParentProcessId = $($process.Id)" |
        Where-Object { $_.Name -match '^python(?:w|[0-9.]+)?\.exe$' } |
        ForEach-Object { Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue }
}

function Get-LogTail($path) {
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $lines = Get-Content -LiteralPath $path -Tail 12 -ErrorAction SilentlyContinue
        if ($lines) { return ($lines -join [Environment]::NewLine) }
    }
    return ''
}

$daemonArgs = '-B "{0}"' -f $daemonScript
if (-not $NoVoice) {
    $daemonArgs += ' --voice'
    if ($NoVoiceReply) {
        $daemonArgs += ' --no-voice-reply'
    }
    $env:HF_HUB_OFFLINE = '1'
    $env:HF_HUB_CACHE = 'F:\SkydiveLocal\cache\huggingface\hub'
}
$daemonErr = Join-Path $env:TEMP 'casio_daemon.err.log'
$hudErr = Join-Path $env:TEMP 'casio_hud.err.log'
$daemon = $null
$hud = $null
$daemonChildren = @()
$hudChildren = @()
try {
    $daemon = Start-Process -FilePath $python -ArgumentList $daemonArgs -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -RedirectStandardError $daemonErr -PassThru
    $hud = Start-Process -FilePath $python -ArgumentList ('-B "{0}"' -f $hudScript) -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -RedirectStandardError $hudErr -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    $telemetry = Join-Path $env:TEMP 'casio_live_state.json'
    do {
        Start-Sleep -Milliseconds 250
        if ($daemon.HasExited -or $hud.HasExited) { break }
        $ready = $NoVoice -or ((Test-Path -LiteralPath $telemetry) -and
            (Get-Item -LiteralPath $telemetry).LastWriteTimeUtc -ge $daemon.StartTime.ToUniversalTime())
    } until ($ready -or [DateTime]::UtcNow -ge $deadline)
    if (-not $ready -and -not $daemon.HasExited -and -not $hud.HasExited) {
        $detail = Get-LogTail $daemonErr
        throw "No microphone status received. Check microphone access or start with -NoVoice.`n$detail"
    }
    foreach ($pair in @(@{ name = 'daemon'; proc = $daemon; err = $daemonErr }, @{ name = 'HUD'; proc = $hud; err = $hudErr })) {
        if ($pair.proc.HasExited) {
            $detail = Get-LogTail $pair.err
            throw "Casio $($pair.name) process $($pair.proc.Id) exited during startup with code $($pair.proc.ExitCode).`n$detail"
        }
    }
    $daemonChildren = @(Get-CasioPythonChildren $daemon)
    $hudChildren = @(Get-CasioPythonChildren $hud)
    $record = @{
        daemon = Get-CasioProcessRecord $daemon
        hud = Get-CasioProcessRecord $hud
        daemonChildren = @($daemonChildren | ForEach-Object { Get-CasioProcessRecord $_ })
        hudChildren = @($hudChildren | ForEach-Object { Get-CasioProcessRecord $_ })
    }
    $pendingPidFile = "$pidFile.$([guid]::NewGuid()).tmp"
    try {
        $record | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $pendingPidFile -Encoding UTF8
        if (Test-Path -LiteralPath $pidFile) {
            Remove-Item -LiteralPath $pidFile -Force -ErrorAction SilentlyContinue
        }
        [IO.File]::Move($pendingPidFile, $pidFile)
    }
    finally {
        if (Test-Path -LiteralPath $pendingPidFile) {
            Remove-Item -LiteralPath $pendingPidFile -ErrorAction SilentlyContinue
        }
    }
}
catch {
    foreach ($parent in @($hud, $daemon)) {
        if ($parent -and -not $parent.HasExited) {
            Get-CasioPythonChildren $parent | Stop-Process -ErrorAction SilentlyContinue
        }
    }
    foreach ($process in @($hudChildren) + @($daemonChildren) + @($hud, $daemon)) {
        if ($null -ne $process -and -not $process.HasExited) {
            Stop-Process -InputObject $process -ErrorAction SilentlyContinue
        }
    }
    throw
}

Write-Host 'Casio started.'
Write-Host "Casio daemon PID $($daemon.Id)"
Write-Host "Casio HUD PID $($hud.Id)"
Write-Host 'Use Stop Casio.bat (or stop_casio.ps1) to exit cleanly. Press physical Esc twice or click STOP for emergency stop.'
