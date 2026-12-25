$ErrorActionPreference = 'Stop'

$pidFile = Join-Path $env:TEMP 'casio_pids.json'
if (-not (Test-Path -LiteralPath $pidFile -PathType Leaf)) {
    Write-Host 'No Casio PID file found.'
    return
}

$record = Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json
if ($null -eq $record.hud -or $null -eq $record.daemon) {
    throw 'Invalid Casio PID file.'
}

function Get-RecordedCasioProcess($entry) {
    $processId = 0
    $started = 0L
    if (-not [int]::TryParse([string]$entry.pid, [ref]$processId) -or $processId -le 0 -or
        -not [long]::TryParse([string]$entry.startedUtcTicks, [ref]$started) -or $started -le 0) {
        throw 'Invalid Casio process identity.'
    }
    $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
    if ($null -ne $process -and $process.StartTime.ToUniversalTime().Ticks -eq $started -and
        $process.ProcessName -match '^python(?:w|[0-9.]+)?$') {
        return $process
    }
}

$hudProcesses = @(foreach ($entry in (@($record.hudChildren) + @($record.hud))) {
    if ($null -ne $entry) { Get-RecordedCasioProcess $entry }
})
$daemonProcesses = @(foreach ($entry in (@($record.daemonChildren) + @($record.daemon))) {
    if ($null -ne $entry) { Get-RecordedCasioProcess $entry }
})

# Request graceful daemon shutdown first so keyboard hooks, mic, and TTS release cleanly.
$signalPayload = @{
    ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    source = 'hud_stop'
    pid = $PID
} | ConvertTo-Json -Compress
foreach ($root in @('F:\Casio', (Join-Path $env:LOCALAPPDATA 'Casio\fallback'))) {
    if (Test-Path -LiteralPath $root -PathType Container) {
        try {
            $sigPath = Join-Path $root 'emergency_stop.signal'
            $tmpPath = "$sigPath.$([guid]::NewGuid()).tmp"
            [IO.File]::WriteAllText($tmpPath, $signalPayload, [Text.UTF8Encoding]::new($false))
            if (Test-Path -LiteralPath $sigPath) { Remove-Item -LiteralPath $sigPath -Force -ErrorAction SilentlyContinue }
            [IO.File]::Move($tmpPath, $sigPath)
        }
        catch {
            Write-Warning "Could not write stop signal to ${root}: $($_.Exception.Message)"
        }
    }
}

$deadline = [DateTime]::UtcNow.AddMilliseconds(2500)
while ([DateTime]::UtcNow -lt $deadline) {
    $alive = @($daemonProcesses | Where-Object { -not $_.HasExited })
    if ($alive.Count -eq 0) { break }
    Start-Sleep -Milliseconds 150
}

foreach ($process in $hudProcesses) {
    if (-not $process.HasExited -and $process.CloseMainWindow()) {
        $null = $process.WaitForExit(2000)
    }
}
foreach ($process in ($hudProcesses + $daemonProcesses)) {
    if (-not $process.HasExited) {
        Stop-Process -InputObject $process -ErrorAction SilentlyContinue
        if (-not $process.WaitForExit(2500)) {
            throw "Casio process $($process.Id) did not exit. The PID file was retained."
        }
    }
}

foreach ($stale in @(
    (Join-Path $env:TEMP 'casio_live_state.json'),
    (Join-Path $env:TEMP 'casio_is_speaking.lock')
)) {
    if (Test-Path -LiteralPath $stale -PathType Leaf) {
        Remove-Item -LiteralPath $stale -Force -ErrorAction SilentlyContinue
    }
}
Remove-Item -LiteralPath $pidFile -ErrorAction SilentlyContinue
Write-Host 'Casio HUD and daemon stopped.'
