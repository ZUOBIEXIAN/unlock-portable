param(
    [Parameter(Mandatory = $true)][string]$Root,
    [string]$Workers = '1,4,8,16,32',
    [ValidateRange(1, 10)][int]$RepeatCount = 1
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'bin\unlock-core.ps1') -Library
try { $workerCounts = @($Workers.Split(',') | ForEach-Object { [int]$_.Trim() }) }
catch { throw 'Workers must be a comma-separated list, for example 8,16,32.' }
foreach ($workerCount in $workerCounts) {
    if ($workerCount -lt 1 -or $workerCount -gt 32) { throw 'Worker values must be between 1 and 32.' }
}
$source = (Get-Item -LiteralPath $Root -Force -ErrorAction Stop).FullName
if (-not (Get-Item -LiteralPath $source -Force).PSIsContainer) { throw 'Root must be a directory.' }
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('unlock-real-perf-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($testRoot) | Out-Null

function Copy-TestTree([string]$Destination) {
    [IO.Directory]::CreateDirectory($Destination) | Out-Null
    & robocopy.exe $source $Destination /E /COPY:DAT /DCOPY:DAT /R:0 /W:0 /XJ /SL /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Robocopy failed with exit code $LASTEXITCODE" }
}

function Get-TreeStats([string]$Path) {
    $files = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction Stop)
    [pscustomobject]@{ Count = $files.Count; Bytes = [long](($files | Measure-Object Length -Sum).Sum) }
}

function Invoke-Scan([string]$Path, [int]$WorkerCount) {
    [UnlockPortable.EngineV2]::CancelRequested = $false
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $job = [UnlockPortable.EngineV2]::StartScan($Path, $WorkerCount)
    $result = $job.Task.GetAwaiter().GetResult()
    $timer.Stop()
    [pscustomobject]@{ Seconds = $timer.Elapsed.TotalSeconds; Result = $result }
}

try {
    $originalBefore = Get-TreeStats $source
    $sourceScan = Invoke-Scan $source 4
    if ($sourceScan.Result.Errors -gt 0) { throw "Source scan had $($sourceScan.Result.Errors) errors; refusing performance run." }
    if ($sourceScan.Result.Files.Count -eq 0) { throw 'No supported encrypted files found in source.' }

    $scanCopy = Join-Path $testRoot 'scan'
    Copy-TestTree $scanCopy
    $scanStats = Get-TreeStats $scanCopy
    if ($scanStats.Count -ne $originalBefore.Count -or $scanStats.Bytes -ne $originalBefore.Bytes) {
        throw "Scan copy differs from source: source $($originalBefore.Count)/$($originalBefore.Bytes), copy $($scanStats.Count)/$($scanStats.Bytes)."
    }

    $scanRows = @()
    foreach ($workerCount in $workerCounts) {
        $measurement = Invoke-Scan $scanCopy $workerCount
        $scanRows += [pscustomobject]@{
            Workers = $workerCount
            Seconds = [Math]::Round($measurement.Seconds, 3)
            Files = $measurement.Result.Scanned
            Matches = $measurement.Result.Files.Count
            Errors = $measurement.Result.Errors
        }
    }

    $decryptRows = @()
    for ($repeat = 1; $repeat -le $RepeatCount; $repeat++) {
        foreach ($workerCount in $workerCounts) {
            $decryptCopy = Join-Path $testRoot ("decrypt-r{0}-w{1}" -f $repeat, $workerCount)
            Copy-TestTree $decryptCopy
            $copyStats = Get-TreeStats $decryptCopy
            if ($copyStats.Count -ne $originalBefore.Count -or $copyStats.Bytes -ne $originalBefore.Bytes) {
                throw "Decrypt copy for repeat $repeat, $workerCount workers differs from source."
            }
            $preScan = Invoke-Scan $decryptCopy 4
            if ($preScan.Result.Errors -gt 0 -or $preScan.Result.Files.Count -ne $sourceScan.Result.Files.Count) {
                throw "Decrypt copy validation failed for repeat $repeat, $workerCount workers."
            }

            $targets = [string[]]$preScan.Result.Files.ToArray()
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $job = [UnlockPortable.EngineV2]::StartBatch($targets, $targets, $workerCount)
            $outcomes = $job.Task.GetAwaiter().GetResult()
            $timer.Stop()
            $success = @($outcomes | Where-Object { $_.Ok }).Count
            $failed = @($outcomes | Where-Object { -not $_.Ok }).Count

            $postScan = Invoke-Scan $decryptCopy 4
            $decryptRows += [pscustomobject]@{
                Repeat = $repeat
                Workers = $workerCount
                Seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 3)
                EncryptedBefore = $targets.Count
                Decrypted = $success
                Failed = $failed
                StillEncrypted = $postScan.Result.Files.Count
                ScanErrorsAfter = $postScan.Result.Errors
            }
            Remove-Item -LiteralPath $decryptCopy -Recurse -Force
        }
    }

    'Source inventory and scan:'
    [pscustomobject]@{
        Files = $originalBefore.Count
        Bytes = $originalBefore.Bytes
        SupportedEncrypted = $sourceScan.Result.Files.Count
        Plain = $sourceScan.Result.Plain
        Errors = $sourceScan.Result.Errors
        ScanSeconds = [Math]::Round($sourceScan.Seconds, 3)
    } | Format-List
    'Read-only scan of verified copy:'
    $scanRows | Format-Table -AutoSize
    'In-place decryption on independent disposable copies:'
    $decryptRows | Format-Table -AutoSize
    "Temporary test tree: $testRoot"
}
finally {
    $originalAfter = Get-TreeStats $source
    if ($originalAfter.Count -ne $originalBefore.Count -or $originalAfter.Bytes -ne $originalBefore.Bytes) {
        Write-Warning 'Source file count or total bytes changed during testing.'
    } else {
        Write-Output 'Source inventory unchanged.'
    }
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}
