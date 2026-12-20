# Run the unprivileged contract test binary under an ephemeral standard Windows user.
# CLI: scripts/ci/run-windows-unprivileged.ps1 -Bin <exe> -TestBin <test_exe> [-EnvPrefix <PREFIX>] [-MinPassed <N>] [-Log <log_path>]
# PowerShell 2.0-safe: no $PSScriptRoot, Get-Content -Raw, ConvertFrom-Json, [ordered], or LocalAccounts/ScheduledTasks.

param(
    [Parameter(Mandatory=$true)][string]$Bin,
    [Parameter(Mandatory=$true)][string]$TestBin,
    [string]$EnvPrefix = 'GATEWAY',
    [int]$MinPassed = 3,
    [string]$Log = ''
)

$ErrorActionPreference = 'Stop'

function Get-RandomHex([int]$byteCount) {
    $bytes = New-Object byte[] $byteCount
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try {
        $rng.GetBytes($bytes)
    } finally {
        if ($rng -is [System.IDisposable]) { $rng.Dispose() }
    }
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $bytes) {
        [void]$sb.Append($b.ToString('x2'))
    }
    return $sb.ToString()
}

function New-ComplexPassword([int]$length) {
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $lower = 'abcdefghijkmnopqrstuvwxyz'
    $digits = '23456789'
    $symbols = '@#_-+='
    $all = $upper + $lower + $digits + $symbols
    $bytes = New-Object byte[] $length
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try {
        $rng.GetBytes($bytes)
    } finally {
        if ($rng -is [System.IDisposable]) { $rng.Dispose() }
    }
    $chars = New-Object char[] $length
    $chars[0] = $upper[[int]($bytes[0] % $upper.Length)]
    $chars[1] = $lower[[int]($bytes[1] % $lower.Length)]
    $chars[2] = $digits[[int]($bytes[2] % $digits.Length)]
    $chars[3] = $symbols[[int]($bytes[3] % $symbols.Length)]
    for ($i = 4; $i -lt $length; $i++) {
        $chars[$i] = $all[[int]($bytes[$i] % $all.Length)]
    }
    return New-Object string (,$chars)
}

function Write-MinimalBatchInf([string]$path, [string]$value) {
    $content = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeBatchLogonRight = $value`r`n"
    $utf16 = New-Object System.Text.UnicodeEncoding($false, $true)
    [System.IO.File]::WriteAllText($path, $content, $utf16)
}

function Invoke-Checked([string]$exe, [string[]]$cliArgs, [string]$label) {
    & $exe @cliArgs | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "FAIL: $label failed with exit code $LASTEXITCODE"
    }
}

$binAbs = (Resolve-Path -LiteralPath $Bin).Path
$testBinAbs = (Resolve-Path -LiteralPath $TestBin).Path
$binName = [System.IO.Path]::GetFileName($binAbs)
$logAbs = ''
if ($Log -ne '') {
    if ([System.IO.Path]::IsPathRooted($Log)) {
        $logAbs = $Log
    } else {
        $logAbs = [System.IO.Path]::Combine((Get-Location).Path, $Log)
    }
    $logParent = [System.IO.Path]::GetDirectoryName($logAbs)
    if (($logParent -ne '') -and (-not (Test-Path -LiteralPath $logParent))) {
        New-Item -ItemType Directory -Path $logParent | Out-Null
    }
}

$hex = Get-RandomHex 3
$userName = "gwu$hex"
$userFilter = "USERNAME eq $env:COMPUTERNAME\$userName"
$password = New-ComplexPassword 20
$taskName = "gwu-task-$hex"
$stage = "C:\gwu-$hex"
$policyDir = Join-Path $env:TEMP "gwu-pol-$hex"

$userCreated = $false
$taskCreated = $false
$policyModified = $false
$stageCreated = $false
$policyDirCreated = $false
$origBatchValue = ''
$origInf = Join-Path $policyDir 'orig.inf'
$grantInf = Join-Path $policyDir 'grant.inf'
$restoreInf = Join-Path $policyDir 'restore.inf'
$seceditDb = Join-Path $policyDir 'secedit.sdb'

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$runLogs = Join-Path $stage 'run-logs'
$outLog = Join-Path $runLogs 'unprivileged.log'
$exitFile = Join-Path $runLogs 'run.exit'
$exitTmp = Join-Path $runLogs 'run.exit.tmp'
$cmdPath = Join-Path $stage 'run.cmd'

$seenLines = 0
function Stream-Output {
    if (Test-Path -LiteralPath $outLog) {
        $lines = @(Get-Content -LiteralPath $outLog -ErrorAction SilentlyContinue)
        if ($lines.Count -gt $script:seenLines) {
            for ($i = $script:seenLines; $i -lt $lines.Count; $i++) {
                Write-Output $lines[$i]
            }
            $script:seenLines = $lines.Count
        }
    }
}

$exitCode = 0
$cleanupFailed = $false
function Invoke-Cleanup([scriptblock]$operation) {
    try {
        & $operation
    } catch {
        $script:cleanupFailed = $true
        Write-Warning $_.Exception.Message
    }
}

try {
    New-Item -ItemType Directory -Path $policyDir | Out-Null
    $policyDirCreated = $true
    New-Item -ItemType Directory -Path $stage | Out-Null
    $stageCreated = $true

    Invoke-Checked 'net.exe' @('user', $userName, $password, '/add', '/y') 'net user /add'
    $userCreated = $true

    $ntAccount = New-Object System.Security.Principal.NTAccount($userName)
    $userSid = $ntAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value

    $adminsOut = @(& net.exe localgroup Administrators)
    if ($LASTEXITCODE -ne 0) {
        throw "FAIL: net localgroup Administrators failed with exit code $LASTEXITCODE"
    }
    foreach ($line in $adminsOut) {
        if ($line.Trim() -ieq $userName) {
            throw "FAIL: ephemeral user $userName is unexpectedly in Administrators"
        }
    }

    Invoke-Checked 'secedit.exe' @('/export', '/areas', 'USER_RIGHTS', '/cfg', $origInf) 'secedit /export'
    $infLines = [System.IO.File]::ReadAllLines($origInf, [System.Text.Encoding]::Unicode)
    foreach ($line in $infLines) {
        if ($line -match '^\s*SeBatchLogonRight\s*=\s*(.*)$') {
            $origBatchValue = $Matches[1].Trim()
            break
        }
    }
    if ($origBatchValue -ne '') {
        $newBatchValue = "$origBatchValue,*$userSid"
    } else {
        $newBatchValue = "*$userSid"
    }
    Write-MinimalBatchInf -path $grantInf -value $newBatchValue
    Write-MinimalBatchInf -path $restoreInf -value $origBatchValue
    $policyModified = $true
    Invoke-Checked 'secedit.exe' @('/configure', '/db', $seceditDb, '/cfg', $grantInf, '/areas', 'USER_RIGHTS') 'secedit /configure (grant)'

    $binDir = Join-Path $stage 'bin'
    $homeDir = Join-Path $stage 'home'
    $tmpDir = Join-Path $stage 'tmp'
    $workDir = Join-Path $stage 'work'
    $localAppData = Join-Path $stage 'localappdata'
    $fixturesDir = Join-Path $stage 'fixtures'
    $foreignDir = Join-Path $fixturesDir 'foreign-dir'
    $roDir = Join-Path $fixturesDir 'ro-dir'
    $stickyDir = Join-Path $fixturesDir 'sticky-dir'
    $foreignFile = Join-Path $foreignDir 'state.json'
    $roFile = Join-Path $roDir 'sentinel.json'

    foreach ($dir in @($binDir, $homeDir, $tmpDir, $workDir, $localAppData, $runLogs, $fixturesDir, $foreignDir, $roDir, $stickyDir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
    }

    $stagedBin = Join-Path $binDir $binName
    $stagedTestBin = Join-Path $binDir 'unpriv-test.exe'
    Copy-Item -LiteralPath $binAbs -Destination $stagedBin -Force
    Copy-Item -LiteralPath $testBinAbs -Destination $stagedTestBin -Force

    [System.IO.File]::WriteAllText($foreignFile, "{`"foreign`":`"sentinel`"}`n", $utf8NoBom)
    [System.IO.File]::WriteAllText($roFile, "{`"ro`":`"sentinel`"}`n", $utf8NoBom)

    Invoke-Checked 'icacls.exe' @($stage, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*$($userSid):RX") 'icacls stage'
    Invoke-Checked 'icacls.exe' @($binDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*$($userSid):(OI)(CI)RX") 'icacls bin'
    Invoke-Checked 'icacls.exe' @($stagedBin, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', "*$($userSid):RX") 'icacls bin exe'
    Invoke-Checked 'icacls.exe' @($stagedTestBin, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', "*$($userSid):RX") 'icacls test exe'

    foreach ($privDir in @($homeDir, $tmpDir, $workDir, $localAppData, $runLogs)) {
        Invoke-Checked 'icacls.exe' @($privDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*$($userSid):(OI)(CI)F") "icacls $privDir"
    }

    Invoke-Checked 'icacls.exe' @($fixturesDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*$($userSid):RX") 'icacls fixtures'
    Invoke-Checked 'icacls.exe' @($foreignDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*$($userSid):(OI)(CI)RX") 'icacls foreign-dir'
    Invoke-Checked 'icacls.exe' @($foreignFile, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F') 'icacls foreign-dir/state.json'
    Invoke-Checked 'icacls.exe' @($roDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*$($userSid):(OI)(CI)RX", '/deny', "*$($userSid):(OI)(CI)W") 'icacls ro-dir'
    Invoke-Checked 'icacls.exe' @($roFile, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', "*$($userSid):R") 'icacls ro-dir/sentinel.json'
    Invoke-Checked 'icacls.exe' @($stickyDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "*$($userSid):(OI)(CI)RX", '/deny', "*$($userSid):(OI)(CI)W") 'icacls sticky-dir'

    $sysRoot = $env:SystemRoot
    if (-not $sysRoot) {
        $sysRoot = 'C:\Windows'
    }
    $pathEntries = @(
        (Join-Path $sysRoot 'System32'),
        $sysRoot,
        (Join-Path $sysRoot 'System32\Wbem'),
        (Join-Path $sysRoot 'System32\WindowsPowerShell\v1.0')
    )
    $pyEnvLine = ''
    $pyVar = [System.Environment]::GetEnvironmentVariable("${EnvPrefix}_TEST_PYTHON")
    if ($pyVar) {
        $pyEnvLine = "set `"${EnvPrefix}_TEST_PYTHON=$pyVar`""
        if ([System.IO.Path]::IsPathRooted($pyVar)) {
            $pyDir = [System.IO.Path]::GetDirectoryName($pyVar)
            if ($pyDir -and ($pathEntries -notcontains $pyDir)) {
                $pathEntries += $pyDir
            }
        }
    } else {
        $pyCmd = Get-Command python.exe -ErrorAction SilentlyContinue
        if ($pyCmd -and $pyCmd.Definition -and [System.IO.Path]::IsPathRooted($pyCmd.Definition)) {
            $pyDir = [System.IO.Path]::GetDirectoryName($pyCmd.Definition)
            if ($pyDir -and ($pathEntries -notcontains $pyDir)) {
                $pathEntries += $pyDir
            }
        }
    }
    $runPath = $pathEntries -join ';'

    $cmdLines = @(
        '@echo off',
        "set `"HOME=$homeDir`"",
        "set `"USERPROFILE=$homeDir`"",
        "set `"LOCALAPPDATA=$localAppData`"",
        "set `"TEMP=$tmpDir`"",
        "set `"TMP=$tmpDir`"",
        "set `"PATH=$runPath`"",
        "set `"${EnvPrefix}_UNPRIV_BIN=$stagedBin`"",
        "set `"${EnvPrefix}_UNPRIV_USER=$userName`"",
        "set `"${EnvPrefix}_UNPRIV_WORK_DIR=$workDir`"",
        "set `"${EnvPrefix}_UNPRIV_FOREIGN_DIR=$foreignDir`"",
        "set `"${EnvPrefix}_UNPRIV_FOREIGN_FILE=$foreignFile`"",
        "set `"${EnvPrefix}_UNPRIV_RO_DIR=$roDir`"",
        "set `"${EnvPrefix}_UNPRIV_STICKY_DIR=$stickyDir`"",
        $pyEnvLine,
        "cd /d `"$workDir`"",
        "`"$stagedTestBin`" --test-threads=1 --nocapture > `"$outLog`" 2>&1",
        'set "rc=%ERRORLEVEL%"',
        ">`"$exitTmp`" echo %rc%",
        "move /Y `"$exitTmp`" `"$exitFile`" >nul"
    )
    [System.IO.File]::WriteAllText($cmdPath, (($cmdLines -join "`r`n") + "`r`n"), (New-Object System.Text.ASCIIEncoding))
    Invoke-Checked 'icacls.exe' @($cmdPath, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', "*$($userSid):RX") 'icacls run.cmd'

    Invoke-Checked 'schtasks.exe' @('/create', '/tn', $taskName, '/tr', $cmdPath, '/sc', 'once', '/st', '00:00', '/ru', $userName, '/rp', $password, '/f') 'schtasks /create'
    $taskCreated = $true
    Invoke-Checked 'schtasks.exe' @('/run', '/tn', $taskName) 'schtasks /run'

    for ($waited = 0; ($waited -lt 300) -and (-not (Test-Path -LiteralPath $exitFile)); $waited += 2) {
        Stream-Output
        Start-Sleep -Seconds 2
    }
    $timedOut = -not (Test-Path -LiteralPath $exitFile)
    if ($timedOut) {
        Invoke-Cleanup {
            $ErrorActionPreference = 'SilentlyContinue'
            & taskkill.exe /F /T /FI $userFilter /IM unpriv-test.exe 2>&1 | Out-Null
        }
    }
    Stream-Output

    if ($logAbs -ne '' -and (Test-Path -LiteralPath $outLog)) {
        Copy-Item -LiteralPath $outLog -Destination $logAbs -Force
    }

    if ($timedOut) {
        throw "FAIL: unprivileged scheduled task did not finish within 300s"
    }

    $exitText = [System.IO.File]::ReadAllText($exitFile)
    $rc = 0
    if (($exitText -notmatch '\A(-?[0-9]+)\r?\n\z') -or (-not [int]::TryParse($Matches[1], [ref]$rc))) {
        throw "FAIL: invalid exit code in $exitFile"
    }
    if ($rc -ne 0) {
        throw "FAIL: unprivileged Windows run exited with code $rc"
    }

    $allLines = @(Get-Content -LiteralPath $outLog -ErrorAction SilentlyContinue)
    $passedCount = -1
    $sawFailed = $false
    foreach ($line in $allLines) {
        if ($line -match '^test result: FAILED\.') {
            $sawFailed = $true
        }
        if ($line -match '^test result: ok\. ([0-9]+) passed; 0 failed; 0 ignored;') {
            $passedCount = [int]$Matches[1]
        }
    }
    if ($sawFailed) {
        throw "FAIL: unprivileged Windows test output reported FAILED"
    }
    if ($passedCount -lt $MinPassed) {
        throw "FAIL: expected at least $MinPassed passed unprivileged tests, got $passedCount"
    }
} catch {
    Write-Output $_.Exception.Message
    $exitCode = 1
} finally {
    if ($taskCreated) {
        Invoke-Cleanup {
            $ErrorActionPreference = 'SilentlyContinue'
            & schtasks.exe /end /tn $taskName 2>&1 | Out-Null
        }
        Invoke-Cleanup {
            Invoke-Checked 'schtasks.exe' @('/delete', '/tn', $taskName, '/f') 'schtasks /delete'
        }
    }
    if ($userCreated) {
        Invoke-Cleanup {
            $ErrorActionPreference = 'SilentlyContinue'
            & taskkill.exe /F /FI $userFilter 2>&1 | Out-Null
        }
    }
    if ($policyModified) {
        Invoke-Cleanup {
            Invoke-Checked 'secedit.exe' @('/configure', '/db', $seceditDb, '/cfg', $restoreInf, '/areas', 'USER_RIGHTS') 'secedit /configure (restore)'
        }
    }
    if ($stageCreated) {
        Invoke-Cleanup { Remove-Item -LiteralPath $stage -Recurse -Force }
        if (Test-Path -LiteralPath $stage) {
            $cleanupFailed = $true
            Write-Warning "FAIL: staging directory $stage still exists"
        }
    }
    if ($policyDirCreated) {
        Invoke-Cleanup { Remove-Item -LiteralPath $policyDir -Recurse -Force }
    }
    if ($userCreated) {
        Invoke-Cleanup {
            Invoke-Checked 'net.exe' @('user', $userName, '/delete') "delete $userName"
            $ErrorActionPreference = 'SilentlyContinue'
            & net.exe user $userName 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $script:cleanupFailed = $true
                Write-Warning "FAIL: user $userName still exists after delete"
            }
            $global:LASTEXITCODE = 0
        }
    }
}
if ($cleanupFailed) {
    Write-Output "FAIL: unprivileged Windows cleanup failed for $userName"
    $exitCode = 1
}
if ($exitCode -ne 0) {
    Write-Output "FAIL: unprivileged Windows contract failed (exit $exitCode)"
    exit $exitCode
}
Write-Output "PASS: unprivileged Windows contract tests passed as $userName"
exit 0
