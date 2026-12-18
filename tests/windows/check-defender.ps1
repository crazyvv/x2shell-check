#requires -Version 5.1
# CI only. Do not launch release artifacts, change settings, add exclusions or start services.
# 仅在一次性托管测试机检查发布件。不运行发布件，不修改策略、添加排除项或启动服务。
[CmdletBinding()]
param([string]$CandidateDirectory)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:NEMESIIS_RUNNER -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or !$env:RUNNER_TEMP -or
    ($env:RUNNER_ENVIRONMENT -and $env:RUNNER_ENVIRONMENT -ne 'github-hosted')) {
    throw 'This test requires a disposable GitHub-hosted Windows runner.'
}

function Assert-RunningDefender {
    $service=Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    if (!$service -or $service.Status -ne 'Running') {
        throw 'UNAVAILABLE  WinDefend is absent or not running. No service was started.'
    }
}

function Get-DefenderReadiness {
    Assert-RunningDefender
    try { $status=Get-MpComputerStatus -ErrorAction Stop }
    catch { Write-Warning "Defender status unavailable. $($_.Exception.Message)"; return }
    Write-Host "Engine=$($status.AMEngineVersion) signature=$($status.AntivirusSignatureVersion) updated=$($status.AntivirusSignatureLastUpdated) age=$($status.AntivirusSignatureAge) antivirus=$($status.AntivirusEnabled) realTime=$($status.RealTimeProtectionEnabled)"
    if ($status.AMServiceEnabled -and $status.AntivirusEnabled) { return $status }
}

function Test-DefenderReady($Status) {
    # A running service can report 0.0.0.0 and empty intelligence while provisioning.
    if (!$Status) { return $false }
    $engine=$Status.AMEngineVersion -as [version]
    $signature=$Status.AntivirusSignatureVersion -as [version]
    $updated=$Status.AntivirusSignatureLastUpdated -as [datetime]
    if (!$engine -or !$engine.Major -or !$signature -or !$signature.Major -or !$updated -or
        $Status.AntivirusSignatureAge -notin 0,1 -or $Status.DefenderSignaturesOutOfDate) { return $false }
    $age=[datetime]::UtcNow-$updated.ToUniversalTime()
    return ($age.TotalMinutes -ge -5 -and $age.TotalHours -le 48)
}

function Wait-DefenderReady {
    # Update intelligence only on this disposable runner, without changing its policy.
    # 默认源未能使引擎和病毒库就绪时，仅本次尝试微软 MMPC。
    $status=Get-DefenderReadiness
    for ($retry=0; !$status -and $retry -lt 4; $retry++) {
        Start-Sleep -Seconds 5
        $status=Get-DefenderReadiness
    }
    if (!$status) { throw 'UNAVAILABLE  Defender antivirus is inactive or its status cannot be read.' }
    foreach ($source in 'Default','MMPC') {
        if (Test-DefenderReady $status) { return }
        if ($status) {
            Assert-RunningDefender
            Write-Host "Refreshing Defender intelligence ($source)."
            $job=$null
            try {
                $options=@{AsJob=$true;ErrorAction='Stop'}
                if ($source -eq 'MMPC') { $options.UpdateSource='MMPC' }
                $job=Update-MpSignature @options
                if (!(Wait-Job -Job $job -Timeout 120)) { throw 'Update timed out.' }
                $null=Receive-Job -Job $job -ErrorAction Stop
            } catch { Write-Warning "Intelligence refresh ($source) failed. $($_.Exception.Message)" }
            finally { if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
        }
        for ($attempt=0; $attempt -lt 4; $attempt++) {
            Start-Sleep -Seconds 5
            $status=Get-DefenderReadiness
            if (Test-DefenderReady $status) { return }
        }
    }
    throw 'UNAVAILABLE  Defender did not report an active engine and recent security intelligence. No release files were copied or scanned.'
}

$legacy=$null
if ($CandidateDirectory) {
    $files=@(Get-ChildItem -LiteralPath $CandidateDirectory -File)
    if ($files.Name -cnotcontains 'check-nemesiis.ps1') { throw 'Missing candidate script.' }
    $modern=@($files | Where-Object Name -like 'nemes-local-v*-windows-x86_64.zip')
    $older=@($files | Where-Object Name -like 'nemes-local-v*-windows-legacy.zip')
    if ($modern.Count -ne 1 -or $older.Count -ne 1 -or
        $modern[0].Name -cnotmatch '^nemes-local-v([0-9]+\.[0-9]+\.[0-9]+)-windows-x86_64\.zip$') {
        throw 'Expected exactly one modern and one legacy release ZIP.'
    }
    $version=$Matches[1]
    $name=$modern[0].Name
    $legacy=$older[0].Name
    if ($legacy -cne "nemes-local-v$version-windows-legacy.zip") { throw 'Release ZIP versions disagree.' }
    $expected=@{$name='';$legacy='';'check-nemesiis.ps1'=''}
    $exeHash=''
} else {
    # Pinned to the independent packaging run 50204990075 at main 5556640.
    $name='nemes-local-v2.8.0-windows-x86_64.zip'
    $expected=@{
        $name='2e028ff582eb857fb87020c07566ec901779ebed980600b3e62536534f253b57'
        'check-nemesiis.ps1'='836e2c7aa677a33297b5b7f8544b1a61e22f163f217f02a3e97bfb263192640a'
    }
    $exeHash='469214b0452eb373e95ecf5d19c3dc104df50435f765307b4754ca9127487e29'
}

Wait-DefenderReady
$scanner=Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (!(Test-Path -LiteralPath $scanner -PathType Leaf)) { throw 'UNAVAILABLE  Microsoft Defender CLI unavailable.' }
$root=Join-Path $env:RUNNER_TEMP ('defender-check-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$log='Microsoft-Windows-Windows Defender/Operational'
try { $before=(Get-WinEvent -LogName $log -MaxEvents 1).RecordId }
catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw "UNAVAILABLE  Cannot read the Defender event channel. $_" }
    $before=0
}
$hashes=@{}
function Confirm-File([string]$Path,[string]$Expected,[string]$Label) {
    $digest=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if (!$Label) { $Label=[IO.Path]::GetFileName($Path) }
    Write-Host "$Label SHA256 $digest"
    if ($Expected -and $digest -cne $Expected) { throw 'Release digest mismatch.' }
    $hashes[$Path]=$digest
}
try {
    foreach ($file in $expected.Keys) {
        $path=Join-Path $root $file
        if ($CandidateDirectory) {
            Copy-Item -LiteralPath (Join-Path $CandidateDirectory $file) -Destination $path
        } else {
            $uri="https://github.com/crazyvv/x2shell-check/releases/download/nemes-local-v2.8.0/$file"
            Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $path
        }
        Confirm-File $path $expected[$file]
    }
    $unpacked=Join-Path $root 'modern'
    Expand-Archive -LiteralPath (Join-Path $root $name) -DestinationPath $unpacked
    Confirm-File (Join-Path $unpacked 'IIS-check.exe') $exeHash
    if ($legacy) {
        $script=Get-Content -LiteralPath (Join-Path $root 'check-nemesiis.ps1') -Raw -Encoding UTF8
        if ($script -cnotmatch "(?m)^\s*ToolVersion\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'" -or $Matches[1] -cne $version) {
            throw 'Script version does not match the candidate ZIPs.'
        }
        $legacyDir=Join-Path $root 'legacy'
        Expand-Archive -LiteralPath (Join-Path $root $legacy) -DestinationPath $legacyDir
        Confirm-File (Join-Path $legacyDir 'IIS-check.exe') '' 'Legacy EXE'
        Confirm-File (Join-Path $legacyDir 'IIS-check.exe.config') '' 'Legacy config'
        Confirm-File (Join-Path $legacyDir 'START-HERE.txt') '' 'Legacy guide'
    }
    Assert-RunningDefender
    $output=& $scanner -Scan -ScanType 3 -File $root
    $scanCode=$LASTEXITCODE
    $output | Write-Host
    if ($scanCode -ne 0) {
        if ($output -match '0x800106ba\b' -or !(Test-DefenderReady (Get-DefenderReadiness))) {
            throw "UNAVAILABLE  Defender engine unavailable during scan (exit $scanCode)."
        }
        throw "SCAN_FAILED  Defender CLI returned $scanCode. Inspect CLI output and event records."
    }
    foreach ($file in $hashes.Keys) {
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hashes[$file]) {
            throw 'SCAN_FAILED  A scanned release file changed or was quarantined.'
        }
    }
} finally {
    # A zero CLI status can also mean successful remediation. Check the event channel.
    Start-Sleep -Seconds 3
    $filter="*[System[(EventRecordID > $before) and (EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=1006 or EventID=1007 or EventID=1008)]]"
    $alerts=@()
    try { $alerts=@(Get-WinEvent -LogName $log -FilterXPath $filter -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw "SCAN_FAILED  Could not verify Defender events. $_" } }
    foreach ($alert in $alerts) {
        $data=([xml]$alert.ToXml()).Event.EventData.Data
        $threat=($data | Where-Object Name -eq 'Threat Name').'#text'
        $paths=($data | Where-Object Name -eq 'Path').'#text'
        $matched=@($expected.Keys | Where-Object { [string]$paths -like "*$_*" })
        if ([string]$paths -like '*\legacy\IIS-check.exe*') { $matched+='Legacy EXE' }
        elseif ([string]$paths -like '*IIS-check.exe*') { $matched+='IIS-check.exe' }
        Write-Host "Defender EventID=$($alert.Id) Threat=$threat ReleaseFiles=$($matched -join ',')"
    }
    if ($alerts.Count) { throw 'ALERT  Defender alert during verification. Review the isolated runner results.' }
}
Write-Host 'PASS  No alerts observed in this file scan. Runtime behavior and other policies are not covered.'
