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
$service=Get-Service -Name WinDefend -ErrorAction SilentlyContinue
if (!$service -or $service.Status -ne 'Running') { throw 'Defender unavailable. No scan was performed.' }
$status=Get-MpComputerStatus
if (!$status.AMServiceEnabled -or !$status.AntivirusEnabled) { throw 'Defender antivirus is inactive.' }
# Update security intelligence only on this disposable runner, using its existing policy.
if ($status.AntivirusSignatureAge -gt 0) {
    try { Update-MpSignature -ErrorAction Stop }
    catch { Write-Warning 'Intelligence refresh failed. Reporting the installed version.' }
    $status=Get-MpComputerStatus
}
Write-Host "Engine=$($status.AMEngineVersion) signature=$($status.AntivirusSignatureVersion) updated=$($status.AntivirusSignatureLastUpdated) realTime=$($status.RealTimeProtectionEnabled)"
$scanner=Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
if (!(Test-Path -LiteralPath $scanner -PathType Leaf)) { throw 'Microsoft Defender CLI unavailable.' }
$root=Join-Path $env:RUNNER_TEMP ('defender-check-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$log='Microsoft-Windows-Windows Defender/Operational'
$before=(Get-WinEvent -LogName $log -MaxEvents 1).RecordId
$hashes=@{}
function Confirm-File([string]$Path,[string]$Expected) {
    $digest=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "$([IO.Path]::GetFileName($Path)) SHA256 $digest"
    if ($Expected -and $digest -cne $Expected) { throw 'Release digest mismatch.' }
    $hashes[$Path]=$digest
}
try {
    if ($CandidateDirectory) {
        $archives=@(Get-ChildItem -LiteralPath $CandidateDirectory -File -Filter 'nemes-local-v*-windows-x86_64.zip')
        if ($archives.Count -ne 1) { throw 'Expected one build archive.' }
        $name=$archives[0].Name
        $expected=@{$name='';'check-nemesiis.ps1'=''}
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
    $unpacked=Join-Path $root 'unpacked'
    Expand-Archive -LiteralPath (Join-Path $root $name) -DestinationPath $unpacked
    Confirm-File (Join-Path $unpacked 'IIS-check.exe') $exeHash
    & $scanner -Scan -ScanType 3 -File $root
    if ($LASTEXITCODE -ne 0) { throw "Defender scan returned $LASTEXITCODE." }
    foreach ($file in $hashes.Keys) {
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hashes[$file]) {
            throw 'The scanned file changed or was quarantined.'
        }
    }
} finally {
    # A zero CLI status can also mean successful remediation. Check the event channel.
    Start-Sleep -Seconds 3
    $filter="*[System[(EventRecordID > $before) and (EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=1006 or EventID=1007 or EventID=1008)]]"
    $alerts=@()
    try { $alerts=@(Get-WinEvent -LogName $log -FilterXPath $filter -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    foreach ($event in $alerts) {
        $data=([xml]$event.ToXml()).Event.EventData.Data
        $threat=($data | Where-Object Name -eq 'Threat Name').'#text'
        $paths=($data | Where-Object Name -eq 'Path').'#text'
        $matched=@(@($expected.Keys) + @('IIS-check.exe') | Where-Object { [string]$paths -like "*$_*" })
        Write-Host "Defender EventID=$($event.Id) Threat=$threat ReleaseFiles=$($matched -join ',')"
    }
    if ($alerts.Count) { throw 'Defender alert during verification. Review the isolated runner results.' }
}
if (!$status.AntivirusSignatureVersion -or $status.AntivirusSignatureAge -gt 1) { throw 'Security intelligence is missing or stale.' }
Write-Host 'PASS  No alerts observed in this file scan. Runtime behavior and other policies are not covered.'
