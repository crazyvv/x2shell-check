#requires -Version 5.1
# Replay a pinned Microsoft installer as bytes only. No network calls or setup execution.
param([Parameter(Mandatory)][string]$ExePath)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:NEMES_CAB_TEST_REQUESTED -ne 'true' -or
    $env:NEMESIIS_RUNNER -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or !$env:RUNNER_TEMP -or
    $PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'This fixture requires an explicit test_cab dispatch on main on a GitHub-hosted Windows runner.'
}
$sha='5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A'
if ([IO.Path]::GetExtension($ExePath) -ne '.exe' -or (Get-Item -LiteralPath $ExePath).Length -ne 105534808 -or
    (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash -cne $sha) { throw 'Unexpected KB5138063 fixture.' }

$root=Join-Path $env:RUNNER_TEMP ('nemes-exe-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($root)
try {
    $copy=Join-Path $root 'check-nemesiis.ps1'
    [IO.File]::Copy((Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1'),$copy)
    . $copy
    $fixture=@{File=$ExePath;Gets=0}
    $machine=@{Elevated=$true;ProductType=1;Build=28000;Decision=@{Plan=@{MissingKBs='KB5138063'}}}
    $csv=Join-Path $root 'oss-packages.csv'
    [IO.File]::WriteAllText($csv,"KB,Arch,URL,URL2`r`nKB5138063,x64,https://10.1.2.3/setup.EXE,")
    function Test-NemesX64 { $true }
    function Get-PackageStates($KBs) { @{KB5138063='ABSENT'} }
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,[IO.Stream]$Destination,[long]$Size,
        [switch]$SkipCertificateCheck,[switch]$Oss,[long]$RangeStart,[long]$RangeEnd) {
        $fixture.Gets++
        if (!$Oss -or $SkipCertificateCheck -or $PinnedIp -or $Origin+$Path -cne 'https://10.1.2.3/setup.EXE' -or
            $Size -ne 105534808 -or $RangeStart -or $RangeEnd -or $Destination.Position -or
            [IO.Path]::GetExtension($Destination.Name) -ceq '.exe') { throw 'Unexpected EXE request or staging path.' }
        $inputFile=[IO.File]::OpenRead($fixture.File)
        try { $inputFile.CopyTo($Destination) } finally { $inputFile.Dispose() }
    }
    # Exercise the real hash, PE header and Microsoft signature checks on both
    # the temporary non-executable and the hash-named final file.
    foreach ($expected in 'VERIFIED','CACHED') {
        $result=Get-NemesDownloads $machine '' $root -OssCsv $csv
        Add-NemesPackageCommands $result
        $item=$result.Items[0]
        if ($result.State -cne 'READY' -or $item.State -cne $expected -or $item.PackageType -cne 'EXE' -or
            $item.File -cne ($sha+'.exe') -or $item.PrecheckCommand -notmatch 'Get-FileHash' -or
            $item.InstallCommand -cne ("& '"+(Join-Path $result.Directory $item.File).Replace("'","''")+"'") -or
            $fixture.Gets -ne 1) {
            throw "KB5138063 OSS $expected failed. State $($item.State) $($item.TransferDiagnostic.Code) $($item.TransferDiagnostic.NativeCode)"
        }
    }
    $offline=Get-NemesLocalPackages $machine $ExePath $root
    if ($offline.State -cne 'READY' -or $offline.LocalChecks[0].Scope -cne 'IMPORTED' -or
        $offline.Items[0].State -cne 'CACHED' -or $offline.Items[0].File -cne ($sha+'.exe') -or $fixture.Gets -ne 1) {
        throw 'KB5138063 offline verification failed.'
    }
    Write-Host 'PASS  PowerShell KB5138063 EXE transfer, Microsoft signature, PE, offline verification and cache. No installer executed.'
} finally {
    [IO.Directory]::Delete($root,$true)
}
