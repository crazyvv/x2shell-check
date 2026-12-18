#requires -Version 5.1
# Optional GitHub-hosted check. Fetch pinned Microsoft files, never contact WSUS or install updates.
# 仅用于手动触发的 GitHub 托管测试。只读取固定的微软样本，不连接 WSUS，不安装补丁。
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:NEMES_CAB_TEST_REQUESTED -ne 'true' -or
    $env:NEMESIIS_RUNNER -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or !$env:RUNNER_TEMP -or
    $PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'This fixture requires an explicit test_cab dispatch on main on a GitHub-hosted Windows runner.'
}
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')

function Save-PinnedMicrosoftSample([string]$Path,[switch]$DotNet35) {
    if ($DotNet35) {
        $uri='https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/949f6a2c-8202-4802-aa9f-d48c114b34e7/public/dotnet35setup_898f7f3a4af771eae8ebd8b24fdbaa28d6ebb20b.exe'
        $length=105534808
        $sha256='5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A'
    } else {
        $uri='https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/51f1bd05-8077-4c13-910d-ec8425783132/public/windows11.0-kb5137299-x64-ndp481_39076c826f79cf5f914c7765254f17ee244de294.msu'
        $length=106604901
        $sha256='CE24BA9600F2CBE80ECFB77F62B7ACE19F65B5FA4AFC8C0B93C26909716FB111'
    }
    $request=[Net.HttpWebRequest]::CreateHttp($uri)
    $request.AllowAutoRedirect=$false
    $request.Proxy=$null
    $request.UseDefaultCredentials=$false
    $request.MaximumResponseHeadersLength=32
    $request.Timeout=90000
    $request.ReadWriteTimeout=30000
    $response=$source=$outputFile=$null
    try {
        $response=$request.GetResponse()
        if ([int]$response.StatusCode -ne 200 -or $response.ContentLength -ne $length -or
            $response.Headers['Transfer-Encoding'] -or $response.ContentEncoding -or $response.Headers['Content-Range']) {
            throw 'Unexpected sample status, length or encoding.'
        }
        $source=$response.GetResponseStream()
        $outputFile=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $block=[byte[]]::new(1MB)
        while (($n=$source.Read($block,0,$block.Length)) -gt 0) {
            if ($outputFile.Position+$n -gt $length) { throw 'Oversized sample.' }
            $outputFile.Write($block,0,$n)
        }
        if ($outputFile.Position -ne $length) { throw 'Incomplete sample.' }
    } finally {
        if ($outputFile) { $outputFile.Dispose() }
        if ($source) { $source.Dispose() }
        if ($response) { $response.Dispose() }
    }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -cne $sha256) {
        throw 'Microsoft sample hash mismatch.'
    }
}

# Replace only the connection. Keep the production HTTP parser, recovery, file, digest and trust checks.
# 仅替换连接。HTTP 解析、断点续传、落盘、摘要、签名和缓存检查都使用实际代码。
function Test-LocalCabTransfer([string]$CabPath,[string]$Directory,[string]$CabSha256,[string]$CabSha1,
    [switch]$Resume,[switch]$Tamper) {
    $fixture=@{Path=$CabPath;Gets=0;Bytes=0L;Resume=$Resume;Tamper=$Tamper;
        Url='https://wsus.example.invalid:8531/Content/6A/fixture.cab'}
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,[IO.Stream]$Destination,[long]$Size,$SoapAction,$Xml,
        [switch]$SkipCertificateCheck,[Diagnostics.Stopwatch]$PackageClock,[long]$RangeStart=0,[long]$RangeEnd=0) {
        $fixture.Gets++
        if ($Origin+$Path -cne $fixture.Url -or $PinnedIp -cne '10.20.30.40' -or $Size -ne 106487352 -or
            $SoapAction -or $null -ne $Xml -or $SkipCertificateCheck -or !$PackageClock -or
            $Destination.Position -ne $fixture.Bytes -or $Destination.Length -ne $fixture.Bytes) {
            throw 'Unexpected GET or file position.'
        }
        if ($fixture.Gets -eq 1) {
            if ($RangeStart -or $RangeEnd) { throw 'First GET must request the complete CAB.' }
            $fixture.Clock=$PackageClock
            $length=if ($fixture.Resume) { 31911097L } else { $Size }
            $header="HTTP/1.1 200 OK`r`nContent-Length: $Size`r`n`r`n"
        } else {
            if (!$fixture.Resume -or ![object]::ReferenceEquals($fixture.Clock,$PackageClock) -or
                $RangeStart -ne $fixture.Bytes -or $RangeEnd -ne ([Math]::Min($Size,$fixture.Bytes+8MB)-1L)) {
                throw 'Range must continue at the exact next byte for up to 8 MiB.'
            }
            $length=$RangeEnd-$RangeStart+1L
            $header="HTTP/1.1 206 Partial Content`r`nContent-Range: bytes $RangeStart-$RangeEnd/$Size`r`nContent-Length: $length`r`n`r`n"
        }
        $prefix=[Text.Encoding]::ASCII.GetBytes($header)
        $payload=[byte[]]::new($prefix.Length+$length)
        $prefix.CopyTo($payload,0)
        $stream=[IO.File]::OpenRead($fixture.Path)
        try {
            $stream.Position=$RangeStart
            $offset=$prefix.Length
            while ($offset -lt $payload.Length) {
                $n=$stream.Read($payload,$offset,$payload.Length-$offset)
                if (!$n) { throw 'Short local CAB fixture.' }
                $offset+=$n
            }
        } finally { $stream.Dispose() }
        # Corrupt just the final reply, without modifying the pinned source file.
        if ($fixture.Tamper -and $RangeEnd -eq $Size-1L) { $payload[-1]=$payload[-1] -bxor 1 }
        $reply=[IO.MemoryStream]::new($payload,$false)
        try {
            if ($fixture.Resume -and $fixture.Gets -eq 1) {
                # The first 200 advertises the full length. Reset only after its 31,911,097 bytes
                # have reached the parser so that the production code records the Receive phase.
                Add-Member -InputObject $reply -MemberType ScriptMethod -Name ReadAsync -Force -Value {
                    param($buffer,$offset,$count)
                    if ($this.Position -eq $this.Length) { throw [Net.Sockets.SocketException]::new(10054) }
                    return $this.PSBase.ReadAsync($buffer,$offset,$count)
                }
            }
            $fixture.Bytes+=$length
            Read-NemesResponse $reply $Destination $Size $PackageClock -GetStartMs $PackageClock.ElapsedMilliseconds -RangeStart $RangeStart -RangeEnd $RangeEnd
        } catch {
            if ($fixture.Resume -and $fixture.Gets -eq 1) {
                # An ordinary EOF is also recoverable. Ensure this case exercised the socket error.
                $cause=$_.Exception.GetBaseException()
                if ($_.Exception.Data['NemesPhase'] -cne 'Receive' -or $Destination.Position -ne 31911097 -or
                    $cause -isnot [Net.Sockets.SocketException] -or $cause.SocketErrorCode -ne [Net.Sockets.SocketError]::ConnectionReset) {
                    throw 'Expected a receive-side connection reset at byte 31911097.'
                }
            }
            throw
        } finally { $reply.Dispose() }
    }
    $gets=if ($Resume) { 10 } else { 1 }
    $states=if ($Tamper) { 'HASH_ERROR' } else { 'VERIFIED','CACHED' }
    foreach ($expected in $states) {
        $result=Invoke-NemesTransfer $Directory $fixture.Url $CabSha256 106487352 '10.20.30.40' $CabSha1 -Cab
        $detail=$result.TransferDiagnostic
        if ($result.State -cne $expected -or $fixture.Gets -ne $gets -or $fixture.Bytes -ne 106487352) {
            throw "PowerShell CAB expected $expected, got $($result.State). GETs $($fixture.Gets), bytes $($fixture.Bytes). Stage $($detail.Stage), code $($detail.Code), native $($detail.NativeCode)."
        }
        if ($Tamper) {
            if ($result.File -or $result.SHA256 -or $detail.Code -cne 'HASH_MISMATCH' -or
                $detail.GetAttempts -ne 10 -or $detail.RangeRequests -ne 9 -or $detail.ReceivedBytes -ne 106487352 -or
                [IO.Directory]::GetFiles($Directory).Length) { throw 'Tampered resumed CAB was not rejected cleanly.' }
        } elseif ($result.SHA256 -cne $CabSha256 -or $result.File -cne ($CabSha256+'.cab') -or
            (Get-Item -LiteralPath (Join-Path $Directory $result.File)).Length -ne 106487352) {
            throw 'Published CAB filename, digest or length mismatch.'
        }
    }
    Write-Host "PowerShell CAB $($states -join ', ') / $gets GETs, $($fixture.Bytes) bytes, no installation"
}

# Keep the pinned source and real WinTrust path. Only simulate the target
# OS and inventory so that a Server runner can exercise the Win11 CAB plan.
function Test-OfflineCabImport([string]$CabPath,[string]$Parent,[string]$Sha) {
    $copy=Join-Path $Parent 'check-nemesiis.ps1'
    [IO.File]::Copy((Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1'),$copy)
    . $copy
    function Get-PackageStates($KBs) { @{KB5137299='ABSENT'} }
    function Receive-NemesPackage { throw 'Offline verification must not use transport.' }
    $fixtureHost=@{Elevated=$true;ProductType=1;Build=26300;Decision=@{Plan=@{MissingKBs='KB5137299'}}}
    foreach ($expected in 'VERIFIED','CACHED') {
        $output=Get-NemesLocalPackages $fixtureHost $CabPath $Parent
        Add-NemesPackageCommands $output
        $item=$output.Items[0]
        if ($output.State -cne 'READY' -or $output.Source -cne 'Local' -or $output.LocalChecks[0].Scope -cne 'IMPORTED' -or
            $item.State -cne $expected -or $item.KB -cne 'KB5137299' -or $item.PackageType -cne 'CAB' -or
            $item.File -cne ($Sha+'.cab') -or $item.PrecheckCommand -notmatch 'Get-PackageInfo' -or
            $item.InstallCommand -notmatch 'NoRestart') { throw "PowerShell offline CAB import failed at $expected." }
    }
    Write-Host 'PowerShell offline CAB verified, imported and rechecked. Manual commands were not executed.'
}

$root=Join-Path (Resolve-LocalPath $env:RUNNER_TEMP) ('nemes-cab-'+[guid]::NewGuid().ToString('N'))
$msu=Join-Path $root 'KB5137299.msu'
$name='Windows11.0-KB5137299-x64-NDP481.cab'
$cab=Join-Path $root $name
$cabSha256='8D24EB435883469C0BF203FD992C9F7AAA786E4DB3883414D94B21434129FF08'
$cabSha1='3713B1ADD8E422F548A8AD47E75862B49760C06A'
[void][IO.Directory]::CreateDirectory($root)
try {
    Save-PinnedMicrosoftSample $msu
    & (Join-Path ([Environment]::SystemDirectory) 'expand.exe') $msu "-F:$name" $root | Out-Null
    if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $cab).Length -ne 106487352 -or
        (Get-FileHash -LiteralPath $cab -Algorithm SHA256).Hash -cne $cabSha256 -or
        (Get-FileHash -LiteralPath $cab -Algorithm SHA1).Hash -cne $cabSha1) { throw 'Extracted CAB mismatch.' }

    # After validating the sample, run both engines even when one test fails.
    $psFailure=$null
    try {
        $offline=Join-Path $root 'Offline'
        [void][IO.Directory]::CreateDirectory($offline)
        Test-OfflineCabImport $cab $offline $cabSha256
        Test-LocalCabTransfer $cab (Join-Path $root 'Packages') $cabSha256 $cabSha1
        Test-LocalCabTransfer $cab (Join-Path $root 'Resumed') $cabSha256 $cabSha1 -Resume
        Test-LocalCabTransfer $cab (Join-Path $root 'Tampered') $cabSha256 $cabSha1 -Resume -Tamper
    }
    catch {
        $psFailure=$_
        Write-Warning $psFailure.Exception.Message
    }
    $env:NEMES_TEST_CAB=$cab
    try {
        $lines=@(& cargo test --offline --locked --bin x2shell-check kb5137299_real_cab_ -- --ignored --nocapture)
        $lines | Write-Host
        if ($LASTEXITCODE -ne 0 -or !($lines -match '^test result: ok\. 2 passed;')) { throw 'Rust CAB verification failed or did not run.' }
    } catch {
        if (!$psFailure) { throw }
        Write-Warning $_.Exception.Message
    }
    if ($psFailure) { throw $psFailure }

    # Read only as data. Never launch or extract the installer.
    $sample=Join-Path $root 'KB5138063.part'
    Save-PinnedMicrosoftSample $sample -DotNet35
    $env:NEMES_TEST_EXE=Join-Path $root 'KB5138063.exe'
    [IO.File]::Move($sample,$env:NEMES_TEST_EXE)
    & (Join-Path $PSScriptRoot 'nemes-exe-fixture.ps1') -ExePath $env:NEMES_TEST_EXE
    $lines=@(& cargo test --offline --locked --bin x2shell-check kb5138063_real_exe_ -- --ignored --nocapture)
    $lines | Write-Host
    if ($LASTEXITCODE -ne 0 -or !($lines -match '^test result: ok\. 2 passed;')) { throw 'Rust EXE verification failed or did not run.' }

    # Repeat native transfer tests in fresh processes. Keep unsigned and signed
    # cases in the same suite to catch provider startup races under concurrency.
    for ($pass=1; $pass -le 5; $pass++) {
        $checks=@(& cargo test --offline --locked --bin x2shell-check nemes_local::transfer::tests -- --test-threads=4)
        if ($LASTEXITCODE -ne 0 -or !($checks -match '^test result: ok\. [1-9][0-9]* passed;')) {
            $checks | Write-Host
            throw "Native transfer regression failed on pass $pass."
        }
    }
    Write-Host 'Native transfer checks passed in five fresh processes.'
} finally {
    $env:NEMES_TEST_EXE=$null
    $env:NEMES_TEST_CAB=$null
    [IO.Directory]::Delete($root,$true)
}
