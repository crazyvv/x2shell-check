#requires -Version 5.1
# Optional GitHub-hosted check. Fetch one pinned Microsoft file, never contact WSUS or install updates.
# 仅用于手动触发的 GitHub 托管测试。只读取固定的微软样本，不连接 WSUS，不安装补丁。
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:NEMES_CAB_TEST_REQUESTED -ne 'true' -or
    $env:NEMESIIS_RUNNER -cne 'github-hosted' -or $env:RUNNER_OS -cne 'Windows' -or !$env:RUNNER_TEMP -or
    $PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'This fixture requires an explicit test_cab dispatch on main on a GitHub-hosted Windows runner.'
}
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')

function Save-PinnedMicrosoftSample([string]$Path) {
    $uri='https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/51f1bd05-8077-4c13-910d-ec8425783132/public/windows11.0-kb5137299-x64-ndp481_39076c826f79cf5f914c7765254f17ee244de294.msu'
    $length=106604901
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
            throw 'Unexpected MSU status, length or encoding.'
        }
        $source=$response.GetResponseStream()
        $outputFile=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $block=[byte[]]::new(1MB)
        while (($n=$source.Read($block,0,$block.Length)) -gt 0) {
            if ($outputFile.Position+$n -gt $length) { throw 'Oversized MSU.' }
            $outputFile.Write($block,0,$n)
        }
        if ($outputFile.Position -ne $length) { throw 'Incomplete MSU.' }
    } finally {
        if ($outputFile) { $outputFile.Dispose() }
        if ($source) { $source.Dispose() }
        if ($response) { $response.Dispose() }
    }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -cne 'CE24BA9600F2CBE80ECFB77F62B7ACE19F65B5FA4AFC8C0B93C26909716FB111') {
        throw 'MSU hash mismatch. Extraction refused.'
    }
}

# Substitute only the WSUS byte stream. Keep production digest, signature, file and cache checks.
# 只模拟 WSUS 文件输入。摘要、签名、落盘和缓存均走真实下载流程。
function Test-LocalCabTransfer([string]$CabPath,[string]$Directory,[string]$CabSha256,[string]$CabSha1) {
    $fixture=@{Path=$CabPath;Reads=0;Url='https://wsus.example.invalid:8531/Content/6A/fixture.cab'}
    function Invoke-NemesRequest { throw 'Unexpected network request.' }
    function Receive-NemesPackage($Url,$Destination,$Size,$PinnedIp,[switch]$SkipCertificateCheck) {
        $fixture.Reads++
        if ($fixture.Reads -ne 1 -or $Url -cne $fixture.Url -or $Size -ne 106487352) { throw 'Unexpected package read.' }
        $stream=[IO.File]::OpenRead($fixture.Path)
        try { $stream.CopyTo($Destination) } finally { $stream.Dispose() }
    }
    foreach ($expected in 'VERIFIED','CACHED') {
        $result=Invoke-NemesTransfer $Directory $fixture.Url $cabSha256 106487352 '10.20.30.40' $cabSha1 -Cab
        if ($result.State -cne $expected -or $fixture.Reads -ne 1 -or $result.SHA256 -cne $cabSha256 -or
            $result.File -cne ($cabSha256+'.cab') -or ![IO.File]::Exists((Join-Path $Directory $result.File))) {
            $detail=$result.TransferDiagnostic
            throw "PowerShell CAB expected $expected, got $($result.State). Stage $($detail.Stage), code $($detail.Code), native $($detail.NativeCode)."
        }
    }
    Write-Host 'PowerShell CAB: VERIFIED, CACHED (one local read)'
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
    try { Test-LocalCabTransfer $cab (Join-Path $root 'Packages') $cabSha256 $cabSha1 }
    catch {
        $psFailure=$_
        Write-Warning $psFailure.Exception.Message
    }
    $env:NEMES_TEST_CAB=$cab
    try {
        $lines=@(& cargo test --offline --locked --bin x2shell-check kb5137299_real_cab_transfer -- --ignored --nocapture)
        $lines | Write-Host
        if ($LASTEXITCODE -ne 0 -or !($lines -match '^test result: ok\. 1 passed;')) { throw 'Rust CAB verification failed or did not run.' }
    } catch {
        if (!$psFailure) { throw }
        Write-Warning $_.Exception.Message
    }
    if ($psFailure) { throw $psFailure }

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
    $env:NEMES_TEST_CAB=$null
    [IO.Directory]::Delete($root,$true)
}
