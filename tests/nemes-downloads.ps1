#requires -Version 5.1
# Exercise the WSUS transport and cache without a live server, policies or elevation.
# 只用内存和临时目录测试 WSUS 传输与缓存，不联网、不修改策略，无需管理员权限。
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
function Assert-Download([bool]$Condition,[string]$Label) {
    if (!$Condition) { throw "Download test failed / 补丁下载测试失败 – $Label" }
}
function Get-TestDigest([byte[]]$Bytes,[switch]$Sha1) {
    $hash=if ($Sha1) { [Security.Cryptography.SHA1]::Create() } else { [Security.Cryptography.SHA256]::Create() }
    try { return [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','') }
    finally { $hash.Dispose() }
}

foreach ($fn in 'Invoke-NemesTransfer','Receive-NemesPackage','Invoke-NemesRequest','Invoke-NemesPost') {
    $code=(Get-Command $fn -CommandType Function).Definition
    Assert-Download ($code -notmatch 'Microsoft\.Update\.|\b(?:wusa|dism|usoclient|wuauclt)(?:\.exe)?\b|\b(?:Set|New|Remove)-ItemProperty\b|\.SetValue\(|\b(?:Start|Stop|Restart|Set)-Service\b|Restart-Computer') "$fn stays within its download role"
    Assert-Download ($code -notmatch 'ServicePointManager\]::\w+\s*=') "$fn leaves process-wide TLS and proxy defaults unchanged"
}

# Feed the HTTP parser synthetic bytes only. Chunked SOAP is allowed, packages require Content-Length.
# 使用内存字节验证 HTTP。允许 SOAP 分块响应，更新包必须带单一 Content-Length。
function Test-Response([string]$Expected,[string]$Header,[string]$Body='abc',[long]$Size=3,
    [switch]$Soap,[string]$Decoded=$Body) {
    $bytes=[Text.Encoding]::UTF8.GetBytes("$Header`r`n`r`n$Body")
    $source=[IO.MemoryStream]::new($bytes,$false)
    $destination=[IO.MemoryStream]::new()
    try {
        $state='OK'
        try { Read-NemesResponse $source $destination $Size ([Diagnostics.Stopwatch]::StartNew()) -Soap:$Soap }
        catch { $state=$_.Exception.Message }
        Assert-Download ($state -ceq $Expected) "HTTP expected $Expected, got $state ($Header)"
        if ($state -eq 'OK') {
            Assert-Download ([Text.Encoding]::UTF8.GetString($destination.ToArray()) -ceq $Decoded) 'complete response body'
        }
    } finally { $source.Dispose(); $destination.Dispose() }
}
$ok="HTTP/1.1 200 OK`r`nContent-Length: 3"
Test-Response OK $ok
Test-Response OK $ok -Size 0
Test-Response HASH_ERROR $ok 'ab'
Test-Response HASH_ERROR $ok 'abcd'
Test-Response HASH_ERROR "HTTP/1.1 200 OK`r`nContent-Length: 4"
Test-Response ACCESS_DENIED 'HTTP/1.1 401 Unauthorized'
Test-Response ACCESS_DENIED 'HTTP/1.0 403 Forbidden'
Test-Response MISSING 'HTTP/1.1 404 Not Found'
Test-Response MISSING 'HTTP/1.0 410 Gone'
Test-Response FAILED "HTTP/1.1 302 Found`r`nContent-Length: 3`r`nLocation: https://10.1.2.3/other.msu"
Test-Response FAILED 'HTTP/1.1 503 Service Unavailable'
Test-Response FAILED 'HTTP/1.1 200 OK' -Size 0
Test-Response FAILED "HTTP/1.1 200 OK`r`nContent-Length: 8589934593" -Size 0
foreach ($line in 'Content-Length: 3','Transfer-Encoding: chunked','Content-Encoding: gzip','Content-Range: bytes 0-2/3') {
    Test-Response FAILED "$ok`r`n$line"
    Test-Response FAILED "$ok`r`n$line" -Size 0 -Soap
}
$chunked="HTTP/1.1 200 OK`r`nTransfer-Encoding: chunked"
$chunks="3`r`n包`r`n2`r`n01`r`n0`r`n`r`n"
Test-Response FAILED $chunked $chunks -Size 0
Test-Response OK $ok -Size 0 -Soap
Test-Response OK $chunked $chunks -Size 0 -Soap -Decoded '包01'
$large='a'*64KB
Test-Response OK $chunked "10000`r`n$large`r`n0`r`n`r`n" -Size 0 -Soap -Decoded $large
Test-Response OK "HTTP/1.1 200 OK`r`nContent-Length: 65536" $large -Size 0
Test-Response FAILED $ok 'ab' -Size 0 -Soap
Test-Response FAILED 'HTTP/1.1 404 Not Found' -Size 0 -Soap
Test-Response FAILED "HTTP/1.1 200 OK`r`nContent-Length: 4194305" -Size 0 -Soap
Test-Response FAILED "$chunked`r`nTransfer-Encoding: chunked" $chunks -Size 0 -Soap
foreach ($bad in "0`r`n`r`n","1;ext`r`nx`r`n0`r`n`r`n","1`r`nx`r`n0`r`nTrailer: test`r`n`r`n",
    "1`r`nx`r`n","1`r`nx`n0`r`n`r`n","400001`r`n",($chunks+'extra')) {
    Test-Response FAILED $chunked $bad -Size 0 -Soap
}

# In-memory streams exercise both constructors without changing the process-wide TLS callback.
# 仅使用内存流，核对两种连接方式均不影响全局 TLS 设置。
$before=[Net.ServicePointManager]::ServerCertificateValidationCallback
foreach ($skip in $false,$true,$false) {
    $stream=New-NemesTlsStream ([IO.MemoryStream]::new()) -SkipCertificateCheck:$skip
    try { Assert-Download ($stream -is [Net.Security.SslStream]) 'isolated TLS stream' }
    finally { $stream.Dispose() }
    Assert-Download ([Object]::ReferenceEquals($before,[Net.ServicePointManager]::ServerCertificateValidationCallback)) 'no global TLS change'
}
function Test-WsusErrorResponse([int]$Status,[string]$Content,[string]$Expected) {
    $size=[Text.Encoding]::UTF8.GetByteCount($Content)
    $raw="HTTP/1.1 $Status secret`r`nContent-Length: $size`r`nSet-Cookie: secret`r`n`r`n$Content"
    $source=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($raw))
    $destination=[IO.MemoryStream]::new()
    $detail=$null
    try { Read-NemesResponse $source $destination 0 ([Diagnostics.Stopwatch]::StartNew()) -Soap }
    catch { $detail=Get-NemesQueryDiagnostic GetCookie $_.Exception $false }
    finally { $source.Dispose(); $destination.Dispose() }
    if ($Status -eq 302) {
        Assert-Download ($detail.Message -match '未跟随' -and $detail.MessageEn -match 'blocked') 'redirect guidance'
    }
    Assert-Download ($detail.Code -ceq $Expected -and ($detail | ConvertTo-Json) -notmatch 'secret') "safe HTTP $Status / $Expected"
}
$fault='<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring>secret</faultstring><detail><ErrorCode>ConfigChanged</ErrorCode></detail></s:Fault></s:Body></s:Envelope>'
foreach ($status in 302,401,403,404,503) { Test-WsusErrorResponse $status $fault "HTTP_$status" }
Test-WsusErrorResponse 500 $fault SOAP_ConfigChanged
Test-WsusErrorResponse 500 ($fault.Replace('ConfigChanged','secret')) SOAP_FAULT
Test-WsusErrorResponse 500 ($fault.Replace('ConfigChanged','ConfigChanged</ErrorCode><ErrorCode>secret')) HTTP_500
Test-WsusErrorResponse 500 '<html>secret</html>' HTTP_500
Test-WsusErrorResponse 500 ($fault.Replace('s:Fault','s:GetCookieResponse')) HTTP_500

# Stop at the network boundary and check that SOAP bytes and the pinned peer survive dispatch.
# 在传输边界用内存响应替换真实连接，核对 SOAP 字节与固定地址。
& {
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,$SoapAction,$Xml,[switch]$SkipCertificateCheck) {
        Assert-Download ($SkipCertificateCheck.IsPresent -eq [bool]$skip) 'per-call TLS option'
        Assert-Download ($Origin -ceq 'https://wsus.example.test:8531' -and $PinnedIp -ceq '10.1.2.3') 'preserve host and pinned IP'
        if ($SoapAction) {
            Assert-Download ($Path -ceq '/ClientWebService/client.asmx' -and $SoapAction -ceq $action -and
                !$Size -and $Xml -is [byte[]] -and ($Xml -join ',') -ceq '1,2,3') 'forward SOAP fields'
        } else {
            Assert-Download ($Path -ceq '/Content/01/file.msu' -and $Size -eq 2 -and $null -eq $Xml) 'package GET without SOAP fields'
        }
        $Destination.Write([byte[]](5,6),0,2)
    }
    $action='http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig'
    $skip=$false
    $reply=Invoke-NemesPost 'https://wsus.example.test:8531' '10.1.2.3' '/ClientWebService/client.asmx' $action ([byte[]](1,2,3))
    Assert-Download ($reply -is [byte[]] -and ($reply -join ',') -ceq '5,6') 'SOAP response returned as one byte array'
    $skip=$true
    $null=Invoke-NemesPost 'https://wsus.example.test:8531' '10.1.2.3' '/ClientWebService/client.asmx' $action ([byte[]](1,2,3)) -SkipCertificateCheck
    $stream=[IO.MemoryStream]::new()
    try {
        Receive-NemesPackage 'https://wsus.example.test:8531/Content/01/file.msu' $stream 2 '10.1.2.3' -SkipCertificateCheck
        Assert-Download (($stream.ToArray() -join ',') -ceq '5,6') 'package bytes streamed to destination'
    } finally { $stream.Dispose() }
}

function Test-DownloadTransfers {
    # Replace the network boundary. Keep the actual file creation, hashing and signature checks.
    # 只模拟传输，使用真实文件创建、哈希计算和签名检查逻辑。
    $payload=[Text.Encoding]::ASCII.GetBytes("MSCFsimulated WSUS package`n")
    $digest256=Get-TestDigest $payload
    $digest1=Get-TestDigest $payload -Sha1
    $url="https://10.1.2.3:8531/Content/$($digest1.Substring(38))/$digest1.msu"
    $cached=[IO.Path]::Combine($testPackages,"$digest256.msu")
    $traffic=@{Count=0; Checks=0; Mode='normal'}
    function Receive-NemesPackage($Url,$Destination,$Size,$PinnedIp) {
        $traffic.Count++
        if ($traffic.Mode -eq 'missing') { throw 'MISSING' }
        if ($traffic.Mode -eq 'forbidden') { throw 'ACCESS_DENIED' }
        if ($traffic.Mode -eq 'interrupted') { $Destination.WriteByte(1); throw 'synthetic read failure' }
        $Destination.Write($payload,0,$payload.Length)
    }
    function Test-Transfer($Expected,$Digest=$digest256,$Bytes=$payload.Length,$Identity='') {
        $outcome=Invoke-NemesTransfer $testPackages $url $Digest $Bytes '' $Identity
        Assert-Download ($outcome.State -ceq $Expected) "cache expected $Expected, got $($outcome.State)"
        if ($Expected -in 'CACHED','VERIFIED') {
            $name=$Digest.ToUpperInvariant()+'.msu'
            $file=[IO.Path]::Combine($testPackages,$name)
            Assert-Download ($outcome.File -ceq $name -and $outcome.SHA256 -ceq $digest256 -and
                (Get-TestDigest ([IO.File]::ReadAllBytes($file))) -ceq $digest256) 'filename, measured SHA-256 and saved bytes'
        } else { Assert-Download (!$outcome.File -and !$outcome.SHA256) 'invalid artifact is not advertised' }
    }
    Test-Transfer SIGNATURE_ERROR
    Test-Transfer FAILED '' $payload.Length $digest1
    Assert-Download (![IO.Directory]::GetFileSystemEntries($testPackages).Count) 'no unsigned artifacts retained'
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        # Invoke the compiled verifier directly as well. A failing Add-Type must not count as verification.
        [IO.File]::WriteAllBytes($cached,$payload)
        Assert-Download (![NemesIIS.OfflineTrust]::Verify($cached)) 'Windows trust provider rejects unsigned content'
        [IO.File]::Delete($cached)
        # Embedded signatures and catalog coverage vary across Windows releases.
        # Windows 版本不同，带嵌入签名的系统文件也可能不同。
        $trusted=$false
        foreach ($name in 'ntdll.dll','kernel32.dll','winload.efi','ntoskrnl.exe','wintrust.dll','WindowsPowerShell\v1.0\powershell.exe') {
            $systemFile=[IO.Path]::Combine([Environment]::SystemDirectory,$name)
            if ([IO.File]::Exists($systemFile) -and (Test-NemesMicrosoftSignature $systemFile)) {
                $trusted=$true
                break
            }
        }
        Assert-Download $trusted 'Windows trust provider accepts a Microsoft-signed system binary offline'
        Write-Host 'PASS  Windows signature checks / Windows 签名正反例测试通过'
    }
    & {
        function Test-NemesMicrosoftSignature($Path) {
            $traffic.Checks++
            return ($traffic.Mode -ne 'untrusted')
        }
        $before=$traffic.Count
        Test-Transfer FAILED '' $payload.Length $digest1
        Test-Transfer FAILED $digest256 0 $digest1
        Test-Transfer FAILED 'bad digest'
        Test-Transfer FAILED '' 0 'bad identity'
        Test-Transfer FAILED $digest256 (8GB+1)
        Assert-Download ($before -eq $traffic.Count) 'invalid metadata rejected before transfer'
        Test-Transfer HASH_ERROR ('a'*64)
        Test-Transfer HASH_ERROR $digest256 ($payload.Length+1)
        Test-Transfer HASH_ERROR $digest256 $payload.Length ('b'*40)
        Test-Transfer HASH_ERROR ('a'*64) $payload.Length $digest1
        $traffic.Mode='interrupted'
        Test-Transfer FAILED
        $traffic.Mode='forbidden'
        Test-Transfer ACCESS_DENIED
        $traffic.Mode='missing'
        Test-Transfer MISSING
        Assert-Download (!$traffic.Checks -and ![IO.Directory]::GetFileSystemEntries($testPackages).Count) 'integrity and transport failures discard partial files before trust checks'
        $traffic.Mode='normal'
        Test-Transfer VERIFIED $digest256.ToLowerInvariant() $payload.Length $digest1
        $before=$traffic.Count
        Test-Transfer CACHED
        Test-Transfer HASH_ERROR $digest256 $payload.Length ('b'*40)
        $traffic.Mode='untrusted'
        Test-Transfer SIGNATURE_ERROR
        Assert-Download ($traffic.Checks -eq 3) 'recheck signature on each valid cache hit'
        [IO.File]::WriteAllBytes($cached,[byte[]]::new($payload.Length))
        Test-Transfer HASH_ERROR
        Assert-Download ($traffic.Count -eq $before -and $traffic.Checks -eq 3 -and
            [IO.Directory]::GetFileSystemEntries($testPackages).Count -eq 1 -and
            [IO.File]::ReadAllBytes($cached)[0] -eq 0) 'corrupt cache never fetched again or overwritten'
        $traffic.Mode='normal'
        Test-Transfer FAILED '' $payload.Length $digest1
        Assert-Download ($before -eq $traffic.Count -and $traffic.Checks -eq 3) 'a WSUS identity alone cannot authorize another download'
        & {
            $cabUrl=$url.Replace('.msu','.cab')
            $unexpected=Invoke-NemesTransfer $testPackages $cabUrl $digest256 $payload.Length '' $digest1 -Cab
            Assert-Download ($unexpected.State -ceq 'FAILED' -and $traffic.Count -eq $before) 'non-pinned CAB is never fetched'
            $sha=[Security.Cryptography.SHA1]::Create()
            try { $pin=[Convert]::ToBase64String($sha.ComputeHash($payload)) } finally { $sha.Dispose() }
            $NemesCatalog=@(@{WsusPayload=@{Name='fixture.cab';Digest=$pin;SHA256=$digest256;Size=$payload.Length}})
            $unsigned=Invoke-NemesTransfer $testPackages $cabUrl $digest256 $payload.Length '' $digest1
            Assert-Download ($unsigned.State -ceq 'FAILED' -and $traffic.Count -eq $before) 'no CAB under MSU policy'
            $traffic.Mode='untrusted'
            $untrusted=Invoke-NemesTransfer $testPackages $cabUrl $digest256 $payload.Length '' $digest1 -Cab
            Assert-Download ($untrusted.State -ceq 'SIGNATURE_ERROR') 'CAB requires Microsoft signature'
            $traffic.Mode='normal'
            $good=Invoke-NemesTransfer $testPackages $cabUrl $digest256 $payload.Length '' $digest1 -Cab
            Assert-Download ($good.State -ceq 'VERIFIED' -and $good.File -ceq ($digest256+'.cab')) 'pinned CAB keeps its extension'
            [IO.File]::Delete([IO.Path]::Combine($testPackages,$good.File))
        }
        foreach ($bad in 'not an update',"MSWIM`0`0","MSWIM`0`0x","MSWIM`0x`0","MSWIMx`0`0") {
            $payload=[Text.Encoding]::ASCII.GetBytes($bad)
            Test-Transfer FAILED (Get-TestDigest $payload) $payload.Length
        }
        Assert-Download ([IO.Directory]::GetFileSystemEntries($testPackages).Count -eq 1) 'reject invalid containers even with matching digest and mock signature'
        $payload=[Text.Encoding]::ASCII.GetBytes("MSWIM`0`0`0simulated wrapped package")
        $digest256=Get-TestDigest $payload
        Test-Transfer VERIFIED
        Test-Transfer CACHED
    }
}

$testRoot=[IO.Path]::Combine([IO.Path]::GetTempPath(),('nemes-test-'+[guid]::NewGuid().ToString('N')))
$testPackages=[IO.Path]::Combine($testRoot,'Packages')
[void][IO.Directory]::CreateDirectory($testRoot)
try { Test-DownloadTransfers }
finally { [IO.Directory]::Delete($testRoot,$true) }
Write-Host 'PASS  Offline WSUS transport and cache / WSUS 传输与缓存离线测试通过'
