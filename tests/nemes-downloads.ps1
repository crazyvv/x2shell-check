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

# The second root policy applies only to a successfully evaluated, untrusted root.
$trustCode=(Get-Command Test-NemesMicrosoftSignature -CommandType Function).Definition
Assert-Download ($trustCode -match '(?s)policy.flags = 0x40000;.*?if \(!CertVerifyCertificateChainPolicy.*?return false;\s*\}.*?if \(status.error == 0x800B0109\) \{.*?policy.flags = 0x60000;.*?status = new ChainStatus\(\);.*?if \(!CertVerifyCertificateChainPolicy.*?return false;.*?native = status.error;\s*if \(native != 0\) return false;') 'Microsoft application root policy keeps flight roots disabled and rejects other failures'
$failure=[Exception]::new('SIGNATURE_ERROR')
foreach ($trustStage in 'WINTRUST','TRUST_STATE','TRUST_PROVIDER','TRUST_SIGNER','SIGNER_ERROR','SIGNER_CHAIN',
    'SIGNER_CERTIFICATE','ROOT_POLICY_API','MICROSOFT_ROOT','ORGANIZATION_READ','MICROSOFT_ORGANIZATION','TRUST_RUNTIME') {
    $detail=Get-NemesTransferDiagnostic Verify $failure SIGNATURE_ERROR 10 10 @{Code=$trustStage;NativeCode=[uint32]0}
    Assert-Download ($detail.Code -ceq $trustStage -and $null -eq $detail.NativeCode -and $detail.MessageEn) "trust stage $trustStage omits native zero"
}
$detail=Get-NemesTransferDiagnostic Verify $failure SIGNATURE_ERROR 10 10 @{Code='MICROSOFT_ROOT';NativeCode=[uint32]2148204809}
Assert-Download ($detail.NativeCode -eq 2148204809) 'untrusted root HRESULT'
Assert-Download ((Get-NemesTransferDiagnostic Verify $failure SIGNATURE_ERROR 10 10 @{}).Code -ceq 'SIGNATURE_ERROR') 'mock verifier without details'

# Only bounded packages with an exact expected byte count may use chunked encoding.
# 更新包仅在有固定预期字节数时允许分块传输。
function Test-Response([string]$Expected,[string]$Header,[string]$Body='abc',[long]$Size=3,
    [switch]$Soap,[string]$Decoded=$Body,[long]$RangeStart=0,[long]$RangeEnd=0,
    [string]$Prefix='',[switch]$Truncated,[switch]$NoRetry,[string]$QueryCode='') {
    $bytes=[Text.Encoding]::UTF8.GetBytes("$Header`r`n`r`n$Body")
    $source=[IO.MemoryStream]::new($bytes,$false)
    $destination=[IO.MemoryStream]::new()
    try {
        $prior=[Text.Encoding]::UTF8.GetBytes($Prefix)
        $destination.Write($prior,0,$prior.Length)
        $state='OK'
        try {
            Read-NemesResponse $source $destination $Size ([Diagnostics.Stopwatch]::StartNew()) -Soap:$Soap `
                -RangeStart $RangeStart -RangeEnd $RangeEnd
        } catch {
            $state=$_.Exception.Message
            $data=$_.Exception.Data
            Assert-Download ([bool]$data['NemesTruncated'] -eq [bool]$Truncated) "truncation flag ($Header)"
            if ($Truncated) { Assert-Download ($data['NemesPhase'] -ceq 'Receive') 'truncated while receiving' }
            if ($NoRetry) { Assert-Download ($data['NemesNoRetry']) "retry blocked ($Header)" }
            if ($QueryCode) { Assert-Download ($data['NemesQueryCode'] -ceq $QueryCode) "query code $QueryCode ($Header)" }
        }
        Assert-Download ($state -ceq $Expected) "HTTP expected $Expected, got $state ($Header)"
        if ($state -eq 'OK' -or $PSBoundParameters.ContainsKey('Decoded')) {
            Assert-Download ([Text.Encoding]::UTF8.GetString($destination.ToArray()) -ceq $Decoded) "written bytes ($Header)"
        }
    } finally { $source.Dispose(); $destination.Dispose() }
}
$ok="HTTP/1.1 200 OK`r`nContent-Length: 3"
Test-Response OK $ok
Test-Response OK $ok -Size 0
Test-Response HASH_ERROR $ok 'ab' -Truncated
Test-Response HASH_ERROR $ok ''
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
Test-Response OK "$ok`r`nContent-Encoding: identity"
Test-Response OK "$chunked`r`nContent-Encoding: IDENTITY" $chunks -Size 5 -Decoded '包01'
Test-Response HASH_ERROR $chunked $chunks -Size 4
Test-Response HASH_ERROR $chunked $chunks -Size 6
Test-Response HASH_ERROR $chunked "3`r`nab" -Size 3 -Truncated
Test-Response HASH_ERROR $chunked "2`r`nab`r`n" -Truncated
Test-Response FAILED $chunked "2`r`nab`r`nZ"
Test-Response FAILED "HTTP/1.1 200 OK`r`nContent-Length: 9999999999999999999"
Test-Response HASH_ERROR $chunked "200000001`r`n" -Size 8GB
Test-Response FAILED $chunked $chunks -Size (8GB+1)
Test-Response FAILED $chunked ($chunks+'extra') -Size 5
Test-Response FAILED $chunked "3;ext`r`nabc`r`n0`r`n`r`n"
Test-Response FAILED $chunked "3`r`nabc`r`n0`r`nTrailer: x`r`n`r`n"
Test-Response FAILED ($chunked.Replace('1.1','1.0')) $chunks -Size 5
foreach ($invalid in "Content-Encoding: identity`r`nContent-Encoding: identity",'Content-Encoding: gzip',
    'Transfer-Encoding: chunked','Content-Length: 5','Trailer: X','Content-Range: bytes 0-4/5') {
    Test-Response FAILED "$chunked`r`n$invalid" $chunks -Size 5
}
Test-Response OK $ok -Size 0 -Soap
Test-Response OK $chunked $chunks -Size 0 -Soap -Decoded '包01'
$large='a'*64KB
Test-Response OK $chunked "10000`r`n$large`r`n0`r`n`r`n" -Size 64KB -Decoded $large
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

# Preserve the exact prefix only for the requested interval. A full response must replace it.
# 范围响应只追加请求的字节，完整响应必须从零写入。
$resume=@{Prefix='ab';RangeStart=2;RangeEnd=3;Size=5}
$partial="HTTP/1.1 206 Partial Content`r`nContent-Length: 2"
$contentRange='Content-Range: bytes 2-3/5'
$interval="$partial`r`n$contentRange"
$partialChunks="HTTP/1.1 206 Partial Content`r`nTransfer-Encoding: chunked`r`n$contentRange"
Test-Response OK $interval 'cd' @resume -Decoded 'abcd'
Test-Response OK "$partialChunks`r`nContent-Encoding: identity" "2`r`ncd`r`n0`r`n`r`n" @resume -Decoded 'abcd'
Test-Response OK "HTTP/1.1 206`r`nContent-Length: 1`r`nContent-Range: bytes 4-4/5" 'e' -Prefix 'abcd' -RangeStart 4 -RangeEnd 4 -Size 5 -Decoded 'abcde'
Test-Response HASH_ERROR $interval 'c' @resume -Truncated -Decoded 'abc'
Test-Response HASH_ERROR $interval '' @resume -Truncated -Decoded 'ab'
Test-Response HASH_ERROR $partialChunks '' @resume -Truncated -Decoded 'ab'
Test-Response HASH_ERROR $interval 'cde' @resume -Decoded 'ab'
Test-Response HASH_ERROR ($interval.Replace('Length: 2','Length: 1')) 'c' @resume -Decoded 'ab'
Test-Response HASH_ERROR $partialChunks "3`r`ncde`r`n0`r`n`r`n" @resume -Decoded 'ab'
Test-Response HASH_ERROR $partialChunks "1`r`nc`r`n0`r`n`r`n" @resume -Decoded 'abc'
Test-Response FAILED $interval 'cd' -Size 2 -NoRetry -QueryCode HTTP_206 -Decoded ''
Test-Response FAILED $interval 'cd' @resume -Soap -Decoded 'ab'
Test-Response FAILED $partial 'cd' @resume -QueryCode HTTP_FRAMING -Decoded 'ab'
foreach ($bad in 'bytes 1-3/5','bytes 2-4/5','bytes 2-3/6','bytes 2-3/*','bytes 2-3/5, 4-4/5','bytes */5','bytes 02-3/5') {
    Test-Response FAILED "$partial`r`nContent-Range: $bad" 'cd' @resume -QueryCode HTTP_FRAMING -Decoded 'ab'
}
foreach ($bad in $contentRange,'Content-Length: 2','Transfer-Encoding: chunked','Content-Encoding: gzip','Content-Type: multipart/byteranges') {
    Test-Response FAILED "$interval`r`n$bad" 'cd' @resume -Decoded 'ab'
}
foreach ($status in 201,302,404,410,416,503) {
    Test-Response FAILED "HTTP/1.1 $status`r`nContent-Length: 2" 'cd' @resume -NoRetry -QueryCode "HTTP_$status" -Decoded 'ab'
}
Test-Response ACCESS_DENIED 'HTTP/1.1 403' @resume -NoRetry -QueryCode HTTP_403 -Decoded 'ab'
foreach ($bounds in @(@(0,3),@(-1,2),@(1,3),@(2,1),@(2,5))) {
    Test-Response FAILED $interval 'cd' -Prefix 'ab' -Size 5 -RangeStart $bounds[0] -RangeEnd $bounds[1] -Decoded 'ab'
}
$full="HTTP/1.1 200 OK`r`nContent-Length: 5"
Test-Response OK $full '12345' @resume -Decoded '12345'
Test-Response OK $chunked "5`r`n12345`r`n0`r`n`r`n" @resume -Decoded '12345'
Test-Response HASH_ERROR $full '123' @resume -NoRetry -Truncated -Decoded '123'
Test-Response HASH_ERROR $ok '123' @resume -NoRetry -Decoded 'ab'
Test-Response FAILED "$full`r`n$contentRange" '12345' @resume -NoRetry -Decoded 'ab'
Test-Response FAILED "$full`r`nContent-Encoding: gzip" '12345' @resume -NoRetry -Decoded 'ab'

# A proactive range starting at byte zero has no prefix. An initial 200 may stream the whole file.
$initial=@{RangeStart=0;RangeEnd=1;Size=5}
$first="$partial`r`nContent-Range: bytes 0-1/5"
Test-Response OK $first 'ab' @initial
Test-Response OK ($partialChunks.Replace('2-3/5','0-1/5')) "2`r`nab`r`n0`r`n`r`n" @initial -Decoded 'ab'
Test-Response HASH_ERROR $first '' @initial -Truncated
Test-Response FAILED $interval 'ab' @initial -QueryCode HTTP_FRAMING -Decoded ''
Test-Response FAILED $first 'ab' @initial -Soap -Decoded ''
Test-Response FAILED $first 'ab' -Size 128MB -RangeEnd 8MB -Decoded ''
Test-Response OK $full '12345' @initial
Test-Response HASH_ERROR $full '123' @initial -Truncated
foreach ($code in 404,410) {
    Test-Response MISSING "HTTP/1.1 $code" @initial -NoRetry -QueryCode "HTTP_$code"
}
Assert-Download ((Get-NemesPackageTimeoutMs (128MB-1)) -eq 1200000L -and
    (Get-NemesPackageTimeoutMs 128MB) -eq 7200000L -and (Get-NemesPackageTimeoutMs 8GB) -eq 7200000L) 'per-file deadline'

# A storage server may repeat a token in the status text or body. Keep only HTTP version and code.
& {
    $response="HTTP/1.1 403 leakedtoken`r`nContent-Type: text/plain`r`nContent-Length: 11`r`n`r`nleakedtoken"
    $reply=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($response))
    $out=[IO.MemoryStream]::new()
    try {
        $denied=$false
        try { Read-NemesResponse $reply $out 128MB ([Diagnostics.Stopwatch]::StartNew()) -RangeEnd (8MB-1) -Oss }
        catch {
            $denied=$_.Exception.Message -ceq 'ACCESS_DENIED' -and
                $_.Exception.Data['NemesServerMessage'] -ceq 'HTTP/1.1 403' -and $_.Exception.Data['NemesQueryCode'] -ceq 'HTTP_403'
        }
        Assert-Download ($denied -and !$out.Length) 'OSS discards server echoes of signed parameters'
        function Test-NemesTransferUrl { throw 'unexpected network validation' }
        foreach ($settings in @(@{Size=128MB;SkipCertificateCheck=$true},@{Size=128MB;SoapAction='GetConfig'},@{Size=0L})) {
            $rejected=$false
            try { Invoke-NemesRequest 'https://files.example.test' '/test.msu' '10.1.2.3' $out -Oss @settings }
            catch { $rejected=$_.Exception.Message -ceq 'FAILED' }
            Assert-Download $rejected 'OSS denies WSUS exceptions, SOAP and unknown package sizes'
        }
    } finally { $reply.Dispose(); $out.Dispose() }
}

# Diagnostic values are numeric or static. Do not quote exception strings or payloads.
function Test-TransferDetail([Exception]$ErrorObject,$Stage,$State,$ExpectedCode,$OriginStage=$Stage) {
    $record=Get-NemesTransferDiagnostic $OriginStage $ErrorObject $State 300 10
    Assert-Download ($record.Stage -ceq $Stage -and $record.Code -ceq $ExpectedCode -and $record.Message -and $record.MessageEn -and
        $record.ExpectedBytes -eq 300 -and $record.ReceivedBytes -eq 10 -and ($record | ConvertTo-Json) -notmatch 'secret') "diagnostic $Stage $ExpectedCode -> $($record.Stage) $($record.Code)"
}
$io=[IO.IOException]::new('secret',-2147024784)
$io.Data['NemesPhase']='Write'
Test-TransferDetail $io Write FAILED DISK_FULL Receive
Assert-Download ((Get-NemesTransferDiagnostic Receive $io FAILED 300 10).NativeCode -eq 112) 'disk full Win32 code'
Test-TransferDetail ([UnauthorizedAccessException]::new('secret')) Create FAILED ACCESS_DENIED
Test-TransferDetail ([IO.IOException]::new('secret',-2147024864)) Publish FAILED FILE_IN_USE
Test-TransferDetail ([Net.Sockets.SocketException]::new(10061)) Request FAILED SOCKET
Test-TransferDetail ([Security.Authentication.AuthenticationException]::new('secret')) Request FAILED TLS
Test-TransferDetail ([TimeoutException]::new('secret')) Receive FAILED TIMEOUT
Test-TransferDetail ([IO.InvalidDataException]::new('secret')) Directory FAILED DIRECTORY_FAILED
Test-TransferDetail ([IO.IOException]::new('secret')) Cache FAILED IO_ERROR
foreach ($case in @(
    @('HTTP/1.1 503 secret','FAILED','HTTP_503'),
    @('HTTP/1.1 403 Forbidden','ACCESS_DENIED','HTTP_403'),
    @('HTTP/1.1 404 Not Found','MISSING','HTTP_404'),
    @("$ok`r`nContent-Encoding: gzip",'FAILED','HTTP_ENCODING'),
    @("$ok`r`nTransfer-Encoding: chunked",'FAILED','HTTP_FRAMING')
)) {
    $source=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($case[0]+"`r`nSet-Cookie: secret`r`n`r`nabc"))
    $failure=$null
    try { Read-NemesResponse $source ([IO.Stream]::Null) 3 ([Diagnostics.Stopwatch]::StartNew()) }
    catch { $failure=$_.Exception }
    finally { $source.Dispose() }
    Assert-Download ($failure.Message -ceq $case[1] -and $failure.Data['NemesServerMessage'] -notmatch 'secret') 'unsafe response omitted'
    Test-TransferDetail $failure Response $case[1] $case[2] Receive
}
$readOnly=[IO.MemoryStream]::new([byte[]]@(0),$false)
$source=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($ok+"`r`n`r`nabc"))
$failure=$null
try { Read-NemesResponse $source $readOnly 3 ([Diagnostics.Stopwatch]::StartNew()) }
catch { $failure=$_.Exception }
finally { $source.Dispose(); $readOnly.Dispose() }
Test-TransferDetail $failure Write FAILED WRITE_FAILED Receive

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

# Only an interrupted GET may retry, from the same peer and the actual stream offset.
# 不连接服务器，也不实际等待。用模拟读超时和连接重置检查重试次数及边界。
& {
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,$SoapAction,$Xml,
        [switch]$SkipCertificateCheck,$PackageClock,[long]$RangeStart,[long]$RangeEnd) {
        $case.Count++
        if ($case.Count -eq 1) { $case.Clock=$PackageClock }
        if ($Origin -cne 'https://patch.example.test:8531' -or $Path -cne '/Content/AA/test.cab' -or
            $PinnedIp -ne '10.1.2.3' -or $Size -ne 2 -or !$SkipCertificateCheck -or $SoapAction -or $Xml -or
            !$PackageClock -or ![object]::ReferenceEquals($PackageClock,$case.Clock)) { $case.Invalid=$true }
        if ($case.Count -eq 2 -and $case.Name -eq 'partial') {
            if ($RangeStart -ne 1 -or $RangeEnd -ne 1) { $case.Invalid=$true }
            $Destination.WriteByte(78)
            return
        }
        if ($RangeStart -or $RangeEnd) { $case.Invalid=$true }
        if ($case.Count -eq 2 -and $case.Name -ne 'twice') { $Destination.WriteByte(77); $Destination.WriteByte(78); return }
        $ex=if ($case.Name -in 'reset','partial','connect') { [Net.Sockets.SocketException]::new(10054) }
            elseif ($case.Name -eq 'send-tls') { [Security.Authentication.AuthenticationException]::new('test',[TimeoutException]::new()) }
            elseif ($case.Name -eq 'send-denied') { [UnauthorizedAccessException]::new('test',[TimeoutException]::new()) }
            else { [TimeoutException]::new('synthetic timeout') }
        $ex.Data['NemesPhase']=switch ($case.Name) {
            'write' { 'Write' }
            'connect' { 'TCP' }
            'tls' { 'TLS' }
            { $_ -in 'send','send-tls','send-denied' } { 'Send' }
            'timeout' { 'Response' }
            default { 'Receive' }
        }
        if ($case.Name -eq 'partial') { $Destination.WriteByte(77) }
        if ($case.Name -eq 'server') { $ex.Data['NemesQueryCode']='HTTP_403' }
        if ($case.Name -eq 'partial-header') { $ex.Data['NemesNoRetry']=$true }
        if ($case.Name -eq 'framing') { $ex.Data['NemesQueryCode']='HTTP_FRAMING' }
        throw $ex
    }
    foreach ($name in 'timeout','reset','partial','twice','send','send-tls','send-denied','server','write','connect','tls','partial-header','framing') {
        $case=@{Name=$name;Count=0}
        $target=[IO.MemoryStream]::new()
        try {
            $failed=$false
            try { Receive-NemesPackage 'https://patch.example.test:8531/Content/AA/test.cab' $target 2 '10.1.2.3' -SkipCertificateCheck }
            catch { $failed=$true }
            $retry=$name -in 'timeout','reset','partial','twice','send'
            $success=$name -in 'timeout','reset','partial','send'
            Assert-Download (!$case.Invalid -and $case.Count -eq (1+[int]$retry) -and $success -ne $failed) "bounded same-GET retry $name"
            if ($success) { Assert-Download (($target.ToArray() -join ',') -ceq '77,78') 'single complete retry response' }
        } finally { $target.Dispose() }
    }
}

# Reproduce the reported 31,911,097-byte interruption without a 106 MB fixture or external requests.
# 仅模拟流偏移，验证大文件分段不消耗中断恢复次数。实际字节与哈希在下方独立验证。
function Test-RangeOffsets {
    $calls=@{Count=0;Next=0L}
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,[switch]$SkipCertificateCheck,
        $PackageClock,[long]$RangeStart,[long]$RangeEnd) {
        $calls.Count++
        Assert-Download ($Size -eq 106487352 -and $RangeStart -eq $calls.Next -and $Destination.Position -eq $calls.Next -and
            $Destination.Length -eq $calls.Next -and $PackageClock.IsRunning) 'full size and contiguous range'
        if ($calls.Count -eq 1) {
            Assert-Download (!$RangeEnd) 'no initial range'
            $calls.Next=31911097L
        } else {
            $calls.Next=[Math]::Min([long]$Size,$RangeStart+8MB)
            Assert-Download ($RangeEnd -eq $calls.Next-1) 'inclusive 8 MiB range or final tail'
        }
        $Destination.SetLength($calls.Next)
        $Destination.Position=$calls.Next
        if ($calls.Count -eq 1) {
            $ex=[Net.Sockets.SocketException]::new(10054)
            $ex.Data['NemesPhase']='Receive'
            throw $ex
        }
    }
    $stats=@{}
    $target=[IO.File]::Create((Join-Path $testRoot 'offset.tmp'))
    try {
        $target.WriteByte(1)
        $target.Position=0
        $rejected=$false
        try { Receive-NemesPackage 'https://10.1.2.3:8531/Content/AB/test.cab' $target 106487352 '' }
        catch { $rejected=$true }
        Assert-Download ($rejected -and !$calls.Count) 'never reuse a partial file from a previous attempt'
        $target.SetLength(0)
        Receive-NemesPackage 'https://10.1.2.3:8531/Content/AB/test.cab' $target 106487352 '' -TransferCounts $stats
        Assert-Download ($stats.GetAttempts -eq 10 -and $stats.RangeRequests -eq 9 -and
            $calls.Count -eq 10 -and $target.Position -eq 106487352) '9 segments after one reset'
    } finally { $target.Dispose() }
}

# Proactive large-file GETs share the same clock and pinned IP. Use file lengths instead of writing 128 MiB.
function Test-LargeDownloads {
    $objectPath='/KB5137299.cab?Signature=sample%2BH2%3D&Expires=12345'
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,$SoapAction,$Xml,[switch]$SkipCertificateCheck,
        $PackageClock,[long]$RangeStart,[long]$RangeEnd,[switch]$Oss) {
        $trace.Count++
        if ($trace.Count -eq 1) { $trace.Clock=$PackageClock }
        Assert-Download ($Oss -and !$SkipCertificateCheck -and !$SoapAction -and !$Xml -and
            $PinnedIp -ceq '10.1.2.3' -and $Origin -ceq 'http://patch.example.test' -and $Path -ceq $objectPath -and
            [object]::ReferenceEquals($trace.Clock,$PackageClock)) 'OSS GET stays on the pinned peer'
        Assert-Download ($RangeStart -eq $trace.Next -and $Destination.Position -eq $trace.Next -and
            $RangeEnd -eq ([Math]::Min($Size,$trace.Next+8MB)-1L)) 'large file starts at zero and remains contiguous'
        if ($trace.Count -eq 1 -and $trace.Mode -eq 'ignored-cut') {
            # The first request asked for 8 MiB but the peer sent a full 200, then cut it after 9 MiB.
            $header=[Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: $Size`r`n`r`n")
            $reply=[IO.MemoryStream]::new()
            $trace.Next=9MB
            try {
                $reply.Write($header,0,$header.Length)
                $reply.SetLength($header.Length+$trace.Next)
                $reply.Position=0
                Read-NemesResponse $reply $Destination $Size $PackageClock -RangeStart $RangeStart -RangeEnd $RangeEnd
            } finally { $reply.Dispose() }
            throw 'truncated 200 accepted'
        }
        $cut=($trace.Mode -eq 'block' -and ($trace.Count -le 4 -or $RangeStart -eq 128MB))
        $trace.Next=if ($cut) { $RangeStart+2MB } else { $RangeEnd+1L }
        $Destination.SetLength($trace.Next)
        $Destination.Position=$trace.Next
        if ($cut) { Stop-NemesTruncatedBody }
    }
    foreach ($scenario in @(@('threshold',128MB,16),@('ignored-cut',(128MB+1),16),@('block',(136MB+1),21))) {
        $trace=@{Mode=$scenario[0];Next=0L;Count=0}
        $counts=@{}
        $target=[IO.File]::Create((Join-Path $testRoot 'large.tmp'))
        try {
            Receive-NemesPackage ('http://patch.example.test'+$objectPath) $target $scenario[1] '10.1.2.3' -Oss -TransferCounts $counts
            Assert-Download ($counts.GetAttempts -eq $scenario[2] -and $counts.RangeRequests -eq $scenario[2] -and
                $trace.Count -eq $scenario[2] -and $target.Length -eq $scenario[1]) "large GET $($trace.Mode) count $($trace.Count)"
        } finally { $target.Dispose() }
    }
}

# Feed wire responses through the real parser, temporary file, hash and publication logic.
# 使用真实 HTTP 解析、临时文件、摘要和发布流程。只有网络和签名由本地测试替代。
function Test-RangeTransfers {
    $body='MSCF0123456789abcdef'
    $bytes=[Text.Encoding]::ASCII.GetBytes($body)
    $digest=Get-TestDigest $bytes
    $sha1=Get-TestDigest $bytes -Sha1
    $url="https://10.1.2.3:8531/Content/$($sha1.Substring(38))/$sha1.msu"
    $folder=Join-Path $testRoot 'Ranges'
    function Test-NemesMicrosoftSignature($Path) { $probe.Name -ne 'untrusted' }
    & {
        function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,[switch]$SkipCertificateCheck,
            $PackageClock,[long]$RangeStart,[long]$RangeEnd) {
            $reply=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes("HTTP/1.1 404 Not Found`r`n`r`n"))
            try { Read-NemesResponse $reply $Destination $Size $PackageClock -RangeStart $RangeStart -RangeEnd $RangeEnd }
            finally { $reply.Dispose() }
        }
        $missing=Invoke-NemesTransfer $folder $url $digest 128MB '' $sha1
        Assert-Download ($missing.State -ceq 'MISSING' -and $missing.TransferDiagnostic.RangeRequests -eq 1) 'initial 404 on a large package'
    }
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,[switch]$SkipCertificateCheck,
        $PackageClock,[long]$RangeStart,[long]$RangeEnd) {
        $probe.Count++
        $probe.Offsets+=$RangeStart
        Assert-Download ($Origin+$Path -ceq $url -and $Size -eq $bytes.Length -and $RangeStart -eq $Destination.Position) 'range identity'
        $crlf="`r`n"
        $head="HTTP/1.1 200 OK$($crlf)Content-Length: $Size"
        $part=$body.Substring(0,3)
        if ($RangeStart) {
            $part=$body.Substring($RangeStart)
            $head="HTTP/1.1 206 Partial Content$($crlf)Content-Length: $($part.Length)$($crlf)Content-Range: bytes $RangeStart-$RangeEnd/$Size"
            switch ($probe.Name) {
                'empty-range' { if ($probe.Count -eq 2) { $part='' } }
                'second-cut' { if ($RangeStart -eq 3) { $part=$part.Substring(0,2) } }
                'stall' {
                    $ex=[TimeoutException]::new('synthetic timeout')
                    $ex.Data['NemesPhase']='Receive'
                    throw $ex
                }
                'limit' { $part=$part.Substring(0,1) }
                'misaligned' { $head=$head.Replace('bytes 3-','bytes 4-') }
                'mutated' { $part=$part.Replace('9','8') }
                'refused' { $head='HTTP/1.1 416 Range Not Satisfiable'; $part='' }
                'denied' { $head='HTTP/1.1 403 Forbidden'; $part='' }
                'missing' { $head='HTTP/1.1 404 Not Found'; $part='' }
                'restart' { $head="HTTP/1.1 200 OK$($crlf)Content-Length: $Size"; $part=$body }
                'restart-cut' { $head="HTTP/1.1 200 OK$($crlf)Content-Length: $Size"; $part=$body.Substring(0,4) }
            }
        }
        $source=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($head+$crlf+$crlf+$part))
        try { Read-NemesResponse $source $Destination $Size $PackageClock -RangeStart $RangeStart -RangeEnd $RangeEnd }
        finally { $source.Dispose() }
    }
    foreach ($test in @(
        @('empty-range','VERIFIED','0,3,3'), @('partial','VERIFIED','0,3'), @('second-cut','VERIFIED','0,3,5'), @('restart','VERIFIED','0,3'),
        @('stall','FAILED','0,3,3','TIMEOUT'), @('limit','HASH_ERROR','0,3,4,5,6','SIZE_MISMATCH'),
        @('refused','FAILED','0,3','HTTP_416'), @('misaligned','FAILED','0,3','HTTP_FRAMING'), @('missing','FAILED','0,3','HTTP_404'),
        @('denied','ACCESS_DENIED','0,3','HTTP_403'), @('restart-cut','HASH_ERROR','0,3','SIZE_MISMATCH'),
        @('mutated','HASH_ERROR','0,3','HASH_MISMATCH'), @('untrusted','SIGNATURE_ERROR','0,3','SIGNATURE_ERROR')
    )) {
        $probe=@{Name=$test[0];Count=0;Offsets=@()}
        $result=Invoke-NemesTransfer $folder $url $digest $bytes.Length '' $sha1
        Assert-Download ($result.State -ceq $test[1] -and ($probe.Offsets -join ',') -ceq $test[2]) "range $($probe.Name) $($result.State) $($probe.Offsets)"
        if ($result.State -eq 'VERIFIED') {
            $file=Join-Path $folder $result.File
            Assert-Download ([IO.File]::ReadAllText($file) -ceq $body) 'exact body after recovery'
            [IO.File]::Delete($file)
        } else {
            $d=$result.TransferDiagnostic
            Assert-Download ($d.Code -ceq $test[3] -and $d.GetAttempts -eq $probe.Count -and $d.RangeRequests -eq $probe.Count-1 -and
                !$result.File -and !$result.SHA256) "range failure $($probe.Name) $($d.Code)"
            Assert-Download ((Format-NemesTransferDiagnostic $d MSU) -match '范围请求' -and
                (Format-NemesTransferDiagnostic $d MSU -English) -match 'Range requests') 'bilingual GET and Range counts'
        }
        Assert-Download (![IO.Directory]::GetFileSystemEntries($folder).Count) 'no partial or rejected file left behind'
    }
}

function Test-NemesPersistentRecovery {
    # Keep the actual stage, disk journal, range logic, digest and publisher
    # boundary. The only simulated pieces are the network and signature verdict.
    $payload=[byte[]]::new((3MB+17))
    [Array]::Copy([Text.Encoding]::ASCII.GetBytes('MSCF'),$payload,4)
    $payload[1MB+31]=148
    $digest=Get-TestDigest $payload
    $sha1=Get-TestDigest $payload -Sha1
    $url="https://10.1.2.3:8531/Content/$($sha1.Substring(38))/$sha1.msu"
    $key=Get-NemesCheckpointKey $url "$digest.msu" $payload.Length $false $false
    $renewed=Get-NemesCheckpointKey "$url`?token=new" "$digest.msu" $payload.Length $false $false
    Assert-Download ($key -ceq $renewed -and $key -cmatch '^[A-F0-9]{64}$') 'checkpoint key never contains signed query data'
    Assert-Download ($key -cne (Get-NemesCheckpointKey $url "$digest.msu" $payload.Length $false $true)) 'certificate mode changes checkpoint identity'
    function Test-NemesMicrosoftSignature($Path) { return $probe.Mode -ne 'reject' }
    function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,[switch]$SkipCertificateCheck,
        $PackageClock,[long]$RangeStart,[long]$RangeEnd) {
        $probe.Starts+=$RangeStart
        $start=$RangeStart
        if ($probe.Mode -in 'interrupt','cancel') {
            if (!$start) {
                $Destination.Write($payload,0,(2MB+51))
                if ($probe.Mode -eq 'cancel') { $NemesByteTask.Cancelled=$true; $NemesByteTask.Next=0L }
                Show-NemesByteProgress $Destination $NemesByteTask $PackageClock
            }
            $failure=[TimeoutException]::new('fixture')
            $failure.Data['NemesPhase']='Receive'
            throw $failure
        }
        if ($probe.Mode -eq 'restart') {
            $start=0
            $head="HTTP/1.1 200 OK"
        } else {
            $head="HTTP/1.1 206 Partial Content`r`nContent-Range: bytes $start-$RangeEnd/$Size"
        }
        $length=$Size-$start
        $header=[Text.Encoding]::ASCII.GetBytes("$head`r`nContent-Length: $length`r`n`r`n")
        $reply=[IO.MemoryStream]::new()
        try {
            $reply.Write($header,0,$header.Length)
            $reply.Write($payload,$start,$length)
            $reply.Position=0
            Read-NemesResponse $reply $Destination $Size $PackageClock -RangeStart $RangeStart -RangeEnd $RangeEnd
        } finally { $reply.Dispose() }
    }

    foreach ($mode in 'success','corrupt','restart','reject','cancel') {
        $dir=Join-Path $testRoot $mode
        $probe=@{Mode='interrupt';Starts=@()}
        if ($mode -eq 'cancel') { $probe.Mode='cancel' }
        $outcome=Invoke-NemesTransfer $dir $url $digest $payload.Length '' $sha1
        $state=if ($mode -eq 'cancel') { 'CANCELLED' } else { 'FAILED' }
        $part=Join-Path $dir ".$key.part"
        $log=Join-Path $dir ".$key.checksums"
        Assert-Download ($outcome.State -ceq $state -and !$outcome.File -and
            [IO.File]::Exists($part) -and [IO.FileInfo]::new($log).Length -eq 64) "partial checkpoint $mode $($outcome.State) $($outcome.TransferDiagnostic.Code)"
        $offset=2MB
        if ($mode -eq 'corrupt') {
            $stream=[IO.File]::OpenWrite($part)
            try { $stream.Position=1MB+31; $stream.WriteByte(0) } finally { $stream.Dispose() }
            $offset=1MB
        }
        $probe=@{Mode=$mode;Starts=@()}
        if ($mode -eq "cancel") { $probe.Mode="success" }
        $outcome=Invoke-NemesTransfer $dir $url $digest $payload.Length '' $sha1
        Assert-Download ($probe.Starts.Count -eq 1 -and $probe.Starts[0] -eq $offset -and
            ![IO.File]::Exists($part) -and ![IO.File]::Exists($log)) "rechecked and resumed $mode at $offset"
        if ($mode -eq 'reject') {
            Assert-Download ($outcome.State -ceq 'SIGNATURE_ERROR' -and !$outcome.File -and
                ![IO.Directory]::GetFiles($dir).Length) 'resumed file without trusted signature rejected'
        } else {
            Assert-Download ($outcome.State -ceq 'VERIFIED' -and $outcome.SHA256 -ceq $digest) "restored exact payload $mode"
        }
    }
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
        } else {
            Assert-Download (!$outcome.File -and !$outcome.SHA256) 'invalid artifact is not advertised'
            $detail=$outcome.TransferDiagnostic
            Assert-Download ($detail.Stage -and $detail.Code -and $detail.Message -and $detail.MessageEn -and
                ($detail | ConvertTo-Json) -notmatch 'synthetic read failure|nemes-test-') 'safe transfer diagnostic for every failure'
        }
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
try { Test-RangeOffsets; Test-LargeDownloads; Test-RangeTransfers; Test-DownloadTransfers; Test-NemesPersistentRecovery }
finally { [IO.Directory]::Delete($testRoot,$true) }
Write-Host 'PASS  Offline WSUS transport and cache / WSUS 传输与缓存离线测试通过'
