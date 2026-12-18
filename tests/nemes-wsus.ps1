#requires -Version 5.1
# Test SOAP in memory without WSUS or Windows Update. Only Windows CI additionally builds a local profile in memory.
# 仅在内存中模拟 SOAP 消息，不访问网络或本机更新服务。Windows CI 额外测试本机注册资料的构建。
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')

function Assert-Wsus([bool]$Condition,[string]$Name) {
    if (!$Condition) { throw "WSUS test failed / WSUS 测试失败 – $Name" }
}
function Get-NemesWsusClientId { return '044bdafb-a708-40d6-a8eb-00d0c66a0e63' }

$first='AAAAAAAAAAAAAAAAAAAAAAAAAAA='
$second='aAAAAAAAAAAAAAAAAAAAAAAAAAA='
$simpleInfo='<AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID><ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl></AuthPlugInInfo>'
$fileA="<FileLocation><FileDigest>$first</FileDigest><Url>https://test.invalid/Content/a.msu</Url></FileLocation>"
$fileB="<FileLocation><FileDigest>$second</FileDigest><Url>https://test.invalid/Content/b.msu</Url></FileLocation>"
$wsusResults=@{
    GetConfig="<LastChange>2026-12-01T02:03:04.567Z</LastChange><IsRegistrationRequired>true</IsRegistrationRequired><AuthInfo>$simpleInfo</AuthInfo>"
    GetAuthorizationCookie="<PlugInId>SimpleTargeting</PlugInId><CookieData> YQ== </CookieData>"
    GetCookie='<Expiration>2031-01-02T03:04:05.3456789</Expiration><EncryptedData>YWJj</EncryptedData>'
    GetFileLocations="<FileLocations>$fileB$fileA</FileLocations>"
}
$wsusCalls=[Collections.Generic.List[object]]::new()
$wsusPost={
    param([string]$RequestPath,[string]$Action,[byte[]]$Payload)
    $operation=$Action.Split('/')[-1]
    $serviceName=if ($operation -ceq 'GetAuthorizationCookie') { 'SimpleAuthWebService' } else { 'ClientWebService' }
    $expectedPath=if ($operation -ceq 'GetAuthorizationCookie') { '/SimpleAuthWebService/SimpleAuth.asmx' } else { '/ClientWebService/Client.asmx' }
    $wsusNamespace="http://www.microsoft.com/SoftwareDistribution/Server/$serviceName"
    $soapNamespace='http://schemas.xmlsoap.org/soap/envelope/'
    Assert-Wsus ($Action -ceq "$wsusNamespace/$operation" -and $RequestPath -ceq $expectedPath) "WSUS endpoint $operation"
    $sent=Read-NemesSoapXml $Payload
    $part=$sent.Envelope.Body.FirstChild
    Assert-Wsus ($sent.Envelope.NamespaceURI -ceq $soapNamespace -and $part.NamespaceURI -ceq $wsusNamespace -and $part.LocalName -ceq $operation) "SOAP 1.1 $operation"
    $wsusCalls.Add($part)
    $content=$wsusResults[$operation]
    $message='<s:Envelope xmlns:s="'+$soapNamespace+'"><s:Body><'+$operation+'Response xmlns="'+$wsusNamespace+'"><'+$operation+'Result>'+$content+'</'+$operation+'Result></'+$operation+'Response></s:Body></s:Envelope>'
    return ,[Text.Encoding]::UTF8.GetBytes($message)
}

$found=Get-NemesWsusLocations 'WEB-01.test' @($first,$second,$first) $wsusPost
Assert-Wsus ($found.Count -eq 2 -and $found[$first] -ceq 'https://test.invalid/Content/a.msu' -and $found[$second] -ceq 'https://test.invalid/Content/b.msu') 'ordinal SHA-1 lookup, no positional association'
Assert-Wsus (($wsusCalls.LocalName -join ',') -ceq 'GetConfig,GetAuthorizationCookie,GetCookie,GetFileLocations') 'four fixed operations even when registration is requested'
Assert-Wsus ($wsusCalls[0].protocolVersion -ceq '1.8') 'protocol version'
Assert-Wsus ($wsusCalls[1].clientId -ceq (Get-NemesWsusClientId) -and $wsusCalls[1].dnsName -ceq 'WEB-01.test' -and
    $wsusCalls[1].targetGroupName -ceq '' -and $wsusCalls[1].ChildNodes.Count -eq 3) 'no credentials or target group'
Assert-Wsus ($wsusCalls[2].authCookies.AuthorizationCookie.CookieData -ceq 'YQ==' -and $wsusCalls[2].lastChange -ceq '2026-12-01T02:03:04.567Z' -and
    $wsusCalls[2].protocolVersion -ceq '1.8' -and $wsusCalls[2].currentTime.EndsWith('Z') -and !$wsusCalls[2].oldCookie) 'authorization cookie and server timestamp'
Assert-Wsus ($wsusCalls[3].cookie.EncryptedData -ceq 'YWJj' -and $wsusCalls[3].cookie.Expiration -ceq '2031-01-02T03:04:05.3456789' -and
    ($wsusCalls[3].fileDigests.base64Binary -join ',') -ceq "$first,$second") 'deduplicated SHA-1 array and client cookie'

function Assert-WsusRejected([scriptblock]$Check,[string]$Name) {
    $rejected=$false
    try { $null=& $Check } catch { $rejected=$true }
    Assert-Wsus $rejected $Name
}
function Test-WsusInvalidResult($Operation,$Content,$ExpectedCalls,$Name) {
    $prev=$wsusResults[$Operation]
    $wsusResults[$Operation]=$Content
    $wsusCalls.Clear()
    try { Assert-WsusRejected { Get-NemesWsusLocations WEB-01 @($first) $wsusPost } $Name }
    finally { $wsusResults[$Operation]=$prev }
    Assert-Wsus ($wsusCalls.Count -eq $ExpectedCalls) "stop on failure – $Name"
}
$wsusCalls.Clear()
Assert-Wsus ((Get-NemesWsusLocations WEB-01 @() $wsusPost).Count -eq 0) 'empty plan'
Assert-WsusRejected { Get-NemesWsusLocations 'WEB-01<&' @($first) $wsusPost } 'invalid DNS name'
Assert-WsusRejected { Get-NemesWsusLocations WEB-01 @('YQ==') $wsusPost } 'wrong digest length'
Assert-WsusRejected { Get-NemesWsusLocations WEB-01 @('AAAAAAAAAAAAAAAAAAAAAAAAAAB=') $wsusPost } 'non-canonical base64'
Assert-WsusRejected { Get-NemesWsusLocations WEB-01 (@($first)*257) $wsusPost } 'oversized request'
Assert-Wsus (!$wsusCalls.Count) 'invalid inputs send no SOAP requests'

Test-WsusInvalidResult GetConfig ($wsusResults.GetConfig.Replace('SimpleAuthWebService/','https://elsewhere.invalid/')) 1 'untrusted endpoint'
Test-WsusInvalidResult GetConfig ($wsusResults.GetConfig.Replace('SimpleTargeting','Other')) 1 'unexpected authentication mode'
Test-WsusInvalidResult GetConfig ($wsusResults.GetConfig.Replace($simpleInfo,$simpleInfo+$simpleInfo)) 1 'multiple plug-ins'
Test-WsusInvalidResult GetConfig ($wsusResults.GetConfig.Replace('2026-12-01','2026-02-31')) 1 'invalid configuration date'
Test-WsusInvalidResult GetAuthorizationCookie ($wsusResults.GetAuthorizationCookie.Replace('SimpleTargeting','Other')) 2 'unknown ticket issuer'
Test-WsusInvalidResult GetAuthorizationCookie ($wsusResults.GetAuthorizationCookie.Replace('YQ==','????')) 2 'invalid authorization base64'
Test-WsusInvalidResult GetCookie ($wsusResults.GetCookie.Replace('YWJj',('A'*65540))) 3 'oversized cookie'
Test-WsusInvalidResult GetCookie ($wsusResults.GetCookie+'<EncryptedData>YWJj</EncryptedData>') 3 'duplicate cookie field'
Test-WsusInvalidResult GetFileLocations "<FileLocations>$fileB</FileLocations>" 4 'unrequested digest differing only in case'
Test-WsusInvalidResult GetFileLocations "<FileLocations>$fileA$fileA</FileLocations>" 4 'duplicate result'
Test-WsusInvalidResult GetFileLocations ('<FileLocations>'+$fileA.Replace('<Url>','<Url xmlns="urn:other">')+'</FileLocations>') 4 'wrong namespace'
Test-WsusInvalidResult GetFileLocations ('<FileLocations>'+$fileA.Replace('https://test.invalid/Content/a.msu','')+'</FileLocations>') 4 'empty URL'
Test-WsusInvalidResult GetFileLocations ('<FileLocations>'+$fileA.Replace('a.msu',('x'*2049))+'</FileLocations>') 4 'oversized URL'

foreach ($invalidXml in @(
    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Server</faultcode></s:Fault></s:Body></s:Envelope>',
    '<s:Envelope xmlns:s="urn:wrong"><s:Body/></s:Envelope>',
    '<not-closed>'
)) {
    Assert-WsusRejected { Get-NemesWsusLocations WEB-01 @($first) { return ,[Text.Encoding]::UTF8.GetBytes($invalidXml) } } 'malformed XML or SOAP fault'
}
foreach ($invalidXml in @(
    '<!DOCTYPE root [<!ENTITY sample "text">]><root>&sample;</root>',
    (('<r>'*33)+('</r>'*33)),
    ('<r>'+('<n/>'*20001)+'</r>'),
    ('<r>'+('a'*1MB)+'</r>')
)) {
    Assert-WsusRejected { Read-NemesSoapXml ([Text.Encoding]::UTF8.GetBytes($invalidXml)) } 'XML bounds and DTD'
}
$wsusResults.GetFileLocations="<FileLocations>$fileA</FileLocations>"
$partial=Get-NemesWsusLocations WEB-01 @($first,$second) $wsusPost
Assert-Wsus ($partial.Count -eq 1 -and !$partial.ContainsKey($second)) 'partial catalog result'
foreach ($empty in '','<FileLocations/>') {
    $wsusResults.GetFileLocations=$empty
    Assert-Wsus ((Get-NemesWsusLocations WEB-01 @($first) $wsusPost).Count -eq 0) 'no content found'
}
# Only documented stale-state faults in the last two calls may renew the session, at most once.
# 仅后两个步骤中的指定状态错误可重建会话一次，禁止无限重试或输出服务端文本。
$wsusResults.GetFileLocations="<FileLocations>$fileA</FileLocations>"
$faultPost={
    param($RequestPath,$Action,$Payload)
    if ($Action.EndsWith('/'+$trial.Step) -and $trial.Left -gt 0) {
        $trial.Left--
        $fault='<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultstring>secret</faultstring><detail><ErrorCode>'+$trial.Code+'</ErrorCode></detail></s:Fault></s:Body></s:Envelope>'
        return ,[Text.Encoding]::UTF8.GetBytes($fault)
    }
    & $wsusPost $RequestPath $Action $Payload
}
foreach ($code in 'ConfigChanged','ServerChanged','InvalidCookie','CookieExpired') {
    foreach ($step in 'GetCookie','GetFileLocations') {
        $trial=@{Step=$step;Left=1;Code=$code}
        $wsusCalls.Clear()
        $restored=Get-NemesWsusLocations WEB-01 @($first) $faultPost
        Assert-Wsus ($restored[$first] -and @($wsusCalls.LocalName -ceq 'GetConfig').Count -eq 2) "$code at $step renews once"
    }
}
foreach ($step in 'GetConfig','GetAuthorizationCookie','GetCookie','GetFileLocations') {
    foreach ($code in 'InvalidCookie','RegistrationRequired','secret') {
        $trial=@{Step=$step;Left=3;Code=$code}
        $expected=if ($code -eq 'secret') { 'SOAP_FAULT' } else { "SOAP_$code" }
        $remaining=if ($code -ceq 'InvalidCookie' -and $step -in 'GetCookie','GetFileLocations') { 1 } else { 2 }
        $trace=@{}
        $detail=$null
        try { $null=Get-NemesWsusLocations WEB-01 @($first) $faultPost $trace }
        catch { $detail=Get-NemesQueryDiagnostic $trace.Stage $_.Exception $false }
        Assert-Wsus ($detail.Code -ceq $expected -and $detail.Stage -ceq $step -and $trial.Left -eq $remaining -and
            ($detail | ConvertTo-Json) -notmatch 'secret') "bounded retries and safe fault at $step / $code"
    }
}
# Capture only safe text from the wire. Exercise HTTP 200 SOAP Fault, HTTP
# errors and file GET failures without making any requests.
# 在内存中模拟成功状态内的 SOAP 故障和下载错误，核对原文筛选。
function Get-WsusFixtureError([string]$Status,[string]$Content,[string]$ContentType='text/xml',[switch]$File) {
    $length=[Text.Encoding]::UTF8.GetByteCount($Content)
    $wireBytes=[Text.Encoding]::UTF8.GetBytes("HTTP/1.1 $Status`r`nSet-Cookie: never-export`r`nContent-Type: $ContentType`r`nContent-Length: $length`r`n`r`n$Content")
    $inputStream=[IO.MemoryStream]::new($wireBytes)
    $outputStream=[IO.MemoryStream]::new()
    try {
        if ($File) {
            Read-NemesResponse $inputStream $outputStream 1234 ([Diagnostics.Stopwatch]::StartNew())
        } else {
            $null=Invoke-NemesSoap {
                Read-NemesResponse $inputStream $outputStream 0 ([Diagnostics.Stopwatch]::StartNew()) -Soap
                return ,$outputStream.ToArray()
            } GetConfig ''
        }
    } catch {
        if ($File) {
            Assert-Wsus ($outputStream.Length -eq 0) 'no error page in the MSU stream'
            return @{Code=$_.Exception.Message; ServerMessage=$_.Exception.Data['NemesServerMessage']}
        }
        return Get-NemesQueryDiagnostic GetConfig $_.Exception $false
    } finally {
        $inputStream.Dispose()
        $outputStream.Dispose()
    }
    throw 'Expected a failure response'
}
$wsusErrorXml='<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultstring>Server error: request denied&#xA;at Example.Fail()</faultstring><detail><ErrorCode>ServerBusy</ErrorCode><Message>请稍后重试。</Message><ID>never-export</ID></detail></s:Fault></s:Body></s:Envelope>'
foreach ($http in '500 Internal Server Error','200 OK') {
    $response=Get-WsusFixtureError $http $wsusErrorXml
    $expectedText='faultstring: Server error: request denied | Message: 请稍后重试。'
    if ($http.StartsWith('500')) { $expectedText="HTTP/1.1 $http | $expectedText" }
    Assert-Wsus ($response.Code -ceq 'SOAP_ServerBusy' -and $response.ServerMessage -ceq $expectedText) "SOAP error on HTTP $http"
}
$badXml=$wsusErrorXml.Replace('Server error: request denied','password: do-not-export').Replace('请稍后重试。','<Nested>must be ignored</Nested>')
$response=Get-WsusFixtureError '500 Internal Server Error' $badXml
Assert-Wsus ($response.ServerMessage -ceq 'HTTP/1.1 500 Internal Server Error') 'untrusted SOAP fields'
$response=Get-WsusFixtureError '200 OK' $badXml
Assert-Wsus (!$response.ServerMessage -and $response.Code -ceq 'SOAP_ServerBusy') 'no raw SOAP fallback'
$response=Get-WsusFixtureError '503 Service Unavailable' 'WSUS is busy.' 'text/plain; charset=utf-8'
Assert-Wsus ($response.Code -ceq 'HTTP_503' -and $response.ServerMessage -ceq 'HTTP/1.1 503 Service Unavailable | WSUS is busy.') 'bounded plain text'
$deniedPage='<!DOCTYPE html><html><head><meta charset="utf-8"><title>IIS 10.0 Detailed Error - 403.14 - Forbidden</title></head><body>C:\private</body></html>'
$response=Get-WsusFixtureError '403 Forbidden' $deniedPage 'text/html' -File
Assert-Wsus ($response.Code -ceq 'ACCESS_DENIED' -and $response.ServerMessage -ceq 'HTTP/1.1 403 Forbidden | IIS 10.0 Detailed Error - 403.14 - Forbidden') 'only the IIS title'
foreach ($unsafe in 'Authorization: Basic abc','password abc','token abc','CookieData abc','Bearer abc',
    'PRIVATE_RESPONSE','https://server/Content?sig=abc','C:\private','at Example.Internal.DoWork()',('x'*245),"Denied`r`nPrivate",
    "Denied$([char]0x202E)hidden","Denied$([char]0x1B)hidden",'X-Private: value','<script>test</script>') {
    $response=Get-WsusFixtureError '404 secret' $unsafe 'text/plain' -File
    Assert-Wsus ($response.Code -ceq 'MISSING' -and $response.ServerMessage -ceq 'HTTP/1.1 404') 'reject unsafe reason and body'
}
$response=Get-WsusFixtureError '500 Internal Server Error' ($deniedPage.Replace('Forbidden','&#x202E;hidden')) 'text/html' -File
Assert-Wsus ($response.ServerMessage -ceq 'HTTP/1.1 500 Internal Server Error') 'reject encoded title control characters'
foreach ($badPage in '<html><body><title>not an error heading</title></body></html>',($deniedPage+('x'*32KB))) {
    $response=Get-WsusFixtureError '403 Forbidden' $badPage 'text/html' -File
    Assert-Wsus ($response.ServerMessage -ceq 'HTTP/1.1 403 Forbidden') 'reject misplaced or oversized pages'
}
# Replay both identities of a Windows 11 .NET update through the full planner.
# 使用真实的目录摘要和模拟的服务端修订编号，不访问网络或创建补丁目录。
& {
    function Test-NemesX64 { $true }
    function Get-PackageStates([string[]]$KBs) { @{KB5138063='ABSENT'; KB5137299='ABSENT'; KB5143579='ABSENT'; KB5143899='ABSENT'; KB5043080='INSTALLED'; KB5124010='INSTALLED'} }
    $globalPkg=$NemesCatalog | Where-Object { $_.Build -eq 26300 -and $_.KB -eq 'KB5137299' }
    $child=$globalPkg.WsusPayload
    $globalId=$globalPkg.UpdateID
    $localId=$child.UpdateID
    $parentId=$child.ParentID
    $parentCore="<UpdateIdentity UpdateID='$parentId' RevisionNumber='100'/><Relationships><BundledUpdates><UpdateIdentity UpdateID='$localId' RevisionNumber='100'/></BundledUpdates></Relationships>"
    $childCore="<UpdateIdentity UpdateID='$localId' RevisionNumber='100'/>"
    $standaloneCore="<UpdateIdentity UpdateID='$globalId' RevisionNumber='101'/>"
    $otherCore="<UpdateIdentity UpdateID='00000000-aaaa-4100-b123-123456789001' RevisionNumber='200'/><Relationships><SupersededUpdates><UpdateIdentity UpdateID='$globalId'/></SupersededUpdates></Relationships>"
    $plainCab='<Files><File Digest="NxOxrdjkIvVIqK1H51hitJdgwGo=" DigestAlgorithm="SHA1" FileName="Windows11.0-KB5137299-x64-NDP481.cab" Size="106487352" PatchingType="SelfContained"><AdditionalDigest Algorithm="SHA256">jSTrQ1iDRpwL8gP9mSyfeqp4bk2ziDQU2UshQ0Ep/wg=</AdditionalDigest></File></Files>'
    $cabLocation='<FileLocations><FileLocation><FileDigest>NxOxrdjkIvVIqK1H51hitJdgwGo=</FileDigest><Url>https://10.20.30.40:8531/Content/AA/pinned.cab</Url></FileLocation></FileLocations>'
    $revisedFile='<Files><File Digest="AAAAAAAAAAAAAAAAAAAAAAAAAAA=" DigestAlgorithm="SHA1" FileName="Windows11.0-KB5137299-x64-NDP481.msu" Size="107000001" PatchingType="SelfContained"><AdditionalDigest Algorithm="SHA256">jSTrQ1iDRpwL8gP9mSyfeqp4bk2ziDQU2UshQ0Ep/wg=</AdditionalDigest></File></Files>'
    $revisionUrl="<FileLocations><FileLocation><FileDigest>$first</FileDigest><Url>https://10.20.30.40:8531/Content/new.msu</Url></FileLocation></FileLocations>"
    $syncMachine=@{Host='WEB-01';Build=26300;ProductType=1;UBR=0;Elevated=$true;Decision=@{Plan=@{MissingKBs='KB5137299';CoveredKBs='';UnverifiedKBs=''}}}
    $calls=[Collections.Generic.List[string]]::new()
    $probe=@{}
    function Invoke-NemesPost($Origin,$PinnedIp,$Path,$Action,$Bytes,[switch]$SkipCertificateCheck) {
        $op=$Action.Split('/')[-1]
        $calls.Add($op)
        $bodyText=[Text.Encoding]::UTF8.GetString($Bytes)
        $probe[$op]=$bodyText
        if ($op -eq 'GetExtendedUpdateInfo2' -and $probe.Reject) { Stop-NemesQuery $probe.Reject }
        if ($op -eq 'SyncUpdates' -and $probe.RejectSync) { Stop-NemesQuery $probe.RejectSync }
        if ($op -eq 'GetFileLocations' -and $probe.RejectLocations) { Stop-NemesQuery $probe.RejectLocations }
        if ($op -eq 'GetFileLocations') {
            $probe.Lookup+=@($bodyText)
            if ($probe.DenyFallback -and $calls -contains 'GET') { Stop-NemesQuery HTTP_403 }
        }
        if ($op -eq 'SyncUpdates' -and $probe.Stream) {
            $probe.Page++
            $reply="<NewUpdates><UpdateInfo><ID>$($probe.Page)</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[<UpdateIdentity UpdateID='$localId' RevisionNumber='$($probe.Page)'/>]]></Xml></UpdateInfo></NewUpdates><Truncated>false</Truncated>"
        } elseif ($op -eq 'SyncUpdates' -and $probe.ChangeRepeated -and $bodyText -like '*<int>31</int>*') {
            $reply=$wsusResults.SyncUpdates.Replace($localId,$globalId)
        } elseif ($op -eq 'SyncUpdates' -and $probe.Revoked -and $bodyText -like '*<int>31</int>*') {
            $reply=$probe.Revoked+'<Truncated>false</Truncated>'
        } elseif ($op -eq 'SyncUpdates' -and !$probe.Repeat -and $bodyText -like '*<int>*' -and $wsusResults.SyncUpdates -notlike '*<Truncated>true*') {
            $reply='<Truncated>false</Truncated>'
        } elseif ($op -eq 'SyncUpdates' -and !$probe.Repeat -and $bodyText -like '*<int>42</int>*') {
            $reply='<Truncated>false</Truncated>'
        } elseif ($wsusResults.ContainsKey($op)) { $reply=$wsusResults[$op] }
        else { throw 'Unexpected WSUS action' }
        if ($op -eq 'GetFileLocations') {
            $list=[xml]$reply
            foreach ($node in $list.SelectNodes('FileLocations/FileLocation')) {
                if (!$bodyText.Contains($node.FileDigest)) { [void]$node.ParentNode.RemoveChild($node) }
            }
            $reply=$list.OuterXml
            if ($probe.NewCookie) { $reply+='<NewCookie><Expiration>2031-01-01T01:00:00Z</Expiration><EncryptedData>YQ==</EncryptedData></NewCookie>' }
        }
        $ns=$Action.Substring(0,$Action.LastIndexOf('/'))
        $wire='<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><'+$op+'Response xmlns="'+$ns+'"><'+$op+'Result>'+$reply+'</'+$op+'Result></'+$op+'Response></s:Body></s:Envelope>'
        return ,[Text.Encoding]::UTF8.GetBytes($wire)
    }
    function Invoke-NemesTransfer($Directory,$Url,$Sha256,$Size,$PinnedIp,$Sha1,[switch]$SkipCertificateCheck,[switch]$Cab,[switch]$Exe) {
        if ($Exe) {
            $calls.Add('GET-EXE')
            if ($Cab -or $Sha256 -cne $exePin.SHA256 -or $Url -cne 'https://10.20.30.40:8531/Content/AB/pinned.exe' -or
                $Size -ne $exePin.Size -or $Sha1 -cne '898F7F3A4AF771EAE8EBD8B24FDBAA28D6EBB20B') { throw 'unexpected EXE transfer' }
            return @{State='VERIFIED';File=$Sha256+'.exe';SHA256=$Sha256}
        }
        if (!$Cab) {
            $calls.Add('GET-MSU')
            if ($Sha256 -cne $globalPkg.SHA256 -or $Url -cne 'https://10.20.30.40:8531/Content/exact.msu') { throw 'unexpected MSU transfer' }
            return @{State='VERIFIED';File=$Sha256+'.msu';SHA256=$Sha256}
        }
        $calls.Add('GET')
        if ($probe.CabFailure) { return @{State=$probe.CabFailure;ServerMessage=$probe.CabMessage} }
        if ($Url -cne 'https://10.20.30.40:8531/Content/AA/pinned.cab' -or
            $Sha256 -cne $child.SHA256 -or $Size -ne $child.Size -or $Sha1 -cne '3713B1ADD8E422F548A8AD47E75862B49760C06A') { throw 'unexpected transfer' }
        @{State='VERIFIED';File=$Sha256+'.cab';SHA256=$Sha256}
    }
    function Test-WsusLive([switch]$Skip,[switch]$Download,[switch]$AllowCab) {
        $calls.Clear()
        $probe.Lookup=@()
        Get-NemesDownloads $syncMachine 'https://10.20.30.40:8531' $PSScriptRoot -QueryOnly:(!$Download) -AllowCab:$AllowCab -SkipCertificateCheck:$Skip 3>$null 6>$null
    }
    $exePin=($NemesCatalog | Where-Object KB -eq 'KB5138063').WsusPayload
    $syncMachine.Build=28000
    $syncMachine.Decision.Plan.MissingKBs='KB5138063'
    $wsusResults.GetExtendedUpdateInfo2='<Updates/>'
    $wsusResults.GetFileLocations="<FileLocations><FileLocation><FileDigest>$($exePin.Digest)</FileDigest><Url>https://10.20.30.40:8531/Content/AB/pinned.exe</Url></FileLocation></FileLocations>"
    $result=Test-WsusLive -Download
    $row=$result.Items[0]
    Assert-Wsus ($result.State -ceq 'READY' -and $row.ExeOffered -and !$row.MsuOffered -and !$row.CabOffered -and !$row.MsuCatalogUrl -and
        $probe.GetExtendedUpdateInfo2.Contains($exePin.UpdateID) -and $probe.Lookup.Count -eq 1 -and $probe.Lookup[0].Contains($exePin.Digest) -and
        $row.PackageType -ceq 'EXE' -and $row.File -ceq ($exePin.SHA256+'.exe') -and $calls[-1] -ceq 'GET-EXE') 'WSUS exact EXE digest and child update identity'
    $wsusResults.GetFileLocations=$wsusResults.GetFileLocations.Replace('pinned.exe','pinned.msu')
    $result=Test-WsusLive -Download
    Assert-Wsus ($result.Items[0].State -ceq 'SOURCE_REJECTED' -and $calls -notcontains 'GET-EXE') 'WSUS extension mismatch rejected'
    $syncMachine.Build=26300
    $syncMachine.Decision.Plan.MissingKBs='KB5137299'
    $wsusResults.GetFileLocations='<FileLocations/>'
    $wsusResults.GetExtendedUpdateInfo2='<Updates/>'
    $wsusResults.SyncUpdates="<NewUpdates><UpdateInfo><ID>21</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[$parentCore]]></Xml></UpdateInfo><UpdateInfo><ID>31</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[$childCore]]></Xml></UpdateInfo></NewUpdates><Truncated>false</Truncated>"
    $wsusResults.GetExtendedUpdateInfo="<Updates><Update><ID>31</ID><Xml><![CDATA[$plainCab]]></Xml></Update><Update><ID>21</ID><Xml><![CDATA[<ExtendedProperties><KBArticleID>5137299</KBArticleID></ExtendedProperties>]]></Xml></Update></Updates>$cabLocation"
    $result=Test-WsusLive -Download
    $row=$result.Items[0]
    Assert-Wsus ($result.State -ceq 'READY' -and $row.LocationSource -ceq 'GET_EXTENDED_UPDATE_INFO' -and $row.PackageType -ceq 'CAB' -and
        $row.MetadataState -ceq 'MATCHED' -and $row.File -ceq ($child.SHA256+'.cab') -and $row.MetadataEn -match 'Full WSUS CAB' -and
        $row.RevisionNumber -eq 100 -and $row.UpdateID -ceq $localId) 'advertised CAB with known Microsoft identity'
    Assert-Wsus ($probe.GetExtendedUpdateInfo -match '<int>31</int>' -and $probe.GetExtendedUpdateInfo -notmatch 'FileUrl' -and
        ($calls -join ',') -like '*,GetExtendedUpdateInfo2,GetFileLocations,GetFileLocations,SyncUpdates,*' -and $calls[-1] -ceq 'GET') 'server-specific revision IDs and real advertised URL'
    $wsusResults.SyncUpdates='<NewUpdates/><Truncated>false</Truncated>'
    $wsusResults.GetExtendedUpdateInfo2="<Updates><Update><ID>44</ID><Xml><![CDATA[$childCore$plainCab]]></Xml></Update></Updates>$cabLocation"
    $result=Test-WsusLive
    Assert-Wsus ($result.State -ceq 'QUERY_ONLY' -and $result.Items[0].LocationSource -ceq 'GET_EXTENDED_UPDATE_INFO2' -and
        $probe.GetExtendedUpdateInfo2 -match $localId -and $probe.GetExtendedUpdateInfo2 -match 'FileUrl' -and $probe.GetExtendedUpdateInfo2 -notmatch '>Core<' -and $calls -notcontains 'GET') 'global child lookup, no transfer'
    foreach ($partial in '<Updates/>','<Updates><Update><ID>44</ID></Update></Updates>',"<Updates><Update><ID>44</ID><Xml><![CDATA[$plainCab]]></Xml></Update></Updates>") {
        $wsusResults.GetExtendedUpdateInfo2=$partial+$cabLocation
        $result=Test-WsusLive
        $row=$result.Items[0]
        Assert-Wsus ($result.State -ceq 'QUERY_ONLY' -and $row.CabOffered -and !$row.MsuOffered -and
            $row.LocationSource -ceq 'GET_EXTENDED_UPDATE_INFO2' -and $row.MetadataState -ceq 'PINNED' -and
            !$row.RevisionNumber -and !$probe.Lookup.Count -and
            $probe.GetExtendedUpdateInfo2.Contains('<EncryptedData>YWJj</EncryptedData>')) 'identity-free response binds a pinned digest only and keeps previous cookie'
    }
    # The Windows 11 cumulative update and checkpoint share an update identity.
    $pins=@($NemesCatalog | Where-Object { $_.Build -eq 26300 -and $_.KB -in 'KB5043080','KB5143579' } | ForEach-Object { $_.WsusPayload })
    $pinTrace=@{Packages=$pins; Metadata=@{}}
    $parts=foreach ($pin in $pins) {
        $pinTrace.Metadata[$pin.Digest]=@{}
        "<FileLocation><FileDigest>$($pin.Digest)</FileDigest><Url>https://10.20.30.40:8531/Content/$($pin.Name)</Url></FileLocation>"
    }
    $wsusResults.GetExtendedUpdateInfo2='<FileLocations>'+($parts -join '')+'</FileLocations>'
    $pinMap=[hashtable]::new([StringComparer]::Ordinal)
    Add-NemesExtendedById $wsusPost $pinTrace '<cookie/>' ([ordered]@{}) ([xml]'<Config/>').DocumentElement $pinMap
    Assert-Wsus ($pinMap.Count -eq 2 -and $pinMap[$pins[0].Digest] -ne $pinMap[$pins[1].Digest]) 'separate digests under one child revision'
    $parentPkg=$NemesCatalog | Where-Object { $_.Build -eq 14393 -and $_.Product -eq 'Server' -and $_.KB -eq 'KB5137295' }
    $wsusResults.GetExtendedUpdateInfo2='<Updates/>'
    $parentTrace=@{Packages=@($parentPkg,$parentPkg.WsusPayload); Metadata=@{}}
    Add-NemesExtendedById $wsusPost $parentTrace '<cookie/>' ([ordered]@{}) ([xml]'<Config/>').DocumentElement $pinMap
    $request=$wsusCalls[-1].OuterXml
    Assert-Wsus ($request.Contains('<UpdateID>'+$parentPkg.UpdateID+'</UpdateID><RevisionNumber>'+$parentPkg.WsusPayload.ParentRevision+'</RevisionNumber>') -and
        $request.Contains($parentPkg.WsusPayload.UpdateID)) 'query documented parent and child revisions without guessing'
    $wsusResults.GetExtendedUpdateInfo2="<Updates><Update><ID>44</ID><Xml><![CDATA[$revisedFile]]></Xml></Update></Updates>$revisionUrl"
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].State -ceq 'NO_LOCATION' -and !$probe.GetFileLocations.Contains($first)) 'unbound XML cannot authorize an unknown digest'
    $wsusResults.GetExtendedUpdateInfo2=$cabLocation.Replace('</FileLocations>',($cabLocation.Replace('<FileLocations>','').Replace('pinned.cab','other.cab')))
    $result=Test-WsusLive
    Assert-Wsus ($result.State -ceq 'WSUS_ERROR' -and $calls -notcontains 'GetFileLocations') 'conflicting digest locations are rejected'
    $wsusResults.GetExtendedUpdateInfo2='<Updates/>'
    $wsusResults.GetFileLocations=$cabLocation
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].LocationSource -ceq 'GET_FILE_LOCATIONS' -and $probe.GetFileLocations.Contains($child.Digest) -and
        !$probe.GetFileLocations.Contains($globalPkg.Digest) -and $result.Items[0].MetadataState -ceq 'PINNED') 'ask for the exact CAB digest first'
    $msuLocation="<FileLocation><FileDigest>$($globalPkg.Digest)</FileDigest><Url>https://10.20.30.40:8531/Content/exact.msu</Url></FileLocation>"
    $wsusResults.GetFileLocations="<FileLocations>$msuLocation</FileLocations>"
    $result=Test-WsusLive -Download
    $row=$result.Items[0]
    Assert-Wsus ($result.State -eq 'READY' -and $row.MsuOffered -and !$row.CabOffered -and !$row.CabMissing -and $row.PackageType -eq 'MSU' -and
        $row.MsuCatalogUrl.EndsWith($globalId) -and ($calls -join ',') -like '*,GetFileLocations,GetFileLocations,GET-MSU' -and
        $probe.Lookup[0].Contains($child.Digest) -and !$probe.Lookup[0].Contains($globalPkg.Digest) -and
        $probe.Lookup[1].Contains($globalPkg.Digest) -and !$probe.Lookup[1].Contains($child.Digest)) 'MSU-only WSUS source still works after a CAB lookup miss'
    $both=$cabLocation.Replace('</FileLocations>',($msuLocation+'</FileLocations>'))
    $wsusResults.GetFileLocations=$both
    $result=Test-WsusLive -AllowCab
    $row=$result.Items[0]
    Assert-Wsus (!$row.MsuOffered -and $row.CabOffered -and $row.PackageType -ceq 'CAB' -and $row.MsuCatalogUrl.EndsWith($globalId) -and
        $probe.Lookup.Count -eq 1 -and !$probe.Lookup[0].Contains($globalPkg.Digest)) 'query only skips all MSU requests when a CAB has a location'
    $probe.RejectSync='TIMEOUT'
    $result=Test-WsusLive -Download
    Assert-Wsus ($result.State -eq 'READY' -and $result.Items[0].PackageType -eq 'CAB' -and !$result.Items[0].CabMissing -and
        $calls -notcontains 'GET-MSU' -and $calls -contains 'GET' -and $calls -notcontains 'SyncUpdates') 'take a pinned CAB without querying MSU or full synchronization'
    $probe.CabFailure='MISSING'
    $probe.NewCookie=$true
    foreach ($code in 404,410) {
        $probe.CabMessage="HTTP/1.1 $code Not Found"
        $result=Test-WsusLive -Download
        $row=$result.Items[0]
        Assert-Wsus ($result.State -eq 'READY' -and $row.CabMissing -and $row.CabServerMessage -ceq $probe.CabMessage -and !$row.ServerMessage -and
            $row.MsuCatalogUrl -ceq ('https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid='+$globalId) -and
            $row.PackageType -eq 'MSU' -and $row.UpdateID -eq $globalId -and $row.SHA256 -eq $globalPkg.SHA256 -and
            $row.MetadataEn -like '*404*' -and $probe.Lookup[1].Contains('<EncryptedData>YQ==</EncryptedData>') -and
            ($calls -join ',') -ceq 'GetConfig,GetAuthorizationCookie,GetCookie,GetExtendedUpdateInfo2,GetFileLocations,GET,GetFileLocations,GET-MSU') "HTTP $code allows the matching MSU using the same session"
    }
    $summary=@{Downloads=$result;Summary=@{};SummaryEn=@{}}
    Add-DownloadSummary $summary $summary.Summary
    Add-DownloadSummary $summary $summary.SummaryEn -English
    $lines=Get-DownloadLines $summary
    Assert-Wsus (@($lines -like '*HTTP/1.1 410 Not Found*').Count -eq 1 -and
        ($lines -join ' ') -like '*服务端原文 / Server response*CAB*HTTP/1.1 410 Not Found*') 'retain the original CAB failure once, distinct from a successful MSU'
    $probe.Remove('NewCookie')
    $probe.DenyFallback=$true
    $result=Test-WsusLive -Download
    Assert-Wsus ($result.State -eq 'WSUS_ERROR' -and $result.Diagnostic.Stage -eq 'GetFileLocations' -and
        $result.Diagnostic.Code -eq 'HTTP_403' -and $calls -notcontains 'GET-MSU') 'never hide a fallback query denial'
    $probe.Remove('DenyFallback')
    $probe.Remove('RejectSync')
    $wsusResults.GetFileLocations=$cabLocation
    $result=Test-WsusLive -Download
    Assert-Wsus ($result.State -eq 'INCOMPLETE' -and $result.Items[0].State -eq 'MISSING' -and $result.Items[0].CabMissing -and
        $calls -contains 'SyncUpdates' -and $calls -notcontains 'GET-MSU') 'a missing CAB with no alternate MSU remains missing'
    $wsusResults.GetFileLocations=$both
    foreach ($reason in 'HASH_ERROR','SIGNATURE_ERROR','ACCESS_DENIED','FAILED') {
        $probe.CabFailure=$reason
        $result=Test-WsusLive -Download
        Assert-Wsus ($result.State -eq 'INCOMPLETE' -and $result.Items[0].State -eq $reason -and !$result.Items[0].CabMissing -and
            $probe.Lookup.Count -eq 1 -and $calls -notcontains 'GET-MSU') "never retry an MSU after $reason even if free text says 410"
    }
    $probe.Remove('CabFailure')
    $probe.Remove('CabMessage')
    $wsusResults.GetFileLocations=$both.Replace('10.20.30.40:8531/Content/AA/pinned.cab','example.invalid/Content/AA/pinned.cab')
    $result=Test-WsusLive -Download
    Assert-Wsus ($result.Items[0].State -eq 'SOURCE_REJECTED' -and $calls -notcontains 'GET-MSU' -and $calls -notcontains 'GET') 'invalid CAB origin stops without MSU fallback'
    $wsusResults.GetFileLocations=$cabLocation
    $result=Test-WsusLive -Download -AllowCab
    Assert-Wsus ($result.State -ceq 'READY' -and $result.Items[0].SyncState -eq 'NOT_NEEDED' -and $calls -notcontains 'SyncUpdates') 'legacy opt-in remains accepted and skips broad sync'
    $syncMachine.Decision.Plan.MissingKBs='KB5137299,KB5143579'
    $probe.RejectSync='METADATA_LIMIT'
    $result=Test-WsusLive
    $resolved=$result.Items | Where-Object { $_.KB -eq 'KB5137299' }
    $pending=$result.Items | Where-Object { $_.ForKB -eq 'KB5143579' }
    Assert-Wsus ($resolved.SyncState -eq 'NOT_NEEDED' -and $resolved.State -eq 'QUERY_ONLY' -and !$resolved.MetadataFallback.Count -and
        $pending.State -eq 'NO_LOCATION' -and $pending.SyncState -eq 'SIZE_LIMIT') 'partial coverage does not downgrade a different resolved target'
    $syncMachine.Decision.Plan.MissingKBs='KB5137299'
    $probe.Reject='HTTP_405'
    $result=Test-WsusLive
    Assert-Wsus ($result.State -ceq 'QUERY_ONLY' -and $result.Items[0].MetadataState -ceq 'PINNED' -and
        $result.Items[0].MetadataFallback -contains 'GetExtendedUpdateInfo2:UNSUPPORTED') 'unsupported operation falls back to known digests'
    $probe.Reject='SOAP_FileLocationChanged'
    $result=Test-WsusLive
    Assert-Wsus ($result.State -eq 'QUERY_ONLY' -and $result.Items[0].MetadataFallback -contains 'GetExtendedUpdateInfo2:LOCATION_CHANGED' -and
        $result.Items[0].LocationSource -ceq 'GET_FILE_LOCATIONS') 'an explicit file location change requests fresh pinned URLs'
    $probe.Reject='HTTP_403'
    $result=Test-WsusLive
    Assert-Wsus ($result.State -ceq 'WSUS_ERROR' -and $result.Diagnostic.Code -ceq 'HTTP_403' -and $calls -notcontains 'GetFileLocations') 'no fallback on access failure'
    $probe.Remove('Reject')
    $wsusResults.GetFileLocations='<FileLocations/>'
    $probe.RejectSync='METADATA_LIMIT'
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].MetadataState -ceq 'LIMITED' -and $result.Items[0].SyncState -ceq 'SIZE_LIMIT' -and
        $result.Items[0].MetadataFallback -contains 'SyncUpdates:SIZE_LIMIT' -and $result.Items[0].MetadataEn -like '*4 MiB*' -and
        $result.Items[0].MsuCatalogUrl -ceq ('https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid='+$globalId)) 'bounded sync failure retains the catalog reference'
    $probe.Remove('RejectSync')
    $wsusResults.SyncUpdates='<NewUpdates/><Truncated>true</Truncated>'
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].SyncState -eq 'NO_PROGRESS' -and @($calls | Where-Object { $_ -eq 'SyncUpdates' }).Count -eq 1) 'stop immediately on an empty truncated page'
    $wsusResults.SyncUpdates="<NewUpdates><UpdateInfo><ID>31</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[$childCore]]></Xml></UpdateInfo></NewUpdates><Truncated>true</Truncated>"
    $wsusResults.GetExtendedUpdateInfo="<Updates><Update><ID>31</ID><Xml><![CDATA[$plainCab]]></Xml></Update></Updates>$cabLocation"
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].SyncState -eq 'NO_PROGRESS' -and $result.Items[0].MetadataState -eq 'MATCHED' -and $result.Items[0].CabOffered -and
        @($calls | Where-Object { $_ -eq 'SyncUpdates' }).Count -eq 2) 'keep verified targets when a truncated page repeats'
    $probe.ChangeRepeated=$true
    $result=Test-WsusLive
    Assert-Wsus ($result.State -eq 'WSUS_ERROR' -and $calls -notcontains 'GetExtendedUpdateInfo') 'conflicting repeated revisions are not a soft limit'
    $probe.Remove('ChangeRepeated')
    $probe.RejectLocations='HTTP_404'
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].CabOffered -and $result.Items[0].MetadataFallback -contains 'GetFileLocations:UNSUPPORTED' -and
        $result.Items[0].MetadataFallback -contains 'SyncUpdates:NO_PROGRESS') 'unsupported digest lookup can use verified exact files from partial synchronization'
    $probe.RejectLocations='HTTP_403'
    $result=Test-WsusLive
    Assert-Wsus ($result.State -eq 'WSUS_ERROR' -and $calls -notcontains 'SyncUpdates') 'no sync fallback after a denied digest lookup'
    $probe.Remove('RejectLocations')
    $wsusResults.SyncUpdates=$wsusResults.SyncUpdates.Replace('<Truncated>true','<Truncated>false')
    foreach ($final in '<OutOfScopeRevisionIDs><int>31</int></OutOfScopeRevisionIDs>',
        '<ChangedUpdates><UpdateInfo><ID>31</ID><IsLeaf>true</IsLeaf><Deployment><Action>Uninstall</Action></Deployment></UpdateInfo></ChangedUpdates>') {
        $probe.Revoked=$final
        $result=Test-WsusLive
        Assert-Wsus ($result.Items[0].SyncState -eq 'COMPLETE' -and !$result.Items[0].CabOffered -and
            $calls -notcontains 'GetExtendedUpdateInfo') 'a later page can revoke a leaf-only deployment'
    }
    $probe.Remove('Revoked')
    $probe.Stream=$true
    $probe.Page=0
    $wsusResults.GetExtendedUpdateInfo='<Updates/>'
    $result=Test-WsusLive
    Assert-Wsus ($probe.Page -eq 32 -and $result.Items[0].SyncState -eq 'PAGE_LIMIT' -and
        $result.Items[0].MetadataFallback -contains 'SyncUpdates:PAGE_LIMIT') 'bounded paging while the server keeps returning new leaf revisions'
    $probe.Remove('Stream')
    $many=foreach ($n in 1..65) {
        "<UpdateInfo><ID>$n</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[<UpdateIdentity UpdateID='$localId' RevisionNumber='$n'/>]]></Xml></UpdateInfo>"
    }
    $wsusResults.SyncUpdates='<NewUpdates>'+($many -join '')+'</NewUpdates><Truncated>false</Truncated>'
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].SyncState -eq 'TARGET_LIMIT' -and @($calls | Where-Object { $_ -eq 'GetExtendedUpdateInfo' }).Count -eq 16) 'at most 64 selected revisions per discovery'
    $detect="<UpdateIdentity UpdateID='00000000-aaaa-4100-b123-123456789002' RevisionNumber='1'/><ApplicabilityRules><IsInstalled><And><b.Processor Architecture='9'/><b.WindowsVersion Comparison='GreaterThanOrEqualTo' BuildNumber='26100' ProductType='1'/></And></IsInstalled></ApplicabilityRules>"
    $wsusResults.SyncUpdates="<NewUpdates><UpdateInfo><ID>42</ID><IsLeaf>false</IsLeaf><Xml><![CDATA[$detect]]></Xml></UpdateInfo><UpdateInfo><ID>43</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[$standaloneCore]]></Xml></UpdateInfo><UpdateInfo><ID>44</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[$otherCore]]></Xml></UpdateInfo></NewUpdates><Truncated>true</Truncated><NewCookie><Expiration>2026-12-31T13:59:59Z</Expiration><EncryptedData>YQ==</EncryptedData></NewCookie>"
    $wsusResults.GetExtendedUpdateInfo="<Updates><Update><ID>43</ID><Xml><![CDATA[$standaloneCore<ExtendedProperties><KBArticleID>5137299</KBArticleID></ExtendedProperties>$revisedFile]]></Xml></Update><Update><ID>44</ID><Xml><![CDATA[<ExtendedProperties><KBArticleID>5999999</KBArticleID></ExtendedProperties>]]></Xml></Update></Updates>$revisionUrl"
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].MetadataState -ceq 'REVISED' -and $result.State -ceq 'QUERY_ONLY' -and
        $result.Items[0].SupersedingKBs -contains 'KB5999999' -and $probe.SyncUpdates -match '<InstalledNonLeafUpdateIDs><int>42</int>' -and
        $probe.SyncUpdates.Contains('<EncryptedData>YQ==</EncryptedData>')) 'strict TLS revision, scoped page and supersession hint'
    $probe.Repeat=$true
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].SyncState -eq 'NO_PROGRESS' -and $result.Items[0].MetadataState -ne 'REVISED' -and
        $result.Items[0].SupersedingKBs -contains 'KB5999999' -and !$result.Items[0].MsuOffered -and !$probe.GetFileLocations.Contains($first)) 'partial sync may supply a hint but never a new digest'
    $probe.Remove('Repeat')
    $result=Test-WsusLive -Skip
    Assert-Wsus ($result.Items[0].State -ceq 'NO_LOCATION' -and $result.Items[0].MetadataState -ceq 'UNVERIFIED' -and
        !$probe.GetFileLocations.Contains($first)) 'TLS exception cannot authorize revised hashes'
    $validRevision=$wsusResults.GetExtendedUpdateInfo
    $wsusResults.GetExtendedUpdateInfo=$validRevision.Replace('<KBArticleID>5137299</KBArticleID>','')
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].MetadataState -ceq 'UNVERIFIED') 'filename alone cannot authorize a revision'
    $wsusResults.GetExtendedUpdateInfo=$validRevision.Replace('-KB5137299-', '-KB5777777-')
    $result=Test-WsusLive
    Assert-Wsus ($result.Items[0].MetadataState -ceq 'UNVERIFIED' -and $calls -notcontains 'GET') 'wrong KB cannot authorize MSU'
    $wsusResults.GetExtendedUpdateInfo=$wsusResults.GetExtendedUpdateInfo.Replace('<ID>43</ID>','<ID>45</ID>')
    $result=Test-WsusLive
    Assert-Wsus ($result.State -ceq 'WSUS_ERROR' -and $calls -notcontains 'GET') 'foreign revision never reaches transfer'
}
# A WSUS request alone never authorizes disclosing local hardware information.
# 仅使用模拟的系统资料、HTTP 500 和 SOAP 响应测试注册，绝不访问真实 WSUS。
& {
    $calls=[Collections.Generic.List[string]]::new()
    $fixture=@{Flag='true';Reads=0;Failures=0;Reject='SyncUpdates';Fault='RegistrationRequired'
        Wua='10.0.20348.123';BiosDate=[datetime]'2021-12-31';Response=''}
    $sample=@{Host='OTHER-PC';Build=26300;ProductType=1;UBR=0;Elevated=$true
        Decision=@{Plan=@{MissingKBs='KB5137299';CoveredKBs='';UnverifiedKBs=''}}}
    $pkg=$NemesCatalog | Where-Object { $_.Build -eq 26300 -and $_.KB -eq 'KB5137299' }
    $fixtureChild=$pkg.WsusPayload
    $wsusResults.GetFileLocations='<FileLocations/>'
    $wsusResults.GetExtendedUpdateInfo2='<Updates/>'
    $fixtureCore="<UpdateIdentity UpdateID='$($fixtureChild.UpdateID)' RevisionNumber='$($fixtureChild.RevisionNumber)'/>"
    $wsusResults.SyncUpdates="<NewUpdates><UpdateInfo><ID>32</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[$fixtureCore]]></Xml></UpdateInfo></NewUpdates><Truncated>false</Truncated><NewCookie><Expiration>2031-02-02T03:04:05Z</Expiration><EncryptedData>YWJk</EncryptedData></NewCookie>"
    $fixtureFiles="<Files><File Digest='$($fixtureChild.Digest)' FileName='$($fixtureChild.Name)' Size='$($fixtureChild.Size)'/></Files>"
    $wsusResults.GetExtendedUpdateInfo="<Updates><Update><ID>32</ID><Xml><![CDATA[$fixtureFiles]]></Xml></Update></Updates><FileLocations><FileLocation><FileDigest>$($fixtureChild.Digest)</FileDigest><Url>https://10.20.30.40:8531/Content/exact.cab</Url></FileLocation></FileLocations>"
    function Test-NemesX64 { $true }
    $fixture.Os=@{Version='10.0.20348';BuildNumber='20348';ProductType=3;SuiteMask=32784
        OperatingSystemSKU=7;OSLanguage=1033;ServicePackMajorVersion=0;ServicePackMinorVersion=0
        Caption='Windows Server <2022>';SerialNumber='must-not-export'}
    $fixture.NativeReads=0
    function Get-NemesNativeOs { $fixture.NativeReads++; $fixture.Native }
    function Get-NemesLocalDnsName { if ($fixture.BadDns) { return 'localhost' }; 'REAL-01.corp.example' }
    function Get-PackageStates([string[]]$KBs) { @{KB5137299='ABSENT'} }
    function Get-DllVersion($Path) { if ($Path -notlike '*wuaueng.dll') { throw 'Wrong DLL' }; $fixture.Wua }
    function Get-NemesRegistryBiosDate { if ($fixture.Registry) { [datetime]'2022-05-06' } }
    function Get-CimInstance($ClassName,$Property,$OperationTimeoutSec) {
        $fixture.Reads++
        if ($Property -contains 'SerialNumber') { throw 'Unneeded data' }
        switch ($ClassName) {
            Win32_OperatingSystem {
                if ($fixture.BlockCim) { throw 'must-not-export' }
                [pscustomobject]$fixture.Os
            }
            Win32_BIOS {
                [pscustomobject]@{ReleaseDate=$fixture.BiosDate;SMBIOSBIOSVersion='v4.1';Name='BIOS';SerialNumber='must-not-export'}
            }
            Win32_ComputerSystem {
                if ($fixture.OptionalUnavailable) { throw 'must-not-export' }
                [pscustomobject]@{Manufacturer='A&B';Model='Server 1';SerialNumber='must-not-export'}
            }
            default { throw 'Unexpected data collection' }
        }
    }
    function Invoke-NemesPost($Origin,$PinnedIp,$Path,$Action,$Bytes,[switch]$SkipCertificateCheck) {
        $op=$Action.Split('/')[-1]
        $calls.Add($op)
        $ns=$Action.Substring(0,$Action.LastIndexOf('/'))
        $sent=Read-NemesSoapXml $Bytes
        $fixture[$op]=$sent.Envelope.Body.FirstChild
        $errorReply=($op -eq $fixture.Reject -and $fixture.Failures -gt 0)
        if ($errorReply) {
            $fixture.Failures--
            $body='<s:Fault><faultcode>s:Server</faultcode><faultstring>RegistrationRequired</faultstring><detail><ErrorCode>'+
                $fixture.Fault+'</ErrorCode><Message>need to call RegisterComputer</Message></detail></s:Fault>'
        } elseif ($op -ceq 'RegisterComputer') {
            if ($fixture.HttpError) { Stop-NemesQuery 'HTTP_404' 'REAL-01.corp.example Windows Server' }
            if ($Path -cne '/ClientWebService/Client.asmx' -or $ns -cne 'http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService') { throw 'Wrong registration URL' }
            $body='<RegisterComputerResponse xmlns="'+$ns+'">'+$fixture.Response+'</RegisterComputerResponse>'
        } else {
            $value=$wsusResults[$op]
            if ($op -ceq 'SyncUpdates' -and $fixture.SyncUpdates.OuterXml.Contains('<int>32</int>')) { $value='<Truncated>false</Truncated>' }
            if ($op -ceq 'GetConfig') { $value=$value.Replace('>true<',('>'+$fixture.Flag+'<')) }
            $body='<'+$op+'Response xmlns="'+$ns+'"><'+$op+'Result>'+$value+'</'+$op+'Result></'+$op+'Response>'
        }
        $wire='<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'+$body+'</s:Body></s:Envelope>'
        if (!$errorReply) { return ,[Text.Encoding]::UTF8.GetBytes($wire) }
        $head=('HTTP/1.1 500 Internal Server Error','Content-Type: text/xml',('Content-Length: '+$wire.Length),'','') -join ([string][char]13+[char]10)
        $inputStream=[IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($head+$wire))
        $outputStream=[IO.MemoryStream]::new()
        try {
            Read-NemesResponse $inputStream $outputStream 0 ([Diagnostics.Stopwatch]::StartNew()) -Soap
            return ,$outputStream.ToArray()
        } finally { $inputStream.Dispose(); $outputStream.Dispose() }
    }
    function Test-WsusRegistration([switch]$Allow) {
        $calls.Clear()
        Get-NemesDownloads $sample 'https://10.20.30.40:8531' $PSScriptRoot -QueryOnly -AllowRegistration:$Allow 3>$null 6>$null
    }

    $result=Get-NemesDownloads $sample '' $PSScriptRoot -AllowRegistration
    Assert-Wsus ($result.State -eq 'CONFIG_ERROR' -and !$calls.Count) 'registration requires explicit origin'
    $result=Test-WsusRegistration
    Assert-Wsus ($result.State -eq 'QUERY_ONLY' -and !$result.Registered -and $calls -notcontains 'RegisterComputer') 'no implicit registration even when advertised'
    $fixture.Failures=1
    $result=Test-WsusRegistration
    Assert-Wsus ($result.State -eq 'WSUS_ERROR' -and $result.Diagnostic.Code -ceq 'SOAP_RegistrationRequired' -and !$result.RegistrationAttempted -and
        $result.Diagnostic.Message -like '*-AllowWsusRegistration*' -and $result.Diagnostic.ServerMessage -like '*need to call RegisterComputer*') 'registration permission and original server fault'
    $fixture.Flag='false'
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.State -eq 'QUERY_ONLY' -and !$result.RegistrationAttempted -and !$fixture.Reads) 'no CIM or registration when unnecessary'
    $fixture.Flag='true'
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.State -eq 'QUERY_ONLY' -and $result.Registered -and $result.RegistrationAttempted -and
        ($calls -join ',') -like 'GetConfig,GetAuthorizationCookie,GetCookie,RegisterComputer,GetExtendedUpdateInfo2,GetFileLocations,GetFileLocations,SyncUpdates,*') 'authorized registration precedes sync'
    $req=$fixture.RegisterComputer
    $info=$req.computerInfo
    Assert-Wsus ($req.cookie.EncryptedData -ceq 'YWJj' -and $info.DnsName -ceq 'REAL-01.corp.example' -and $info.DnsName -ceq $fixture.GetAuthorizationCookie.dnsName -and
        $info.OSMajorVersion -eq '10' -and $info.OSMinorVersion -eq '0' -and $info.OSBuildNumber -eq '20348' -and $info.SuiteMask -eq '-32752' -and
        $info.OldProductType -eq '3' -and $info.NewProductType -eq '7' -and $info.OSLocale -eq 'en-US' -and $info.ProcessorArchitecture -eq 'AMD64' -and
        $info.ClientVersionQfeNumber -eq '123' -and $info.BiosReleaseDate -eq '2021-12-31T00:00:00Z' -and $info.ComputerManufacturer -ceq 'A&B' -and
        $info.OSDescription -ceq 'Windows Server <2022>' -and $req.OuterXml -notmatch 'must-not-export|SerialNumber|OTHER-PC|26300|KB5137299') 'real local DNS, build, WUA, suite, OEM escaping and field minimization'
    $fixture.Flag='false'
    $fixture.Failures=1
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.Registered -and $result.State -eq 'QUERY_ONLY' -and ($calls -join ',') -like '*,SyncUpdates,RegisterComputer,SyncUpdates,*') 'registration on structured HTTP 500 permits one retry'
    $fixture.Failures=2
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.Registered -and $result.State -eq 'WSUS_ERROR' -and $result.Diagnostic.Stage -eq 'SyncUpdates' -and
        @($calls | Where-Object { $_ -eq 'RegisterComputer' }).Count -eq 1 -and $result.Diagnostic.MessageEn -like '*still requires*') 'persistent requirement cannot loop'
    $fixture.Failures=1
    $fixture.Fault='Unknown'
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.State -eq 'WSUS_ERROR' -and !$result.RegistrationAttempted) 'free text cannot trigger registration'
    $fixture.Fault='RegistrationRequired'
    $fixture.Reject='GetExtendedUpdateInfo'
    $fixture.Failures=1
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.State -eq 'QUERY_ONLY' -and $result.Registered -and $fixture.RegisterComputer.cookie.EncryptedData -ceq 'YWJk' -and
        ($calls -join ',') -like '*,GetExtendedUpdateInfo,RegisterComputer,GetExtendedUpdateInfo') 'current cookie reused after SyncUpdates'
    $fixture.Reject='SyncUpdates'
    $fixture.Failures=1
    $fixture.HttpError=$true
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.State -eq 'WSUS_ERROR' -and $result.Diagnostic.Stage -eq 'RegisterComputer' -and $result.Diagnostic.Code -eq 'HTTP_404' -and
        !$result.Diagnostic.ServerMessage -and $calls -notcontains 'GetExtendedUpdateInfo') 'registration errors cannot become unsupported metadata fallback'
    $fixture.HttpError=$false
    $fixture.Flag='1'
    foreach ($reply in 'invalid','<RegisterComputerResult/>') {
        $fixture.Response=$reply
        $result=Test-WsusRegistration -Allow
        Assert-Wsus ($result.State -eq 'WSUS_ERROR' -and $result.Diagnostic.Stage -eq 'RegisterComputer' -and !$result.Registered -and $calls -notcontains 'SyncUpdates') 'void reply required'
    }
    $fixture.Response=''
    foreach ($stale in 'RegisterComputer','GetFileLocations') {
        $fixture.Reject=$stale
        $fixture.Fault='CookieExpired'
        $fixture.Failures=1
        $result=Test-WsusRegistration -Allow
        $expected=if ($stale -eq 'RegisterComputer') { 2 } else { 1 }
        Assert-Wsus ($result.Registered -and $result.State -eq 'QUERY_ONLY' -and @($calls | Where-Object { $_ -eq 'RegisterComputer' }).Count -eq $expected -and
            @($calls | Where-Object { $_ -eq 'GetCookie' }).Count -eq 2) 'one stale session renewal, never repeat successful registration'
    }
    $fixture.Reject='RegisterComputer'
    $fixture.Failures=3
    $result=Test-WsusRegistration -Allow
    Assert-Wsus (!$result.Registered -and $result.Diagnostic.Code -eq 'SOAP_CookieExpired' -and !$result.Diagnostic.ServerMessage -and
        @($calls | Where-Object { $_ -eq 'RegisterComputer' }).Count -eq 2) 'bounded cookie renewal and suppressed profile echo'
    function Assert-RegistrationFailure($Result,[string]$Field) {
        $diagnostic=$Result.Diagnostic
        Assert-Wsus ($Result.State -ceq 'WSUS_ERROR' -and $diagnostic.Code -ceq 'REGISTRATION_INFO' -and
            $diagnostic.Stage -ceq 'RegisterComputer' -and $diagnostic.RegistrationField -ceq $Field -and
            $diagnostic.Message.Contains($Field) -and $diagnostic.MessageEn.Contains($Field) -and
            !$diagnostic.ServerMessage -and !$Result.RegistrationAttempted -and !$Result.Registered -and
            $calls -notcontains 'RegisterComputer') "field-specific local registration failure $Field"
        $report=@{Downloads=$Result;Summary=@{};SummaryEn=@{}}
        Add-DownloadSummary $report $report.Summary
        Add-DownloadSummary $report $report.SummaryEn -English
        $lines=Get-DownloadLines $report
        Assert-Wsus (($lines -join ' ') -notmatch '未收到服务端|No server error|REAL-01|must-not-export|20348|32768|2021-12|A&B') "no server or host data for $Field"
    }
    $fixture.Failures=0
    $fixture.BiosDate=$null
    Assert-RegistrationFailure (Test-WsusRegistration -Allow) BiosReleaseDate
    $fixture.Registry=$true
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.Registered -and $fixture.RegisterComputer.computerInfo.BiosReleaseDate -ceq '2022-05-06T00:00:00Z') 'registry date fallback'
    $fixture.Registry=$false
    foreach ($day in '20240229','2024-2-29','2024/02/29','02/29/2024','20240229000000.000000+480') {
        $date=ConvertTo-NemesBiosDate $day
        Assert-Wsus ($date -eq [datetime]'2024-02-29') "BIOS date format $day"
    }
    foreach ($day in '20230229','11/11/11','1752-12-31','20241201junk','') {
        Assert-Wsus ($null -eq (ConvertTo-NemesBiosDate $day)) 'never guess an invalid or ambiguous BIOS date'
    }
    $fixture.BiosDate='20240229000000.000000+480'
    $fixture.Wua='10.0.20348.32768'
    Assert-RegistrationFailure (Test-WsusRegistration -Allow) ClientVersion
    $fixture.Wua='10.0.20348'
    Assert-RegistrationFailure (Test-WsusRegistration -Allow) ClientVersion
    $fixture.Wua='1512.2611.0.0'
    $fixture.Os.SuiteMask=0x20110
    $fixture.Os.Version='10.0.20348.10'
    $fixture.OptionalUnavailable=$true
    $result=Test-WsusRegistration -Allow
    $info=$fixture.RegisterComputer.computerInfo
    Assert-Wsus ($result.Registered -and $info.SuiteMask -ceq '272' -and $info.ClientVersionBuildNumber -ceq '0' -and
        $info.ClientVersionQfeNumber -ceq '0' -and !$info.ComputerManufacturer -and $info.OSBuildNumber -ceq '20348' -and !$fixture.NativeReads) 'unsigned DWORD suite low WORD, zero WUA build, optional hardware skipped'
    $fixture.OptionalUnavailable=$false
    $fixture.Os.SuiteMask=0x28010
    $fixture.Wua='1512.2611.3032.0'
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.Registered -and $fixture.RegisterComputer.computerInfo.SuiteMask -ceq '-32752' -and
        $fixture.RegisterComputer.computerInfo.ClientVersionMajorNumber -ceq '1512') 'suite bit 15 preserved under high DWORD features'
    $fixture.BadDns=$true
    Assert-RegistrationFailure (Test-WsusRegistration -Allow) DnsName
    $fixture.BadDns=$false
    $fixture.Native=$fixture.Os.Clone()
    $fixture.Native.Version='10.0.26100'
    $fixture.Native.BuildNumber='26100'
    $fixture.Native.ProductType=1
    $fixture.Native.OperatingSystemSKU=48
    $fixture.Native.SuiteMask=256
    $fixture.BlockCim=$true
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.Registered -and $fixture.RegisterComputer.computerInfo.OSBuildNumber -ceq '26100' -and $fixture.NativeReads -eq 1) 'native OS snapshot when OS CIM provider fails'
    $fixture.BlockCim=$false
    $fixture.Os.SuiteMask=$null
    $result=Test-WsusRegistration -Allow
    $info=$fixture.RegisterComputer.computerInfo
    Assert-Wsus ($result.Registered -and $info.SuiteMask -ceq '256' -and $info.OSBuildNumber -ceq '26100' -and
        $info.OldProductType -ceq '1' -and $info.NewProductType -ceq '48' -and $fixture.NativeReads -eq 2) 'do not mix conflicting mandatory values across OS snapshots'
    $fixture.Native=$null
    $fixture.Os.SuiteMask=256
    foreach ($field in @{
        Version='OSVersion';BuildNumber='OSVersion';ServicePackMajorVersion='OSServicePack';SuiteMask='SuiteMask'
        ServicePackMinorVersion='OSServicePack';ProductType='OldProductType';OperatingSystemSKU='NewProductType'
    }.GetEnumerator()) {
        $original=$fixture.Os[$field.Key]
        $fixture.Os[$field.Key]=$null
        Assert-RegistrationFailure (Test-WsusRegistration -Allow) $field.Value
        $fixture.Os[$field.Key]=$original
    }
    $fixture.Os.OSLanguage=$null
    $fixture.Os.Caption=$null
    $result=Test-WsusRegistration -Allow
    Assert-Wsus ($result.Registered -and !$fixture.RegisterComputer.computerInfo.OSDescription) 'optional OS data unavailable'
    $unknown=[IO.InvalidDataException]::new('private')
    $unknown.Data['NemesQueryCode']='REGISTRATION_INFO'
    $unknown.Data['NemesRegistrationField']='must-not-export'
    $rejected=Get-NemesQueryDiagnostic RegisterComputer $unknown $true
    Assert-Wsus (!$rejected.RegistrationField -and ($rejected | ConvertTo-Json) -notlike '*must-not-export*') 'only known local issue names may be displayed'
}
# Read actual CIM fields only on the hosted Windows test runner, without printing or sending them.
if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_OS -eq 'Windows' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
    & {
        try {
            $dns=Get-NemesLocalDnsName
            $native=Get-NemesNativeOs
            $local=[xml](Get-NemesComputerInfoXml $dns)
            $info=$local.computerInfo
            $valid=!(Get-NemesOsIssue $native) -and $info.DnsName -ceq $dns -and [int]$info.OSBuildNumber -eq $native.BuildNumber -and
                [int]$info.OSMajorVersion -eq $native.Version.Major -and
                [int]$info.ClientVersionMajorNumber -gt 0 -and $info.ProcessorArchitecture -ceq 'AMD64' -and $info.BiosReleaseDate -like '*T00:00:00Z'
        } catch { $valid=$false }
        Assert-Wsus $valid 'hosted Windows CIM registration data built in memory'
    }
}
Write-Host 'WSUS SOAP fixtures passed / WSUS 协议离线测试通过'
