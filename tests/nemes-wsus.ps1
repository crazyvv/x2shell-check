#requires -Version 5.1
# Replay SOAP messages in memory. No WSUS, Windows Update client, network or local machine identity needed.
# 只在内存中模拟 SOAP 消息，不访问网络或本机更新服务，也不读取本机标识。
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
Write-Host 'WSUS SOAP fixtures passed / WSUS 协议离线测试通过'
