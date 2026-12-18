#requires -Version 5.1
# Offline OSS planning and request policy / 离线核对 OSS 选包与请求策略
$ErrorActionPreference='Stop'
$checker=Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1'
. $checker

function Assert-Oss([bool]$Condition,[string]$Label) {
    if (!$Condition) { throw "OSS test failed / OSS 测试失败 – $Label" }
}

$sets=(Get-Command -Name $checker).ParameterSets
$ossParams=($sets | Where-Object Name -eq 'Oss').Parameters.Name
Assert-Oss ($ossParams -contains 'OssCsv' -and !($ossParams -like '*Wsus*')) 'CLI options are mutually exclusive'
Assert-Oss ((ConvertFrom-NemesOssUrl 'HTTP://Patches.Example.Test/a.cab').Endpoint -ceq 'http://patches.example.test:80') 'HTTP default'
Assert-Oss ((ConvertFrom-NemesOssUrl 'https://10.11.12.13/a.msu').Endpoint -ceq 'https://10.11.12.13:443') 'HTTPS default'
Assert-Oss ((ConvertFrom-NemesOssUrl 'http://203.0.113.18:8080/a.msu').Endpoint -ceq 'http://203.0.113.18:8080') 'custom port'
foreach ($bad in 'https://oss.corp.test','oss.corp.test:0','oss.corp.test:65536','oss.corp.test:080','user@oss.corp.test','a.localhost','localhost',
    '0.1.2.3','127.0.0.1','169.254.169.254','100.100.100.200','224.0.0.1','255.255.255.255','010.0.0.1','1.2.3.256',
    '127.1','::1','[::1]','2098134121','0x7f000001','a.0x7f','x..test','x-.test',"host.test`r`nX-Test") {
    Assert-Oss (!(ConvertFrom-NemesOssUrl "http://$bad/a.cab")) "invalid host $bad"
}
$url='https://oss.example.test/KB5137299.cab'
Assert-Oss (Test-NemesTransferUrl $url 203.0.113.3 -Cab -Oss) 'explicit OSS public pin'
Assert-Oss (!(Test-NemesTransferUrl $url 203.0.113.3 -Cab)) 'WSUS pin policy unchanged'
Assert-Oss (!(Test-NemesTransferUrl $url 203.0.113.3 -Oss)) 'CAB must be explicitly selected'
Assert-Oss (!(Test-NemesTransferUrl 'http://192.168.1.2/abc.msu' 192.168.1.2 -Oss)) 'literal IP must use itself'
foreach ($pin in '','127.0.0.1','169.254.169.254','100.100.100.200','239.0.0.1','oss.example.test') {
    Assert-Oss (!(Test-NemesTransferUrl $url $pin -Cab -Oss)) "invalid pin $pin"
}

$folder=Join-Path ([IO.Path]::GetTempPath()) ('nemes-oss-'+[guid]::NewGuid().ToString('N'))
$file=Join-Path $folder 'oss-packages.csv'
$null=[IO.Directory]::CreateDirectory($folder)
try {
    function Set-OssMap([string]$Text) { [IO.File]::WriteAllText($file,$Text,[Text.UTF8Encoding]::new($true)) }
    function Assert-OssRejected {
        $failed=$false
        try { $null=Read-NemesOssMap $file } catch { $failed=$true }
        Assert-Oss $failed 'bad CSV must fail closed'
    }
    Assert-OssRejected
    $example=Join-Path $PSScriptRoot '../release/nemes-local/oss-packages.example.csv'
    [IO.File]::Copy($example,$file)
    $map=Read-NemesOssMap $file
    $groups=@($NemesCatalog | Group-Object KB)
    Assert-Oss ($map.Count -eq $groups.Count) 'one shared address per KB'
    foreach ($group in $groups) {
        $entry=$map["$($group.Name)/x64"]
        if (!$entry) { $entry=$map[$group.Name] }
        $pkg=$group.Group[0]
        Assert-Oss ($entry.Url -ceq "https://patches.example.com/patches/$($pkg.Name)" -and !$entry.Backup) 'shared package and optional backup'
        foreach ($row in $group.Group) {
            Assert-Oss ($row.Name -ceq $pkg.Name -and $row.SHA256 -ceq $pkg.SHA256) 'generic row maps the same file on every target'
        }
    }
    $primary='https://oss.corp.test/net/v1.cab?token=PrimarySecret'
    $mirror='http://10.11.12.13/archive/v2.CAB?token=BackupSecret'
    foreach ($column in 'URL','URL1') {
        Set-OssMap "KB,$column`nKB5137299,$primary"
        Assert-Oss ((Read-NemesOssMap $file).KB5137299.Url -ceq $primary) 'primary alias'
        Set-OssMap "KB,$column,URL2`nKB5137299,$primary,$mirror`nKB5137298,$primary,`nKB5137297,$primary"
        $map=Read-NemesOssMap $file
        Assert-Oss ($map.KB5137299.Backup.Url -ceq $mirror -and !$map.KB5137298.Backup -and !$map.KB5137297.Backup) 'optional URL2'
        Set-OssMap "KB,$column,URL2,Build,Product`nKB5137299,$primary,$mirror,26300,Client`nKB5137299,$primary,,,"
        $map=Read-NemesOssMap $file
        Assert-Oss ($map['KB5137299/26300/Client'].Backup.Cab -and !$map.KB5137299.Backup) 'scoped backups'
    }
    foreach ($alias in 'x64','aMd64','X86_64','X86','i386','I686','ARM64','aARCH64') {
        $label=if ($alias -in 'x64','amd64','x86_64') { 'x64' } elseif ($alias -in 'x86','i386','i686') { 'x86' } else { 'arm64' }
        Set-OssMap "KB, aRchItecture ,URL,URL2`nKB5137299, $alias ,$primary"
        Assert-Oss ((Read-NemesOssMap $file)["KB5137299/$label"].Url -ceq $primary) "architecture alias $alias with trailing URL2 omitted"
        Set-OssMap "KB,URL,URL2,Build,Product,Arch`nKB5137299,$primary,,26300,Client,$alias`nkb5137299,$mirror,,26300,client,$label"
        Assert-OssRejected
    }
    foreach ($i in 0..5) {
        $columns=[Collections.ArrayList]@('KB','URL1','URL2','Build','Product')
        $row=[Collections.ArrayList]@('KB5137299',$primary,$mirror,'26300','Client')
        $columns.Insert($i,'Arch')
        $row.Insert($i,'AMD64')
        Set-OssMap (($columns -join ',')+"`n"+($row -join ','))
        $entry=(Read-NemesOssMap $file)['KB5137299/26300/Client/x64']
        Assert-Oss ($entry.Url -ceq $primary -and $entry.Backup.Url -ceq $mirror) "Arch at position $i preserves scope and backup"
    }
    foreach ($invalid in "KB,URL,Arch,Architecture`nKB5137299,$primary,x64,x64",
        "KB,Arch,URL2,URL`nKB5137299,x64,$mirror,$primary","KB,URL,URL2,Arch`nKB5137299,$primary,",
        "KB,URL,Arch`nKB5137299,$primary", "KB,URL,URL2,Arch`nKB5137299,$primary,http://127.0.0.1/a.cab,x86") {
        Set-OssMap $invalid
        Assert-OssRejected
    }
    foreach ($bad in $primary,$primary.Replace('.test/','.test:443/'),'http://127.0.0.1/a.cab','http://oss.corp.test/a.msu',
        'https://user@oss.corp.test/s.cab','http://oss.corp.test/a.cab?key=%00','https://oss.corp.test/../a.cab',"$mirror,extra") {
        Set-OssMap "KB,URL,URL2`nKB5137299,$primary,$bad"
        Assert-OssRejected
    }
    foreach ($backup in $primary,'https://oss.corp.test/archive.msu') {
        Set-OssMap "KB,Arch,URL,URL2`nKB5138063,x64,https://oss.corp.test/setup.exe,$backup"
        Assert-OssRejected
    }
    Set-OssMap "KB,URL,URL2,Build,Product`nKB5137299,$primary,26300,Client"
    Assert-OssRejected
    foreach ($badPath in '//host/path.cab','/./abc.msu','/dir/../pkg.cab','/dir//pkg.msu',
        '/x%2fy.msu','/x\y.msu','/dir/pkg.msu#query','/file.cab?','/file.cab?x=%','/file.cab?x=%0A','/file.cab?x=%7F',
        '/file.cab?x=abc~#other','/file.cab?a=1,b=2','/file.cab?a=%hg','/file.cab?a=1?b=2','/file.exe.cmd?name=ok.exe','/.exe','/x .msu','/file.zip','/.msu',
        '"/file.cab"',('/'+('a'*1596)+'.cab'),('/file.cab?a='+('a'*2048))) {
        Set-OssMap "KB,URL`nKB5137299,http://a.b$badPath"
        Assert-OssRejected
    }
    foreach ($bad in '','KB,URL',"KB,URL`nkb5137299,http://a.b/one.cab`nKB5137299,https://a.b/two.msu",
        "KB,URL`nKB555,http://a.b/x.msu","KB,URL,Build,Product`nKB5137299,http://a.b/x.cab,26300,",
        "KB,URL,Build,Product`nKB5137299,http://a.b/x.cab,026300,Client","KB,URL,Build,Product`nKB5137299,http://a.b/x.cab,26300,Home",
        "KB,URL`nKB5137299,/one.cab","KB,URL`nKB5137299,ftp://a.b/one.cab","KB,URI`nKB5137299,http://a.b/one.cab",
        "KB,URL`nKB5137299,http://a.b/one.cab,26300,Client","KB,URL,SHA256`nKB5137299,http://a.b/one.cab,aaa",
        ("KB,URL`nKB5137299,http://a.b/ok.cab`n"+(' ' * 256KB))) {
        Set-OssMap $bad
        Assert-OssRejected
    }
    [IO.File]::WriteAllBytes($file,[byte[]]@(0xc0,0xaf))
    Assert-OssRejected
    $rows=@('KB,URL')+@(1000000..1001023 | ForEach-Object { "KB$_,http://a.b/a.msu" })
    Set-OssMap ($rows -join "`n")
    Assert-Oss ((Read-NemesOssMap $file).Count -eq 1024) 'map size boundary'
    Set-OssMap (($rows+@('KB1001024,http://a.b/a.msu')) -join "`n")
    Assert-OssRejected

    $exeUrl='https://oss.corp.test/setup.EXE?token=Private1&name=other.msu'
    $exeBackup='http://10.11.12.13/archive/setup.exe?token=Private2'
    Assert-Oss ((Test-NemesTransferUrl $exeUrl 203.0.113.3 -Oss -Exe) -and
        !(Test-NemesTransferUrl $exeUrl 203.0.113.3 -Oss) -and !(Test-NemesTransferUrl $exeUrl 203.0.113.3 -Oss -Exe -Cab)) 'EXE requires explicit policy'

    # Real transfer pipeline, no socket or trust-store calls.
    # 走实际的下载校验流程，不打开网络连接，不接触系统信任库。
    & {
        $calls=@{Count=0}
        function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,[switch]$Oss,[switch]$SkipCertificateCheck) {
            if ($Oss -and !$SkipCertificateCheck -and $PinnedIp -eq '203.0.113.3' -and $Path -ceq '/a.msu') { $calls.Count++ }
            $Destination.WriteByte(65)
        }
        $sha='A'*64
        $v=Invoke-NemesTransfer $folder $exeUrl $sha 1 '203.0.113.3' ('B'*40) -Oss -Exe
        Assert-Oss ($v.State -eq 'FAILED' -and !$calls.Count) 'unregistered EXE digest cannot trigger a download'
        $v=Invoke-NemesTransfer $folder 'https://oss.example.test/a.msu' $sha 1 '203.0.113.3' '' -Oss
        Assert-Oss ($v.State -eq 'HASH_ERROR' -and $calls.Count -eq 1 -and [IO.Directory]::GetFiles($folder).Length -eq 1) 'OSS transfer retains hash checks and clears partial files'
        $v=Invoke-NemesTransfer $folder 'https://oss.example.test/a.msu' $sha 1 '203.0.113.3' '' -Oss -SkipCertificateCheck
        Assert-Oss ($v.State -eq 'FAILED' -and $calls.Count -eq 1) 'OSS certificate checks cannot be bypassed'
    }
    & {
        # Exercise the HTTP parser, mirror switch and real digest rejection. No request leaves this process.
        $calls=@{Count=0}
        function Invoke-NemesRequest($Origin,$Path,$PinnedIp,$Destination,$Size,[switch]$Oss) {
            $calls.Count++
            $wire=if ($calls.Count -eq 1) { "HTTP/1.1 403 $Path`r`nContent-Length: 0`r`n`r`n" }
                else { "HTTP/1.1 200 OK`r`nContent-Length: 1`r`n`r`nA" }
            $response=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($wire))
            try { Read-NemesResponse $response $Destination $Size ([Diagnostics.Stopwatch]::StartNew()) -Oss:$Oss }
            finally { $response.Dispose() }
        }
        $source=ConvertFrom-NemesOssUrl 'https://10.0.0.1/a.msu?token=NeverEcho'
        $source.Backup=ConvertFrom-NemesOssUrl 'https://10.0.0.2/a.msu'
        $step=@{Location=$source; Package=@{SHA256='A'*64;Size=1}; Item=[pscustomobject]@{
            KB='KB5137299';PackageType='MSU';PackageSize=1;State='PLANNED';ContentProtocol='https'
            Metadata='';MetadataEn='';OSSUrlIndex=0;OSSAttempts=@();TransferDiagnostic=$null
        }}
        Save-NemesOssPackage $step @{} $folder 6>$null
        Assert-Oss ($calls.Count -eq 2 -and $step.Item.State -eq 'HASH_ERROR' -and
            $step.Item.OSSAttempts[0].Code -eq 'HTTP_403' -and $step.Item.OSSAttempts[1].Code -eq 'HASH_MISMATCH' -and
            ($step.Item | ConvertTo-Json -Depth 8) -notmatch 'NeverEcho' -and [IO.Directory]::GetFiles($folder).Length -eq 1) 'HTTP 403 retries a mirror and rejects its corrupt bytes'
    }

    $test=@{State='VERIFIED'; Inventory=@{}; Dns=0; Soap=0; Sent=@()}
    $data=@{Build=26300; ProductType=1; Elevated=$true; UBR=9999; Decision=@{Plan=@{MissingKBs='KB5137299'; MissingCount=1}}}
    function Test-NemesX64 { $true }
    function Get-NemesSSU($Build) { $test.SSU }
    function Get-PackageStates($KBs) {
        $states=@{}
        foreach ($kb in $KBs) {
            $states[$kb]=if ($test.Inventory[$kb]) { $test.Inventory[$kb] } else { 'ABSENT' }
        }
        $states
    }
    function Get-NemesWsusLocations { $test.Soap++; throw 'unexpected WSUS call' }
    function Resolve-NemesOssAddress($Name) {
        $test.Dns++
        if ($test.RestrictedDns) { throw 'OSS_ADDRESS' }
        if ($test.FailDns -or $Name -cne 'oss.corp.test') { throw 'DNS' }
        '203.0.113.3'
    }
    function Invoke-NemesTransfer($Directory,$Url,$Sha256,$Size,$PinnedIp,$Sha1,[switch]$Cab,[switch]$Oss,[switch]$SkipCertificateCheck,[switch]$Exe) {
        $test.Sent+=@([pscustomobject]@{Url=$Url;Size=$Size;Sha256=$Sha256;Sha1=$Sha1;Pin=$PinnedIp;Cab=[bool]$Cab;Exe=[bool]$Exe})
        if (!$Oss -or $SkipCertificateCheck -or !(Test-NemesTransferUrl $Url $PinnedIp -Cab:$Cab -Oss -Exe:$Exe)) { throw 'unsafe transfer' }
        if ($test.First -and $test.Sent.Count -eq 1) { return $test.First }
        if ($test.Second -and $test.Sent.Count -eq 2) { return $test.Second }
        $ext=if ($Cab) { '.cab' } elseif ($Exe) { '.exe' } else { '.msu' }
        @{State=$test.State;File=$Sha256+$ext;SHA256=$Sha256}
    }
    function Invoke-OssPlan([string]$Csv=$file) {
        $test.Dns=0
        $test.Sent=@()
        Get-NemesDownloads $data '' $folder -OssCsv $Csv 3>$null 6>$null
    }
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'CONFIG_ERROR' -and $v.Diagnostic.Code -eq 'OSS_CONFIG' -and !$test.Dns -and !$test.Sent) 'malformed map cannot trigger a request'
    foreach ($wrong in '\\host\shared\packages.csv','//host/share/file.csv','file://server/file.csv','http://a.b/map.csv',"$file.txt") {
        $v=Invoke-OssPlan $wrong
        Assert-Oss ($v.State -eq 'CONFIG_ERROR' -and !$test.Dns) 'reject UNC and wrong-extension paths'
    }
    Set-OssMap "KB,Arch,URL,URL2`nKB5137299,AMD64,$primary,$mirror`nKB5137299,x64,$mirror,"
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'CONFIG_ERROR' -and $v.Diagnostic.Message -match '第 3 行.*重复.*Arch.*URL2' -and
        $v.Diagnostic.MessageEn -match 'Duplicate.*line 3.*Arch.*URL2' -and !$test.Dns -and !$test.Sent -and
        ($v | ConvertTo-Json -Depth 8) -notmatch 'PrimarySecret|BackupSecret|corp.test') 'duplicate rows explain Arch and URL2 without exposing links'
    Set-OssMap "KB,Arch,URL,URL2`n`nKB5137299,unrecognized,$primary,$mirror"
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'CONFIG_ERROR' -and $v.Diagnostic.Message -match '第 3 行.*架构' -and
        $v.Diagnostic.MessageEn -match 'Line 3.*architecture' -and !$test.Dns -and !$test.Sent -and
        ($v | ConvertTo-Json -Depth 8) -notmatch 'PrimarySecret|BackupSecret|corp.test|unrecognized') 'invalid Arch identifies line without exposing data'
    Set-OssMap "KB,Arch,URL,URL2`nKB5137299,i686,$primary,$mirror`nKB5137299,aarch64,$mirror,"
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[0].State -eq 'NO_LOCATION' -and !$test.Dns -and !$test.Sent) 'foreign architectures never trigger DNS or transfer'
    $sample=@{Downloads=$v;Summary=@{};SummaryEn=@{}}
    Add-DownloadSummary $sample $sample.Summary
    Add-DownloadSummary $sample $sample.SummaryEn -English
    Assert-Oss ($sample.Summary.补丁包结果 -match 'x64' -and $sample.SummaryEn.PackageResults -match 'x64') 'no location guidance explains x64'
    $archRows=@('KB,Arch,URL,URL2,Build,Product',
        "KB5137299,x86,$mirror,,26300,Client","KB5137299,arm64,$mirror,,26300,Client",
        "KB5137299,x64,$mirror,,26200,Client","KB5137299,x64,$mirror,,26300,Server")
    foreach ($scope in @(@(' ',','),@('x86_64',','),@('','26300,Client'),@('AMD64','26300,Client'))) {
        $expected="https://oss.corp.test/$($archRows.Count).cab"
        $archRows+="KB5137299,$($scope[0]),$expected,,$($scope[1])"
        Set-OssMap ($archRows -join "`n")
        $v=Invoke-OssPlan
        Assert-Oss ($v.State -eq 'READY' -and $test.Sent.Count -eq 1 -and $test.Sent[0].Url -ceq $expected) "x64 row precedence $scope"
    }
    $signed='http://oss.corp.test:80/net/NDP481.CAB?key=Secret%2F%2B%3D&Expires=abc+def:_~-./'
    Set-OssMap "KB,URL,Build,Product`r`nKB5137299,https://generic.example.test/generic.msu,,`r`n`r`n kb5137299 , $signed , 26300 , client "
    Push-Location $folder
    try { $v=Invoke-OssPlan 'oss-packages.csv' } finally { Pop-Location }
    Assert-Oss (($v | ConvertTo-Json -Depth 8) -notmatch 'Secret|NDP481|Expires') 'no signed URL or key in report'
    $pkg=($NemesCatalog | Where-Object { $_.KB -eq 'KB5137299' -and $_.Build -eq 26300 }).WsusPayload
    Assert-Oss ($v.State -ceq 'READY' -and $v.Source -eq 'OSS' -and $v.Directory -eq (Join-Path $folder Packages) -and
        $test.Dns -eq 1 -and $test.Sent.Count -eq 1 -and $test.Sent[0].Pin -eq '203.0.113.3' -and
        $test.Sent[0].Url -ceq $signed -and $test.Sent[0].Cab -and $test.Sent[0].Sha256 -ceq $pkg.SHA256 -and
        $test.Sent[0].Size -eq $pkg.Size -and $test.Sent[0].Sha1 -eq [BitConverter]::ToString([Convert]::FromBase64String($pkg.Digest)).Replace('-','')) 'build and product override generic path with exact CAB pin'
    Set-OssMap "KB,URL`nKB5137299,https://10.30.0.25:9443/net/NDP481.CAB"
    $v=Invoke-OssPlan
    Assert-Oss (!$test.Dns -and $v.State -eq 'READY' -and $test.Sent[0].Url -ceq 'https://10.30.0.25:9443/net/NDP481.CAB') 'numeric host avoids DNS'
    Set-OssMap "KB,URL`nKB5137299,$signed"
    foreach ($failure in 'MISSING','ACCESS_DENIED','HASH_ERROR','SIGNATURE_ERROR','FAILED') {
        $test.State=$failure
        $v=Invoke-OssPlan
        Assert-Oss ($v.State -eq 'INCOMPLETE' -and $v.Items[0].State -eq $failure -and $test.Sent.Count -eq 1 -and !$v.Directory) 'no fallback after errors'
        $sample=@{Downloads=$v;Summary=@{};SummaryEn=@{}}
        Add-DownloadSummary $sample $sample.Summary
        Add-DownloadSummary $sample $sample.SummaryEn -English
        $lines=(Get-DownloadLines $sample) -join "`n"
        Assert-Oss ($lines -match 'OSS 补丁包 / OSS packages' -and $lines -match 'oss.corp.test' -and $lines -notmatch 'WSUS|Secret|NDP481|Expires') 'bilingual OSS guidance'
    }
    $test.State='VERIFIED'
    $test.FailDns=$true
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[0].Diagnostic.Code -eq 'OSS_DNS' -and $v.State -eq 'INCOMPLETE' -and !$test.Sent) 'DNS errors block GET'
    $test.FailDns=$false
    Set-OssMap "KB,URL1,URL2,Build,Product`nKB5137299,$primary,$mirror,26300,Client"
    $test.Sent=@()
    $preview=@(Get-NemesDownloads $data '' $folder -OssCsv $file 3>&1 6>&1)
    $v=$preview[-1]
    $text=$preview -join "`n"
    Assert-Oss ($text -match 'Download preview.*URL1.*URL2' -and $text -notmatch 'PrimarySecret|BackupSecret|v1.cab|v2.cab' -and
        $test.Sent.Count -eq 1 -and $v.Items[0].OSSUrlIndex -eq 1 -and $v.Items[0].OSSAttempts.Count -eq 1) 'preview masks paths and unused backup receives no request'
    $test.FailDns=$true
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'READY' -and $test.Sent.Count -eq 1 -and $test.Sent[0].Url -ceq $mirror -and
        $v.Items[0].OSSAttempts[0].Code -ceq 'OSS_DNS' -and $v.Items[0].OSSUrlIndex -eq 2 -and !$v.Items[0].Diagnostic) 'DNS failure retries secondary'
    $test.FailDns=$false
    $test.RestrictedDns=$true
    $v=Invoke-OssPlan
    Assert-Oss (!$test.Sent -and $v.Items[0].Diagnostic.Code -ceq 'OSS_ADDRESS' -and $v.Items[0].OSSUrlIndex -eq 1) 'restricted address stops without a backup request'
    $test.RestrictedDns=$false
    try { Stop-NemesTruncatedBody } catch { $short=Get-NemesTransferDiagnostic Receive $_.Exception HASH_ERROR 300 10 }
    foreach ($failure in @(
        @{State='HASH_ERROR';TransferDiagnostic=$short},
        @{State='FAILED';TransferDiagnostic=@{Stage='Receive';Code='SOCKET';NativeCode=10054}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Request';Code='TIMEOUT'}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Response';Code='HTTP_FRAMING'}},
        @{State='ACCESS_DENIED';TransferDiagnostic=@{Stage='Response';Code='HTTP_403'}},
        @{State='MISSING';TransferDiagnostic=@{Stage='Response';Code='HTTP_404'}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Response';Code='HTTP_416'}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Response';Code='HTTP_503'}}
    )) {
        $test.First=$failure
        $v=Invoke-OssPlan
        $row=$v.Items[0]
        Assert-Oss ($v.State -eq 'READY' -and $row.State -eq 'VERIFIED' -and $row.OSSUrlIndex -eq 2 -and $row.OSSAttempts.Count -eq 2 -and
            $row.OSSAttempts[0].Code -ceq $failure.TransferDiagnostic.Code -and !$row.TransferDiagnostic -and
            $test.Sent.Count -eq 2 -and $test.Sent[0].Url -ceq $primary -and $test.Sent[1].Url -ceq $mirror -and
            $test.Sent[0].Sha256 -ceq $test.Sent[1].Sha256 -and $test.Sent[1].Sha256 -ceq $pkg.SHA256 -and
            $test.Sent[0].Size -eq $test.Sent[1].Size -and !$test.Sent[1].Pin) "transfer failover $($failure.TransferDiagnostic.Code)"
    }
    $sample=@{Downloads=$v;Summary=@{};SummaryEn=@{}}
    Add-DownloadSummary $sample $sample.Summary
    Add-DownloadSummary $sample $sample.SummaryEn -English
    $lines=(Get-DownloadLines $sample) -join "`n"
    Assert-Oss ($lines -match 'URL1 失败.*HTTP_503.*URL2' -and $lines -match 'URL1 failed.*HTTP_503.*URL2' -and
        ($sample | ConvertTo-Json -Depth 9) -notmatch 'PrimarySecret|BackupSecret|v1.cab|v2.cab') 'redacted bilingual attempt history'
    $test.Second=@{State='MISSING';TransferDiagnostic=@{Stage='Response';Code='HTTP_404'};ServerMessage="HTTP/1.1 404 $mirror"}
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'INCOMPLETE' -and $v.Items[0].State -eq 'MISSING' -and $v.Items[0].TransferDiagnostic.Code -eq 'HTTP_404' -and
        $v.Items[0].OSSAttempts[0].Code -ceq 'HTTP_503' -and ($v | ConvertTo-Json -Depth 9) -notmatch 'BackupSecret') 'both fail, retain terminal diagnostic and first code'
    $test.Second=$null
    foreach ($failure in @(
        @{State='CANCELLED';TransferDiagnostic=@{Stage='Receive';Code='SOCKET'}},
        @{State='SIGNATURE_ERROR';TransferDiagnostic=@{Stage='Verify';Code='WINTRUST'}},
        @{State='HASH_ERROR';TransferDiagnostic=@{Stage='Verify';Code='HASH_MISMATCH'}},
        @{State='HASH_ERROR';TransferDiagnostic=@{Stage='Receive';Code='SIZE_MISMATCH'}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Request';Code='TLS'}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Write';Code='DISK_FULL'}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Create';Code='IO_ERROR'}},
        @{State='FAILED';TransferDiagnostic=@{Stage='Cache';Code='ACCESS_DENIED'}},
        @{State='FAILED'}
    )) {
        $test.First=$failure
        $v=Invoke-OssPlan
        Assert-Oss ($v.State -eq 'INCOMPLETE' -and $test.Sent.Count -eq 1 -and $v.Items[0].OSSUrlIndex -eq 1) "never fail over $($failure.State) $($failure.TransferDiagnostic.Code)"
    }
    $test.First=$null
    Set-OssMap "KB,URL,Build,Product`nKB5137299,http://oss.corp.test:80/other.msu,26200,Client"
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[0].State -eq 'NO_LOCATION' -and !$test.Dns -and !$test.Sent) 'wrong platform makes no request'
    Set-OssMap "KB,URL`nKB5137299,http://oss.corp.test:80/net.msu"
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[0].PackageType -ceq 'MSU' -and !$test.Sent[0].Cab -and $v.Items[0].SHA256 -ne $pkg.SHA256) 'MSU uses a separate pin'
    Set-OssMap "KB,Arch,URL,URL2`nKB5137299,x64,$exeUrl,"
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[0].State -eq 'UNSUPPORTED' -and !$test.Dns -and !$test.Sent) 'EXE cannot reuse the pin of another format'
    Set-OssMap "KB,Arch,URL,URL2`nKB5137299,x64,$primary,`nKB5138063,x64,$exeUrl,$exeBackup`nKB5138063,arm64,$exeBackup,`nKB5999999,x64,$exeUrl,"
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'READY' -and $test.Sent.Count -eq 1 -and $test.Sent[0].Cab) 'unrelated EXE rows do not block CAB'
    $data.Build=28000
    $data.Decision.Plan.MissingKBs='KB5138063'
    $test.First=@{State='MISSING';TransferDiagnostic=@{Stage='Response';Code='HTTP_404'}}
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'READY' -and $test.Sent.Count -eq 2 -and $test.Sent[0].Exe -and $test.Sent[0].Url -ceq $exeUrl -and
        $test.Sent[1].Exe -and $test.Sent[1].Url -ceq $exeBackup -and $v.Items[0].PackageType -ceq 'EXE' -and
        $v.Items[0].File -ceq '5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A.exe' -and
        ($v | ConvertTo-Json -Depth 8) -notmatch 'Private1|Private2|setup.exe') 'EXE mirror binds the pinned x64 payload and protects signed queries'
    $test.First=$null
    Set-OssMap "KB,Arch,URL,URL2`nKB5138063,x64,https://oss.corp.test/mislabeled.msu,"
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[0].State -eq 'UNSUPPORTED' -and !$test.Sent) 'EXE cannot be staged as MSU'
    $detail=@{}
    Add-DownloadSummary @{Downloads=$v} $detail -English
    Assert-Oss ($detail.PackageResults -match 'KB5138063.*package format.*EXE') 'explain package format mismatch'
    $data.Build=26300
    $data.Decision.Plan.MissingKBs='KB5137299'
    Set-OssMap "KB,URL`nKB5137299,http://oss.corp.test:80/net.msu"
    foreach ($state in 'INSTALLED','PENDING','REVIEW') {
        $test.Inventory.KB5137299=$state
        $v=Invoke-OssPlan
        Assert-Oss ($v.Items[0].State -eq $state -and !$test.Dns -and !$test.Sent) 'covered, pending or uncertain update skipped'
    }
    $data.Decision.Plan=@{MissingKBs=''; MissingCount=0}
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'NOT_NEEDED' -and !$test.Dns -and !$test.Sent) 'no applicable updates'
    $data.Build=20348; $data.ProductType=3; $data.UBR=0
    $data.Decision.Plan.MissingKBs='KB5143584'
    Set-OssMap "KB,URL`nKB5143584,http://oss.corp.test:80/target.msu`nKB5062572,http://oss.corp.test:80/prereq.cab"
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'READY' -and $test.Dns -eq 1 -and ($test.Sent.Url -join ',') -ceq 'http://oss.corp.test:80/prereq.cab,http://oss.corp.test:80/target.msu') 'resolve once and fetch prerequisites first'
    Set-OssMap "KB,URL`nKB5143584,https://10.11.12.13/target.msu`nKB5062572,http://oss.corp.test:80/prereq.cab"
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -eq 'READY' -and $test.Dns -eq 1 -and ($test.Sent.Pin -join ',') -ceq '203.0.113.3,' -and
        $test.Sent[1].Url -ceq 'https://10.11.12.13/target.msu') 'independent hosts per KB'
    $test.State='HASH_ERROR'
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[1].State -eq 'BLOCKED' -and $test.Sent.Count -eq 1) 'failed prerequisite blocks dependent'
    $test.State='CACHED'
    $data.Build=14393; $data.UBR=9999; $data.Decision.Plan.MissingKBs='KB5134786'
    $ssuUrl='https://oss.corp.test/sbution/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu'
    $test.SSU=9772
    Set-OssMap "KB,URL,URL2`r`nkb5134638,$ssuUrl,`r`nKB5143581,http://oss.corp.test:80/newer.msu,"
    $v=Invoke-OssPlan
    Assert-Oss ($v.State -ceq 'READY' -and ($v.Items.KB -join ',') -ceq 'KB5134638,KB5062560,KB5143581' -and
        $test.Sent.Count -eq 2 -and $test.Sent[0].Url -ceq $ssuUrl -and !$test.Sent[0].Cab -and
        $test.Sent[0].Sha1 -ceq '1C509C9AC726C349E6699E40467CD1F30CB6568D') 'lowercase 14393 SSU with empty URL2 uses its pinned MSU'
    $sample=@{Downloads=$v;Summary=@{};SummaryEn=@{}}
    Add-DownloadSummary $sample $sample.Summary
    Add-DownloadSummary $sample $sample.SummaryEn -English
    Assert-Oss ($sample.Summary.补丁包结果.Contains('KB5134638（推荐 SSU）') -and
        $sample.SummaryEn.PackageResults.Contains('KB5134638 (recommended SSU)')) 'recommended role in both languages'
    Set-OssMap "KB,URL`nKB5134786,http://oss.corp.test:80/base.msu`nKB5143581,http://oss.corp.test:80/newer.msu"
    $v=Invoke-OssPlan
    Assert-Oss (($v.Items.State -join ',') -ceq 'NO_LOCATION,INSTALLED,CACHED' -and $test.Sent.Count -eq 1) 'missing recommended SSU URL does not block the OS package'
    $data.UBR=8245
    Set-OssMap "KB,URL`nKB5062560,http://oss.corp.test:80/first.msu`nKB5143581,http://oss.corp.test:80/newer.msu"
    $v=Invoke-OssPlan
    Assert-Oss (($v.Items.State -join ',') -ceq 'NO_LOCATION,CACHED,CACHED' -and $test.Sent.Count -eq 2) 'SSU newer than 8232 can stage the bridge despite a missing recommended URL'
    $test.SSU=8231
    $v=Invoke-OssPlan
    Assert-Oss (($v.Items.State -join ',') -ceq 'NO_LOCATION,BLOCKED,BLOCKED' -and !$test.Sent) 'missing mandatory SSU URL blocks KB5062560 and dependents'
    $data.UBR=9999
    $test.SSU=9773
    $v=Invoke-OssPlan
    Assert-Oss ($test.Sent.Count -eq 1 -and $v.Items[-1].KB -eq 'KB5143581' -and $v.Items[-1].ForKB -eq 'KB5134786' -and $v.Items[-1].State -eq 'CACHED') 'pinned superseding update without re-fetching the SSU'
    $data.Build=26100; $data.Decision.Plan.MissingKBs='KB5143580'
    Set-OssMap "KB,URL`nKB5143580,http://oss.corp.test:80/not-pinned.cab"
    $v=Invoke-OssPlan
    Assert-Oss ($v.Items[-1].State -eq 'UNSUPPORTED' -and !$test.Dns -and !$test.Sent) 'cannot invent a CAB for an MSU-only entry'
    Assert-Oss (!$test.Soap) 'never start a WSUS session'
} finally { [IO.Directory]::Delete($folder,$true) }
Write-Host 'PASS  OSS map, transfer policy and local KB selection / OSS 配置、传输与本机补丁选取测试通过'
