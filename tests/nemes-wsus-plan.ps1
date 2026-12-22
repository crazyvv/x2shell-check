#requires -Version 5.1
# Use the embedded package catalog. Mock inventory, DNS, SOAP and file transfers.
# 用脚本内置目录核对下载计划。模拟更新清单、域名解析、WSUS 和文件传输，不访问网络。
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')

function Assert-WsusPlan([bool]$Condition,[string]$Description) {
    if (!$Condition) { throw "WSUS plan test failed / WSUS 下载计划测试失败 – $Description" }
}
function Get-HexDigest([string]$Digest) {
    [BitConverter]::ToString([Convert]::FromBase64String($Digest)).Replace('-','')
}

# Both implementations must resolve identical KBs, file hashes, sizes and dependencies.
# 对照 Rust 的目录核验每项 KB、文件标识与前置条件。相同 KB 可出现在不同产品和系统版本。
$rustCatalog=Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $PSScriptRoot '../src/nemes_local/wsus-catalog.json') | ConvertFrom-Json
Assert-WsusPlan ($NemesCatalog.Count -eq $rustCatalog.Count -and $rustCatalog.Count -gt 0) 'catalog size'
$byProduct=@{}
foreach ($pkg in $NemesCatalog) {
    $key="$($pkg.Product)/$($pkg.Build)/$($pkg.KB)"
    Assert-WsusPlan (!$byProduct.ContainsKey($key)) "unique package $key"
    $byProduct[$key]=$pkg
}
foreach ($pkg in $rustCatalog) {
    $key="$($pkg.Product)/$($pkg.Build)/$($pkg.KB)"
    $embedded=$byProduct[$key]
    Assert-WsusPlan ($null -ne $embedded) "missing package $key"
    foreach ($field in 'Product','Build','KB','UpdateID','Digest','SHA256','Name','Size','Supersedes','MinimumUBR','MinimumSSU','Prerequisites','Recommended') {
        Assert-WsusPlan (($pkg.$field -join ',') -ceq ($embedded.$field -join ',')) "catalog $key $field"
    }
    Assert-WsusPlan (($pkg.WsusPayload | ConvertTo-Json -Compress) -ceq ($embedded.WsusPayload | ConvertTo-Json -Compress)) "WSUS child catalog $key"
    $sha1=Get-HexDigest $pkg.Digest
    if ($key -ceq 'Client/28000/KB5138063') {
        Assert-WsusPlan ($pkg.Name -eq "dotnet35setup_$sha1.exe" -and $pkg.WsusPayload.Name -eq "${sha1}_DotNet35Setup.exe" -and
            $pkg.WsusPayload.Digest -ceq $pkg.Digest -and $pkg.WsusPayload.SHA256 -ceq $pkg.SHA256 -and
            $pkg.WsusPayload.Size -eq $pkg.Size -and $pkg.WsusPayload.ParentKB -ceq $pkg.KB) "EXE identity $key"
    } else {
        Assert-WsusPlan ($pkg.KB -cmatch '^KB[0-9]{7}$' -and $pkg.Name -match ('-'+$pkg.KB+'-x64.*_'+$sha1+'\.msu$')) "KB, architecture and SHA-1 identity $key"
    }
    Assert-WsusPlan ($sha1.Length -eq 40 -and $pkg.SHA256 -cmatch '^[A-F0-9]{64}$' -and $pkg.Size -gt 0) "file metadata $key"
    foreach ($related in @($pkg.Prerequisites)+@($pkg.Recommended)+@($pkg.Supersedes)) {
        if ($related) { Assert-WsusPlan ($byProduct.ContainsKey("$($pkg.Product)/$($pkg.Build)/$related")) "same product and build $key $related" }
    }
}

# Exercise the real QFE/CBS combiner before replacing the inventory function.
# 先验证 QFE 和 CBS 登记的合并结果，待安装或待删除优先于已安装。
& {
    function Get-QfeInventory {
        foreach ($kb in 'KB5900001','KB5900002','KB5900003','KB5900004','KB5900005') { [pscustomobject]@{HotFixID=$kb} }
    }
    function Get-CbsInventory($Inventory,$StackRevision,$Build,[switch]$Prerequisites) {
        Assert-WsusPlan $Prerequisites.IsPresent 'resolve exact prerequisite identities in download inventory'
        foreach ($state in 0x60,0x70) { [pscustomobject]@{KB='KB5900002';CurrentState=$state} }
        [pscustomobject]@{KB='KB5900003';CurrentState=0x05}
        [pscustomobject]@{KB='KB5900004';CurrentState=0x40}
        [pscustomobject]@{KB='KB5900006';CurrentState=0x70}
    }
    $snapshot=Get-PackageStates @('KB5900001','KB5900002','KB5900003','KB5900004','KB5900006','KB5900007')
    Assert-WsusPlan ($snapshot.Count -eq 6 -and $snapshot.KB5900001 -eq 'INSTALLED' -and $snapshot.KB5900002 -eq 'PENDING' -and
        $snapshot.KB5900003 -eq 'PENDING' -and $snapshot.KB5900004 -eq 'REVIEW' -and $snapshot.KB5900006 -eq 'INSTALLED' -and
        $snapshot.KB5900007 -eq 'ABSENT') 'QFE, pending install/removal, staged, installed, unrelated and absent packages'
}

# Run the actual CBS parser with local keys. An approximate rollup match
# must not imply a pending, superseded or installed prerequisite.
& {
    function Get-QfeInventory {}
    function Open-NemesCbsPackages {
        $registry=[pscustomobject]@{}
        $registry | Add-Member ScriptMethod GetSubKeyNames { $fakeCbsKeys.Keys }
        $registry | Add-Member ScriptMethod OpenSubKey {
            param($name,$write)
            if ($write -or !$fakeCbsKeys.ContainsKey($name)) { throw 'unexpected key' }
            $key=[pscustomobject]@{ State=$fakeCbsKeys[$name] }
            $key | Add-Member ScriptMethod GetValue { if ($args[0] -eq 'CurrentState') { $this.State } }
            $key | Add-Member ScriptMethod Dispose {}
            $key
        }
        $registry | Add-Member ScriptMethod Dispose {}
        $registry
    }
    $fakeCbsKeys=@{
        'Package_for_RollupFix~31bf3856ad364e35~amd64~~17763.7558.1.16'=0x50
        'Package_for_RollupFix~31bf3856ad364e35~amd64~~17763.7558.1.17'=0x60
        'Package_for_KB5062557~31bf3856ad364e35~amd64~~17763.7558.1.16'=0x60
        'Package_for_KB5005112~31bf3856ad364e35~amd64~~17763.2111.1.0'=0x60
        'Package_for_KB5143582~31bf3856ad364e35~amd64~~17763.9625.1.1'=0x50
        'Package_for_ServicingStack_7557~31bf3856ad364e35~amd64~~17763.7557.1.0'=0x70
    }
    $revision=$null
    $snapshot=Get-PackageStates @('KB5062557','KB5143582','KB5005112') ([ref]$revision) 17763
    Assert-WsusPlan ($snapshot.KB5062557 -eq 'SUPERSEDED' -and $snapshot.KB5143582 -eq 'REVIEW' -and
        $snapshot.KB5005112 -eq 'PENDING' -and $revision -eq 7557) 'only exact prerequisites accept supersedence subject to version checks'
    $fakeCbsKeys=@{
        'Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.3932.1.11'=0x60
        'Package_for_RollupFix~31bf3856ad364e35~amd64~~14393.8246.1.20'=0x05
        'Package_for_KB5134638~31bf3856ad364e35~amd64~~14393.9773.1.4'=0x80
    }
    $snapshot=Get-PackageStates @('KB5062560','KB5134638') $null 14393
    Assert-WsusPlan ($snapshot.KB5062560 -eq 'PENDING' -and $snapshot.KB5134638 -eq 'INSTALLED') '2016 pending removal and permanent stack'
    $snapshot=Get-PackageStates @('KB5062572') $null 20348
    Assert-WsusPlan ($snapshot.KB5062572 -eq 'PENDING') '2022 bridge pending install'
    Assert-WsusPlan (@(Get-CbsInventory @{ KB5062572='ABSENT' } $null 20348).Count -eq 0) 'rollup matching is restricted to the prerequisite plan'
}

# Rollup revision and architecture are part of the signed package identity.
foreach ($case in @(
    @(14393,'14393.8246.1.20','KB5062560'),
    @(17763,'17763.7558.1.16','KB5062557'),
    @(20348,'20348.3932.1.11','KB5062572')
)) {
    $ids=Get-NemesPrerequisiteIdentities $case[0]
    $name='Package_for_RollupFix~31bf3856ad364e35~amd64~~'+$case[1]
    Assert-WsusPlan ($ids[$name] -eq $case[2] -and !$ids[$name.Replace('amd64','x86')] -and !$ids[$name+'0']) "exact CBS identity $case"
}
$scenario=@{}
function Start-WsusPlan([int]$Build,$Ubr,[string]$Missing,[int]$ProductType=3) {
    $scenario.Clear()
    $scenario.Data=@{Host='WEB-01';Build=$Build;UBR=$Ubr;ProductType=$ProductType;Elevated=$true
        Decision=@{Plan=@{MissingKBs=$Missing;CoveredKBs='';UnverifiedKBs=''}}}
    $scenario.Address=' HTTPS://WSUS.CORP.TEST:443/ '
    $scenario.Source='https://WSUS.CORP.TEST:443'
    $scenario.Inventory=@{}
    $scenario.Transfers=@()
    $scenario.Urls=@()
}
function Test-NemesX64 { !$scenario.UnsupportedCpu }
function Get-NemesSSU($Build) { $scenario.SSU }
function Get-PackageStates([string[]]$KBs,$StackRevision,$StackBuild) {
    if ($null -ne $StackRevision) {
        Assert-WsusPlan ($StackBuild -in 17763,20348 -and $StackBuild -eq $scenario.Data.Build) 'read matching installed stack in the same CBS snapshot'
        $StackRevision.Value=$scenario.SSU
    }
    if ($scenario.InventoryError) { throw 'test inventory unavailable' }
    $snapshot=@{}
    foreach ($kb in $KBs) {
        $snapshot[$kb]=if ($scenario.Inventory.ContainsKey($kb)) { $scenario.Inventory[$kb] } else { 'ABSENT' }
    }
    $snapshot
}
function Resolve-NemesPrivateAddress($Name) {
    $scenario.Dns++
    if ($Name -cne 'wsus.corp.test' -or $scenario.DnsError) { throw 'test host denied' }
    '10.20.30.40'
}
function Invoke-NemesPost($Origin,$PinnedIp,$Path,$Action,$Bytes,[switch]$SkipCertificateCheck) {
    $scenario.PostSkip=$SkipCertificateCheck.IsPresent
    $scenario.Origin=$Origin
    $scenario.Pin=$PinnedIp
}
function Get-NemesWsusLocations($ComputerName,$Digests,$Post) {
    $scenario.Requests++
    & $Post '/ClientWebService/Client.asmx' 'http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig' ([byte[]]@(1))
    if ($scenario.SoapError) { throw 'test SOAP error' }
    $lookup=[hashtable]::new([StringComparer]::Ordinal)
    foreach ($digest in $Digests) {
        $item=$rustCatalog | Where-Object { $_.Digest -ceq $digest } | Select-Object -First 1
        if ($item -and $item.KB -notin $scenario.Omitted) { $lookup[$digest]=$scenario.Source+'/Content/1A/'+$item.Name }
    }
    return $lookup
}
function Invoke-NemesTransfer($Directory,$Url,$Sha256,$Size,$PinnedIp,$Sha1,[switch]$SkipCertificateCheck) {
    $scenario.FileSkip=$SkipCertificateCheck.IsPresent
    $expectedOrigin=if ($scenario.ExpectedOrigin) { $scenario.ExpectedOrigin } else { $scenario.Origin }
    $scenario.Urls+=$Url
    $standard=$Url.EndsWith('/Content/'+$Sha1.Substring(38)+'/'+$Sha1+'.msu')
    $pkg=$rustCatalog | Where-Object {
        $Url.EndsWith('/'+$_.Name) -or ($standard -and $Sha1 -ceq (Get-HexDigest $_.Digest))
    } | Select-Object -First 1
    $scenario.Transfers+=@($pkg.KB)
    if (!$pkg -or $Sha256 -cne $pkg.SHA256 -or $Size -ne $pkg.Size -or $Sha1 -cne (Get-HexDigest $pkg.Digest) -or
        $PinnedIp -cne $scenario.Pin -or !$Url.StartsWith($expectedOrigin+'/')) { throw 'unexpected transfer arguments' }
    if ($pkg.KB -eq $scenario.FailKB) { return @{State=$scenario.Failure;ServerMessage=$scenario.ServerMessage} }
    $outcome=if ($scenario.Cached) { 'CACHED' } else { 'VERIFIED' }
    @{State=$outcome;File=$Sha256+'.msu';SHA256=$Sha256}
}
function Test-WsusPlan([string]$Expected,[string]$States,[int]$Requests=0,[string]$Fetched='') {
    $report=Get-NemesDownloads $scenario.Data $scenario.Address $PSScriptRoot -SkipCertificateCheck:([bool]$scenario.Skip) -AllowHttpContent:([bool]$scenario.Allow) 3>$null 6>$null
    $scenario.Report=$report
    $name="$($scenario.Data.Build) $($scenario.Data.Decision.Plan.MissingKBs)"
    Assert-WsusPlan ($report.State -ceq $Expected -and ($report.Items.State -join ',') -ceq $States) "$name expected $Expected [$States], got $($report.State) [$($report.Items.State -join ',')]"
    Assert-WsusPlan ([int]$scenario.Requests -eq $Requests -and ($scenario.Transfers -join ',') -ceq $Fetched) "$name requests or transfers, expected [$Fetched]"
    if ($Requests) { Assert-WsusPlan ($scenario.Origin -ceq $report.Server) "$name SOAP origin" }
    elseif (!$scenario.DnsError) { Assert-WsusPlan (!$scenario.Dns) "$name unnecessary DNS" }
    if ($report.Items.State -contains 'VERIFIED' -or $report.Items.State -contains 'CACHED') {
        Assert-WsusPlan ($report.Directory -ceq (Join-Path $PSScriptRoot 'Packages')) "$name package folder"
    } else { Assert-WsusPlan (!$report.Directory) "$name no verified files" }
}

# The two engines share the same installation and reboot scenarios.
& {
    $cases=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'nemes-installation.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($case in $cases) {
        $plan=Get-NemesInstallationPlan -Data $case.Data -Items @($case.Items)
        Assert-WsusPlan ($plan.Steps.Count -eq $case.Expected.Count) "installation step count $($case.Name)"
        for ($i=0; $i -lt $plan.Steps.Count; $i++) {
            $row=$plan.Steps[$i]
            $label=if ($row.KB) { $row.KB } else { '-' }
            Assert-WsusPlan ($row.Order -eq $i+1 -and "$label $($row.Role) $($row.RebootAfter)" -ceq $case.Expected[$i] -and
                $row.DependsOn -is [string[]] -and $row.ActionZh -and $row.ActionEn -and $row.RebootZh -and $row.RebootEn) "installation step $($case.Name) #$i"
        }
        if ($case.QuickZh) {
            Assert-WsusPlan ($plan.QuickSteps.Count -eq $case.QuickZh.Count) "quick step count $($case.Name)"
            for ($i=0; $i -lt $plan.QuickSteps.Count; $i++) {
                $line=$plan.QuickSteps[$i]
                Assert-WsusPlan ($line.Order -eq $i+1 -and $line.TextZh -ceq $case.QuickZh[$i] -and
                    $line.TextEn -and $line.TextEn -notmatch '[^\x00-\x7F]') "quick step $($case.Name) #$i $($line.TextZh)"
            }
        }
        if ($case.Name -eq '2019-interrupted') {
            $steps=@{}
            foreach ($row in $case.Items) { $steps[$row.ForKB]=@{Item=$row} }
            $target=$case.Items[-1]
            Assert-WsusPlan (!(Test-NemesPrerequisiteFiles $steps $target) -and
                $plan.Steps[1].ActionZh.Contains('确认前面的必需步骤已完成') -and
                $plan.Steps[0].ActionEn.Contains('No verified file') -and
                $plan.Steps[2].ActionEn.Contains('Wait for the prerequisites')) 'cached bridge cannot bypass a failed SSU'
            $case.Items[0].State='VERIFIED'
            Assert-WsusPlan (Test-NemesPrerequisiteFiles $steps $target) 'verified complete chain can be staged'
            $case.Items[0].State='FAILED'
            $case.Items[1].State='INSTALLED'
            Assert-WsusPlan (Test-NemesPrerequisiteFiles $steps $target) 'installed bridge supersedes earlier file requirements'
        }
    }
    foreach ($case in @(
        @(14393,8245,7691,3,'KB5143581','KB5134638,KB5062560,KB5143581','KB5062560,KB5134638'),
        @(14393,8246,7692,3,'KB5143581','KB5134638,KB5143581',''),
        @(17763,107,2100,3,'KB5143582','KB5005112,KB5062557,KB5143582','KB5062557'),
        @(17763,7558,7557,3,'KB5143582','KB5143582',''),
        @(20348,3931,3920,2,'KB5137284, KB5143584','KB5062572,KB5137284,KB5143584','KB5062572'),
        @(19045,6092,0,1,'KB5143583','KB5062554,KB5143583','KB5062554'),
        @(26100,0,0,1,'KB5143579','KB5043080,KB5060842,KB5143579','KB5043080,KB5060842'),
        @(26100,0,0,3,'KB5143580','KB5043080,KB5143580','KB5043080'),
        @(26300,0,0,1,'KB5143579','KB5124010,KB5143579','KB5124010')
    )) {
        Start-WsusPlan $case[0] $case[1] $case[4] $case[3]
        $scenario.SSU=$case[2]
        $machine=$scenario.Data
        $machine.Downloads=@{State='OFFLINE';Items=@()}
        $machine.Decision.Plan.KBs=$machine.Decision.Plan.MissingKBs
        $items=@(Get-NemesInstallationItems $machine)
        $plan=Get-NemesInstallationPlan -Data $machine -Items $items
        $rows=@(Get-NemesRemediation -Data $machine -Items $items)
        $required=@($items | Where-Object Prerequisite)
        $targets=@(Split-NemesKBs $machine.Decision.Plan.MissingKBs)
        Assert-WsusPlan (($rows.KB -join ',') -ceq ((@($required.ForKB)+$targets) -join ',') -and
            $rows.Count -eq $required.Count+$targets.Count -and !$rows[-1].Prerequisite -and !$rows[-1].Recommended) "prerequisites precede targets $case"
        foreach ($row in $rows | Where-Object Prerequisite) {
            $component=if ($row.KB -in 'KB5005112','KB5134638') { 'SSU' } elseif ($row.KB -eq 'KB5043080') { 'Checkpoint' } else { 'LCU' }
            Assert-WsusPlan ($row.Components -ceq $component -and !$row.EvidenceKB -and !$row.Includes) "remediation component $($row.KB)"
        }
        Assert-WsusPlan (($plan.Steps.KB -join ',') -ceq $case[5] -and
            ($plan.Steps[-1].DependsOn -join ',') -ceq $case[6] -and !$scenario.Dns -and !$scenario.Requests -and
            !$machine.Downloads.Items.Count -and $machine.Decision.Plan.MissingKBs -ceq $case[4]) "offline plan for $case"
        if ($case[0] -eq 19045) {
            Assert-WsusPlan ($plan.Steps[0].ActionEn -match 'KB5003173.*KB5005260') 'Windows 10 SSU qualification'
        }
        if ($case[0] -in 26100,26300) {
            Assert-WsusPlan (($plan.Steps[-1].ActionEn -match '26100\.9971') -eq ($case[3] -eq 1)) 'Windows 11 SSU note excludes Server 2025'
        }
    }
    foreach ($case in @(
        @('PLANNED',$false,'MISSING','必需前置 需补装','Required prerequisite Missing'),
        @('CACHED',$false,'MISSING','必需前置 需补装','Required prerequisite Missing'),
        @('VERIFIED',$true,'MISSING','建议前置 未安装，可选','Recommended prerequisite Not installed (optional)'),
        @('HASH_ERROR',$true,'MISSING','建议前置 未安装，可选','Recommended prerequisite Not installed (optional)'),
        @('INSTALLED',$false,'REGISTERED','必需前置 已满足','Required prerequisite Satisfied'),
        @('PENDING',$true,'PENDING','建议前置 待重启','Recommended prerequisite Pending restart'),
        @('REVIEW',$false,'REVIEW','必需前置 待核实','Required prerequisite Review'),
        @('UNSUPPORTED',$false,'REVIEW','必需前置 待核实','Required prerequisite Review'),
        @('UNKNOWN',$false,'REVIEW','必需前置 待核实','Required prerequisite Review'),
        @('BLOCKED',$false,'MISSING','必需前置 需补装，先处理上游前置条件','Required prerequisite Missing. Resolve earlier prerequisites first')
    )) {
        $dep=@{ForKB='KB5134638';KB='KB5134638';Prerequisite=$true;Recommended=$case[1];State=$case[0]}
        $target=@{ForKB='KB5143581';KB='KB5143581';Prerequisite=$false;State='PLANNED'}
        $data=@{Build=14393;Net35=$true;Decision=@{Framework=@{ApplicableKBs='KB5134786'};IIS=@{ApplicableKBs='KB5143581'}
            Plan=@{KBs='KB5143581';MissingKBs='KB5143581';MissingCount=1}};Downloads=@{Items=@($target,$dep,$dep)}}
        $rows=@(Get-NemesRemediation $data)
        Assert-WsusPlan ($rows.Count -eq 2 -and $rows[0].KB -eq 'KB5134638' -and $rows[0].Prerequisite -and
            $rows[0].Recommended -eq $case[1] -and $rows[0].State -ceq $case[2] -and $rows[0].StatusZh -ceq $case[3] -and
            $rows[0].StatusEn -ceq $case[4] -and !$rows[1].Prerequisite -and $rows[1].Includes -eq 'KB5134786' -and
            $data.Decision.Plan.MissingCount -eq 1 -and $data.Decision.Plan.MissingKBs -ceq 'KB5143581') "distinct prerequisite and merged baseline $case"
    }
    Start-WsusPlan 17763 107 'KB5143582'
    $scenario.InventoryError=$true
    $machine=$scenario.Data
    $plan=Get-NemesInstallationPlan $machine @(Get-NemesInstallationItems $machine)
    Assert-WsusPlan ($plan.Steps[0].Role -eq 'REVIEW' -and $plan.Steps[0].RebootAfter -eq 'REVIEW') 'failed inventory cannot become an installation instruction'
    $machine.Downloads=@{Items=@(@{KB='KB5143582';ForKB='KB5143582';State='QUERY_ONLY'})}
    $plan=Get-NemesInstallationPlan $machine @(Get-NemesInstallationItems $machine)
    Assert-WsusPlan ($plan.Steps[0].State -eq 'QUERY_ONLY' -and $plan.Steps[0].ActionEn -notmatch 'No verified file') 'query result is neither failure nor installation'
    $machine.Downloads.Items[0].State='UNSUPPORTED'
    $plan=Get-NemesInstallationPlan $machine @(Get-NemesInstallationItems $machine)
    Assert-WsusPlan ($plan.Steps[0].Role -eq 'REVIEW' -and $plan.Steps[0].RebootAfter -eq 'REVIEW') 'no invented steps for unsupported platform'
    $machine.Decision.Plan.MissingKBs=''
    $machine.Decision.Plan.CoveredKBs='KB5143582'
    $machine.Decision.IIS=@{Restart='UNKNOWN'}
    $machine.Downloads.Items=@()
    $plan=Get-NemesInstallationPlan $machine @(Get-NemesInstallationItems $machine)
    Assert-WsusPlan (!$plan.Steps.Count) 'unknown reboot order alone is not a reboot request'
}

# No user opt-in, no applicable package or insufficient evidence means no traffic.
# 未提供地址、无需补装或缺少核验依据时，不应发起网络请求。
Start-WsusPlan 17763 0 'KB5143582'
$scenario.Address='  '
Test-WsusPlan OFFLINE ''
foreach ($bad in 'ftp://wsus.corp.test','http://127.0.0.1','http://10.0.0.01','http://wsus.corp.test:0','http://8.8.8.8','https://user@wsus.corp.test','https://wsus.corp.test/path','https://wsus.corp.test//',
    'https://wsus.corp.test?token=secret','https://wsus.corp.test:0','https://wsus.corp.test:01','https://wsus.corp.test:65536',
    'https://8.8.8.8','https://127.0.0.1','https://10.0.0.01','https://169.254.169.254','https://wsus','https://wsus.0xff') {
    $scenario.Address=$bad
    Test-WsusPlan CONFIG_ERROR ''
    Assert-WsusPlan (!$scenario.Report.Server) 'invalid address not copied to report'
}
if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    Start-WsusPlan 20348 5800 'KB5143584'
    $remote=Get-NemesDownloads $scenario.Data $scenario.Address '\\example.invalid\share' 6>$null
    Assert-WsusPlan ($remote.State -ceq 'CONFIG_ERROR' -and !$scenario.Dns -and !$scenario.Requests) 'reject a network package folder before WSUS lookup'
}
Start-WsusPlan 26100 9999 ''
Test-WsusPlan REVIEW ''
$scenario.Data.Decision.Plan.MissingCount=0
Test-WsusPlan NOT_NEEDED ''
Start-WsusPlan 26100 9999 'KB5137282'
$scenario.Data.Elevated=$false
Test-WsusPlan REVIEW ''
$scenario.Data.Elevated=$true
$scenario.UnsupportedCpu=$true
Test-WsusPlan REVIEW ''
$scenario.UnsupportedCpu=$false
$scenario.InventoryError=$true
Test-WsusPlan REVIEW ''
Start-WsusPlan 26100 9999 'KB5143579' 3
Test-WsusPlan INCOMPLETE 'UNSUPPORTED'
Start-WsusPlan 20348 9999 'KB5143582'
Test-WsusPlan INCOMPLETE 'UNSUPPORTED'
Start-WsusPlan 20348 9999 'invalid'
Test-WsusPlan REVIEW ''
Start-WsusPlan 20348 9999 'KB5143584'
$scenario.Data.Decision.Plan.UnverifiedKBs='KB5143584'
Test-WsusPlan INCOMPLETE 'REVIEW'

# The 14393 servicing stack and OS rollup use independent version evidence.
# 14393 的维护堆栈按 CBS 版本判断，系统累积更新按 UBR 判断。
foreach ($product in 1,3) {
    Start-WsusPlan 14393 8245 'KB5143581' $product
    $scenario.SSU=9772
    Test-WsusPlan READY 'VERIFIED,VERIFIED,VERIFIED' 1 'KB5134638,KB5062560,KB5143581'
    Assert-WsusPlan (($scenario.Report.Items.Prerequisite -join ',') -ceq 'True,True,False') '14393 SSU precedes the OS prerequisite exactly once'
    Assert-WsusPlan ($scenario.Report.Items[0].Recommended) 'KB5062560 minimum SSU is already met'
    Start-WsusPlan 14393 8245 'KB5143581' $product
    $scenario.SSU=8231
    $scenario.FailKB='KB5134638'
    $scenario.Failure='HASH_ERROR'
    Test-WsusPlan INCOMPLETE 'HASH_ERROR,BLOCKED,BLOCKED' 1 'KB5134638'
    Assert-WsusPlan (!$scenario.Report.Items[0].Recommended) 'KB5062560 requires SSU 8232 or later'
    Start-WsusPlan 14393 8245 'KB5143581' $product
    $scenario.SSU=8232
    $scenario.FailKB='KB5134638'
    $scenario.Failure='HASH_ERROR'
    if ($product -eq 3) {
        Test-WsusPlan INCOMPLETE 'HASH_ERROR,VERIFIED,VERIFIED' 1 'KB5134638,KB5062560,KB5143581'
    } else {
        Test-WsusPlan INCOMPLETE 'HASH_ERROR,VERIFIED,BLOCKED' 1 'KB5134638,KB5062560'
    }
    Start-WsusPlan 14393 9999 'KB5143581' $product
    $scenario.SSU=9772
    Test-WsusPlan READY 'VERIFIED,INSTALLED,VERIFIED' 1 'KB5134638,KB5143581'
    Assert-WsusPlan ($scenario.Report.Items[0].Prerequisite -and $scenario.Report.Items[0].Recommended) 'current UBR makes the SSU recommended'
    Start-WsusPlan 14393 8245 'KB5143581' $product
    Test-WsusPlan INCOMPLETE 'REVIEW,BLOCKED,BLOCKED'
    Start-WsusPlan 14393 8246 'KB5143581' $product
    Test-WsusPlan INCOMPLETE 'REVIEW,INSTALLED,BLOCKED'
    Start-WsusPlan 14393 8246 'KB5143581' $product
    $scenario.Inventory.KB5134638='INSTALLED'
    Test-WsusPlan INCOMPLETE 'REVIEW,INSTALLED,BLOCKED'
    Start-WsusPlan 14393 8246 'KB5134786' $product
    $scenario.Inventory.KB5134638='PENDING'
    Test-WsusPlan INCOMPLETE 'PENDING,INSTALLED,BLOCKED'
    Start-WsusPlan 14393 8246 'KB5134786' $product
    $scenario.SSU=65536
    Test-WsusPlan INCOMPLETE 'REVIEW,INSTALLED,BLOCKED'
    Start-WsusPlan 14393 8245 'KB5143581' $product
    $scenario.SSU=9774
    Test-WsusPlan READY 'INSTALLED,VERIFIED,VERIFIED' 1 'KB5062560,KB5143581'
    Start-WsusPlan 14393 8245 'KB5137295' $product
    Test-WsusPlan READY 'VERIFIED' 1 'KB5137295'
    $floor=if ($product -eq 1) { 9503 } else { 7692 }
    foreach ($target in 'KB5143581','KB5134786') {
        Start-WsusPlan 14393 8246 $target $product
        $scenario.SSU=$floor-1
        $scenario.FailKB='KB5134638'
        $scenario.Failure='HASH_ERROR'
        Test-WsusPlan INCOMPLETE 'HASH_ERROR,INSTALLED,BLOCKED' 1 'KB5134638'
        Assert-WsusPlan (!$scenario.Report.Items[0].Recommended) "14393 product $product active SSU below $floor blocks dependent target $target"
        Start-WsusPlan 14393 8246 $target $product
        $scenario.SSU=$floor
        $scenario.FailKB='KB5134638'
        $scenario.Failure='HASH_ERROR'
        Test-WsusPlan INCOMPLETE 'HASH_ERROR,INSTALLED,VERIFIED' 1 'KB5134638,KB5143581'
        Assert-WsusPlan ($scenario.Report.Items[0].Recommended) "14393 product $product meeting $floor leaves SSU optional for $target"
    }
    Start-WsusPlan 14393 8246 'KB5143581' $product
    $scenario.SSU=$floor-1
    $scenario.Inventory.KB5134638='INSTALLED'
    Test-WsusPlan INCOMPLETE 'REVIEW,INSTALLED,BLOCKED'
    Start-WsusPlan 14393 8245 'KB5143581' $product
    $scenario.SSU=9773
    $scenario.Inventory.KB5062560='INSTALLED'
    Test-WsusPlan INCOMPLETE 'INSTALLED,REVIEW,BLOCKED'
}
Start-WsusPlan 14393 8246 'KB5134786'
$scenario.SSU=9773
Test-WsusPlan READY 'INSTALLED,INSTALLED,VERIFIED' 1 'KB5143581'
Assert-WsusPlan ($scenario.Report.Items[-1].ForKB -ceq 'KB5134786' -and $scenario.Report.Items[-1].KB -ceq 'KB5143581') 'replacement KB attribution'
Start-WsusPlan 14393 8245 'KB5134786'
$scenario.Data.Decision.Plan.CoveredKBs='KB5143581'
Test-WsusPlan READY 'INSTALLED'
# Server 2019 SSU chain and Server 2022 domain controller.
# 覆盖 Server 2019 的维护堆栈前置要求和 Server 2022 域控制器。
Start-WsusPlan 17763 107 'KB5143582'
Test-WsusPlan INCOMPLETE 'REVIEW,BLOCKED,BLOCKED'
$scenario.SSU=2110
Test-WsusPlan READY 'VERIFIED,VERIFIED,VERIFIED' 1 'KB5005112,KB5062557,KB5143582'
Start-WsusPlan 17763 107 'KB5143582'
$scenario.SSU=2111
Test-WsusPlan READY 'INSTALLED,VERIFIED,VERIFIED' 1 'KB5062557,KB5143582'
foreach ($stack in $null,2110) {
    Start-WsusPlan 17763 107 'KB5143582'
    $scenario.SSU=$stack
    $scenario.Inventory.KB5005112='INSTALLED'
    Test-WsusPlan INCOMPLETE 'REVIEW,BLOCKED,BLOCKED'
}
foreach ($case in @(
    @(14393,8246,9773,'KB5062560','KB5143581','INSTALLED,'),
    @(17763,7558,7557,'KB5062557','KB5143582',''),
    @(20348,3932,3920,'KB5062572','KB5143584','')
)) {
    $build,$minimum,$required,$bridge,$target,$prefix=$case
    Start-WsusPlan $build $minimum $target
    $scenario.SSU=$required
    Test-WsusPlan READY ($prefix+'INSTALLED,VERIFIED') 1 $target
    Start-WsusPlan $build $minimum $target
    $scenario.SSU=$required
    $scenario.Inventory[$bridge]='PENDING'
    Test-WsusPlan INCOMPLETE ($prefix+'PENDING,BLOCKED')
    $scenario.Inventory[$bridge]='SUPERSEDED'
    Test-WsusPlan READY ($prefix+'INSTALLED,VERIFIED') 1 $target
    Start-WsusPlan $build ($minimum-1) $target
    $scenario.SSU=$required
    $scenario.Inventory[$bridge]='SUPERSEDED'
    Test-WsusPlan INCOMPLETE ($prefix+'REVIEW,BLOCKED')
    foreach ($ubr in $null,($minimum-1)) {
        Start-WsusPlan $build $ubr $target
        $scenario.SSU=$required
        $scenario.Inventory[$bridge]='INSTALLED'
        Test-WsusPlan INCOMPLETE ($prefix+'REVIEW,BLOCKED')
    }
    if ($build -ne 14393) {
        foreach ($stack in $null,($required-1),65536) {
            Start-WsusPlan $build $minimum $target
            $scenario.SSU=$stack
            Test-WsusPlan INCOMPLETE 'REVIEW,BLOCKED'
            $scenario.Inventory[$bridge]='INSTALLED'
            Test-WsusPlan INCOMPLETE 'REVIEW,BLOCKED'
        }
    }
}
Start-WsusPlan 20348 3932 'KB5137284, KB5143584' 2
Test-WsusPlan INCOMPLETE 'VERIFIED,REVIEW,BLOCKED' 1 'KB5137284'
Start-WsusPlan 20348 3931 'KB5137284, KB5143584, KB5143584' 2
Test-WsusPlan READY 'VERIFIED,VERIFIED,VERIFIED' 1 'KB5137284,KB5062572,KB5143584'
Assert-WsusPlan (($scenario.Report.Items.Prerequisite -join ',') -ceq 'False,True,False') 'prerequisite role and deduplication'
Assert-WsusPlan ($scenario.Dns -eq 1 -and $scenario.Origin -ceq 'https://wsus.corp.test' -and $scenario.Pin -ceq '10.20.30.40') 'normalized DNS origin and shared pin'
Start-WsusPlan 26100 1742 'KB5143580'
$scenario.Address='https://10.20.30.40:8531'
$scenario.Source=$scenario.Address
$scenario.Cached=$true
Test-WsusPlan READY 'INSTALLED,CACHED' 1 'KB5143580'
Assert-WsusPlan (!$scenario.Dns -and !$scenario.Pin) 'literal address does not need DNS'

# A pending or unknown prerequisite blocks its dependents. Never retry after a trust failure.
# 前置包状态待定时阻止后续包。校验失败时不得回退下载旧包。
Start-WsusPlan 26100 $null 'KB5143580'
Test-WsusPlan INCOMPLETE 'REVIEW,BLOCKED'
foreach ($uncertain in 'PENDING','REVIEW') {
    Start-WsusPlan 26100 0 'KB5143579' 1
    $scenario.Inventory.KB5043080=$uncertain
    Test-WsusPlan INCOMPLETE "$uncertain,BLOCKED,BLOCKED"
}
Start-WsusPlan 26100 0 'KB5143579' 1
$scenario.Inventory.KB5143899='INSTALLED'
Test-WsusPlan READY 'INSTALLED'
Start-WsusPlan 26100 0 'KB5143579' 1
$scenario.Omitted=@('KB5143899')
Test-WsusPlan READY 'VERIFIED,VERIFIED,VERIFIED' 1 'KB5043080,KB5060842,KB5143579'
Start-WsusPlan 26100 4349 'KB5143579' 1
$scenario.Omitted=@('KB5143899','KB5143579')
Test-WsusPlan INCOMPLETE 'INSTALLED,INSTALLED,NO_LOCATION' 1
foreach ($failure in 'HASH_ERROR','SIGNATURE_ERROR','MISSING','ACCESS_DENIED') {
    Start-WsusPlan 26100 4349 'KB5143579' 1
    $scenario.FailKB='KB5143899'
    $scenario.Failure=$failure
    Test-WsusPlan INCOMPLETE "INSTALLED,INSTALLED,$failure" 1 'KB5143899'
}
Start-WsusPlan 26100 0 'KB5143579' 1
$scenario.FailKB='KB5043080'
$scenario.Failure='HASH_ERROR'
Test-WsusPlan INCOMPLETE 'HASH_ERROR,BLOCKED,BLOCKED' 1 'KB5043080'
Start-WsusPlan 26100 0 'KB5143579' 1
$scenario.SoapError=$true
Test-WsusPlan WSUS_ERROR 'WSUS_ERROR,BLOCKED,BLOCKED' 1
Assert-WsusPlan ($scenario.Report.Diagnostic.Stage -ceq 'GetConfig' -and $scenario.Report.Diagnostic.Code -ceq 'SOAP_INVALID' -and
    ($scenario.Report | ConvertTo-Json -Depth 8) -notmatch 'test SOAP error') 'safe SOAP diagnosis'
Start-WsusPlan 26100 0 'KB5137282'
$scenario.DnsError=$true
Test-WsusPlan WSUS_ERROR 'WSUS_ERROR'
Assert-WsusPlan ($scenario.Report.Diagnostic.Stage -ceq 'DNS' -and $scenario.Report.Diagnostic.Code -ceq 'DNS_RESOLVE') 'DNS stage'
foreach ($source in 'https://other.corp.test:8531','https://wsus.corp.test','http://wsus.corp.test:8531',
    'https://wsus.corp.test:8531:443','https://wsus.corp.test:8531/..','https://wsus.corp.test:8531/%2e%2e') {
    Start-WsusPlan 26100 0 'KB5137282'
    $scenario.Address='https://wsus.corp.test:8531'
    $scenario.Source=$source
    Test-WsusPlan INCOMPLETE 'SOURCE_REJECTED' 1
}
# No server-supplied URL means no speculative GET to a guessed content path.
# WSUS 没有返回文件地址时，不推测内容库路径，也不探测明文端口。
foreach ($allow in $false,$true) {
    Start-WsusPlan 26300 9999 KB5137299 1
    $scenario.Omitted=@('KB5137299')
    $scenario.Allow=$allow
    $scenario.Skip=$true
    Test-WsusPlan INCOMPLETE NO_LOCATION 1
    Assert-WsusPlan (!$scenario.Urls.Count -and !$scenario.Report.Items[0].ServerMessage) 'no speculative GET or fake 404'
}
Start-WsusPlan 26300 9999 KB5137299 1
$query=Get-NemesDownloads $scenario.Data $scenario.Address $PSScriptRoot -QueryOnly 3>$null 6>$null
Assert-WsusPlan ($query.State -ceq 'QUERY_ONLY' -and $query.Items[0].State -ceq 'QUERY_ONLY' -and
    !$query.Directory -and !$scenario.Transfers.Count -and $scenario.Requests -eq 1) 'query only never transfers files'
foreach ($failure in 'HASH_ERROR','SIGNATURE_ERROR','ACCESS_DENIED','FAILED') {
    Start-WsusPlan 26300 9999 KB5137299 1
    $scenario.Allow=$true
    $scenario.FailKB='KB5137299'
    $scenario.Failure=$failure
    Test-WsusPlan INCOMPLETE $failure 1 KB5137299
    Assert-WsusPlan ($scenario.Urls.Count -eq 1 -and $scenario.Urls[0].StartsWith('https://')) 'no downgrade on failed checks'
}
Start-WsusPlan 26300 9999 KB5137299 1
$scenario.Allow=$true
$scenario.FailKB='KB5137299'
$scenario.Failure='MISSING'
Test-WsusPlan INCOMPLETE MISSING 1 KB5137299
Assert-WsusPlan ($scenario.Report.Items[0].LocationSource -ceq 'GET_FILE_LOCATIONS') 'do not override an advertised address'

# HTTP input defaults to 8530. HTTP URLs in SOAP retain their actual port, normally 80.
# HTTP 输入默认 8530，响应中省略端口的绝对地址仍表示 80。
foreach ($port in 8530,80,8123) {
    Start-WsusPlan 26100 0 'KB5137282'
    $scenario.Address=if ($port -eq 8530) { 'HTTP://WSUS.CORP.TEST' } else { "http://wsus.corp.test:$port" }
    $scenario.Source=if ($port -eq 80) { 'http://wsus.corp.test' } else { "http://wsus.corp.test:$port" }
    Test-WsusPlan READY VERIFIED 1 KB5137282
    Assert-WsusPlan ($scenario.Origin -ceq "http://wsus.corp.test:$port" -and !$scenario.PostSkip -and !$scenario.FileSkip -and
        (Get-NemesTransportWarnings $scenario.Report -English) -match 'Plain HTTP') 'same origin HTTP only'
}
foreach ($source in 'http://wsus.corp.test','http://other.corp.test:8530','http://wsus.corp.test:8531','https://wsus.corp.test:8530') {
    Start-WsusPlan 26100 0 'KB5137282'
    $scenario.Address='http://wsus.corp.test:8530'
    $scenario.Source=$source
    Test-WsusPlan INCOMPLETE SOURCE_REJECTED 1
}
foreach ($flag in 'Allow','Skip') {
    Start-WsusPlan 26100 0 'KB5137282'
    $scenario[$flag]=$true
    foreach ($url in '','http://wsus.corp.test') {
        $scenario.Address=$url
        Test-WsusPlan CONFIG_ERROR ''
    }
}
foreach ($allow in $false,$true) {
    Start-WsusPlan 26100 0 'KB5137282'
    $scenario.Skip=$true
    $scenario.Allow=$allow
    $scenario.Source='http://wsus.corp.test:8530'
    $scenario.ExpectedOrigin=$scenario.Source
    if ($allow) {
        Test-WsusPlan READY VERIFIED 1 KB5137282
        Assert-WsusPlan (!$scenario.FileSkip -and $scenario.Report.AllowHttpContent) 'HTTP file has no TLS exception'
    } else { Test-WsusPlan INCOMPLETE HTTP_CONTENT_DISABLED 1 }
    Assert-WsusPlan ($scenario.PostSkip -and $scenario.Report.SkipCertificateCheck) 'TLS choice retained for SOAP'
}
foreach ($source in 'http://wsus.corp.test','http://other.corp.test:8530','http://wsus.corp.test:8531','http://wsus.corp.test:8530/../other','http://10.20.30.40:8530') {
    Start-WsusPlan 26100 0 'KB5137282'
    $scenario.Source=$source
    Test-WsusPlan INCOMPLETE SOURCE_REJECTED 1
    Start-WsusPlan 26100 0 'KB5137282'
    $scenario.Allow=$true
    $scenario.Source=$source
    Test-WsusPlan INCOMPLETE SOURCE_REJECTED 1
}
Start-WsusPlan 26100 0 'KB5137282'
$scenario.Address='https://10.20.30.40:8531'
$scenario.Source=$scenario.Address
$scenario.Skip=$true
Test-WsusPlan READY VERIFIED 1 KB5137282
Assert-WsusPlan ($scenario.PostSkip -and $scenario.FileSkip) 'same-host HTTPS MSU inherits the one-run option'
Start-WsusPlan 26100 0 'KB5137282'
Test-WsusPlan READY VERIFIED 1 KB5137282
Assert-WsusPlan (!$scenario.PostSkip -and !$scenario.FileSkip) 'next run returns to strict HTTPS'
$diagnosis=Get-NemesQueryDiagnostic GetConfig ([Security.Authentication.AuthenticationException]::new('secret')) $true
Assert-WsusPlan ($diagnosis.Code -ceq 'TLS' -and $diagnosis.MessageEn -match 'IP SAN') 'literal IP TLS guidance'
$sample=@{Downloads=@{State='WSUS_ERROR';SkipCertificateCheck=$true;AllowHttpContent=$true;Diagnostic=$diagnosis}
    Summary=[ordered]@{};SummaryEn=[ordered]@{}}
Add-DownloadSummary $sample $sample.Summary
Add-DownloadSummary $sample $sample.SummaryEn -English
$lines=(Get-DownloadLines $sample) -join ' '
Assert-WsusPlan ($sample.Summary.补丁包结果 -match '跳过 WSUS 证书验证' -and $sample.SummaryEn.PackageResults -match 'HTTP port 8530' -and
    $lines -match 'GetConfig / TLS' -and $lines -match 'IP SAN' -and $lines -match '完整域名' -and $lines -notmatch 'secret') 'bilingual safe diagnostics and warnings'

Assert-WsusPlan ($lines -match '未收到服务端错误原文' -and $lines -match 'No server error text received') 'local failures have no server text'
Start-WsusPlan 26100 0 'KB5137282'
$scenario.FailKB='KB5137282'
$scenario.Failure='ACCESS_DENIED'
$scenario.ServerMessage='HTTP/1.1 403 Forbidden'
Test-WsusPlan INCOMPLETE ACCESS_DENIED 1 KB5137282
Assert-WsusPlan ($scenario.Report.Items[0].ServerMessage -ceq $scenario.ServerMessage) 'file response in JSON'
$sample.Downloads=$scenario.Report
Add-DownloadSummary $sample $sample.Summary
Add-DownloadSummary $sample $sample.SummaryEn -English
$lines=(Get-DownloadLines $sample) -join ' '
Assert-WsusPlan ($sample.Summary.补丁包结果 -match '服务端原文 +HTTP/1.1 403 Forbidden' -and
    $sample.SummaryEn.PackageResults -match 'Server response +HTTP/1.1 403 Forbidden' -and
    $lines -match '服务端原文 / Server response +HTTP/1.1 403 Forbidden' -and
    [regex]::Matches($lines,'HTTP/1.1 403 Forbidden').Count -eq 1) 'one raw line in the console plus both summaries'

Write-Host 'WSUS download plan fixtures passed / WSUS 下载计划离线测试通过'

foreach ($stage in 'TCP','TLS','Response') {
    $failure=[TimeoutException]::new('secret')
    $failure.Data['NemesPhase']=$stage
    $info=Get-NemesQueryDiagnostic GetConfig $failure $true 'https://10.0.0.1:8531'
    if ($stage -eq 'Response') {
        $custom=Get-NemesQueryDiagnostic GetConfig $failure $true 'https://10.0.0.1:8530'
        Assert-WsusPlan ($custom.MessageEn -match 'response') 'a response timeout on custom TLS is not a handshake error'
    }
    Assert-WsusPlan ($info.TransportPhase -ceq $stage -and $info.Code -ceq 'TIMEOUT' -and
        $info.MessageEn -match $stage -and $info.MessageEn -notmatch 'secret') "timeout during $stage"
}
$info=Get-NemesQueryDiagnostic GetConfig ([Security.Authentication.AuthenticationException]::new('secret')) $true 'https://10.0.0.1:8530'
Assert-WsusPlan ($info.Code -eq 'TLS' -and $info.MessageEn -match 'HTTP 8530' -and $info.Message -match 'HTTPS 8531') 'TLS on common HTTP port'
