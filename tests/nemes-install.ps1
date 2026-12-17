#requires -Version 5.1
# Offline fixtures. No installer, network, package or Windows inventory is accessed.
# 仅使用模拟数据和临时测试文件，不执行安装程序，不联网，不读取实际补丁或主机清单。
& {
    $ErrorActionPreference='Stop'
    . (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
    function Assert-Cab($Ok,[string]$Label) {
        if (!$Ok) { throw "CAB check failed / CAB 检查失败 $Label" }
    }

    $origin='https://10.0.0.1:8531'
    Assert-Cab ((Test-NemesCabOptions $origin) -and !(Test-NemesCabOptions ' ') -and
        !(Test-NemesCabOptions $origin -QueryOnly)) 'exclusive CLI switches'
    $params=(Get-Command (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')).Parameters
    Assert-Cab ($params.ContainsKey('AllowWsusCab') -and !$params.ContainsKey('MsuOnly')) 'CAB priority and legacy switch'
    foreach ($name in 'Get-NemesDownloads','Save-NemesPlannedPackage','Invoke-NemesTransfer','Add-NemesPackageCommands') {
        $code=(Get-Command $name -CommandType Function).Definition
        Assert-Cab ($code -notmatch 'Invoke-Nemes(CabInstall|Dism)|::Start\(|Start-Process|Invoke-Expression') "$name cannot execute installation"
    }
    $native=(Get-Command Invoke-NemesDism -CommandType Function).Definition
    Assert-Cab ($native.Contains("Get-NemesSystemTool 'dism.exe'") -and $native.Contains('UseShellExecute=$false') -and
        $native.Contains('/Quiet /NoRestart') -and $native.Contains('/Online /English /Get-PackageInfo') -and
        $native -notmatch 'Invoke-Expression|Start-Process|cmd\.exe|/IgnoreCheck|/ForceUnsigned') 'fixed native invocation'
    Initialize-NemesCabLock
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $testFile=[IO.Path]::GetTempFileName()
        $handles=[Collections.Generic.List[IDisposable]]::new()
        try {
            [IO.File]::WriteAllText($testFile,'inert')
            $reader=Open-NemesCab $testFile $handles
            Assert-Cab ($reader.CanRead -and [IO.File]::ReadAllText($testFile) -eq 'inert') 'native sharing permits other readers'
            $denied=$false
            try { [IO.File]::WriteAllText($testFile,'other') } catch [IO.IOException] { $denied=$true }
            Assert-Cab $denied 'native lock prevents modification'
        } finally {
            for ($i=$handles.Count-1;$i -ge 0;$i--) { $handles[$i].Dispose() }
            [IO.File]::Delete($testFile)
        }
    }
    foreach ($bad in 'Applicable : No','State : Not Present','Applicable : Yes please',
        "Applicable : Yes`nApplicable : No","Applicable : Yes`nState : Install Pending",
        "Applicable : Yes`nState : Staged","Applicable : Yes`nState : Unknown",
        "Applicable : Yes`nState : Not Present`nState : Installed") {
        Assert-Cab ((Get-NemesCabApplicability $bad) -ceq 'BLOCKED') "ambiguous or unsafe result $bad"
    }
    Assert-Cab ((Get-NemesCabApplicability " Applicable : Yes`r`nState : Not Present`r`n") -ceq 'APPLICABLE') 'applicable'
    Assert-Cab ((Get-NemesCabApplicability 'Applicable : Yes') -ceq 'APPLICABLE') 'optional state'
    Assert-Cab ((Get-NemesCabApplicability 'State : Installed') -ceq 'INSTALLED') 'already installed'

    # Hash and signature checks with inert bytes and no trust or servicing calls.
    & {
        function Test-NemesMicrosoftSignature($Path) { $Path -eq 'accepted' }
        $bytes=[Text.Encoding]::ASCII.GetBytes('MSCF-inert')
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $pin=@{Size=$bytes.Length;SHA256=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')} }
        finally { $sha.Dispose() }
        function Check-Content($Path) {
            $stream=[IO.MemoryStream]::new($bytes)
            try { Test-NemesCabContent $stream $Path $pin } finally { $stream.Dispose() }
        }
        Assert-Cab (Check-Content 'accepted') 'digest and signature'
        Assert-Cab (!(Check-Content 'rejected')) 'bad signature'
        $pin.Size++
        Assert-Cab (!(Check-Content 'accepted')) 'bad size'
        $pin.Size--
        $bytes[5]++
        Assert-Cab (!(Check-Content 'accepted')) 'changed bytes'
    }

    $dir=[IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot,'..','scripts','Packages'))
    function New-CabRow([string]$KB,[bool]$Prerequisite=$false) {
        $pin=($NemesCatalog | Where-Object { $_.KB -eq $KB -and $_.Build -eq 20348 -and $_.Product -eq 'Server' }).WsusPayload
        [pscustomobject]@{ KB=$KB; ForKB=$KB; Prerequisite=$Prerequisite; State='VERIFIED'; PackageType='CAB'
            File=$pin.SHA256+'.cab'; SHA256=$pin.SHA256; PackageSize=$pin.Size; CabOffered=$true; MsuOffered=$false; CabMissing=$false
            CabServerMessage=''
            ContentSHA1=[BitConverter]::ToString([Convert]::FromBase64String($pin.Digest)).Replace('-',''); ContentProtocol='https' }
    }
    function New-CabCase {
        $mock.Calls=@()
        $mock.HostReady=$true
        $mock.LockReady=$true
        $mock.Trust=$true
        $mock.Reboot=$false
        $mock.PendingDuringPreflight=$false
        $mock.PendingAfter=$false
        $mock.InspectCode=0
        $mock.AddCode=0
        $mock.Output="Applicable : Yes`r`nState : Not Present"
        $mock.States=@{}
        $mock.Stream=$null
        $mock.Data=@{Elevated=$true; Build=20348; ProductType=3; UBR=5000; Pending=@()
            Decision=@{Plan=@{MissingKBs='KB5137287, KB5143584'; MissingCount=2; UnverifiedKBs=''}}
            Downloads=[ordered]@{Server='https://10.0.0.1:8531'; State='READY'; QueryOnly=$false; Directory=$dir
                Items=@((New-CabRow KB5137287),([pscustomobject]@{KB='KB5062572';ForKB='KB5062572';Prerequisite=$true;State='INSTALLED'}),(New-CabRow KB5143584))}
        }
        $mock.Data.Downloads.Items[2].State='CACHED'
    }
    function Resolve-LocalPath([string]$Path) { $Path }
    function Get-NemesSystemTool($Name) { 'C:\Windows\System32\'+$Name }
    function Test-NemesCabHost($Data) { $mock.HostReady }
    function Test-NemesRebootPending { $mock.Reboot }
    function Get-PackageStates([string[]]$KBs) {
        $states=@{}
        foreach ($kb in $KBs) { $states[$kb]=if ($mock.States[$kb]) { $mock.States[$kb] } else { 'ABSENT' } }
        $states
    }
    function Open-NemesCab($Path,$Handles) {
        if (!$mock.LockReady) { throw 'Synthetic lock failure' }
        $mock.Stream=[IO.MemoryStream]::new()
        $Handles.Add($mock.Stream)
        $mock.Stream
    }
    function Test-NemesCabContent($Stream,$Path,$Pin) { $mock.Trust -and $Stream.CanRead -and $Path.EndsWith($Pin.SHA256+'.cab') }
    function Invoke-NemesDism([string]$Path,[switch]$Install) {
        if (!$mock.Stream.CanRead -or !$Path.EndsWith('.cab')) { throw 'Unprotected path' }
        if (!$Install) {
            $mock.Calls+='inspect'
            if ($mock.PendingDuringPreflight) { $mock.Reboot=$true }
            return @{ExitCode=$mock.InspectCode; Output=$mock.Output}
        }
        $mock.Calls+='add'
        if ($mock.PendingAfter) { $mock.Reboot=$true }
        @{ExitCode=$mock.AddCode}
    }
    function Check-Result($State,$Calls) {
        $mock.Result=Invoke-NemesCabInstall $mock.Data -Requested
        Assert-Cab ($mock.Result.Requested -and $mock.Result.State -ceq $State -and $mock.Result.MessageEn -and $mock.Result.Message) "expected $State, got $($mock.Result.State) $($mock.Result.MessageEn)"
        Assert-Cab (($mock.Calls -join ',') -ceq $Calls) "expected calls [$Calls], got [$($mock.Calls -join ',')]"
        Assert-Cab (!$mock.Stream.CanRead) 'handles released even on failure'
    }
    $mock=@{}
    New-CabCase
    $inactive=Invoke-NemesCabInstall $mock.Data
    Assert-Cab (!$inactive.Requested -and !$mock.Calls.Count) 'explicit authorization required'
    Check-Result COMPLETED 'inspect,add,inspect,add'
    Assert-Cab ($mock.Result.Items.Count -eq 2 -and $mock.Result.Items[1].ExitCode -eq 0 -and
        $mock.Result.Items[0].MessageEn -match 'success') 'verified and cached'
    foreach ($invalid in @(
        {$d.State='INCOMPLETE'},{$d.QueryOnly=$true},{$d.Server='https://8.8.8.8'},
        {$d.Directory+='-other'},{$row.File='..\alternate.cab'},{$row.PackageSize++},{$row.SHA256='0'*64},
        {$row.ContentSHA1='0'*40},{$row.CabOffered=$false},{$row.CabMissing=$true},{$row.State='QUERY_ONLY'},{$row.KB='KB5137284'},
        {$d.Items=@($row)},{$d.Items[2].State='FAILED'},{$d.CabInstall=@{Requested=$true}},
        {$mock.HostReady=$false},{$mock.LockReady=$false},{$mock.Trust=$false},
        {$mock.Data.Elevated=$false},{$mock.Data.ProductType=1},{$mock.Data.Build=14393},{$mock.Data.UBR=0},
        {$mock.States.KB5137287='PENDING'},{$mock.Data.Decision.Plan.MissingCount=$null}
    )) {
        New-CabCase
        $d=$mock.Data.Downloads
        $row=$d.Items[0]
        & $invalid
        Check-Result BLOCKED ''
    }
    New-CabCase
    $mock.Data.Downloads.Items[0].MsuOffered=$true
    Check-Result COMPLETED 'inspect,add,inspect,add'
    New-CabCase
    $mock.Data.Pending=@('CBS')
    Check-Result BLOCKED ''
    New-CabCase
    $mock.Reboot=$true
    Check-Result BLOCKED ''
    New-CabCase
    $mock.PendingDuringPreflight=$true
    Check-Result BLOCKED 'inspect'
    New-CabCase
    $mock.Output='Applicable : No'
    Check-Result BLOCKED 'inspect'
    New-CabCase
    $mock.Output="Applicable : Yes`nState : Installed"
    Check-Result COMPLETED 'inspect,inspect'
    Assert-Cab ($mock.Result.Items[0].State -ceq 'ALREADY_INSTALLED') 'installed CAB skipped'
    New-CabCase
    $mock.InspectCode=87
    Check-Result BLOCKED 'inspect'
    Assert-Cab ($mock.Result.Items[0].PrecheckExitCode -eq 87 -and $mock.Result.Items[0].ExitCode -eq 87) 'preflight code'
    New-CabCase
    $mock.AddCode=-2146498530
    Check-Result FAILED 'inspect,add'
    Assert-Cab ($mock.Result.Items[0].ExitCode -eq -2146498530) 'installation code'
    New-CabCase
    $mock.PendingAfter=$true
    Check-Result REBOOT_REQUIRED 'inspect,add'
    New-CabCase
    $mock.AddCode=3010
    Check-Result REBOOT_REQUIRED 'inspect,add'
    Assert-Cab ($mock.Result.Items[0].ExitCode -eq 3010) 'reboot code preserved'
    $mock.Data.Downloads.CabInstall=$mock.Result
    $en=[ordered]@{}
    Add-DownloadSummary $mock.Data $en -English
    Assert-Cab ($en.PackageResults -match 'REBOOT_REQUIRED' -and $en.PackageResults -match '3010' -and $en.PackageResults -match 'Rescan') 'report result'

    New-CabCase
    $d=$mock.Data.Downloads
    $d.Items[0].PackageType='MSU'
    $d.Items[0].File=$d.Items[0].SHA256+'.msu'
    $d.Items[0].MsuOffered=$true
    $d.Items[0].CabOffered=$false
    Check-Result COMPLETED 'inspect,add'
    Add-NemesPackageCommands $d
    Assert-Cab ($d.Items[0].InstallCommand -match 'wusa\.exe.*\.msu.+/quiet /norestart' -and
        $d.Items[2].PrecheckCommand -match 'dism\.exe.*Get-PackageInfo' -and
        $d.Items[2].InstallCommand -match '/Add-Package.*\.cab.+/Quiet /NoRestart') 'manual commands'
    $zh=[ordered]@{}
    $en=[ordered]@{}
    Add-DownloadSummary $mock.Data $zh
    Add-DownloadSummary $mock.Data $en -English
    Assert-Cab ($zh.补丁包结果 -match '预检' -and $en.PackageResults -match 'Precheck' -and $en.PackageResults -match 'Applicable') 'bilingual preflight'
    # Only an explicit 404/410 permits the standalone MSU when both locations were offered.
    $d.Items[0].CabOffered=$true
    $mock.Calls=@()
    Check-Result BLOCKED ''
    $d.Items[0].CabMissing=$true
    $d.Items[0].CabServerMessage='HTTP/1.1 404 Not Found'
    Check-Result COMPLETED 'inspect,add'
    Assert-Cab ($mock.Result.Items.Count -eq 1 -and $mock.Result.Items[0].KB -eq $d.Items[2].KB) 'MSU fallback stays manual'
    $d.CabInstall=$mock.Result
    Add-DownloadSummary $mock.Data $zh
    Add-DownloadSummary $mock.Data $en -English
    Assert-Cab ($zh.补丁包结果 -match 'CAB +HTTP/1.1 404 Not Found' -and $en.PackageResults -match 'CAB +HTTP/1.1 404 Not Found') 'CAB fallback diagnostic'
    Assert-Cab ($en.PackageResults -match 'wusa\.exe' -and $en.PackageResults -notmatch '/Add-Package' -and
        $zh.补丁包结果 -match 'wusa\.exe' -and $zh.补丁包结果 -notmatch '/Add-Package') 'after CAB installation show remaining MSU steps'
    $missing=@{KB='KB5137287';PackageType='CAB';State='WSUS_ERROR';CabMissing=$true;CabServerMessage='HTTP/1.1 410 Gone'}
    $failed=@{Downloads=@{Items=@($missing)}}
    Add-DownloadSummary $failed $en -English
    Assert-Cab ($en.PackageResults -match 'CAB +HTTP/1.1 410 Gone') 'retain the original response if the MSU lookup fails'
    $missing.State='MISSING'
    $missing.ServerMessage=$missing.CabServerMessage
    Add-DownloadSummary $failed $en -English
    Assert-Cab ([regex]::Matches($en.PackageResults,'410 Gone').Count -eq 1) 'no duplicate response if no replacement is available'
    $d.Remove('CabInstall')
    $mock.Data.UBR=1
    $d.Items[1]=New-CabRow KB5062572 $true
    $d.Items[1].PackageType='MSU'
    $d.Items[1].File=$d.Items[1].SHA256+'.msu'
    $d.Items[1].MsuOffered=$true
    $d.Items[1].CabOffered=$false
    $mock.Calls=@()
    Check-Result BLOCKED ''
    & {
        function Get-NemesPackagePath($Downloads,$Item) { "D:\Ops' Team\`$(sample) & test\"+$Item.File }
        Add-NemesPackageCommands $d
        foreach ($item in $d.Items) {
            $tokens=$null; $errors=$null
            $tree=[Management.Automation.Language.Parser]::ParseInput($item.InstallCommand,[ref]$tokens,[ref]$errors)
            Assert-Cab (!$errors -and $tree.EndBlock.Statements.Count -eq 1 -and $item.InstallCommand.Contains("Ops'' Team") -and
                !@($tokens | Where-Object Kind -in 'Variable','DollarParen','AmpersandAmpersand').Count) 'single quoted literal paths'
        }
    }
    Write-Output 'PASS  Offline CAB installation checks / CAB 安装离线模拟测试通过'
}
