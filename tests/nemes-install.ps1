#requires -Version 5.1
# Offline checks for command text and manual instructions. Never run an installer.
# 离线核对命令文本及手动安装指引，不调用安装程序。
& {
    $ErrorActionPreference='Stop'
    function Assert-Manual($Ok,[string]$Label) {
        if (!$Ok) { throw "Manual instructions check failed / 手动安装指引检查失败 $Label" }
    }

    $source=Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1'
    $params=(Get-Command $source).Parameters
    Assert-Manual ($params.ContainsKey('AllowWsusCab') -and !$params.ContainsKey('MsuOnly') -and
        !$params.ContainsKey('InstallCab')) 'downloads only'
    $code=[IO.File]::ReadAllText($source)
    Assert-Manual ($code -notmatch 'CabInstall|InstallCab|NemesDism|PackageLock|::Start\(|\bStart-Process\b|Invoke-Expression') 'no installer or process launcher'
    $ast=(Get-Command $source).ScriptBlock.Ast
    $executed=$ast.FindAll({
        param($node)
        $node -is [Management.Automation.Language.CommandAst] -and
            $node.GetCommandName() -match '(^|[\\/])(dism|wusa)(\.exe)?$|^Add-WindowsPackage$|^Restart-Computer$'
    },$true)
    Assert-Manual (!$executed.Count) 'installer references are display text only'

    $temp=[IO.Path]::Combine([IO.Path]::GetTempPath(),('Nemes Ops'' Team $(sample) & '+[guid]::NewGuid().ToString('N')))
    try {
        $directory=Join-Path $temp 'Packages'
        [void][IO.Directory]::CreateDirectory($directory)
        $copy=Join-Path $temp 'check-nemesiis.ps1'
        [IO.File]::Copy($source,$copy)
        . $copy
        function Resolve-LocalPath([string]$Path) { $Path }
        function Get-NemesSystemTool($Name) { 'C:\Windows\System32\'+$Name }
        function New-TestRow($KB,$Type,$State) {
            $hash=if ($Type -eq 'CAB') { 'A'*64 } else { 'B'*64 }
            $name=$hash+'.'+$Type.ToLowerInvariant()
            [IO.File]::WriteAllBytes((Join-Path $directory $name),[byte[]]@(1,2,3))
            [pscustomobject]@{KB=$KB; ForKB=$KB; State=$State; PackageType=$Type; File=$name; SHA256=$hash; PackageSize=3}
        }
        function Get-TestSummary($Downloads) {
            $info=@{ Downloads=$Downloads; Summary=@{}; SummaryEn=@{}; Decision=@{Plan=@{MissingKBs='KB5137287'}} }
            Add-DownloadSummary $info $info.Summary
            Add-DownloadSummary $info $info.SummaryEn -English
            Assert-Manual (($info.Summary.补丁包结果 -split '\n').Count -eq ($info.SummaryEn.PackageResults -split '\n').Count) 'parallel translations'
            (Get-DownloadLines $info) -join [Environment]::NewLine
        }

        $cab=New-TestRow KB5137287 CAB VERIFIED
        $msu=New-TestRow KB5143584 MSU CACHED
        $downloads=@{State='READY';Directory=$directory;Items=@($cab,$msu)}
        Add-NemesPackageCommands $downloads
        Assert-Manual ($cab.PrecheckCommand -match 'dism\.exe.*Get-PackageInfo' -and
            $cab.InstallCommand -match '/Add-Package.*\.cab.+/Quiet /NoRestart' -and
            $msu.PrecheckCommand -match 'Get-FileHash.*SHA256' -and
            $msu.InstallCommand -match 'wusa\.exe.*\.msu.+/quiet /norestart') 'commands for verified files'
        foreach ($row in $downloads.Items) {
            foreach ($text in $row.PrecheckCommand,$row.InstallCommand) {
                $tokens=$errors=$null
                $tree=[Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
                Assert-Manual (!$errors -and $tree.EndBlock.Statements.Count -eq 1 -and $text.Contains("Ops'' Team") -and
                    !@($tokens | Where-Object Kind -in 'Variable','DollarParen','AmpersandAmpersand').Count) 'quoted literal paths'
            }
        }
        $lines=Get-TestSummary $downloads
        Assert-Manual ($lines.Contains($msu.InstallCommand) -and $lines.Contains($cab.InstallCommand) -and
            $lines.IndexOf('Applicable') -lt $lines.IndexOf($cab.InstallCommand)) 'precheck before commands'

        $exe=New-TestRow KB5138063 EXE VERIFIED
        $manual=@{State='READY';Directory=$directory;Items=@($exe)}
        Add-NemesPackageCommands $manual
        Assert-Manual ($exe.PrecheckCommand -match 'Get-FileHash.*SHA256' -and $exe.InstallCommand -ceq
            ("& '"+(Join-Path $directory $exe.File).Replace("'","''")+"'") -and
            (Get-TestSummary $manual) -match 'EXE setup wizard') 'verified EXE opens interactively with no guessed switches'
        $exe.State='HASH_ERROR'
        Add-NemesPackageCommands $manual
        Assert-Manual (!$exe.InstallCommand) 'no command after an EXE verification failure'
        [IO.File]::Delete((Join-Path $directory $msu.File))
        $cab.PackageSize=5
        Add-NemesPackageCommands $downloads
        Assert-Manual (!$msu.InstallCommand -and !$cab.InstallCommand) 'no commands for deleted or shortened files'
        $cab.PackageSize=3
        $downloads.Directory=$temp
        Add-NemesPackageCommands $downloads
        Assert-Manual (!$cab.InstallCommand) 'not outside Packages'
        $downloads.Directory=$directory
        $cab.File='../'+$cab.File
        Add-NemesPackageCommands $downloads
        Assert-Manual (!$cab.InstallCommand) 'no path traversal'
        $cab.File=$cab.SHA256+'.cab'
        foreach ($state in 'FAILED','HASH_ERROR','SIGNATURE_ERROR','MISSING','NO_LOCATION','QUERY_ONLY','WSUS_ERROR') {
            $cab.State=$state
            $downloads.State=if ($state -in 'QUERY_ONLY','WSUS_ERROR') { $state } else { 'INCOMPLETE' }
            Add-NemesPackageCommands $downloads
            $lines=Get-TestSummary $downloads
            Assert-Manual (!$cab.InstallCommand -and $lines -notmatch 'dism\.exe|wusa\.exe|/PackagePath:|Get-FileHash') "no runnable path $state"
            foreach ($part in '手动安装','Manual installation','前置包','prerequisites','CAB 预检','Applicable','双击','WUSA','手动重启','manual reboot') {
                Assert-Manual ($lines.Contains($part)) "$state $part"
            }
        }
        foreach ($state in 'OFFLINE','CONFIG_ERROR','WSUS_ERROR','REVIEW') {
            $lines=Get-TestSummary @{State=$state; Items=@()}
            Assert-Manual ($lines -match '手动安装' -and $lines -match 'Manual installation') "instructions without files $state"
        }
        Assert-Manual ((Get-TestSummary @{State='NOT_NEEDED';Items=@()}) -notmatch 'Manual installation') 'no install prompt for a complete host'

        $missing=@{KB='KB5137287'; PackageType='CAB'; State='WSUS_ERROR'; CabMissing=$true; CabServerMessage='HTTP/1.1 410 Gone'}
        $failed=@{State='WSUS_ERROR'; Items=@($missing)}
        Assert-Manual ((Get-TestSummary $failed) -match 'CAB +HTTP/1.1 410 Gone') 'retain CAB response after a failed MSU lookup'
        $missing.State='MISSING'
        $missing.ServerMessage=$missing.CabServerMessage
        Assert-Manual ([regex]::Matches((Get-TestSummary $failed),'410 Gone').Count -eq 1) 'no duplicate response'

        $r=New-Check
        $r.Decision=Get-Decision $r
        $r.Downloads=$failed
        $r.Summary=New-Summary $r
        Add-ReportLanguages $r
        $html=New-ReportHtml $r
        Assert-Manual ($html -match '手动安装' -and $html -match 'Manual installation' -and
            $html -match 'Applicable' -and $html -match 'WUSA' -and $html -notmatch '/PackagePath:') 'failed download HTML instructions'
    } finally {
        if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp,$true) }
    }
    Write-Output 'PASS  Offline manual installation guidance / 手动安装指引离线测试通过'
}
