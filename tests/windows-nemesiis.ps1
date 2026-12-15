#requires -Version 5.1
# Integration only. Role changes are confined to a fresh GitHub-hosted VM.
# 仅在一次性 GitHub 托管虚拟机上安装或移除测试角色，禁止在业务主机执行。
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:NEMESIIS_RUNNER -ne 'github-hosted' -or
    ($env:RUNNER_ENVIRONMENT -and $env:RUNNER_ENVIRONMENT -ne 'github-hosted') -or
    $env:RUNNER_OS -ne 'Windows' -or !$env:RUNNER_TEMP -or
    $PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'This integration test requires a disposable GitHub-hosted Windows runner and Windows PowerShell 5.1.'
}

function Assert-Test([bool]$Condition, [string]$Description) {
    if (!$Condition) { throw "Integration check failed / 实机测试失败 – $Description" }
}

$os=Get-CimInstance -ClassName Win32_OperatingSystem
Assert-Test ($os.ProductType -eq 3 -and $os.BuildNumber -eq '20348') 'Windows Server 2022 required'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
Assert-Test ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'Administrator required'
Write-Host "Windows Server 2022 build $($os.BuildNumber), Windows PowerShell $($PSVersionTable.PSVersion)"
Import-Module ServerManager
$scanner=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\scripts\check-nemesiis.ps1')).Path
$scratch=Join-Path $env:RUNNER_TEMP ("nemesiis-" + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)

function Assert-English([string]$Value, [string]$Field) {
    Assert-Test (![string]::IsNullOrWhiteSpace($Value) -and $Value -notmatch '[\u3400-\u9fff]') "$Field translated into English"
}

function Test-BilingualReport($Report, [string]$Folder) {
    # Inspect generated descriptions only. Names, evidence and OS data may legitimately contain Chinese.
    # 仅校验内置文案，主机名、证据及操作系统原文可以包含中文。
    $en=$Report.SummaryEn
    Assert-Test ($en -and @($en.PSObject.Properties).Count -eq @($Report.Summary.PSObject.Properties).Count) 'parallel summary fields'
    foreach ($field in $en.PSObject.Properties) {
        if ($field.Name -notin 'Host','OperatingSystem' -and $field.Value -is [string]) {
            Assert-Test ($field.Value -notmatch '[\u3400-\u9fff]') 'summary descriptions contain no untranslated Chinese'
        }
    }
    foreach ($name in 'Risk','Advice','PatchDescription','RestartDescription','IISComponents','W3CLogging') {
        Assert-English $en.$name $name
    }
    Assert-Test ($en.Risk -eq $Report.Decision.RiskEn -and $en.Advice -eq $Report.Decision.AdviceEn -and
        $en.PatchDescription -eq $Report.Decision.PatchStateEn) 'English summary agrees with decision'
    Assert-Test ($Report.LabelsZh -and $Report.LabelsEn.PatchState -and $Report.LabelsEn.Kind -and $Report.LabelsEn.Area) 'parallel label groups'
    foreach ($group in $Report.LabelsZh.PSObject.Properties) {
        $labels=$Report.LabelsEn.($group.Name)
        foreach ($label in $group.Value.PSObject.Properties) { Assert-English $labels.($label.Name) 'label' }
    }
    Assert-Test ($Report.GapGuide.Count -eq @($Report.Gaps.PSObject.Properties).Count) 'all gaps have verification guidance'
    foreach ($gap in $Report.GapGuide) {
        Assert-Test ($gap.Reason -and $gap.NextStepZh) 'original gap descriptions retained'
        Assert-English $gap.AreaEn 'gap area'
        Assert-English $gap.ReasonEn 'gap reason'
        Assert-English $gap.NextStepEn 'gap guidance'
    }
    foreach ($item in $Report.Findings) {
        Assert-English $item.KindEn 'finding kind'
        Assert-English $item.RuleEn 'finding rule'
    }
    foreach ($channel in $Report.Channels) { Assert-English $channel.StateEn 'audit channel state' }
    foreach ($site in $Report.Sites) { Assert-English $site.LogFormatEn 'site logging' }

    try { $csv=Import-Csv -LiteralPath (Join-Path $Folder 'summary.csv') -Encoding UTF8 }
    catch { throw 'Unable to parse report CSV' }
    Assert-Test ($csv.EN_Risk -eq $en.Risk -and $csv.EN_Advice -eq $en.Advice) 'English CSV agrees with JSON'
    $html=[IO.File]::ReadAllText((Join-Path $Folder 'report.html'))
    $start=$html.IndexOf('id="result"')
    Assert-Test ($start -ge 0) 'HTML results overview exists'
    $end=$html.IndexOf('</section>', $start)
    Assert-Test ($end -gt $start -and $end -lt $html.IndexOf('<h2')) 'overview precedes the first detailed heading'
    $overview=$html.Substring($start, $end-$start)
    foreach ($title in '综合等级','Overall risk','整机重启','Server reboot','处置建议','Next steps','需复核线索','Findings') {
        Assert-Test ($overview.Contains($title)) "overview heading $title"
    }
    foreach ($value in $en.Risk,$en.RestartDescription,$en.Advice) {
        Assert-Test ($overview.Contains([Net.WebUtility]::HtmlEncode($value))) 'overview displays actual English results'
    }
    Write-Host 'PASS  Bilingual JSON, CSV and HTML overview / 双语报告与首页结果'
}

function Invoke-HostCheck([string]$Scenario) {
    # Keep reports and console diagnostics private. Emit only fixed assertions and aggregate measurements.
    # 主机明细和标准输出仅留在虚拟机临时目录，日志只记录断言与统计结果。
    $dest=Join-Path $scratch $Scenario
    $argsText='-NoProfile -NonInteractive -File "{0}" -OutputDirectory "{1}" -Days 1 -MaxEvents 2000 -MaxFiles 20000 -MaxFindings 2000 -MaxLogMB 8 -TimeLimitSeconds 150' -f $scanner,$dest
    $run=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argsText -Wait -PassThru -NoNewWindow -RedirectStandardOutput "$dest.out" -RedirectStandardError "$dest.err"
    Assert-Test ($run.ExitCode -in 0,1,2,4,5,6) "scanner exited with $($run.ExitCode) in $Scenario"
    $dirs=@(Get-ChildItem -LiteralPath $dest -Directory -Filter 'NemesIIS-*')
    Assert-Test ($dirs.Count -eq 1) 'exactly one result directory'
    $folder=$dirs[0].FullName
    foreach ($name in 'result.json','report.html','summary.csv') {
        Assert-Test ((Get-Item -LiteralPath (Join-Path $folder $name)).Length -gt 0) "$name generated"
    }
    try { $report=[IO.File]::ReadAllText((Join-Path $folder 'result.json')) | ConvertFrom-Json }
    catch { throw 'Unable to parse report JSON' }
    Assert-Test ($report.Build -eq 20348 -and $report.Elevated -eq $true) 'native OS collection succeeded'
    Assert-Test ($report.Decision.ExitCode -eq $run.ExitCode) 'report and process exit code agree'
    Test-BilingualReport $report $folder
    Write-Host "$Scenario  components=$($report.IISInstalled)  webService=$($report.WebServiceInstalled)  exit=$($run.ExitCode)  workerCount=$($report.Workers.Count)  processAlerts=$($report.Counts.Process)"
    return $report
}

# Preinstalled management components may survive removal. Use independent role and service checks.
# 管理组件可能单独保留，通过服务器角色和服务管理器分别核实 Web 服务。
if ((Get-WindowsFeature -Name Web-Server).Installed -or (Get-Service -Name 'W3SV[C]')) {
    $removed=Uninstall-WindowsFeature -Name Web-Server
    Write-Host "Role removal success=$($removed.Success), restart=$($removed.RestartNeeded)"
    Assert-Test $removed.Success 'preinstalled Web-Server removal'
}
Assert-Test (!(Get-WindowsFeature -Name Web-Server).Installed) 'Web-Server role absent'
Assert-Test (!(Get-CimInstance -ClassName Win32_Service -Filter "Name='W3SVC'")) 'W3SVC absent, no reboot pending for service removal'
$without=Invoke-HostCheck 'absent'
# Compare the independent server feature inventory with the detected runtime branches.
# 通过服务器功能清单交叉核对运行时分支，不额外安装 .NET 或下载组件。
$has35=(Get-WindowsFeature -Name NET-Framework-Core).Installed
Assert-Test ($without.Net35 -eq $has35) '.NET 3.5 detection matches Server Manager'
Assert-Test ($without.Net4 -in '4.8','4.8.1' -and $without.Disk.CLR -contains '4') 'Server 2022 CLR 4 inventory'
if ($has35) {
    Assert-Test ($without.Disk.CLR -contains '2') 'CLR 2 and CLR 4 inventoried together'
}
Write-Host "PASS  .NET Framework 3.5 installed=$has35  4.x release=$($without.Net4) / 运行时分支核对"
Assert-Test ($without.WebServiceInstalled -eq $false) 'absent W3SVC must be recognized'
Assert-Test ($without.Decision.ExitCode -notin 1,4) 'no high or elevated IIS risk from the component version alone'
if ($without.Decision.PatchState -eq 'VULNERABLE_UNPATCHED') {
    Assert-Test ($without.Decision.ExitCode -eq 6) 'old component without IIS must be a warning'
}
Write-Host 'PASS  Web-Server and W3SVC absent / 未安装 IIS Web 服务'

$installed=Install-WindowsFeature -Name Web-Server,Web-Scripting-Tools,Web-Http-Logging,Web-Static-Content,Web-Asp-Net45
Write-Host "Role installation success=$($installed.Success), restart=$($installed.RestartNeeded)"
Assert-Test ($installed.Success -and (Get-WindowsFeature -Name Web-Server).Installed) 'Web-Server installation'
Start-Service -Name W3SVC
Assert-Test ((Get-Service -Name W3SVC).Status -eq 'Running') 'W3SVC running'

$www=Join-Path $env:SystemDrive ("NemesIIS-Test-"+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($www)
$fixtures=[ordered]@{
    'normal.aspx'='<%@ Page Language="VB" %><html><body>Local ASP.NET test page</body></html>'
    'normal.js'='const title = "normal update";'
    'maintenance.ps1'='# Inventory only'
    'component.dll'=$null
}
foreach ($filename in $fixtures.Keys) {
    $target=Join-Path $www $filename
    if ($filename -eq 'component.dll') {
        [IO.File]::Copy([System.Xml.XmlDocument].Assembly.Location,$target)
    } else { [IO.File]::WriteAllText($target,$fixtures[$filename]) }
}

# A dedicated always-running pool provides a genuine idle w3wp.exe without making HTTP requests.
# 使用独立的常驻应用池观察真实空闲进程，不访问站点或执行样本文件。
Add-Type -Path "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
$label='NemesIISLocalTest'
$manager=[Microsoft.Web.Administration.ServerManager]::new()
try {
    $pool=$manager.ApplicationPools.Add($label)
    $pool.ManagedRuntimeVersion='v4.0'
    $pool.StartMode=[Microsoft.Web.Administration.StartMode]::AlwaysRunning
    $site=$manager.Sites.Add($label,'http','127.0.0.1:48901:',$www)
    $site.Applications['/'].ApplicationPoolName=$label
    foreach ($entry in $manager.Sites) { $entry.LogFile.Enabled=$false }
    $manager.CommitChanges()
} finally { $manager.Dispose() }
$manager=[Microsoft.Web.Administration.ServerManager]::new()
try {
    Assert-Test (!$manager.Sites[$label].LogFile.Enabled) 'IIS logging disabled independently of the scanner'
    if ($manager.ApplicationPools[$label].State -eq 'Stopped') { [void]$manager.ApplicationPools[$label].Start() }
    if ($manager.Sites[$label].State -eq 'Stopped') { [void]$manager.Sites[$label].Start() }
} finally { $manager.Dispose() }
$worker=$null
for ($attempt=0;$attempt -lt 30 -and !$worker;$attempt++) {
    Start-Sleep -Seconds 1
    $worker=Get-CimInstance -ClassName Win32_Process -Filter "Name='w3wp.exe'" |
        Where-Object { $_.CommandLine -like "*$label*" } | Select-Object -First 1
}
Assert-Test ($null -ne $worker) 'idle IIS worker process started'
$active=Invoke-HostCheck 'logging-disabled'
Assert-Test ($active.IISInstalled -eq $true -and $active.WebServiceInstalled -eq $true -and $active.W3SVC -eq 'Running') 'IIS and W3SVC recognized without W3C'
$found=@($active.Sites | Where-Object Name -eq $label)
Assert-Test ($found.Count -eq 1 -and $found[0].LogFormat -match '已关闭|disabled') 'test site and disabled logging recognized'
Assert-Test (@($active.GapGuide | Where-Object Area -eq 'IISLog').Count -gt 0) 'missing logs identified as a coverage gap'
Write-Host 'PASS  Web-Server installed, W3SVC running, W3C disabled / 已安装 IIS 且已关闭 W3C 日志'
Assert-Test ($active.Workers.WorkerPID -contains $worker.ProcessId) 'actual worker seen in the report'
Assert-Test ($active.Counts.Process -eq 0 -and $active.Counts.Incident -eq 0) 'no process or incident alerts in the clean worker test'
Write-Host 'PASS  idle IIS worker observed, zero process alerts / 真实空闲 IIS 进程未误报'
Assert-Test ($active.WebRoots -contains $www) 'isolated web root discovered through IIS'
foreach ($filename in $fixtures.Keys) {
    $file=Join-Path $www $filename
    $records=@($active.Findings | Where-Object Evidence -eq $file)
    Assert-Test ($records.Count -eq 1 -and $records[0].Kind -eq 'Inventory') "ordinary file $filename detected as inventory only"
}
Write-Host "PASS  benign site files=$($fixtures.Count), zero fixture alerts / 正常文件仅计入清单"

# Enable process creation auditing only on this disposable runner. Request one ordinary page on
# the loopback binding and require a real Security 4688 record for the ASP.NET compiler.
# 仅在一次性测试机开启进程创建成功审计。访问本地普通页面，核对真实编译器进程的 4688 事件。
$null=& auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable
Assert-Test ($LASTEXITCODE -eq 0) 'process creation auditing on the disposable runner'
$started=Get-Date
$client=[Net.WebClient]::new()
try {
    $client.Proxy=$null
    $page=$client.DownloadString('http://127.0.0.1:48901/normal.aspx')
    Assert-Test ($page.Contains('Local ASP.NET test page') -and !$page.Contains('<%@')) 'ordinary ASP.NET page was compiled'
} finally { $client.Dispose() }
$compiler=$null
for ($attempt=0;$attempt -lt 10 -and !$compiler;$attempt++) {
    Start-Sleep -Milliseconds 500
    foreach ($event in (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$started} -MaxEvents 500 -ErrorAction SilentlyContinue)) {
        $fields=@{}
        foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) { $fields[$field.Name]=$field.InnerText }
        if ($fields.NewProcessName -match '\\vbc\.exe$' -and $fields.ParentProcessName -match '\\w3wp\.exe$' -and
            [Convert]::ToInt64($fields.ProcessId,16) -eq $worker.ProcessId) {
            $compiler=$event.RecordId
            break
        }
    }
}
Assert-Test ($null -ne $compiler) 'real ASP.NET compiler started by the test worker'
$compiled=Invoke-HostCheck 'page-compiled'
Assert-Test ($compiled.Counts.Process -eq 0 -and $compiled.Counts.Incident -eq 0) 'ordinary compilation did not trigger alerts'
$observations=@($compiled.Findings | Where-Object { $_.Kind -eq 'Inventory' -and $_.RuleEn -match 'vbc\.exe' })
Assert-Test ($observations.Count -gt 0) 'compiler captured in inventory'
Write-Host 'PASS  Real ASP.NET compilation, w3wp.exe to vbc.exe observed in Security 4688, inventory only / 真实页面编译仅计入清单'
