#requires -Version 5.1
# Isolated, inert fixtures. No system inventory, server or network access.
# 仅使用本地无执行能力的样例，不读取主机清单或连接服务器。
& {
    $ErrorActionPreference='Stop'
    . (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
    $cases=0
    function Assert-FileCase($Condition,[string]$Label) {
        if (!$Condition) { throw "File check failed / 文件检查失败 $Label" }
    }
    foreach ($uri in '/help#note%22%0Atext','/manual/%22quoted','/readme/%0A','/search?q=%2522note%250Atext',
        '/page.aspx?q=/winsxs/../notes','/(S(example))/page.aspx','/normal','/search?q=shared+sub+new') {
        Assert-FileCase (!(Get-RequestSignal $uri)) 'ordinary request / 普通请求'
        $cases++
    }
    Assert-FileCase ([bool](Get-RequestSignal '/note%2522%250Atext')) 'combined request indicators / 请求组合线索'
    Assert-FileCase (!(Get-RequestSignal ('x'*65537))) 'oversized path / 超长路径'
    foreach ($uri in '/assets/WebResource.axd?d=data&t=987','/assets/WebResource.axd?test=/(X(label',
        '/assets/WebResource.axd?folder=/../','/assets/WebResource.axd?test=/(X(label&folder=/../',
        '/(X(ordinary))/WebResource.axd?d=data&t=987','/lookup?text=/WebResource.axd/(X(label/../',
        '/assets/otherWebResource.axd?test=/(X(label/../','/normal.aspx?text=%22Sample%22%0Atext') {
        Assert-FileCase (!(Get-RequestSignal $uri -LogRecord)) 'ordinary resources and search terms / 常规资源和搜索词'
    }
    # Incomplete fixture labels only. No network calls.
    $example='/assets/WebResource.axd?test=/(x(label/%252E%252E/'
    Assert-FileCase ((Get-RequestSignal $example -LogRecord) -like 'CVE-2026-105519 *') 'IIS request review / IIS 请求复核'
    Assert-FileCase (!(Get-RequestSignal $example)) 'log rule excluded from file evidence / 请求规则不影响文件判定'
    Assert-FileCase ((Get-RequestSignal '/(X(label/..?fixture' -LogRecord) -like 'CVE-2026-105519 *') 'end of stem / 路径末尾'
    foreach ($sample in 'Manual: Request.Form and Process.Start( are two FAQ terms.',
        '<pre>Request.Form and Process.Start(</pre>', '<!-- Request.Form and Process.Start( -->',
        '<%-- Request.Form and Process.Start( --%>', '<% // Request.Form and Process.Start( %>',
        '<% /* Request.Form and Process.Start( */ %>', '<% "Request.Form and Process.Start(" %>',
        '<% Request.Form %> <%= Process.Start( %>', '<script>Request.Form and Process.Start(</script>',
        '<% Request.Form %> <pre>Process.Start(</pre>', "<%@ Page Language='VB' %>`n<% ' Request.Form and Process.Start( %>") {
        Assert-FileCase (!(Get-ScriptSignal $sample '.aspx')) 'markup, comments, literals or unrelated regions / 正文、注释、字符串或不同代码块'
        $cases++
    }
    Assert-FileCase (!(Get-ScriptSignal '@* Request.Form and Process.Start( *@' '.cshtml')) 'Razor comment / Razor 注释'
    Assert-FileCase (!(Get-ScriptSignal 'FAQ Request.Form and Process.Start(' '.cshtml')) 'Razor plain text / Razor 纯说明文字'
    Assert-FileCase (Get-ScriptSignal '@{ Fixture labels only - Request.Form and Process.Start( }' '.cshtml') 'Razor region / Razor 代码区'
    Assert-FileCase (Get-ScriptSignal '<% Fixture labels only - Request.Form and Process.Start( %>' '.aspx') 'inline block / 内联代码块'
    $line=$null
    $sample="<p>Example</p>`n<script runat='server'>`nRequest.Form and Process.Start(`n</script>"
    Assert-FileCase ((Get-ScriptSignal $sample '.aspx' ([ref]$line)) -and $line -eq 3) 'source line / 源码行号'
    $sample="<%@ WebHandler %>`nRequest.Form and Process.Start("
    Assert-FileCase ((Get-ScriptSignal $sample '.ashx' ([ref]$line)) -and $line -eq 2) 'handler line / 处理程序行号'
    $hash='3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647'
    Assert-FileCase (Test-MaliciousFileHash $hash.ToUpperInvariant()) 'known digest / 已知哈希'
    foreach ($invalid in $hash.Substring(1),($hash+'0'),'iis.exe','') {
        Assert-FileCase (!(Test-MaliciousFileHash $invalid)) 'only exact hashes / 完整哈希'
        $cases++
    }
    $xml='<preserve virtualPath="/home.aspx"><filedep name="/note%22%0Atext" /></preserve>'
    Assert-FileCase (!(Test-CompiledSignal ([Text.Encoding]::UTF8.GetBytes($xml)))) 'ignore dependencies / 忽略依赖路径'
    $blocked=$false
    try { [void](Test-CompiledSignal ([Text.Encoding]::UTF8.GetBytes('<!DOCTYPE preserve [<!ENTITY x "text">]><preserve/>'))) }
    catch { $blocked=$true }
    Assert-FileCase $blocked 'block DTD / 禁止 DTD'
    $link=[pscustomobject]@{FullName='C:\ProgramData\Application Data'; Attributes=[IO.FileAttributes]::Directory; LinkTarget='\\?\C:\ProgramData'}
    Assert-FileCase (Test-CompatibilityLink $link 'C:\ProgramData' ProgramData) 'known local junction / 系统目录联接'
    Assert-FileCase (!(Test-CompatibilityLink $link 'C:\ProgramData' Web)) 'web links always tracked / 站点联接须记录'
    $link.LinkTarget='\\server\share'
    Assert-FileCase (!(Test-CompatibilityLink $link 'C:\ProgramData' ProgramData)) 'never follow / 不跟随链接'

    $folder=[IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(),('nemes-files-'+[guid]::NewGuid().ToString('N')))).FullName
    try {
        function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) {
            if (![IO.Path]::GetFullPath($Path).StartsWith($folder,[StringComparison]::Ordinal)) { throw 'Outside test folder' }
            $Path
        }
        $r=New-Check
        $since=[datetime]::UtcNow.AddDays(-1)
        $until=[datetime]::UtcNow
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $budget=@{Bytes=8MB}
        $path=Join-Path $folder 'plain.compiled'
        [IO.File]::WriteAllText($path,'<preserve virtualPath="/health.aspx"/>')
        Get-FileEvidence (Get-Item $path) Temp $budget
        Assert-FileCase ($r.Counts.Inventory -eq 1 -and !$r.Counts.File) 'ordinary metadata / 常规编译元数据'
        [IO.File]::WriteAllText($path,'<preserve virtualPath="/note%22%0Atext?secret=redact-me"/>')
        Get-FileEvidence (Get-Item $path) Temp $budget
        Assert-FileCase ($r.Counts.File -eq 1 -and ($r.Findings | ConvertTo-Json -Depth 8) -notmatch 'redact-me') 'metadata redaction / 编译元数据脱敏'
        Assert-FileCase ($r.Findings[1].Details.Signal -eq 'Compiled' -and $r.Findings[1].Details.CVE -eq 'CVE-2026-142748') 'attribute metadata / 编译元数据分类'
        $path=Join-Path $folder 'iis.exe'
        [IO.File]::WriteAllText($path,'inert example')
        Get-FileEvidence (Get-Item $path) Temp $budget
        Assert-FileCase ($r.Counts.MaliciousFile -eq 0 -and $r.Findings[2].Details.SHA256 -eq (Get-FileHash $path).Hash) 'name alone is harmless / 文件名不触发告警'
        $logDirs=@{$folder='HTTPERR'}
        $r.IISInstalled=$false
        Get-LogEvidence
        Assert-FileCase (!$r.Gaps.Count) 'empty HTTPERR is allowed / 可读但无记录的 HTTPERR 不报缺口'
        & {
            function Test-MaliciousFileHash([string]$Digest) { return $Digest.Length -eq 64 }
            Get-FileEvidence (Get-Item $path) Temp $budget
            Assert-FileCase ($r.Counts.MaliciousFile -eq 1) 'inert simulated hash result / 模拟哈希命中'
        }
        Get-FileEvidence (Get-Item $path) Temp @{Bytes=1}
        Assert-FileCase ($r.Gaps.Count -gt 0) 'bounded read / 限制读取'
        Assert-FileCase ($r.FileCoverage.Hashed -eq 4 -and $r.FileCoverage.SkippedByBudget -eq 1) 'read budget counters / 内容预算计数'
        $r=New-Check
        foreach ($name in 'large.dll','large.aspx') {
            $path=Join-Path $folder $name
            $stream=[IO.File]::Create($path)
            try { $stream.SetLength(8MB+1) } finally { $stream.Dispose() }
            Get-FileEvidence (Get-Item $path) Web $budget
            if ($name -eq 'large.dll') {
                Assert-FileCase (!$r.Gaps.Count -and $r.FileCoverage.ExcludedBySize -eq 1) 'policy exclusion / 超出默认哈希范围'
            }
        }
        Assert-FileCase ($r.Gaps.Count -eq 1 -and $r.FileCoverage.OversizedContent -eq 1 -and !$r.FileCoverage.Hashed) 'oversized page / 页面超限'

        $root=Join-Path $folder 'logs'
        $site=Join-Path $root 'W3SVC1'
        $empty=Join-Path $root 'W3SVC2'
        $http=Join-Path $folder 'HTTPERR'
        foreach ($sub in $site,$empty,$http) { [void][IO.Directory]::CreateDirectory($sub) }
        $logDirs=@{$site='IISLog';$root='IISLog';$http='HTTPERR'}
        $log=Join-Path $site 'requests.log'
        $stamp=$until.AddMinutes(-1).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        $header='#Fields: date time cs-uri-stem cs-uri-query sc-status sc-substatus'
        [IO.File]::WriteAllLines($log,@($header,"$stamp /normal - 200 0","$stamp /note%22%0Atext private=redact-me 400 3"))
        $r=New-Check
        Get-LogEvidence
        Assert-FileCase (!$r.Gaps.Count -and $r.Logs.Count -eq 2 -and $r.Counts.Request -eq 1) 'overlapping root counted once / 重叠日志目录去重'
        Assert-FileCase ($r.Findings[0].Details.SiteId -eq 1) 'W3C site ID / 站点编号'
        Assert-FileCase ($r.Findings[0].Details.SubStatus -eq '3' -and ($r.Findings | ConvertTo-Json -Depth 8) -notmatch 'redact-me') 'redacted substatus / 保留子状态并脱敏'
        $logDirs[$empty]='IISLog'
        $r=New-Check
        Get-LogEvidence
        Assert-FileCase ($r.Gaps.Count -gt 0 -and $r.Logs.Count -eq 3 -and $r.Counts.Request -eq 1) 'independent site remains incomplete / 独立站点仍需核对'
        $logDirs.Remove($empty)
        [IO.File]::WriteAllLines($log,@($header,"$stamp /WebResource.axd d=ordinary 200 0",
            "$stamp /WebResource.axd test=/(X(redact-me/../ 200 0"))
        $r=New-Check
        Get-LogEvidence
        Assert-FileCase ($r.Counts.Request -eq 1 -and !$r.Counts.Incident -and $r.Findings[0].Rule -like 'CVE-2026-105519 *') 'HTTP 200 is not proof of compromise / HTTP 200 不能证明成功入侵'
        Assert-FileCase ((Get-CheckEnglish $r.Findings[0].Rule) -match '^Suspicious request.*CVE-2026-105519') 'English guidance / 英文指引'
        Assert-FileCase ($r.Findings[0].Details.Status -eq '200' -and ($r | ConvertTo-Json -Depth 8) -notmatch 'redact-me') 'redacted request evidence / 请求证据脱敏'
        # Inert log fields only. Anonymous activity and a 2xx status alone are not evidence.
        # 仅回放模拟日志。不能仅凭匿名访问或 2xx 状态码认定利用成功。
        foreach ($value in 'data&term=/web.config','admin/signin.aspx','admin/images/logo.png','web.config.bak') {
            $hit=Get-RequestSignal '/assets/WebResource.axd' -LogRecord -AsRecord -Query ("text=/(X(label/../"+$value)
            Assert-FileCase ($hit.Signal -eq 'RequestIIS' -and !$hit.Target) 'exclude unrelated paths / 排除无关目标'
        }
        [IO.File]::WriteAllLines($log,@(
            '#Fields: date time cs-method cs-username cs-uri-stem cs-uri-query sc-status sc-substatus',
            "$stamp GET - /admin/signin.aspx - 200 0",
            "$stamp GET - /admin/home.aspx - 200 0",
            "$stamp GET - /assets/WebResource.axd d=normal 200 0",
            "$stamp GET - /machine.config - 200 0",
            "$stamp GET - /note%22 - 200 0",
            "$stamp GET - /note%22 - 200 0",
            "$stamp GET - /manual/../site - 200 0",
            "$stamp GET - /admin/note%22%0Atext - 200 0",
            "$stamp GET redact-user /admin/note%22%0Atext - 200 0",
            "$stamp GET - /note%22%0Atext/web.config - 403 0",
            "$stamp HEAD - /note%22%0Atext/web.config - 200 0",
            "$stamp GET - /note%22%0Atext/web.config - 200 1",
            "$stamp GET - /WebResource.axd test=/(X(redact-param/../machine.config 206 0",
            "$stamp GET - /(X(label/../note%22%0Atext - 200 0",
            '#Fields: date time cs-method cs-uri-stem sc-status',
            "$stamp GET /admin/note%22%0Atext 200"
        ))
        $r=New-Check
        Get-LogEvidence
        Assert-FileCase ($r.Counts.Request -eq 8 -and $r.Counts.Inventory -eq 2 -and !$r.Counts.Incident) 'separate requests and weak markers / 区分请求和弱线索'
        Assert-FileCase ($r.Findings[0].Details.AuthAnomaly -and $r.Findings[0].Details.CVE -eq 'CVE-2026-142748') 'anonymous sensitive access / 敏感路径的匿名访问'
        foreach ($f in $r.Findings[1..4]) {
            Assert-FileCase (!$f.Details.AuthAnomaly -and !$f.Details.KeyExposure) 'method, identity and status matter / 核对方法、用户和响应状态'
        }
        $config=$r.Findings[5].Details
        Assert-FileCase ($config.CVE -eq 'CVE-2026-105519' -and $config.AuthAnomaly -and $config.KeyExposure) 'configuration hint only / 配置访问线索'
        Assert-FileCase ($r.Findings[6].Details.Signal -eq 'RequestBoth') 'count an overlapping request once / 重叠请求仅记一条'
        Assert-FileCase ($r.Findings[7].Details.AuthUnavailable -and !$r.Findings[7].Details.AuthAnomaly -and
            ($r.Gaps.Keys -like 'AuthScope | *')) 'missing user leaves auth unknown / 缺用户字段时授权待核实'
        Assert-FileCase ($r.Findings[8].Details.Occurrences -eq 2 -and $r.Findings[9].Details.Occurrences -eq 1) 'aggregate weak markers / 汇总单一特征'
        Assert-FileCase (($r | ConvertTo-Json -Depth 8) -notmatch 'redact-') 'no raw identity or query / 不导出用户名和查询参数'
        [IO.File]::WriteAllLines($log,@($header,"$stamp /normal - 200","$stamp /normal - 200 0 extra",
            "$stamp - - 200 0","$stamp /normal - abc 0","$stamp /normal - 200 err","2026-02-30 12:00:00 /normal - 200 0",
            '#Fields: date time cs-uri-stem sc-status',"$stamp /health 200",
            '#Fields: date time cs-uri sc-status',"$stamp /home 200"))
        $r=New-Check
        Get-LogEvidence
        $row=$r.Logs | Where-Object Type -eq 'IISLog'
        Assert-FileCase ($row.Lines -eq 2 -and $row.Malformed -eq 6 -and $r.Gaps.Count -gt 0) 'W3C record validation / W3C 记录校验'
        Assert-FileCase ($r.FileCoverage.MissingQueryField -eq 1 -and !$r.Counts.Request) 'query availability / 查询字段覆盖'
        Assert-FileCase (!(Get-RequestColumns '#Fields: date time cs-uri-stem DATE')) 'duplicate columns / 表头字段重复'
        [IO.File]::WriteAllLines((Join-Path $http 'quiet.log'),@("$stamp 192.0.2.2 1000 192.0.2.1 80 HTTP/1.1 - - - - Timer_ConnectionIdle -"))
        [IO.File]::WriteAllLines($log,@($header,"$stamp /normal - 200 0"))
        $r=New-Check
        Get-LogEvidence
        Assert-FileCase (!$r.Gaps.Count -and !$r.Counts.Request) 'ordinary HTTPERR without URI / HTTPERR 无请求超时'
    } finally {
        [IO.Directory]::Delete($folder,$true)
    }
    Write-Host 'File and request tests passed / 文件及请求检测测试通过'
}
