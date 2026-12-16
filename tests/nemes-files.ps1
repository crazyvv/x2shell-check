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
    foreach ($sample in '<pre>Request.Form and Process.Start(</pre>', '<!-- Request.Form and Process.Start( -->',
        '<%-- Request.Form and Process.Start( --%>', '<% // Request.Form and Process.Start( %>',
        '<% /* Request.Form and Process.Start( */ %>', '<% "Request.Form and Process.Start(" %>',
        '<% Request.Form %> <%= Process.Start( %>', '<script>Request.Form and Process.Start(</script>',
        '<% Request.Form %> <pre>Process.Start(</pre>', "<%@ Page Language='VB' %>`n<% ' Request.Form and Process.Start( %>") {
        Assert-FileCase (!(Get-ScriptSignal $sample '.aspx')) 'markup, comments, literals or unrelated regions / 正文、注释、字符串或不同代码块'
        $cases++
    }
    Assert-FileCase (!(Get-ScriptSignal '@* Request.Form and Process.Start( *@' '.cshtml')) 'Razor comment / Razor 注释'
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
    } finally {
        [IO.Directory]::Delete($folder,$true)
    }
    Write-Host 'File and request tests passed / 文件及请求检测测试通过'
}
