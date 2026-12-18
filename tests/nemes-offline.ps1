#requires -Version 5.1
# Real files and digests. Replace Windows inventory and signature boundaries only.
$ErrorActionPreference='Stop'
$checker=Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1'
. $checker

function Assert-Offline([bool]$Ok,[string]$Title) {
    if (!$Ok) { throw "Offline import / 离线导入 · $Title" }
}

# A non-loadable synthetic header exercises PE parsing in memory.
& {
    $bytes=[byte[]]::new(512)
    $stream=[IO.MemoryStream]::new($bytes)
    try {
        $bytes[0]=77; $bytes[1]=90; $bytes[60]=64
        Assert-Offline (!(Test-NemesExecutableHeader $stream)) 'MZ alone is insufficient'
        $bytes[64]=80; $bytes[65]=69; $bytes[70]=1; $bytes[84]=224; $bytes[86]=2; $bytes[88]=11
        foreach ($type in 1,2) {
            $bytes[89]=$type
            Assert-Offline (Test-NemesExecutableHeader $stream) 'PE32 and PE32+ setup headers'
        }
        $bytes[87]=32
        Assert-Offline (!(Test-NemesExecutableHeader $stream)) 'DLL rejected'
        $bytes[87]=0; $bytes[70]=20
        Assert-Offline (!(Test-NemesExecutableHeader $stream)) 'section table exceeds file'
        $bytes[70]=1; $bytes[63]=255
        Assert-Offline (!(Test-NemesExecutableHeader $stream)) 'out of bounds PE pointer'
    } finally { $stream.Dispose() }
}

$sets=(Get-Command -Name $checker).ParameterSets
$params=($sets | Where-Object Name -eq 'Local').Parameters.Name
Assert-Offline ($params -contains 'LocalPackagePath' -and !$($params -like '*Wsus*') -and $params -notcontains 'OssCsv') 'isolated arguments'
foreach ($pkg in $NemesCatalog) {
    $data=@{Build=$pkg.Build;ProductType=$(if ($pkg.Product -eq 'Server') {3} else {1})}
    foreach ($pin in @($pkg,$pkg.WsusPayload)) {
        if (!$pin) { continue }
        $identified=Find-NemesLocalPin $data $pin.Size ([IO.Path]::GetExtension($pin.Name))
        Assert-Offline ($identified.MatchesHost -and $identified.Pin.SHA256 -ceq $pin.SHA256 -and $identified.Key -ceq $pkg.KB) 'unambiguous pins'
    }
}

$folder=Join-Path ([IO.Path]::GetTempPath()) ('nemes-local-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($folder)
try {
    function Resolve-LocalPath($Path,[switch]$AllowMissing) { $Path }
    function Test-NemesX64 { $true }
    function Get-PackageStates($KBs) { @{KB5137287='ABSENT';KB5143584='ABSENT';KB5062572='ABSENT'} }
    function Test-NemesMicrosoftSignature($Path,$Detail) { $signer.Accept }
    function Receive-NemesPackage { $signer.Online=$true; throw 'network' }
    function New-TestPackage($Name,$KB,$Content) {
        $bytes=[Text.Encoding]::ASCII.GetBytes($Content)
        $sha=[Security.Cryptography.SHA256]::Create()
        $sha1=[Security.Cryptography.SHA1]::Create()
        try {
            [pscustomobject]@{
                Name=$Name;KB=$KB;Size=$bytes.Length;Product='Server';Build=20348;Prerequisites=@()
                SHA256=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')
                Digest=[Convert]::ToBase64String($sha1.ComputeHash($bytes))
            }
        } finally { $sha.Dispose(); $sha1.Dispose() }
    }

    $signer=@{Accept=$true;Online=$false}
    $inputPath=Join-Path $folder 'Input'
    $null=[IO.Directory]::CreateDirectory($inputPath)
    $file=Join-Path $inputPath 'arbitrary_KB1234567.CAB'
    $other=Join-Path $inputPath 'update.msu'
    $dep=Join-Path $inputPath 'zzz.msu'
    $cab=New-TestPackage 'full.cab' 'KB5137287' 'MSCFtest-cab'
    $cab.PSObject.Properties.Remove('KB')
    $msu=New-TestPackage 'full.msu' 'KB5137287' 'MSCFtest-msu'
    Add-Member -InputObject $msu -NotePropertyName WsusPayload -NotePropertyValue $cab
    $os=New-TestPackage 'rollup.msu' 'KB5143584' 'MSCFtest-msu-2'
    $os.Prerequisites=@('KB5062572')
    $prereq=New-TestPackage 'prereq.msu' 'KB5062572' 'MSCFtest-msu-333'
    $NemesCatalog=@($msu,$os,$prereq)
    $data=@{Build=20348;ProductType=3;Elevated=$true;Decision=@{Plan=@{MissingKBs='KB5137287'}}}
    [IO.File]::WriteAllText($file,'MSCFtest-bad')
    $v=Get-NemesLocalPackages $data $file $folder
    Assert-Offline ($v.LocalChecks[0].State -eq 'HASH_ERROR' -and !$v.Directory) 'altered bytes rejected'
    [IO.File]::WriteAllText($file,'MSCFtest-cab')
    $signer.Accept=$false
    $v=Get-NemesLocalPackages $data $file $folder
    Assert-Offline ($v.LocalChecks[0].State -eq 'SIGNATURE_ERROR' -and !$v.Directory) 'failed trust'
    $signer.Accept=$true
    $data.Elevated=$false
    $v=Get-NemesLocalPackages $data $file $folder
    Assert-Offline ($v.LocalChecks[0].Scope -eq 'REVIEW' -and !$v.Items -and !$v.Directory) 'verification alone without privileged plan'
    $data.Elevated=$true
    $data.Decision.Plan=@{CoveredKBs='KB5137287';MissingKBs=''}
    $v=Get-NemesLocalPackages $data $file $folder
    Assert-Offline ($v.LocalChecks[0].Scope -eq 'COVERED' -and !$v.Directory) 'no staging for covered host'
    $data.Build=17763
    $v=Get-NemesLocalPackages $data $file $folder
    Assert-Offline ($v.LocalChecks[0].Scope -eq 'OTHER_SYSTEM' -and !$v.Directory) 'no staging for wrong build'
    $data.Build=20348
    $data.Decision.Plan=@{MissingKBs='KB5137287'}
    [IO.File]::WriteAllText($other,'MSCFtest-msu')
    $v=Get-NemesLocalPackages $data $inputPath $folder
    Assert-Offline ($v.State -eq 'READY' -and $v.Items.Count -eq 1 -and $v.Items[0].File -ceq ($cab.SHA256+'.cab') -and
        $v.LocalChecks.Count -eq 2 -and ([IO.File]::ReadAllText((Join-Path $v.Directory $v.Items[0].File)) -eq 'MSCFtest-cab')) 'CAB preferred, independent of filename'
    $sample=@{Downloads=$v;Summary=@{};SummaryEn=@{}}
    Add-DownloadSummary $sample $sample.Summary
    Add-DownloadSummary $sample $sample.SummaryEn -English
    $lines=(Get-DownloadLines $sample) -join "`n"
    Assert-Offline ($lines -match '离线校验完成' -and $lines -match 'Verified and imported' -and $lines -notmatch 'WSUS|OSS') 'localized result'
    $v=Get-NemesLocalPackages $data $file $folder
    Assert-Offline ($v.Items[0].State -eq 'CACHED') 'reverify pinned cache'
    [IO.File]::WriteAllText($file,'MSCFtest-bad')
    $v=Get-NemesLocalPackages $data $file $folder
    Assert-Offline ($v.LocalChecks[0].State -eq 'HASH_ERROR' -and !$v.Directory) 'valid cache cannot mask damaged input'
    [IO.File]::Delete($file)
    [IO.File]::WriteAllText($other,'MSCFtest-msu-2')
    $data.Decision.Plan.MissingKBs='KB5143584'
    $v=Get-NemesLocalPackages $data $other $folder
    Assert-Offline ($v.State -eq 'INCOMPLETE' -and $v.Items[0].State -eq 'MISSING' -and $v.Items[1].State -eq 'BLOCKED' -and !$v.Directory) 'missing prerequisite blocks command'
    [IO.File]::WriteAllText($dep,'MSCFtest-msu-333')
    $v=Get-NemesLocalPackages $data $inputPath $folder
    Assert-Offline ($v.State -eq 'READY' -and $v.Items[0].KB -eq 'KB5062572' -and $v.Items[1].File -eq ($os.SHA256+'.msu')) 'prerequisite before dependent MSU'
    # An arbitrary EXE in the folder is ignored. An explicit selection reports it.
    $exe=Join-Path $inputPath 'other.exe'
    [IO.File]::WriteAllText($exe,'MSCFtest-msu')
    Assert-Offline (@(Get-NemesLocalFiles $inputPath) -notcontains $exe) 'skip unrelated applications in directories'
    $v=Get-NemesLocalPackages $data $exe $folder
    Assert-Offline ($v.LocalChecks[0].State -eq 'UNSUPPORTED' -and !$v.Directory) 'renamed MSU rejected as EXE'
    Assert-Offline (!$signer.Online) 'never entered network'
} finally {
    [IO.Directory]::Delete($folder,$true)
}
Write-Host 'Offline package checks passed / 离线补丁测试通过'
