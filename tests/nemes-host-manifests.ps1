#requires -Version 5.1
# Optional: recheck raw Microsoft file lists saved locally as <number>.csv.
# 可选参数用于复核本地保存的微软原始文件清单，文件名为 KB 数字编号加 .csv。
param([string]$ManifestDirectory)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
$rows=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'nemes-host-manifests.json') -Encoding UTF8 -Raw | ConvertFrom-Json
if ($rows.Count -ne 13) { throw 'Incomplete manifest fixture' }
foreach ($row in $rows) {
    $base=Get-Baseline $row.Build $row.ProductType $row.Line ([bool]$row.Mscorwks)
    $key=if ($row.KB -eq 'KB5143581') { 'KB5134786' } else { $row.KB }
    if ($key -notin $base.KBs) { throw "Missing baseline for $($row.KB)" }
    foreach ($version in $row.SystemWeb) {
        $minimum=if ($version.StartsWith('2.')) { $base.CLR2 } else { $base.CLR4 }
        if ($minimum -ne $version -or (Get-VersionResult $version $base).State -ne 'FIXED') {
            throw "System.Web.dll baseline mismatch for $($row.KB) $version"
        }
    }
    if (!$ManifestDirectory) { continue }
    $path=Join-Path $ManifestDirectory ($row.KB.Substring(2)+'.csv')
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $row.ManifestSHA256) {
        throw "Manifest changed. Review $($row.Source)"
    }
    # Two DLLs can share the same version. Compare names as well as versions.
    $observed=@{}
    foreach ($line in [IO.File]::ReadLines((Resolve-Path -LiteralPath $path).ProviderPath)) {
        if ($line -match '^"(System\.Web|mscorwks)\.dll","([0-9.]+)"') { $observed[$Matches[0]]=$true }
    }
    $actual=@($observed.Keys)
    $expected=@($row.SystemWeb | ForEach-Object { '"System.Web.dll","'+$_+'"' })
    if ($row.Mscorwks) { $expected+='"mscorwks.dll","'+$row.Mscorwks+'"' }
    if (Compare-Object $expected $actual) { throw "File version fixture differs from $($row.Source)" }
}
Write-Host 'PASS  13 Microsoft file list fixtures / 13 份微软补丁文件清单回归通过'
