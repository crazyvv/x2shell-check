#requires -Version 5.1
# Build host only. The distributed GUI needs neither PowerShell nor this script.
param(
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [string]$TestDirectory
)
$ErrorActionPreference='Stop'
$framework=Join-Path $env:WINDIR 'Microsoft.NET\Framework'
$csc=Join-Path $framework 'v4.0.30319\csc.exe'
$refs=Join-Path $framework 'v2.0.50727'
$options=@('/nologo','/noconfig','/nostdlib+','/langversion:ISO-2','/platform:anycpu','/warnaserror+','/optimize+','/codepage:65001')
foreach ($assembly in 'mscorlib','System','System.Drawing','System.Windows.Forms','System.Xml','System.Management','System.ServiceProcess','System.Data') {
    $reference=Join-Path $refs "$assembly.dll"
    if (!(Test-Path -LiteralPath $reference -PathType Leaf)) { throw 'Install the .NET 3.5 feature on the build host to supply CLR 2 references.' }
    $options+="/reference:$reference"
}
$sources=@(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.cs' -File | Sort-Object Name | ForEach-Object FullName)
[void][IO.Directory]::CreateDirectory($OutputDirectory)
$exe=Join-Path $OutputDirectory 'IIS-check.exe'
& $csc @options '/target:winexe' "/win32manifest:$PSScriptRoot\app.manifest" "/out:$exe" @sources
if ($LASTEXITCODE) { throw 'Legacy GUI compilation failed' }
foreach ($name in 'IIS-check.exe.config','START-HERE.txt') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $OutputDirectory
}
$assembly=[Reflection.Assembly]::ReflectionOnlyLoad([IO.File]::ReadAllBytes($exe))
if ($assembly.ImageRuntimeVersion -ne 'v2.0.50727' -or $assembly.GetName().ProcessorArchitecture -ne 'MSIL') {
    throw 'Expected CLR 2.0 metadata and AnyCPU'
}
foreach ($ref in $assembly.GetReferencedAssemblies()) {
    if ($ref.Version.Major -ne 2 -or $ref.Name -notin @('mscorlib','System','System.Windows.Forms','System.Drawing','System.Xml','System.Management','System.ServiceProcess','System.Data')) {
        throw "Unexpected assembly reference $ref"
    }
}
Write-Host "Legacy GUI $($assembly.GetName().Version) $($assembly.ImageRuntimeVersion) AnyCPU"
if ($TestDirectory) {
    [void][IO.Directory]::CreateDirectory($TestDirectory)
    $testFile=Join-Path $PSScriptRoot '..\..\..\tests\windows\legacy-tests.cs'
    & $csc @options /target:exe /main:NemesLegacy.Tests "/out:$TestDirectory\legacy-tests.exe" @sources $testFile
    if ($LASTEXITCODE) { throw 'Legacy test compilation failed' }
}
