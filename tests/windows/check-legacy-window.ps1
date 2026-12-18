#requires -Version 5.1
# CI only. Exercise the two Windows Forms runtimes without invoking export or opening a browser.
# 仅在一次性托管测试机上验证两个 CLR 的图形窗口，不导出报告，不打开浏览器。
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:NEMESIIS_RUNNER -ne 'github-hosted' -or
    ($env:RUNNER_ENVIRONMENT -and $env:RUNNER_ENVIRONMENT -ne 'github-hosted') -or
    $env:RUNNER_OS -ne 'Windows' -or !$env:RUNNER_TEMP -or
    $PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) {
    throw 'Requires a disposable GitHub-hosted Windows runner with 64-bit Windows PowerShell 5.1.'
}

# Reject network paths before accessing the package. Only the new copies are run.
function Get-LocalFolder([string]$Path) {
    $full=[IO.Path]::GetFullPath([IO.Path]::Combine($PWD.ProviderPath,$Path))
    if ($full -notmatch '^[A-Za-z]:\\' -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne 'Fixed') {
        throw 'Expected a local package and temporary directory.'
    }
    for ($folder=[IO.DirectoryInfo]::new($full); $folder; $folder=$folder.Parent) {
        if (!$folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Missing directory or reparse point in the test path.'
        }
    }
    return $full
}
$source=Get-LocalFolder $Directory
$temp=Get-LocalFolder $env:RUNNER_TEMP
$binary='IIS-check.exe'
$config="$binary.config"
foreach ($name in $binary,$config) {
    $item=Get-Item -LiteralPath (Join-Path $source $name)
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Invalid package member $name"
    }
}
$xml=[Xml.XmlDocument]::new()
$xml.XmlResolver=$null
$xml.LoadXml([IO.File]::ReadAllText((Join-Path $source $config)))
$versions=@($xml.configuration.startup.supportedRuntime | ForEach-Object { $_.version })
if (($versions -join ',') -cne 'v4.0,v2.0.50727') {
    throw 'Unexpected CLR order in the packaged IIS-check.exe.config.'
}

# Post Enter only to the visible window of the child process we just created.
# Never use global keyboard input on a shared desktop.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NemesLegacyInput {
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint owner);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    private static extern bool PostMessage(IntPtr hwnd, uint msg, IntPtr key, IntPtr flags);

    public static bool Enter(IntPtr hwnd, uint processId) {
        uint owner;
        if (GetWindowThreadProcessId(hwnd, out owner) == 0 ||
            owner != processId || !IsWindowVisible(hwnd)) return false;
        IntPtr enter = new IntPtr(0x0D);
        return PostMessage(hwnd, 0x0100, enter, new IntPtr(0x001C0001)) &&
               PostMessage(hwnd, 0x0101, enter, new IntPtr(0xC01C0001L));
    }
}
'@

function Assert-NoExport([string]$Package,[string]$Working,[int]$Expected) {
    if ([IO.Directory]::GetFileSystemEntries($Package).Length -ne $Expected -or
        [IO.Directory]::GetFileSystemEntries($Working).Length -ne 0) {
        throw 'Unexpected output without a report request.'
    }
}

function Get-LoadedRuntime([Diagnostics.Process]$App) {
    return ($App.Modules | Where-Object { $_.ModuleName -in 'clr.dll','mscorwks.dll' } |
        ForEach-Object { $_.ModuleName }) -join ','
}

function Test-LegacyWindow([string]$Runtime,[string]$Module) {
    $root=Join-Path $temp ('nemes-legacy-'+[guid]::NewGuid().ToString('N'))
    $package=Join-Path $root '兼容版 GUI'
    $working=Join-Path $root 'working'
    $app=$null
    $phase='preparation'
    $loaded='unknown'
    $clock=[Diagnostics.Stopwatch]::StartNew()
    try {
        [void][IO.Directory]::CreateDirectory($package)
        [void][IO.Directory]::CreateDirectory($working)
        $exe=Join-Path $package $binary
        [IO.File]::Copy((Join-Path $source $binary),$exe)
        # CLR 4 uses the unmodified release config. The CLR 2 build can run without it.
        if ($Runtime -eq 'CLR4') {
            [IO.File]::Copy((Join-Path $source $config),(Join-Path $package $config))
        }
        $expected=[IO.Directory]::GetFileSystemEntries($package).Length
        $phase='startup'
        $start=[Diagnostics.ProcessStartInfo]::new($exe)
        $start.WorkingDirectory=$working
        $start.UseShellExecute=$false
        $app=[Diagnostics.Process]::Start($start)
        $prefix='NemesIIS Local | Legacy | '
        $window=[IntPtr]::Zero
        $deadline=40
        while ($clock.Elapsed.TotalSeconds -lt $deadline) {
            Start-Sleep -Milliseconds 150
            $app.Refresh()
            if ($app.HasExited) { throw "Premature exit $($app.ExitCode)" }
            $handle=$app.MainWindowHandle
            if ($handle -eq [IntPtr]::Zero) { continue }
            if ($window -ne [IntPtr]::Zero -and $handle -ne $window) { throw 'Main window changed.' }
            $title=$app.MainWindowTitle
            if (!$title.StartsWith($prefix)) { continue }
            $state=$title.Substring($prefix.Length)
            if ($window -eq [IntPtr]::Zero) {
                if ($state -cne 'Ready') { throw 'GUI did not wait for user input.' }
                $window=$handle
                $phase='ready'
                $loaded=Get-LoadedRuntime $app
                if ($loaded -ne $Module) { throw "Expected runtime module $Module" }
                Write-Host "PASS  $Runtime  $loaded  Ready / 等待开始检查"
                $idleUntil=$clock.Elapsed.TotalSeconds+2
            }
            Assert-NoExport $package $working $expected
            if ($phase -eq 'ready') {
                if ($state -cne 'Ready') { throw 'Unexpected scan or export while idle.' }
                if ($clock.Elapsed.TotalSeconds -lt $idleUntil) { continue }
                if (![NemesLegacyInput]::Enter($window,$app.Id)) { throw 'Unable to post Enter.' }
                $phase='Enter'
                $deadline=$clock.Elapsed.TotalSeconds+30
                continue
            }
            if ($state -ceq 'Ready' -and $phase -eq 'Enter') { continue }
            if ($state -ceq 'Scanning') {
                if ($phase -eq 'Enter') {
                    $phase='scanning'
                    $deadline=$clock.Elapsed.TotalSeconds+180
                }
                continue
            }
            # A fast scan can reach Results between polls without observing Scanning.
            if ($state -cne 'Results') { throw "Unexpected window state $state" }
            $phase='closing'
            if (!$app.CloseMainWindow() -or !$app.WaitForExit(15000) -or $app.ExitCode -ne 0) {
                throw 'Normal window close failed.'
            }
            Assert-NoExport $package $working $expected
            Write-Host "PASS  $Runtime  Enter -> Results, no export, normal close / 已检查，未导出，正常关闭"
            return
        }
        $loaded=Get-LoadedRuntime $app
        throw 'Timed out waiting for the GUI transition.'
    } catch {
        $elapsed=[int]$clock.Elapsed.TotalSeconds
        throw "Legacy GUI $Runtime phase=$phase modules=$loaded elapsed=${elapsed}s. $($_.Exception.Message)"
    } finally {
        if ($app) {
            if (!$app.HasExited) {
                [void]$app.CloseMainWindow()
                if (!$app.WaitForExit(3000)) {
                    $app.Kill()
                    [void]$app.WaitForExit(5000)
                }
            }
            $app.Dispose()
        }
        if ([IO.Directory]::Exists($root)) { Remove-Item -LiteralPath $root -Recurse -Force }
    }
}

Test-LegacyWindow 'CLR4' 'clr.dll'
Test-LegacyWindow 'CLR2' 'mscorwks.dll'
