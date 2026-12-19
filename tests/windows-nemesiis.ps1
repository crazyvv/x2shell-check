#requires -Version 5.1
# Integration only. Role changes are confined to a fresh GitHub-hosted VM.
# 仅在一次性 GitHub 托管虚拟机上安装或移除测试角色，禁止在业务主机执行。
param(
    [string]$ExecutablePath = (Join-Path $PSScriptRoot '..\target\debug\x2shell-check.exe'),
    [switch]$Standalone
)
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

# Check the live policy before and after every scenario, including the WSUS dialog.
# 在每次测试前后核对系统更新策略，含填写和清空 WSUS 地址的操作。
function Get-UpdatePolicySnapshot {
    $path='SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    foreach ($subkey in $path,($path+'\AU')) {
        $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($subkey,$false)
        if (!$key) { 'absent'; continue }
        try {
            foreach ($value in 'WUServer','WUStatusServer','UseWUServer') {
                $key.GetValue($value,'absent',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
        } finally { $key.Dispose() }
    }
}
$updatePolicy=(Get-UpdatePolicySnapshot) -join '|'

if ($Standalone) {
    Assert-Test ($PSBoundParameters.ContainsKey('ExecutablePath') -and $env:MANIFEST -eq 'release/nemes-local/Cargo.toml') 'only launch the standalone GUI in the package job'
    Assert-Test ($env:NEMESIIS_PACKAGE_VERSION -match '^\d+\.\d+\.\d+$') 'version read from standalone manifest'
}

$os=Get-CimInstance -ClassName Win32_OperatingSystem
Assert-Test ($os.ProductType -eq 3 -and $os.BuildNumber -in '20348','26100') 'Windows Server 2022 or 2025 required'
$osRevision=Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR
Assert-Test ($null -ne $osRevision -and $osRevision -ge 0) 'live OS update build revision'
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
Assert-Test ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'Administrator required'
Write-Host "$($os.Caption) build $($os.BuildNumber), Windows PowerShell $($PSVersionTable.PSVersion)"
Import-Module ServerManager
$scanner=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\scripts\check-nemesiis.ps1')).Path
$scratch=Join-Path $env:RUNNER_TEMP ("nemesiis-" + [guid]::NewGuid().ToString('N'))
# Run a single copied EXE from a separate empty working directory, outside the checkout.
# 仅复制 EXE 到带中文和空格的目录，从仓库外的另一空目录启动。
$exeFolder=Join-Path $scratch '本机 自查'
$binaryName=if ($Standalone) { 'IIS-check' } else { 'x2shell-check' }
Assert-Test ([IO.Path]::GetFileName($ExecutablePath) -ceq "$binaryName.exe") 'expected executable name'
$exe=Join-Path $exeFolder "$binaryName.exe"
$working=Join-Path $scratch 'working'
$extraWeb=Join-Path $scratch '附加 站点'
$secondWeb=Join-Path $scratch 'second-site'
$extraLogs=Join-Path $scratch '附加 日志'
$directories=@($exeFolder,$working)
if (!$Standalone) { $directories+=@($extraWeb,$secondWeb,$extraLogs) }
foreach ($path in $directories) { [void][IO.Directory]::CreateDirectory($path) }
[IO.File]::Copy((Resolve-Path -LiteralPath $ExecutablePath).Path,$exe)
Assert-Test ([IO.Directory]::GetFileSystemEntries($exeFolder).Count -eq 1) 'only the executable deployed'

if ($Standalone) {
    # PE32+ optional header begins after the signature and 20-byte COFF header.
    # 直接读取 PE 文件头核实 x64 图形子系统，无需启动命令行工具。
    $pe=[IO.BinaryReader]::new([IO.File]::OpenRead($exe))
    try {
        Assert-Test ($pe.ReadUInt16() -eq 0x5a4d) 'DOS signature'
        $pe.BaseStream.Position=0x3c
        $offset=$pe.ReadUInt32()
        $pe.BaseStream.Position=$offset
        Assert-Test ($pe.ReadUInt32() -eq 0x4550 -and $pe.ReadUInt16() -eq 0x8664) 'x64 PE signature and machine'
        $pe.BaseStream.Position=$offset+24
        Assert-Test ($pe.ReadUInt16() -eq 0x20b) 'PE32+ executable'
        $pe.BaseStream.Position=$offset+24+68
        Assert-Test ($pe.ReadUInt16() -eq 2) 'IMAGE_SUBSYSTEM_WINDOWS_GUI'
    } finally { $pe.Dispose() }
    Write-Host 'PASS  Windows x64 GUI subsystem / 已确认 Windows x64 图形子系统'
    # Address controls and shortcuts only to the launched process, even on a noninteractive runner.
    # 仅操作本次启动的窗口，不依赖桌面焦点或系统级键盘输入。
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class NemesWindow {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetClassName(IntPtr hwnd, StringBuilder buffer, int capacity);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")]
    private static extern IntPtr GetDlgItem(IntPtr window, int id);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")]
    private static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint message, IntPtr wParam,
        [Out] StringBuilder text, uint flags, uint timeoutMs, out UIntPtr result);
    private static bool OwnedBy(IntPtr hwnd, uint expectedPid) {
        uint pid;
        return GetWindowThreadProcessId(hwnd, out pid) != 0 && pid == expectedPid;
    }
    private const uint BM_CLICK = 0x00F5, WM_GETTEXT = 0x000D, SMTO_ABORTIFHUNG = 2;
    private static IntPtr Button(IntPtr hwnd, uint expectedPid, int id, bool enabled) {
        IntPtr button = GetDlgItem(hwnd, id);
        var kind = new StringBuilder(32);
        if (button == IntPtr.Zero || !OwnedBy(button, expectedPid) || !IsWindowVisible(button) ||
            IsWindowEnabled(button) != enabled || GetClassName(button, kind, kind.Capacity) == 0 ||
            !kind.ToString().Equals("Button", StringComparison.OrdinalIgnoreCase)) return IntPtr.Zero;
        return button;
    }
    private static string ReadText(IntPtr control, int capacity) {
        var text = new StringBuilder(capacity);
        UIntPtr result;
        return SendMessageTimeout(control, WM_GETTEXT, new IntPtr(text.Capacity), text,
            SMTO_ABORTIFHUNG, 1000, out result) == IntPtr.Zero ? "" : text.ToString();
    }
    public static bool HasSingleStartButton(IntPtr hwnd, uint expectedPid) {
        return Button(hwnd, expectedPid, 13, true) != IntPtr.Zero &&
            GetDlgItem(hwnd, 24) == IntPtr.Zero && GetDlgItem(hwnd, 25) == IntPtr.Zero;
    }
    public static bool CheckDaysButton(IntPtr hwnd, uint expectedPid, bool click, string caption) {
        IntPtr button = Button(hwnd, expectedPid, 15, true);
        if (button == IntPtr.Zero) return false;
        // The real button sends its own click notification. Allow the UI thread to update its label.
        if (click && !PostMessage(button, BM_CLICK, IntPtr.Zero, IntPtr.Zero)) return false;
        for (int i = 0; i < 40; i++) {
            string text = ReadText(button, 64);
            if (text.Length == 0) return false;
            if (text == caption) return true;
            System.Threading.Thread.Sleep(50);
        }
        return false;
    }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string kind, string caption);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint="SendMessageTimeoutW", ExactSpelling=true)]
    private static extern IntPtr SendText(IntPtr hwnd, uint message, IntPtr wParam, string text, uint flags, uint timeoutMs, out UIntPtr result);
    [DllImport("user32.dll", EntryPoint="SendMessageTimeoutW", ExactSpelling=true)]
    private static extern IntPtr SendScalar(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam, uint flags, uint timeoutMs, out UIntPtr result);
    [DllImport("user32.dll", EntryPoint="GetWindowLongW", ExactSpelling=true)]
    private static extern int GetWindowLong(IntPtr hwnd, int index);
    private const string ManualDialog = "手动安装 / Manual install";
    private const string SettingsDialog = "下载配置 / Download settings";
    private const string DetailsDialog = "本机登记信息 / Local registration details";
    private const string DownloadDialog = "下载补丁 / Download patches";
    private const string WsusOrigin = "https://wsus.example.test:8443";
    private static bool Click(IntPtr hwnd, uint expectedPid, int id) {
        // Never open Explorer, change the clipboard, contact WSUS or confirm a transfer.
        if ((id == 20 || id == 22 || id == 23) || (id >= 50 && id <= 52) || (id >= 70 && id <= 72) ||
            id == 107 || id == 202 || id == 203 ||
            (id == 1 && ReadText(hwnd, 128) != SettingsDialog && ReadText(hwnd, 128) != ManualDialog)) return false;
        IntPtr button = Button(hwnd, expectedPid, id, true);
        return button != IntPtr.Zero && PostMessage(button, BM_CLICK, IntPtr.Zero, IntPtr.Zero);
    }
    private static IntPtr OpenDialog(IntPtr hwnd, uint expectedPid, int id, string caption) {
        if (!Click(hwnd, expectedPid, id)) return IntPtr.Zero;
        for (int i=0; i<100; i++) {
            System.Threading.Thread.Sleep(50);
            IntPtr dialog = FindWindow("#32770", caption);
            if (dialog != IntPtr.Zero && OwnedBy(dialog, expectedPid) && IsWindowVisible(dialog) &&
                Button(dialog, expectedPid, caption == ManualDialog ? 1 : 2, true) != IntPtr.Zero) return dialog;
        }
        return IntPtr.Zero;
    }
    private static bool CloseDialog(IntPtr hwnd, uint expectedPid, IntPtr dialog, int action, string address) {
        if (!Click(dialog, expectedPid, action)) return false;
        for (int i=0; i<80; i++) {
            System.Threading.Thread.Sleep(50);
            if (!IsWindowVisible(dialog) && IsWindowEnabled(hwnd) &&
                ReadText(GetDlgItem(hwnd, 17), 256) == address &&
                Button(hwnd, expectedPid, 19, true) != IntPtr.Zero) return true;
        }
        return false;
    }
    private static bool OptionState(IntPtr dialog, uint pid, int id, bool enabled, bool selected) {
        const int GWL_STYLE = -16, BS_TYPEMASK = 0xf, BS_AUTOCHECKBOX = 3;
        const uint BM_GETCHECK = 0x00f0;
        IntPtr checkbox = Button(dialog, pid, id, enabled);
        UIntPtr state;
        return checkbox != IntPtr.Zero && (GetWindowLong(checkbox, GWL_STYLE) & BS_TYPEMASK) == BS_AUTOCHECKBOX &&
            SendScalar(checkbox, BM_GETCHECK, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 1000, out state) != IntPtr.Zero &&
            state.ToUInt64() == (selected ? 1UL : 0UL);
    }
    // Inspect the connection controls without triggering any network operation.
    private static bool ConnectionControls(IntPtr dialog, uint pid, bool valid, bool https, bool registration) {
        const int GWL_STYLE = -16, ES_READONLY = 0x800;
        IntPtr output = GetDlgItem(dialog, 108);
        IntPtr disclosure = GetDlgItem(dialog, 115), probe = GetDlgItem(dialog, 116);
        string notice = ReadText(disclosure, 512);
        var kind = new StringBuilder(32);
        var text = new StringBuilder(256);
        UIntPtr length;
        return Button(dialog, pid, 107, valid) != IntPtr.Zero &&
            output != IntPtr.Zero && OwnedBy(output, pid) && IsWindowVisible(output) &&
            GetClassName(output, kind, kind.Capacity) != 0 && kind.ToString().Equals("Edit", StringComparison.OrdinalIgnoreCase) &&
            (GetWindowLong(output, GWL_STYLE) & ES_READONLY) != 0 &&
            SendMessageTimeout(output, WM_GETTEXT, new IntPtr(text.Capacity), text, SMTO_ABORTIFHUNG, 1000, out length) != IntPtr.Zero &&
            length == UIntPtr.Zero && text.Length == 0 &&
            OptionState(dialog, pid, 114, valid, registration) &&
            ReadText(GetDlgItem(dialog, 114), 128).Contains("Allow WSUS registration if required") &&
            IsWindowVisible(disclosure) && notice.Contains("硬件信息") && notice.Contains("hardware") &&
            notice.Contains("HTTP") && notice.Contains("Windows Update") &&
            IsWindowVisible(probe) && ReadText(probe, 256).Contains("No registration") &&
            OptionState(dialog, pid, 109, valid && https, false) && OptionState(dialog, pid, 110, valid && https, false);
    }
    private static bool ToggleRegistration(IntPtr dialog, uint pid, bool selected) {
        if (!OptionState(dialog, pid, 114, true, !selected) || !Click(dialog, pid, 114)) return false;
        for (int i=0; i<40; i++) {
            System.Threading.Thread.Sleep(50);
            if (OptionState(dialog, pid, 114, true, selected) && (selected ||
                (Button(dialog, pid, 117, false) != IntPtr.Zero &&
                 ReadText(GetDlgItem(dialog, 118), 512).Contains("WSUS registration is off")))) return true;
        }
        return false;
    }
    private static bool ToggleTlsOptions(IntPtr dialog, uint pid, bool registration) {
        if (!ConnectionControls(dialog, pid, true, true, registration) || !Click(dialog, pid, 109) || !Click(dialog, pid, 110)) return false;
        for (int i=0; i<40; i++) {
            System.Threading.Thread.Sleep(50);
            if (OptionState(dialog, pid, 109, true, true) && OptionState(dialog, pid, 110, true, true)) {
                return OptionState(dialog, pid, 114, true, registration);
            }
        }
        return false;
    }
    // Three independent controls. Verify the selected protocol and the actual
    // editable values. Connection tests and downloads stay off in this job.
    private static bool ProtocolSelected(IntPtr dialog, uint pid, int id, bool selected) {
        IntPtr radio = Button(dialog, pid, id, true);
        UIntPtr state;
        return radio != IntPtr.Zero &&
            SendScalar(radio, 0x00f0, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 1000, out state) != IntPtr.Zero &&
            state.ToUInt64() == (selected ? 1UL : 0UL);
    }
    private static bool EditAddress(IntPtr dialog, uint pid, int id, string value) {
        IntPtr edit = GetDlgItem(dialog, id);
        var kind = new StringBuilder(32);
        UIntPtr result;
        return edit != IntPtr.Zero && OwnedBy(edit, pid) && IsWindowVisible(edit) && IsWindowEnabled(edit) &&
            GetClassName(edit, kind, kind.Capacity) != 0 && kind.ToString().Equals("Edit", StringComparison.OrdinalIgnoreCase) &&
            (GetWindowLong(edit, -16) & 0x800) == 0 &&
            SendText(edit, 0x000C, IntPtr.Zero, value, SMTO_ABORTIFHUNG, 1000, out result) != IntPtr.Zero &&
            ReadText(edit, 320) == value;
    }
    private static bool CheckEndpoint(IntPtr dialog, uint pid, bool https, string host, string port, bool valid, bool registration = true) {
        return ProtocolSelected(dialog, pid, 112, !https) && ProtocolSelected(dialog, pid, 111, https) &&
            ReadText(GetDlgItem(dialog, 104), 320) == host &&
            ReadText(GetDlgItem(dialog, 105), 32) == port &&
            Button(dialog, pid, 1, valid) != IntPtr.Zero && ConnectionControls(dialog, pid, valid, https, registration);
    }
    private static bool SelectProtocol(IntPtr dialog, uint pid, bool https, string host, string port, bool registration = true) {
        if (!Click(dialog, pid, https ? 111 : 112)) return false;
        for (int i=0; i<40; i++) {
            System.Threading.Thread.Sleep(50);
            if (CheckEndpoint(dialog, pid, https, host, port, host.Length > 0, registration)) return true;
        }
        return false;
    }
    // Automatic local preflight on a fresh Windows Server runner. All nine
    // fields should be available. Missing-field validation uses Rust fixtures.
    private static bool CheckRegistrationDetails(IntPtr dialog, uint pid) {
        IntPtr status = GetDlgItem(dialog, 118);
        if (!OwnedBy(status, pid) || !IsWindowVisible(status)) return false;
        var timer = System.Diagnostics.Stopwatch.StartNew();
        while (Button(dialog, pid, 117, true) == IntPtr.Zero && timer.ElapsedMilliseconds < 18000)
            System.Threading.Thread.Sleep(50);
        string notice = ReadText(status, 512), label = ReadText(GetDlgItem(dialog, 117), 128);
        if (!notice.Contains("登记信息齐全") || !notice.Contains("Registration details complete") ||
            !label.Contains("查看") || !label.Contains("View")) return false;
        IntPtr details = OpenDialog(dialog, pid, 117, DetailsDialog);
        if (details == IntPtr.Zero || IsWindowEnabled(dialog) ||
            ReadText(Button(details, pid, 1, true), 128) != "关闭 / Close" ||
            !ReadText(GetDlgItem(details, 340), 512).Contains("download target") ||
            !ReadText(GetDlgItem(details, 341), 512).Contains("does not contact WSUS")) return false;
        string[] names = { "DNS name", "Windows version", "Service pack", "Suite mask", "Product type",
            "OS edition SKU", "Architecture", "BIOS release date", "Update Agent version" };
        const int GWL_STYLE = -16, ES_READONLY = 0x800;
        // Check only lengths. Never copy local registration values into the
        // test process, CI output or artifacts.
        const uint WM_GETTEXTLENGTH = 0x000E;
        for (int i=0; i<names.Length; i++) {
            IntPtr edit = GetDlgItem(details, 301+i);
            var kind = new StringBuilder(32);
            UIntPtr length;
            if (!OwnedBy(edit, pid) || !IsWindowVisible(edit) ||
                GetClassName(edit, kind, kind.Capacity) == 0 || !kind.ToString().Equals("Edit", StringComparison.OrdinalIgnoreCase) ||
                (GetWindowLong(edit, GWL_STYLE) & ES_READONLY) == 0 ||
                SendScalar(edit, WM_GETTEXTLENGTH, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 1000, out length) == IntPtr.Zero ||
                length == UIntPtr.Zero) return false;
            string name = ReadText(GetDlgItem(details, 311+i), 128);
            string hint = ReadText(GetDlgItem(details, 321+i), 256);
            string source = ReadText(GetDlgItem(details, 331+i), 64);
            if (!name.Contains(names[i]) || !name.Contains("\n") || !hint.Contains("\n") ||
                !source.Contains("自动") || !source.Contains("Auto")) return false;
        }
        if (!Click(details, pid, 2)) return false;
        for (int i=0; i<80; i++) {
            System.Threading.Thread.Sleep(50);
            if (!IsWindowVisible(details) && IsWindowEnabled(dialog) &&
                Button(dialog, pid, 117, true) != IntPtr.Zero && ReadText(status, 512) == notice) return true;
        }
        return false;
    }
    private static bool OssPage(IntPtr dialog, uint pid, string path, bool valid) {
        for (int i=0; i<40; i++) {
            System.Threading.Thread.Sleep(50);
            string summary = ReadText(GetDlgItem(dialog, 125), 1024);
            if (ProtocolSelected(dialog, pid, 120, true) && ProtocolSelected(dialog, pid, 119, false) &&
                Button(dialog, pid, 124, true) != IntPtr.Zero && Button(dialog, pid, 121, true) != IntPtr.Zero &&
                ReadText(GetDlgItem(dialog, 123), 1024) == path && Button(dialog, pid, 1, valid) != IntPtr.Zero &&
                ReadText(GetDlgItem(dialog, 122), 512).Contains("KB,Arch,URL,URL2") &&
                (!valid || (summary.Contains("Client 14393") && summary.Contains("Server 14393") && summary.Contains("KB5134638 MSU") &&
                    summary.Contains("KB9900001") && !summary.Contains("unrelated.example.test") && !summary.Contains("arm.example.test") &&
                    summary.Contains("KB5137299") && summary.Contains("x64.example.test") && summary.Contains("oss.example.test") && summary.Contains("mirror.example.test") && !summary.Contains("/patches/") && !summary.Contains("sensitiveValue"))) &&
                !IsWindowVisible(GetDlgItem(dialog, 133)) && GetDlgItem(dialog, 134) == IntPtr.Zero &&
                !IsWindowVisible(GetDlgItem(dialog, 104)) && !IsWindowVisible(GetDlgItem(dialog, 105)) &&
                !IsWindowVisible(GetDlgItem(dialog, 107)) && !IsWindowVisible(GetDlgItem(dialog, 109)) &&
                !IsWindowVisible(GetDlgItem(dialog, 114)) && !IsWindowVisible(GetDlgItem(dialog, 117))) return true;
        }
        return false;
    }
    // A new session starts on the leftmost OSS tab. Switch explicitly before
    // checking WSUS defaults. BM_CLICK is posted, so wait for the new page.
    [StructLayout(LayoutKind.Sequential)]
    private struct ScreenRect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hwnd, out ScreenRect rect);
    private static bool OpenNewWsusPage(IntPtr dialog, uint pid) {
        ScreenRect oss, wsus;
        if (dialog == IntPtr.Zero || !OssPage(dialog, pid, "", false) ||
            !GetWindowRect(GetDlgItem(dialog, 120), out oss) || !GetWindowRect(GetDlgItem(dialog, 119), out wsus) ||
            oss.Left >= wsus.Left || !Click(dialog, pid, 119)) return false;
        for (int i=0; i<60; i++) {
            System.Threading.Thread.Sleep(50);
            if (ProtocolSelected(dialog, pid, 119, true) && ProtocolSelected(dialog, pid, 120, false) &&
                CheckEndpoint(dialog, pid, false, "", "8530", false)) return true;
        }
        return false;
    }
    public static bool IsOffline(IntPtr hwnd) {
        return IsWindowEnabled(hwnd) && ReadText(GetDlgItem(hwnd, 17), 256) == "离线 / Offline";
    }
    // Only oss-packages.csv is auto-loaded. Cancel before any download.
    public static bool CheckStartupCsv(IntPtr hwnd, uint pid, string csv, string build) {
        string expected = "OSS   " + System.IO.Path.GetFileName(csv);
        if (!IsWindowEnabled(hwnd) || ReadText(GetDlgItem(hwnd, 17), 256) != expected) return false;
        IntPtr picker = OpenDialog(hwnd, pid, 19, DownloadDialog);
        if (picker == IntPtr.Zero || !ReadText(GetDlgItem(picker, 203), 128).Contains("Review CSV") ||
            !RecommendedSystem(GetDlgItem(picker, 201), pid, build) ||
            !PreferredFormat(picker, pid, build == "20348" ? "KB5137287" : "KB5137282", "MSU ") ||
            !CloseDialog(hwnd, pid, picker, 2, expected)) return false;
        IntPtr settings = OpenDialog(hwnd, pid, 16, SettingsDialog);
        return settings != IntPtr.Zero &&
            String.Equals(ReadText(GetDlgItem(settings, 123), 1024), csv, StringComparison.OrdinalIgnoreCase) &&
            Button(settings, pid, 1, true) != IntPtr.Zero &&
            CloseDialog(hwnd, pid, settings, 102, "离线 / Offline");
    }
    // Validate a temporary file outside the EXE folder. Never contact a server.
    public static bool CheckOssSettings(IntPtr hwnd, uint pid, string csv) {
        if (System.IO.File.Exists(csv)) return false;
        IntPtr dialog = OpenDialog(hwnd, pid, 16, SettingsDialog);
        if (!OpenNewWsusPage(dialog, pid) ||
            !EditAddress(dialog, pid, 104, "wsus.example.test") || !Click(dialog, pid, 120) ||
            !OssPage(dialog, pid, "", false) || !EditAddress(dialog, pid, 123, csv) ||
            !OssPage(dialog, pid, csv, false)) return false;
        // The shared KB must resolve to the x64 origin regardless of row order.
        byte[] bytes = Encoding.UTF8.GetBytes("KB,Arch,URL,URL2\r\n" +
            "KB9900001,,https://unrelated.example.test/other.msu,\r\n" +
            "KB5134638,ARM64,https://arm.example.test/patches/KB5134638.msu,\r\n" +
            "kb5134638,x64,https://x64.example.test/patches/KB5134638.msu,\r\n" +
            "KB5137299,x64,http://oss.example.test:8080/patches/KB5137299.cab,https://mirror.example.test/patches/KB5137299.cab?sig=sensitiveValue\r\n");
        using (var file = System.IO.File.Open(csv, System.IO.FileMode.CreateNew, System.IO.FileAccess.Write)) {
            file.Write(bytes, 0, bytes.Length);
        }
        try {
            if (!Click(dialog, pid, 121) || !OssPage(dialog, pid, csv, true) ||
                !EditAddress(dialog, pid, 123, csv + ".bad") || !OssPage(dialog, pid, csv + ".bad", false) ||
                !EditAddress(dialog, pid, 123, csv) || !Click(dialog, pid, 121) ||
                !OssPage(dialog, pid, csv, true) || !Click(dialog, pid, 119)) return false;
            for (int i=0; i<40 && !IsWindowVisible(GetDlgItem(dialog, 114)); i++) System.Threading.Thread.Sleep(50);
            if (!CheckEndpoint(dialog, pid, false, "wsus.example.test", "8530", true) ||
                !Click(dialog, pid, 120) || !OssPage(dialog, pid, csv, true) ||
                !CloseDialog(hwnd, pid, dialog, 1, "OSS   oss-ui.csv")) return false;
            dialog = OpenDialog(hwnd, pid, 16, SettingsDialog);
            return dialog != IntPtr.Zero && OssPage(dialog, pid, csv, true) &&
                CloseDialog(hwnd, pid, dialog, 102, "离线 / Offline");
        } finally {
            System.IO.File.Delete(csv);
        }
    }
    // CB_SETCURSEL does not send CBN_SELCHANGE. Notify the owning dialog just
    // as a user selection would. No pointer-bearing combo messages cross processes.
    private static bool SelectWsusIdc(IntPtr dialog, uint pid, int index, string name, string ip) {
        const uint CB_SETCURSEL = 0x014E, WM_COMMAND = 0x0111;
        const int CBN_SELCHANGE = 1, GWL_STYLE = -16, CBS_DROPDOWNLIST = 3;
        IntPtr combo = GetDlgItem(dialog, 133);
        var kind = new StringBuilder(32);
        UIntPtr result;
        return combo != IntPtr.Zero && OwnedBy(combo, pid) && IsWindowVisible(combo) && IsWindowEnabled(combo) &&
            GetClassName(combo, kind, kind.Capacity) != 0 && kind.ToString().Equals("ComboBox", StringComparison.OrdinalIgnoreCase) &&
            (GetWindowLong(combo, GWL_STYLE) & 3) == CBS_DROPDOWNLIST &&
            SendScalar(combo, CB_SETCURSEL, new IntPtr(index), IntPtr.Zero, SMTO_ABORTIFHUNG, 1000, out result) != IntPtr.Zero &&
            result.ToUInt64() == (ulong)index &&
            SendScalar(dialog, WM_COMMAND, new IntPtr((CBN_SELCHANGE << 16) | 133), combo, SMTO_ABORTIFHUNG, 1000, out result) != IntPtr.Zero &&
            ReadText(combo, 128) == name && ReadText(GetDlgItem(dialog, 104), 320) == ip;
    }
    // Read a shared IDC list only in the runner's isolated EXE folder. Cancel
    // without applying the address or testing a connection.
    public static bool CheckWsusList(IntPtr hwnd, uint pid, string exeFolder) {
        const string sharedName = "中心机房", sharedIp = "10.20.30.41", manualIp = "10.20.30.42";
        const string manual = "手动输入 / Manual";
        const uint CB_GETCURSEL = 0x0147;
        string shared = System.IO.Path.Combine(exeFolder, "wsus-list.csv");
        byte[] bytes = Encoding.UTF8.GetBytes("idc,ip\r\n" + sharedName + "," + sharedIp + "\r\n");
        using (var file = System.IO.File.Open(shared, System.IO.FileMode.CreateNew, System.IO.FileAccess.Write)) {
            file.Write(bytes, 0, bytes.Length);
        }
        try {
            IntPtr dialog = OpenDialog(hwnd, pid, 16, SettingsDialog);
            if (!OpenNewWsusPage(dialog, pid) || ReadText(GetDlgItem(dialog, 133), 128) != manual ||
                !SelectProtocol(dialog, pid, true, "", "8531") || !EditAddress(dialog, pid, 105, "8443") ||
                !SelectWsusIdc(dialog, pid, 1, sharedName, sharedIp) ||
                !CheckEndpoint(dialog, pid, true, sharedIp, "8443", true))
                throw new InvalidOperationException("Shared IDC selection must populate only the host.");
            IntPtr combo = GetDlgItem(dialog, 133);
            UIntPtr selected;
            if (!EditAddress(dialog, pid, 104, manualIp) ||
                SendScalar(combo, CB_GETCURSEL, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 1000, out selected) == IntPtr.Zero ||
                selected != UIntPtr.Zero || ReadText(combo, 128) != manual ||
                !CheckEndpoint(dialog, pid, true, manualIp, "8443", true))
                throw new InvalidOperationException("Editing the host must switch back to Manual.");
            if (!SelectWsusIdc(dialog, pid, 1, sharedName, sharedIp) ||
                !SelectWsusIdc(dialog, pid, 0, manual, sharedIp) || !EditAddress(dialog, pid, 104, manualIp) ||
                !CloseDialog(hwnd, pid, dialog, 2, "离线 / Offline")) return false;
            return Convert.ToBase64String(System.IO.File.ReadAllBytes(shared)) == Convert.ToBase64String(bytes);
        } finally {
            System.IO.File.Delete(shared);
        }
    }
    public static bool CheckSavedRegistration(IntPtr hwnd, uint pid) {
        const string domain = "wsus.example.test";
        // Each edit starts from the same saved endpoint. Cancel must preserve
        // its original address and registration choice.
        foreach (int control in new int[] { 104, 105, 112 }) {
            IntPtr dialog = OpenDialog(hwnd, pid, 16, SettingsDialog);
            if (dialog == IntPtr.Zero || !CheckEndpoint(dialog, pid, true, domain, "8443", true, true) ||
                !ToggleTlsOptions(dialog, pid, true)) return false;
            if (control == 112) {
                if (!SelectProtocol(dialog, pid, false, domain, "8530", false)) return false;
            } else {
                string host = control == 104 ? "10.20.30.40" : domain;
                string port = control == 105 ? "8530" : "8443";
                if (!EditAddress(dialog, pid, control, control == 104 ? host : port) ||
                    !CheckEndpoint(dialog, pid, true, host, port, true, false)) return false;
            }
            if (!CloseDialog(hwnd, pid, dialog, 2, WsusOrigin)) return false;
        }
        // Apply an opt-out for this endpoint. The next dialog must restore it.
        IntPtr saved = OpenDialog(hwnd, pid, 16, SettingsDialog);
        return saved != IntPtr.Zero && CheckEndpoint(saved, pid, true, domain, "8443", true, true) &&
            ToggleRegistration(saved, pid, false) && CloseDialog(hwnd, pid, saved, 1, WsusOrigin);
    }
    public static bool SetWsus(IntPtr hwnd, uint expectedPid, bool clear) {
        IntPtr dialog = OpenDialog(hwnd, expectedPid, 16, SettingsDialog);
        if (dialog == IntPtr.Zero) return false;
        const string local = "10.20.30.40", domain = "wsus.example.test";
        if (clear) {
            // The applied opt-out survives reopening. Clear discards that choice.
            return CheckEndpoint(dialog, expectedPid, true, domain, "8443", true, false) &&
                ToggleTlsOptions(dialog, expectedPid, false) && ToggleRegistration(dialog, expectedPid, true) &&
                OptionState(dialog, expectedPid, 109, true, true) && OptionState(dialog, expectedPid, 110, true, true) &&
                ToggleRegistration(dialog, expectedPid, false) &&
                CloseDialog(hwnd, expectedPid, dialog, 102, "离线 / Offline");
        }
        // On first entry registration stays checked through invalid input,
        // but the option must remain disabled until the endpoint is valid.
        if (!OpenNewWsusPage(dialog, expectedPid) ||
            !CheckRegistrationDetails(dialog, expectedPid) ||
            !SelectProtocol(dialog, expectedPid, true, "", "8531") ||
            !SelectProtocol(dialog, expectedPid, false, "", "8530")) return false;
        if (!EditAddress(dialog, expectedPid, 104, "192.1.1.1") ||
            !CheckEndpoint(dialog, expectedPid, false, "192.1.1.1", "8530", false) ||
            !EditAddress(dialog, expectedPid, 104, local) ||
            !CheckEndpoint(dialog, expectedPid, false, local, "8530", true)) return false;
        foreach (string invalid in new string[] { "", "0", "65536" }) {
            if (!EditAddress(dialog, expectedPid, 105, invalid) ||
                !CheckEndpoint(dialog, expectedPid, false, local, invalid, false)) return false;
        }
        return EditAddress(dialog, expectedPid, 105, "8080") &&
            SelectProtocol(dialog, expectedPid, false, local, "8080") &&
            SelectProtocol(dialog, expectedPid, true, local, "8531") &&
            ToggleTlsOptions(dialog, expectedPid, true) &&
            EditAddress(dialog, expectedPid, 105, "8530") &&
            CheckEndpoint(dialog, expectedPid, true, local, "8530", true) &&
            ReadText(GetDlgItem(dialog, 106), 512).Contains("8530 usually serves HTTP") &&
            ToggleTlsOptions(dialog, expectedPid, true) &&
            SelectProtocol(dialog, expectedPid, false, local, "8530") &&
            EditAddress(dialog, expectedPid, 105, "8531") &&
            ReadText(GetDlgItem(dialog, 106), 512).Contains("8531 usually serves HTTPS") &&
            SelectProtocol(dialog, expectedPid, true, local, "8531") &&
            EditAddress(dialog, expectedPid, 105, "8443") &&
            ToggleTlsOptions(dialog, expectedPid, true) &&
            EditAddress(dialog, expectedPid, 104, domain) &&
            CheckEndpoint(dialog, expectedPid, true, domain, "8443", true) &&
            CloseDialog(hwnd, expectedPid, dialog, 1, WsusOrigin);
    }
    public static bool CancelAddressPrompt(IntPtr hwnd, uint expectedPid) {
        IntPtr dialog = OpenDialog(hwnd, expectedPid, 19, SettingsDialog);
        return OpenNewWsusPage(dialog, expectedPid) &&
            EditAddress(dialog, expectedPid, 104, "wsus.example.test") &&
            CheckEndpoint(dialog, expectedPid, false, "wsus.example.test", "8530", true) &&
            // A manual opt-out on first entry survives edits, even an invalid port.
            ToggleRegistration(dialog, expectedPid, false) &&
            SelectProtocol(dialog, expectedPid, true, "wsus.example.test", "8531", false) &&
            EditAddress(dialog, expectedPid, 105, "") &&
            CheckEndpoint(dialog, expectedPid, true, "wsus.example.test", "", false, false) &&
            EditAddress(dialog, expectedPid, 105, "8443") &&
            CheckEndpoint(dialog, expectedPid, true, "wsus.example.test", "8443", true, false) &&
            EditAddress(dialog, expectedPid, 104, "10.20.30.40") &&
            CheckEndpoint(dialog, expectedPid, true, "10.20.30.40", "8443", true, false) &&
            CloseDialog(hwnd, expectedPid, dialog, 2, "离线 / Offline");
    }
    // WM_GETTEXT is marshalled by USER32. Never pass a process-local buffer to a custom control message.
    private static bool RecommendedSystem(IntPtr systems, uint pid, string build) {
        var kind = new StringBuilder(32);
        if (systems == IntPtr.Zero || !OwnedBy(systems, pid) || !IsWindowVisible(systems) ||
            GetClassName(systems, kind, kind.Capacity) == 0 ||
            !kind.ToString().Equals("ComboBox", StringComparison.OrdinalIgnoreCase)) return false;
        string selected = System.Text.RegularExpressions.Regex.Replace(ReadText(systems, 256), @"\s+", "");
        string year = build == "20348" ? "2022" : "2025";
        return selected.Contains("WindowsServer" + year) && selected.Contains("Build" + build) &&
            selected.Contains("x64") && selected.Contains("本机推荐") && selected.Contains("Recommended");
    }
    private static bool PreferredFormat(IntPtr dialog, uint pid, string kb, string formatAndSize) {
        for (int id=210; id<=214; id++) {
            IntPtr package = Button(dialog, pid, id, true);
            if (package == IntPtr.Zero) continue;
            string label = ReadText(package, 256);
            if (label.StartsWith(kb, StringComparison.Ordinal))
                return label.Contains(formatAndSize);
        }
        return false;
    }
    // Only inspect the real query control. The Rust hidden-dialog test uses
    // a substitute lookup to exercise an actual click without contacting WSUS.
    private static bool OfflineCatalog(IntPtr dialog, uint pid) {
        const int Style = -16, OutputStyle = 0x200000 | 0x800 | 4; // scrollable, read-only, multiline
        IntPtr query = Button(dialog, pid, 203, true);
        IntPtr result = GetDlgItem(dialog, 204);
        var kind = new StringBuilder(32);
        string policy = ReadText(GetDlgItem(dialog, 208), 256);
        return query != IntPtr.Zero && ReadText(query, 128).Contains("Query WSUS") &&
            ReadText(GetDlgItem(dialog, 205), 256).Contains("Preferred format and size") &&
            GetDlgItem(dialog, 207) == IntPtr.Zero &&
            policy.Contains("优先下载完整 CAB，仅有 MSU 时下载 MSU") && policy.Contains("安装步骤请点“手动安装”") &&
            policy.Contains("prefers a full CAB") && policy.Contains("downloads a matching MSU") &&
            policy.Contains("See Manual install for steps") &&
            result != IntPtr.Zero && OwnedBy(result, pid) && IsWindowVisible(result) &&
            GetClassName(result, kind, kind.Capacity) != 0 && kind.ToString().Equals("Edit", StringComparison.OrdinalIgnoreCase) &&
            (GetWindowLong(result, Style) & OutputStyle) == OutputStyle &&
            ReadText(result, 256).Contains("Not queried");
    }
    // Exercise the picker without ever confirming a transfer or contacting a WSUS server.
    public static bool CancelPackageSelection(IntPtr hwnd, uint expectedPid, string build) {
        IntPtr dialog = OpenDialog(hwnd, expectedPid, 19, DownloadDialog);
        if (dialog == IntPtr.Zero) return false;
        IntPtr systems = GetDlgItem(dialog, 201);
        bool server2022 = build == "20348";
        if (!RecommendedSystem(systems, expectedPid, build) || !OfflineCatalog(dialog, expectedPid) ||
            !PreferredFormat(dialog, expectedPid, server2022 ? "KB5137287" : "KB5137282", server2022 ? "CAB 77 MiB" : "CAB 93 MiB") ||
            !PreferredFormat(dialog, expectedPid, server2022 ? "KB5143584" : "KB5143580", server2022 ? "CAB 574 MiB" : "MSU 1984 MiB") ||
            Button(dialog, expectedPid, 1, false) == IntPtr.Zero || !Click(dialog, expectedPid, 210)) return false;
        for (int i=0; i<40; i++) {
            System.Threading.Thread.Sleep(50);
            if (Button(dialog, expectedPid, 1, true) != IntPtr.Zero) {
                return OfflineCatalog(dialog, expectedPid) && OptionState(dialog, expectedPid, 210, true, true) &&
                    CloseDialog(hwnd, expectedPid, dialog, 2, WsusOrigin);
            }
        }
        return false;
    }
    public static bool CheckDownloadButton(IntPtr hwnd, uint expectedPid, bool enabled) {
        // Allow the parent to finish updating its controls after a transition.
        for (int i = 0; i < 20; i++) {
            IntPtr button = Button(hwnd, expectedPid, 19, enabled);
            if (button != IntPtr.Zero && ReadText(button, 128) == DownloadDialog) return true;
            System.Threading.Thread.Sleep(50);
        }
        return false;
    }
    public static bool CheckReportButton(IntPtr hwnd, uint expectedPid, bool click) {
        IntPtr button = Button(hwnd, expectedPid, 11, click);
        if (button == IntPtr.Zero || ReadText(button, 128) != "生成并查看报告 / Generate and view report")
            return false;
        return !click || PostMessage(button, BM_CLICK, IntPtr.Zero, IntPtr.Zero);
    }
    public static bool CheckFolderButton(IntPtr hwnd, uint expectedPid, bool enabled) {
        return Button(hwnd, expectedPid, 12, enabled) != IntPtr.Zero;
    }
    // Inspect without clicking. The native folder picker requires a user.
    public static bool CheckSaveAsButton(IntPtr hwnd, uint pid, bool enabled) {
        IntPtr button = Button(hwnd, pid, 40, enabled);
        ScreenRect save;
        if (button == IntPtr.Zero || ReadText(button, 128) != "报告另存为 / Save report as" ||
            !GetWindowRect(button, out save) || save.Right <= save.Left) return false;
        // Leave room even for the clipboard and transfer controls hidden at startup.
        foreach (int id in new int[] { 21, 22, 23, 30, 31 }) {
            ScreenRect other;
            if (!GetWindowRect(GetDlgItem(hwnd, id), out other) ||
                other.Top != save.Top || other.Right > save.Left) return false;
        }
        return true;
    }
    public static bool ReadManualGuide(IntPtr hwnd, uint pid) {
        IntPtr dialog = OpenDialog(hwnd, pid, 21, ManualDialog);
        if (dialog == IntPtr.Zero) return false;
        IntPtr guide = GetDlgItem(dialog, 501);
        string text = ReadText(guide, 8192);
        return OwnedBy(guide, pid) && IsWindowVisible(guide) &&
            (GetWindowLong(guide, -16) & 0x0800) != 0 && // ES_READONLY
            text.Contains("获取完整补丁") && text.Contains("Microsoft Update Catalog") &&
            text.Contains("/Get-PackageInfo") && text.Contains("/Add-Package") &&
            text.Contains("wusa.exe") && text.Contains("Verify after installation") &&
            CloseDialog(hwnd, pid, dialog, 1, "离线 / Offline");
    }
    public static bool CheckPackageControls(IntPtr hwnd, uint expectedPid) {
        // Inspect only. No packages have been downloaded during this integration test.
        IntPtr manual = Button(hwnd, expectedPid, 21, true);
        if (manual == IntPtr.Zero || ReadText(manual, 128) != ManualDialog) return false;
        for (int id=22; id<=23; id++) {
            IntPtr action = GetDlgItem(hwnd, id);
            if (action == IntPtr.Zero || !OwnedBy(action, expectedPid) ||
                IsWindowVisible(action) || IsWindowEnabled(action)) return false;
        }
        IntPtr button = Button(hwnd, expectedPid, 20, true);
        return button != IntPtr.Zero && ReadText(button, 128) == "打开补丁目录 / Open packages";
    }
    // Only click the navigation tabs. Wait for the asynchronous tab change and row layout.
    public static bool SelectPatchTab(IntPtr hwnd, uint pid, bool show, int count) {
        if (count < 0 || !Click(hwnd, pid, show ? 36 : 33)) return false;
        for (int attempt=0; attempt<60; attempt++) {
            System.Threading.Thread.Sleep(50);
            if (Button(hwnd, pid, 36, !show) == IntPtr.Zero || Button(hwnd, pid, 33, show) == IntPtr.Zero) continue;
            bool ready = true;
            for (int i=0; i<3; i++) {
                IntPtr label = GetDlgItem(hwnd, 60+i), button = GetDlgItem(hwnd, 50+i), copy = GetDlgItem(hwnd, 70+i);
                bool visible = show && i < count;
                if (!OwnedBy(label, pid) || !OwnedBy(button, pid) || !OwnedBy(copy, pid) ||
                    IsWindowVisible(label) != visible || IsWindowVisible(button) != visible ||
                    (!visible && (IsWindowEnabled(button) || IsWindowVisible(copy) || IsWindowEnabled(copy)))) ready = false;
            }
            if (ready) return true;
        }
        return false;
    }
    public static bool CheckPatchRow(IntPtr hwnd, uint pid, int index, int count, string kb, string components, string evidence, string state, bool cached, bool prerequisite, bool recommended) {
        int start = index - index % 3;
        int end = Math.Min(start + 3, count);
        if (start > 0 && start == index && !Click(hwnd, pid, 82)) return false;
        if (count > 3) {
            string caption = "补丁 / Updates   " + (start+1) + "–" + end + " / " + count;
            IntPtr page = GetDlgItem(hwnd, 81);
            if (!OwnedBy(page, pid) || !IsWindowVisible(page)) return false;
            for (int attempt=0; attempt<60; attempt++) {
                if (ReadText(page, 128) == caption && ReadText(GetDlgItem(hwnd, 60+index%3), 512).StartsWith(kb, StringComparison.Ordinal) &&
                    Button(hwnd, pid, 80, start>0) != IntPtr.Zero && Button(hwnd, pid, 82, end<count) != IntPtr.Zero) break;
                if (attempt==59) return false;
                System.Threading.Thread.Sleep(50);
            }
            for (int slot=end-start; slot<3; slot++) {
                if (IsWindowVisible(GetDlgItem(hwnd,60+slot)) || IsWindowVisible(GetDlgItem(hwnd,50+slot)) ||
                    IsWindowVisible(GetDlgItem(hwnd,70+slot)) || IsWindowEnabled(GetDlgItem(hwnd,50+slot)) ||
                    IsWindowEnabled(GetDlgItem(hwnd,70+slot))) return false;
            }
        }
        index %= 3;
        string title = ReadText(GetDlgItem(hwnd, 60+index), 512);
        bool hasEvidence = !String.IsNullOrWhiteSpace(evidence);
        bool missing = state == "MISSING" && !hasEvidence;
        if (prerequisite && !title.Contains(recommended ? "建议 / Recommended" : "必需 / Required")) return false;
        bool installed = state == "REGISTERED" && hasEvidence;
        bool downloaded = missing && cached;
        string expected = downloaded ? "已下载 / Downloaded" : missing ? "下载补丁 / Download patch" :
            state == "PENDING" ? "待重启 / Pending restart" :
            prerequisite && state == "REGISTERED" ? "已满足 / Satisfied" :
            installed ? "已安装 / Installed" : "待核实 / Needs review";
        IntPtr copy = GetDlgItem(hwnd, 70+index);
        if (!OwnedBy(copy, pid) || IsWindowVisible(copy) != downloaded || IsWindowEnabled(copy) != downloaded ||
            (downloaded && ReadText(copy, 128) != "复制安装命令 / Copy install command")) return false;
        IntPtr button = Button(hwnd, pid, 50+index, missing);
        return !String.IsNullOrEmpty(kb) && title.StartsWith(kb, StringComparison.Ordinal) &&
            title.Contains(components) && (!hasEvidence || title.Contains(evidence)) &&
            button != IntPtr.Zero && ReadText(button, 128) == expected;
    }
    // Navigate only. Do not select private logs, start a scan or write a report.
    public static bool CheckLogTab(IntPtr hwnd, uint pid, bool scanned) {
        IntPtr body = GetDlgItem(hwnd, 10);
        if (!OwnedBy(body, pid) || !Click(hwnd, pid, 39)) return false;
        for (int i=0; i<60; i++) {
            System.Threading.Thread.Sleep(50);
            if (Button(hwnd, pid, 39, false) == IntPtr.Zero ||
                Button(hwnd, pid, 41, true) == IntPtr.Zero ||
                Button(hwnd, pid, 42, true) == IntPtr.Zero ||
                Button(hwnd, pid, 43, true) == IntPtr.Zero) continue;
            string value = ReadText(body, 8192);
            if (!value.Contains("Additional sources for next scan") ||
                value.Contains("Last scan results") != scanned || !Click(hwnd, pid, 33)) return false;
            for (int j=0; j<60; j++) {
                System.Threading.Thread.Sleep(50);
                if (Button(hwnd, pid, 33, false) == IntPtr.Zero) continue;
                bool hidden = true;
                for (int id=41; id<=43; id++) {
                    IntPtr child = GetDlgItem(hwnd, id);
                    if (!OwnedBy(child, pid) || IsWindowVisible(child) || IsWindowEnabled(child)) hidden = false;
                }
                if (hidden && (!scanned || HasTripleResult(hwnd, pid))) return true;
            }
            return false;
        }
        return false;
    }
    // Check the launched app's summary without copying host details into the CI log.
    [DllImport("user32.dll", EntryPoint="GetWindowLongPtrW", ExactSpelling=true)]
    private static extern IntPtr GetControlData(IntPtr hwnd, int index);
    public static bool VerdictMatches(IntPtr hwnd, uint pid, int id, string zh, string en, string state) {
        IntPtr bar = GetDlgItem(hwnd, id);
        int tone = state == "PASS" ? 1 : state == "FAIL" ? 2 : state == "REVIEW" ? 0 : -1;
        return tone >= 0 && OwnedBy(bar, pid) && IsWindowVisible(bar) &&
            ReadText(bar, 256) == zh + " / " + en && GetControlData(bar, -21).ToInt64() == tone;
    }
    public static bool HasTripleResult(IntPtr hwnd, uint expectedPid) {
        IntPtr body = GetDlgItem(hwnd, 10);
        if (body == IntPtr.Zero || !OwnedBy(body, expectedPid) || !IsWindowVisible(body)) return false;
        IntPtr remediation = GetDlgItem(hwnd, 44), intrusion = GetDlgItem(hwnd, 45);
        ScreenRect fix, indicators, details;
        if (!OwnedBy(remediation, expectedPid) || !OwnedBy(intrusion, expectedPid) ||
            !IsWindowVisible(remediation) || !IsWindowVisible(intrusion) ||
            !GetWindowRect(remediation, out fix) || !GetWindowRect(intrusion, out indicators) ||
            !GetWindowRect(body, out details) || fix.Bottom > indicators.Top || indicators.Bottom > details.Top ||
            fix.Bottom - fix.Top <= indicators.Bottom - indicators.Top ||
            !ReadText(remediation,256).Contains("漏洞") || !ReadText(intrusion,256).Contains("入侵线索")) return false;
        string value = ReadText(body, 8192);
        return !value.Contains("综合结论 / Overall") &&
               value.Contains("CVE-2026-142748") && value.Contains("CVE-2026-105519") &&
               value.Contains("CVE-2026-145705") &&
               value.Contains("本机适用 / Applicable KBs") && value.Contains("已安装 / Installed KBs") &&
               value.Contains("需补装 / Missing KBs") && value.Contains("待核实 / Unverified KBs");
    }
    private static bool PressKey(IntPtr hwnd, uint expectedPid, int key, int scanCode) {
        if (!OwnedBy(hwnd, expectedPid)) return false;
        const uint WM_KEYDOWN = 0x0100, WM_KEYUP = 0x0101;
        // Repeat once. Key-up also sets the previous and transition bits.
        long state = (scanCode << 16) | 1;
        return PostMessage(hwnd, WM_KEYDOWN, new IntPtr(key), new IntPtr(state)) &&
               PostMessage(hwnd, WM_KEYUP, new IntPtr(key), new IntPtr(state | 0xC0000000L));
    }
    public static bool PressEnter(IntPtr hwnd, uint expectedPid) {
        return PressKey(hwnd, expectedPid, 0x0D, 0x1C);
    }
    public static bool PressF8(IntPtr hwnd, uint expectedPid) {
        return PressKey(hwnd, expectedPid, 0x77, 0x42);
    }
}

// Independent DXGI probe. Unused base methods reserve their COM slots only.
// 独立枚举本地显卡，不请求软件渲染，不输出设备信息。
public static class NemesGraphics {
    [ComImport, Guid("770aae78-f26f-4dba-a829-253c83d1b387"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IDXGIFactory1 {
        void SetPrivateData(); void SetPrivateDataInterface(); void GetPrivateData(); void GetParent();
        void EnumAdapters(); void MakeWindowAssociation(); void GetWindowAssociation();
        void CreateSwapChain(); void CreateSoftwareAdapter();
        [PreserveSig] int EnumAdapters1(uint index, out IDXGIAdapter1 adapter);
    }
    [ComImport, Guid("29038f61-3839-4626-91fd-086879011a05"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IDXGIAdapter1 {
        void SetPrivateData(); void SetPrivateDataInterface(); void GetPrivateData(); void GetParent();
        void EnumOutputs(); void GetDesc(); void CheckInterfaceSupport();
        [PreserveSig] int GetDesc1(out AdapterDescription description);
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct AdapterDescription {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Name;
        public uint Vendor, Device, Subsystem, Revision;
        public UIntPtr VideoMemory, SystemMemory, SharedMemory;
        public long Luid;
        public uint Flags;
    }
    [DllImport("dxgi.dll", ExactSpelling = true)]
    private static extern int CreateDXGIFactory1(ref Guid iid, out IDXGIFactory1 factory);
    [DllImport("d3d11.dll", ExactSpelling = true)]
    private static extern int D3D11CreateDevice(IDXGIAdapter1 adapter, uint driverType,
        IntPtr software, uint flags, [In] uint[] levels, uint count, uint sdkVersion,
        IntPtr device, out uint selectedLevel, IntPtr context);
    public static bool HasHardwareDevice() {
        Guid iid = typeof(IDXGIFactory1).GUID;
        IDXGIFactory1 factory;
        // A noninteractive session may not have access to DXGI at all.
        if (CreateDXGIFactory1(ref iid, out factory) < 0) return false;
        try {
            uint[] levels = { 0xB100, 0xB000, 0xA100 }; // 11.1, 11.0, 10.1
            const uint Remote = 1, Software = 2, BgraSupport = 0x20, SdkVersion = 7;
            for (uint i = 0; ; i++) {
                IDXGIAdapter1 adapter;
                if (factory.EnumAdapters1(i, out adapter) < 0) return false;
                try {
                    AdapterDescription desc;
                    if (adapter.GetDesc1(out desc) < 0) return false;
                    // Stop before GPUI could select a remote or software adapter (including Basic Render).
                    if ((desc.Flags & (Remote | Software)) != 0 ||
                        (desc.Vendor == 0x1414 && desc.Device == 0x008C)) return false;
                    // An explicit adapter requires D3D_DRIVER_TYPE_UNKNOWN. Query capabilities only.
                    uint level;
                    int hr = D3D11CreateDevice(adapter, 0, IntPtr.Zero, BgraSupport, levels, (uint)levels.Length,
                        SdkVersion, IntPtr.Zero, out level, IntPtr.Zero);
                    if (hr >= 0 && level >= 0xA100) return true;
                } finally { Marshal.ReleaseComObject(adapter); }
            }
        } finally { Marshal.ReleaseComObject(factory); }
    }
}
'@
    $hasHardwareDevice=[NemesGraphics]::HasHardwareDevice()
    Write-Host "Local D3D11 hardware (10.1+) / 本地硬件图形支持 $hasHardwareDevice"
    Write-Host "Interactive desktop / 交互桌面 $([Environment]::UserInteractive)"
}

function Test-NativeScanProcesses([Diagnostics.Process]$Run, [long]$Before) {
    # Wait for the audit provider to flush and correlate by PID. The image
    # can be recorded under a different volume prefix than the launch path.
    $seen=$false
    $imageSeen=$false
    $pidSeen=$false
    $filter="*[System[(EventID=4688) and (EventRecordID > $before)]]"
    for ($attempt=0;$attempt -lt 12;$attempt++) {
        Start-Sleep -Milliseconds 500
        $records=@(Get-WinEvent -LogName Security -FilterXPath $filter -MaxEvents 2000 -ErrorAction SilentlyContinue)
        Assert-Test ($records.Count -lt 2000) 'process audit window was not truncated'
        foreach ($record in $records) {
            $fields=@{}
            foreach ($field in ([xml]$record.ToXml()).Event.EventData.Data) { $fields[$field.Name]=$field.InnerText }
            $sameImage=[IO.Path]::GetFileName($fields.NewProcessName) -eq [IO.Path]::GetFileName($exe)
            $samePid=[Convert]::ToInt64($fields.NewProcessId,16) -eq $run.Id
            if ($sameImage) { $imageSeen=$true }
            if ($samePid) { $pidSeen=$true }
            if ($sameImage -and $samePid) { $seen=$true }
            Assert-Test ([Convert]::ToInt64($fields.ProcessId,16) -ne $run.Id -and
                $fields.ParentProcessName -ne $exe) 'the native scanner must not start child processes'
        }
        if ($seen -and $attempt -ge 3) { break }
    }
    Assert-Test $seen "Security 4688 captured the native scanner (records=$($records.Count), image=$imageSeen, pid=$pidSeen)"
    Write-Host 'PASS  Native scan ran with empty search paths and no child processes / 原生 EXE 扫描阶段未启动子进程'
}

function Get-NewReportFolder([string]$Destination, [string[]]$Prior, [switch]$AllowMissing) {
    $dirs=@([IO.Directory]::GetDirectories($Destination,'NemesIIS-*') | Where-Object { $_ -notin $Prior })
    if ($AllowMissing -and !$dirs.Count) { return }
    Assert-Test ($dirs.Count -eq 1) 'exactly one new result directory'
    return $dirs[0]
}

function Assert-NoGuiExport([string[]]$Prior) {
    $entries=[IO.Directory]::GetFileSystemEntries($exeFolder)
    Assert-Test ($entries.Count -eq (1 + $Prior.Count) -and $entries -contains $exe -and
        !@($Prior | Where-Object { $_ -notin $entries }).Count -and
        [IO.Directory]::GetFileSystemEntries($working).Count -eq 0) 'no GUI report files or directories before explicit export'
}

function Test-GuiReport([Diagnostics.Process]$App, [IntPtr]$Window, [bool]$Compat, [string[]]$Prior, [long]$Before) {
    $completedBy=[datetimeoffset]::UtcNow
    Assert-NoGuiExport $Prior
    if ($Compat) {
        Assert-Test ([NemesWindow]::CheckFolderButton($Window,$App.Id,$false)) 'Win32 folder button stays disabled for an in-memory result'
        Assert-Test ([NemesWindow]::CheckSaveAsButton($Window,$App.Id,$true)) 'Save report as is available before the first export'
        # Open and cancel the picker even if this runner has no missing updates.
        # 无论有无缺项，均进入选包窗口并取消，禁止确认下载。
        Assert-Test ([NemesWindow]::CheckDownloadButton($Window,$App.Id,$true)) 'Win32 enables manual package selection on every scan result'
        Assert-Test ([NemesWindow]::CheckPackageControls($Window,$App.Id)) 'Open packages and Manual install available before export, copy actions hidden'
        Assert-Test ([NemesWindow]::CancelPackageSelection($Window,$App.Id,$os.BuildNumber)) 'picker shows offline baseline, optional WSUS lookup and recommended build without querying on open or selection'
        Assert-Test ([NemesWindow]::CheckSavedRegistration($Window,$App.Id)) 'registration survives scanning and resets on edits to an applied host, port or protocol'
        Assert-Test ([NemesWindow]::SetWsus($Window,$App.Id,$true)) 'the saved registration opt-out survives reopening and can be cleared on results'
        Assert-Test ([NemesWindow]::CheckDownloadButton($Window,$App.Id,$true)) 'clearing the address keeps the download button enabled'
        Assert-Test ([NemesWindow]::CancelAddressPrompt($Window,$App.Id)) 'Download asks for a missing address and respects Cancel on results'
        Assert-Test ([NemesWindow]::SetWsus($Window,$App.Id,$false)) 'Win32 can repeat the local registration check and reapply the address after scanning'
        Write-Host 'PASS  WSUS registration defaults on after Clear, honors opt-out and resets on edits to an applied address / 清空后重新录入默认勾选登记，可取消。变更已应用地址时撤销，未联网'
        Assert-Test ([NemesWindow]::CheckDownloadButton($Window,$App.Id,$true)) 'the download button stays enabled after address changes'
        Assert-Test ([NemesWindow]::HasTripleResult($Window,$App.Id)) 'canceling selection and editing the address preserve scan results'
        Assert-Test (((Get-UpdatePolicySnapshot) -join '|') -ceq $updatePolicy) 'address edits after scanning preserve update policy'
        Assert-NoGuiExport $Prior
    }

    # Audit only the scan. The explicit report action may launch a registered browser.
    # 在点击按钮前核对扫描阶段的子进程。用户请求查看报告后，系统可能启动浏览器。
    if ($Before) { Test-NativeScanProcesses $App $Before }
    else { Start-Sleep -Seconds 1 }
    Assert-NoGuiExport $Prior
    if ($Compat) {
        Assert-Test ([NemesWindow]::CheckReportButton($Window,$App.Id,$true)) 'click the enabled Win32 Generate and view report button'
    } else {
        # GPUI draws its own controls without child HWNDs.
        Assert-Test ([NemesWindow]::PressF8($Window,$App.Id)) 'invoke Generate and view report via F8 in GPUI'
    }
    # Wait for all three files and let the app handle the shell response. No browser is required.
    # 等待报告写入完成，留出处理打开请求的时间。测试机无需安装默认浏览器。
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $ready=$false
    while (!$App.HasExited -and $timer.Elapsed.TotalSeconds -lt 30) {
        $folder=Get-NewReportFolder $exeFolder $Prior -AllowMissing
        if ($folder -and [IO.File]::Exists((Join-Path $folder 'report.html')) -and
            [IO.File]::Exists((Join-Path $folder 'result.json')) -and [IO.File]::Exists((Join-Path $folder 'summary.csv')) -and
            (!$Compat -or [NemesWindow]::CheckFolderButton($Window,$App.Id,$true))) {
            $ready=$true
            break
        }
        Start-Sleep -Milliseconds 200
    }
    Assert-Test $ready 'report action publishes all three files in one new folder and enables the Win32 folder button'
    Start-Sleep -Seconds 1
    try { $scan=[IO.File]::ReadAllText((Join-Path $folder 'result.json')) | ConvertFrom-Json }
    catch { throw 'Unable to parse the exported GUI scan JSON' }
    Assert-Test ($scan.FinishedUtc -and ([datetimeoffset]$scan.FinishedUtc) -le $completedBy.AddMilliseconds(100)) 'editing the address and exporting use the already completed scan'
    if ($Compat) {
        $fix=$scan.Decision.RemediationVerdict
        $intrusion=$scan.Decision.IntrusionVerdict
        Assert-Test ([NemesWindow]::VerdictMatches($Window,$App.Id,44,$fix.Zh,$fix.En,$fix.State)) 'first Win32 banner uses the remediation text and color from the report'
        Assert-Test ([NemesWindow]::VerdictMatches($Window,$App.Id,45,$intrusion.Zh,$intrusion.En,$intrusion.State)) 'second Win32 banner uses the independent intrusion text and color'
        $rows=$scan.Remediation
        Assert-Test ($null -ne $rows -and [NemesWindow]::SelectPatchTab($Window,$App.Id,$true,$rows.Count)) 'Remediation shows only the rows present in the exported scan'
        for ($i=0; $i -lt $rows.Count; $i++) {
            $row=$rows[$i]
            $cached=$row.PSObject.Properties['CachedPackage'] -and $row.CachedPackage -and
                $row.CachedPackage.PSObject.Properties['State'] -and $row.CachedPackage.State -cin 'CACHED','VERIFIED'
            Assert-Test ([NemesWindow]::CheckPatchRow($Window,$App.Id,$i,$rows.Count,$row.KB,[string]$row.Components,[string]$row.EvidenceKB,$row.State,$cached,[bool]$row.Prerequisite,[bool]$row.Recommended)) "Remediation row $i matches the KB, components, evidence, download and copy actions"
        }
        Assert-Test ([NemesWindow]::SelectPatchTab($Window,$App.Id,$false,0)) 'returning to Overview hides and disables all per-KB actions'
        Write-Host "PASS  Win32 remediation actions match scan / 修复方案逐项核对通过，未触发下载  rows=$($rows.Count)"
        Assert-Test ([NemesWindow]::CheckDownloadButton($Window,$App.Id,$true)) 'manual package selection remains available after report export'
        Assert-Test ([NemesWindow]::CheckPackageControls($Window,$App.Id)) 'exporting a report does not enable copy actions'
        Assert-Test ([NemesWindow]::CancelPackageSelection($Window,$App.Id,$os.BuildNumber)) 'open and cancel manual selection with the local system recommended after export'
        Assert-Test ([NemesWindow]::CheckFolderButton($Window,$App.Id,$true)) 'canceling selection preserves the exported report'
        Assert-Test ([NemesWindow]::CheckSaveAsButton($Window,$App.Id,$true)) 'exporting preserves the separate Save report as action'
        Assert-Test (((Get-UpdatePolicySnapshot) -join '|') -ceq $updatePolicy) 'canceling package selection preserves update policy'
        Assert-NoGuiExport (@($Prior) + @($folder))
        Write-Host "PASS  Independent WSUS download button / WSUS 独立下载按钮  enabled=True  state=$($scan.Downloads.State)"
    }
    $App.Refresh()
    Assert-Test (!$App.HasExited -and $App.MainWindowHandle -eq $Window -and
        $App.MainWindowTitle -ceq "NemesIIS Local | Result $($scan.Decision.ExitCode)") 'report action preserves the result window and verdict'
    $html=[IO.File]::ReadAllText((Join-Path $folder 'report.html'))
    $when=([datetimeoffset]$scan.StartUtc).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss',[cultureinfo]::InvariantCulture)
    Assert-Test ($html.Contains("<time>$when UTC") -and $html.TrimEnd().EndsWith('</html>')) 'complete HTML belongs to this scan'
    Write-Host 'PASS  GUI kept results in memory and exported all three files on request / 图形窗口仅在用户请求后导出本次扫描的三份报告'
}

function Wait-GuiResult([Diagnostics.Process]$App, [string[]]$Prior, [long]$Before, [string[]]$StartupCsv) {
    # Keep the process handle open to retain ExitCode on Windows PowerShell 5.1.
    # 等待本次启动的窗口显示结果，再发出正常关闭请求并核对退出码。
    $null=$App.Handle
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $seenWindow=$false
    $checkedBusy=$false
    $requestedUtc=$null
    try {
        while ($timer.Elapsed.TotalSeconds -lt 420) {
            $App.Refresh()
            if ($App.HasExited) { throw "GUI exited before displaying a result (exit=$($App.ExitCode))" }
            if (!$requestedUtc -and $timer.Elapsed.TotalSeconds -gt 60) { throw 'GUI did not reach Ready' }
            if ($App.MainWindowHandle -ne [IntPtr]::Zero) {
                $seenWindow=$true
                $title=$App.MainWindowTitle
                if ($title -clike 'NemesIIS Local | Error*') { throw $title }
                if (!$requestedUtc -and $title -ceq 'NemesIIS Local | Ready') {
                    $window=$App.MainWindowHandle
                    $class=[Text.StringBuilder]::new(128)
                    $length=[NemesWindow]::GetClassName($window,$class,$class.Capacity)
                    Assert-Test ($length -gt 0 -and $class.ToString() -cin 'Zed::Window','NemesIISLocalCompat') 'recognized GPUI or Win32 main window'
                    Write-Host "GUI window / 窗口类型 $class"
                    # GPUI initialization can still fail on a hardware-capable desktop.
                    # 无硬件时必须直接进入兼容窗口。有硬件但界面初始化失败时允许回退。
                    if (!$hasHardwareDevice) {
                        Assert-Test ($class.ToString() -ceq 'NemesIISLocalCompat') 'without a local hardware adapter the GUI must use the Win32 window'
                    }
                    $compat=($class.ToString() -ceq 'NemesIISLocalCompat')
                    if ($compat) {
                        Assert-Test ([NemesWindow]::HasSingleStartButton($window,$App.Id)) 'Win32 has a single enabled Start scan button'
                        Assert-Test ([NemesWindow]::CheckReportButton($window,$App.Id,$false)) 'Win32 report button is disabled before scanning'
                        Assert-Test ([NemesWindow]::CheckSaveAsButton($window,$App.Id,$false)) 'Save report as is visible and disabled before scanning'
                        Assert-Test ([NemesWindow]::CheckFolderButton($window,$App.Id,$false)) 'Win32 folder button is disabled before scanning'
                        Assert-Test ([NemesWindow]::CheckDownloadButton($window,$App.Id,$true)) 'Win32 download button is enabled before scanning or entering an address'
                        Assert-Test ([NemesWindow]::CheckPackageControls($window,$App.Id)) 'Open packages and Manual install are available before scanning, copy actions hidden'
                        $defaultCsv=Join-Path $exeFolder 'oss-packages.csv'
                        if ($StartupCsv -contains $defaultCsv) {
                            Assert-Test ([NemesWindow]::CheckStartupCsv($window,$App.Id,$defaultCsv,$os.BuildNumber)) 'Win32 loads oss-packages.csv, offers the local MSU, and can clear the source'
                            Write-Host 'PASS  Startup CSV matched before scanning / 启动时自动加载 oss-packages.csv，扫描前已匹配本机补丁'
                        } else {
                            Assert-Test ([NemesWindow]::IsOffline($window)) 'without oss-packages.csv the GUI starts offline even with one other valid CSV'
                        }
                        Assert-Test ([NemesWindow]::ReadManualGuide($window,$App.Id)) 'read-only CAB and MSU manual instructions open before any WSUS setup'
                        Write-Host 'PASS  Offline CAB and MSU guide / 下载前可查看手动安装步骤'
                        Assert-Test ([NemesWindow]::CancelAddressPrompt($window,$App.Id)) 'Download opens address entry and Cancel leaves the address empty'
                        Assert-Test ([NemesWindow]::CheckOssSettings($window,$App.Id,(Join-Path $scratch 'oss-ui.csv'))) 'OSS and WSUS tabs keep independent fields, validate the local CSV, apply and clear'
                        foreach ($path in $StartupCsv) {
                            Assert-Test ([IO.File]::Exists($path)) 'Clear preserves user-owned CSV files'
                            [IO.File]::Delete($path)
                        }
                        Write-Host 'PASS  OSS first, shared CSV, reload and source isolation / 默认 OSS、跨系统清单重读与 WSUS 切换通过，未联网'
                        if ($StartupCsv -contains $defaultCsv) {
                            Assert-Test ([NemesWindow]::CheckWsusList($window,$App.Id,$exeFolder)) 'WSUS IDC selection and manual IP edits preserve the read-only shared list'
                            Write-Host 'PASS  Read-only WSUS IDC mapping / 机房地址回填和手工修改通过，未改写列表，未联网'
                        }
                        Assert-Test ([NemesWindow]::SetWsus($window,$App.Id,$false)) 'verify address defaults, automatic local WSUS preflight and nine read-only registration fields'
                        Write-Host 'PASS  WSUS local precheck and nine registration fields / 本机登记预检、九项来源和只读状态验证通过，未联网'
                        Assert-Test ([NemesWindow]::CheckDownloadButton($window,$App.Id,$true)) 'configured WSUS enables selection before scanning'
                        Assert-Test ([NemesWindow]::CancelPackageSelection($window,$App.Id,$os.BuildNumber)) 'recommend the local Windows Server build and select a KB before scanning, then cancel without a transfer'
                        Assert-Test ([NemesWindow]::CheckPackageControls($window,$App.Id)) 'canceling package selection leaves copy actions hidden and disabled'
                        Write-Host 'PASS  Full CAB preferred, MSU fallback shown, selection canceled / 已显示优先完整 CAB、仅有 MSU 时下载 MSU。取消后未下载或安装，未改动剪贴板'
                        Assert-Test ([NemesWindow]::CheckReportButton($window,$App.Id,$false)) 'a canceled download creates no scan result'
                        Assert-Test (((Get-UpdatePolicySnapshot) -join '|') -ceq $updatePolicy) 'the WSUS dialog preserves update policy'
                        Write-Host 'PASS  WSUS three-row editor, HTTP 8530 default, custom port retained and manual selection before scan / WSUS 三行输入、默认 HTTP 8530、自定义端口回填和扫描前选包'
                        Write-Host 'PASS  WSUS binding warnings and HTTPS 8531 / HTTP 8530 selection / 协议端口提醒、手动切换和例外重置，未联网'
                        Write-Host "PASS  Local build $($os.BuildNumber) recommended, HTTP 8530 default and HTTPS options reset / 本机推荐、HTTP 8530 默认值与 HTTPS 选项复位，未联网"
                        $click=$false
                        foreach ($days in 30,90,7,14,30) {
                            Assert-Test ([NemesWindow]::CheckDaysButton($window,$App.Id,$click,"回溯 / Days $days")) "Win32 lookback button shows $days days"
                            $click=$true
                        }
                        Write-Host 'PASS  Win32 Days button / 兼容窗口回溯按钮 30 -> 90 -> 7 -> 14 -> 30'
                        Assert-Test ([NemesWindow]::CheckLogTab($window,$App.Id,$false)) 'Win32 offers log selection without starting a scan'
                    }
                    # Previous scenarios leave their own report folders beside this same EXE.
                    # 保留前序场景报告。等待两秒，确认界面保持待命且未生成新文件或目录。
                    for ($i=0; $i -lt 5; $i++) {
                        Start-Sleep -Milliseconds 400
                        $App.Refresh()
                        Assert-Test (!$App.HasExited -and $App.MainWindowHandle -eq $window -and
                            $App.MainWindowTitle -ceq 'NemesIIS Local | Ready') 'GUI remains ready before user input'
                        Assert-NoGuiExport $Prior
                    }
                    Write-Host 'PASS  GUI waits for Start scan / 图形窗口等待开始扫描，未生成报告'
                    $requestedUtc=[datetimeoffset]::UtcNow
                    Assert-Test ([NemesWindow]::PressEnter($window,$App.Id)) 'send Enter to the Start scan window'
                } elseif ($requestedUtc -and $title -ceq 'NemesIIS Local | Ready' -and
                        [datetimeoffset]::UtcNow -gt $requestedUtc.AddSeconds(30)) {
                    throw 'GUI remained idle after Enter'
                } elseif ($title -clike 'NemesIIS Local | Scanning*') {
                    if (!$requestedUtc) { throw 'GUI started scanning before user input' }
                    if ($compat -and !$checkedBusy) {
                        $checkedBusy=[NemesWindow]::CheckDownloadButton($window,$App.Id,$false)
                        # The scan may have completed while we were checking the control.
                        $App.Refresh()
                        Assert-Test ($checkedBusy -or $App.MainWindowTitle -cnotlike 'NemesIIS Local | Scanning*') 'Win32 blocks duplicate actions during the active scan'
                    }
                    Assert-NoGuiExport $Prior
                } elseif ($title -cmatch '^NemesIIS Local \| Result ([012456])$') {
                    $code=[int]$Matches[1]
                    Assert-Test ($requestedUtc -and $App.MainWindowHandle -eq $window) 'same GUI window displays a result after Start scan'
                    if ($compat) {
                        Assert-Test ([NemesWindow]::HasTripleResult($window,$App.Id)) 'Win32 shows remediation above intrusion, all three CVEs and the host KB plan'
                        Assert-Test ([NemesWindow]::CheckLogTab($window,$App.Id,$true)) 'Win32 log analysis and return to unchanged scan results'
                        Write-Host 'PASS  Win32 log analysis, three CVEs and overall verdict / 兼容窗口展示日志分析、三个漏洞及综合结论'
                    }
                    Test-GuiReport $App $window $compat $Prior $Before
                    Assert-Test ($App.CloseMainWindow()) 'GUI accepted a normal close request'
                    Assert-Test ($App.WaitForExit(20000)) 'GUI exited after closing the main window'
                    Assert-Test ($App.ExitCode -eq $code) 'GUI result agrees with process exit code'
                    Write-Host "PASS  GUI started via Enter, result=$code, normal close / 回车开始扫描并正常关闭"
                    return $requestedUtc
                }
            }
            Start-Sleep -Milliseconds 400
        }
        throw "Timed out waiting for the GUI result (window seen=$seenWindow)"
    } finally {
        # Only clean up the failed test's own process, never another desktop application.
        if (!$App.HasExited) {
            [void]$App.CloseMainWindow()
            if (!$App.WaitForExit(5000)) { $App.Kill() }
        }
    }
}

function Assert-English([string]$Value, [string]$Field) {
    Assert-Test (![string]::IsNullOrWhiteSpace($Value) -and $Value -notmatch '[\u3400-\u9fff]') "$Field translated into English"
}

function Test-HostPlan($Report, $Csv, [string]$Overview) {
    Assert-Test (((Get-UpdatePolicySnapshot) -join '|') -ceq $updatePolicy) 'the client preserves update policy'
    $downloads=$Report.Downloads
    Assert-Test (!$downloads.Server -and !$downloads.Directory -and $downloads.State -ceq $Report.SummaryEn.DownloadState -and
        $Csv.下载状态 -ceq $downloads.State -and $Csv.EN_DownloadState -ceq $downloads.State) 'offline results agree in JSON and CSV with no WSUS request or published files'
    if ($Standalone -and $Report.Engine -ceq 'Rust') {
        $planned=@($downloads.Items | Where-Object { $_.State -ceq 'PLANNED' }).Count -gt 0
        Assert-Test ($downloads.State -cin 'PLANNED','NOT_NEEDED','READY','REVIEW','INCOMPLETE' -and
            ($downloads.State -ceq 'PLANNED') -eq $planned) 'GUI computes local package eligibility without downloading'
        foreach ($item in $downloads.Items) {
            Assert-Test ($item.State -cin 'PLANNED','INSTALLED','REVIEW','PENDING','UNSUPPORTED','BLOCKED' -and
                !$item.File -and !$item.SHA256) 'only local evidence is recorded before an explicit download'
        }
    } else {
        Assert-Test ($downloads.State -ceq 'OFFLINE' -and !$downloads.Items.Count) 'PowerShell and CLI with no WSUS address stay offline'
    }
    $plan=$Report.Decision.Plan
    $keys=@{常规补丁组合='KBs'; 常规补丁数量='Count'; 已安装KB='CoveredKBs'
        需补装KB='MissingKBs'; 需补装数量='MissingCount'; 待核实KB='UnverifiedKBs'}
    foreach ($zh in $keys.Keys) {
        $field=$keys[$zh]
        $name=if ($field -eq 'KBs') { 'StandardKBs' } elseif ($field -eq 'Count') { 'StandardKBCount' } else { $field }
        Assert-Test ($plan.PSObject.Properties[$field] -and $Report.SummaryEn.PSObject.Properties[$name] -and
            $Report.Summary.PSObject.Properties[$zh] -and $Report.Summary.$zh -ceq $plan.$field -and
            $Report.SummaryEn.$name -ceq $plan.$field -and $Csv.$zh -ceq [string]$plan.$field -and
            $Csv.('EN_'+$name) -ceq [string]$plan.$field) "$field in the host decision, JSON summary and CSV"
    }
    foreach ($heading in '本机适用 / Applicable KBs','已安装 / Installed KBs','需补装 / Missing KBs','待核实 / Unverified KBs') {
        Assert-Test ($Overview.Contains($heading)) "first screen shows $heading"
    }
    foreach ($list in $plan.KBs,$plan.CoveredKBs,$plan.MissingKBs,$plan.UnverifiedKBs) {
        if ($list) { Assert-Test ($Overview.Contains($list)) 'first screen lists actual package IDs for this host' }
    }
    # Both CI images need HTTP.sys assessment regardless of IIS. A single
    # cumulative OS package covers both OS advisories when IIS applies.
    $expected=@($Report.Baseline.KBs)
    $osCheck=if ($Report.IISBaseline) { $Report.Decision.IIS } else { $Report.Decision.HttpSys }
    $windowsTarget=if ($Report.IISBaseline) { $Report.IISBaseline.KBs[0] } else { $osCheck.TargetKB }
    $expected+=$windowsTarget
    Assert-Test ($plan.KBs -ceq ($expected -join ', ')) 'the plan includes only applicable server updates'
    if ($null -ne $plan.Count) {
        Assert-Test ($plan.Count -eq $expected.Count) 'applicable KB count matches the host'
    }
    $missing=@($plan.MissingKBs -split ', ' | Where-Object { $_ })
    if ($plan.UnverifiedKBs -or $null -eq $plan.Count) {
        Assert-Test ($null -eq $plan.MissingCount) 'unknown coverage cannot be displayed as zero missing updates'
    } else {
        Assert-Test ($plan.MissingCount -eq $missing.Count) 'confirmed missing count matches the missing KB list'
    }
    $covered=@($plan.CoveredKBs -split ', ' | Where-Object { $_ })
    $unverified=@($plan.UnverifiedKBs -split ', ' | Where-Object { $_ })
    Assert-Test (($covered.Count + $missing.Count + $unverified.Count) -eq $expected.Count) 'each applicable server package has a single outcome'
    $osRows=if ($Report.IISBaseline) { $Report.IISUpdates } else { $Report.HttpSysUpdates }
    foreach ($row in @($Report.Updates)+@($osRows)) {
        $reliable=(!$row.Incomplete -and !$row.EvidenceConflict)
        $target=if ($row.KB -in $Report.Baseline.KBs) { $row.KB } else { $windowsTarget }
        $old=if ($target -eq $windowsTarget) { $osCheck.PatchState -eq 'VULNERABLE_UNPATCHED' }
            else { $Report.Disk.State -contains 'OLD' }
        if ($reliable -and $row.Found -and $row.CurrentState -eq 'INSTALLED' -and
            (!$row.Hotpatch -or $osCheck.Restart -eq 'NOT_REQUIRED')) {
            Assert-Test ($row.EvidenceKB -cin $covered -and $target -cnotin $missing) 'installed package identity retained without a duplicate missing KB'
        } elseif ($reliable -and $row.Found -eq $false -and $old) {
            Assert-Test ($target -cin $missing) 'missing update requires outdated components and conclusive inventory evidence'
        } else {
            Assert-Test ($target -cin $unverified) 'unconfirmed update remains visible for review'
        }
    }
}

function Test-CveResults($Report, $Csv, [string]$Overview) {
    # Check each column against its own evidence. A missing W3C log cannot change IIS applicability.
    # 分别核对三个漏洞的证据与显示结果，不能根据日志是否存在推断 IIS 适用性。
    $d=$Report.Decision
    $checks=[ordered]@{Framework='CVE-2026-142748'; IIS='CVE-2026-105519'; HttpSys='CVE-2026-145705'}
    Assert-Test ($Report.CVEs.Count -eq 3 -and $Report.CVE -ceq $checks.Framework) 'three CVEs and original .NET identifier'
    foreach ($key in $checks.Keys) {
        $id=$checks[$key]
        $check=$d.$key
        Assert-Test ($Report.CVEs -ccontains $id -and $check.CVE -ceq $id -and $Overview.Contains($id)) "$id in JSON and the first-screen results"
        $start=$Overview.IndexOf($id)
        $end=$Overview.IndexOf('</a>', $start)
        Assert-Test ($end -gt $start) "$id has an overview link"
        $card=$Overview.Substring($start,$end-$start)
        Assert-Test ($check.PatchState -cin 'PATCHED','VULNERABLE_UNPATCHED','PATCHED_PENDING_RESTART','PATCHED_STALE_WORKER','UNKNOWN','NOT_APPLICABLE') "$id patch code"
        Assert-Test ($check.Restart -cin 'VERIFIED','PENDING','UNKNOWN','NOT_APPLICABLE','NOT_REQUIRED') "$id restart code"
        foreach ($field in 'PatchState','Restart','IncidentState','CoverageState') {
            $zh=$check.($field+'Zh')
            $en=$check.($field+'En')
            Assert-English $en "$id $field"
            Assert-Test ($zh -match '[\u3400-\u9fff]' -and $card.Contains([Net.WebUtility]::HtmlEncode($zh)) -and
                $card.Contains([Net.WebUtility]::HtmlEncode($en)) -and $card.Contains($check.$field)) "$id bilingual $field on first screen"
        }
        Assert-Test ($check.Advice -match '[\u3400-\u9fff]') "$id Chinese advice"
        Assert-English $check.AdviceEn "$id advice"
        Assert-English $check.ResponseEn "$id next step"
        Assert-Test ($check.ResponseZh -match '[\u3400-\u9fff]' -and $check.Blocked -le $check.RequestCount) "$id advice and bounded blocks"
        Assert-English $check.IncidentAdviceEn "$id investigation advice"
        Assert-Test ($check.IncidentAdvice -match '[\u3400-\u9fff]') "$id Chinese investigation advice"
        $fields=@{CVE=$id; PatchState=$check.PatchState; Restart=$check.Restart; Advice=$check.AdviceEn
            IncidentState=$check.IncidentState; CoverageState=$check.CoverageState; IncidentAdvice=$check.IncidentAdviceEn
            RequestCount=$check.RequestCount; CorrelationCount=$check.CorrelationCount; FollowOnCount=$check.FollowOnCount
            ApplicableKBs=$check.ApplicableKBs; EvidenceKBs=$check.EvidenceKBs; Minimum=$check.Minimum; ObservedVersion=$check.Version}
        foreach ($field in $fields.Keys) {
            $name=$key+$field
            Assert-Test ($Report.SummaryEn.$name -ceq $fields[$field] -and
                $Csv.('EN_'+$name) -ceq [string]$fields[$field]) "$id $field in both JSON and CSV"
        }
    }
    Assert-Test ($d.Framework.PatchState -ceq $d.PatchState -and $d.Framework.Restart -ceq $Report.Restart) 'original patch/reboot fields stay scoped to .NET'
    Assert-Test ($Report.UBR -eq $osRevision) 'UBR matches the live server registry'
    $kb=if ($os.BuildNumber -eq '20348') { 'KB5143584' } else { 'KB5143580' }
    $httpKB=if ($os.BuildNumber -eq '20348') { 'KB5133464' } else { 'KB5134635' }
    Assert-Test ($Report.HttpSysScope -ceq 'APPLICABLE' -and $Report.HttpSysBaseline.KBs[0] -ceq $httpKB -and
        $d.HttpSys.ApplicableKBs -ceq $httpKB -and $Report.HttpSysUpdates.Count -eq 1 -and
        $Report.HttpSysUpdates[0].KB -ceq $httpKB -and $Report.HttpSysBaseline.TargetKB -ceq $kb -and
        $d.HttpSys.TargetKB -in $kb,$httpKB) 'HTTP.sys original baseline and approved OOB are independent of W3SVC'
    if ($d.HttpSys.PatchState -eq 'PATCHED') {
        $httpRow=$Report.HttpSysUpdates[0]
        Assert-Test ($httpRow.Found -and !$httpRow.Incomplete -and !$httpRow.EvidenceConflict -and
            (($httpRow.Hotpatch -and $d.HttpSys.Restart -eq 'NOT_REQUIRED' -and $d.HttpSys.Version -eq $d.HttpSys.Minimum) -or
             (!$httpRow.Hotpatch -and $d.HttpSys.Restart -eq 'VERIFIED' -and $httpRow.BootRelation -eq 'BEFORE_BOOT' -and
             [version]$d.HttpSys.Version -ge [version]$d.HttpSys.Minimum))) 'HTTP.sys activation, installation and running version agree'
    }
    Test-HostPlan $Report $Csv $Overview
    if (Test-VerifiedWebAbsence $Report) {
        Write-Host "Web Server absent. WebServerFeatureInstalled=$($Report.WebServerFeatureInstalled) W3CState=$($Report.W3CState) IISRestart=$($Report.IISRestart)"
        Assert-Test ($Report.PSObject.Properties['IISBaseline'] -and $null -eq $Report.IISBaseline -and
            $Report.IISUpdates -is [array] -and $Report.IISUpdates.Count -eq 0) 'no IIS baseline or IIS update lookup without the Web service'
        Assert-Test ($d.IIS.PatchState -ceq 'NOT_APPLICABLE' -and $d.IIS.Restart -ceq 'NOT_APPLICABLE' -and
            $Report.IISRestart -ceq 'NOT_APPLICABLE') 'absent Web Server requires no IIS-specific reboot'
        Assert-Test ($d.IIS.ApplicableKBs -ceq '' -and $d.IIS.EvidenceKBs -ceq '') 'absent IIS contributes no baseline'
        Assert-Test ($d.Plan.Count -eq 2 -and $d.Plan.KBs -ceq "$($Report.Baseline.KBs[0]), $($d.HttpSys.TargetKB)") 'one Framework and one HTTP.sys package without IIS'
    } elseif ($Report.WebServiceInstalled -eq $true) {
        Assert-Test ($d.IIS.Version -ceq "10.0.$($os.BuildNumber).$osRevision") 'IIS check uses the actual OS build and UBR'
        if ($os.BuildNumber -eq '20348') {
            # Independent DISM check on the runner. Never use the bridge KB number
            # or OS build as a substitute for the active servicing stack revision.
            $installedSSU = Get-WindowsPackage -Online -ErrorAction Stop | ForEach-Object {
                if ($_.PackageState -eq 'Installed' -and
                    $_.PackageName -match '^Package_for_ServicingStack(?:_\d+)?~31bf3856ad364e35~amd64~~20348\.(\d+)\.\d+\.\d+$') {
                    [int]$Matches[1]
                }
            } | Sort-Object -Descending | Select-Object -First 1
            Write-Host "Server 2022 SSU check  engine=$($Report.Engine) UBR=$osRevision DISM=$installedSSU CBS=$($Report.ServicingStackRevision)"
            Assert-Test ($installedSSU -gt 0 -and $Report.ServicingStackRevision -eq $installedSSU) 'installed SSU matches the live DISM package inventory'
        }
        $minimum=if ($os.BuildNumber -eq '20348') { '10.0.20348.6019' } else { '10.0.26100.34034' }
        Assert-Test ($Report.IISBaseline.Minimum -ceq $minimum -and $Report.IISBaseline.KBs.Count -eq 1 -and
            $Report.IISBaseline.KBs[0] -ceq $kb) 'server IIS baseline, distinct from Windows client and .NET updates'
        Assert-Test ($Report.IISUpdates.Count -eq 1 -and $Report.IISUpdates[0].KB -ceq $kb -and
            $Report.Updates.KB -notcontains $kb -and $d.Plan.Count -eq 2) 'separate .NET and Windows packages for the installed server'
        $row=$Report.IISUpdates[0]
        $hotpatch=($os.BuildNumber -eq '26100' -and $row.EvidenceKB -eq 'KB5143588')
        if ($hotpatch) { $minimum='10.0.26100.33922' }
        Assert-Test ($d.IIS.Minimum -ceq $minimum -and $d.IIS.ApplicableKBs -ceq $kb) 'only a registered hotpatch can change the IIS floor'
        Assert-Test ($d.IIS.PatchState -cnotin 'NOT_APPLICABLE','PATCHED_STALE_WORKER') 'IIS check applies independently of logging and .NET workers'
        $lowest=if ($os.BuildNumber -eq '20348') { 6019 } else { 33922 }
        if ($osRevision -lt $lowest -and !$row.Found -and !$row.Incomplete -and !$row.EvidenceConflict) {
            Assert-Test ($d.IIS.PatchState -ceq 'VULNERABLE_UNPATCHED' -and $d.ExitCode -in 1,5) 'old Windows IIS without a fix requires high or emergency priority'
        }
        if ($d.IIS.PatchState -eq 'PATCHED') {
            Assert-Test ($row.Found -and !$row.Incomplete -and !$row.EvidenceConflict -and
                $d.IIS.Restart -cin 'VERIFIED','NOT_REQUIRED') 'IIS pass requires installation and activation evidence'
            if ($hotpatch) {
                Assert-Test ($d.IIS.Restart -ceq 'NOT_REQUIRED' -and $osRevision -eq 33922) 'reboot waiver requires exact active hotpatch revision'
            } else {
                Assert-Test ($row.EvidenceKB -ceq $kb -and $row.BootRelation -ceq 'BEFORE_BOOT' -and
                    [version]$d.IIS.Version -ge [version]$minimum) 'regular update requires fixed OS version and subsequent boot'
            }
        }
        if ($d.ExitCode -eq 0) {
            Assert-Test ($d.Framework.PatchState -ceq 'PATCHED' -and $d.IIS.PatchState -ceq 'PATCHED') 'one patch alone cannot close both CVEs'
        }
    }
    Write-Host "PASS  .NET=$($d.Framework.PatchState)  IIS=$($d.IIS.PatchState)  HTTP.sys=$($d.HttpSys.PatchState)  overall=$($d.ExitCode) / 三项漏洞与综合结论"
}

function Test-ReportedStates($Report, $Csv, [string]$Overview) {
    # Check the four separate decisions against the published JSON, CSV and first screen.
    # 四项判定分别核对，不从综合等级反推补丁或入侵状态。
    $allowed=@{
        Component=@('FIXED','OLD','UNKNOWN','NOT_APPLICABLE')
        Runtime=@('FIXED','OLD','UNKNOWN','NO_WORKER','NOT_APPLICABLE')
        Incident=@('CORRELATED','MALICIOUS_FILE','REVIEW','ATTEMPT','BLOCKED','INCOMPLETE','NO_INDICATORS')
        Coverage=@('LIMITED','COMPLETE')
    }
    $d=$Report.Decision
    foreach ($name in $allowed.Keys) {
        $key=$name+'State'
        $description=$name+'Description'
        $code=$d.$key
        $zh=$d.($key+'Zh')
        $en=$d.($key+'En')
        Assert-Test ($code -cin $allowed[$name]) "$key code"
        Assert-English $en $description
        Assert-Test ($zh -match '[\u3400-\u9fff]' -and $zh -ceq $Report.LabelsZh.$key.$code -and
            $en -ceq $Report.LabelsEn.$key.$code) "$key bilingual labels"
        Assert-Test ($Report.SummaryEn.$key -ceq $code -and $Report.SummaryEn.$description -ceq $en -and
            $Csv.('EN_'+$key) -ceq $code -and $Csv.('EN_'+$description) -ceq $en) "$key in JSON and CSV"
        Assert-Test ($Overview.Contains(('data-state="{0}"' -f $code)) -and
            $Overview.Contains([Net.WebUtility]::HtmlEncode($zh)) -and
            $Overview.Contains([Net.WebUtility]::HtmlEncode($en))) "$key in first-screen results"
    }
    $findings=0
    foreach ($count in $Report.Counts.PSObject.Properties) {
        if ($count.Name -ne 'Inventory') { $findings+=$count.Value }
    }
    Assert-Test ($null -ne $Report.Counts.MaliciousFile -and $Report.Counts.MaliciousFile -ge 0 -and
        $Report.SummaryEn.MaliciousFileCount -eq $Report.Counts.MaliciousFile -and
        $Csv.EN_MaliciousFileCount -eq [string]$Report.Counts.MaliciousFile) 'malicious file counts in JSON and CSV'
    Assert-Test ($Report.SummaryEn.FindingCount -eq $findings -and $Csv.EN_FindingCount -eq [string]$findings) 'findings exclude inventory in both summaries'
    Assert-Test (($d.CoverageState -eq 'LIMITED') -eq ($Report.GapGuide.Count -gt 0)) 'coverage agrees with the reported gaps'
    # Compare each scan with its own evidence. Live events may arrive between the two runs.
    # 两次采集之间可能出现新事件，分别核对各自的入侵线索与判定。
    Assert-Test (($d.IncidentState -in 'INCOMPLETE','NO_INDICATORS') -eq ($findings -eq 0)) 'incident state agrees with finding counts'
    $correlated='CORRELATED' -in $d.Framework.IncidentState,$d.IIS.IncidentState
    if ($Report.Counts.Incident -or $Report.Counts.MaliciousFile -or $correlated) {
        Assert-Test ($d.ExitCode -eq 5 -and $d.IncidentState -in 'CORRELATED','MALICIOUS_FILE') 'incident evidence requires emergency review'
    }
    if ($Report.Disk.State -contains 'OLD') {
        Assert-Test ($d.ComponentState -eq 'OLD') 'the component decision retains outdated disk evidence'
    }
    if ($d.RuntimeState -eq 'FIXED') {
        Assert-Test ($Report.Workers.Count -gt 0 -and !@($Report.Workers | Where-Object State -ne 'FIXED').Count) 'fixed runtime requires worker evidence'
    }
    # Print aggregate counters only. Hosted images may have pre-existing audit events.
    # 只输出汇总数量。测试镜像可能已有审计事件，不在公开日志中记录主机证据。
    $summary=foreach ($kind in 'Account','Persistence','Defender','Request','Process','File','WebShell','MaliciousFile','Incident') {
        $n=$Report.Counts.$kind
        Assert-Test ($null -ne $n -and $n -ge 0) "$kind counter is present"
        if ($n -gt 0) { "$kind=$([long]$n)" }
    }
    if ($findings -gt 0) {
        $groupAdds=@($Report.Findings | Where-Object { $_.Kind -eq 'Account' -and $_.Rule -match '事件 (4728|4732|4756)$' }).Count
        $clears=@($Report.Findings | Where-Object { $_.Kind -eq 'Persistence' -and $_.Rule -match '事件 1102$' }).Count
        Write-Host "Review counts / 复核计数  $($summary -join ' ')  privilegedGroupAdds=$groupAdds  logClears=$clears"
    }
    if ($findings -gt 0 -and !$Report.Counts.Incident -and !$Report.Counts.MaliciousFile -and !$correlated) {
        $traceStates=@($d.Framework.IncidentState,$d.IIS.IncidentState,$d.HttpSys.IncidentState)
        $expected=if ($findings -ne $Report.Counts.Request -or 'REVIEW' -in $traceStates -or $Report.Hunt.Shared.Attempts) { 'REVIEW' }
            elseif ('BLOCKED' -in $traceStates -and 'ATTEMPT' -notin $traceStates -and $findings -eq $Report.Hunt.NewBlocked) { 'BLOCKED' }
            else { 'ATTEMPT' }
        Assert-Test ($d.IncidentState -ceq $expected) 'request-only and host findings are distinct'
    }
    Write-Host "Update status / 更新状态  patch=$($d.PatchState)  reboot=$($Report.Restart)"
    foreach ($row in @($Report.Updates)+@($Report.IISUpdates)) {
        Assert-Test ($row.KB -match '^KB[0-9]{7,8}$') 'numeric KB identity'
        foreach ($source in 'Qfe','Cbs') {
            $date=$row.($source+'Date')
            Assert-Test ($null -eq $date -or ($row.$source -and $date -is [string] -and $date -cmatch '^\d{4}-\d{2}-\d{2}$')) "$source date is a calendar date or JSON null"
        }
        Write-Host "$($row.KB)  current=$($row.CurrentState)  qfe=$($row.QFE)  qfeDate=$([bool]$row.QfeDate)  cbs=$($row.CBS)  cbsDate=$([bool]$row.CbsDate)  precision=$($row.Precision)  bootRelation=$($row.BootRelation)  incomplete=$($row.Incomplete)"
    }
    Write-Host "PASS  component=$($d.ComponentState)  runtime=$($d.RuntimeState)  incident=$($d.IncidentState)  coverage=$($d.CoverageState)"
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
    Assert-Test ($Report.InstallationPlan.Steps -is [array] -and
        [string]$csv.EN_InstallationOrder -ceq [string]$en.InstallationOrder -and
        [string]$csv.安装顺序与重启 -ceq [string]$Report.Summary.安装顺序与重启) 'local installation sequence agrees across CSV and JSON'
    $order=0
    foreach ($step in $Report.InstallationPlan.Steps) {
        $order++
        Assert-Test ($step.Order -eq $order -and $step.RebootAfter -and $step.RebootZh -and $step.RebootEn -and
            $html.Contains([Net.WebUtility]::HtmlEncode($step.RebootZh)) -and
            $html.Contains([Net.WebUtility]::HtmlEncode($step.RebootEn))) 'numbered HTML installation steps include bilingual reboot instructions'
    }
    Assert-Test ($html.Contains('Defender 服务 / Defender service') -and $html.Contains('Defender 配置 / Defender settings')) 'bilingual Defender headings'
    foreach ($key in 'DefenderService','DefenderLive') {
        $code=$Report.$key
        $zh=$Report.LabelsZh.$key.$code
        $english=$Report.LabelsEn.$key.$code
        Assert-English $english $key
        Assert-Test ($zh -match '[\u3400-\u9fff]' -and $html.Contains([Net.WebUtility]::HtmlEncode($zh)) -and
            $html.Contains([Net.WebUtility]::HtmlEncode($english))) "$key bilingual descriptions agree with JSON"
    }
    $start=$html.IndexOf('id="result"')
    Assert-Test ($start -ge 0) 'HTML results overview exists'
    $end=$html.IndexOf('</section>', $start)
    Assert-Test ($end -gt $start -and $end -lt $html.IndexOf('<h2')) 'overview precedes the first detailed heading'
    $overview=$html.Substring($start, $end-$start)
    foreach ($title in '漏洞修复 / Remediation','入侵线索 / Intrusion indicators','整机重启','Server reboot','处置建议','Next steps','需复核线索','Findings',
        'IIS Web 服务','IIS web service','磁盘组件','On-disk component','加载版本','Loaded version',
        '入侵线索','Indicators of compromise','采集覆盖','Coverage') {
        Assert-Test ($overview.Contains($title)) "overview heading $title"
    }
    $fix=$Report.Decision.RemediationVerdict
    $audit=$Report.Decision.IntrusionVerdict
    Assert-Test (!$overview.Contains('Overall risk') -and $overview.IndexOf('漏洞修复 / Remediation') -lt $overview.IndexOf('入侵线索 / Intrusion indicators')) 'independent verdicts with remediation first'
    Assert-Test ($csv.EN_RemediationVerdictState -ceq $fix.State -and $csv.EN_IntrusionVerdictState -ceq $audit.State -and
        $csv.修复结论 -ceq $fix.Zh -and $csv.入侵结论 -ceq $audit.Zh) 'both CSV verdicts agree with JSON'
    foreach ($value in $fix.En,$audit.En,$en.RestartDescription,$en.Advice) {
        Assert-Test ($overview.Contains([Net.WebUtility]::HtmlEncode($value))) 'overview displays actual English results'
    }
    foreach ($term in '云安全中心','httpRuntime','WAF','41000616') {
        Assert-Test ($html.Contains($term)) "remediation guide contains $term"
    }
    Test-CveResults $Report $csv $overview
    Test-ReportedStates $Report $csv $overview
    Write-Host 'PASS  Bilingual JSON, CSV and HTML overview / 双语报告与首页结果'
}

function Test-VerifiedWebAbsence($Report) {
    # The parent IIS-WebServerRole may remain enabled for management tools alone.
    # 父功能可能仅因管理组件保留，单独核实服务、Web 服务器子功能和工作进程。
    return ($Report.WebServiceInstalled -eq $false -and $Report.WebRoleInstalled -eq $false -and
        $Report.IISInstalled -is [bool] -and @($Report.Workers).Count -eq 0 -and $Report.Elevated -and
        !@($Report.GapGuide | Where-Object Area -eq 'Worker').Count)
}

function Assert-PatchedPass($Decision, [string]$RiskEn) {
    Assert-Test ($Decision.Framework.PatchState -ceq 'PATCHED' -and $Decision.Framework.Restart -ceq 'VERIFIED' -and
        $Decision.IIS.PatchState -ceq 'NOT_APPLICABLE') 'verified .NET remediation and IIS inapplicability are distinct'
    Assert-Test ($Decision.Plan.MissingCount -eq 0 -and !$Decision.Plan.UnverifiedKBs -and
        $Decision.HttpSys.PatchState -eq 'PATCHED' -and
        $Decision.Plan.CoveredKBs -ceq "$($Decision.Framework.EvidenceKBs), $($Decision.HttpSys.EvidenceKBs)") 'both Framework and HTTP.sys covered'
    $review=$Decision.Risk -ceq '补丁修复完成，入侵线索待核实' -and $RiskEn -ceq 'Patching complete, intrusion indicators need review'
    Assert-Test ($Decision.PatchState -eq 'PATCHED' -and $Decision.ExitCode -eq 0 -and
        (($Decision.Risk -ceq '通过' -and $RiskEn -ceq 'Pass') -or ($review -and $Decision.IncidentState -eq 'INCOMPLETE'))) 'verified patch and separate historical audit status'
}

function Test-PatchedReplay([string]$JsonPath) {
    # Function scope keeps the dot-sourced helpers local. Read an independent JSON
    # copy and never call the collector or report writer. Keep live IIS and worker evidence.
    # 仅在本函数内加载决策函数，独立读取 JSON 副本。保留实机 IIS 和工作进程证据，不采集、不写回。
    . $scanner
    try { $sample=[IO.File]::ReadAllText($JsonPath) | ConvertFrom-Json }
    catch { throw 'Unable to read an independent decision replay copy' }

    # Independently check the raw CIM date before replay, without printing it.
    # 回放前用 CIM 原值核对日期，仅记录两种取值方式是否存在差异。
    $allUpdates=@($sample.Updates)+@($sample.IISUpdates)
    foreach ($fix in (Get-CimInstance -ClassName Win32_QuickFixEngineering -Property HotFixID,InstalledOn)) {
        $row=$allUpdates | Where-Object EvidenceKB -eq $fix.HotFixID
        if (!$row -or !$row.QFE) { continue }
        $rawDay=ConvertTo-QfeDay $fix.CimInstanceProperties['InstalledOn'].Value $row.EvidenceKB $sample.StartUtc
        $displayDay=ConvertTo-QfeDay $fix.InstalledOn
        Write-Host "QFE  $($row.KB)  displayDiffersFromRaw=$($rawDay -ne $displayDay)"
        Assert-Test ([bool]$rawDay -eq [bool]$row.QfeDate) 'QFE date availability matches raw CIM evidence'
        if ($rawDay) {
            Assert-Test ($rawDay.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture) -ceq $row.QfeDate) 'QFE date matches raw CIM evidence'
        }
    }

    # Simulate fixed versions, each update installed before boot and zero alerts.
    # 仅在内存副本中模拟 DLL 达标、更新后整机重启、无告警。保留其他采集缺口和普通清单。
    $beforeBoot=[datetimeoffset]::Parse($sample.BootUtc).UtcDateTime.AddDays(-1).ToString('o')
    $sample.Updates=@(foreach ($kb in $sample.Baseline.KBs) {
        [pscustomobject]@{KB=$kb; EvidenceKB=$kb; CurrentState='INSTALLED'; Found=$true
            Incomplete=$false; EvidenceConflict=$false; InstalledUtc=$beforeBoot; Precision='Event19'}
    })
    $sample.Restart=Get-RestartState $sample.Updates $sample.BootUtc $sample.Pending
    $httpKB=$sample.HttpSysBaseline.KBs[0]
    $sample.UBR=[int]$sample.HttpSysBaseline.Minimum.Split('.')[-1]
    $sample.HttpSysUpdates=@([pscustomobject]@{KB=$httpKB; EvidenceKB=$httpKB; CurrentState='INSTALLED'; Found=$true
        Hotpatch=$false; Incomplete=$false; EvidenceConflict=$false; InstalledUtc=$beforeBoot; Precision='Event19'})
    $sample.HttpSysRestart=Get-RestartState $sample.HttpSysUpdates $sample.BootUtc $sample.Pending
    foreach ($dll in $sample.Disk) {
        $dll.Version=$sample.Baseline.("CLR" + $dll.CLR)
        $dll.State=(Get-VersionResult $dll.Version $sample.Baseline).State
    }
    # Get-Decision consumes dictionaries, while ConvertFrom-Json produces objects.
    $gaps=[ordered]@{}
    foreach ($gap in $sample.Gaps.PSObject.Properties) {
        if ($gap.Name -notmatch '^(Update|DLL) \|') { $gaps[$gap.Name]=$gap.Value }
    }
    $sample.Gaps=$gaps
    $counts=(New-Check).Counts
    $counts.Inventory=$sample.Counts.Inventory
    $sample.Counts=$counts
    $sample.Findings=@($sample.Findings | Where-Object Kind -eq 'Inventory')
    $decision=Get-Decision $sample
    if (Test-VerifiedWebAbsence $sample) {
        Assert-PatchedPass $decision (Get-CheckEnglish $decision.Risk)
        Assert-Test ($decision.ComponentState -eq 'FIXED' -and $decision.RuntimeState -eq 'NO_WORKER') 'simulated patch retains the observed worker absence'
        Write-Host 'PASS  PS1 decision replay only, real IIS absence + simulated patch, reboot and zero alerts / 仅决策重放，实机无 IIS，模拟补丁、重启和零告警'

        # Replace only the simulated updates. Match each undated QFE registration to its own 43/19 pair.
        # 保留实机 IIS 证据和前一轮模拟的达标 DLL。仅替换内存中的更新证据，不写回报告。
        $boot=[datetimeoffset]::Parse($sample.BootUtc).UtcDateTime
        $at=$boot.AddMinutes(-2 * $sample.Baseline.KBs.Count)
        $sequence=[long]0
        $records=@(foreach ($kb in $sample.Baseline.KBs) {
            $guid=[guid]::NewGuid().ToString('D')
            foreach ($id in 43,19) {
                $sequence++
                [pscustomobject]@{Id=$id; Record=$sequence; At=$at; KBs=@($kb); Guid=$guid; Revision='1'}
                $at=$at.AddMinutes(1)
            }
        })
        $bootRecord=@{Record=$sequence+1; At=$boot}
        $sample.Updates=@(foreach ($kb in $sample.Baseline.KBs) {
            $pair=Get-KbTimeline $records $kb $null $null $boot $bootRecord
            Assert-Test (!$pair.Conflict -and $pair.Start -and $pair.Success -and
                $pair.Start.Record -lt $pair.Success.Record -and $pair.Start.At -lt $pair.Success.At -and
                $pair.Success.At -lt $boot) 'synthetic 43/19 events pair before boot for each registered KB'
            [pscustomobject]@{
                KB=$kb; EvidenceKB=$kb; EventKB=$pair.Success.KBs[0]; CurrentState='INSTALLED'; Found=$true
                QFE=$true; QfeDate=$null; CBS=$false; CbsDate=$null; CbsInstalledUtc=$null
                Event43=$pair.Start.Record; Event19=$pair.Success.Record; Precision='Event19'
                StartedUtc=$pair.Start.At.ToString('o'); InstalledUtc=$pair.Success.At.ToString('o')
                Incomplete=$false; EvidenceConflict=$false
            }
        })
        $sample.Restart=Get-RestartState $sample.Updates $sample.BootUtc $sample.Pending
        Assert-Test ($sample.Restart -ceq 'VERIFIED' -and !@($sample.Updates | Where-Object BootRelation -ne 'BEFORE_BOOT').Count) 'paired direct events verify reboot without QFE dates'
        $decision=Get-Decision $sample
        Assert-PatchedPass $decision (Get-CheckEnglish $decision.Risk)
        Write-Host 'PASS  PS1 replay with simulated undated QFE and direct pre-boot 43/19 pairs / 模拟未记日期的 QFE 与开机前配对的更新事件，重启已核实'
    } else {
        Assert-Test ($decision.ExitCode -ne 0) 'simulated patch cannot override uncertain or conflicting IIS evidence'
        Write-Host 'PASS  PS1 replay withheld approval with unresolved IIS evidence / 仅模拟补丁，IIS 证据不确定时未放行'
    }
}

function Get-TestDefenderService {
    # Query only the service controller. The wildcard makes an absent service a valid result.
    # 只读服务管理器，不调用实时配置接口。允许系统未安装该服务。
    $service=Get-Service -Name 'WinDefen[d]' -ErrorAction Stop
    if ($null -eq $service) { return [pscustomobject]@{Status='Absent'; StartType=''} }
    return [pscustomobject]@{Status=[string]$service.Status; StartType=[string]$service.StartType}
}

function Test-DefenderReport($Report, $Service) {
    $expected=if ($Service.Status -eq 'Absent') { 'ABSENT' }
        elseif ($Service.Status -eq 'Running' -and $Service.StartType -ne 'Disabled') { 'RUNNING' }
        elseif ($Service.Status -in 'Running','Stopped','Paused' -or $Service.Status -like '*Pending') { 'STOPPED' }
        else { 'UNKNOWN' }
    Assert-Test ($Report.DefenderService -ceq $expected) 'DefenderService agrees with the independent service query'
    if ($expected -eq 'RUNNING') {
        Assert-Test ($Report.DefenderLive -cin 'READ','UNAVAILABLE') 'running Defender reports the outcome of the registry check'
    } else {
        Assert-Test ($Report.DefenderLive -ceq 'SKIPPED') 'skip settings unless Defender is running'
    }
    Assert-Test (($Report.DefenderLive -eq 'READ') -eq ($null -ne $Report.DefenderExclusions)) 'only successful registry checks supply exclusion counts'
    Write-Host "PASS  Defender service unchanged / 服务状态未改变  service=$expected live=$($Report.DefenderLive)"
}

# Reuse the pre-IIS report for the next deep scan on the same VM.
$priorReports=@{}
function Invoke-HostCheck([string]$Scenario, [string]$Entry) {
    # Keep reports and console diagnostics private. Emit only fixed assertions and aggregate measurements.
    # 主机明细和标准输出仅留在虚拟机临时目录，日志只记录断言与统计结果。
    $log=Join-Path $scratch "$Scenario-$Entry"
    $dest=Join-Path $scratch "报告 $Scenario-$Entry"
    $gui=($Standalone -and $Entry -eq 'EXE')
    if ($gui) {
        $program=$exe
        $dest=$exeFolder
    } elseif ($Entry -eq 'EXE') {
        $program=$exe
        $argsText='nemes-local --days 1 --max-events 2000 --max-files 20000 --max-findings 2000 --max-log-mb 8 --time-limit-seconds 150'
        if ($Scenario -eq 'absent') { $dest=$exeFolder }
        else { $argsText+=' --output-directory "{0}"' -f $dest }
        if ($Scenario -eq 'page-compiled') {
            $argsText+=' --web-root "{0}" --web-root "{1}" --log-path "{2}"' -f $extraWeb,$secondWeb,$extraLogs
        }
    } else {
        $program=Join-Path $PSHOME 'powershell.exe'
        $argsText='-NoProfile -NonInteractive -File "{0}" -OutputDirectory "{1}"' -f $scanner,$dest
        # Use matching scanner defaults for the standalone GUI and PS1 reference.
        # 独立版与 PS1 均按默认设置回溯 30 天，不传附加目录。
        if (!$Standalone) {
            $argsText+=' -Days 1 -MaxEvents 2000 -MaxFiles 20000 -MaxFindings 2000 -MaxLogMB 8 -TimeLimitSeconds 150'
            if ($Scenario -eq 'page-compiled') { $argsText+=' -WebRoot "{0}" -LogPath "{1}"' -f $extraWeb,$extraLogs }
        }
    }
    $compare=$Scenario -eq 'logging-disabled' -and !$gui
    if ($compare) {
        $flag=if ($Entry -eq 'EXE') { '--compare-report' } else { '-CompareReport' }
        $argsText+=' {0} "{1}"' -f $flag,$priorReports[$Entry]
    }
    $prior=@()
    if ($dest -eq $exeFolder) { $prior=@([IO.Directory]::GetDirectories($dest,'NemesIIS-*')) }
    Write-Host "Checking $Scenario via $Entry"
    $before=0
    if ($Entry -eq 'EXE' -and $Scenario -eq 'page-compiled') {
        # Use the Security log's own sequence number. Event timestamps can
        # round to a different boundary than the StartTime filter.
        $before=(Get-WinEvent -LogName Security -MaxEvents 1).RecordId
        Assert-Test ($before -gt 0) 'process audit start record available'
    }
    $savedPath=$env:PATH
    $savedModules=$env:PSModulePath
    # Keep the working directory empty. A lone fleet.csv must not be auto-loaded.
    $startupCsv=@()
    if ($gui -and !$hasHardwareDevice -and $Scenario -in 'absent','logging-disabled') {
        if ($Scenario -eq 'absent') { $startupCsv+=(Join-Path $exeFolder 'oss-packages.csv') }
        $startupCsv+=(Join-Path $exeFolder 'fleet.csv')
        foreach ($path in $startupCsv) {
            Assert-Test (![IO.File]::Exists($path)) 'temporary startup CSV path must be unused'
            [IO.File]::WriteAllText($path,"KB,URL,URL2`r`nKB5137287,https://oss.example.test/KB5137287.msu,`r`nKB5137282,https://oss.example.test/KB5137282.msu,`r`n")
        }
    }
    $defenderBefore=Get-TestDefenderService
    try {
        if ($Entry -eq 'EXE') {
            $env:PATH=$working
            $env:PSModulePath=$working
        }
        $launch=@{
            FilePath=$program; WorkingDirectory=$working; PassThru=$true
            RedirectStandardOutput="$log.out"; RedirectStandardError="$log.err"
        }
        if (!$gui) {
            $launch.ArgumentList=$argsText
            $launch.Wait=$true
            $launch.NoNewWindow=$true
        }
        $run=Start-Process @launch
        if ($gui) { $requestedUtc=Wait-GuiResult $run $prior $before $startupCsv }
    } finally {
        $env:PATH=$savedPath
        $env:PSModulePath=$savedModules
        $defenderAfter=Get-TestDefenderService
        Assert-Test ($defenderBefore.Status -ceq $defenderAfter.Status -and
            $defenderBefore.StartType -ceq $defenderAfter.StartType) "$Entry $Scenario Defender changed from $($defenderBefore.Status)/$($defenderBefore.StartType) to $($defenderAfter.Status)/$($defenderAfter.StartType)"
    }
    if ($before -and !$gui) { Test-NativeScanProcesses $run $before }
    Assert-Test ($run.ExitCode -in 0,1,2,4,5,6) "$Entry exited with $($run.ExitCode) in $Scenario"
    Assert-Test ([IO.Directory]::GetFileSystemEntries($working).Count -eq 0) 'no reports in the launch directory'
    $folder=Get-NewReportFolder $dest $prior
    if ($dest -eq $exeFolder) {
        Assert-Test ([IO.Directory]::GetFileSystemEntries($exeFolder).Count -eq (2 + $prior.Count)) 'only EXE and its report directories'
        Write-Host 'PASS  Standalone EXE default report beside executable / 默认报告位于独立 EXE 同级子目录'
    }
    Assert-Test ([IO.Directory]::GetFileSystemEntries($folder).Count -eq 3) 'exactly three report files'
    foreach ($name in 'result.json','report.html','summary.csv') {
        Assert-Test ((Get-Item -LiteralPath (Join-Path $folder $name)).Length -gt 0) "$name generated"
    }
    $jsonPath=Join-Path $folder 'result.json'
    try { $report=[IO.File]::ReadAllText($jsonPath) | ConvertFrom-Json }
    catch { throw 'Unable to parse report JSON' }
    Test-DefenderReport $report $defenderBefore
    Assert-Test ($report.Build -eq [int]$os.BuildNumber -and $report.Elevated -eq $true) 'native OS collection succeeded'
    Assert-Test ($report.FrameworkInstalled -eq $true -and $report.Net4Installed -eq $true -and
        $report.Net35Known -eq $true) 'server .NET 4.x detected and .NET 3.5 status verified'
    Assert-Test ($report.ToolVersion -and $report.ToolVersion -ceq $report.SummaryEn.ToolVersion) 'report and summary tool versions agree'
    if (!$gui) {
        $console=[IO.File]::ReadAllText("$log.out")
        foreach ($id in 'CVE-2026-142748','CVE-2026-105519','CVE-2026-145705') {
            Assert-Test ($console.Contains($id)) "$Entry console displays $id"
        }
    }
    if ($Entry -eq 'EXE') {
        Assert-Test ($report.Engine -eq 'Rust') 'native Rust report'
        Assert-Test ($report.BootUtc -and $report.ProductType -eq 3) 'full boot timestamp and server product type collected'
        $boot=([datetimeoffset]$report.BootUtc).UtcDateTime
        Assert-Test ([math]::Abs(($boot - $os.LastBootUpTime.ToUniversalTime()).TotalSeconds) -lt 2) 'last boot agrees with the independent server inventory'
    }
    if ($gui) {
        Assert-Test ($report.EngineVersion -ceq $env:NEMESIIS_PACKAGE_VERSION) 'GUI report version matches standalone Cargo.toml'
        # Allow a small difference in system clock resolution between .NET and Rust.
        # 校验采集时间，防止窗口在待命时已扫描、仅在点击后写入报告。
        Assert-Test ($report.StartUtc -and ([datetimeoffset]$report.StartUtc) -ge $requestedUtc.AddMilliseconds(-100)) 'GUI scan starts only after user input'
    }
    if ($Standalone) {
        Assert-Test ($report.ToolVersion -ceq $env:NEMESIIS_PACKAGE_VERSION) 'standalone release and PowerShell tool versions match the package'
        Assert-Test ($report.Days -eq 30 -and $report.SummaryEn.LookbackDays -eq 30) 'GUI and PS1 default to 30 days'
    } else {
        Assert-Test ($report.Days -eq 1) 'one-day lookback applied'
    }
    if (!$Standalone -and $Scenario -eq 'page-compiled') {
        Assert-Test ($report.WebRoots -contains $extraWeb -and $report.Logs.Directory -contains $extraLogs) 'extra web and log paths applied'
        if ($Entry -eq 'EXE') {
            Assert-Test ($report.WebRoots -contains $secondWeb) 'the second --web-root was also collected'
            Write-Host 'PASS  Two extra web roots and a log path / 两个附加站点和日志目录均已采集'
        }
    }
    Assert-Test ($report.Decision.ExitCode -eq $run.ExitCode) 'report and process exit code agree'
    Test-BilingualReport $report $folder
    Assert-Test ($report.CheckMode -ceq 'DEEP' -and $report.Channels.Name -contains 'Security4688') "$Entry deep scan includes process audit collection"
    if ($Scenario -eq 'absent' -and !$gui) { $priorReports[$Entry]=$jsonPath }
    if ($compare) {
        $mode=@($report.Comparison.Rows | Where-Object MetricEn -eq 'Scan mode')
        Assert-Test ($report.Comparison.Rows.Count -ge 15 -and $mode.Count -eq 1 -and $mode[0].Before -ceq 'DEEP' -and $mode[0].After -ceq 'DEEP') "$Entry deep scan comparison"
        Assert-Test ($report.HostProfile.State -and $report.HostProfile.ReasonEn -and $report.HostProfile.ReasonZh) "$Entry bilingual system profile"
        Assert-Test ((Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $folder 'report.html')) -match 'Before and after') "$Entry comparison in report"
        Write-Host "PASS  $Entry deep scan and same-host report comparison / 深度检查与同主机旧报告对比"
    }
    if ($Scenario -eq 'absent' -and $Entry -eq 'PS1') { Test-PatchedReplay $jsonPath }
    if ($Scenario -eq 'absent' -and $Entry -eq 'EXE') {
        # This replay runs inside the Rust test harness only, never the distributed binary.
        # 仅在 Rust 测试中重放，发布的 EXE 无模拟入口。
        $env:NEMESIIS_ABSENT_REPORT=$jsonPath
        try {
            $testArgs=@('test','--locked','--offline','--bin',$binaryName)
            if ($Standalone) {
                $testArgs+=@('--release','--manifest-path',$env:MANIFEST,'--target',$env:TARGET)
            }
            $testArgs+=@('nemes_local::tests::replay_patched_host_without_iis','--','--ignored','--exact')
            $result= & cargo @testArgs
            Assert-Test ($LASTEXITCODE -eq 0 -and ($result -match 'test result: ok. 1 passed')) 'Rust replay must run and pass exactly one test'
            Write-Host 'PASS  Rust replay with actual IIS absence and simulated verified updates, reboot and zero alerts / 实机无 IIS，模拟已修复和无告警，Rust 双语报告判定通过'
        } finally { Remove-Item Env:NEMESIIS_ABSENT_REPORT }
    }
    Write-Host "$Scenario  components=$($report.IISInstalled)  webService=$($report.WebServiceInstalled)  exit=$($run.ExitCode)  workerCount=$($report.Workers.Count)  processAlerts=$($report.Counts.Process)"
    return $report
}

function Assert-BenignSiteFiles($Report, [string]$Root, $Samples) {
    foreach ($filename in $Samples.Keys) {
        $file=Join-Path $Root $filename
        $records=@($Report.Findings | Where-Object Evidence -eq $file)
        Assert-Test ($records.Count -eq 1 -and $records[0].Kind -eq 'Inventory') "ordinary file $filename detected as inventory only"
    }
}

function Invoke-HostChecks([string]$Scenario) {
    $direct=Invoke-HostCheck $Scenario 'PS1'
    $native=Invoke-HostCheck $Scenario 'EXE'
    foreach ($key in 'LogMBPerType','DirectoryEntries','EventsPerChannel','Findings','Seconds') {
        Assert-Test ($direct.Limits.$key -eq $native.Limits.$key) "EXE and PS1 use the same $key limit"
    }
    foreach ($key in 'W3CState','W3CEnabled') {
        Assert-Test ($direct.$key -ceq $native.$key) "PS1 and EXE agree on $key"
    }
    foreach ($key in 'ComponentState','RuntimeState','CoverageState') {
        Assert-Test ($direct.Decision.$key -ceq $native.Decision.$key) "PS1 and EXE agree on $key"
    }
    Assert-Test ($direct.ToolVersion -ceq $native.ToolVersion) 'PS1 and EXE tool versions agree'
    Assert-Test ($direct.Restart -ceq $native.Restart) 'PS1 and EXE reboot evidence agrees'
    foreach ($key in 'ExitCode','Risk','PatchState') {
        Assert-Test ($direct.Decision.$key -ceq $native.Decision.$key) "PS1 and EXE agree on $key"
    }
    foreach ($check in 'Framework','IIS','HttpSys') {
        foreach ($key in 'PatchState','Restart','ApplicableKBs','EvidenceKBs') {
            Assert-Test ($direct.Decision.$check.$key -ceq $native.Decision.$check.$key) "PS1 and EXE agree on $check $key"
        }
    }
    foreach ($key in 'KBs','Count','CoveredKBs','MissingKBs','MissingCount','UnverifiedKBs') {
        Assert-Test ($direct.Decision.Plan.$key -ceq $native.Decision.Plan.$key) "PS1 and EXE agree on the host plan $key"
    }
    Write-Host "PASS  $Scenario PS1 and EXE agree / 两种入口结论与退出码一致"
    return $direct,$native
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
# Compare the independent server feature inventory with the detected runtime branches.
# 通过服务器功能清单交叉核对运行时分支，不额外安装 .NET 或下载组件。
$has35=(Get-WindowsFeature -Name NET-Framework-Core).Installed
foreach ($without in (Invoke-HostChecks 'absent')) {
    Assert-Test ($without.Net35 -eq $has35) '.NET 3.5 detection matches Server Manager'
    Assert-Test ($without.Net4 -in '4.8','4.8.1' -and $without.Disk.CLR -contains '4') 'Windows Server CLR 4 inventory'
    if ($has35) {
        Assert-Test ($without.Disk.CLR -contains '2') 'CLR 2 and CLR 4 inventoried together'
    }
    Write-Host "PASS  .NET Framework 3.5 installed=$has35  4.x release=$($without.Net4) / 运行时分支核对"
    Assert-Test ($without.WebServiceInstalled -eq $false) 'absent W3SVC must be recognized'
    Assert-Test ($null -ne $without.PSObject.Properties['WebRoleInstalled']) 'web role evidence reported separately'
    Assert-Test ($without.Workers.Count -eq 0 -and $without.Decision.RuntimeState -eq 'NO_WORKER') 'no worker on host without W3SVC'
    if ($without.Decision.HttpSys.PatchState -eq 'VULNERABLE_UNPATCHED') {
        Assert-Test ($without.Decision.ExitCode -in 1,5) 'HTTP.sys still requires servicing on the server without IIS'
    } elseif ($without.Decision.PatchState -eq 'VULNERABLE_UNPATCHED') {
        Assert-Test ($without.Decision.ExitCode -eq 6) 'old component without IIS must be a warning'
    } elseif ($without.Decision.PatchState -eq 'PATCHED') {
        $alerts=@($without.Counts.PSObject.Properties | Where-Object { $_.Name -ne 'Inventory' -and $_.Value -ne 0 })
        $findings=@($without.Findings | Where-Object Kind -ne 'Inventory')
        if ((Test-VerifiedWebAbsence $without) -and !$alerts.Count -and !$findings.Count -and $without.Decision.HttpSys.PatchState -eq 'PATCHED') {
            Assert-PatchedPass $without.Decision $without.Decision.RiskEn
            Write-Host 'PASS  Live patched host without IIS or alerts / 实机已修复、无 IIS 且无告警，判定通过'
        } else {
            Assert-Test ($without.Decision.ExitCode -ne 0) 'conflicting IIS evidence or alerts prevent a pass'
        }
    }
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
foreach ($active in (Invoke-HostChecks 'logging-disabled')) {
    Assert-Test ($active.IISInstalled -eq $true -and $active.WebServiceInstalled -eq $true -and $active.W3SVC -eq 'Running') 'IIS and W3SVC recognized without W3C'
    $found=@($active.Sites | Where-Object Name -eq $label)
    Assert-Test ($active.W3CState -ceq 'DISABLED' -and $active.W3CEnabled -eq $false) 'all site loggers disabled'
    Assert-Test ($found.Count -eq 1 -and $found[0].LogFormat -match '已关闭|disabled') 'test site and disabled logging recognized'
    Assert-Test (@($active.GapGuide | Where-Object Area -eq 'IISLog').Count -gt 0) 'missing logs identified as a coverage gap'
    Assert-Test ($active.Decision.CoverageState -eq 'LIMITED' -and $active.Decision.IncidentState -ne 'NO_INDICATORS') 'disabled W3C cannot establish full investigation coverage'
    Write-Host 'PASS  Web-Server installed, W3SVC running, W3C disabled / 已安装 IIS 且已关闭 W3C 日志'
    Assert-Test ($active.Workers.WorkerPID -contains $worker.ProcessId -and $active.Decision.RuntimeState -ne 'NO_WORKER') 'actual worker seen in the report'
    Assert-Test ($active.Counts.Process -eq 0 -and $active.Counts.Incident -eq 0) 'no process or incident alerts in the clean worker test'
    Write-Host 'PASS  idle IIS worker observed, zero process alerts / 真实空闲 IIS 进程未误报'
    Assert-Test ($active.WebRoots -contains $www) 'isolated web root discovered through IIS'
    Assert-Test ($active.Counts.MaliciousFile -eq 0) 'no known malicious file hashes in the benign fixture scan'
    Assert-BenignSiteFiles $active $www $fixtures
}
Write-Host "PASS  benign site files=$($fixtures.Count), zero fixture alerts / 正常文件仅计入清单"

# Enable W3C before the first HTTP request. There is intentionally no log file.
# 首次访问前打开 W3C。即使没有日志，也必须核实同一组 IIS 更新。
$emptyRoot=Join-Path $scratch 'w3c-empty'
[void][IO.Directory]::CreateDirectory($emptyRoot)
$manager=[Microsoft.Web.Administration.ServerManager]::new()
try {
    $site=$manager.Sites[$label]
    $site.LogFile.Directory=$emptyRoot
    $site.LogFile.LogFormat=[Microsoft.Web.Administration.LogFormat]::W3C
    $site.LogFile.Enabled=$true
    $manager.CommitChanges()
} finally { $manager.Dispose() }
$manager=[Microsoft.Web.Administration.ServerManager]::new()
try {
    $log=$manager.Sites[$label].LogFile
    Assert-Test ($log.Enabled -and $log.LogFormat -eq 'W3C' -and $log.Directory -eq $emptyRoot) 'independent IIS configuration confirms W3C'
} finally { $manager.Dispose() }
foreach ($empty in (Invoke-HostChecks 'w3c-empty')) {
    $saved=@($empty.Sites | Where-Object Name -eq $label)
    Assert-Test ($saved.Count -eq 1 -and $saved[0].W3CEnabled -eq $true -and $empty.W3CEnabled -eq $true -and
        $empty.W3CState -in 'ENABLED','MIXED') 'W3C is enabled independently of logged traffic'
    Assert-Test ($empty.Decision.IIS.ApplicableKBs -and $empty.Decision.IIS.ApplicableKBs -ceq $active.Decision.IIS.ApplicableKBs -and
        $empty.Decision.IIS.PatchState -ceq $active.Decision.IIS.PatchState -and
        $empty.Decision.Plan.MissingKBs -ceq $active.Decision.Plan.MissingKBs) 'W3C with no files retains the Windows patch check'
}
Assert-Test (!@(Get-ChildItem -LiteralPath $emptyRoot -File -Recurse -Filter '*.log').Count) 'no request logs in the new W3C location'
Write-Host 'PASS  Enabled W3C with zero log files retains the IIS patch requirement / W3C 已开启且无日志仍核查补丁'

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
foreach ($compiled in (Invoke-HostChecks 'page-compiled')) {
    Assert-Test ($compiled.W3CEnabled -eq $true -and $compiled.Decision.IIS.ApplicableKBs -ceq $active.Decision.IIS.ApplicableKBs) 'IIS patches still checked after a request'
    Assert-BenignSiteFiles $compiled $www $fixtures
    Assert-Test ($compiled.Counts.Process -eq 0 -and $compiled.Counts.Incident -eq 0) 'ordinary compilation did not trigger alerts'
    Assert-Test ($compiled.Counts.MaliciousFile -eq 0 -and $compiled.Decision.IncidentState -notin 'CORRELATED','MALICIOUS_FILE') 'ordinary compilation did not raise incident or malicious file verdicts'
    $observations=@($compiled.Findings | Where-Object { $_.Kind -eq 'Inventory' -and $_.RuleEn -match 'vbc\.exe' })
    Assert-Test ($observations.Count -gt 0) 'compiler captured in inventory'
}
Write-Host 'PASS  Real ASP.NET compilation, w3wp.exe to vbc.exe observed in Security 4688, inventory only / 真实页面编译仅计入清单'
