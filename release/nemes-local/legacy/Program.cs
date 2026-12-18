using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

[assembly: AssemblyTitle("NemesIIS Local - Legacy Windows Server")]
[assembly: AssemblyProduct("NemesIIS Local")]
[assembly: AssemblyVersion(NemesLegacy.Program.Version)]
[assembly: AssemblyFileVersion(NemesLegacy.Program.Version)]
[assembly: ComVisible(false)]

namespace NemesLegacy
{
    internal static class Program
    {
        internal const string Version = "2.8.1";

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern bool SetDllDirectory(string directory);

        [STAThread]
        private static void Main()
        {
            // Drop the current directory from the process DLL search path.
            SetDllDirectory("");
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainWindow());
        }
    }

    internal static class SafePath
    {
        internal static bool Local(string path)
        {
            // Reject UNC, device names and alternate streams before touching the file system.
            if (String.IsNullOrEmpty(path) || path.Length < 3 || path[1] != ':' ||
                path[2] != '\\' || path.IndexOf(':', 2) >= 0 || path.IndexOf('/') >= 0 ||
                !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'))) return false;
            try
            {
                string root = path.Substring(0, 3);
                if (new DriveInfo(root).DriveType != DriveType.Fixed) return false;
                if (path.Length == 3) return true;
                string here = root;
                string[] parts = path.Substring(3).TrimEnd('\\').Split('\\');
                foreach (string part in parts)
                {
                    if (part.Length == 0 || part.EndsWith(".", StringComparison.Ordinal) ||
                        part.EndsWith(" ", StringComparison.Ordinal)) return false;
                    here = Path.Combine(here, part);
                    if ((File.GetAttributes(here) & FileAttributes.ReparsePoint) != 0) return false;
                }
                return true;
            }
            catch (Exception) { return false; }
        }
    }

    internal sealed class Row
    {
        internal readonly string Section, Name, Value;
        internal Row(string section, string name, string value)
        {
            Section = section; Name = name; Value = value;
        }
    }

    internal sealed class CheckResult
    {
        internal readonly DateTime StartedUtc = DateTime.UtcNow;
        internal readonly List<Row> Rows = new List<Row>();
        internal readonly List<string> LogRoots = new List<string>();
        internal int Build, ProductType, Workers = -1;
        internal bool? Net35, Net4, WebService, WebFeature, W3CEnabled;
        internal int FrameworkHits, IisHits, HostSignals, DefenderHits, Gaps;
        internal string BootUtc, Headline, Framework, Iis, Traces, Advice;
        internal string FrameworkState, IisState, Risk;
        internal string Machine = Environment.MachineName;

        internal void Add(string section, string name, string value)
        {
            Rows.Add(new Row(section, name, value ?? "未知 / Unknown"));
        }

        internal void Gap(string message)
        {
            ++Gaps;
            if (Gaps <= 80) Add("覆盖范围 / Coverage", "缺口 / Gap", message);
        }
    }

    internal static class Check
    {
        internal const string FrameworkId = "CVE-2026-142748";
        internal const string IisId = "CVE-2026-105519";
        private const string NoBaseline = "无已核实的修复基线 / No verified fix baseline";
        private const string NoWeb = "未安装 Web 服务，不适用 / Web server absent, not applicable";
        private const string Unknown = "安装状态待核实 / Installation unverified";

        internal static bool IsLegacyServer(int build, int type)
        {
            if (type != 2 && type != 3) return false;
            switch (build)
            {
                case 6001: case 6002: case 6003: case 7600: case 7601: case 9200: case 9600:
                    return true;
                default: return false;
            }
        }

        internal static void Assess(CheckResult r)
        {
            bool legacy = IsLegacyServer(r.Build, r.ProductType);
            bool absent = r.WebService == false && r.WebFeature == false && r.Workers == 0;
            bool installed = r.WebService == true || r.WebFeature == true || r.Workers > 0;
            bool runtime = r.Net35 == true || r.Net4 == true;
            bool noRuntime = r.Net35 == false && r.Net4 == false;
            // A retained site config and an empty log folder both occur after uninstall.
            // W3C controls evidence coverage. It cannot establish patch status.
            r.IisState = absent ? "NOT_APPLICABLE" : "UNKNOWN";
            r.FrameworkState = noRuntime ? "NOT_APPLICABLE" : "UNKNOWN";
            r.Iis = absent ? NoWeb : !installed ? Unknown : NoBaseline;
            r.Framework = noRuntime ? "未检出 3.5 或 4.x / Neither 3.5 nor 4.x detected" :
                !runtime ? Unknown : NoBaseline;
            r.Iis += Requests(r.IisHits);
            r.Framework += Requests(r.FrameworkHits);
            if (!legacy)
                r.Gap("系统未识别或超出兼容版范围，请核对版本并选用对应工具。 / OS unverified or outside the legacy scope. Check the OS and use the matching tool.");
            if ((r.WebService == false && (r.WebFeature == true || r.Workers > 0)) ||
                (r.WebService == true && r.WebFeature == false))
                r.Gap("IIS 服务、角色或工作进程证据冲突。 / IIS service, role or worker evidence conflicts.");
            bool host = r.DefenderHits > 0 || r.HostSignals > 0;
            bool requests = r.IisHits > 0 || r.FrameworkHits > 0;
            r.Risk = host ? "REVIEW_HOST" : requests ? "REVIEW_REQUESTS" : "UNKNOWN";
            r.Headline = host ? "主机线索待复核 / Review host evidence" :
                requests ? "可疑请求待复核 / Review suspicious requests" : "待核实 / Needs review";
            r.Traces = String.Format(CultureInfo.InvariantCulture,
                "进程 / Process {0}  ·  Defender {1}  ·  采集缺口 / Gaps {2}", r.HostSignals, r.DefenderHits, r.Gaps);
            r.Advice = host || requests
                ? "保全日志和主机证据，交安全团队核实。线索不能单独证明成功利用。 / Preserve evidence for incident review. Indicators alone do not prove exploitation."
                : !legacy ? "请核对操作系统。新版系统请使用完整版。 / Verify the OS. Use the full checker for modern systems."
                : "核实业务依赖，限制暴露并迁移到受支持的系统。 / Review dependencies, limit exposure and migrate to a supported OS.";
            r.Add("范围 / Scope", "补丁 / Updates",
                "不套用其他系统 KB，不判定修复或补丁后重启。 / No cross-version KBs. Remediation and post-update restart are unverified.");
            r.Add("范围 / Scope", "入侵排查 / Triage",
                "近 7 天部分日志和当前进程。零命中不能排除入侵。 / Selected logs from the last seven days and live processes. Zero hits cannot exclude compromise.");
        }

        private static string Requests(int count)
        {
            return "  ·  可疑请求 / Suspicious requests " + count.ToString(CultureInfo.InvariantCulture);
        }

        internal static CheckResult Run()
        {
            CheckResult r = new CheckResult();
            r.Add("系统 / Host", "主机名 / Computer", r.Machine);
            r.Add("系统 / Host", "采集时间 / Collected UTC", r.StartedUtc.ToString("u", CultureInfo.InvariantCulture));
            try { Host.Collect(r); }
            catch (Exception) { r.Gap("系统或更新读取中断 / Host or update inventory interrupted"); }
            try { Iis.Collect(r); }
            catch (Exception) { r.Gap("IIS 配置读取中断 / IIS inventory interrupted"); }
            try { Events.Collect(r); }
            catch (Exception) { r.Gap("事件读取中断 / Event collection interrupted"); }
            try { Logs.Collect(r); }
            catch (Exception) { r.Gap("请求日志读取中断 / Request log collection interrupted"); }
            Assess(r);
            return r;
        }
    }
}
