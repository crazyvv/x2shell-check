// Read-only triage. Never put command lines, paths or raw event text in the report.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Xml;
using Microsoft.Win32;

namespace NemesLegacy
{
    internal static class Events
    {
        private const string Section = "进程与事件 / Processes and events";
        private const string Defender = "Microsoft-Windows-Windows Defender";
        private const string Security = "Microsoft-Windows-Security-Auditing";
        private const string Partial = "事件数据不完整，部分记录无法判定 / Incomplete event data. Some records could not be assessed.";
        private const int MaxEvents = 4000;
        private const int MaxBytes = 256 * 1024;

        private static string ImageName(string path)
        {
            if (String.IsNullOrEmpty(path)) return "";
            string value = path.Trim().Trim('"').Replace('/', '\\');
            return value.Substring(value.LastIndexOf('\\') + 1).ToLowerInvariant();
        }

        // Compiler and shell names alone are common in normal IIS workloads.
        internal static bool SuspiciousChild(string parent, string child)
        {
            if (ImageName(parent) != "w3wp.exe" || !ImageName(child).EndsWith(".exe", StringComparison.Ordinal)) return false;
            string path = child.Replace('/', '\\').ToLowerInvariant();
            return path.Contains(@"\temp\") || path.Contains(@"\users\public\") || path.Contains(@"\appdata\");
        }

        private static bool EncodedShell(string child, string command)
        {
            string image = ImageName(child);
            if ((image != "powershell.exe" && image != "pwsh.exe") || String.IsNullOrEmpty(command)) return false;
            string[] words = command.Trim().Split(new char[] { ' ', '\t' }, 12, StringSplitOptions.RemoveEmptyEntries);
            if (words.Length < 3 || ImageName(words[0]) != image) return false;
            // Stop at the first unknown argument. Script parameters are not launcher options.
            for (int i = 1; i < words.Length - 1; i++)
            {
                string flag = words[i].ToLowerInvariant();
                if (flag == "-enc" || flag == "-encodedcommand") return true;
                if (flag != "-noprofile" && flag != "-noninteractive" && flag != "-nologo") break;
            }
            return false;
        }

        private static void Child(CheckResult r, string source, string parent, string image, string command)
        {
            if (ImageName(parent) != "w3wp.exe") return;
            bool unusual = SuspiciousChild(parent, image);
            if (!unusual && !EncodedShell(image, command)) return;
            if (++r.HostSignals <= 20)
                r.Add(Section, source, unusual ?
                    "w3wp 子进程位于临时、公共或用户数据目录，需复核 / IIS child in a temporary, public or app data folder. Review required." :
                    "w3wp 启动带编码参数的 PowerShell，需复核 / IIS launched PowerShell with an encoded command. Review required.");
        }

        private static void Live(CheckResult r)
        {
            using (ServiceController wmi = new ServiceController("Winmgmt"))
                if (wmi.Status != ServiceControllerStatus.Running) throw new InvalidOperationException();
            EnumerationOptions options = new EnumerationOptions();
            options.Timeout = TimeSpan.FromSeconds(3);
            options.Rewindable = false;
            Dictionary<uint, DateTime> workers = new Dictionary<uint, DateTime>();
            List<string> filters = new List<string>();
            // Only associate children already alive before the worker query.
            // A worker can exit and its PID can be reused between the two queries.
            DateTime snapshot = DateTime.UtcNow;
            Stopwatch clock = Stopwatch.StartNew();
            using (ManagementObjectSearcher query = new ManagementObjectSearcher(@"\\.\root\cimv2",
                "SELECT ProcessId,CreationDate FROM Win32_Process WHERE Name='w3wp.exe'", options))
            using (ManagementObjectCollection rows = query.Get())
            {
                foreach (ManagementObject row in rows)
                using (row)
                {
                    if (workers.Count >= 64)
                    {
                        r.Gap("工作进程超过 64 个，仅检查前 64 个 / Only the first 64 IIS workers were checked.");
                        break;
                    }
                    uint pid = (uint)row["ProcessId"];
                    workers[pid] = ManagementDateTimeConverter.ToDateTime((string)row["CreationDate"]).ToUniversalTime();
                    filters.Add("ParentProcessId=" + pid.ToString(CultureInfo.InvariantCulture));
                }
            }
            r.Add(Section, "已检查的工作进程 / Workers in scope", workers.Count.ToString(CultureInfo.InvariantCulture));
            if (workers.Count == 0) return;
            string sql = "SELECT ParentProcessId,ProcessId,CreationDate,ExecutablePath,CommandLine FROM Win32_Process WHERE "
                + String.Join(" OR ", filters.ToArray());
            bool incomplete = false;
            int count = 0;
            using (ManagementObjectSearcher query = new ManagementObjectSearcher(@"\\.\root\cimv2", sql, options))
            using (ManagementObjectCollection rows = query.Get())
            {
                foreach (ManagementObject row in rows)
                using (row)
                {
                    if (++count > MaxEvents || clock.ElapsedMilliseconds >= 8000)
                    {
                        r.Gap("实时子进程检查达到上限 / Live child process check reached its limit.");
                        break;
                    }
                    DateTime created;
                    DateTime childStart = ManagementDateTimeConverter.ToDateTime((string)row["CreationDate"]).ToUniversalTime();
                    string image = row["ExecutablePath"] as string;
                    if (!workers.TryGetValue((uint)row["ParentProcessId"], out created) ||
                        String.IsNullOrEmpty(image) || childStart < created || childStart > snapshot)
                    {
                        incomplete = true;
                        continue;
                    }
                    Child(r, "实时 / Live PID " + (uint)row["ProcessId"], "w3wp.exe", image, row["CommandLine"] as string);
                }
            }
            if (incomplete) r.Gap("部分子进程的路径或创建顺序无法核实 / Some child images or creation times could not be verified.");
        }

        private static string ThreatFamily(string name)
        {
            string text = name.Trim().ToLowerInvariant();
            string family = text.Substring(text.LastIndexOf('/') + 1).Split('.', '!')[0];
            switch (family)
            {
                case "iisnemes": case "nemesiis": return "IISNemes";
                case "iismemleak": return "IISMemLeak";
                case "iisleak": return "IISLeak";
                case "iisauthbypass": return "IISAuthBypass";
            }
            if (text.StartsWith("webshell:", StringComparison.Ordinal) || text.Contains("/webshell") ||
                text.StartsWith("backdoor:asp/", StringComparison.Ordinal)) return "WebShell/ASP";
            return null;
        }

        private static XmlElement Parse(string xml)
        {
            if (String.IsNullOrEmpty(xml) || xml.Length > MaxBytes / 2) throw new XmlException();
            XmlReaderSettings settings = new XmlReaderSettings();
            settings.ProhibitDtd = true;
            settings.XmlResolver = null;
            XmlDocument doc = new XmlDocument();
            doc.XmlResolver = null;
            using (XmlReader reader = XmlReader.Create(new StringReader(xml), settings)) doc.Load(reader);
            if (doc.DocumentElement.Name != "Event" || doc.DocumentElement["System"] == null) throw new XmlException();
            return doc.DocumentElement;
        }

        private static string Field(XmlElement data, string key)
        {
            foreach (XmlNode item in data.ChildNodes)
            {
                XmlElement node = item as XmlElement;
                if (node != null && node.Name == "Data" && node.GetAttribute("Name") == key) return node.InnerText.Trim();
            }
            return "";
        }

        private static bool Inspect(CheckResult r, string xml)
        {
            XmlElement root = Parse(xml);
            XmlElement system = root["System"], data = root["EventData"];
            if (system["Provider"] == null || system["EventID"] == null || data == null) return false;
            string provider = system["Provider"].GetAttribute("Name"), id = system["EventID"].InnerText;
            string source = id;
            long record;
            if (system["EventRecordID"] != null && Int64.TryParse(system["EventRecordID"].InnerText, out record))
                source += " #" + record.ToString(CultureInfo.InvariantCulture);
            if (provider == Security && id == "4688")
            {
                string parent = Field(data, "ParentProcessName"), image = Field(data, "NewProcessName");
                if (parent.Length == 0 || parent == "-" || image.Length == 0 || image == "-") return false;
                Child(r, "Security " + source, parent, image, Field(data, "CommandLine"));
                return true;
            }
            if (provider != Defender) return false;
            string action;
            switch (id)
            {
                case "1116": action = "检测 / Detection"; break;
                case "1117": action = "已记录处置，请核对结果 / Action recorded. Verify outcome."; break;
                case "1118": action = "处置失败 / Action failed"; break;
                case "1119": action = "处置严重失败 / Critical action failure"; break;
                default: return false;
            }
            string name = Field(data, "Threat Name");
            if (name.Length == 0 || name == "-") return false;
            string family = ThreatFamily(name);
            if (family != null && ++r.DefenderHits <= 20) r.Add(Section, "Defender " + source, family + " · " + action);
            return true;
        }

        internal static void ReadEvent(CheckResult r, string xml)
        {
            try { if (Inspect(r, xml)) return; }
            catch (XmlException) { }
            r.Gap(Partial);
        }

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibraryW(string name);
        [DllImport("kernel32.dll")]
        private static extern bool FreeLibrary(IntPtr library);
        [DllImport("wevtapi.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr EvtQuery(IntPtr session, string path, string query, int flags);
        [DllImport("wevtapi.dll", SetLastError = true)]
        private static extern bool EvtNext(IntPtr query, int count, out IntPtr item, int timeout, int flags, out int returned);
        [DllImport("wevtapi.dll", SetLastError = true)]
        private static extern bool EvtRender(IntPtr context, IntPtr item, int flags, int size, IntPtr buffer, out int used, out int count);
        [DllImport("wevtapi.dll")]
        private static extern bool EvtClose(IntPtr handle);

        private static string Next(IntPtr query, IntPtr buffer)
        {
            IntPtr item;
            int count, used;
            if (!EvtNext(query, 1, out item, 750, 0, out count))
            {
                int code = Marshal.GetLastWin32Error();
                if (code == 259) return null; // ERROR_NO_MORE_ITEMS
                throw new Win32Exception(code);
            }
            try
            {
                // EvtRenderEventXml. Sizes are bytes including the final UTF-16 NUL.
                if (!EvtRender(IntPtr.Zero, item, 1, MaxBytes, buffer, out used, out count))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (used < 2 || used > MaxBytes || (used & 1) != 0) throw new XmlException();
                return Marshal.PtrToStringUni(buffer, used / 2 - 1);
            }
            finally { EvtClose(item); }
        }

        private static void Query(CheckResult r, bool security)
        {
            string label = security ? "Security 4688" : "Defender 1116–1119";
            string channel = security ? "Security" : Defender + "/Operational";
            DateTime from = r.StartedUtc.AddDays(-7);
            string filter = security ? "EventID=4688" : "(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119)";
            string xpath = "*[System[" + filter + " and TimeCreated[@SystemTime >= '" +
                from.ToString("o", CultureInfo.InvariantCulture) + "' and @SystemTime <= '" +
                r.StartedUtc.ToString("o", CultureInfo.InvariantCulture) + "']]]";
            IntPtr buffer = Marshal.AllocHGlobal(MaxBytes);
            IntPtr query = IntPtr.Zero;
            int seen = 0;
            try
            {
                // Earliest retained record, regardless of event type.
                query = EvtQuery(IntPtr.Zero, channel, "*", 0x101);
                if (query == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                string oldest = Next(query, buffer);
                XmlElement time = oldest == null ? null : Parse(oldest)["System"]["TimeCreated"];
                if (time == null || XmlConvert.ToDateTime(time.GetAttribute("SystemTime"), XmlDateTimeSerializationMode.Utc) > from)
                    r.Gap(label + " · 日志留存不足七天 / Less than seven days retained.");
                EvtClose(query);
                query = EvtQuery(IntPtr.Zero, channel, xpath, 0x201);
                if (query == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                Stopwatch clock = Stopwatch.StartNew();
                bool partial = false;
                while (seen < MaxEvents && clock.ElapsedMilliseconds < 8000)
                {
                    string xml = Next(query, buffer);
                    if (xml == null) break;
                    seen++;
                    if (!Inspect(r, xml)) partial = true;
                }
                if (partial) r.Gap(label + " · " + Partial);
                if (seen >= MaxEvents || clock.ElapsedMilliseconds >= 8000)
                    r.Gap(label + " · 达到事件数量或时间上限 / Event count or time limit reached.");
                if (security && seen == 0) r.Gap("未找到 4688，请核对进程审计 / No 4688 records. Check process creation auditing.");
            }
            catch (Exception) { r.Gap(label + " · 无法读取全部事件，请核对权限与日志状态 / Event read incomplete. Check permissions and channel status."); }
            finally
            {
                if (query != IntPtr.Zero) EvtClose(query);
                Marshal.FreeHGlobal(buffer);
            }
            r.Add(Section, label + " · 七天记录数 / Records read in 7 days", seen.ToString(CultureInfo.InvariantCulture));
        }

        internal static void Collect(CheckResult r)
        {
            try { Live(r); }
            catch (Exception) { r.Gap("实时 IIS 子进程查询未完成 / Live IIS child process check incomplete."); }
            IntPtr library = LoadLibraryW(Path.Combine(Environment.SystemDirectory, "wevtapi.dll"));
            if (library == IntPtr.Zero)
            {
                r.Gap("系统事件接口不可用 / Windows event API unavailable.");
                return;
            }
            try
            {
                Query(r, true);
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\WinDefend", false))
                {
                    if (key != null) Query(r, false);
                    else r.Gap("未安装 Defender，缺少相关审计 / Defender not installed. Its audit history is unavailable.");
                }
            }
            catch (Exception) { r.Gap("无法核实 Defender 服务或历史事件 / Defender service or history unavailable."); }
            finally { FreeLibrary(library); }
            if (r.HostSignals > 0 || r.DefenderHits > 0)
                r.Add(Section, "计数说明 / Counting", "按观察记录计数。同一进程或威胁可有多条记录。 / Multiple observations can refer to one process or threat.");
            if (r.HostSignals > 20 || r.DefenderHits > 20)
                r.Add(Section, "详情上限 / Detail limit", "每类最多显示 20 条 / Up to 20 records per type shown.");
        }
    }
}
