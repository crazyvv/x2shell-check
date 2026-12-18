// IIS inventory for CLR 2.0. No service control, remote queries or application code.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Xml;
using Microsoft.Win32;

namespace NemesLegacy
{
    internal static class Iis
    {
        private const string Unknown = "未知 / Unknown";
        private const string DefaultFolder = @"%SystemDrive%\inetpub\logs\LogFiles";
        private const int MaxConfigBytes = 4 * 1024 * 1024;
        private const int MaxRoots = 128;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManager(string machine, string database, int access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenService(IntPtr manager, string name, int access);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatus(IntPtr service, IntPtr status);

        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);

        private static string Presence(bool? present)
        {
            if (!present.HasValue) return Unknown;
            return present.Value ? "已安装 / Installed" : "未安装 / Not installed";
        }

        private static bool? Service(out string state)
        {
            state = Unknown;
            IntPtr scm = OpenSCManager(null, null, 1); // SC_MANAGER_CONNECT
            if (scm == IntPtr.Zero) return null;
            try
            {
                IntPtr service = OpenService(scm, "W3SVC", 4); // SERVICE_QUERY_STATUS
                if (service == IntPtr.Zero)
                {
                    if (Marshal.GetLastWin32Error() == 1060) return false; // ERROR_SERVICE_DOES_NOT_EXIST
                    return null;
                }
                try
                {
                    // SERVICE_STATUS consists of seven DWORDs. Query only the current state.
                    IntPtr data = Marshal.AllocHGlobal(7 * 4);
                    try
                    {
                        if (QueryServiceStatus(service, data))
                        {
                            switch (Marshal.ReadInt32(data, 4))
                            {
                                case 1: state = "已停止 / Stopped"; break;
                                case 4: state = "运行中 / Running"; break;
                                case 7: state = "已暂停 / Paused"; break;
                                default: state = "状态变更中 / Transitioning"; break;
                            }
                        }
                    }
                    finally { Marshal.FreeHGlobal(data); }
                    return true;
                }
                finally { CloseServiceHandle(service); }
            }
            finally { CloseServiceHandle(scm); }
        }

        private static bool? Feature(bool server)
        {
            // Win32_ServerFeature on Server 2008: ID 140 is the Web Server role
            // service. Parent ID 2 can survive with only management tools.
            // https://learn.microsoft.com/windows/win32/wmisdk/win32-serverfeature
            string query = server ? "SELECT ID FROM Win32_ServerFeature WHERE ID=140"
                : "SELECT InstallState FROM Win32_OptionalFeature WHERE Name='IIS-WebServer'";
            try
            {
                using (ManagementObjectSearcher search = new ManagementObjectSearcher(@"root\cimv2", query))
                {
                    search.Options.Timeout = TimeSpan.FromSeconds(6);
                    search.Options.Rewindable = false;
                    using (ManagementObjectCollection rows = search.Get())
                    {
                        foreach (ManagementObject row in rows)
                        {
                            using (row)
                            {
                                if (server) return true;
                                int state = Convert.ToInt32(row["InstallState"], CultureInfo.InvariantCulture);
                                if (state == 1) return true;
                                if (state == 2 || state == 3) return false;
                            }
                        }
                    }
                    if (server) return false;
                }
            }
            catch (Exception) { } // This provider may be unavailable on earlier Windows versions.
            return null;
        }

        private static bool? Component(RegistryKey key, string name)
        {
            if (key == null) return null;
            object value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (!(value is int)) return null;
            if ((int)value == 0) return false;
            if ((int)value == 1) return true;
            return null;
        }

        private static void Inventory(CheckResult r)
        {
            string state = Unknown;
            bool? registered = null;
            try { r.WebService = Service(out state); }
            catch (Exception) { r.WebService = null; }
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\W3SVC"))
                    registered = key != null;
            }
            catch (Exception) { r.Gap("无法读取 W3SVC 注册信息 / W3SVC registration is unreadable."); }
            if (r.WebService == false && registered != false) r.WebService = null;
            if (!r.WebService.HasValue || (r.WebService == true && (registered == false || state == Unknown)))
                r.Gap("W3SVC 证据不足或不一致 / W3SVC evidence is incomplete or inconsistent.");
            r.Add("IIS", "W3SVC", Presence(r.WebService) + (r.WebService == true ? " · " + state : ""));

            r.WebFeature = Feature(false) ?? Feature(true);
            string version = Unknown;
            bool? asp = null;
            try
            {
                using (RegistryKey info = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\InetStp"))
                {
                    if (info != null)
                    {
                        object major = info.GetValue("MajorVersion"), minor = info.GetValue("MinorVersion");
                        if (major is int && minor is int) version = major + "." + minor;
                    }
                }
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\InetStp\Components"))
                {
                    bool? web = Component(key, "WebServer") ?? Component(key, "W3SVC");
                    if (!r.WebFeature.HasValue && web == true) r.WebFeature = true;
                    bool? old = Component(key, "ASPNET"), newer = Component(key, "ASPNET45");
                    if (old == true || newer == true) asp = true;
                    else if (old == false && newer == false) asp = false;
                }
            }
            catch (Exception) { r.Gap("IIS 组件信息不可读 / IIS component inventory is unreadable."); }
            if (!r.WebFeature.HasValue)
                r.Gap("无法确认 Web 服务器子功能 / The Web Server subfeature could not be verified.");
            r.Add("IIS", "Web 服务器 / Web Server", Presence(r.WebFeature));
            r.Add("IIS", "IIS 版本 / IIS version", version);
            r.Add("IIS", "ASP.NET 组件 / ASP.NET feature", Presence(asp));

            try
            {
                Process[] workers = Process.GetProcessesByName("w3wp");
                r.Workers = workers.Length;
                foreach (Process worker in workers) worker.Dispose();
            }
            catch (Exception) { r.Workers = -1; }
            if (r.Workers < 0) r.Gap("工作进程清单不可读 / Cannot enumerate IIS workers.");
            r.Add("IIS", "工作进程 / w3wp.exe", r.Workers < 0 ? Unknown : r.Workers.ToString(CultureInfo.InvariantCulture));
        }

        // CLR 2 has no MaxCharactersInDocument. Bound bytes and XML complexity
        // before building a DOM. The caller owns the input stream.
        private static XmlDocument Parse(Stream input)
        {
            XmlReaderSettings settings = new XmlReaderSettings();
#pragma warning disable 618
            settings.ProhibitDtd = true; // CLR 2 has no DtdProcessing property.
#pragma warning restore 618
            settings.XmlResolver = null;
            settings.IgnoreComments = true;
            settings.IgnoreProcessingInstructions = true;
            settings.IgnoreWhitespace = true;
            using (MemoryStream buffer = new MemoryStream())
            {
                byte[] chunk = new byte[8192];
                int read;
                while ((read = input.Read(chunk, 0, chunk.Length)) > 0)
                {
                    if (buffer.Length + read > MaxConfigBytes) throw new InvalidDataException();
                    buffer.Write(chunk, 0, read);
                }
                buffer.Position = 0;
                int nodes = 0;
                using (XmlReader reader = XmlReader.Create(buffer, settings))
                {
                    while (reader.Read())
                    {
                        nodes += 1 + reader.AttributeCount;
                        if (reader.Depth > 64 || nodes > 60000) throw new InvalidDataException();
                    }
                }
                buffer.Position = 0;
                XmlDocument doc = new XmlDocument();
                doc.XmlResolver = null;
                using (XmlReader reader = XmlReader.Create(buffer, settings)) doc.Load(reader);
                if (doc.DocumentElement == null || doc.DocumentElement.Name != "configuration")
                    throw new InvalidDataException();
                return doc;
            }
        }

        private static bool Is(string value, string expected)
        {
            return String.Equals(value, expected, StringComparison.OrdinalIgnoreCase);
        }

        private static string Attr(XmlElement node, string name, string fallback)
        {
            if (node == null || !node.HasAttribute(name)) return fallback;
            string value = node.GetAttribute(name);
            if (value.Length > 1024) throw new InvalidDataException();
            return value.Trim();
        }

        private static bool? Flag(string value)
        {
            if (Is(value, "true") || value == "1") return true;
            if (Is(value, "false") || value == "0") return false;
            return null;
        }

        private static bool AddRoot(CheckResult r, string folder, string suffix)
        {
            try
            {
                if (folder.Length == 0 || folder.Length > 1024) return false;
                string path = Environment.ExpandEnvironmentVariables(folder);
                if (suffix.Length > 0) path = Path.Combine(path, suffix);
                if (!SafePath.Local(path) || !Directory.Exists(path)) return false;
                if (!r.LogRoots.Contains(path)) r.LogRoots.Add(path);
                return true;
            }
            catch (Exception) { return false; }
        }

        private static void Logging(CheckResult r, XmlElement host)
        {
            XmlElement sites = host["sites"], log = host["log"];
            if ((sites != null && sites.HasAttribute("configSource")) || (log != null && log.HasAttribute("configSource")))
                throw new InvalidDataException();
            XmlNodeList rows = host.SelectNodes("sites/site");
            r.Add("IIS", "站点 / Sites", rows.Count.ToString(CultureInfo.InvariantCulture));
            string central = Attr(log, "centralLogFileMode", "Site");
            bool missing = false, unknown = false, etw = false, other = false;
            string summary = Unknown;
            if (Is(central, "CentralW3C") || central == "2")
            {
                XmlElement target = log["centralW3CLogFile"];
                r.W3CEnabled = Flag(Attr(target, "enabled", "true"));
                if (r.W3CEnabled == true)
                {
                    summary = "集中 W3C / Central W3C";
                    missing = !AddRoot(r, Attr(target, "directory", DefaultFolder), "");
                }
                else if (r.W3CEnabled == false) summary = "已关闭 / Disabled";
            }
            else if (Is(central, "CentralBinary") || central == "1")
            {
                bool? enabled = Flag(Attr(log["centralBinaryLogFile"], "enabled", "true"));
                if (enabled.HasValue)
                {
                    r.W3CEnabled = false;
                    summary = enabled.Value ? "集中二进制 / Central binary" : "已关闭 / Disabled";
                }
            }
            else if (Is(central, "Site") || central == "0")
            {
                XmlElement defaults = host.SelectSingleNode("sites/siteDefaults/logFile") as XmlElement;
                string defaultEnabled = Attr(defaults, "enabled", "true");
                string defaultFormat = Attr(defaults, "logFormat", "W3C");
                string defaultTarget = Attr(defaults, "logTargetW3C", "File");
                string defaultDirectory = Attr(defaults, "directory", DefaultFolder);
                int configured = 0, attempts = 0;
                foreach (XmlElement site in rows)
                {
                    XmlElement file = site["logFile"];
                    bool? enabled = Flag(Attr(file, "enabled", defaultEnabled));
                    if (!enabled.HasValue) { unknown = true; continue; }
                    if (!enabled.Value) continue;
                    string format = Attr(file, "logFormat", defaultFormat);
                    if (format != "2" && !Is(format, "W3C"))
                    {
                        if (Is(format, "NCSA") || Is(format, "IIS") || Is(format, "Custom") ||
                            format == "0" || format == "1" || format == "3") other = true;
                        else unknown = true;
                        continue;
                    }
                    string target = Attr(file, "logTargetW3C", defaultTarget).Replace(" ", "");
                    if (target == "2" || Is(target, "ETW")) { configured++; etw = true; continue; }
                    if (target != "1" && target != "3" && !Is(target, "File") &&
                        !Is(target, "File,ETW") && !Is(target, "ETW,File")) { unknown = true; continue; }
                    // Determine W3C enablement before looking for files or directories.
                    configured++;
                    uint id;
                    if (++attempts > MaxRoots || !UInt32.TryParse(site.GetAttribute("id"), NumberStyles.None,
                        CultureInfo.InvariantCulture, out id) || id == 0) { missing = true; continue; }
                    string folder = Attr(file, "directory", defaultDirectory);
                    if (!AddRoot(r, folder, "W3SVC" + id.ToString(CultureInfo.InvariantCulture))) missing = true;
                }
                if (configured > 0)
                {
                    r.W3CEnabled = true;
                    summary = configured + " / " + rows.Count + " 个站点启用 / sites enabled";
                }
                else if (rows.Count == 0) summary = "未配置站点 / No sites";
                else if (!unknown)
                {
                    r.W3CEnabled = false;
                    summary = other ? "非 W3C 格式 / Non-W3C format" : "已关闭 / Disabled";
                }
            }
            r.Add("IIS", "W3C 配置 / W3C config", summary);
            if (unknown || !r.W3CEnabled.HasValue) r.Gap("部分 W3C 设置未确认 / W3C settings are incomplete.");
            if (missing) r.Gap("部分日志目录不存在、不可读或超限 / Some log folders are missing, unreadable or over the limit.");
            if (etw) r.Gap("未读取 ETW 跟踪 / ETW-only logs were not collected.");
            if (other) r.Gap("部分站点使用其他日志格式 / Some sites use other log formats.");
        }

        internal static void ReadConfig(CheckResult r, Stream input)
        {
            r.W3CEnabled = null;
            try
            {
                XmlDocument doc = Parse(input);
                XmlElement host = doc.DocumentElement["system.applicationHost"];
                if (host == null || host.HasAttribute("configSource")) throw new InvalidDataException();
                bool asp = false;
                foreach (XmlElement handler in doc.SelectNodes("//system.webServer/handlers/add"))
                {
                    if (handler.GetAttribute("type").StartsWith("System.Web.", StringComparison.OrdinalIgnoreCase) ||
                        handler.GetAttribute("scriptProcessor").IndexOf("aspnet_isapi.dll", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        asp = true;
                        break;
                    }
                }
                r.Add("IIS", "ASP.NET 映射 / ASP.NET mappings",
                    asp ? "检出 / Detected" : "未在主配置中检出 / Not seen in main config");
                Logging(r, host);
            }
            catch (Exception)
            {
                r.W3CEnabled = null;
                r.Add("IIS", "W3C 配置 / W3C config", Unknown);
                r.Gap("IIS 配置无效、超限或引用外部文件 / IIS configuration is invalid, oversized or external.");
            }
        }

        internal static void Collect(CheckResult r)
        {
            Inventory(r);
            r.W3CEnabled = null;
            try
            {
                string folder = Path.Combine(Environment.SystemDirectory, @"inetsrv\config");
                if (!SafePath.Local(folder))
                {
                    bool absent = r.WebService == false && r.WebFeature == false && r.Workers == 0;
                    r.Add("IIS", "W3C 配置 / W3C config", absent ? "不适用 / Not applicable" : Unknown);
                    if (!absent) r.Gap("本机 IIS 配置目录不可用 / Local IIS configuration folder unavailable.");
                    return;
                }
                if (Directory.GetFileSystemEntries(folder, "redirection.config").Length > 0)
                {
                    string redirect = Path.Combine(folder, "redirection.config");
                    if (!SafePath.Local(redirect)) throw new InvalidDataException();
                    using (Stream input = File.Open(redirect, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        XmlElement node = Parse(input).DocumentElement["configurationRedirection"];
                        if (node != null && (node.HasAttribute("configSource") || Flag(Attr(node, "enabled", "false")) != false))
                        {
                            r.Add("IIS", "W3C 配置 / W3C config", Unknown);
                            r.Gap("共享 IIS 配置未读取 / Shared IIS configuration was not accessed.");
                            return;
                        }
                    }
                }
                string path = Path.Combine(folder, "applicationHost.config");
                if (!SafePath.Local(path)) throw new InvalidDataException();
                using (Stream input = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    ReadConfig(r, input);
            }
            catch (Exception)
            {
                r.Add("IIS", "W3C 配置 / W3C config", Unknown);
                r.Gap("无法安全读取本机 IIS 配置 / Cannot safely read local IIS configuration.");
            }
        }
    }
}
