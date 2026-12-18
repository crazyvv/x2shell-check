// Local inventory only. File versions and QFE dates are not a security baseline.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace NemesLegacy
{
    internal static class Host
    {
        private const string Os = "系统 / Operating system";
        private const string Net = ".NET Framework";
        private const string Unknown = "未知 / Unknown";
        private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

        internal static void Collect(CheckResult r)
        {
            ReadOs(r);
            try { ReadFramework(r); }
            catch (Exception) { r.Gap("无法完成 .NET 清单 / Could not complete the .NET inventory."); }
            ReadUpdates(r);
        }

        // A provider can block before it returns an enumerator. Limit both the
        // enumeration and the wait. The worker never holds the report object.
        private static List<string[]> Query(CheckResult r, string section, string source, string[] columns, int limit)
        {
            List<string[]> rows = new List<string[]>();
            bool complete = false;
            Thread worker = new Thread(delegate()
            {
                try
                {
                    ManagementScope scope = new ManagementScope(@"\\.\root\cimv2");
                    EnumerationOptions options = new EnumerationOptions();
                    options.ReturnImmediately = true;
                    options.Rewindable = false;
                    options.Timeout = TimeSpan.FromSeconds(5);
                    ObjectQuery query = new ObjectQuery("SELECT " + string.Join(",", columns) + " FROM " + source);
                    using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(scope, query, options))
                    using (ManagementObjectCollection results = searcher.Get())
                    {
                        foreach (ManagementBaseObject item in results)
                        {
                            using (item)
                            {
                                if (rows.Count >= limit) return;
                                string[] values = new string[columns.Length];
                                for (int i = 0; i < columns.Length; i++)
                                {
                                    string value = Convert.ToString(item[columns[i]], Invariant);
                                    values[i] = value.Length > 256 ? "" : Regex.Replace(value, @"\p{C}", " ").Trim();
                                }
                                rows.Add(values);
                            }
                        }
                    }
                    complete = true;
                }
                catch (Exception) { complete = false; }
            });
            worker.IsBackground = true;
            worker.Start();
            if (!worker.Join(10000))
            {
                r.Gap(section + " · WMI 查询超时 / WMI query timed out.");
                return new List<string[]>();
            }
            if (!complete || rows.Count == 0)
                r.Gap(section + " · WMI 清单为空、读取中断或达到上限 / WMI inventory is empty, interrupted or truncated.");
            return rows;
        }

        // DMTF offsets are signed minutes. Do not substitute the current local
        // time zone or accept CIM wildcard fields as evidence of a reboot.
        internal static string BootTimeUtc(string dmtf)
        {
            if (dmtf == null || !Regex.IsMatch(dmtf, @"\A[0-9]{14}\.[0-9]{6}[+-][0-9]{3}\z")) return null;
            DateTime date;
            if (!DateTime.TryParseExact(dmtf.Substring(0, 21), "yyyyMMddHHmmss.ffffff",
                Invariant, DateTimeStyles.None, out date)) return null;
            int offset = int.Parse(dmtf.Substring(21), Invariant);
            if (Math.Abs(offset) > 14 * 60) return null;
            try { return date.AddMinutes(-offset).ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", Invariant); }
            catch (ArgumentOutOfRangeException) { return null; }
        }

        private static void ReadOs(CheckResult r)
        {
            string[] columns = { "Caption", "Version", "BuildNumber", "ProductType", "LastBootUpTime", "OSArchitecture" };
            List<string[]> rows = Query(r, Os, "Win32_OperatingSystem", columns, 1);
            if (rows.Count != 0)
            {
                string[] row = rows[0];
                int.TryParse(row[2], out r.Build);
                int.TryParse(row[3], out r.ProductType);
                r.BootUtc = BootTimeUtc(row[4]);
                r.Add(Os, "系统版本 / OS version", row[0] + " " + row[1] + " " + row[5]);
            }
            if (r.Build <= 0 || r.ProductType < 1 || r.ProductType > 3)
            {
                r.Gap("系统类型或构建号缺少 WMI 证据 / WMI did not confirm the OS type or build.");
                try
                {
                    const string nt = @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
                    const string options = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions";
                    if (r.Build <= 0)
                        int.TryParse(Registry.GetValue(nt, "CurrentBuildNumber", "") as string, out r.Build);
                    if (r.ProductType < 1 || r.ProductType > 3)
                    {
                        string kind = Registry.GetValue(options, "ProductType", "") as string;
                        r.ProductType = kind == "WinNT" ? 1 : kind == "LanmanNT" ? 2 : kind == "ServerNT" ? 3 : 0;
                    }
                }
                catch (Exception) { r.Gap("系统注册表不可读 / OS registry unavailable."); }
            }
            r.Add(Os, "构建号 / Build", r.Build > 0 ? r.Build.ToString(Invariant) : Unknown);
            r.Add(Os, "产品类型 / ProductType", r.ProductType > 0 ? r.ProductType.ToString(Invariant) : Unknown);
            if (string.IsNullOrEmpty(r.BootUtc))
                r.Gap("无法确认整机启动时间 / Could not verify the system boot time.");
            r.Add(Os, "整机启动时间 / Last boot (UTC)", r.BootUtc ?? Unknown);
        }

        internal static string FrameworkLine(int? release, string version)
        {
            if (!release.HasValue)
                return version != null && Regex.IsMatch(version, @"\A4\.0(?:\.[0-9]+){0,2}\z") ? "4.0" : null;
            if (release >= 533320) return "4.8.1";
            if (release >= 528040) return "4.8";
            if (release >= 461808) return "4.7.2";
            if (release >= 461308) return "4.7.1";
            if (release >= 460798) return "4.7";
            if (release >= 394802) return "4.6.2";
            if (release >= 394254) return "4.6.1";
            if (release >= 393295) return "4.6";
            if (release >= 379893) return "4.5.2";
            if (release >= 378675) return "4.5.1";
            if (release >= 378389) return "4.5";
            return null;
        }

        // RegistryView is not available in .NET 2.0. Request the two views
        // explicitly and never collapse an access failure into a missing key.
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyEx(IntPtr parent, string name, int reserved, int access, out IntPtr key);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int RegQueryValueEx(IntPtr key, string name, IntPtr reserved, out int type,
            [Out] byte[] data, ref int length);
        [DllImport("advapi32.dll")]
        private static extern int RegCloseKey(IntPtr key);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsWow64Process(IntPtr process, out bool wow64);

        private sealed class Registration
        {
            internal bool Missing;
            internal int? Install;
            internal int? Release;
            internal string Version;

            internal bool? Present
            {
                get
                {
                    if (Missing || (Install == 0 && Release == null)) return false;
                    if (Install == 1 || (Install == null && Release > 0)) return true;
                    return null;
                }
            }
        }

        private static object ReadValue(IntPtr key, string name, int expectedType)
        {
            byte[] data = new byte[256];
            int size = data.Length;
            int type;
            int result = RegQueryValueEx(key, name, IntPtr.Zero, out type, data, ref size);
            if (result == 2) return null; // ERROR_FILE_NOT_FOUND
            if (result != 0 || type != expectedType) throw new InvalidDataException();
            if (type == 4 && size == 4) return BitConverter.ToInt32(data, 0);
            if (type == 1 && size % 2 == 0)
                return Regex.Replace(Encoding.Unicode.GetString(data, 0, size).TrimEnd('\0'), @"\p{C}", " ");
            throw new InvalidDataException();
        }

        private static Registration ReadView(CheckResult r, string branch, int view)
        {
            string name = branch + (view == 0x100 ? " (64-bit)" : " (32-bit)");
            Registration reg = new Registration();
            IntPtr key;
            int result = RegOpenKeyEx(new IntPtr(unchecked((int)0x80000002)),
                @"SOFTWARE\Microsoft\NET Framework Setup\NDP\" + branch, 0, 1 | view, out key);
            if (result == 2)
            {
                reg.Missing = true;
                r.Add(Net, name, "无登记 / No registration");
                return reg;
            }
            if (result == 0)
            {
                try
                {
                    reg.Install = (int?)ReadValue(key, "Install", 4);
                    if (branch.StartsWith("v4", StringComparison.Ordinal))
                        reg.Release = (int?)ReadValue(key, "Release", 4);
                    reg.Version = (string)ReadValue(key, "Version", 1);
                    r.Add(Net, name, "Install=" + (reg.Install.HasValue ? reg.Install.ToString() : "-")
                        + " · Version=" + (reg.Version ?? "-")
                        + " · Release=" + (reg.Release.HasValue ? reg.Release.ToString() : "-"));
                    return reg;
                }
                catch (InvalidDataException) { }
                finally { RegCloseKey(key); }
            }
            r.Gap(name + " · 注册表不可读或格式异常 / Registry data unavailable or invalid.");
            return null;
        }

        private static Registration ReadBranch(CheckResult r, string branch, bool x64)
        {
            Registration a = ReadView(r, branch, 0x200);
            if (!x64) return a;
            Registration b = ReadView(r, branch, 0x100);
            if (a == null || b == null) return null;
            if (a.Missing) return b;
            if (b.Missing) return a;
            if (a.Install != b.Install || a.Release != b.Release ||
                (branch == @"v4\Full" && a.Release == null && a.Version != b.Version))
            {
                r.Gap(branch + " · 32/64 位登记冲突 / Conflicting 32-bit and 64-bit registration.");
                return null;
            }
            return a;
        }

        private static bool? Installed(Registration entry)
        {
            return entry == null ? null : entry.Present;
        }

        private static string Status(bool? installed)
        {
            if (installed == null) return Unknown;
            return installed.Value ? "已安装 / Installed" : "未检出 / Not detected";
        }

        private static void ReadFramework(CheckResult r)
        {
            bool x64 = IntPtr.Size == 8;
            if (!x64 && !IsWow64Process(new IntPtr(-1), out x64))
            {
                r.Gap("无法确认系统位数 / Native architecture unavailable.");
                return;
            }
            bool? net2 = Installed(ReadBranch(r, "v2.0.50727", x64));
            r.Net35 = Installed(ReadBranch(r, "v3.5", x64));
            Registration full = ReadBranch(r, @"v4\Full", x64);
            r.Net4 = Installed(full);
            if (r.Net4 == false && Installed(ReadBranch(r, @"v4\Client", x64)) != false)
                r.Net4 = null;

            // CLR 2 is shared. A System.Web.dll there does not prove 3.5 is installed.
            string windows = Path.GetDirectoryName(Environment.SystemDirectory);
            ReadDlls(r, windows, x64, false, net2 == true || r.Net35 == true);
            if (ReadDlls(r, windows, x64, true, r.Net4 == true) && r.Net4 == false)
                r.Net4 = null;
            string line = r.Net4 == true ? FrameworkLine(full.Release, full.Version) : null;
            if (r.Net35 == null || r.Net4 == null || (r.Net4 == true && line == null))
                r.Gap("无法完整核实 .NET 分支 / Could not verify all .NET registrations.");
            r.Add(Net, "2.0", Status(net2));
            r.Add(Net, "3.5", Status(r.Net35));
            r.Add(Net, "4.x Full", Status(r.Net4) + (r.Net4 == true ? " · " + (line ?? Unknown) : ""));
        }

        private static bool ReadDlls(CheckResult r, string windows, bool x64, bool clr4, bool expected)
        {
            string clr = clr4 ? "v4.0.30319" : "v2.0.50727";
            string gac = clr4 ? @"Microsoft.NET\assembly\" : @"assembly\";
            string suffix = clr4 ? @"\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a" : @"\System.Web\2.0.0.0__b03f5f7f11d50a3a";
            // Probe only the well-known identity. No recursive scan of the GAC.
            bool msil = ReadDll(r, windows, gac + "GAC_MSIL" + suffix);
            bool found = msil;
            foreach (string bits in x64 ? new string[] { "32", "64" } : new string[] { "32" })
            {
                string framework = bits == "64" ? "Framework64" : "Framework";
                bool disk = ReadDll(r, windows, @"Microsoft.NET\" + framework + "\\" + clr);
                bool cached = ReadDll(r, windows, gac + "GAC_" + bits + suffix);
                if (disk || cached) found = true;
                else if (expected && !msil)
                    r.Gap(clr + " (" + bits + "-bit) · 无可读的 System.Web.dll / No readable System.Web.dll.");
            }
            return found;
        }

        private static bool ReadDll(CheckResult r, string windows, string folder)
        {
            string relative = folder + @"\System.Web.dll";
            try
            {
                string path = Path.Combine(windows, relative);
                if (!SafePath.Local(path)) return false;
                FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
                if (info.FileMajorPart <= 0) throw new InvalidDataException();
                string version = string.Format(Invariant, "{0}.{1}.{2}.{3}", info.FileMajorPart,
                    info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
                r.Add("磁盘文件 / On-disk files", relative, version);
                return true;
            }
            catch (Exception)
            {
                r.Gap(relative + " · 无法读取版本 / File version unavailable.");
                return false;
            }
        }

        internal static bool IsKb(string kb)
        {
            return kb != null && Regex.IsMatch(kb, @"\A[Kk][Bb][0-9]{4,10}\z");
        }

        private static void ReadUpdates(CheckResult r)
        {
            const string section = "已登记补丁 / Registered updates (QFE)";
            r.Add(section, "范围 / Scope", "仅列 WMI 报告的 KB 与原始日期，不能证明漏洞已修复或补丁后已重启。"
                + " / WMI KBs and dates as reported. These do not establish CVE coverage or reboot order.");
            string[] columns = { "HotFixID", "InstalledOn" };
            List<string[]> updates = Query(r, section, "Win32_QuickFixEngineering", columns, 512);
            int count = 0;
            foreach (string[] row in updates)
            {
                if (!IsKb(row[0])) continue;
                r.Add(section, row[0].ToUpperInvariant(), row[1].Length == 0 ? Unknown : row[1]);
                count++;
            }
            if (updates.Count > 0 && count == 0)
                r.Gap("未读到有效的 KB 编号 / No valid KB numbers in the QFE inventory.");
        }
    }
}
