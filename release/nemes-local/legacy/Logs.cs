// Read only local text logs. A request indicator never establishes successful exploitation.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace NemesLegacy
{
    internal static class Logs
    {
        private const string Section = "请求日志 / Request logs";
        private const int MaxLine = 65536;
        private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly char[] Spaces = new char[] { ' ', '\t' };
        private static readonly string[] Dates = new string[] { "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd HH:mm:ss.FFFFFFF" };

        // CLR 2 has no Regex timeout. Keep every repetition bounded and inputs short.
        private const RegexOptions Flags = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        private static readonly Regex Dot = new Regex(@"(?:^|/)\.{2,32}\s{0,16}/", Flags);
        private static readonly Regex Parent = new Regex(@"/\.\.(?:[/\?]|\z)", Flags);
        private static readonly Regex Handler = new Regex(@"/webresource\.axd(?:[/\?]|\z)", Flags);
        private static readonly Regex Quote = new Regex(@"[“”＂""]|%u(?:201c|201d|ff02)", Flags);
        private static readonly Regex Break = new Regex(@"[\r\n\u0085\u2028\u2029]|%u(?:2028|2029)", Flags);
        private static readonly Regex Source = new Regex(@"\bshared\s{1,16}sub\s{1,16}new\b|#end\s{1,16}externalsource\b", Flags);
        private static readonly Regex BeginSub = new Regex(@"\bshared\s{1,16}sub\b", Flags);
        private static readonly Regex EndSub = new Regex(@"\bend\s{1,16}sub\b", Flags);
        private static readonly Regex Site = new Regex(@"\AW3SVC[0-9]{1,10}\z", Flags);
        private static readonly char[] Marks = new char[] { '%', '"', '(', '\r', '\n', '“', '”', '＂', '\u0085', '\u2028', '\u2029' };

        private static string Decode(string value)
        {
            for (int i = 0; i < 2 && value.IndexOf('%') >= 0; i++)
            {
                string next = Uri.UnescapeDataString(value);
                if (next == value) break;
                value = next;
            }
            return value.Replace('\\', '/');
        }

        private static bool Marker(string value)
        {
            return value.IndexOf("/(x(", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        // A handler alone is common. Do not combine markers across unrelated parameters.
        private static bool HandlerClue(string query, bool marker, bool parent)
        {
            for (int i = 0; i < query.Length; )
            {
                int end = query.IndexOf('&', i);
                if (end < 0) end = query.Length;
                int eq = query.IndexOf('=', i, end - i);
                int start = eq < 0 ? i : eq + 1;
                string value = query.Substring(start, end - start);
                if ((marker || Marker(value)) && (parent || Parent.IsMatch(value))) return true;
                i = end + 1;
            }
            return false;
        }

        // Same two combinations as the full scanner. A method or HTTP status alone has no weight.
        internal static int Classify(string method, string path, string query, int status)
        {
            if (String.IsNullOrEmpty(path) || path.Length > MaxLine || (query != null && query.Length > MaxLine)) return 0;
            int fragment = path.IndexOf('#');
            if (fragment >= 0) path = path.Substring(0, fragment);
            int sep = path.IndexOf('?');
            string suffix = sep < 0 ? "" : path.Substring(sep + 1);
            if (sep >= 0) path = path.Substring(0, sep);
            if (path.IndexOfAny(Marks) < 0 && !path.Contains("..") && !Handler.IsMatch(path.Replace('\\', '/'))) return 0;
            try
            {
                path = Decode(path);
                bool dot = Dot.IsMatch(path), quote = Quote.IsMatch(path), newline = Break.IsMatch(path);
                bool framework = (quote && newline) || (dot && (quote || newline));
                bool marker = Marker(path), parent = Parent.IsMatch(path);
                bool iis = marker && parent;
                bool handler = !iis && Handler.IsMatch(path);
                bool language = !framework && (dot || quote || newline);
                if (language || handler)
                {
                    suffix = Decode(suffix);
                    query = Decode(query ?? "");
                    if (language)
                    {
                        string text = (path + "?" + suffix + "&" + query).Replace('+', ' ');
                        framework = Source.IsMatch(text) || (BeginSub.IsMatch(text) && EndSub.IsMatch(text));
                    }
                    if (handler) iis = HandlerClue(suffix, marker, parent) || HandlerClue(query, marker, parent);
                }
                if (iis) return framework ? 3 : 2;
                if (framework || (dot && (marker || path.IndexOf("/(s(", StringComparison.OrdinalIgnoreCase) >= 0)) ||
                    ((dot || quote) && path.IndexOf("/winsxs/", StringComparison.OrdinalIgnoreCase) >= 0)) return 1;
            }
            catch (UriFormatException) { return 0; }
            return 0;
        }

        // .NET 2 Directory.GetFiles materializes the entire directory before the caller can
        // enforce a budget. Use the Windows cursor and never recurse through reparse points.
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindData
        {
            internal uint Attributes, CreatedLow, CreatedHigh, AccessLow, AccessHigh, WrittenLow, WrittenHigh;
            internal uint SizeHigh, SizeLow, Reserved0, Reserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] internal string ShortName;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string pattern, out FindData data);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool FindNextFileW(IntPtr handle, out FindData data);
        [DllImport("kernel32.dll")]
        private static extern bool FindClose(IntPtr handle);

        private sealed class Columns
        {
            internal int Width, Date, Time, Uri, Query, Status, Method;
            internal bool MissingQuery;

            internal static Columns Parse(string[] names)
            {
                if (names.Length > 128) return null;
                Dictionary<string, int> fields = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < names.Length; i++)
                {
                    if (fields.ContainsKey(names[i])) return null;
                    fields.Add(names[i], i);
                }
                Columns c = new Columns();
                c.Width = names.Length;
                if (!fields.TryGetValue("date", out c.Date) || !fields.TryGetValue("time", out c.Time)) return null;
                if (!fields.TryGetValue("sc-status", out c.Status)) c.Status = -1;
                if (!fields.TryGetValue("cs-method", out c.Method)) c.Method = -1;
                if (!fields.TryGetValue("cs-uri-query", out c.Query)) c.Query = -1;
                c.MissingQuery = c.Query < 0 && !fields.ContainsKey("cs-uri");
                if (c.Query < 0 && fields.TryGetValue("cs-uri", out c.Uri)) return c;
                if (!fields.TryGetValue("cs-uri-stem", out c.Uri) && !fields.TryGetValue("cs-uri", out c.Uri)) return null;
                return c;
            }

            // Versions of HTTP.sys differ in whether they record cs-version.
            internal static Columns HttpError(string[] values)
            {
                if (values.Length < 9) return null;
                Columns c = new Columns();
                c.Time = 1;
                c.Method = values[6].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase) ||
                    (values[6] == "-" && Char.IsLetter(values[7][0])) ? 7 : 6;
                c.Uri = c.Method + 1;
                c.Status = c.Uri + 1;
                c.Query = -1;
                return values.Length > c.Status ? c : null;
            }
        }

        private sealed class Scan
        {
            private readonly bool http;
            private readonly CheckResult result;
            private readonly DateTime since, until;
            private readonly Stopwatch clock = Stopwatch.StartNew();
            private readonly Dictionary<string, bool> visited = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            private readonly List<KeyValuePair<long, string>> logs = new List<KeyValuePair<long, string>>();
            private readonly Dictionary<DateTime, bool> dates = new Dictionary<DateTime, bool>();
            private int entries, files, rows, malformed, framework, iis, both, success;
            private int remaining = 16 * 1024 * 1024;
            private DateTime earliest = DateTime.MaxValue, latest = DateTime.MinValue;
            private bool limited, inaccessible, incomplete, emptySite;

            internal Scan(CheckResult r, bool errors)
            {
                result = r;
                http = errors;
                until = r.StartedUtc;
                since = until.AddDays(-7);
            }

            private bool Expired()
            {
                if (clock.ElapsedMilliseconds < 3000) return false;
                limited = true;
                return true;
            }

            internal void DirectoryAt(string path, bool descend)
            {
                if (entries >= 4096 || Expired()) { limited = true; return; }
                try
                {
                    if (!SafePath.Local(path)) { inaccessible = true; return; }
                    string root = Path.GetFullPath(path).TrimEnd('\\', '/');
                    if (visited.ContainsKey(root)) return;
                    visited.Add(root, true);
                    int before = logs.Count;
                    bool site = !http && Site.IsMatch(Path.GetFileName(root));
                    FindData d;
                    IntPtr find = FindFirstFileW(root + "\\*", out d);
                    if (find == new IntPtr(-1))
                    {
                        if (Marshal.GetLastWin32Error() != 2) inaccessible = true;
                        else if (site) emptySite = true;
                        return;
                    }
                    try
                    {
                        do
                        {
                            if (++entries > 4096 || Expired()) { limited = true; return; }
                            if (d.Name == "." || d.Name == "..") continue;
                            bool directory = (d.Attributes & (uint)FileAttributes.Directory) != 0;
                            if (directory ? !descend || !Site.IsMatch(d.Name) :
                                !d.Name.EndsWith(".log", StringComparison.OrdinalIgnoreCase) &&
                                !d.Name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)) continue;
                            if ((d.Attributes & (uint)FileAttributes.ReparsePoint) != 0) { inaccessible = true; continue; }
                            string item = root + "\\" + d.Name;
                            if (directory) DirectoryAt(item, false);
                            else
                            {
                                long written = ((long)d.WrittenHigh << 32) | d.WrittenLow;
                                if (written >= since.ToFileTimeUtc()) logs.Add(new KeyValuePair<long, string>(written, item));
                            }
                        } while (FindNextFileW(find, out d));
                        if (Marshal.GetLastWin32Error() != 18) inaccessible = true;
                        if (site && before == logs.Count) emptySite = true;
                    }
                    finally { FindClose(find); }
                }
                catch (Exception) { inaccessible = true; }
            }

            private bool Record(string[] fields, Columns c)
            {
                if (fields.Length > 128) return false;
                if (c == null && http) c = Columns.HttpError(fields);
                if (c == null || (c.Width != 0 && c.Width != fields.Length)) return false;
                DateTime utc;
                if (!DateTime.TryParseExact(fields[c.Date] + " " + fields[c.Time], Dates, Invariant,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out utc)) return false;
                if (utc < since || utc > until) return true;
                int status = 0;
                if (c.Status >= 0 && !(http && fields[c.Status] == "-"))
                {
                    string code = fields[c.Status];
                    if (code.Length != 3 || !Int32.TryParse(code, NumberStyles.None, Invariant, out status)) return false;
                }
                if (fields[c.Uri] == "-" && !http) return false;
                rows++;
                dates[utc.Date] = true;
                if (utc < earliest) earliest = utc;
                if (utc > latest) latest = utc;
                if (!http && c.MissingQuery) incomplete = true;
                int kind = Classify(c.Method < 0 ? "" : fields[c.Method], fields[c.Uri], c.Query < 0 ? "" : fields[c.Query], status);
                if ((kind & 1) != 0) framework++;
                if ((kind & 2) != 0) iis++;
                if (kind == 3) both++;
                if (kind != 0 && status >= 200 && status <= 299) success++;
                return true;
            }

            private void ReadFile(string path)
            {
                if (!SafePath.Local(path)) { inaccessible = true; return; }
                const int MaxFile = 2 * 1024 * 1024;
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long size = stream.Length;
                    int take = (int)Math.Min(size, Math.Min(remaining, MaxFile));
                    bool tail = take < size;
                    if (tail) limited = true;
                    byte[] bytes = new byte[take];
                    int prefix = tail ? Math.Min(8192, take / 4) : 0;
                    remaining -= take;
                    files++;
                    Columns columns = null;
                    bool headerSeen = false;
                    for (int part = tail ? 0 : 1; part < 2; part++)
                    {
                        bool headerOnly = part == 0;
                        int length = headerOnly ? prefix : take - prefix;
                        if (!headerOnly && tail) stream.Seek(size - length, SeekOrigin.Begin);
                        int used = 0;
                        while (used < length)
                        {
                            if (Expired()) return;
                            int n = stream.Read(bytes, used, Math.Min(length - used, 65536));
                            if (n == 0) { inaccessible = true; return; }
                            used += n;
                        }
                        bool skip = !headerOnly && tail;
                        for (int start = 0; start < used; )
                        {
                            if (Expired()) return;
                            int end = Array.IndexOf<byte>(bytes, 10, start, used - start);
                            if (end < 0) { if (!headerOnly) malformed++; break; }
                            int offset = start;
                            start = end + 1;
                            if (skip) { skip = false; continue; }
                            if (end > offset && bytes[end - 1] == 13) end--;
                            if (end - offset > MaxLine) { malformed++; continue; }
                            if (end == offset) continue;
                            string line;
                            try { line = Utf8.GetString(bytes, offset, end - offset).TrimStart('\ufeff'); }
                            catch (DecoderFallbackException) { malformed++; continue; }
                            if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase))
                            {
                                headerSeen = true;
                                columns = Columns.Parse(line.Substring(8).Split(Spaces, 129, StringSplitOptions.RemoveEmptyEntries));
                                if (columns == null) malformed++;
                            }
                            else if (!headerOnly && !line.StartsWith("#", StringComparison.Ordinal))
                            {
                                if ((headerSeen && columns == null) ||
                                    !Record(line.Split(Spaces, 129, StringSplitOptions.RemoveEmptyEntries), columns)) malformed++;
                            }
                        }
                    }
                }
            }

            internal void Finish()
            {
                logs.Sort(delegate(KeyValuePair<long, string> a, KeyValuePair<long, string> b) { return b.Key.CompareTo(a.Key); });
                foreach (KeyValuePair<long, string> file in logs)
                {
                    if (files >= 64 || remaining <= 0 || Expired()) { limited = true; break; }
                    try { ReadFile(file.Value); }
                    catch (Exception) { inaccessible = true; }
                }
                result.FrameworkHits += framework;
                result.IisHits += iis;
                string label = http ? "HTTPERR" : "W3C";
                result.Add(Section, label + " 文件 / Files", files.ToString(Invariant));
                result.Add(Section, label + " 近七天记录 / Records in seven days", rows.ToString(Invariant));
                if (rows > 0)
                    result.Add(Section, label + " 记录日期 / Dates (UTC)", earliest.ToString("yyyy-MM-dd", Invariant) + " - " + latest.ToString("yyyy-MM-dd", Invariant));
                result.Add(Section, label + " 可疑请求 / Suspicious requests", (framework + iis - both).ToString(Invariant));
                if (both > 0) result.Add(Section, label + " 同时命中两组特征 / Requests matching both rules", both.ToString(Invariant));
                result.Add(Section, label + " 可疑请求中返回 2xx / Flagged requests with 2xx", success.ToString(Invariant));
                if (limited) result.Gap(label + " 达到文件、字节或时间上限，仅检查部分记录 / File, byte or time limit reached. Only some records were checked.");
                if (inaccessible) result.Gap(label + " 路径不可用，或部分文件未能安全读取 / A path was unavailable or some files could not be read safely.");
                if (malformed != 0) result.Gap(label + " 已跳过过长、不完整或格式异常的行 / Long, incomplete or invalid rows skipped · " + malformed.ToString(Invariant));
                if (incomplete) result.Gap("部分 W3C 记录缺少查询字段 / Some W3C records lack a query field.");
                if (emptySite) result.Gap("部分站点目录未发现近期 W3C 日志 / Some site directories had no recent W3C logs.");
                if (!http)
                {
                    bool sparse = earliest > since.AddDays(1) || latest < until.AddDays(-1);
                    for (DateTime day = since.Date.AddDays(1); day < until.Date; day = day.AddDays(1))
                        if (!dates.ContainsKey(day)) sparse = true;
                    if (sparse) result.Gap("W3C 七天内部分时段没有记录，请核对留存和流量 / W3C records do not span all seven days. Check retention and traffic.");
                }
            }
        }

        internal static void Collect(CheckResult r)
        {
            Scan w3c = new Scan(r, false);
            int roots = 0;
            foreach (string root in r.LogRoots)
            {
                if (++roots > 128) { r.Gap("W3C 目录数超限 / W3C directory limit reached."); break; }
                w3c.DirectoryAt(root, true);
            }
            string system = Environment.SystemDirectory;
            if (roots == 0) w3c.DirectoryAt(Path.Combine(Path.GetPathRoot(system), @"inetpub\logs\LogFiles"), true);
            w3c.Finish();

            Scan errors = new Scan(r, true);
            string logBase = Path.Combine(system, "LogFiles");
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\HTTP\Parameters", false))
                {
                    if (key != null)
                    {
                        if (Convert.ToString(key.GetValue("EnableErrorLogging"), Invariant) == "0")
                            r.Gap("HTTPERR 记录已关闭 / HTTPERR logging is disabled.");
                        string custom = key.GetValue("ErrorLoggingDir") as string;
                        if (!String.IsNullOrEmpty(custom)) logBase = custom;
                    }
                }
                errors.DirectoryAt(Path.Combine(logBase, "HTTPERR"), false);
            }
            catch (Exception) { r.Gap("HTTPERR 配置不可读 / HTTPERR configuration could not be read."); }
            errors.Finish();
            r.Add(Section, "判读 / Interpretation", "请求特征和 2xx 状态均无法证明利用成功。HTTPERR 由 HTTP.sys 记录。 / Request clues and 2xx responses do not prove exploitation. HTTP.sys records HTTPERR.");
        }
    }
}
