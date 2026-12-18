using System;
using System.Globalization;
using System.Reflection;
using System.IO;
using System.Text;

namespace NemesLegacy
{
    // Keep the CLR 2 build independent of System.Web, JSON.NET and PowerShell.
    internal static class Reports
    {
        private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

        private static string Quote(string value)
        {
            if (value == null) return "null";
            StringBuilder s = new StringBuilder("\"");
            foreach (char c in value)
            {
                if (c == '"' || c == '\\') s.Append('\\').Append(c);
                else if (c < ' ' || c == '<' || c == '>' || c == '&' || Char.IsSurrogate(c))
                    s.Append("\\u").Append(((int)c).ToString("x4", Invariant));
                else s.Append(c);
            }
            return s.Append('"').ToString();
        }

        private static string Flag(bool? value)
        {
            return value.HasValue ? (value.Value ? "true" : "false") : "null";
        }

        internal static string Json(CheckResult r)
        {
            StringBuilder s = new StringBuilder("{\n");
            s.Append("\"ToolVersion\":").Append(Quote(Program.Version));
            s.Append(",\"Engine\":\"Legacy\",\"Host\":").Append(Quote(r.Machine));
            s.Append(",\"StartUtc\":").Append(Quote(r.StartedUtc.ToString("o", Invariant)));
            s.Append(",\"BootUtc\":").Append(Quote(r.BootUtc));
            s.AppendFormat(Invariant, ",\"Build\":{0},\"ProductType\":{1}", r.Build, r.ProductType);
            s.Append(",\"WebServiceInstalled\":").Append(Flag(r.WebService));
            s.Append(",\"WebServerFeatureInstalled\":").Append(Flag(r.WebFeature));
            s.Append(",\"W3CEnabled\":").Append(Flag(r.W3CEnabled));
            s.Append(",\"Net35\":").Append(Flag(r.Net35)).Append(",\"Net4\":").Append(Flag(r.Net4));
            s.Append(",\"WorkerCount\":").Append(r.Workers < 0 ? "null" : r.Workers.ToString(Invariant));
            s.AppendFormat(Invariant, ",\"Days\":7,\"GapCount\":{0},\"ProcessSignals\":{1},\"DefenderRecords\":{2}",
                r.Gaps, r.HostSignals, r.DefenderHits);
            s.Append(",\n\"Decision\":{\"CoverageState\":\"LIMITED\",\"Risk\":").Append(Quote(r.Risk));
            s.Append(",\"Description\":").Append(Quote(r.Headline)).Append(",\"Advice\":").Append(Quote(r.Advice));
            AppendCve(s, "Framework", Check.FrameworkId, r.FrameworkState, r.FrameworkHits, r.Framework);
            AppendCve(s, "IIS", Check.IisId, r.IisState, r.IisHits, r.Iis);
            s.Append("},\n\"Evidence\":[");
            bool first = true;
            foreach (Row row in r.Rows)
            {
                if (!first) s.Append(',');
                first = false;
                s.Append("\n{\"Section\":").Append(Quote(row.Section)).Append(",\"Name\":").Append(Quote(row.Name))
                    .Append(",\"Value\":").Append(Quote(row.Value)).Append('}');
            }
            return s.Append("\n]}\n").ToString();
        }

        private static void AppendCve(StringBuilder s, string label, string id, string state, int count, string description)
        {
            s.Append(",\"").Append(label).Append("\":{\"CVE\":").Append(Quote(id));
            s.Append(",\"PatchState\":").Append(Quote(state)).Append(",\"Description\":").Append(Quote(description));
            s.Append(",\"SuspiciousRequests\":").Append(count.ToString(Invariant)).Append('}');
        }

        private static string Cell(string value)
        {
            string trimmed = value.TrimStart();
            if (trimmed.Length > 0 && "=+-@".IndexOf(trimmed[0]) >= 0) value = "'" + value;
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        internal static string Csv(CheckResult r)
        {
            string[] columns = {r.Machine, r.StartedUtc.ToString("u", Invariant), Program.Version, "Legacy",
                r.Build.ToString(Invariant), r.Risk, r.Headline, r.FrameworkState, r.IisState,
                r.FrameworkHits.ToString(Invariant), r.IisHits.ToString(Invariant),
                r.HostSignals.ToString(Invariant), r.DefenderHits.ToString(Invariant),
                "LIMITED", r.Gaps.ToString(Invariant), r.Advice};
            for (int i = 0; i < columns.Length; ++i) columns[i] = Cell(columns[i]);
            return "Host,CollectedUTC,ToolVersion,Engine,Build,Risk,Description,CVE-2026-142748,CVE-2026-105519,FrameworkRequests,IISRequests,ProcessSignals,DefenderRecords,CoverageState,GapCount,Advice\r\n"
                + String.Join(",", columns) + "\r\n";
        }

        private static string HtmlText(string value)
        {
            return value.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
        }

        internal static string Html(CheckResult r)
        {
            StringBuilder s = new StringBuilder("<!DOCTYPE html><html lang='zh-CN'><head><meta http-equiv='Content-Type' content='text/html; charset=utf-8'>");
            s.Append("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>NemesIIS Local | Legacy</title>");
            s.Append("<style>body{background:#f3f6f9;color:#17304a;font:16px/1.55 'Segoe UI','Microsoft YaHei',sans-serif;margin:24px auto;max-width:1100px;padding:0 20px}h1{font-size:24px}h2{color:#8e4606;font-size:21px}div,table{background:white;border:1px solid #cad6e0}div{padding:0 20px;border-left:5px solid #bd660f;margin-bottom:22px}table{width:100%;border-collapse:collapse}th,td{border-bottom:1px solid #dde6ee;padding:9px;text-align:left;word-break:break-all}th{background:#15334b;color:white}</style></head><body>");
            s.Append("<h1>NemesIIS Local ").Append(Program.Version).Append(" · 兼容版 / Legacy</h1><div><h2>")
                .Append(HtmlText(r.Headline)).Append("</h2><p><b>").Append(Check.FrameworkId).Append("</b> · ")
                .Append(HtmlText(r.Framework)).Append("</p><p><b>").Append(Check.IisId).Append("</b> · ")
                .Append(HtmlText(r.Iis)).Append("</p><p>").Append(HtmlText(r.Traces)).Append("</p><p>")
                .Append(HtmlText(r.Advice)).Append("</p><p>有限排查，无法证明安全。 / Limited coverage. No assurance of safety.</p></div>");
            s.Append("<table><thead><tr><th>范围 / Scope</th><th>项目 / Item</th><th>依据 / Evidence</th></tr></thead><tbody>");
            foreach (Row row in r.Rows)
                s.Append("<tr><td>").Append(HtmlText(row.Section)).Append("</td><td>").Append(HtmlText(row.Name))
                    .Append("</td><td>").Append(HtmlText(row.Value)).Append("</td></tr>");
            return s.Append("</tbody></table></body></html>").ToString();
        }

        private static void Write(string dir, string name, string text, bool bom)
        {
            if (!SafePath.Local(dir)) throw new IOException();
            byte[] bytes = new UTF8Encoding(bom).GetBytes(text);
            using (FileStream output = new FileStream(Path.Combine(dir, name), FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (bom) output.Write(new byte[] { 0xef, 0xbb, 0xbf }, 0, 3);
                output.Write(bytes, 0, bytes.Length);
            }
        }

        internal static string Save(CheckResult r)
        {
            string root = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            if (!SafePath.Local(root)) throw new IOException();
            string name = "NemesIIS-Legacy-" + r.StartedUtc.ToString("yyyyMMdd'T'HHmmss'Z'", Invariant)
                + "-" + Guid.NewGuid().ToString("N").Substring(0, 12);
            string dir = Path.Combine(root, name);
            if (Directory.Exists(dir)) throw new IOException();
            Directory.CreateDirectory(dir);
            Write(dir, "result.json", Json(r), false);
            Write(dir, "summary.csv", Csv(r), true);
            Write(dir, "report.html", Html(r), true);
            string report = Path.Combine(dir, "report.html");
            if (!SafePath.Local(report)) throw new IOException();
            return report;
        }
    }
}
