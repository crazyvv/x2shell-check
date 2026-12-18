using System;
using System.IO;
using System.Text;

namespace NemesLegacy
{
    internal static class Tests
    {
        private static int count;
        private static void Require(bool condition, string name)
        {
            if (!condition) throw new Exception(name);
            count++;
        }

        private static CheckResult Config(string body)
        {
            CheckResult r = new CheckResult();
            string xml = "<configuration><system.applicationHost>" + body + "</system.applicationHost></configuration>";
            using (Stream stream = new MemoryStream(Encoding.UTF8.GetBytes(xml))) Iis.ReadConfig(r, stream);
            return r;
        }

        private static void Main()
        {
            Console.WriteLine("CLR=" + Environment.Version.Major);
            foreach (int build in new int[] {6001, 6002, 6003, 7600, 7601, 9200, 9600})
            {
                Require(Check.IsLegacyServer(build, 2) && Check.IsLegacyServer(build, 3) &&
                    !Check.IsLegacyServer(build, 1), "legacy server classification");
                CheckResult r = new CheckResult();
                r.Build = build; r.ProductType = 3; r.Net35 = true; r.Net4 = true;
                r.WebService = true; r.WebFeature = true; r.Workers = 0;
                r.W3CEnabled = true;
                Check.Assess(r);
                Require(r.FrameworkState == "UNKNOWN" && r.IisState == "UNKNOWN" && r.Risk == "UNKNOWN", "no imported baselines");
                r.W3CEnabled = false; Check.Assess(r);
                Require(r.IisState == "UNKNOWN", "disabled logging still in scope");
                r.WebService = false; Check.Assess(r);
                Require(r.IisState == "UNKNOWN", "feature/service conflict");
                r.WebFeature = false; r.W3CEnabled = true; Check.Assess(r);
                Require(r.IisState == "NOT_APPLICABLE", "stale logging after removal");
                r.Net35 = r.Net4 = false; r.IisHits = 1; Check.Assess(r);
                Require(r.FrameworkState == "NOT_APPLICABLE" && r.Risk == "REVIEW_REQUESTS", "retain previous request");
                r.HostSignals = 1; Check.Assess(r);
                Require(r.Risk == "REVIEW_HOST", "prioritize host evidence");
            }
            Require(!Check.IsLegacyServer(20348, 3) && !Check.IsLegacyServer(0, 0), "no guessed profiles");
            Require(Host.FrameworkLine(null, "4.0.30319") == "4.0" && Host.FrameworkLine(528040, "") == "4.8", "framework detection");
            Require(Host.BootTimeUtc("20261216000000.000000+480") == "2026-12-15T16:00:00.000000Z" &&
                Host.BootTimeUtc("invalid") == null, "DMTF boot");
            Require(!Host.IsKb("KB1234 x") && Host.IsKb("KB5137299"), "exact KB");
            Require(Config("<sites><site id='1'/></sites>").W3CEnabled == true, "default W3C without traffic");
            Require(Config("<sites><siteDefaults><logFile enabled='false'/></siteDefaults><site id='1'/></sites>").W3CEnabled == false, "inherited off");
            Require(Config("<sites><siteDefaults><logFile enabled='false'/></siteDefaults><site id='1'><logFile enabled='true' logTargetW3C='ETW'/></site></sites>").W3CEnabled == true, "site override ETW");
            Require(Config("<log centralLogFileMode='CentralW3C'/><sites/>").W3CEnabled == true, "central logging");
            Require(Config("<sites configSource='external'/>").W3CEnabled == null, "external config");
            Require(Config("<sites>").W3CEnabled == null, "broken config");
            Require(!SafePath.Local(@"\\untrusted\share") && !SafePath.Local(@"C:\x:y") && !SafePath.Local("file:///x"), "reject external paths");
            Require(Logs.Classify("GET", "/assets/WebResource.axd", "d=data&t=987", 200) == 0, "ordinary handler");
            Require(Logs.Classify("GET", "/note%22%0Atext", "-", 400) == 1, "framework request fixture");
            Require(Logs.Classify("GET", "/assets/WebResource.axd", "test=/(x(label/%252E%252E/", 404) == 2, "IIS request fixture");
            Require(!Events.SuspiciousChild("w3wp.exe", @"C:\Windows\Microsoft.NET\Framework\v4.0.30319\vbc.exe"), "normal compiler");
            CheckResult sample = new CheckResult();
            Events.ReadEvent(sample, "<Event><System><Provider Name='Microsoft-Windows-Windows Defender'/><EventID>1116</EventID></System><EventData><Data Name='Threat Name'>Worm:Win32/IISNemes.GBD</Data><Data Name='Path'>private-path</Data></EventData></Event>");
            Require(sample.DefenderHits == 1, "Defender signal");
            sample.Machine = "=test";
            sample.Add("Host", "test", "<script>uid</script>\"\n&中文");
            Check.Assess(sample);
            Require(Reports.Csv(sample).StartsWith("Host,") && Reports.Csv(sample).Contains("\"'=test\""), "CSV formula protection");
            Require(!Reports.Html(sample).Contains("<script>") && !Reports.Json(sample).Contains("private-path"), "escape and redact");
            Require(Reports.Json(sample).Contains(Check.IisId) && Reports.Json(sample).Contains(Check.FrameworkId), "independent CVEs");
            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            {
                string path = Reports.Save(sample);
                Require(File.Exists(path), "create all reports on request");
                CheckResult live = Check.Run();
                Require(live.Build > 0 && live.ProductType > 1 && live.Net4 == true && live.Workers >= 0 &&
                    live.WebService.HasValue && live.BootUtc != null && !String.IsNullOrEmpty(live.Advice), "live Windows host inventory");
                Console.WriteLine("Legacy Windows inventory build=" + live.Build + " service=" + live.WebService + " coverage=LIMITED");
            }
            Console.WriteLine("PASS legacy assertions=" + count);
        }
    }
}
