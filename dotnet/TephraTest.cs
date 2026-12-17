// Conformance helpers for dotnet/Test-Tephra.ps1 (C# 5). Not part of the engine: consumers vendor Tephra.cs only.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace TephraEngine
{
    public static class ConformanceCase
    {
        static readonly HashSet<string> Bulky = new HashSet<string>(new string[] { "body", "js", "css", "robots" }, StringComparer.Ordinal);

        static HttpResponse Resp(Dictionary<string, object> d)
        {
            HttpResponse r = new HttpResponse();
            object v;
            if (d.TryGetValue("url", out v) && v != null) r.Url = (string)v;
            if (d.TryGetValue("status", out v) && v is long) r.Status = (int)(long)v;
            if (d.TryGetValue("body", out v) && v != null) r.Body = (string)v;
            if (d.TryGetValue("headers", out v) && v is List<object>)
                foreach (object h in (List<object>)v)
                {
                    List<object> p = (List<object>)h;
                    r.Headers.Add(new string[] { (string)p[0], (string)p[1] });
                }
            if (d.TryGetValue("request_cookies", out v) && v is List<object>)
                foreach (object c in (List<object>)v) r.RequestCookies.Add((string)c);
            return r;
        }

        public static Observation Observe(Dictionary<string, object> c)
        {
            Observation o = new Observation();
            object v;
            if (c.TryGetValue("port", out v) && v is long) o.Port = (int)(long)v;
            if (c.TryGetValue("observation", out v) && v is Dictionary<string, object>)
                foreach (KeyValuePair<string, object> kv in (Dictionary<string, object>)v)
                    foreach (object x in (List<object>)kv.Value) o.Add(kv.Key, (string)x);
            if (c.TryGetValue("http", out v) && v is Dictionary<string, object>) Http.Extract(o, "", Resp((Dictionary<string, object>)v));
            if (c.TryGetValue("probes", out v) && v is Dictionary<string, object>)
            {
                Dictionary<string, object> probes = (Dictionary<string, object>)v;
                List<string> keys = new List<string>(probes.Keys);
                keys.Sort(string.CompareOrdinal);
                foreach (string k in keys) Http.Extract(o, "path:" + k + ".", Resp((Dictionary<string, object>)probes[k]));
            }
            return o;
        }

        // The case's own assertions (require: product -> version, "" any, "*" some; absent: products that must not be
        // detected), which do not depend on the reference engine's output.
        public static List<string> CheckRequire(Dictionary<string, object> c, List<Detection> got)
        {
            List<string> fails = new List<string>();
            Dictionary<string, string> by = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (Detection d in got) by[d.Product] = d.Version;
            object v;
            if (c.TryGetValue("require", out v) && v is Dictionary<string, object>)
                foreach (KeyValuePair<string, object> kv in (Dictionary<string, object>)v)
                {
                    string want = kv.Value as string ?? "", have;
                    if (!by.TryGetValue(kv.Key, out have)) fails.Add(kv.Key + " not detected");
                    else if (want == "*" && have == "") fails.Add(kv.Key + " detected without a version");
                    else if (want != "" && want != "*" && have != want) fails.Add(kv.Key + " version '" + have + "', want '" + want + "'");
                }
            if (c.TryGetValue("absent", out v) && v is List<object>)
                foreach (object x in (List<object>)v) if (by.ContainsKey((string)x)) fails.Add(x + " detected, the case says it must not be");
            return fails;
        }

        public static bool IncludeUnverified(Dictionary<string, object> c)
        {
            object v;
            if (!c.TryGetValue("options", out v) || !(v is Dictionary<string, object>)) return false;
            object u;
            return ((Dictionary<string, object>)v).TryGetValue("include_unverified", out u) && u is bool && (bool)u;
        }

        // Canonical JSON of a parsed value: object keys sorted, so two values compare as strings.
        public static string Canon(object v)
        {
            if (v == null) return "null";
            if (v is string) return Json.Quote((string)v);
            if (v is bool) return (bool)v ? "true" : "false";
            if (v is long) return ((long)v).ToString(CultureInfo.InvariantCulture);
            if (v is double) return ((double)v).ToString("R", CultureInfo.InvariantCulture);
            if (v is List<object>)
            {
                StringBuilder b = new StringBuilder("[");
                List<object> l = (List<object>)v;
                for (int i = 0; i < l.Count; i++) { if (i > 0) b.Append(','); b.Append(Canon(l[i])); }
                return b.Append(']').ToString();
            }
            Dictionary<string, object> d = (Dictionary<string, object>)v;
            List<string> keys = new List<string>(d.Keys);
            keys.Sort(string.CompareOrdinal);
            StringBuilder o = new StringBuilder("{");
            for (int i = 0; i < keys.Count; i++) { if (i > 0) o.Append(','); o.Append(Json.Quote(keys[i])).Append(':').Append(Canon(d[keys[i]])); }
            return o.Append('}').ToString();
        }

        public static string Detections(List<Detection> ds)
        {
            StringBuilder b = new StringBuilder("[");
            for (int i = 0; i < ds.Count; i++) { if (i > 0) b.Append(','); b.Append(ds[i].ToJson()); }
            return Canon(Json.Parse(b.Append(']').ToString()));
        }

        public static string Extracted(Dictionary<string, object> c, Observation o)
        {
            object v;
            bool http = c.TryGetValue("http", out v) && v != null;
            bool probes = c.TryGetValue("probes", out v) && v is Dictionary<string, object> && ((Dictionary<string, object>)v).Count > 0;
            if (!http && !probes) return "null";
            Dictionary<string, object> given = c.TryGetValue("observation", out v) && v is Dictionary<string, object> ? (Dictionary<string, object>)v : new Dictionary<string, object>();
            Dictionary<string, object> outd = new Dictionary<string, object>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, List<string>> kv in o.Fields)
            {
                if (given.ContainsKey(kv.Key)) continue;
                string bas = kv.Key;
                int dot = kv.Key.LastIndexOf('.');
                if (kv.Key.StartsWith("path:", StringComparison.Ordinal) && dot > 0) bas = kv.Key.Substring(dot + 1);
                if (Bulky.Contains(bas)) continue;
                List<object> l = new List<object>();
                foreach (string s in kv.Value) l.Add(s);
                outd[kv.Key] = l;
            }
            return Canon(outd);
        }
    }

    // Unit checks the conformance cases cannot make: the scanners against the patterns they replace, their running
    // time, the end-of-value rule, the loader and the timeout count. Run() returns the failures.
    public static class SelfTest
    {
        // The specification's patterns, with the case of ASCII letters spelled out; quick on inputs this small.
        static readonly Regex OComment = new Regex("(?s)<!--.*?-->", RegexOptions.CultureInvariant);
        static readonly Regex OTitle = new Regex("(?s)<[tT][iI][tT][lL][eE](?:[\\t\\n\\f\\r ][^>]*)?>(.*?)</[tT][iI][tT][lL][eE]", RegexOptions.CultureInvariant);
        static readonly Regex OTag = new Regex("<([mM][eE][tT][aA]|[sS][cC][rR][iI][pP][tT]|[lL][iI][nN][kK])([\\t\\n\\f\\r ](?:[^>\"']|\"[^\"]*\"|'[^']*')*)?/?>", RegexOptions.CultureInvariant);
        static readonly string[] Atoms = new string[] { "<", ">", "\"", "'", "/", " ", "\n", "a", "=", "<meta", "<script", "<link", "<title", "</title",
            "<!--", "-->", "-", "x", "ſ", "K", "é", "\t", "<Meta ", "<LINK\n" };

        static string Tags(string page, bool oracle)
        {
            StringBuilder b = new StringBuilder();
            if (oracle) foreach (Match m in OTag.Matches(page)) b.Append(Text.Lower(m.Groups[1].Value)).Append('\u0001').Append(m.Groups[2].Value).Append('\u0002');
            else foreach (string[] t in Http.ScanTags(page)) b.Append(t[0]).Append('\u0001').Append(t[1]).Append('\u0002');
            return b.ToString();
        }

        static void Check(List<string> fails, string page)
        {
            if (fails.Count > 5) return;
            if (Http.StripComments(page) != OComment.Replace(page, "")) fails.Add("StripComments differs from the pattern on " + ConformanceCase.Canon(page));
            Match m = OTitle.Match(page);
            string t = Http.FindTitle(page);
            if ((t == null) != !m.Success || (t != null && t != m.Groups[1].Value)) fails.Add("FindTitle differs from the pattern on " + ConformanceCase.Canon(page));
            if (Tags(page, false) != Tags(page, true)) fails.Add("ScanTags differs from the pattern on " + ConformanceCase.Canon(page));
        }

        static string Repeat(string unit, int total)
        {
            StringBuilder b = new StringBuilder(total + unit.Length);
            while (b.Length < total) b.Append(unit);
            return b.ToString();
        }

        static bool Loads(string products)
        {
            try { Library.Parse("{\"format\":\"tephra/1\",\"version\":\"t\",\"products\":" + products + "}"); return true; }
            catch (FormatException) { return false; }
        }

        public static List<string> Run()
        {
            List<string> fails = new List<string>();
            foreach (string page in new string[] { "", "<", "<meta", "<meta>", "<META/>", "<meta/ x>", "<meta a=\"x>y\" b='\"' c>rest", "<meta a=\"<script src=x>",
                "<meta \"<meta \"<meta \"", "<meta a<meta a<meta a", "<!---->x<!-- a --> y <!-- unclosed", "<!--><!-->-->", "<title a<title>b</title>",
                "<title ><title>x</title", "<title>open", "<ſcript src=a>", "<linK rel=stylesheet href=a>" }) Check(fails, page);
            Random rnd = new Random(1);
            for (int i = 0; i < 60000; i++)
            {
                StringBuilder b = new StringBuilder();
                for (int k = i % 20 == 0 ? rnd.Next(40, 120) : rnd.Next(1, 16); k > 0; k--) b.Append(Atoms[rnd.Next(Atoms.Length)]);
                Check(fails, b.ToString());
            }
            // one megabyte of each shape that made the patterns quadratic
            string[][] shapes = new string[][] { new string[] { "unclosed comments", "<!--", "" }, new string[] { "unclosed titles", "<title>", "" },
                new string[] { "unclosed tags", "<meta a", "" }, new string[] { "unclosed strings", "<meta \"", "" },
                new string[] { "alternating quotes", "<meta '<link \"", "" }, new string[] { "tags then a quote", "<script x", "\"" } };
            foreach (string[] sh in shapes)
            {
                System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
                Http.HtmlFields(new Observation(), Repeat(sh[1], 1 << 20) + sh[2]);
                if (sw.Elapsed.TotalSeconds > 20) fails.Add(sh[0] + ": " + sw.Elapsed.TotalSeconds.ToString("F1", CultureInfo.InvariantCulture) + " s for 1 MiB");
            }
            // $ is the very end of the value unless the pattern starts with a global (?m)
            string[][] dollar = new string[][] { new string[] { "^a$", "^a\\z" }, new string[] { "(?i)^a[$]\\$b$|c$", "(?i)^a[$]\\$b\\z|c\\z" },
                new string[] { "(?m)^a$", "(?m)^a$" }, new string[] { "(?im)^a$", "(?im)^a$" }, new string[] { "[]$]$", "[]$]\\z" } };
            foreach (string[] d in dollar) if (Text.ToDotNet(d[0]) != d[1]) fails.Add("ToDotNet(" + d[0] + ") = " + Text.ToDotNet(d[0]) + ", want " + d[1]);
            // the loader
            string ok = "{\"id\":\"a\",\"name\":\"A\",\"kind\":\"app\",\"category\":\"CMS\",\"rules\":[RULES]}";
            string rule = "{\"id\":\"a:1\",\"field\":\"title\",\"match\":\"x\",\"basis\":\"docs\"}";
            if (!Loads("[" + ok.Replace("RULES", rule) + "]")) fails.Add("loader: a good library did not load");
            string[][] bad = new string[][] { new string[] { "no products", "[]" }, new string[] { "null product", "[null]" },
                new string[] { "null rule", "[" + ok.Replace("RULES", "null") + "]" }, new string[] { "duplicate rule", "[" + ok.Replace("RULES", rule + "," + rule) + "]" },
                new string[] { "match is a number", "[" + ok.Replace("RULES", rule.Replace("\"x\"", "123")) + "]" },
                new string[] { "unverified is a number", "[" + ok.Replace("RULES", rule.Replace("\"basis\"", "\"unverified\":1,\"basis\"")) + "]" },
                new string[] { "ports is a string", "[" + ok.Replace("RULES", rule.Replace("\"basis\"", "\"ports\":\"80\",\"basis\"")) + "]" },
                new string[] { "no field", "[" + ok.Replace("RULES", "{\"id\":\"a:1\",\"basis\":\"docs\"}") + "]" },
                new string[] { "null condition", "[" + ok.Replace("RULES", rule.Replace("\"basis\"", "\"and\":[null],\"basis\"")) + "]" } };
            foreach (string[] b in bad) if (Loads(b[1])) fails.Add("loader: accepted a library with " + b[0]);
            // a match that hits the timeout is counted for the caller, and a `not` condition that timed out does not pass
            int saved = Library.RegexTimeoutMs;
            Library.RegexTimeoutMs = 20;
            try
            {
                string slow = "(?:a|aa)*c";     // not in the portable dialect: here to make a match time out
                Library lib = Library.Parse("{\"format\":\"tephra/1\",\"version\":\"t\",\"products\":[{\"id\":\"a\",\"name\":\"A\",\"kind\":\"app\",\"category\":\"CMS\",\"rules\":["
                    + "{\"id\":\"a:1\",\"field\":\"body\",\"match\":\"" + slow + "\",\"basis\":\"docs\"},"
                    + "{\"id\":\"a:2\",\"field\":\"title\",\"match\":\"^t$\",\"and\":[{\"field\":\"body\",\"match\":\"" + slow + "\",\"not\":true}],\"basis\":\"docs\"}]}]}");
                Observation o = new Observation();
                o.Add("body", Repeat("a", 4000)); o.Add("title", "t");
                int timeouts;
                List<Detection> ds = lib.Match(o, false, out timeouts);
                if (timeouts < 2) fails.Add("timeouts: " + timeouts + " reported, want 2");
                if (ds.Count != 0) fails.Add("timeouts: a rule fired on a `not` condition that timed out");
            }
            finally { Library.RegexTimeoutMs = saved; Library.Timeouts = 0; }
            return fails;
        }
    }
}
