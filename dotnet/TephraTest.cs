// Conformance helpers for dotnet/Test-Tephra.ps1 (C# 5). Not part of the engine: consumers vendor Tephra.cs only.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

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
}
