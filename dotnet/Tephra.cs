// Tephra engine for .NET: C# 5, .NET Framework 4.7.2 or later (Windows PowerShell 5.1 Add-Type) and .NET 6 or
// later (PowerShell 7). No packages. Loads a built Tephra library (dist/tephra.json), extracts fields from HTTP
// responses and matches observations the way the reference Go engine does (docs/SPEC.md). Hinterland embeds this
// file; dotnet/Test-Tephra.ps1 checks it gives the Go engine's output for every case in conformance/.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace TephraEngine
{
    // ------------------------------------------------------------------------------------------ JSON (minimal)
    public static class Json
    {
        public static object Parse(string s)
        {
            int i = 0;
            object v = Value(s, ref i);
            Ws(s, ref i);
            if (i != s.Length) throw new FormatException("JSON: trailing text at " + i);
            return v;
        }

        static void Ws(string s, ref int i)
        {
            while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++;
        }

        static object Value(string s, ref int i)
        {
            Ws(s, ref i);
            if (i >= s.Length) throw new FormatException("JSON: unexpected end");
            char c = s[i];
            if (c == '{')
            {
                Dictionary<string, object> d = new Dictionary<string, object>(StringComparer.Ordinal);
                i++; Ws(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; return d; }
                while (true)
                {
                    Ws(s, ref i);
                    string k = Str(s, ref i);
                    Ws(s, ref i);
                    if (i >= s.Length || s[i] != ':') throw new FormatException("JSON: ':' expected at " + i);
                    i++;
                    d[k] = Value(s, ref i);
                    Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == '}') { i++; return d; }
                    throw new FormatException("JSON: ',' or '}' expected at " + i);
                }
            }
            if (c == '[')
            {
                List<object> l = new List<object>();
                i++; Ws(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; return l; }
                while (true)
                {
                    l.Add(Value(s, ref i));
                    Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == ']') { i++; return l; }
                    throw new FormatException("JSON: ',' or ']' expected at " + i);
                }
            }
            if (c == '"') return Str(s, ref i);
            if (string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return true; }
            if (string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return false; }
            if (string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return null; }
            int st = i;
            while (i < s.Length && "+-0123456789.eE".IndexOf(s[i]) >= 0) i++;
            if (st == i) throw new FormatException("JSON: unexpected '" + c + "' at " + i);
            string num = s.Substring(st, i - st);
            long n;
            if (long.TryParse(num, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out n)) return n;
            return double.Parse(num, NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        static string Str(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') throw new FormatException("JSON: string expected at " + i);
            i++;
            StringBuilder b = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return b.ToString();
                if (c != '\\') { b.Append(c); continue; }
                if (i >= s.Length) break;
                char e = s[i++];
                switch (e)
                {
                    case '"': b.Append('"'); break;
                    case '\\': b.Append('\\'); break;
                    case '/': b.Append('/'); break;
                    case 'b': b.Append('\b'); break;
                    case 'f': b.Append('\f'); break;
                    case 'n': b.Append('\n'); break;
                    case 'r': b.Append('\r'); break;
                    case 't': b.Append('\t'); break;
                    case 'u':
                        b.Append((char)int.Parse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 4;
                        break;
                    default: throw new FormatException("JSON: bad escape at " + i);
                }
            }
            throw new FormatException("JSON: unterminated string");
        }

        public static string Quote(string s)
        {
            StringBuilder b = new StringBuilder("\"");
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': b.Append("\\\""); break;
                    case '\\': b.Append("\\\\"); break;
                    case '\n': b.Append("\\n"); break;
                    case '\r': b.Append("\\r"); break;
                    case '\t': b.Append("\\t"); break;
                    default:
                        if (c < 0x20) b.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else b.Append(c);
                        break;
                }
            }
            return b.Append('"').ToString();
        }
    }

    // ------------------------------------------------------------------------------------------ helpers
    public static class Text
    {
        public const string WhiteSpace = " \t\n\v\f\r";

        // ASCII white space only: the engines agree on no other.
        public static string Trim(string s) { return s == null ? "" : s.Trim(WhiteSpace.ToCharArray()); }

        // The value of a single-line field: each CR and LF becomes a space, then the value is trimmed.
        public static string SingleLine(string s)
        {
            if (s == null) return "";
            if (s.IndexOf('\r') >= 0 || s.IndexOf('\n') >= 0) s = s.Replace('\r', ' ').Replace('\n', ' ');
            return Trim(s);
        }

        // (?i) folds ASCII letters only (docs/SPEC.md): the letters .NET could fold onto ASCII ones (Kelvin sign, long
        // s, dotted and dotless i) are replaced by U+FFFD, which folds onto nothing. A pattern is ASCII (with \xHH
        // for Latin-1), so it cannot tell the replacement from the original in any other way, and a match's offsets
        // in the result are its offsets in s.
        static readonly char[] FoldChars = new char[] { '\u212A', '\u017F', '\u0130', '\u0131' };
        public static string FoldSafe(string s)
        {
            if (s == null) return "";
            if (s.IndexOfAny(FoldChars) < 0) return s;
            return s.Replace('\u212A', '\uFFFD').Replace('\u017F', '\uFFFD').Replace('\u0130', '\uFFFD').Replace('\u0131', '\uFFFD');
        }

        // The first n characters (code points, as the other engines count them) of s.
        public static string Cut(string s, int n)
        {
            if (s.Length <= n) return s;
            int i = 0;
            for (int cp = 0; i < s.Length && cp < n; cp++)
                i += (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) ? 2 : 1;
            return s.Substring(0, i);
        }

        // ASCII letters only, so every engine lower-cases field names the same way.
        public static string Lower(string s)
        {
            if (s == null) return "";
            char[] a = null;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c >= 'A' && c <= 'Z') { if (a == null) a = s.ToCharArray(); a[i] = (char)(c + 32); }
            }
            return a == null ? s : new string(a);
        }

        // Prefilter folding: ASCII letters plus the letters that case-fold onto them (Kelvin sign, long s, dotted and
        // dotless i).
        public static string Fold(string s)
        {
            StringBuilder b = null;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i], f = c;
                if (c >= 'A' && c <= 'Z') f = (char)(c + 32);
                else if (c == 'K') f = 'k';
                else if (c == 'ſ') f = 's';
                else if (c == 'İ' || c == 'ı') f = 'i';
                if (f != c && b == null) { b = new StringBuilder(s.Length); b.Append(s, 0, i); }
                if (b != null) b.Append(f);
            }
            return b == null ? s : b.ToString();
        }

        static readonly Regex VersionRe = new Regex("^[0-9][0-9A-Za-z.+_~()-]{0,63}$", RegexOptions.CultureInvariant);
        public static bool ValidVersion(string s) { return VersionRe.IsMatch(s); }

        public static string CpeWithVersion(string stem, string version)
        {
            if (string.IsNullOrEmpty(version)) return stem + ":*:*:*:*:*:*:*:*";
            StringBuilder b = new StringBuilder();
            foreach (char c in version)
            {
                bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
                if (!plain) b.Append('\\');
                b.Append(c);
            }
            return stem + ":" + b.ToString() + ":*:*:*:*:*:*:*";
        }

        public static string DecodeBase64(string v)
        {
            string t = Trim(v);
            if (t.Length == 0 || t.Length > 65536) return null;
            foreach (char c in t)
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '=')) return null;
            t = t.Replace('-', '+').Replace('_', '/').TrimEnd('=');
            if (t.Length % 4 == 1) return null;
            if (t.Length % 4 == 2) t += "=="; else if (t.Length % 4 == 3) t += "=";
            try { return new UTF8Encoding(false, true).GetString(Convert.FromBase64String(t)); }
            catch (FormatException) { return null; }
            catch (ArgumentException) { return null; }
        }

        // Translates a pattern of Tephra's portable dialect (docs/SPEC.md) into .NET syntax: (?P<name> becomes
        // (?<name>, \b and \B become ASCII word boundaries, as in Go and in Python with re.ASCII, and $ becomes \z
        // (the very end of the value, as in Go) unless the pattern starts with a global (?m).
        static readonly Regex GlobalM = new Regex("^\\(\\?[is]*m[is]*\\)", RegexOptions.CultureInvariant);
        public static string ToDotNet(string p)
        {
            const string W = "[0-9A-Za-z_]";
            bool endOnly = p.IndexOf('$') >= 0 && !GlobalM.IsMatch(p);
            StringBuilder b = new StringBuilder(p.Length + 16);
            bool inClass = false, first = false;
            for (int i = 0; i < p.Length; i++)
            {
                char c = p[i];
                if (c == '\\' && i + 1 < p.Length)
                {
                    char e = p[i + 1];
                    if (!inClass && e == 'b') b.Append("(?:(?<=" + W + ")(?!" + W + ")|(?<!" + W + ")(?=" + W + "))");
                    else if (!inClass && e == 'B') b.Append("(?:(?<=" + W + ")(?=" + W + ")|(?<!" + W + ")(?!" + W + "))");
                    else b.Append(c).Append(e);
                    i++;
                    first = false;
                    continue;
                }
                if (inClass)
                {
                    if (c == ']' && !first) inClass = false;
                    b.Append(c);
                    first = false;
                    continue;
                }
                if (c == '[')
                {
                    inClass = true; first = true; b.Append(c);
                    if (i + 1 < p.Length && p[i + 1] == '^') { b.Append('^'); i++; }
                    continue;
                }
                if (c == '(' && string.CompareOrdinal(p, i, "(?P<", 0, 4) == 0) { b.Append("(?<"); i += 3; continue; }
                if (c == '$' && endOnly) { b.Append("\\z"); continue; }
                b.Append(c);
            }
            return b.ToString();
        }

        public static int VersionParts(string v)
        {
            int n = 0; bool inPart = false;
            foreach (char c in v)
            {
                bool sep = ".-_+~".IndexOf(c) >= 0;
                if (!sep && !inPart) n++;
                inPart = !sep;
            }
            return n;
        }

        public static bool Better(string a, string b)
        {
            if (string.IsNullOrEmpty(b)) return true;
            int pa = VersionParts(a), pb = VersionParts(b);
            if (pa != pb) return pa > pb;
            if (a.Length != b.Length) return a.Length > b.Length;
            return string.CompareOrdinal(a, b) > 0;
        }

        public static bool Refines(string a, string b)
        {
            return a.Length > b.Length + 1 && a.StartsWith(b, StringComparison.Ordinal) && ".-_+~".IndexOf(a[b.Length]) >= 0;
        }
    }

    // ------------------------------------------------------------------------------------------ observations
    public class Observation
    {
        public int Port;
        public Dictionary<string, List<string>> Fields = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        public void Add(string k, string v)
        {
            List<string> l;
            if (!Fields.TryGetValue(k, out l)) { l = new List<string>(); Fields[k] = l; }
            l.Add(v ?? "");
        }
    }

    public class HttpResponse
    {
        public string Url = "";
        public int Status;
        public List<string[]> Headers = new List<string[]>();
        public string Body = "";
        public List<string> RequestCookies = new List<string>();
    }

    public static class Http
    {
        public const int MaxTags = 128;
        const RegexOptions O = RegexOptions.CultureInvariant;
        // Comments, the title and the tags are found by the scanners below in time linear in the page: as patterns
        // they took quadratic time on a page of unclosed comments or tags. The patterns here only run on one tag's
        // attributes or one value.
        static readonly Regex Attr = new Regex("([A-Za-z_:][-A-Za-z0-9_:.]*)(?:[\\t\\n\\f\\r ]*=[\\t\\n\\f\\r ]*(?:\"([^\"]*)\"|'([^']*)'|([^\\t\\n\\f\\r \"'=<>`]+)))?", O);
        static readonly Regex Entity = new Regex("&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|amp|lt|gt|quot|apos|nbsp);", O);
        static readonly Regex Space = new Regex("[ \\t\\n\\v\\f\\r]+", O);

        public static string DecodeEntities(string s)
        {
            if (s.IndexOf('&') < 0) return s;
            return Entity.Replace(s, delegate(Match m)
            {
                string e = m.Value;
                switch (e)
                {
                    case "&amp;": return "&";
                    case "&lt;": return "<";
                    case "&gt;": return ">";
                    case "&quot;": return "\"";
                    case "&apos;": return "'";
                    case "&nbsp;": return " ";
                }
                long n;
                bool ok = (e[2] == 'x' || e[2] == 'X')
                    ? long.TryParse(e.Substring(3, e.Length - 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out n)
                    : long.TryParse(e.Substring(2, e.Length - 3), NumberStyles.None, CultureInfo.InvariantCulture, out n);
                if (!ok || n <= 0 || n > 0x10FFFF || (n >= 0xD800 && n <= 0xDFFF)) return "�";
                return char.ConvertFromUtf32((int)n);
            });
        }

        static Dictionary<string, string> Attrs(string s)
        {
            Dictionary<string, string> o = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (Match m in Attr.Matches(s ?? ""))
            {
                string k = Text.Lower(m.Groups[1].Value);
                if (!o.ContainsKey(k)) o[k] = m.Groups[2].Value + m.Groups[3].Value + m.Groups[4].Value;
            }
            return o;
        }

        static bool HasAttr(string s, string name)
        {
            foreach (Match m in Attr.Matches(s ?? "")) if (Text.Lower(m.Groups[1].Value) == name) return true;
            return false;
        }

        static string Get(Dictionary<string, string> d, string k) { string v; return d.TryGetValue(k, out v) ? v : ""; }

        static bool IsSpace(char c) { return c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' '; }

        // Whether s has lit (lower-case ASCII) at i, ignoring the case of ASCII letters only.
        static bool HasFold(string s, int i, string lit)
        {
            if (i < 0 || s.Length - i < lit.Length) return false;
            for (int j = 0; j < lit.Length; j++)
            {
                char c = s[i + j];
                if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                if (c != lit[j]) return false;
            }
            return true;
        }

        // Removes each "<!--" up to the next "-->" after it; an unclosed "<!--" stays, with what follows.
        public static string StripComments(string s)
        {
            int i = s.IndexOf("<!--", StringComparison.Ordinal);
            if (i < 0) return s;
            StringBuilder b = new StringBuilder(s.Length);
            int last = 0;
            while (i >= 0)
            {
                int end = s.IndexOf("-->", i + 4, StringComparison.Ordinal);
                if (end < 0) break;
                b.Append(s, last, i - last);
                last = end + 3;
                i = s.IndexOf("<!--", last, StringComparison.Ordinal);
            }
            b.Append(s, last, s.Length - last);
            return b.ToString();
        }

        // The text of the first title element, or null: after "<title>" or "<title", white space and anything up to
        // the next ">", the text up to the next "</title".
        public static string FindTitle(string page)
        {
            int n = page.Length;
            for (int i = 0; ; i++)
            {
                i = page.IndexOf('<', i);
                if (i < 0) return null;
                if (!HasFold(page, i, "<title")) continue;
                int k = i + 6;
                if (k >= n) return null;
                if (page[k] == '>') k++;
                else if (IsSpace(page[k]))
                {
                    k = page.IndexOf('>', k);
                    if (k < 0) return null;     // no later title can close its tag either
                    k++;
                }
                else continue;
                for (int e = k; ; e++)
                {
                    if (e >= n) return null;
                    e = page.IndexOf('<', e);
                    if (e < 0) return null;     // nor can a later title find an end
                    if (HasFold(page, e, "</title")) return page.Substring(k, e - k);
                }
            }
        }

        static readonly string[] TagNames = new string[] { "meta", "script", "link" };
        static readonly char[] Special = new char[] { '>', '"', '\'' };

        // Every meta, script and link tag of a page, in order, as { name, attribute text }. A tag is "<", the name,
        // then ">" or "/>", or white space and attribute text up to the first ">" outside quotes; a quote opens a
        // string that ends at the next same quote. A tag whose string never closes, or that no ">" ends, is not a
        // tag, and the scan goes on from the character after its "<". The scan remembers the quotes from which a tag
        // cannot close, so no part of the page is read again for a tag that fails: the time is linear in the page.
        public static List<string[]> ScanTags(string page)
        {
            List<string[]> tags = new List<string[]>();
            int n = page.Length;
            bool[] fail = null;         // fail[q]: attribute text that reaches the quote at q, outside a string, never closes
            List<int> chain = new List<int>();
            int from = -1, first = -1;  // first: the first of > " ' at or after from, n when there is none
            for (int i = 0; i < n; i++)
            {
                i = page.IndexOf('<', i);
                if (i < 0) break;
                string name = null;
                foreach (string t in TagNames) if (HasFold(page, i + 1, t)) { name = t; break; }
                if (name == null) continue;
                int k = i + 1 + name.Length;
                if (k >= n) break;
                if (page[k] == '>') { tags.Add(new string[] { name, "" }); i = k; continue; }
                if (page[k] == '/' && k + 1 < n && page[k + 1] == '>') { tags.Add(new string[] { name, "" }); i = k + 1; continue; }
                if (!IsSpace(page[k])) continue;
                if (from < 0 || k + 1 > first)
                {
                    from = k + 1;
                    first = k + 1 < n ? page.IndexOfAny(Special, k + 1) : -1;
                    if (first < 0) first = n;
                }
                int q = first, end = -1;
                chain.Clear();
                while (q < n && !(fail != null && fail[q]))
                {
                    if (page[q] == '>') { end = q; break; }
                    chain.Add(q);
                    int c = q + 1 < n ? page.IndexOf(page[q], q + 1) : -1;
                    if (c < 0) break;
                    q = c + 1 < n ? page.IndexOfAny(Special, c + 1) : -1;
                    if (q < 0) q = n;
                }
                if (end < 0)
                {
                    if (chain.Count > 0)
                    {
                        if (fail == null) fail = new bool[n];
                        foreach (int x in chain) fail[x] = true;
                    }
                    continue;
                }
                tags.Add(new string[] { name, page.Substring(k, end - k) });
                i = end;
            }
            return tags;
        }

        public static void HtmlFields(Observation o, string body)
        {
            string page = StripComments(body);
            string t = FindTitle(page);
            if (t != null)
            {
                string s = Text.Trim(Space.Replace(DecodeEntities(t), " "));
                if (s.Length > 0) o.Add("title", s);
            }
            Dictionary<string, int> n = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (string[] m in ScanTags(page))
            {
                string tag = m[0];
                int c; n.TryGetValue(tag, out c);
                if (c >= MaxTags) continue;
                n[tag] = c + 1;
                string raw = m[1];
                Dictionary<string, string> a = Attrs(raw);
                if (tag == "meta")
                {
                    string key = Get(a, "name");
                    if (key == "") key = Get(a, "property");
                    if (key == "") key = Get(a, "http-equiv");
                    if (key == "" || !HasAttr(raw, "content")) continue;
                    o.Add("meta:" + Text.Lower(Text.SingleLine(DecodeEntities(key))), Text.SingleLine(DecodeEntities(Get(a, "content"))));
                }
                else if (tag == "script")
                {
                    string src = Text.SingleLine(DecodeEntities(Get(a, "src")));
                    if (src != "") o.Add("script", src);
                }
                else if (tag == "link")
                {
                    string rel = " " + Space.Replace(Text.Lower(Get(a, "rel")), " ") + " ";
                    string href = Text.SingleLine(DecodeEntities(Get(a, "href")));
                    if (href != "" && (rel.Contains(" stylesheet ") || rel.Contains(" preload ") || rel.Contains(" modulepreload ")))
                        o.Add("link", href);
                }
            }
        }

        static void AddCookie(Observation o, string prefix, string pair)
        {
            int eq = pair.IndexOf('=');
            if (eq < 0) return;
            string name = Text.Trim(pair.Substring(0, eq));
            if (name.Length == 0) return;
            o.Add(prefix + "cookie", name);
            o.Add(prefix + "cookie:" + Text.Lower(name), Text.Trim(pair.Substring(eq + 1)));
        }

        public static void AddHeader(Observation o, string prefix, string name, string value)
        {
            string k = Text.Lower(Text.Trim(name)), v = Text.SingleLine(value);
            o.Add(prefix + "header:" + k, v);
            if (k == "set-cookie") AddCookie(o, prefix, v.Split(new char[] { ';' }, 2)[0]);
        }

        public static string MediaType(string ct)
        {
            ct = ct ?? "";
            int i = ct.IndexOf(';');
            if (i >= 0) ct = ct.Substring(0, i);
            return Text.Lower(Text.Trim(ct));
        }

        static bool IsJs(string mime, string url)
        {
            switch (mime)
            {
                case "application/javascript": case "text/javascript": case "application/x-javascript":
                case "application/ecmascript": case "text/ecmascript": return true;
            }
            string path = url ?? "";
            int q = path.IndexOfAny(new char[] { '?', '#' });
            if (q >= 0) path = path.Substring(0, q);
            return Text.Lower(path).EndsWith(".js", StringComparison.Ordinal) && (mime == "" || mime == "text/plain" || mime == "application/octet-stream");
        }

        // Adds the fields of one HTTP response; prefix is "" for the service's page or "path:<p>." for a probe.
        public static void Extract(Observation o, string prefix, HttpResponse r)
        {
            string ct = null;
            bool redirect = false;
            foreach (string[] h in r.Headers)
            {
                AddHeader(o, prefix, h[0], h[1]);
                string hk = Text.Lower(Text.Trim(h[0]));
                if (hk == "content-type") { if (ct == null) ct = h[1] ?? ""; }   // the first one decides, even when it is empty
                else if (hk == "location" && !redirect && r.Status >= 300 && r.Status <= 399)
                {
                    redirect = true;    // the first one is where a client goes
                    if (Text.SingleLine(h[1]) != "") o.Add(prefix + "location", Text.SingleLine(h[1]));
                }
            }
            foreach (string c in r.RequestCookies) AddCookie(o, prefix, c);
            if (r.Status > 0) o.Add(prefix + "status", r.Status.ToString(CultureInfo.InvariantCulture));
            if (!string.IsNullOrEmpty(r.Url) && prefix == "") o.Add("url", r.Url);
            string mime = MediaType(ct);
            if (string.IsNullOrEmpty(r.Body)) return;
            if (IsJs(mime, r.Url))
            {
                o.Add(prefix + "js", r.Body);
                if (prefix == "" && !string.IsNullOrEmpty(r.Url)) o.Add("script", r.Url);
            }
            else if (mime == "text/css") o.Add(prefix + "css", r.Body);
            else
            {
                o.Add(prefix + "body", r.Body);
                if (prefix == "") HtmlFields(o, r.Body);
                else
                {
                    Observation sub = new Observation();
                    HtmlFields(sub, r.Body);
                    List<string> tl;
                    if (sub.Fields.TryGetValue("title", out tl) && tl.Count > 0) o.Add(prefix + "title", tl[0]);
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------------ the library
    public class Cond { public string Field; public Regex Re; public bool Not; }

    public class Rule
    {
        public string Id, Field, ProductId;
        public Regex Re;
        public List<Cond> Conds = new List<Cond>();
        public List<int> Ports = new List<int>();
        public bool B64, Fixed, VersionOnly, Unverified;
        public int Confidence;
        public List<string> Roles = new List<string>(), Tags = new List<string>(), Prefilter = new List<string>();
        public List<string[]> Tpl = new List<string[]>(); // {literal, group, filter}
        public List<string[]> Examples = new List<string[]>(); // {value, version or null}
    }

    public class Product
    {
        public string Id;
        public List<string> Roles = new List<string>(), Cpe = new List<string>(), Implies = new List<string>(),
            Excludes = new List<string>(), Requires = new List<string>();
        public Dictionary<string, object> Raw;
    }

    public class Detection
    {
        public string Product = "", Version = "";
        public bool VersionConflict, Implied;
        public int Confidence;
        public List<string> Cpe = new List<string>(), Roles = new List<string>(), Tags = new List<string>(),
            Rules = new List<string>(), Evidence = new List<string>();

        // The detection as JSON without its evidence, in the order the conformance cases use.
        public string ToJson()
        {
            StringBuilder b = new StringBuilder("{");
            b.Append("\"product\":").Append(Json.Quote(Product));
            b.Append(",\"version\":").Append(Json.Quote(Version));
            b.Append(",\"version_conflict\":").Append(VersionConflict ? "true" : "false");
            b.Append(",\"confidence\":").Append(Confidence.ToString(CultureInfo.InvariantCulture));
            b.Append(",\"implied\":").Append(Implied ? "true" : "false");
            foreach (KeyValuePair<string, List<string>> kv in new KeyValuePair<string, List<string>>[] {
                new KeyValuePair<string, List<string>>("cpe", Cpe), new KeyValuePair<string, List<string>>("roles", Roles),
                new KeyValuePair<string, List<string>>("tags", Tags), new KeyValuePair<string, List<string>>("rules", Rules) })
            {
                b.Append(",\"").Append(kv.Key).Append("\":[");
                for (int i = 0; i < kv.Value.Count; i++) { if (i > 0) b.Append(','); b.Append(Json.Quote(kv.Value[i])); }
                b.Append(']');
            }
            return b.Append('}').ToString();
        }
    }

    class Hit { public Rule Rule; public string Version; public int Rank; public int Conf; public string Ev; }

    public class Library
    {
        public const string Format = "tephra/1";
        public const int DefaultConfidence = 85;
        public static int RegexTimeoutMs = 200;
        public static bool UsePrefilter = true;
        public static long Timeouts;

        public string Version = "";
        public List<Rule> Rules = new List<Rule>();
        public Dictionary<string, Product> Products = new Dictionary<string, Product>(StringComparer.Ordinal);

        // Typed readers: a key that is absent (or null) gives the empty value; one of the wrong type is an error, as
        // in the other engines, so a damaged library fails to load instead of loading as something else.
        static object Typed(Dictionary<string, object> d, string k, Type t, string what)
        {
            object v;
            if (!d.TryGetValue(k, out v) || v == null) return null;
            if (v.GetType() != t) throw new FormatException("library: " + k + " must be " + what);
            return v;
        }
        static List<object> L(Dictionary<string, object> d, string k) { return (List<object>)Typed(d, k, typeof(List<object>), "a list") ?? new List<object>(); }
        static string S(Dictionary<string, object> d, string k) { return (string)Typed(d, k, typeof(string), "a string") ?? ""; }
        static bool B(Dictionary<string, object> d, string k) { object v = Typed(d, k, typeof(bool), "true or false"); return v != null && (bool)v; }
        static int I(Dictionary<string, object> d, string k) { object v = Typed(d, k, typeof(long), "a number"); return v == null ? 0 : (int)(long)v; }
        static List<string> Strs(Dictionary<string, object> d, string k)
        {
            List<string> o = new List<string>();
            foreach (object x in L(d, k))
            {
                if (!(x is string)) throw new FormatException("library: " + k + " must hold strings");
                o.Add((string)x);
            }
            return o;
        }
        static Dictionary<string, object> Obj(object x, string what)
        {
            Dictionary<string, object> d = x as Dictionary<string, object>;
            if (d == null) throw new FormatException("library: " + what + " is not an object");
            return d;
        }

        Regex Compile(string pat)
        {
            return new Regex(Text.ToDotNet(pat), RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(RegexTimeoutMs));
        }

        static readonly Regex TplRef = new Regex("\\{([A-Za-z_][A-Za-z0-9_]*)(?:\\|([a-z]+))?\\}", RegexOptions.CultureInvariant);

        public static Library Load(string path) { return Parse(System.IO.File.ReadAllText(path, Encoding.UTF8)); }

        public static Library Parse(string json)
        {
            Dictionary<string, object> d = Obj(Json.Parse(json), "the library");
            if (S(d, "format") != Format) throw new FormatException("library format '" + S(d, "format") + "', this engine reads '" + Format + "'");
            Library lib = new Library();
            lib.Version = S(d, "version");
            HashSet<string> ruleIds = new HashSet<string>(StringComparer.Ordinal);
            if (L(d, "products").Count == 0) throw new FormatException("the library has no products");
            foreach (object po in L(d, "products"))
            {
                Dictionary<string, object> pd = Obj(po, "a product");
                Product p = new Product();
                p.Id = S(pd, "id"); p.Raw = pd;
                if (p.Id == "") throw new FormatException("a product has no id");
                p.Roles = Strs(pd, "roles"); p.Cpe = Strs(pd, "cpe"); p.Implies = Strs(pd, "implies");
                p.Excludes = Strs(pd, "excludes"); p.Requires = Strs(pd, "requires");
                if (lib.Products.ContainsKey(p.Id)) throw new FormatException("duplicate product " + p.Id);
                lib.Products[p.Id] = p;
                foreach (object ro in L(pd, "rules"))
                {
                    Rule r = lib.CompileRule(Obj(ro, "a rule of " + p.Id), p.Id);
                    if (!ruleIds.Add(r.Id)) throw new FormatException("duplicate rule " + r.Id);
                    lib.Rules.Add(r);
                }
            }
            foreach (Product p in lib.Products.Values)
                foreach (List<string> links in new List<string>[] { p.Implies, p.Excludes, p.Requires })
                    foreach (string q in links)
                        if (!lib.Products.ContainsKey(q)) throw new FormatException(p.Id + " links to unknown product " + q);
            return lib;
        }

        Rule CompileRule(Dictionary<string, object> d, string productId)
        {
            Rule r = new Rule();
            r.Id = S(d, "id"); r.Field = S(d, "field"); r.ProductId = productId;
            if (r.Id == "") throw new FormatException("a rule of " + productId + " has no id");
            if (r.Field == "") throw new FormatException("rule " + r.Id + ": no field");
            string m = S(d, "match");
            if (m != "") r.Re = Compile(m);
            foreach (object co in L(d, "and"))
            {
                Dictionary<string, object> cd = Obj(co, "a condition of " + r.Id);
                Cond c = new Cond();
                c.Field = S(cd, "field"); c.Not = B(cd, "not");
                if (c.Field == "") throw new FormatException("rule " + r.Id + ": a condition has no field");
                if (S(cd, "match") != "") c.Re = Compile(S(cd, "match"));
                r.Conds.Add(c);
            }
            foreach (object x in L(d, "ports"))
            {
                if (!(x is long)) throw new FormatException("rule " + r.Id + ": ports must be numbers");
                r.Ports.Add((int)(long)x);
            }
            string dec = S(d, "decode");
            if (dec != "" && dec != "base64") throw new FormatException("rule " + r.Id + ": unknown decode " + dec);
            r.B64 = dec == "base64";
            r.VersionOnly = B(d, "version_only"); r.Unverified = B(d, "unverified");
            r.Confidence = I(d, "confidence");
            r.Roles = Strs(d, "roles"); r.Tags = Strs(d, "tags"); r.Prefilter = Strs(d, "prefilter");
            string tpl = S(d, "version");
            if (tpl == "" && r.Re != null && Array.IndexOf(r.Re.GetGroupNames(), "v") >= 0) tpl = "{v}";
            r.Fixed = tpl != "" && tpl.IndexOf('{') < 0;
            int last = 0;
            foreach (Match t in TplRef.Matches(tpl))
            {
                if (t.Index > last) r.Tpl.Add(new string[] { tpl.Substring(last, t.Index - last), null, null });
                string f = t.Groups[2].Success ? t.Groups[2].Value : null;
                if (f != null && f != "int") throw new FormatException("rule " + r.Id + ": unknown template filter " + f);
                if (r.Re == null || Array.IndexOf(r.Re.GetGroupNames(), t.Groups[1].Value) < 0)
                    throw new FormatException("rule " + r.Id + ": version template names group " + t.Groups[1].Value + ", which the match does not have");
                r.Tpl.Add(new string[] { "", t.Groups[1].Value, f });
                last = t.Index + t.Length;
            }
            if (last < tpl.Length) r.Tpl.Add(new string[] { tpl.Substring(last), null, null });
            foreach (string[] part in r.Tpl)
                if (part[1] == null && (part[0].IndexOf('{') >= 0 || part[0].IndexOf('}') >= 0)) throw new FormatException("rule " + r.Id + ": bad version template");
            foreach (object eo in L(d, "examples"))
            {
                Dictionary<string, object> ed = Obj(eo, "an example of " + r.Id);
                r.Examples.Add(new string[] { S(ed, "value"), ed.ContainsKey("version") ? S(ed, "version") : null });
            }
            return r;
        }

        // What one Match call keeps: the folded and fold-safe values it has worked out, and how many matches hit the
        // regex timeout. A timed-out match counts as no match; the caller gets the count, because detections may be
        // missing from an observation that has one.
        public class MatchState
        {
            public Dictionary<string, string[]> Folded = new Dictionary<string, string[]>(StringComparer.Ordinal);
            public Dictionary<string, string[]> Safe = new Dictionary<string, string[]>(StringComparer.Ordinal);
            public int Timeouts;
        }

        static Match SafeMatch(Regex re, string v, MatchState st)
        {
            try { return re.Match(v); }
            catch (RegexMatchTimeoutException) { st.Timeouts++; System.Threading.Interlocked.Increment(ref Timeouts); return null; }
        }

        // The value at i of a field as the patterns see it (Text.FoldSafe), worked out once per Match call.
        static string SafeValue(MatchState st, string field, List<string> vals, int i)
        {
            string[] f;
            if (!st.Safe.TryGetValue(field, out f) || f.Length != vals.Count) { f = new string[vals.Count]; st.Safe[field] = f; }
            if (f[i] == null) f[i] = Text.FoldSafe(vals[i]);
            return f[i];
        }

        // m matched on the fold-safe text; what it captured is read from the value itself (the offsets are the same).
        static string Expand(Rule r, Match m, string v)
        {
            StringBuilder b = new StringBuilder();
            foreach (string[] part in r.Tpl)
            {
                if (part[1] == null) { b.Append(part[0]); continue; }
                string g = "";
                if (m != null) { Group gr = m.Groups[part[1]]; if (gr.Success) g = v.Substring(gr.Index, gr.Length); }
                if (part[2] == "int") { string t = g.TrimStart('0'); g = t.Length > 0 ? t : (g.Length > 0 ? "0" : ""); }
                b.Append(g);
            }
            return Text.Trim(b.ToString());
        }

        static bool CondsOk(Rule r, Observation o, MatchState st)
        {
            foreach (Cond c in r.Conds)
            {
                bool hit = false;
                int before = st.Timeouts;
                List<string> vals;
                if (o.Fields.TryGetValue(c.Field, out vals))
                    for (int i = 0; i < vals.Count; i++)
                    {
                        if (c.Re == null) { hit = true; break; }
                        Match m = SafeMatch(c.Re, SafeValue(st, c.Field, vals, i), st);
                        if (m != null && m.Success) { hit = true; break; }
                    }
                // a condition that timed out without a match is not known to hold or to fail: the rule does not fire
                if (!hit && st.Timeouts > before) return false;
                if (hit == c.Not) return false;
            }
            return true;
        }

        // Fires a rule: returns whether it fired, with the version and the evidence.
        public static bool Fire(Rule r, Observation o, Dictionary<string, string[]> folded, bool useConds, out string version, out string evidence)
        {
            MatchState st = new MatchState();
            st.Folded = folded;
            return Fire(r, o, st, useConds, out version, out evidence);
        }

        public static bool Fire(Rule r, Observation o, MatchState st, bool useConds, out string version, out string evidence)
        {
            version = ""; evidence = "";
            List<string> vals;
            if (!o.Fields.TryGetValue(r.Field, out vals)) return false;
            for (int i = 0; i < vals.Count; i++)
            {
                string v = vals[i];
                Match m = null;
                if (r.Re != null)
                {
                    string text;
                    if (r.B64)
                    {
                        v = Text.DecodeBase64(v);
                        if (v == null) continue;
                        text = Text.FoldSafe(v);
                    }
                    else
                    {
                        if (UsePrefilter && r.Prefilter.Count > 0)
                        {
                            string[] f;
                            if (!st.Folded.TryGetValue(r.Field, out f)) { f = new string[vals.Count]; st.Folded[r.Field] = f; }
                            if (f[i] == null) f[i] = Text.Fold(vals[i]);
                            bool found = false;
                            foreach (string lit in r.Prefilter) if (f[i].Contains(lit)) { found = true; break; }
                            if (!found) continue;
                        }
                        text = SafeValue(st, r.Field, vals, i);
                    }
                    m = SafeMatch(r.Re, text, st);
                    if (m == null || !m.Success) continue;
                }
                if (useConds && !CondsOk(r, o, st)) return false;
                if (r.Re != null) version = Expand(r, m, v);
                else if (r.Fixed) version = Expand(r, null, v);
                version = version.TrimEnd('.');     // "9.0.1." at the end of a sentence is 9.0.1
                if (version != "" && !Text.ValidVersion(version)) version = "";
                evidence = r.Field + "=" + Text.Cut(m != null ? v.Substring(m.Index, m.Length) : v, 120);
                return true;
            }
            return false;
        }

        // Detections for one observation, sorted by product id (docs/SPEC.md, "Matching").
        public List<Detection> Match(Observation o, bool includeUnverified)
        {
            int timeouts;
            return Match(o, includeUnverified, out timeouts);
        }

        // The same, with the number of matches that hit the regex timeout (RegexTimeoutMs). Above zero, a detection
        // may be missing: record the observation as incomplete.
        public List<Detection> Match(Observation o, bool includeUnverified, out int timeouts)
        {
            MatchState st = new MatchState();
            Dictionary<string, List<Hit>> hits = new Dictionary<string, List<Hit>>(StringComparer.Ordinal);
            foreach (Rule r in Rules)
            {
                if (r.Unverified && !includeUnverified) continue;
                if (r.Ports.Count > 0 && !r.Ports.Contains(o.Port)) continue;
                string ver, ev;
                if (!Fire(r, o, st, true, out ver, out ev)) continue;
                if (r.VersionOnly && ver == "") continue;
                Hit h = new Hit();
                h.Rule = r; h.Version = ver; h.Ev = ev;
                h.Rank = ver == "" ? 0 : (r.Fixed ? 1 : (r.VersionOnly ? 2 : 3));
                h.Conf = r.VersionOnly ? 0 : (r.Confidence > 0 ? r.Confidence : DefaultConfidence);
                List<Hit> l;
                if (!hits.TryGetValue(r.ProductId, out l)) { l = new List<Hit>(); hits[r.ProductId] = l; }
                l.Add(h);
            }
            timeouts = st.Timeouts;
            return Aggregate(hits);
        }

                class Agg { public bool Explicit; public int Conf; public List<Hit> Hits = new List<Hit>(); }

        static List<string> SortedKeys<T>(Dictionary<string, T> d)
        {
            List<string> k = new List<string>(d.Keys);
            k.Sort(string.CompareOrdinal);
            return k;
        }

        List<Detection> Aggregate(Dictionary<string, List<Hit>> hits)
        {
            Dictionary<string, Agg> det = new Dictionary<string, Agg>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, List<Hit>> kv in hits)
            {
                Agg a = new Agg(); a.Hits = kv.Value;
                foreach (Hit h in kv.Value) if (!h.Rule.VersionOnly) { a.Explicit = true; a.Conf = Math.Max(a.Conf, h.Conf); }
                if (a.Explicit) det[kv.Key] = a;
            }
            bool changed = true;
            while (changed)
            {
                changed = false;
                foreach (string id in SortedKeys(det))
                {
                    Agg a = det[id];
                    foreach (string q in Products[id].Implies)
                    {
                        Agg b;
                        if (!det.TryGetValue(q, out b))
                        {
                            b = new Agg();
                            List<Hit> qh;
                            if (hits.TryGetValue(q, out qh)) b.Hits = qh;
                            det[q] = b;
                            changed = true;
                        }
                        if (!b.Explicit && a.Conf > b.Conf) { b.Conf = a.Conf; changed = true; }
                    }
                }
            }
            HashSet<string> drop = new HashSet<string>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, Agg> kv in det)
            {
                Product p = Products[kv.Key];
                foreach (string q in p.Requires) if (!det.ContainsKey(q)) drop.Add(kv.Key);
                foreach (string x in p.Excludes) drop.Add(x);
            }
            List<Detection> outl = new List<Detection>();
            foreach (string id in SortedKeys(det))
            {
                if (drop.Contains(id)) continue;
                Agg a = det[id];
                Product p = Products[id];
                Detection d = new Detection();
                d.Product = id; d.Confidence = a.Conf; d.Implied = !a.Explicit;
                bool conflict;
                d.Version = PickVersion(a.Hits, out conflict);
                d.VersionConflict = conflict;
                SortedSet<string> roles = new SortedSet<string>(p.Roles, StringComparer.Ordinal);
                SortedSet<string> tags = new SortedSet<string>(StringComparer.Ordinal);
                SortedSet<string> ids = new SortedSet<string>(StringComparer.Ordinal);
                foreach (Hit h in a.Hits)
                {
                    ids.Add(h.Rule.Id);
                    foreach (string x in h.Rule.Roles) roles.Add(x);
                    foreach (string x in h.Rule.Tags) tags.Add(x);
                    d.Evidence.Add(h.Rule.Id + " " + h.Ev);
                }
                d.Roles = new List<string>(roles); d.Tags = new List<string>(tags); d.Rules = new List<string>(ids);
                // on a conflict the CPE names the product, not a version
                foreach (string c in p.Cpe) d.Cpe.Add(Text.CpeWithVersion(c, conflict ? "" : d.Version));
                outl.Add(d);
            }
            return outl;
        }

        static string PickVersion(List<Hit> hs, out bool conflict)
        {
            conflict = false;
            string best = ""; int rank = 0;
            foreach (Hit h in hs)
            {
                if (h.Version == "") continue;
                if (h.Rank > rank || (h.Rank == rank && Text.Better(h.Version, best))) { best = h.Version; rank = h.Rank; }
            }
            if (best == "") return "";
            while (true)
            {
                string next = best;
                foreach (Hit h in hs) if (h.Version != "" && Text.Refines(h.Version, best) && Text.Better(h.Version, next)) next = h.Version;
                if (next == best) break;
                best = next;
            }
            foreach (Hit h in hs)
                if (h.Version != "" && h.Rank == rank && h.Version != best && !Text.Refines(best, h.Version)) conflict = true;
            return best;
        }

        // Runs every rule's examples; returns the failures.
        public List<string> TestExamples()
        {
            List<string> o = new List<string>();
            foreach (Rule r in Rules)
                for (int i = 0; i < r.Examples.Count; i++)
                {
                    Observation ob = new Observation();
                    ob.Add(r.Field, r.Examples[i][0]);
                    string ver, ev;
                    bool ok = Fire(r, ob, new Dictionary<string, string[]>(StringComparer.Ordinal), false, out ver, out ev);
                    if (!ok) o.Add(r.Id + " example " + (i + 1) + ": no match");
                    else if (r.Examples[i][1] != null && ver != r.Examples[i][1]) o.Add(r.Id + " example " + (i + 1) + ": version '" + ver + "', want '" + r.Examples[i][1] + "'");
                }
            return o;
        }
    }
}
