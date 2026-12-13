package tephra

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// HTTPResponse is one HTTP response as a sensor saw it. Headers keep their order and repeats.
type HTTPResponse struct {
	URL     string      `json:"url"`
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body"`
	// RequestCookies are the name=value pairs of the request's Cookie header, when the sensor saw the request.
	RequestCookies []string `json:"request_cookies,omitempty"`
}

// The extraction patterns are part of the specification (docs/SPEC.md, "Extracting fields from HTTP"); the other
// engines use the same ones, so they extract the same fields.
var (
	reComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	reTitle   = regexp.MustCompile(`(?is)<title(?:[\t\n\f\r ][^>]*)?>(.*?)</title`)
	reTag     = regexp.MustCompile(`(?i)<(meta|script|link)([\t\n\f\r ](?:[^>"']|"[^"]*"|'[^']*')*)?/?>`)
	reAttr    = regexp.MustCompile(`([A-Za-z_:][-A-Za-z0-9_:.]*)(?:[\t\n\f\r ]*=[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r "'=<>` + "`" + `]+)))?`)
	reEntity  = regexp.MustCompile(`&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|amp|lt|gt|quot|apos|nbsp);`)
	reSpace   = regexp.MustCompile(`[ \t\n\v\f\r]+`)
)

// MaxTags caps how many meta, script and link tags are read from one page.
const MaxTags = 128

// Trim removes ASCII white space (space, tab, LF, VT, FF, CR) from both ends. The engines trim only these, because
// Go, .NET and Python disagree about which other characters are white space.
func Trim(s string) string { return strings.Trim(s, " \t\n\v\f\r") }

// Lower lower-cases ASCII letters only; field names use it so every engine lower-cases them the same way.
func Lower(s string) string {
	for i := 0; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 32
				}
			}
			return string(b)
		}
	}
	return s
}

// MediaType returns the lower-cased media type of a Content-Type value.
func MediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return Lower(Trim(ct))
}

func isJS(mime, url string) bool {
	switch mime {
	case "application/javascript", "text/javascript", "application/x-javascript", "application/ecmascript", "text/ecmascript":
		return true
	}
	path := url
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return strings.HasSuffix(Lower(path), ".js") && (mime == "" || mime == "text/plain" || mime == "application/octet-stream")
}

// DecodeEntities decodes the character references the specification lists: &amp; &lt; &gt; &quot; &apos; &nbsp;
// and numeric references. Others are left as they are.
func DecodeEntities(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	return reEntity.ReplaceAllStringFunc(s, func(e string) string {
		switch e {
		case "&amp;":
			return "&"
		case "&lt;":
			return "<"
		case "&gt;":
			return ">"
		case "&quot;":
			return `"`
		case "&apos;":
			return "'"
		case "&nbsp;":
			return " "
		}
		var n int64
		var err error
		if e[2] == 'x' || e[2] == 'X' {
			n, err = strconv.ParseInt(e[3:len(e)-1], 16, 32)
		} else {
			n, err = strconv.ParseInt(e[2:len(e)-1], 10, 32)
		}
		if err != nil || n <= 0 || n > 0x10FFFF || (n >= 0xD800 && n <= 0xDFFF) {
			return "�"
		}
		return string(rune(n))
	})
}

// attrs parses the attributes of a tag; the first occurrence of a name wins and names are lower-cased.
func attrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range reAttr.FindAllStringSubmatch(s, -1) {
		k := Lower(m[1])
		if _, seen := out[k]; seen {
			continue
		}
		out[k] = m[2] + m[3] + m[4]
	}
	return out
}

// hasAttr reports whether a tag's attribute text names the attribute (with or without a value).
func hasAttr(s, name string) bool {
	for _, m := range reAttr.FindAllStringSubmatch(s, -1) {
		if Lower(m[1]) == name {
			return true
		}
	}
	return false
}

// HTMLFields extracts title, meta, script and link fields from a page into o.
func HTMLFields(o *Observation, body string) {
	page := reComment.ReplaceAllString(body, "")
	if m := reTitle.FindStringSubmatch(page); m != nil {
		t := Trim(reSpace.ReplaceAllString(DecodeEntities(m[1]), " "))
		if t != "" {
			o.add("title", t)
		}
	}
	n := map[string]int{}
	for _, m := range reTag.FindAllStringSubmatch(page, -1) {
		tag := Lower(m[1])
		if n[tag] >= MaxTags {
			continue
		}
		n[tag]++
		a := attrs(m[2])
		switch tag {
		case "meta":
			key := a["name"]
			if key == "" {
				key = a["property"]
			}
			if key == "" {
				key = a["http-equiv"]
			}
			if key == "" || !hasAttr(m[2], "content") {
				continue
			}
			o.add("meta:"+Lower(DecodeEntities(key)), DecodeEntities(a["content"]))
		case "script":
			if src := a["src"]; src != "" {
				o.add("script", DecodeEntities(src))
			}
		case "link":
			rel := " " + Lower(a["rel"]) + " "
			rel = reSpace.ReplaceAllString(rel, " ")
			if a["href"] != "" && (strings.Contains(rel, " stylesheet ") || strings.Contains(rel, " preload ") || strings.Contains(rel, " modulepreload ")) {
				o.add("link", DecodeEntities(a["href"]))
			}
		}
	}
}

func (o *Observation) add(k, v string) {
	if o.Fields == nil {
		o.Fields = map[string][]string{}
	}
	o.Fields[k] = append(o.Fields[k], v)
}

// AddHeader adds one header's fields under prefix ("" for the page itself, "path:<p>." for a probe).
func AddHeader(o *Observation, prefix, name, value string) {
	k := Lower(Trim(name))
	v := Trim(value)
	o.add(prefix+"header:"+k, v)
	if k == "set-cookie" {
		addCookie(o, prefix, strings.SplitN(v, ";", 2)[0])
	}
}

func addCookie(o *Observation, prefix, pair string) {
	name, val, ok := strings.Cut(pair, "=")
	name = Trim(name)
	if !ok || name == "" {
		return
	}
	o.add(prefix+"cookie", name)
	o.add(prefix+"cookie:"+Lower(name), Trim(val))
}

// ExtractHTTP turns one HTTP response into observation fields (docs/SPEC.md, "Extracting fields from HTTP").
// prefix is "" for the service's page, or "path:<p>." for a probe response.
func ExtractHTTP(o *Observation, prefix string, r *HTTPResponse) {
	ct := ""
	for _, h := range r.Headers {
		AddHeader(o, prefix, h[0], h[1])
		if Lower(Trim(h[0])) == "content-type" && ct == "" {
			ct = h[1]
		}
	}
	for _, c := range r.RequestCookies {
		addCookie(o, prefix, c)
	}
	if r.Status > 0 {
		o.add(prefix+"status", strconv.Itoa(r.Status))
	}
	if r.URL != "" && prefix == "" {
		o.add("url", r.URL)
	}
	mime := MediaType(ct)
	switch {
	case r.Body == "":
	case isJS(mime, r.URL):
		o.add(prefix+"js", r.Body)
		if prefix == "" && r.URL != "" {
			o.add("script", r.URL)
		}
	case mime == "text/css":
		o.add(prefix+"css", r.Body)
	default:
		o.add(prefix+"body", r.Body)
		if prefix == "" {
			HTMLFields(o, r.Body)
		} else {
			sub := &Observation{}
			HTMLFields(sub, r.Body)
			if t := sub.Fields["title"]; len(t) > 0 {
				o.add(prefix+"title", t[0])
			}
		}
	}
}

// HeadersFromMap turns a header map into an ordered list (names sorted, values in order).
func HeadersFromMap(h map[string][]string) [][2]string {
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	var out [][2]string
	for _, k := range names {
		for _, v := range h[k] {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}
