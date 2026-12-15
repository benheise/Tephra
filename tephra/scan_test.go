package tephra

import (
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The patterns the scanners replace (docs/SPEC.md, "Extracting fields from HTTP"), kept here as the oracle: Go's
// engine runs them in linear time, so the test can compare the scanners with them on any input.
var (
	oracleComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	oracleTitle   = regexp.MustCompile(`(?s)<[tT][iI][tT][lL][eE](?:[\t\n\f\r ][^>]*)?>(.*?)</[tT][iI][tT][lL][eE]`)
	oracleTag     = regexp.MustCompile(`<([mM][eE][tT][aA]|[sS][cC][rR][iI][pP][tT]|[lL][iI][nN][kK])([\t\n\f\r ](?:[^>"']|"[^"]*"|'[^']*')*)?/?>`)
)

func oracleTags(page string) [][2]string {
	var out [][2]string
	for _, m := range oracleTag.FindAllStringSubmatch(page, -1) {
		out = append(out, [2]string{Lower(m[1]), m[2]})
	}
	return out
}

func scannedTags(page string) [][2]string {
	var out [][2]string
	ScanTags(page, func(name, attrs string) { out = append(out, [2]string{name, attrs}) })
	return out
}

func checkScanners(t *testing.T, page string) {
	t.Helper()
	if got, want := StripComments(page), oracleComment.ReplaceAllString(page, ""); got != want {
		t.Fatalf("StripComments(%q) = %q, want %q", page, got, want)
	}
	got, ok := FindTitle(page)
	m := oracleTitle.FindStringSubmatch(page)
	if ok != (m != nil) || ok && got != m[1] {
		t.Fatalf("FindTitle(%q) = %q %v, want %q", page, got, ok, m)
	}
	if g, w := scannedTags(page), oracleTags(page); !reflect.DeepEqual(g, w) {
		t.Fatalf("ScanTags(%q) = %q, want %q", page, g, w)
	}
}

func TestScannersMatchThePatterns(t *testing.T) {
	for _, page := range []string{
		"", "<", "<meta", "<meta>", "<META/>", "<meta/ x>", "<meta\tname=a content=b>", `<meta a="x>y" b='"' c>rest`,
		`<meta a="<script src=x>`, `<meta a='<link rel=stylesheet href="y">`, `<meta "<meta "<meta "`, "<meta a<meta a<meta a",
		`<link rel="stylesheet" href='a.css'/><script src=a.js></script>`, "<script\n>", "<scriptx>", `<meta"x">`,
		"<!---->x<!-- a --> y <!-- unclosed", "<!--><!-->-->", "<!-- a -- > b -->c", "x<!--",
		"<title>a</title>", "<TITLE lang=en>A &amp; B</TiTlE >", "<title", "<title ", "<titlex>no</title>", "<title>open",
		"<title a<title>b</title>", "<title ><title>x</title", "<title></title>", "<title\n>\n x \n</title><title>second</title>",
		"<ſcript src=a>", "<linK rel=stylesheet href=a>", "<tiTle>K</title>",
	} {
		checkScanners(t, page)
	}
	// random pages over an alphabet that makes tags, quotes, comments and titles likely
	atoms := []string{"<", ">", `"`, "'", "/", " ", "\n", "a", "=", "<meta", "<script", "<link", "<title", "</title", "<!--", "-->", "-", "x", "ſ", "K", "é", "\t", "<Meta ", "<LINK\n"}
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 200000; i++ {
		var b strings.Builder
		n := rnd.Intn(14)
		if i%20 == 0 {
			n = 40 + rnd.Intn(80) // long enough for a tag to fail on a quote that an earlier tag already failed on
		}
		for k := n; k >= 0; k-- {
			b.WriteString(atoms[rnd.Intn(len(atoms))])
		}
		checkScanners(t, b.String())
	}
}

// One megabyte of each shape that made the patterns quadratic in the backtracking engines must scan at once.
func TestScannersAreLinear(t *testing.T) {
	for name, unit := range map[string]string{
		"unclosed comments": "<!--", "unclosed titles": "<title>", "unclosed tags": "<meta a", "unclosed strings": `<meta "`,
		"alternating quotes": `<meta '<link "`, "tags then a quote": "<script x",
	} {
		page := strings.Repeat(unit, (1<<20)/len(unit))
		if name == "tags then a quote" {
			page += `"`
		}
		start := time.Now()
		o := &Observation{}
		HTMLFields(o, page)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: %v for 1 MiB", name, d)
		}
	}
}
