package tephra

import (
	"strings"
	"testing"
)

func TestTemplateInt(t *testing.T) {
	lib, err := Parse(strings.NewReader(`{"format":"tephra/1","version":"t","products":[{"id":"a","name":"A","kind":"app","category":"CMS","rules":[
	 {"id":"a:1","field":"body","match":"v=(?P<a>[1-9][0-9]?)(?P<b>[0-9]{2})(?P<c>[0-9]{2})[,}]","version":"{a}.{b|int}.{c|int}","basis":"docs"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"v=10620,": "1.6.20", "v=10705}": "1.7.5", "v=20000,": "2.0.0"} {
		d := lib.Match(&Observation{Fields: map[string][]string{"body": {in}}}, Options{})
		if len(d) != 1 || d[0].Version != want {
			t.Errorf("%s: got %+v, want version %s", in, d, want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for name, src := range map[string]string{
		"format":       `{"format":"tephra/9","version":"t","products":[]}`,
		"bad group":    `{"format":"tephra/1","version":"t","products":[{"id":"a","name":"A","kind":"app","category":"CMS","rules":[{"id":"a:1","field":"title","match":"x","version":"{w}","basis":"docs"}]}]}`,
		"unknown link": `{"format":"tephra/1","version":"t","products":[{"id":"a","name":"A","kind":"app","category":"CMS","implies":["b"],"rules":[]}]}`,
		"no products":  `{"format":"tephra/1","version":"t","products":[]}`,
		"null product": `{"format":"tephra/1","version":"t","products":[null]}`,
		"null rule":    `{"format":"tephra/1","version":"t","products":[{"id":"a","name":"A","kind":"app","category":"CMS","rules":[null]}]}`,
		"null cond":    `{"format":"tephra/1","version":"t","products":[{"id":"a","name":"A","kind":"app","category":"CMS","rules":[{"id":"a:1","field":"x","and":[null],"basis":"docs"}]}]}`,
		"trailing":     `{"format":"tephra/1","version":"t","products":[{"id":"a","name":"A","kind":"app","category":"CMS","rules":[]}]} x`,
		"dup rule":     `{"format":"tephra/1","version":"t","products":[{"id":"a","name":"A","kind":"app","category":"CMS","rules":[{"id":"a:1","field":"x","basis":"docs"},{"id":"a:1","field":"y","basis":"docs"}]}]}`,
	} {
		if _, err := Parse(strings.NewReader(src)); err == nil {
			t.Errorf("%s: parsed, want an error", name)
		}
	}
	// unknown fields load in Parse (newer libraries) and fail in ParseStrict (the build)
	src := `{"format":"tephra/1","version":"t","future":1,"products":[{"id":"a","name":"A","kind":"app","category":"CMS","rules":[]}]}`
	if _, err := Parse(strings.NewReader(src)); err != nil {
		t.Errorf("Parse: %v", err)
	}
	if _, err := ParseStrict(strings.NewReader(src)); err == nil {
		t.Error("ParseStrict accepted an unknown field")
	}
}

func TestHelpers(t *testing.T) {
	if got := CPEWithVersion("cpe:2.3:a:x:y", "15.2(7)E8"); got != `cpe:2.3:a:x:y:15.2\(7\)E8:*:*:*:*:*:*:*` {
		t.Errorf("CPE: %s", got)
	}
	if got, ok := DecodeBase64("eyJhIjoxfQ"); !ok || got != `{"a":1}` {
		t.Errorf("base64: %q %v", got, ok)
	}
	if _, ok := DecodeBase64("abcde"); ok {
		t.Error("base64: length 1 mod 4 accepted")
	}
	if got := Fold("KELVIN K ſ"); got != "kelvin k s" {
		t.Errorf("fold: %q", got)
	}
	if got := DecodeEntities("a&amp;b&#x41;&#66;&copy;&#0;"); got != "a&bAB&copy;�" {
		t.Errorf("entities: %q", got)
	}
	if !refines("11.4.14", "11") || refines("110", "11") || refines("11.", "11") {
		t.Error("refines")
	}
	if Trim("  x \t") != "  x" {
		t.Error("Trim must keep non-ASCII white space")
	}
}
