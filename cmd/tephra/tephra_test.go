package main

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/benheise/tephra/tephra"
)

// The conformance suites run under go test too, from the repository root.
func TestConformance(t *testing.T) {
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	for _, s := range [][2]string{{distPath, casesDir}, {"conformance/engine/library.json", "conformance/engine/cases"}} {
		lib, err := tephra.Load(s[0])
		if err != nil {
			t.Fatal(err)
		}
		if f := lib.TestExamples(); len(f) > 0 {
			t.Errorf("%s examples: %v", s[0], f)
		}
		cases, files, err := loadCases(s[1])
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			c := cases[f]
			o := c.Observe()
			got := lib.Match(o, c.Options)
			if p := checkRequire(c, got); len(p) > 0 {
				t.Errorf("%s: %v", f, p)
			}
			if e := toExpected(got); !reflect.DeepEqual(e, c.Expect) && !(len(e) == 0 && len(c.Expect) == 0) {
				t.Errorf("%s: detections differ from the case", f)
			}
		}
	}
}

func TestDialect(t *testing.T) {
	for pat, want := range map[string]string{
		`^Apache/(?P<v>[0-9.]+)`:     "",
		`\d+`:                        `\d`,
		`(?<v>x)`:                    "(?P<name>",
		`x(?i)y`:                     "must start the pattern",
		`(a+)+`:                      "nested quantifier",
		`(?:x*y*)*`:                  "nested quantifier",
		`(?:\.[0-9]+)+`:              "",
		`[\t\n\f\r ]ng-app(?:="x")?`: "",
		"café":                       "non-ASCII",
		`a{,3}`:                      "{,n}",
		`[a-z-[aeiou]]`:              "class subtraction",
	} {
		probs := strings.Join(dialectProblems(pat, false), "; ")
		if want == "" && probs != "" || want != "" && !strings.Contains(probs, want) {
			t.Errorf("%q: problems %q, want %q", pat, probs, want)
		}
	}
	if p := dialectProblems(`foo$`, true); len(p) == 0 {
		t.Error("$ on a multi-line field without (?m) passed")
	}
	if p := dialectProblems(`(?m)foo$`, true); len(p) != 0 {
		t.Errorf("(?m)foo$: %v", p)
	}
}

func TestRequiredLiterals(t *testing.T) {
	for pat, want := range map[string][]string{
		`(?i)Powered by Gitea`: {"powered by gitea"},
		`fo|barbaz`:            nil,
		`foo|barbaz`:           {"foo", "barbaz"},
		`x(?P<v>[0-9]+)`:       nil,
	} {
		if got := requiredLiterals(pat); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", pat, got, want)
		}
	}
}
