package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/benheise/tephra/tephra"
)

// Case is one conformance case (conformance/README.md). Input is an observation, or HTTP responses the engine
// extracts fields from first. Require is what the evidence says must be found; Expect and Extracted are the
// reference engine's full output, which every engine must reproduce exactly.
type Case struct {
	Name        string                          `json:"name"`
	Source      string                          `json:"source"`
	Notes       string                          `json:"notes,omitempty"`
	Options     tephra.Options                  `json:"options,omitempty"`
	Port        int                             `json:"port,omitempty"`
	Observation map[string][]string             `json:"observation,omitempty"`
	HTTP        *tephra.HTTPResponse            `json:"http,omitempty"`
	Probes      map[string]*tephra.HTTPResponse `json:"probes,omitempty"`
	Require     map[string]string               `json:"require"`
	Absent      []string                        `json:"absent,omitempty"`
	Extracted   map[string][]string             `json:"extracted,omitempty"`
	Expect      []Expected                      `json:"expect"`
}

// Expected is a detection without its evidence (evidence text is not compared across engines).
type Expected struct {
	Product         string   `json:"product"`
	Version         string   `json:"version"`
	VersionConflict bool     `json:"version_conflict"`
	Confidence      int      `json:"confidence"`
	Implied         bool     `json:"implied"`
	CPE             []string `json:"cpe"`
	Roles           []string `json:"roles"`
	Tags            []string `json:"tags"`
	Rules           []string `json:"rules"`
}

// bulky fields are not repeated in a case's extracted fields.
var bulky = map[string]bool{"body": true, "js": true, "css": true, "robots": true}

// Observe builds the observation of a case.
func (c *Case) Observe() *tephra.Observation {
	o := &tephra.Observation{Port: c.Port, Fields: map[string][]string{}}
	for k, v := range c.Observation {
		o.Fields[k] = append([]string(nil), v...)
	}
	if c.HTTP != nil {
		tephra.ExtractHTTP(o, "", c.HTTP)
	}
	for _, p := range sortedProbeKeys(c.Probes) {
		tephra.ExtractHTTP(o, "path:"+p+".", c.Probes[p])
	}
	return o
}

func sortedProbeKeys(m map[string]*tephra.HTTPResponse) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func extractedOf(c *Case, o *tephra.Observation) map[string][]string {
	if c.HTTP == nil && len(c.Probes) == 0 {
		return nil
	}
	out := map[string][]string{}
	for k, v := range o.Fields {
		if _, given := c.Observation[k]; given {
			continue
		}
		base := k
		if i := strings.LastIndex(k, "."); strings.HasPrefix(k, "path:") && i > 0 {
			base = k[i+1:]
		}
		if bulky[base] {
			continue
		}
		out[k] = v
	}
	return out
}

func toExpected(ds []tephra.Detection) []Expected {
	out := make([]Expected, 0, len(ds))
	for _, d := range ds {
		out = append(out, Expected{d.Product, d.Version, d.VersionConflict, d.Confidence, d.Implied, d.CPE, d.Roles, d.Tags, d.Rules})
	}
	return out
}

func checkRequire(c *Case, got []tephra.Detection) []string {
	byID := map[string]tephra.Detection{}
	for _, d := range got {
		byID[d.Product] = d
	}
	var out []string
	for _, id := range keys(c.Require) {
		want := c.Require[id]
		d, ok := byID[id]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("%s not detected", id))
		case want == "*" && d.Version == "":
			out = append(out, fmt.Sprintf("%s detected without a version", id))
		case want != "" && want != "*" && d.Version != want:
			out = append(out, fmt.Sprintf("%s version %q, want %q", id, d.Version, want))
		}
	}
	for _, id := range c.Absent {
		if _, ok := byID[id]; ok {
			out = append(out, fmt.Sprintf("%s detected, the case says it must not be", id))
		}
	}
	return out
}

func loadCases(dir string) (map[string]*Case, []string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(files)
	out := map[string]*Case{}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- files under conformance/cases
		if err != nil {
			return nil, nil, err
		}
		var c Case
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		if why := unredacted(&c); why != "" {
			return nil, nil, fmt.Errorf("%s: %s: replace it with \"redacted\" or zeros (conformance/README.md)", f, why)
		}
		out[f] = &c
	}
	return out, files, nil
}

// unredacted names the first cookie value in a case that still looks like a session: the corpus holds no cookie
// values from real sessions, lab sessions included. A value passes when it is "redacted", short (a language, a
// flag) or zeros with punctuation. Cases written by hand (source "synthetic: ..." or "constructed ...") hold
// invented values and are not checked.
func unredacted(c *Case) string {
	if strings.HasPrefix(c.Source, "synthetic:") || strings.HasPrefix(c.Source, "constructed ") {
		return ""
	}
	check := func(r *tephra.HTTPResponse) string {
		if r == nil {
			return ""
		}
		for _, h := range r.Headers {
			if len(h) != 2 || !strings.EqualFold(h[0], "Set-Cookie") {
				continue
			}
			nv, _, _ := strings.Cut(h[1], ";")
			name, v, _ := strings.Cut(nv, "=")
			if v == "redacted" || len(v) <= 8 {
				continue
			}
			for _, ch := range v {
				if ch >= '1' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' {
					return fmt.Sprintf("cookie %s carries a value", strings.TrimSpace(name))
				}
			}
		}
		return ""
	}
	if why := check(c.HTTP); why != "" {
		return why
	}
	for _, p := range sortedProbeKeys(c.Probes) {
		if why := check(c.Probes[p]); why != "" {
			return why
		}
	}
	return ""
}

func writeCase(f string, c *Case) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(c); err != nil {
		return err
	}
	return os.WriteFile(f, buf.Bytes(), 0o644) // #nosec G306
}

func cmdConformance(args []string) error {
	fs := flag.NewFlagSet("conformance", flag.ExitOnError)
	update := fs.Bool("update", false, "rewrite expect and extracted from the reference engine")
	libPath := fs.String("lib", distPath, "library to run")
	dir := fs.String("cases", casesDir, "directory of cases")
	_ = fs.Parse(args)
	lib, err := tephra.Load(*libPath)
	if err != nil {
		return err
	}
	cases, files, err := loadCases(*dir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no cases in %s", *dir) // a run that checks nothing must not pass
	}
	var failures []string
	changed := 0
	for _, f := range files {
		c := cases[f]
		o := c.Observe()
		got := lib.Match(o, c.Options)
		tephra.UsePrefilter = false
		raw := lib.Match(o, c.Options)
		tephra.UsePrefilter = true
		if !reflect.DeepEqual(toExpected(got), toExpected(raw)) {
			failures = append(failures, f+": the prefilter changed the result")
		}
		for _, p := range checkRequire(c, got) {
			failures = append(failures, f+": "+p)
		}
		exp, ext := toExpected(got), extractedOf(c, o)
		if *update {
			if !reflect.DeepEqual(exp, c.Expect) || !reflect.DeepEqual(ext, c.Extracted) {
				c.Expect, c.Extracted = exp, ext
				if err := writeCase(f, c); err != nil {
					return err
				}
				changed++
			}
			continue
		}
		if !reflect.DeepEqual(ext, c.Extracted) && !(len(ext) == 0 && len(c.Extracted) == 0) {
			failures = append(failures, f+": extracted fields differ from the case (run tephra conformance -update and review)")
		}
		if !reflect.DeepEqual(exp, c.Expect) && !(len(exp) == 0 && len(c.Expect) == 0) {
			failures = append(failures, f+": detections differ from the case (run tephra conformance -update and review)")
		}
	}
	for _, f := range failures {
		fmt.Println("FAIL", f)
	}
	if *update {
		fmt.Printf("%d case(s), %d rewritten\n", len(files), changed)
	} else {
		fmt.Printf("%d case(s), %d failure(s)\n", len(files), len(failures))
	}
	if len(failures) > 0 {
		return fmt.Errorf("conformance failed")
	}
	return nil
}

// readInput reads an observation ({"port":..,"fields":{..}}), an HTTP response ({"url":..,"headers":..}) or a
// conformance case.
func readInput(f string) (*tephra.Observation, tephra.Options, error) {
	b, err := os.ReadFile(f) // #nosec G304 -- the operator names the file
	if err != nil {
		return nil, tephra.Options{}, err
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, tephra.Options{}, err
	}
	switch {
	case probe["require"] != nil || probe["expect"] != nil:
		var c Case
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, tephra.Options{}, err
		}
		return c.Observe(), c.Options, nil
	case probe["fields"] != nil:
		var o tephra.Observation
		return &o, tephra.Options{}, json.Unmarshal(b, &o)
	default:
		var r tephra.HTTPResponse
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, tephra.Options{}, err
		}
		o := &tephra.Observation{Fields: map[string][]string{}}
		tephra.ExtractHTTP(o, "", &r)
		return o, tephra.Options{}, nil
	}
}

func cmdMatch(args []string) error {
	lib, err := loadDist()
	if err != nil {
		return err
	}
	for _, f := range args {
		o, opt, err := readInput(f)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", " ")
		if err := enc.Encode(map[string]any{"file": f, "library": lib.Version, "detections": lib.Match(o, opt)}); err != nil {
			return err
		}
	}
	return nil
}

func cmdExplain(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("explain takes one file")
	}
	lib, err := loadDist()
	if err != nil {
		return err
	}
	o, opt, err := readInput(args[0])
	if err != nil {
		return err
	}
	for _, l := range lib.Explain(o, opt) {
		fmt.Println(l)
	}
	return nil
}

func cmdStats(args []string) error {
	products, _, err := loadSources()
	if err != nil {
		return err
	}
	byBasis, byKind, byField := map[string]int{}, map[string]int{}, map[string]int{}
	var noDetect []string
	rules, withCPE, withVersion := 0, 0, 0
	for _, p := range products {
		byKind[p.Kind]++
		if len(p.CPE) > 0 {
			withCPE++
		}
		detect, version := false, false
		for _, r := range p.Rules {
			rules++
			byBasis[r.Basis]++
			f := r.Field
			for _, pre := range []string{"header:", "meta:", "cookie:"} {
				if strings.HasPrefix(f, pre) {
					f = pre + "<name>"
				}
			}
			if strings.HasPrefix(f, "path:") {
				f = "path:<p>.*"
			}
			byField[f]++
			if !r.VersionOnly {
				detect = true
			}
			if strings.Contains(r.Match, "(?P<v>") || strings.Contains(r.Version, "{") {
				version = true
			}
		}
		if p.NPM != "" || p.CDNJS != "" {
			version = true
		}
		if version {
			withVersion++
		}
		if !detect && p.NPM == "" && p.CDNJS == "" {
			noDetect = append(noDetect, p.ID)
		}
	}
	fmt.Printf("products %d (with CPE %d, with a version rule %d), rules %d\n", len(products), withCPE, withVersion, rules)
	for _, m := range []struct {
		name string
		m    map[string]int
	}{{"kind", byKind}, {"basis", byBasis}, {"field", byField}} {
		fmt.Printf("%s:", m.name)
		for _, k := range keys(m.m) {
			fmt.Printf(" %s=%d", k, m.m[k])
		}
		fmt.Println()
	}
	fmt.Printf("without a detection rule (%d): %s\n", len(noDetect), strings.Join(noDetect, ", "))
	return nil
}
