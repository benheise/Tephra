package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"

	"github.com/benheise/tephra/tephra"
)

// loadSources reads every product file. Source files use the library's product format without the fields the
// build adds (prefilter, generated).
func loadSources() ([]*tephra.Product, map[string]string, error) { return loadSourcesFrom(productsDir) }

// loadSourcesFrom reads a directory of product files, or one file holding a JSON array of products.
func loadSourcesFrom(src string) ([]*tephra.Product, map[string]string, error) {
	if st, err := os.Stat(src); err == nil && !st.IsDir() {
		b, err := os.ReadFile(src) // #nosec G304 -- the operator names the file
		if err != nil {
			return nil, nil, err
		}
		var ps []*tephra.Product
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&ps); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", src, err)
		}
		fileOf := map[string]string{}
		for _, p := range ps {
			fileOf[p.ID] = src
		}
		return ps, fileOf, nil
	}
	files, err := filepath.Glob(filepath.Join(src, "*.json"))
	if err != nil {
		return nil, nil, err
	}
	sort.Strings(files)
	var out []*tephra.Product
	fileOf := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- files under data/products
		if err != nil {
			return nil, nil, err
		}
		var p tephra.Product
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		fileOf[p.ID] = f
		out = append(out, &p)
	}
	return out, fileOf, nil
}

func readVersion() (string, error) {
	b, err := os.ReadFile(versionPath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// assemble turns the sources into a library: products sorted by ID, generated CDN rules added, prefilter
// literals computed.
func assemble(products []*tephra.Product, version string) (*tephra.Library, error) {
	sort.Slice(products, func(i, j int) bool { return products[i].ID < products[j].ID })
	for _, p := range products {
		if r := cdnRule(p); r != nil {
			p.Rules = append(p.Rules, r)
		}
		for _, r := range p.Rules {
			r.Prefilter = nil
			if r.Match != "" && r.Decode == "" {
				r.Prefilter = requiredLiterals(r.Match)
			}
		}
	}
	lib := &tephra.Library{
		Format:   tephra.Format,
		Version:  version,
		Note:     "Built by cmd/tephra build from data/products. Do not edit; see docs/SPEC.md.",
		Products: products,
	}
	b, err := json.Marshal(lib)
	if err != nil {
		return nil, err
	}
	return tephra.ParseStrict(bytes.NewReader(b)) // compiles every pattern
}

// cdnRule is the generated rule that reads a library's version from public CDN URLs (jsDelivr, unpkg, esm.sh,
// cdnjs, Google Hosted Libraries), for products with an npm or cdnjs name. Geophone did this in code; Tephra
// writes it as an ordinary rule so every engine runs it the same way.
func cdnRule(p *tephra.Product) *tephra.Rule {
	var names []string
	for _, n := range []string{p.NPM, p.CDNJS} {
		if n != "" && !containsStr(names, strings.ToLower(n)) {
			names = append(names, strings.ToLower(n))
		}
	}
	if len(names) == 0 {
		return nil
	}
	for i, n := range names {
		names[i] = regexp.QuoteMeta(n)
	}
	alt := strings.Join(names, "|")
	pat := `(?i)^(?:https?:)?//(?:(?:(?:cdn|fastly|gcore)\.jsdelivr\.net/npm/|unpkg\.com/|esm\.sh/(?:v[0-9]+/)?)(?:` + alt +
		`)@|(?:cdnjs\.cloudflare\.com|ajax\.googleapis\.com)/ajax/libs/(?:` + alt + `)/)(?P<v>[0-9][0-9A-Za-z.+_-]*)`
	return &tephra.Rule{
		ID: p.ID + ":cdn", Field: "script", Match: pat, Basis: "docs", Generated: "cdn",
		Evidence: "library version in a public CDN URL path (jsDelivr, unpkg, esm.sh, cdnjs, Google Hosted Libraries)",
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// requiredLiterals returns folded literals of which every match must contain at least one (each 3 characters or
// more, ASCII), so engines can skip the regex with a substring test. nil means no usable literal. This is
// Geophone's prefilter, moved to build time so the Python and .NET engines can use it without parsing patterns.
func requiredLiterals(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	shortest := func(set []string) int {
		n := 1 << 30
		for _, l := range set {
			n = min(n, len(l))
		}
		return n
	}
	var walk func(*syntax.Regexp) []string
	walk = func(n *syntax.Regexp) []string {
		switch n.Op {
		case syntax.OpLiteral:
			s := tephra.Fold(string(n.Rune))
			if len(s) < 3 {
				return nil
			}
			for i := 0; i < len(s); i++ {
				if s[i] >= 0x80 {
					return nil
				}
			}
			return []string{s}
		case syntax.OpConcat:
			var best []string
			for _, c := range n.Sub {
				if set := walk(c); set != nil && (best == nil || shortest(set) > shortest(best)) {
					best = set
				}
			}
			return best
		case syntax.OpCapture, syntax.OpPlus:
			return walk(n.Sub[0])
		case syntax.OpRepeat:
			if n.Min >= 1 {
				return walk(n.Sub[0])
			}
		case syntax.OpAlternate:
			var all []string
			for _, c := range n.Sub {
				set := walk(c)
				if set == nil {
					return nil
				}
				for _, l := range set {
					if !containsStr(all, l) {
						all = append(all, l)
					}
				}
			}
			return all
		}
		return nil
	}
	return walk(re.Simplify())
}

// engineFiles are the files consumers vendor besides the library; SHA256SUMS covers them all.
var engineFiles = []string{
	"tephra/tephra.go", "tephra/extract.go",
	"python/tephra.py",
	"dotnet/Tephra.cs", "dotnet/Tephra.ps1",
}

func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	src := fs.String("src", productsDir, "product files (a directory, or one file holding an array)")
	out := fs.String("out", distPath, "library file to write")
	_ = fs.Parse(args)
	products, _, err := loadSourcesFrom(*src)
	if err != nil {
		return err
	}
	version, err := readVersion()
	if err != nil {
		return err
	}
	if *src != productsDir {
		version = "test"
	}
	lib, err := assemble(products, version)
	if err != nil {
		return err
	}
	b, err := marshalLibrary(lib)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil { // #nosec G306 -- a public data file
		return err
	}
	if *out == distPath {
		if err := writeSums(); err != nil {
			return err
		}
	}
	n := 0
	for _, p := range lib.Products {
		n += len(p.Rules)
	}
	fmt.Printf("%s: Tephra %s, %d products, %d rules\n", *out, version, len(lib.Products), n)
	return nil
}

// marshalLibrary writes one product per line block: stable, diffable output.
func marshalLibrary(lib *tephra.Library) ([]byte, error) {
	var buf bytes.Buffer
	head, _ := json.Marshal(lib.Format)
	ver, _ := json.Marshal(lib.Version)
	note, _ := json.Marshal(lib.Note)
	fmt.Fprintf(&buf, "{\"format\":%s,\"version\":%s,\"_note\":%s,\"products\":[\n", head, ver, note)
	for i, p := range lib.Products {
		var pb bytes.Buffer
		enc := json.NewEncoder(&pb)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(p); err != nil {
			return nil, err
		}
		buf.Write(bytes.TrimRight(pb.Bytes(), "\n"))
		if i < len(lib.Products)-1 {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString("]}\n")
	return buf.Bytes(), nil
}

func writeSums() error {
	var lines []string
	for _, f := range append([]string{distPath, vocabPath}, engineFiles...) {
		b, err := os.ReadFile(f) // #nosec G304 -- fixed list
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		lines = append(lines, hex.EncodeToString(h[:])+"  "+f)
	}
	return os.WriteFile(sumsPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644) // #nosec G306
}

// loadDist reads the built library.
func loadDist() (*tephra.Library, error) { return tephra.Load(distPath) }
