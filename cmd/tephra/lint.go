package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"

	"github.com/benheise/tephra/tephra"
)

// Vocabulary is spec/vocabulary.json.
type Vocabulary struct {
	Note   string `json:"_note"`
	Fields map[string]struct {
		Multiline *bool  `json:"multiline"`
		JoinKey   bool   `json:"join_key,omitempty"`
		Desc      string `json:"desc"`
	} `json:"fields"`
	Kinds      map[string]string `json:"kinds"`
	Basis      map[string]string `json:"basis"`
	Roles      map[string]string `json:"roles"`
	Tags       map[string]string `json:"tags"`
	Categories []string          `json:"categories"`
}

func loadVocab() (*Vocabulary, error) {
	b, err := os.ReadFile(vocabPath)
	if err != nil {
		return nil, err
	}
	var v Vocabulary
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("%s: %w", vocabPath, err)
	}
	return &v, nil
}

var (
	idRe       = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	ruleSuffix = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	cpeRe      = regexp.MustCompile(`^cpe:2\.3:[aoh]:[^:*\s]+:[^:*\s]+$`)
	headerName = regexp.MustCompile(`^[a-z0-9!#$%&'*+.^_|~-]+$`)
)

// fieldKind returns the vocabulary key of a field name and whether its values may hold line breaks.
func (v *Vocabulary) fieldKind(f string) (string, bool, bool) {
	if strings.HasPrefix(f, "path:") {
		rest := f[len("path:"):]
		// the sub-field is after the last "." that starts a known sub-field
		for _, sub := range []string{".status", ".location", ".title", ".body", ".js", ".css", ".cookie"} {
			if strings.HasSuffix(rest, sub) {
				p := strings.TrimSuffix(rest, sub)
				return "path:<p>.<field>", sub == ".body" || sub == ".js" || sub == ".css", pathOK(p) == ""
			}
		}
		for _, sub := range []string{".header:", ".cookie:"} {
			if i := strings.LastIndex(rest, sub); i > 0 {
				name := rest[i+len(sub):]
				return "path:<p>.<field>", false, pathOK(rest[:i]) == "" && headerName.MatchString(name)
			}
		}
		return "", false, false
	}
	for _, pre := range []string{"header:", "meta:", "cookie:"} {
		if strings.HasPrefix(f, pre) {
			name := f[len(pre):]
			ok := name != "" && name == strings.ToLower(name) && !strings.ContainsAny(name, " \t\r\n")
			return pre + "<name>", false, ok
		}
	}
	d, ok := v.Fields[f]
	if !ok {
		return "", false, false
	}
	return f, d.Multiline != nil && *d.Multiline, true
}

var evidenceLocator = regexp.MustCompile(`https?://|sha256:|\b[0-9a-f]{7,40}\b|[0-9]+\.[0-9]+|\.[a-z]{1,5}:[0-9]+|[A-Za-z0-9_-]+\.(?:json|go|py|js|ts|tsx|jsx|vue|php|java|jsp|rb|erb|html|htm|twig|tpl|css|md|txt|xml|yml|yaml|toml|ini|cfg|properties|c|h|cs|cshtml|aspx|rs|kt|pl|lua|sh|ps1|conf)\b|\b[a-z0-9-]+\.(?:com|org|net|io|dev|me|co|gov|edu)\b|\b20[0-9]{2}-[0-9]{2}-[0-9]{2}\b|[Cc]onformance case `)

// pathOK is the rule for fixed probe paths: absolute, printable ASCII with no space, no dot segments, no //, no
// fragment, 200 characters. A query is allowed (a sensor sends the path as written).
func pathOK(p string) string {
	for i := 0; i < len(p); i++ {
		if p[i] <= ' ' || p[i] >= 0x7f {
			return "has a space, a control character or a non-ASCII character"
		}
	}
	switch {
	case !strings.HasPrefix(p, "/"):
		return "must start with /"
	case len(p) > 200:
		return "longer than 200 characters"
	case strings.Contains(p, "//"):
		return "contains //"
	case strings.ContainsAny(p, "#"):
		return "contains #"
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "has a dot segment"
		}
	}
	return ""
}

// dialectProblems checks a pattern against the portable dialect (docs/SPEC.md, "Regular expressions"): what Go,
// .NET and Python all read the same way.
func dialectProblems(pat string, multiline bool) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	for i := 0; i < len(pat); i++ {
		if pat[i] >= 0x80 {
			add("non-ASCII character (write Latin-1 characters as \\xHH)")
			break
		}
	}
	inClass, first := false, false
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' && i+1 < len(pat) {
			e := pat[i+1]
			switch {
			case strings.IndexByte("dDwWsS", e) >= 0:
				add(`\%c is Unicode-aware in .NET and Python: write the ASCII class (\d -> [0-9])`, e)
			case strings.IndexByte("AzZGQEpPkKuUN", e) >= 0:
				add(`\%c is not in the portable dialect`, e)
			case e >= '1' && e <= '9':
				add("backreferences are not in the portable dialect")
			case e == 'x' && i+2 < len(pat) && pat[i+2] == '{':
				add(`\x{...} is not portable: use \xHH`)
			case e == 'b' && inClass:
				add(`\b inside a character class`)
			}
			i++
			first = false
			continue
		}
		if inClass {
			switch {
			case c == ']' && !first:
				inClass = false
			case c == '[' && i+1 < len(pat) && pat[i+1] == ':':
				add("POSIX character classes are not portable")
			case c == '-' && i+1 < len(pat) && pat[i+1] == '[':
				add("'-[' inside a class is .NET class subtraction")
			case c == '[':
				add("an unescaped [ inside a class")
			}
			first = false
			continue
		}
		switch c {
		case '[':
			inClass, first = true, true
			if i+1 < len(pat) && pat[i+1] == '^' {
				i++
			}
		case '(':
			rest := pat[i:]
			switch {
			case strings.HasPrefix(rest, "(?P<"), strings.HasPrefix(rest, "(?:"):
			case strings.HasPrefix(rest, "(?<"), strings.HasPrefix(rest, "(?'"):
				add("write named groups as (?P<name>...)")
			case strings.HasPrefix(rest, "(?"):
				m := regexp.MustCompile(`^\(\?([a-zA-Z-]*)([:)])`).FindStringSubmatch(rest)
				if m == nil {
					add("group syntax %q is not portable", rest[:min(4, len(rest))])
					break
				}
				if m[2] == ":" && strings.ContainsRune(m[1], 'm') {
					add("a scoped (?m:...) group: the engines read $ as the very end of the value unless (?m) starts the pattern")
				}
				for _, f := range m[1] {
					if !strings.ContainsRune("ims-", f) {
						add("flag %q is not portable (use i, m, s)", f)
					}
				}
				if m[2] == ")" && i != 0 {
					add("inline flags must start the pattern (Python requires it)")
				}
			}
		case '{':
			if i+1 < len(pat) && pat[i+1] == ',' {
				add("{,n} means different things in each engine")
			}
		case '$':
			if multiline && !strings.HasPrefix(pat, "(?m)") && !regexp.MustCompile(`^\(\?[is]*m`).MatchString(pat) {
				add("$ on a multi-line field without (?m): Go matches only at the very end, .NET and Python also before a final newline")
			}
		case '*', '+', '?':
			if i+1 < len(pat) && pat[i+1] == '+' {
				add("possessive quantifiers are not portable")
			}
		}
	}
	if regexp.MustCompile(`\(\?[a-z-]*i`).MatchString(pat) && regexp.MustCompile(`\\x[89a-fA-F][0-9a-fA-F]`).MatchString(pat) {
		add(`(?i) with a \xHH character above 7F: Go and .NET fold Latin-1 letters, Python (re.ASCII) does not`)
	}
	re, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		add("does not compile in Go: %v", err)
		return out
	}
	seen := map[string]bool{}
	for _, n := range regexp.MustCompile(`\(\?P<([^>]+)>`).FindAllStringSubmatch(pat, -1) {
		if seen[n[1]] {
			add("group name %q used twice (Python rejects it; Go keeps only the first)", n[1])
		}
		seen[n[1]] = true
	}
	if p := nestedQuantifier(re); p != "" {
		add("nested quantifier %s: .NET and Python backtrack on it (use one quantifier, or bound the inner one)", p)
	}
	return out
}

// nestedQuantifier finds a repeated expression whose body can match the same text in more than one way, the
// shape that makes backtracking engines (.NET, Python) take exponential time: (a+)+, (?:a*b*)*, (\s*x?)+. A body
// with a mandatory single character at its top level, such as (?:\.[0-9]+)+, is fine: each repetition must
// consume that character.
func nestedQuantifier(re *syntax.Regexp) string {
	isQuant := func(n *syntax.Regexp) bool {
		return n.Op == syntax.OpStar || n.Op == syntax.OpPlus || n.Op == syntax.OpQuest || n.Op == syntax.OpRepeat
	}
	unbounded := func(n *syntax.Regexp) bool {
		return n.Op == syntax.OpStar || n.Op == syntax.OpPlus || (n.Op == syntax.OpRepeat && n.Max == -1)
	}
	strip := func(n *syntax.Regexp) *syntax.Regexp {
		for n.Op == syntax.OpCapture {
			n = n.Sub[0]
		}
		return n
	}
	var hasUnbounded func(*syntax.Regexp) bool
	hasUnbounded = func(n *syntax.Regexp) bool {
		if unbounded(n) {
			return true
		}
		for _, s := range n.Sub {
			if hasUnbounded(s) {
				return true
			}
		}
		return false
	}
	mandatoryChar := func(n *syntax.Regexp) bool {
		switch n.Op {
		case syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return true
		}
		return false
	}
	ambiguous := func(body *syntax.Regexp) bool {
		body = strip(body)
		if isQuant(body) && hasUnbounded(body) || unbounded(body) {
			return true
		}
		if !hasUnbounded(body) {
			return false
		}
		if body.Op == syntax.OpConcat {
			for _, s := range body.Sub {
				if mandatoryChar(strip(s)) {
					return false
				}
			}
			return true
		}
		if body.Op == syntax.OpAlternate {
			for _, s := range body.Sub {
				s = strip(s)
				if unbounded(s) {
					return true
				}
			}
		}
		return false
	}
	var walk func(*syntax.Regexp) string
	walk = func(n *syntax.Regexp) string {
		if unbounded(n) || (n.Op == syntax.OpRepeat && n.Max > 1) {
			if ambiguous(n.Sub[0]) {
				return "in " + n.String()
			}
		}
		for _, s := range n.Sub {
			if p := walk(s); p != "" {
				return p
			}
		}
		return ""
	}
	return walk(re)
}

type lintResult struct {
	errors   []string
	warnings []string
}

func (l *lintResult) err(id, f string, a ...any) {
	l.errors = append(l.errors, id+": "+fmt.Sprintf(f, a...))
}
func (l *lintResult) warn(id, f string, a ...any) {
	l.warnings = append(l.warnings, id+": "+fmt.Sprintf(f, a...))
}

// Verified is data/verified-cpe.json.
type Verified struct {
	Note string                  `json:"_note"`
	CPE  map[string]VerifiedStem `json:"cpe"`
}

// VerifiedStem records when a CPE stem was found in the NVD dictionary.
type VerifiedStem struct {
	Checked      string   `json:"checked"`
	Names        int      `json:"names"`
	Deprecated   bool     `json:"deprecated,omitempty"`
	DeprecatedBy []string `json:"deprecated_by,omitempty"`
}

func loadVerified() (*Verified, error) {
	v := &Verified{CPE: map[string]VerifiedStem{}}
	b, err := os.ReadFile(verifiedPath)
	if os.IsNotExist(err) {
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return nil, fmt.Errorf("%s: %w", verifiedPath, err)
	}
	return v, nil
}

// Retired is data/retired.json: product and rule IDs that must never be used again.
type Retired struct {
	Note     string            `json:"_note"`
	Products map[string]string `json:"products"`
	Rules    map[string]string `json:"rules"`
}

func loadRetired() (*Retired, error) {
	r := &Retired{Products: map[string]string{}, Rules: map[string]string{}}
	b, err := os.ReadFile(retiredPath)
	if os.IsNotExist(err) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	return r, json.Unmarshal(b, r)
}

func lintAll() (*lintResult, error) {
	vocab, err := loadVocab()
	if err != nil {
		return nil, err
	}
	products, fileOf, err := loadSources()
	if err != nil {
		return nil, err
	}
	ver, err := loadVerified()
	if err != nil {
		return nil, err
	}
	retired, err := loadRetired()
	if err != nil {
		return nil, err
	}
	res := &lintResult{}
	cats := map[string]bool{}
	for _, c := range vocab.Categories {
		cats[c] = true
	}
	ids := map[string]bool{}
	implied := map[string]bool{}
	names := map[string]string{}
	for _, p := range products {
		ids[p.ID] = true
		for _, q := range p.Implies {
			implied[q] = true
		}
	}
	norm := func(s string) string { return regexp.MustCompile(`[^a-z0-9]`).ReplaceAllString(strings.ToLower(s), "") }
	for _, p := range products {
		for _, n := range append([]string{p.Name}, p.Aliases...) {
			k := norm(n)
			if o, ok := names[k]; ok && o != p.ID {
				res.warn(p.ID, "name or alias %q is also a name or alias of %s", n, o)
			} else {
				names[k] = p.ID
			}
		}
	}
	for _, p := range products {
		id := p.ID
		if filepath.Base(fileOf[id]) != id+".json" {
			res.err(id, "file %s must be named %s.json", fileOf[id], id)
		}
		if !idRe.MatchString(id) {
			res.err(id, "id must be lower-case words joined by hyphens")
		}
		if why, ok := retired.Products[id]; ok {
			res.err(id, "product id was retired (%s); ids are never reused", why)
		}
		if p.Name == "" {
			res.err(id, "name missing")
		}
		if _, ok := vocab.Kinds[p.Kind]; !ok {
			res.err(id, "kind %q is not one of %v", p.Kind, keys(vocab.Kinds))
		}
		if !cats[p.Category] {
			res.err(id, "category %q is not in spec/vocabulary.json", p.Category)
		}
		if p.Vendor == "" && p.Kind != "condition" {
			res.warn(id, "vendor missing")
		}
		for _, r := range p.Roles {
			if _, ok := vocab.Roles[r]; !ok {
				res.err(id, "role %q is not in spec/vocabulary.json", r)
			}
		}
		if !sort.StringsAreSorted(p.Roles) || !sort.StringsAreSorted(p.CPE) || !sort.StringsAreSorted(p.Implies) {
			res.err(id, "roles, cpe and implies are kept sorted")
		}
		if p.Kind == "condition" && len(p.CPE) > 0 {
			res.err(id, "a condition has no CPE")
		}
		if p.Website != "" && !strings.HasPrefix(p.Website, "https://") {
			res.err(id, "website must be https")
		}
		for _, c := range p.CPE {
			switch {
			case !cpeRe.MatchString(c):
				res.err(id, "CPE %q must be cpe:2.3:<a|o|h>:<vendor>:<product>", c)
			case ver.CPE[c].Checked == "":
				res.err(id, "CPE %s is not in data/verified-cpe.json (run tephra verify-cpe)", c)
			case ver.CPE[c].Deprecated:
				res.warn(id, "CPE %s is deprecated in the NVD dictionary (by %v)", c, ver.CPE[c].DeprecatedBy)
			}
		}
		for _, list := range []struct {
			name string
			ids  []string
		}{{"implies", p.Implies}, {"excludes", p.Excludes}, {"requires", p.Requires}} {
			for _, q := range list.ids {
				if !ids[q] {
					res.err(id, "%s unknown product %q", list.name, q)
				}
				if q == id {
					res.err(id, "%s itself", list.name)
				}
			}
		}
		detecting := 0
		seen := map[string]bool{}
		for _, r := range p.Rules {
			lintRule(res, vocab, p, r, retired)
			if !r.VersionOnly {
				detecting++
			}
			sig, _ := json.Marshal(struct {
				F, M string
				A    []*tephra.Cond
				P    []int
				D    string
				V    bool
			}{r.Field, r.Match, r.And, r.Ports, r.Decode, r.VersionOnly})
			if seen[string(sig)] {
				res.err(r.ID, "same field, match and conditions as another rule of %s", id)
			}
			seen[string(sig)] = true
		}
		if detecting == 0 && !implied[id] && p.NPM == "" && p.CDNJS == "" {
			res.warn(id, "no detection rule: only version-only rules, not implied by another product (a coverage gap)")
		}
	}
	// the assembled library must compile, and every example must pass
	version, err := readVersion()
	if err != nil {
		return nil, err
	}
	lib, err := assemble(products, version)
	if err != nil {
		res.err("library", "%v", err)
		return res, nil
	}
	for _, f := range lib.TestExamples() {
		res.err("example", "%s", f)
	}
	if err := lintCoverage(res, lib); err != nil {
		return nil, err
	}
	sort.Strings(res.errors)
	sort.Strings(res.warnings)
	return res, nil
}

var evidenceCase = regexp.MustCompile(`(?:[Cc]onformance case |conformance/cases/)([A-Za-z0-9._-]+\.json)`)

// lintCoverage checks that a rule which claims evidence is shown to work: by an example of its own, or by a
// conformance case it fires on. Rules of basis unrecorded claim nothing and are left out. data/uncovered.json
// lists the rules that had neither when the check was added (2026-12-15); the list may only get shorter. Evidence
// that names a conformance case must name one that exists and that the rule fires on. Without the corpus (a
// release archive leaves conformance/ out) there is nothing to check against.
func lintCoverage(res *lintResult, lib *tephra.Library) error {
	files, _ := filepath.Glob(filepath.Join(casesDir, "*.json"))
	if len(files) == 0 {
		return nil
	}
	fired := map[string]map[string]bool{} // rule id -> the cases it fires on
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- files under conformance/cases
		if err != nil {
			return err
		}
		var c struct {
			Expect []struct {
				Rules []string `json:"rules"`
			} `json:"expect"`
		}
		if err := json.Unmarshal(b, &c); err != nil {
			return fmt.Errorf("%s: %v", f, err)
		}
		for _, e := range c.Expect {
			for _, id := range e.Rules {
				if fired[id] == nil {
					fired[id] = map[string]bool{}
				}
				fired[id][filepath.Base(f)] = true
			}
		}
	}
	var listed struct {
		Note  string   `json:"_note"`
		Rules []string `json:"rules"`
	}
	if b, err := os.ReadFile(uncoveredPath); err == nil {
		if err := json.Unmarshal(b, &listed); err != nil {
			return fmt.Errorf("%s: %v", uncoveredPath, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	allowed := map[string]bool{}
	for _, id := range listed.Rules {
		allowed[id] = true
	}
	known := map[string]bool{}
	for _, p := range lib.Products {
		for _, r := range p.Rules {
			if r.Generated != "" {
				continue
			}
			known[r.ID] = true
			for _, m := range evidenceCase.FindAllStringSubmatch(r.Evidence, -1) {
				if _, err := os.Stat(filepath.Join(casesDir, m[1])); err != nil {
					res.err(r.ID, "evidence names conformance case %s, which does not exist", m[1])
				} else if !fired[r.ID][m[1]] {
					res.err(r.ID, "evidence names conformance case %s, but the rule does not fire on it", m[1])
				}
			}
			covered := len(r.Examples) > 0 || len(fired[r.ID]) > 0
			switch {
			case r.Basis == "unrecorded":
				if allowed[r.ID] {
					res.err(r.ID, "listed in %s, but rules of basis unrecorded are not checked: take it off the list", uncoveredPath)
				}
			case covered && allowed[r.ID]:
				res.err(r.ID, "listed in %s but now has an example or a case: take it off the list", uncoveredPath)
			case !covered && !allowed[r.ID]:
				res.err(r.ID, "basis %q claims evidence, but the rule has no example and fires on no conformance case: add one", r.Basis)
			}
		}
	}
	for _, id := range listed.Rules {
		if !known[id] {
			res.err(id, "listed in %s but is not a rule: take it off the list", uncoveredPath)
		}
	}
	return nil
}

func lintRule(res *lintResult, vocab *Vocabulary, p *tephra.Product, r *tephra.Rule, retired *Retired) {
	rid := r.ID
	if !strings.HasPrefix(rid, p.ID+":") || !ruleSuffix.MatchString(strings.TrimPrefix(rid, p.ID+":")) {
		res.err(rid, "rule id must be %s:<n>", p.ID)
	}
	if why, ok := retired.Rules[rid]; ok {
		res.err(rid, "rule id was retired (%s); ids are never reused", why)
	}
	if r.Generated != "" || r.Prefilter != nil {
		res.err(rid, "generated and prefilter are added by the build, not written in data/")
	}
	if _, ok := vocab.Basis[r.Basis]; !ok {
		res.err(rid, "basis %q is not in spec/vocabulary.json", r.Basis)
	}
	// Evidence has to point at something a reader can open (CLEAN-ROOM.md, section 2): a URL or host, an image
	// digest, a commit, a file, a version of the thing looked at, or a conformance case. A rule that cannot say is
	// `unrecorded`, which says so honestly.
	if r.Basis != "unrecorded" && r.Basis != "docs" && r.Evidence != "" && !evidenceLocator.MatchString(r.Evidence) {
		res.err(rid, "evidence for basis %q names nothing to check (a URL, a digest, a commit, a file, a version or a conformance case): record it, or use basis unrecorded", r.Basis)
	}
	if r.Basis == "docs" && !strings.Contains(r.Evidence, "http") { // a named document is accepted, but the rule is a URL
		res.warn(rid, "docs evidence without a URL")
	}
	if r.Evidence == "" {
		res.err(rid, "evidence missing")
	}
	for _, x := range r.Roles {
		if _, ok := vocab.Roles[x]; !ok {
			res.err(rid, "role %q is not in spec/vocabulary.json", x)
		}
	}
	for _, x := range r.Tags {
		if _, ok := vocab.Tags[x]; !ok {
			res.err(rid, "tag %q is not in spec/vocabulary.json", x)
		}
	}
	if r.Confidence < 0 || r.Confidence > 100 {
		res.err(rid, "confidence must be 1-100")
	}
	if r.VersionOnly && r.Confidence != 0 {
		res.err(rid, "a version-only rule has no confidence")
	}
	checkPattern := func(field, pat, what string) {
		_, multi, ok := vocab.fieldKind(field)
		if !ok {
			res.err(rid, "%s field %q is not in the vocabulary (spec/vocabulary.json)", what, field)
		}
		if pat == "" {
			return
		}
		if pat == r.Match && r.Basis == "unrecorded" && (r.Field == "title" || r.Field == "body") && len(r.And) == 0 && !r.VersionOnly {
			core := regexp.MustCompile(`^\(\?[a-z]+\)`).ReplaceAllString(pat, "")
			conf := r.Confidence
			if conf == 0 {
				conf = tephra.DefaultConfidence
			}
			if !(strings.HasPrefix(core, "^") && strings.HasSuffix(core, "$")) && conf > 60 {
				res.err(r.ID, "one unanchored %s pattern with no condition and no recorded evidence is a weak signal: confidence %d, at most 60", r.Field, conf)
			}
		}
		for _, prob := range dialectProblems(pat, multi) {
			res.err(rid, "%s %s", what, prob)
		}
		if re, err := regexp.Compile(pat); err == nil {
			if re.MatchString("") {
				res.err(rid, "%s pattern matches the empty string (omit match to test presence)", what)
			}
			for _, n := range re.SubexpNames() {
				if n != "" && what != "match" {
					res.err(rid, "condition patterns capture nothing (named group %q)", n)
				}
			}
		}
		if strings.HasPrefix(pat, ".*") || strings.HasPrefix(pat, "(?i).*") {
			res.err(rid, "%s starts with .* (slow, and adds nothing)", what)
		}
	}
	checkPattern(r.Field, r.Match, "match")
	for _, c := range r.And {
		checkPattern(c.Field, c.Match, "condition")
	}
	if r.Match != "" {
		re, err := regexp.Compile(r.Match)
		if err == nil {
			for _, n := range re.SubexpNames() {
				if n != "" && n != "v" && !strings.Contains(r.Version, "{"+n) {
					res.err(rid, "named group %q is not used by the version template", n)
				}
			}
			if r.VersionOnly && re.SubexpIndex("v") < 0 && !strings.Contains(r.Version, "{") {
				res.err(rid, "a version-only rule must capture a version")
			}
		}
	} else if r.VersionOnly {
		res.err(rid, "a version-only rule needs a match")
	}
	if r.Decode != "" && r.Decode != "base64" {
		res.err(rid, "decode must be base64")
	}
	paths := map[string]bool{}
	for _, f := range append([]string{r.Field}, condFields(r)...) {
		if strings.HasPrefix(f, "path:") {
			if p := probePath(f); p != "" {
				paths[p] = true
			}
		}
	}
	switch {
	case len(paths) > 1:
		res.err(rid, "fields name more than one probe path")
	case len(paths) == 1 && r.Probe == nil:
		res.err(rid, "a rule on path: fields needs a probe")
	case len(paths) == 0 && r.Probe != nil:
		res.err(rid, "probe without path: fields")
	case r.Probe != nil:
		if !paths[r.Probe.Path] {
			res.err(rid, "probe path %q differs from the field's path", r.Probe.Path)
		}
		if why := pathOK(r.Probe.Path); why != "" {
			res.err(rid, "probe path %s", why)
		}
		for _, p := range r.Probe.PortsHint {
			if p < 1 || p > 65535 {
				res.err(rid, "probe ports_hint %d is not a port", p)
			}
		}
		if r.Probe.FollowRedirects < 0 || r.Probe.FollowRedirects > 3 {
			res.err(rid, "probe follow_redirects %d (0 to 3)", r.Probe.FollowRedirects)
		}
		switch r.Probe.When {
		case "identify":
		case "version":
			if !r.VersionOnly {
				res.err(rid, "a version probe is only for version-only rules")
			}
		default:
			res.err(rid, "probe when must be identify or version")
		}
		if r.Probe.FollowRedirects < 0 || r.Probe.FollowRedirects > 3 {
			res.err(rid, "follow_redirects is 0-3")
		}
	}
	for i, ex := range r.Examples {
		if ex.Version != nil && *ex.Version != "" && !tephra.ValidVersion(*ex.Version) {
			res.err(rid, "example %d version %q is not a valid version", i+1, *ex.Version)
		}
	}
}

func condFields(r *tephra.Rule) []string {
	var out []string
	for _, c := range r.And {
		out = append(out, c.Field)
	}
	return out
}

// probePath returns <p> of a path:<p>.<field> name.
func probePath(f string) string {
	rest := strings.TrimPrefix(f, "path:")
	for _, sub := range []string{".header:", ".cookie:"} {
		if i := strings.LastIndex(rest, sub); i > 0 {
			return rest[:i]
		}
	}
	if i := strings.LastIndex(rest, "."); i > 0 {
		return rest[:i]
	}
	return ""
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func cmdLint(args []string) error {
	res, err := lintAll()
	if err != nil {
		return err
	}
	verbose := len(args) > 0 && args[0] == "-v"
	for _, e := range res.errors {
		fmt.Println("ERROR", e)
	}
	if verbose {
		for _, w := range res.warnings {
			fmt.Println("WARN ", w)
		}
	}
	fmt.Printf("%d error(s), %d warning(s)%s\n", len(res.errors), len(res.warnings), map[bool]string{true: "", false: " (-v lists the warnings)"}[verbose])
	if len(res.errors) > 0 {
		return fmt.Errorf("lint failed")
	}
	return nil
}
