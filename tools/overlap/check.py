#!/usr/bin/env python3
"""Overlap check (CLEAN-ROOM.md, section 5): compares Tephra's patterns with upstream fingerprint sets.

It runs in CI only (.github/workflows/overlap.yml), apart from authoring: the person or session writing rules never
runs it against real upstream data and never reads that data. Its report names Tephra rule IDs, the kind of
overlap and the upstream project and file; it never prints upstream content.

  python3 tools/overlap/check.py --library dist/tephra.json \\
      --webappanalyzer <checkout> --recog <checkout> --go-source <fingerprintx checkout> [--go-source <nerva>] \\
      --nuclei <checkout> --whatweb <checkout> [--min-literal 24] [--strict]

Two kinds of overlap:
  identical       the patterns are the same after normalisation (flags, anchors, group syntax, shorthand classes and
                  case removed). Fails the check unless tools/overlap/allow.json lists the rule with a reason.
  shared-literal  the patterns share a literal run of --min-literal characters or more. Reported; fails only with
                  --strict. Product facts (a literal page title) can share a run legitimately: review, then rewrite
                  or allow.
"""
import argparse
import glob
import json
import os
import re
import sys

FLAG = re.compile(r"\(\?[imsxu-]+\)")
GROUP = re.compile(r"\(\?(?:P?<[A-Za-z_][A-Za-z0-9_]*>|:|[imsx-]+:)")
SHORT_IN = {"d": "0-9", "w": "0-9a-z_", "s": " \\t\\n\\f\\r"}


def _shorthand(p):
    """\\d \\w \\s written out as the classes Tephra uses, inside and outside character classes."""
    out, i, in_class = [], 0, False
    while i < len(p):
        c = p[i]
        if c == "\\" and i + 1 < len(p):
            e = p[i + 1]
            if e in SHORT_IN:
                out.append(SHORT_IN[e] if in_class else "[" + SHORT_IN[e] + "]")
            else:
                out.append(p[i:i + 2])
            i += 2
            continue
        if c == "[" and not in_class:
            in_class = True
        elif c == "]" and in_class:
            in_class = False
        out.append(c)
        i += 1
    return "".join(out)


def normalise(p):
    """A pattern reduced to what it matches, roughly: no flags, anchors or group syntax, ASCII classes, lower case."""
    p = FLAG.sub("", p)
    p = GROUP.sub("(", p)
    p = _shorthand(p).lower()
    p = p.replace("[0-9a-za-z_]", "[0-9a-z_]").replace("0-9a-za-z_", "0-9a-z_")
    p = p.replace("[\\t\\n\\f\\r ]", "[ \\t\\n\\f\\r]").replace("\\t\\n\\f\\r ", " \\t\\n\\f\\r")
    p = re.sub(r"^\^|\$$", "", p)
    return p


def literal_runs(p):
    """Runs of characters the pattern matches literally (escapes resolved), split at every metacharacter."""
    runs, cur, i = [], [], 0
    depth_class = False
    while i < len(p):
        c = p[i]
        if depth_class:
            if c == "\\":
                i += 2
                continue
            if c == "]":
                depth_class = False
            i += 1
            continue
        if c == "\\" and i + 1 < len(p):
            e = p[i + 1]
            if e.isalnum():
                runs.append("".join(cur))
                cur = []
            else:
                cur.append(e)
            i += 2
            continue
        if c in ".^$*+?()[]{}|":
            # a quantifier makes the previous character optional or repeated: end the run before it
            if c in "*?{" and cur:
                cur.pop()
            runs.append("".join(cur))
            cur = []
            if c == "[":
                depth_class = True
            i += 1
            continue
        cur.append(c)
        i += 1
    runs.append("".join(cur))
    return [r.lower() for r in runs if r]


# ---------------------------------------------------------------------------------------------- upstream readers
# Each yields (project, relative file, pattern). They read the upstream formats generically; they were written
# without looking at upstream data (CLEAN-ROOM.md), so they are best-effort and report what they could not parse.

def webappanalyzer(root):
    for f in sorted(glob.glob(os.path.join(root, "src", "technologies", "*.json"))):
        rel = os.path.relpath(f, root)
        try:
            data = json.load(open(f, encoding="utf-8"))
        except ValueError:
            yield ("webappanalyzer", rel, None)
            continue
        for tech in data.values():
            if not isinstance(tech, dict):
                continue
            for key, val in tech.items():
                for pat in _strings(val):
                    yield ("webappanalyzer", rel, pat.split("\\;")[0])


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)
    elif isinstance(v, dict):
        for x in v.values():
            yield from _strings(x)


def recog(root):
    for f in sorted(glob.glob(os.path.join(root, "xml", "*.xml"))):
        rel = os.path.relpath(f, root)
        text = open(f, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r'<fingerprint\b[^>]*\bpattern="([^"]*)"', text):
            yield ("recog", rel, _unxml(m.group(1)))


def _unxml(s):
    return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")


def go_source(root):
    name = os.path.basename(os.path.abspath(root))
    for f in sorted(glob.glob(os.path.join(root, "**", "*.go"), recursive=True)):
        if f.endswith("_test.go"):
            continue
        rel = os.path.relpath(f, root)
        text = open(f, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r'regexp\.(?:MustCompile|Compile)\(\s*(?:`([^`]*)`|"((?:[^"\\]|\\.)*)")', text):
            yield (name, rel, m.group(1) if m.group(1) is not None else bytes(m.group(2), "utf-8").decode("unicode_escape"))


def nuclei(root):
    for f in sorted(glob.glob(os.path.join(root, "**", "*.yaml"), recursive=True)):
        rel = os.path.relpath(f, root)
        lines = open(f, encoding="utf-8", errors="replace").read().splitlines()
        mode = None
        for line in lines:
            s = line.strip()
            if re.match(r"^(regex|words):\s*$", s):
                mode = s.split(":")[0]
                continue
            if mode and s.startswith("- "):
                v = s[2:].strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                    v = v[1:-1]
                yield ("nuclei-templates", rel, v if mode == "regex" else re.escape(v))
                continue
            if s and not s.startswith("#"):
                mode = None


def whatweb(root):
    for f in sorted(glob.glob(os.path.join(root, "plugins", "*.rb"))):
        rel = os.path.relpath(f, root)
        text = open(f, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r":regexp\s*=>\s*/((?:[^/\\\n]|\\.)*)/", text):
            yield ("whatweb", rel, m.group(1))
        for m in re.finditer(r":text\s*=>\s*(['\"])((?:(?!\1)[^\\]|\\.)*)\1", text):
            yield ("whatweb", rel, re.escape(m.group(2)))


# ---------------------------------------------------------------------------------------------- the check

def tephra_patterns(library):
    lib = json.load(open(library, encoding="utf-8"))
    for p in lib["products"]:
        for r in p["rules"]:
            if r.get("generated"):
                continue
            pats = [r.get("match", "")] + [c.get("match", "") for c in r.get("and", [])]
            for pat in pats:
                if pat:
                    yield r["id"], pat


def run(library, sources, min_literal):
    norm_index = {}
    gram_index = {}
    unparsed = []
    count = 0
    for project, rel, pat in sources:
        if pat is None:
            unparsed.append("%s %s" % (project, rel))
            continue
        count += 1
        norm_index.setdefault(normalise(pat), (project, rel))
        for run_ in literal_runs(pat):
            for i in range(0, len(run_) - min_literal + 1):
                gram_index.setdefault(run_[i:i + min_literal], (project, rel))
    findings = []
    for rid, pat in tephra_patterns(library):
        n = normalise(pat)
        if n in norm_index:
            findings.append({"rule": rid, "kind": "identical", "upstream": "%s %s" % norm_index[n]})
            continue
        hit = None
        for run_ in literal_runs(pat):
            for i in range(0, len(run_) - min_literal + 1):
                if run_[i:i + min_literal] in gram_index:
                    hit = gram_index[run_[i:i + min_literal]]
                    break
            if hit:
                break
        if hit:
            findings.append({"rule": rid, "kind": "shared-literal", "upstream": "%s %s" % hit})
    return findings, count, unparsed


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--library", default="dist/tephra.json")
    ap.add_argument("--webappanalyzer", action="append", default=[])
    ap.add_argument("--recog", action="append", default=[])
    ap.add_argument("--go-source", action="append", default=[], help="a Go project whose regexps are its fingerprints (fingerprintx, Nerva)")
    ap.add_argument("--nuclei", action="append", default=[])
    ap.add_argument("--whatweb", action="append", default=[])
    ap.add_argument("--min-literal", type=int, default=24)
    ap.add_argument("--allow", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "allow.json"))
    ap.add_argument("--strict", action="store_true", help="fail on shared-literal findings too")
    ap.add_argument("--json", help="write the findings to this file")
    a = ap.parse_args(argv)

    def sources():
        for r in a.webappanalyzer:
            yield from webappanalyzer(r)
        for r in a.recog:
            yield from recog(r)
        for r in a.go_source:
            yield from go_source(r)
        for r in a.nuclei:
            yield from nuclei(r)
        for r in a.whatweb:
            yield from whatweb(r)

    findings, count, unparsed = run(a.library, sources(), a.min_literal)
    allow = json.load(open(a.allow, encoding="utf-8")).get("rules", {}) if os.path.exists(a.allow) else {}
    failing = 0
    for f in findings:
        allowed = f["rule"] in allow
        bad = not allowed and (f["kind"] == "identical" or a.strict)
        failing += bad
        print("%s %-14s %-40s %s%s" % ("FAIL" if bad else "note", f["kind"], f["rule"], f["upstream"], " (allowed)" if allowed else ""))
    for u in unparsed:
        print("could not parse %s" % u)
    if a.json:
        json.dump({"findings": findings, "upstream_patterns": count, "unparsed": unparsed}, open(a.json, "w"), indent=1)
    print("overlap check: %d upstream patterns, %d finding(s), %d failing" % (count, len(findings), failing))
    if count == 0:
        print("overlap check: no upstream patterns were read; check the paths", file=sys.stderr)
        return 2
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
