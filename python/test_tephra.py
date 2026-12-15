"""Conformance tests for the Python engine: it must give the reference engine's output for every case.

    python3 -m unittest discover -s python -v        (from the repository root)
"""
import glob
import json
import os
import random
import re
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tephra  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BULKY = {"body", "js", "css", "robots"}
SUITES = [("dist/tephra.json", "conformance/cases"), ("conformance/engine/library.json", "conformance/engine/cases")]


def observe(case):
    obs = tephra.Observation(port=case.get("port", 0), fields=case.get("observation") or {})
    if case.get("http"):
        tephra.extract_http(obs, "", case["http"])
    for path in sorted(case.get("probes") or {}):
        tephra.extract_http(obs, "path:%s." % path, case["probes"][path])
    return obs


def extracted(case, obs):
    if not case.get("http") and not case.get("probes"):
        return None
    given = case.get("observation") or {}
    out = {}
    for k, v in obs.fields.items():
        if k in given:
            continue
        base = k.rsplit(".", 1)[1] if k.startswith("path:") and "." in k else k
        if base in BULKY:
            continue
        out[k] = v
    return out


def strip(dets):
    return [{k: v for k, v in d.items() if k != "evidence"} for d in dets]


class Conformance(unittest.TestCase):
    def run_suite(self, lib_path, cases_dir):
        lib = tephra.load(os.path.join(ROOT, lib_path))
        files = sorted(glob.glob(os.path.join(ROOT, cases_dir, "*.json")))
        self.assertTrue(files, "no cases in " + cases_dir)
        for f in files:
            with open(f, encoding="utf-8") as fh:
                case = json.load(fh)
            with self.subTest(case=os.path.basename(f)):
                obs = observe(case)
                opt = case.get("options") or {}
                got = strip(lib.match(obs, include_unverified=bool(opt.get("include_unverified"))))
                tephra.Library.use_prefilter = False
                raw = strip(lib.match(obs, include_unverified=bool(opt.get("include_unverified"))))
                tephra.Library.use_prefilter = True
                self.assertEqual(got, raw, "the prefilter changed the result")
                ext = extracted(case, obs)
                if ext or case.get("extracted"):
                    self.assertEqual(ext, case.get("extracted"), "extracted fields")
                self.assertEqual(got, case["expect"], "detections")
                by = {d["product"]: d["version"] for d in got}
                for pid, want in (case.get("require") or {}).items():
                    self.assertIn(pid, by, "require")
                    if want == "*":
                        self.assertTrue(by[pid], "require: %s has no version" % pid)
                    elif want:
                        self.assertEqual(by[pid], want, "require: version of %s" % pid)
                for pid in case.get("absent") or []:
                    self.assertNotIn(pid, by, "absent")

    def test_library_cases(self):
        self.run_suite(*SUITES[0])

    def test_engine_cases(self):
        self.run_suite(*SUITES[1])

    def test_examples(self):
        for lib_path, _ in SUITES:
            lib = tephra.load(os.path.join(ROOT, lib_path))
            self.assertEqual(lib.test_examples(), [], lib_path)


class Units(unittest.TestCase):
    def test_entities(self):
        self.assertEqual(tephra.decode_entities("a&amp;b&#x41;&#66;&nbsp;&copy;&#0;"), "a&bAB &copy;�")

    def test_base64(self):
        self.assertEqual(tephra.decode_base64("eyJhIjoxfQ"), '{"a":1}')
        self.assertIsNone(tephra.decode_base64("not base64!"))
        self.assertIsNone(tephra.decode_base64("abcde"))

    def test_cpe(self):
        self.assertEqual(tephra.cpe_with_version("cpe:2.3:a:x:y", "1.5.0+"), "cpe:2.3:a:x:y:1.5.0\\+:*:*:*:*:*:*:*")
        self.assertEqual(tephra.cpe_with_version("cpe:2.3:a:x:y", ""), "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*")

    def test_fold(self):
        self.assertEqual(tephra.fold("KELVIN K ſ"), "kelvin k s")


class Scanners(unittest.TestCase):
    """The scanners read what the specification's patterns describe (kept here as the oracle; `re` is quick on
    inputs this small), and take linear time where the patterns took quadratic time."""
    COMMENT = re.compile(r"(?s)<!--.*?-->")
    TITLE = re.compile(r"(?is)<title(?:[\t\n\f\r ][^>]*)?>(.*?)</title", re.ASCII)
    TAG = re.compile(r"""(?i)<(meta|script|link)([\t\n\f\r ](?:[^>"']|"[^"]*"|'[^']*')*)?/?>""", re.ASCII)
    ATOMS = ["<", ">", '"', "'", "/", " ", "\n", "a", "=", "<meta", "<script", "<link", "<title", "</title", "<!--", "-->", "-",
             "x", "\u017f", "\u212a", "\xe9", "\t", "<Meta ", "<LINK\n"]

    def check(self, page):
        self.assertEqual(tephra.strip_comments(page), self.COMMENT.sub("", page), repr(page))
        m = self.TITLE.search(page)
        self.assertEqual(tephra.find_title(page), m.group(1) if m else None, repr(page))
        want = [(m.group(1).lower(), m.group(2) or "") for m in self.TAG.finditer(page)]
        self.assertEqual(list(tephra.scan_tags(page)), want, repr(page))

    def test_matches_the_patterns(self):
        for page in ["", "<", "<meta", "<meta>", "<META/>", "<meta/ x>", '<meta a="x>y" b=\'"\' c>rest', '<meta a="<script src=x>',
                     '<meta "<meta "<meta "', "<meta a<meta a<meta a", "<!---->x<!-- a --> y <!-- unclosed", "<!--><!-->-->",
                     "<title a<title>b</title>", "<title ><title>x</title", "<title>open", "<\u017fcript src=a>",
                     "<lin\u212a rel=stylesheet href=a>"]:
            self.check(page)
        rnd = random.Random(1)
        for _ in range(60000):
            self.check("".join(rnd.choice(self.ATOMS) for _ in range(rnd.randint(1, 15))))
        for _ in range(3000):
            self.check("".join(rnd.choice(self.ATOMS) for _ in range(rnd.randint(40, 120))))

    def test_linear(self):
        for name, unit, tail in [("unclosed comments", "<!--", ""), ("unclosed titles", "<title>", ""), ("unclosed tags", "<meta a", ""),
                                 ("unclosed strings", '<meta "', ""), ("alternating quotes", "<meta '<link \"", ""),
                                 ("tags then a quote", "<script x", '"')]:
            page = unit * ((1 << 20) // len(unit)) + tail
            start = time.time()
            tephra.html_fields(tephra.Observation(), page)
            self.assertLess(time.time() - start, 20, "%s: 1 MiB" % name)


class Dialect(unittest.TestCase):
    def test_dollar_is_the_very_end(self):
        self.assertEqual(tephra._pattern("^a$"), "^a\\Z")
        self.assertEqual(tephra._pattern("(?i)^a[$]\\$b$|c$"), "(?i)^a[$]\\$b\\Z|c\\Z")
        self.assertEqual(tephra._pattern("(?m)^a$"), "(?m)^a$")
        self.assertEqual(tephra._pattern("(?im)^a$"), "(?im)^a$")
        self.assertEqual(tephra._pattern("[]$]$"), "[]$]\\Z")
        self.assertEqual(tephra._pattern("[^]$]$"), "[^]$]\\Z")

    def test_loader_rejects(self):
        ok = {"id": "a", "name": "A", "kind": "app", "category": "CMS", "rules": [{"id": "a:1", "field": "title", "match": "x", "basis": "docs"}]}
        tephra.loads(json.dumps({"format": "tephra/1", "version": "t", "products": [ok]}))
        rule = ok["rules"][0]
        for name, products in [
            ("no products", []), ("null product", [None]), ("null rule", [dict(ok, rules=[None])]),
            ("duplicate rule", [dict(ok, rules=[rule, rule])]), ("match is a number", [dict(ok, rules=[dict(rule, match=123)])]),
            ("ports is a string", [dict(ok, rules=[dict(rule, ports="80")])]), ("unverified is a number", [dict(ok, rules=[dict(rule, unverified=1)])]),
            ("no field", [dict(ok, rules=[{"id": "a:1", "basis": "docs"}])]), ("null condition", [dict(ok, rules=[dict(rule, **{"and": [None]})])]),
        ]:
            with self.assertRaises(ValueError, msg=name):
                tephra.loads(json.dumps({"format": "tephra/1", "version": "t", "products": products}))
        with self.assertRaises(ValueError):
            tephra.loads(json.dumps({"format": "tephra/1", "version": "t"}))


if __name__ == "__main__":
    unittest.main()
