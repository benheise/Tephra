"""Tests for the overlap check, on synthetic upstream data written for the test (never the real sets).

    python3 -m unittest discover -s tools/overlap -v
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check  # noqa: E402


class Overlap(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        lib = {"format": "tephra/1", "version": "t", "products": [{"id": "a", "name": "A", "kind": "app", "category": "CMS", "rules": [
            {"id": "a:1", "field": "header:server", "match": "^Acme/(?P<v>[0-9.]+)", "basis": "docs", "evidence": "t"},
            {"id": "a:2", "field": "body", "match": "this exact sentence is long enough to share", "basis": "docs", "evidence": "t"},
            {"id": "a:3", "field": "title", "match": "^Original Title$", "basis": "docs", "evidence": "t"}]}]}
        self.lib = os.path.join(self.d, "lib.json")
        json.dump(lib, open(self.lib, "w"))
        wa = os.path.join(self.d, "wa", "src", "technologies")
        os.makedirs(wa)
        json.dump({"Acme": {"headers": {"Server": "Acme/([\\d.]+)\;version:\\1"},
                            "html": ["prefix: this exact sentence is long enough to share, and more"]}},
                  open(os.path.join(wa, "a.json"), "w"))
        rg = os.path.join(self.d, "recog", "xml")
        os.makedirs(rg)
        open(os.path.join(rg, "x.xml"), "w").write('<fingerprints><fingerprint pattern="^Other &amp; thing$"/></fingerprints>')

    def test_findings(self):
        srcs = list(check.webappanalyzer(os.path.join(self.d, "wa"))) + list(check.recog(os.path.join(self.d, "recog")))
        findings, count, unparsed = check.run(self.lib, srcs, 24)
        kinds = {f["rule"]: f["kind"] for f in findings}
        self.assertEqual(kinds, {"a:1": "identical", "a:2": "shared-literal"})
        self.assertEqual(count, 3)
        self.assertFalse(unparsed)
        for f in findings:
            self.assertNotIn("sentence", f["upstream"])  # the report names files, never content

    def test_main_exit(self):
        rc = check.main(["--library", self.lib, "--webappanalyzer", os.path.join(self.d, "wa"), "--allow", os.path.join(self.d, "none.json")])
        self.assertEqual(rc, 1)  # the identical pattern fails
        allow = os.path.join(self.d, "allow.json")
        json.dump({"rules": {"a:1": "lab capture"}}, open(allow, "w"))
        self.assertEqual(check.main(["--library", self.lib, "--webappanalyzer", os.path.join(self.d, "wa"), "--allow", allow]), 0)
        self.assertEqual(check.main(["--library", self.lib, "--webappanalyzer", os.path.join(self.d, "wa"), "--allow", allow, "--strict"]), 1)

    def test_normalise(self):
        self.assertEqual(check.normalise("(?i)^Foo/(?P<v>\\d+)$"), check.normalise("foo/([0-9]+)"))


if __name__ == "__main__":
    unittest.main()
