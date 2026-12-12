"""Conformance tests for the Python engine: it must give the reference engine's output for every case.

    python3 -m unittest discover -s python -v        (from the repository root)
"""
import glob
import json
import os
import sys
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


if __name__ == "__main__":
    unittest.main()
