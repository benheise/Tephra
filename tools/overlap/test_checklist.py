"""Tests for checklist.py on synthetic upstream-shaped fixtures (written here, not taken from any upstream set)."""
import json
import os
import tempfile
import unittest

import checklist

SECRET = "ZZPATTERNZZ"  # stands in for every pattern, description and example: it must never reach the output


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class Checklist(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        # library and data
        write(os.path.join(t, "lib.json"), json.dumps({"format": "tephra/1", "version": "x", "products": [
            {"id": "acme-web", "name": "Acme Web Server", "kind": "app", "category": "Web server", "rules": []},
            {"id": "wp-foo-forms", "name": "Foo Forms", "kind": "app", "category": "CMS", "rules": []}]}))
        write(os.path.join(t, "data", "acme-web.json"), json.dumps({"id": "acme-web", "name": "Acme Web Server",
            "aliases": ["AcmeHTTPd"], "cpe": ["cpe:2.3:a:acme:httpd"], "rules": []}))
        write(os.path.join(t, "data", "wp-foo-forms.json"), json.dumps({"id": "wp-foo-forms", "name": "Foo Forms", "rules": []}))
        # webappanalyzer
        write(os.path.join(t, "wa", "src", "categories.json"), json.dumps({"22": {"name": "Web servers"}, "87": {"name": "WordPress plugins"}}))
        write(os.path.join(t, "wa", "src", "technologies", "a.json"), json.dumps({
            "AcmeHTTPd": {"cats": [22], "headers": {"Server": SECRET}, "description": SECRET},
            "Foo Forms": {"cats": [87], "html": SECRET}, "Unknown Thing": {"cats": [22], "js": {SECRET: ""}}}))
        # recog
        write(os.path.join(t, "rg", "xml", "http_servers.xml"),
              '<fingerprints><fingerprint pattern="%s"><description>%s</description><example>%s</example>'
              '<param pos="0" name="service.vendor" value="Acme"/><param pos="0" name="service.product" value="httpd"/>'
              '<param pos="1" name="service.version"/></fingerprint>'
              '<fingerprint pattern="%s"><param pos="0" name="os.vendor" value="Zeta"/><param pos="0" name="os.product" value="ZetaOS"/></fingerprint>'
              '</fingerprints>' % (SECRET, SECRET, SECRET, SECRET))
        # fingerprintx
        os.makedirs(os.path.join(t, "fx", "pkg", "plugins", "services", "redis"))
        write(os.path.join(t, "fx", "pkg", "plugins", "services", "redis", "redis.go"), "// " + SECRET)
        # nuclei
        write(os.path.join(t, "nu", "http", "technologies", "acme-detect.yaml"),
              "id: acme-detect\n\ninfo:\n  name: Acme Web Server - Detect\n  author: x\n  description: %s\n  metadata:\n"
              "    vendor: acme\n    product: httpd\n\nhttp:\n  - method: GET\n    matchers:\n      - type: word\n        words:\n          - \"%s\"\n" % (SECRET, SECRET))
        # whatweb
        write(os.path.join(t, "ww", "plugins", "foo.rb"), 'Plugin.define do\nname "Foo Forms"\nmatches [ {:regexp=>/%s/} ]\nend\n' % SECRET)
        self.args = ["--library", os.path.join(t, "lib.json"), "--data", os.path.join(t, "data"),
                     "--webappanalyzer", os.path.join(t, "wa"), "--recog", os.path.join(t, "rg"), "--fingerprintx", os.path.join(t, "fx"),
                     "--nuclei", os.path.join(t, "nu"), "--whatweb", os.path.join(t, "ww"),
                     "--json", os.path.join(t, "out.json"), "--md", os.path.join(t, "out.md")]

    def tearDown(self):
        self.tmp.cleanup()

    def test_names_and_coverage(self):
        checklist.main(self.args)
        r = json.load(open(os.path.join(self.tmp.name, "out.json")))["sets"]
        wa = {x["name"]: x for x in r["webappanalyzer"]}
        self.assertEqual(wa["AcmeHTTPd"]["tephra"], "acme-web")           # alias
        self.assertEqual(wa["AcmeHTTPd"]["category"], "Web servers")
        self.assertEqual(wa["Foo Forms"]["tephra"], "wp-foo-forms")       # name
        self.assertIsNone(wa["Unknown Thing"]["tephra"])
        rg = {x["name"]: x for x in r["recog"]}
        self.assertEqual(rg["httpd"]["tephra"], "acme-web")               # CPE vendor + product
        self.assertIsNone(rg["ZetaOS"]["tephra"])
        self.assertEqual([x["name"] for x in r["fingerprintx"]], ["redis"])
        self.assertEqual(r["nuclei"][0]["tephra"], "acme-web")            # "- Detect" dropped
        self.assertEqual(r["whatweb"][0]["name"], "Foo Forms")

    def test_no_upstream_content_leaves(self):
        checklist.main(self.args)
        for f in ("out.json", "out.md"):
            self.assertNotIn(SECRET, open(os.path.join(self.tmp.name, f)).read(), f)
        for rows in json.load(open(os.path.join(self.tmp.name, "out.json")))["sets"].values():
            for row in rows:
                self.assertLessEqual(set(row), {"name", "vendor", "product", "category", "tephra"})


if __name__ == "__main__":
    unittest.main()
