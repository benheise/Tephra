import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blind  # noqa: E402


class Blind(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "data", "products"))
        with open(os.path.join(self.d, "data", "products", "x.json"), "w") as f:
            json.dump({"id": "x", "rules": [
                {"id": "x:1", "field": "header:server", "match": "SECRETPATTERN", "basis": "unrecorded", "evidence": "old"},
                {"id": "x:2", "field": "title", "match": "q", "basis": "lab", "evidence": "e"}]}, f)
        with open(os.path.join(self.d, "data", "retired.json"), "w") as f:
            json.dump({"_note": "n", "products": {}, "rules": {"x:3": "gone"}}, f)
        self.old, blind.ROOT = blind.ROOT, self.d

    def tearDown(self):
        blind.ROOT = self.old
        shutil.rmtree(self.d)

    def test_ids_show_no_pattern_or_field(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            print("\n".join(blind.ids("x")))
        self.assertEqual(buf.getvalue().strip(), "x:1")

    def test_add_numbers_past_retired_ids_and_refuses_unrecorded_or_unevidenced(self):
        self.assertEqual(blind.add("x", {"field": "title", "match": "new", "basis": "lab", "evidence": "profile p"}), "x:4")
        for bad in ({"field": "title", "match": "n", "basis": "unrecorded", "evidence": "e"},
                    {"field": "title", "match": "n", "basis": "lab", "evidence": " "},
                    {"id": "x:9", "field": "title", "match": "n", "basis": "lab", "evidence": "e"}):
            with self.assertRaises(SystemExit):
                blind.add("x", bad)

    def test_retire_needs_a_recorded_replacement_and_keeps_no_pattern(self):
        with self.assertRaises(SystemExit):
            blind.retire("x", "x:1", ["x:9"], "2026-12-17")
        with self.assertRaises(SystemExit):
            blind.retire("x", "x:2", ["x:2"], "2026-12-17")
        new = blind.add("x", {"field": "header:server", "match": "n", "basis": "lab", "evidence": "profile p"})
        blind.retire("x", "x:1", [new], "2026-12-17")
        d = json.load(open(os.path.join(self.d, "data", "products", "x.json")))
        self.assertEqual([r["id"] for r in d["rules"]], ["x:2", new])
        r = json.load(open(os.path.join(self.d, "data", "retired.json")))
        self.assertIn(new, r["rules"]["x:1"])
        self.assertNotIn("SECRETPATTERN", json.dumps(r))
        with self.assertRaises(SystemExit):
            blind.retire("x", "x:2", [new], "17/12/2026")


if __name__ == "__main__":
    unittest.main()
