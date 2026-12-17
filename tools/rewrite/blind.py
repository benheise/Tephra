#!/usr/bin/env python3
"""Tools for writing a rule again without seeing the old one (CLEAN-ROOM.md, "Leaving `unrecorded`").

An `unrecorded` rule leaves that state only when someone who has not read its pattern writes a new rule from primary
evidence (an App Atlas profile, the product's own source). This tool lets that person work on a product's file without
the old patterns reaching the screen: nothing it prints contains a field, `match`, `pattern`, `version` or `example`
of an existing rule.

  blind.py ids PRODUCT                          the IDs of the product's unrecorded rules, and nothing else about them
  blind.py add PRODUCT RULE.json                add a new rule (from a file you wrote); prints the ID it was given
  blind.py retire PRODUCT OLD --by NEW --date D retire an unrecorded rule, naming the rule(s) that replace it
  blind.py check                                lint and conformance, reduced to exit codes, counts and rule IDs

RULE.json holds one rule as docs/SPEC.md, section 4, defines it, without `id` (the tool numbers it, past every ID in
use or retired). Its `basis` may not be `unrecorded`, and its `evidence` must name the profile or file it came from.

Do not open data/products/PRODUCT.json in an editor or print it: add and retire edit it for you.
"""
import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _product_file(pid):
    f = os.path.join(ROOT, "data", "products", pid + ".json")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", pid) or not os.path.exists(f):
        raise SystemExit("no product %r" % pid)
    return f


def _load(f):
    with open(f, encoding="utf-8") as fh:
        return json.load(fh)


def _save(f, d):
    with open(f, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def ids(pid):
    """Unrecorded rule IDs only: not their fields, patterns or evidence."""
    return [r["id"] for r in _load(_product_file(pid)).get("rules", []) if r.get("basis") == "unrecorded"]


def add(pid, rule):
    if "id" in rule:
        raise SystemExit("leave out id: the tool numbers the rule")
    if rule.get("basis") in (None, "", "unrecorded"):
        raise SystemExit("a rewritten rule needs a basis other than unrecorded")
    if not str(rule.get("evidence", "")).strip():
        raise SystemExit("a rewritten rule needs evidence: the profile or file it came from")
    f = _product_file(pid)
    d = _load(f)
    used = {r["id"] for r in d.get("rules", [])} | set(_load(os.path.join(ROOT, "data", "retired.json")).get("rules", {}))
    n = 1 + max([int(i.split(":")[1]) for i in used if i.startswith(pid + ":") and i.split(":")[1].isdigit()] or [0])
    new = dict({"id": "%s:%d" % (pid, n)}, **rule)
    d.setdefault("rules", []).append(new)
    _save(f, d)
    return new["id"]


def retire(pid, old, by, date):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date):
        raise SystemExit("--date is YYYY-MM-DD")
    f = _product_file(pid)
    d = _load(f)
    rules = d.get("rules", [])
    target = [r for r in rules if r["id"] == old]
    if not target:
        raise SystemExit("%s is not a rule of %s" % (old, pid))
    if target[0].get("basis") != "unrecorded":
        raise SystemExit("%s is not unrecorded: this tool retires only unrecorded rules" % old)
    have = {r["id"]: r for r in rules}
    for b in by:
        if b not in have or have[b].get("basis") == "unrecorded":
            raise SystemExit("%s is not a recorded rule of %s" % (b, pid))
    d["rules"] = [r for r in rules if r["id"] != old]
    _save(f, d)
    rf = os.path.join(ROOT, "data", "retired.json")
    r = _load(rf)
    r["rules"][old] = ("Unrecorded; replaced by a blind rewrite from primary evidence: %s (CLEAN-ROOM.md, Leaving unrecorded) (%s)"
                       % (", ".join(by), date))
    r["rules"] = dict(sorted(r["rules"].items()))
    _save(rf, r)


def check():
    """Lint and the conformance suite, reported as exit codes, their summary counts and the rule IDs they name: their
    messages may quote a pattern, so no message is printed."""
    out = {}
    for name, cmd in (("lint", ["go", "run", "./cmd/tephra", "lint"]), ("conformance", ["go", "run", "./cmd/tephra", "conformance"])):
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        text = p.stdout + p.stderr
        counts = re.findall(r"^\s*([0-9]+ error\(s\), [0-9]+ warning\(s\))", text, re.M) + re.findall(r"([0-9]+ (?:of [0-9]+ )?(?:cases?|failed|passed)\b)", text)
        out[name] = {"exit": p.returncode, "counts": counts[-4:],
                     "rule_ids": sorted(set(re.findall(r"\b[a-z0-9][a-z0-9.-]*:[0-9]+\b", text)))[:200]}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ids").add_argument("product")
    a = sub.add_parser("add")
    a.add_argument("product")
    a.add_argument("rule_file")
    r = sub.add_parser("retire")
    r.add_argument("product")
    r.add_argument("old")
    r.add_argument("--by", required=True, help="the new rule ID(s), comma-separated")
    r.add_argument("--date", required=True)
    sub.add_parser("check")
    x = ap.parse_args()
    if x.cmd == "ids":
        print("\n".join(ids(x.product)))
    elif x.cmd == "add":
        with open(x.rule_file, encoding="utf-8") as fh:
            print(add(x.product, json.load(fh)))
    elif x.cmd == "retire":
        retire(x.product, x.old, [b.strip() for b in x.by.split(",") if b.strip()], x.date)
        print("retired", x.old)
    else:
        print(json.dumps(check(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
