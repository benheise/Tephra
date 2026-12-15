#!/usr/bin/env python3
"""Times every pattern of the built library on input made to make a backtracking engine work hard.

Go runs Tephra's patterns in linear time. Python's `re` and .NET backtrack, and a pattern that looks harmless can
take quadratic time or worse on the right value: `<[a-z]+[^>]+ hx-get="` on a page of `<a<a<a...` tries every `<a`
and reads to the end each time. `tephra lint` rejects nested quantifiers; this check catches what that rule cannot
see, by measuring. The .NET engine stops a match after 200 ms, but Python has no such limit, and a sensor reads
values a hostile host chose (docs/SPEC.md, "Regular expressions").

For each pattern (a rule's match and its conditions) it builds attack values from the pattern itself: a text that
matches the pattern's first items, repeated; that text followed by a long run of what an unbounded repeat accepts;
and a few generic ones. Each is searched at 2, 16 and 64 KiB with the Python engine's own compilation. A pattern
fails when a search takes longer than the limit for its size: linear patterns stay far below it.

  python3 tools/timing/check.py [--library dist/tephra.json] [--rule ID ...] [--verbose]

CI runs it on every pull request (.github/workflows/ci.yml). It reads nothing but the library.
"""
import argparse
import json
import os
import re
import sys
import time

try:
    import re._parser as sre_parse  # Python 3.11+
except ImportError:  # pragma: no cover
    import sre_parse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "python"))
import tephra  # noqa: E402

# seconds allowed for one search of a value of this many characters; a linear pattern needs a few milliseconds
LIMITS = ((2048, 0.05), (16384, 0.15), (65536, 0.5))
PICK = "a0 <>/=\"'-._x:;,(){}[]@#%&+*!?|~^$\\\t\n"
GENERIC = ["a", "0", "1.", "<a", "<a ", " ", "\t", '"', "='", "/a", "a=", "a-", "x/", "a.", "A", "<", ">", "\n", "a\n", "0.0", ". "]


def _in_set(av):
    """A character a class accepts."""
    negate = av and av[0][0] == sre_parse.NEGATE
    members = set()
    for op, v in av:
        if op == sre_parse.LITERAL:
            members.add(chr(v))
        elif op == sre_parse.RANGE:
            members.update(chr(c) for c in range(v[0], min(v[1], v[0] + 300) + 1))
    if not negate:
        for c in PICK:
            if c in members:
                return c
        return next(iter(sorted(members)), "a")
    for c in PICK:
        if c not in members:
            return c
    return "\x01"


def sample(items, short=True):
    """A text the items match, taking each repeat once (or its minimum)."""
    out = []
    for op, av in items:
        if op == sre_parse.LITERAL:
            out.append(chr(av))
        elif op == sre_parse.NOT_LITERAL:
            out.append("b" if av == ord("a") else "a")
        elif op == sre_parse.IN:
            out.append(_in_set(av))
        elif op == sre_parse.ANY:
            out.append("a")
        elif op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT):
            lo, _, sub = av
            out.append(sample(sub) * max(lo, 1 if short else 0))
        elif op == sre_parse.SUBPATTERN:
            out.append(sample(av[3]))
        elif op == sre_parse.BRANCH:
            out.append(sample(av[1][0]))
    return "".join(out)


def flat(items):
    """The items with groups opened up, so a text for the first items runs through a group."""
    out = []
    for op, av in items:
        if op == sre_parse.SUBPATTERN:
            out.extend(flat(av[3]))
        else:
            out.append((op, av))
    return out


def runs(sub):
    """What a repeat accepts, as texts to make a long run of: several characters of a class, since which one two
    neighbouring repeats share decides whether they fight over the run."""
    sub = flat(sub)
    if len(sub) == 1 and sub[0][0] == sre_parse.IN:
        av = sub[0][1]
        negate = av and av[0][0] == sre_parse.NEGATE
        members = set()
        for op, v in av:
            if op == sre_parse.LITERAL:
                members.add(chr(v))
            elif op == sre_parse.RANGE:
                members.update(chr(c) for c in range(v[0], min(v[1], v[0] + 300) + 1))
        return [c for c in PICK if (c in members) != bool(negate)][:6] or [_in_set(av)]
    if len(sub) == 1 and sub[0][0] == sre_parse.ANY:
        return ["a", " ", "0", "<"]
    return [sample(sub)]


def attacks(pattern):
    """(unit, tail): the value is the unit repeated to the size, or the unit once and the tail repeated."""
    out, seen = [], set()

    def add(unit, tail=None):
        if unit and (unit, tail) not in seen and len(unit) <= 300 and len(out) < 120:
            seen.add((unit, tail))
            out.append((unit, tail))

    def walk(prefix, seq, depth):
        for j, (op, av) in enumerate(seq):
            before = prefix + sample(seq[:j])
            if j < 12:
                add(before + sample([seq[j]]))
            if op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT):
                add(before + sample([seq[j]]))               # a text that got as far as this repeat, repeated
                if av[1] == sre_parse.MAXREPEAT:
                    for run in runs(av[2]):
                        add(before + run, run)               # the items before, then a long run of what it accepts
                        add(run)
                if depth < 3:
                    walk(before, flat(av[2]), depth + 1)
            elif op == sre_parse.BRANCH and depth < 3:
                for alt in av[1]:
                    walk(before, flat(alt), depth + 1)
        if seq:
            add(prefix + sample(seq[:-1]))                   # everything but the last item: a near miss, repeated
            add(prefix + sample(seq))
    try:
        parsed = flat(sre_parse.parse(pattern))
    except Exception:  # the engines compile the pattern; here only the attacks get poorer
        parsed = []
    walk("", parsed, 0)
    for u in GENERIC:
        add(u)
    return out


def value(unit, tail, size):
    if tail is None:
        return (unit * (size // len(unit) + 1))[:size]
    return (unit + tail * (size // len(tail) + 1))[:size]


def slowest(pattern, deadline, scale=1.0):
    """(seconds, size, unit, tail) of the first search over its limit, or None."""
    rx = re.compile(tephra._pattern(pattern), re.ASCII)
    for unit, tail in attacks(pattern):
        for size, limit in LIMITS:
            limit *= scale
            v = value(unit, tail, size)
            start = time.perf_counter()
            rx.search(v)
            took = time.perf_counter() - start
            if took > limit:
                return took, size, unit, tail
            if took < limit / 40:  # nowhere near: the larger sizes of a linear search cannot pass the limit
                if size * 32 > LIMITS[-1][0] or took < limit / 400:
                    break
        if time.perf_counter() > deadline:
            break
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--library", default=os.path.join(ROOT, "dist", "tephra.json"))
    ap.add_argument("--rule", action="append", help="check only this rule (repeatable)")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--scale", type=float, default=1.0, help="multiply the limits (0.25 shows what is within a factor of four of failing)")
    a = ap.parse_args(argv)
    with open(a.library, encoding="utf-8") as f:
        lib = json.load(f)
    pats = {}
    for p in lib["products"]:
        for r in p["rules"]:
            if a.rule and r["id"] not in a.rule:
                continue
            for m in [r.get("match", "")] + [c.get("match", "") for c in r.get("and", [])]:
                if m:
                    pats.setdefault(m, []).append(r["id"])
    fails, start = [], time.perf_counter()
    for pattern, ids in pats.items():
        hit = slowest(pattern, time.perf_counter() + 20, a.scale)
        if hit:
            took, size, unit, tail = hit
            what = repr(unit) + " repeated" if tail is None else "%r then %r repeated" % (unit, tail)
            fails.append("%s: %.2f s on %d characters of %s: %s" % (", ".join(sorted(set(ids))), took, size, what, pattern))
        elif a.verbose:
            print("ok   " + ids[0])
    for f in sorted(fails):
        print("SLOW " + f)
    print("timing: %d pattern(s), %d slow, %.0f s" % (len(pats), len(fails), time.perf_counter() - start))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
