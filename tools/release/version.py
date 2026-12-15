#!/usr/bin/env python3
"""Version check: a library that differs from the last release carries a different VERSION.

Consumers store the library `version` with every detection (docs/SPEC.md), so two different builds must never share
one. This check finds the newest `tephra-v*` tag that HEAD descends from and compares the built library with the
one that tag released: if dist/tephra.json differs, VERSION must differ from the tag's VERSION as well. Bump VERSION
in the first pull request that changes the library after a release.

It also prints the tag and its VERSION side by side: the tag's name is Ben's choice and need not equal VERSION, but
a reader should be able to see which is which.

usage: python3 tools/release/version.py [--require-tag]
       --require-tag  fail when no release tag can be seen (CI, which fetches tags); otherwise that is only a note,
                      since a shallow or tagless checkout has nothing to compare with
"""
import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def git(*args):
    return subprocess.run(("git", "-C", ROOT) + args, capture_output=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--require-tag", action="store_true")
    a = ap.parse_args()
    version = open(os.path.join(ROOT, "VERSION"), encoding="utf-8").read().strip()
    d = git("describe", "--tags", "--match", "tephra-v*", "--abbrev=0", "HEAD")
    if d.returncode != 0:
        print("version check: no tephra-v* tag is reachable from HEAD (a shallow checkout, or no release yet)")
        return 1 if a.require_tag else 0
    tag = d.stdout.decode().strip()
    then_version = git("show", "%s:VERSION" % tag)
    then_dist = git("show", "%s:dist/tephra.json" % tag)
    if then_version.returncode != 0 or then_dist.returncode != 0:
        print("version check: %s has no VERSION or dist/tephra.json" % tag)
        return 1
    released = then_version.stdout.decode().strip()
    now = open(os.path.join(ROOT, "dist", "tephra.json"), "rb").read()
    same = hashlib.sha256(now).digest() == hashlib.sha256(then_dist.stdout).digest()
    print("version check: last release %s (VERSION %s); this tree is VERSION %s and its library is %s"
          % (tag, released, version, "the released one" if same else "a different build"))
    if not same and version == released:
        print("version check: FAIL: dist/tephra.json differs from %s but VERSION is still %s. Bump VERSION, run "
              "`go run ./cmd/tephra build`, and commit both." % (tag, version))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
