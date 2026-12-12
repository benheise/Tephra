#!/usr/bin/env python3
"""Release check: what a tagged release ships holds no Claude or development files, and nothing it needs is missing.

GitHub builds a release's source archives with `git archive`, which leaves out every path .gitattributes marks
`export-ignore`. Claude files (CLAUDE.md and the shared .claude/ settings) are kept in the repository for working
sessions. They, and the development files (CI, test suites, labs, maintainer-only tools and plans), are marked
export-ignore, so a release ships the tool and its documentation only.

This check builds the archive of REF exactly as GitHub would and fails when:
  - a Claude or AI-assistant file would ship (a fixed list: no configuration can allow one);
  - a path tools/release/release.json lists under "excluded" would ship;
  - a path it lists under "required" would not (what the tool needs to install, run, self-test and be assessed);
  - a Docker build context it lists under "dockerignore" would send Claude files to an image build.

The same file is used in Outcrop, Hinterland, Tideline, browser-beacon, Craton and Tephra; only release.json differs.

usage: python3 tools/release/check.py [--list] [REF]     REF defaults to HEAD (commit first: the check reads REF)
"""
import argparse
import fnmatch
import io
import json
import os
import subprocess
import sys
import tarfile

AI_FILES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"}  # by file name, at any depth
AI_DIRS = {".claude"}                                      # by directory name, at any depth


def shipped(ref):
    """The files `git archive REF` would put in the release archive."""
    tar = subprocess.run(["git", "archive", "--format=tar", ref], check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        return sorted(m.name for m in t.getmembers() if not m.isdir())


def matches(path, entry):
    """A release.json entry: "dir/" covers everything under it; otherwise an exact path or a glob."""
    if entry.endswith("/"):
        return path.startswith(entry)
    return path == entry or fnmatch.fnmatchcase(path, entry)


def ai_file(path):
    parts = path.split("/")
    return parts[-1] in AI_FILES or any(p in AI_DIRS for p in parts[:-1])


def dockerignore_ok(path):
    """A build context keeps Claude files out: it lists them, or it allows nothing by default ("*" first)."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    except OSError:
        return False
    if lines and lines[0] == "*":
        return True
    names = {l.rstrip("/").lstrip("/").removeprefix("**/") for l in lines}
    return "CLAUDE.md" in names and ".claude" in names


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("ref", nargs="?", default="HEAD")
    ap.add_argument("--list", action="store_true", help="print the files the release would ship")
    a = ap.parse_args(argv)
    root = subprocess.run(["git", "rev-parse", "--show-toplevel"], check=True, capture_output=True, text=True).stdout.strip()
    os.chdir(root)
    with open("tools/release/release.json", encoding="utf-8") as f:
        cfg = json.load(f)
    try:
        files = shipped(a.ref)
    except subprocess.CalledProcessError as e:
        print("release check: git archive %s failed: %s" % (a.ref, e.stderr.decode(errors="replace").strip()), file=sys.stderr)
        return 1
    if a.list:
        print("\n".join(files))
    problems = []
    for p in files:
        if ai_file(p):
            problems.append("%s would ship: Claude and AI-assistant files never go in a release (mark it export-ignore in .gitattributes)" % p)
        for e in cfg.get("excluded", []):
            if matches(p, e):
                problems.append("%s would ship but release.json excludes %s (add an export-ignore line to .gitattributes)" % (p, e))
                break
    for e in cfg.get("required", []):
        if not any(matches(p, e) for p in files):
            problems.append("%s is required in the release but would not ship (an export-ignore line too broad, or the file is gone)" % e)
    for d in cfg.get("dockerignore", []):
        if not dockerignore_ok(d):
            problems.append("%s does not keep CLAUDE.md and .claude/ out of the image build context" % d)
    for msg in problems:
        print("release check: " + msg, file=sys.stderr)
    print("release check (%s): %d files would ship, %d required paths, %d excluded paths; %s" % (
        a.ref, len(files), len(cfg.get("required", [])), len(cfg.get("excluded", [])),
        "%d problem(s)" % len(problems) if problems else "no Claude or development files, nothing missing"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
