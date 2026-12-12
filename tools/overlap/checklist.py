#!/usr/bin/env python3
"""Coverage checklist (CLEAN-ROOM.md, section 1): the product names and categories of the upstream fingerprint sets,
each marked with the Tephra product that covers it, if any. Like check.py it runs in CI only, against the checkouts
overlap.yml fetches; nobody writing rules runs it on real upstream data or reads that data.

It reads names and categories only and writes nothing else: no pattern, regex, version template, description or
example leaves this script, in the report or the log.

  python3 tools/overlap/checklist.py --library dist/tephra.json --data data/products \\
      --webappanalyzer <checkout> --recog <checkout> --fingerprintx <checkout> --nuclei <checkout> --whatweb <checkout> \\
      --json checklist.json --md checklist.md

What each set contributes:
  webappanalyzer  technology names (the keys of src/technologies/*.json) and their category names (src/categories.json)
  recog           fixed product names in fingerprints (param pos="0" service/os/hw .product, with .vendor), by file
  fingerprintx    service plugin names (the directories under pkg/plugins/services)
  nuclei          technology template names (info.name, or metadata vendor/product) under http/technologies and
                  network/detection, by directory
  whatweb         plugin names (Plugin.define)
Standard library only.
"""
import argparse
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

STOP = {"detect", "detection", "detected", "detector", "version", "panel", "login", "page", "fingerprint", "installed",
        "exposed", "exposure", "service", "plugin", "theme", "for", "the", "web", "interface", "console", "admin", "ui"}


def key(name):
    """A loose comparison key: lower case, letters and digits only, words that only say 'detected' dropped."""
    s = name.lower().replace("&", " and ").replace("+", "plus")
    words = [w for w in re.split(r"[^a-z0-9]+", s) if w and w not in STOP]
    return "".join(words)


# --- Tephra --------------------------------------------------------------------------------------------------------

def tephra_index(library, data_dir):
    """key -> product id, from names, aliases, legacy names, IDs and CPE product parts."""
    idx = {}

    def put(k, pid):
        if k and k not in idx:
            idx[k] = pid

    lib = json.load(open(library, encoding="utf-8"))
    for p in lib["products"]:
        put(key(p["name"]), p["id"])
        put(key(p["id"].replace("-", " ")), p["id"])
        if p["id"].startswith("wp-"):
            put(key(p["id"][3:].replace("-", " ").replace(" theme", "")), p["id"])
    for f in sorted(glob.glob(os.path.join(data_dir, "*.json"))):
        p = json.load(open(f, encoding="utf-8"))
        names = list(p.get("aliases", [])) + list(p.get("legacy", {}).get("hinterland", []))
        g = p.get("legacy", {}).get("geophone") or []
        for x in ([g] if isinstance(g, str) else g):
            names.append(x.replace("-", " "))
        for x in p.get("legacy", {}).get("identify_paths", []) or []:
            names.append(x.replace("-", " "))
        for c in p.get("cpe", []):
            parts = c.split(":")
            names.append(parts[4].replace("_", " "))
            names.append(parts[3].replace("_", " ") + " " + parts[4].replace("_", " "))
        for n in names:
            put(key(n), p["id"])
    return idx


def covered(idx, *names):
    for n in names:
        k = key(n)
        if k in idx:
            return idx[k]
    return None


# --- upstream sets: names and categories only --------------------------------------------------------------------

def webappanalyzer(root):
    cats = {}
    cf = os.path.join(root, "src", "categories.json")
    if os.path.exists(cf):
        for cid, c in json.load(open(cf, encoding="utf-8")).items():
            cats[str(cid)] = c.get("name", str(cid))
    out = []
    for f in sorted(glob.glob(os.path.join(root, "src", "technologies", "*.json"))):
        for name, tech in json.load(open(f, encoding="utf-8")).items():
            ids = tech.get("cats", []) if isinstance(tech, dict) else []
            out.append({"name": name, "category": ", ".join(cats.get(str(i), str(i)) for i in ids)})
    return out


def recog(root):
    seen, out = set(), []
    for f in sorted(glob.glob(os.path.join(root, "xml", "*.xml"))):
        cat = os.path.splitext(os.path.basename(f))[0]
        try:
            tree = ET.parse(f)
        except ET.ParseError:
            continue
        for fp in tree.getroot().iter("fingerprint"):
            fixed = {}
            for prm in fp.iter("param"):
                if prm.get("pos") == "0" and prm.get("value"):
                    fixed[prm.get("name")] = prm.get("value")
            for kind in ("service", "os", "hw"):
                prod = fixed.get(kind + ".product")
                if not prod or "{" in prod:
                    continue
                vendor = fixed.get(kind + ".vendor", "")
                vendor = "" if "{" in vendor else vendor
                k = (vendor, prod, cat)
                if k not in seen:
                    seen.add(k)
                    out.append({"name": prod, "vendor": vendor, "category": cat})
    return out


def fingerprintx(root):
    base = os.path.join(root, "pkg", "plugins", "services")
    if not os.path.isdir(base):
        return []
    return [{"name": d, "category": "service plugin"} for d in sorted(os.listdir(base)) if os.path.isdir(os.path.join(base, d))]


NUC_NAME = re.compile(r"^  name:[ \t]*['\"]?(.*?)['\"]?[ \t]*$")
NUC_META = re.compile(r"^    (vendor|product):[ \t]*['\"]?(.*?)['\"]?[ \t]*$")


def nuclei(root):
    out = []
    for sub in ("http/technologies", "network/detection"):
        for f in sorted(glob.glob(os.path.join(root, sub, "**", "*.yaml"), recursive=True)):
            name, meta, in_info = None, {}, False
            with open(f, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("info:"):
                        in_info = True
                        continue
                    if in_info and line[:1] not in (" ", "\t", "\n", "#", ""):
                        break
                    if in_info:
                        m = NUC_NAME.match(line)
                        if m and name is None:
                            name = m.group(1)
                        m = NUC_META.match(line)
                        if m:
                            meta[m.group(1)] = m.group(2)
            if name or meta.get("product"):
                rel = os.path.relpath(os.path.dirname(f), root)
                out.append({"name": name or meta["product"], "vendor": meta.get("vendor", ""), "product": meta.get("product", ""),
                            "category": rel})
    return out


WW_DEFINE = re.compile(r"Plugin\.define[ \t]*(?:\(|[ \t])[ \t]*['\"]([^'\"]+)['\"]")
WW_NAME = re.compile(r"^[ \t]*name[ \t]+['\"]([^'\"]+)['\"]")


def whatweb(root):
    out = []
    for f in sorted(glob.glob(os.path.join(root, "plugins", "*.rb"))):
        name = None
        with open(f, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = WW_DEFINE.search(line) or WW_NAME.match(line)
                if m:
                    name = m.group(1)
                    break
        if name:
            out.append({"name": name, "category": "plugin"})
    return out


READERS = {"webappanalyzer": webappanalyzer, "recog": recog, "fingerprintx": fingerprintx, "nuclei": nuclei, "whatweb": whatweb}
ALLOWED = {"name", "vendor", "product", "category"}


def build(args):
    idx = tephra_index(args.library, args.data)
    report = {"_note": "Upstream product names and categories only (CLEAN-ROOM.md, section 1), each with the Tephra "
                       "product that covers it (by name, alias, legacy name, ID or CPE product), or null.", "sets": {}}
    for setname, reader in READERS.items():
        root = getattr(args, setname)
        if not root:
            continue
        rows = []
        for r in reader(root):
            r = {k: v for k, v in r.items() if k in ALLOWED and v}
            names = [r["name"]]
            if r.get("product"):
                names.append(r["product"])
            if r.get("vendor"):
                names += [r["vendor"] + " " + r["name"]] + ([r["vendor"] + " " + r["product"]] if r.get("product") else [])
            r["tephra"] = covered(idx, *names)
            rows.append(r)
        report["sets"][setname] = rows
    return report


def summary(report):
    lines = ["# Coverage checklist: upstream product names against Tephra", "",
             "Names and categories only (CLEAN-ROOM.md, section 1). A name counts as covered when it matches a Tephra "
             "product's name, alias, legacy name, ID or CPE product after loose normalisation, so a few misses are "
             "naming differences. Uncovered names are the to-do list; each still needs primary evidence.", "",
             "| Set | Names | Covered | Uncovered | Covered % |", "|---|---|---|---|---|"]
    for s, rows in report["sets"].items():
        n = len(rows)
        c = sum(1 for r in rows if r["tephra"])
        lines.append("| %s | %d | %d | %d | %.0f%% |" % (s, n, c, n - c, 100.0 * c / n if n else 0))
    for s, rows in report["sets"].items():
        bycat = {}
        for r in rows:
            for cat in (r.get("category") or "(none)").split(", "):
                t = bycat.setdefault(cat, [0, 0])
                t[0] += 1
                t[1] += 1 if r["tephra"] else 0
        lines += ["", "## %s by category" % s, "", "| Category | Names | Covered |", "|---|---|---|"]
        for cat, (n, c) in sorted(bycat.items(), key=lambda kv: (-kv[1][0], kv[0]))[:60]:
            lines.append("| %s | %d | %d |" % (cat.replace("|", "/"), n, c))
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--library", required=True)
    ap.add_argument("--data", default="data/products")
    for s in READERS:
        ap.add_argument("--" + s)
    ap.add_argument("--json")
    ap.add_argument("--md")
    a = ap.parse_args(argv)
    report = build(a)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(json.dumps(report, indent=1, ensure_ascii=False) + "\n")
    md = summary(report)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(md)
    for s, rows in report["sets"].items():
        c = sum(1 for r in rows if r["tephra"])
        print("checklist %-14s %6d names, %6d covered, %6d uncovered" % (s, len(rows), c, len(rows) - c))
    return 0


if __name__ == "__main__":
    sys.exit(main())
