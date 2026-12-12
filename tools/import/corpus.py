#!/usr/bin/env python3
"""Imports Geophone's fingerprint corpus as Tephra conformance cases (handoff brief, P0 "Conformance corpus").

  python3 tools/import/corpus.py --geophone ../Geophone [--npm-licences]

Each capture in sidecar/fingerprints/corpus/{lab,npm}/ becomes conformance/cases/geophone-<dir>-<name>.json: the
HTTP response as captured, and the capture's expectations as "require", with Geophone technology IDs mapped to
Tephra product IDs through each product's legacy.geophone. "expect" and "extracted" are then filled by
`tephra conformance -update`.

Lab captures are pages served by products run in our lab (Geophone scripts/fingerprint-lab.sh). npm captures are
excerpts of files published on npm; Geophone stored them only for permissively licensed packages, and
--npm-licences records each package's licence from the npm registry in the case's notes. The cases are test data:
.gitattributes keeps conformance/ out of release archives.
"""
import argparse
import json
import pathlib
import sys
import urllib.request


def legacy_map(products_dir):
    out = {}
    for f in sorted(products_dir.glob("*.json")):
        p = json.loads(f.read_text(encoding="utf-8"))
        g = (p.get("legacy") or {}).get("geophone")
        for gid in ([g] if isinstance(g, str) else (g or [])):
            out[gid] = p["id"]
    return out


def npm_licence(spec, cache):
    """'npm:pkg@ver path' -> licence string from the registry."""
    pkgver = spec.split()[0][len("npm:"):]
    name, _, ver = pkgver.rpartition("@")
    if pkgver in cache:
        return cache[pkgver]
    url = "https://registry.npmjs.org/%s/%s" % (name.replace("/", "%2F"), ver)
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            meta = json.load(r)
        lic = meta.get("license")
        if isinstance(lic, dict):
            lic = lic.get("type")
        cache[pkgver] = str(lic or "unknown")
    except Exception as e:  # noqa: BLE001 - recorded as unknown, the case still runs
        cache[pkgver] = "unknown (%s)" % type(e).__name__
    return cache[pkgver]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--geophone", required=True, type=pathlib.Path)
    ap.add_argument("--products", default="data/products", type=pathlib.Path)
    ap.add_argument("--out", default="conformance/cases", type=pathlib.Path)
    ap.add_argument("--npm-licences", action="store_true", help="look up each npm package's licence")
    a = ap.parse_args()
    ids = legacy_map(a.products)
    a.out.mkdir(parents=True, exist_ok=True)
    cache = {}
    n = 0
    unmapped = []
    for sub in ("lab", "npm"):
        for f in sorted((a.geophone / "sidecar/fingerprints/corpus" / sub).glob("*.json")):
            c = json.loads(f.read_text(encoding="utf-8"))
            req = {}
            for gid, ver in sorted(c["expect"].items()):
                if gid not in ids:
                    unmapped.append("%s: %s" % (f.name, gid))
                    continue
                req[ids[gid]] = ver
            headers = []
            for k in sorted(c["headers"]):
                for v in c["headers"][k]:
                    headers.append([k, v])
            case = {
                "name": "geophone-%s-%s" % (sub, f.stem),
                "source": "Geophone sidecar/fingerprints/corpus/%s/%s: %s, captured %s" % (sub, f.name, c["source"], c["captured"]),
            }
            if sub == "npm" and a.npm_licences:
                case["notes"] = "Excerpt of a file published on npm; package licence: %s." % npm_licence(c["source"], cache)
            case["http"] = {"url": c["url"], "status": c["status"], "headers": headers, "body": c["body"]}
            case["require"] = req
            case["expect"] = []
            (a.out / (case["name"] + ".json")).write_text(json.dumps(case, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            n += 1
    print("%d cases written" % n)
    for u in unmapped:
        print("unmapped expectation:", u)
    return 1 if unmapped else 0


if __name__ == "__main__":
    sys.exit(main())
