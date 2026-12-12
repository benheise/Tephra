#!/usr/bin/env python3
"""P2 target list (handoff brief, P2): the products CISA KEV says get exploited, by NVD CPE product, and what
Tephra covers of them. Product names only: the inputs are US government data (KEV, NVD), usable as is.

  python3 tools/targets/kev_targets.py --kev known_exploited_vulnerabilities.json \\
      --cve-feeds <dir of nvdcve-2.0-<year>.json.gz> --cpe-dict <nvdcpe-2.0-chunks> \\
      --out docs/reports/p2-kev-targets.md [--json docs/reports/p2-kev-targets.json]

Each KEV CVE is mapped to the vendor:product of the vulnerable CPEs in its NVD configurations whose vendor is the
one KEV names (vendorProject); NVD also lists distributions and appliances that ship the affected component, and
those count only as "also listed". When no CPE matches KEV's vendor, all of them count. Hardware CPEs are folded into
the products they ship with when the same CVE names firmware or software too. Products that are not reached over
the network as a service (kernels, browsers, desktop and mobile software) and host operating systems are listed
apart.

Ordering: with --xenolith (Xenolith's published cves.json, benheise/Xenolith docs/data), by the highest Xenolith
threat score among the product's KEV CVEs that are on Xenolith's watchlist, then the number of KEV CVEs, then the
newest KEV date; products with no watchlist CVE follow, in the same KEV order. Without --xenolith, KEV order only.
"""
import argparse
import collections
import glob
import gzip
import json
import os
import re
import sys

# Not reached over the network as a service: set aside, as the handoff says (kernels, browsers, desktop apps).
NOT_NETWORK = [
    r"^o:linux:linux_kernel$", r"^o:apple:", r"^a:apple:(?!.*server)", r"^o:google:android", r"^o:google:chrome_os",
    r"^a:google:chrome", r"^a:mozilla:", r"^a:microsoft:(?:internet_explorer|edge|office|word|excel|powerpoint|outlook|"
    r"publisher|visio|access|365_apps|onedrive|teams|skype|silverlight|windows_defender|malware_protection_engine|"
    r"jscript|vbscript|\.net_framework|visual_studio|xml_core_services|forefront|security_essentials|"
    r"windows_media_player)", r"^o:microsoft:windows(?!_server)", r"^a:adobe:(?!coldfusion|commerce|magento|"
    r"experience_manager|connect)", r"^a:oracle:(?:jre|jdk|java_se)", r"^o:samsung:", r"^a:samsung:",
    r"^o:qualcomm:", r"^a:qualcomm:", r"^a:winrar:", r"^a:rarlab:", r"^a:7-zip:", r"^a:webkitgtk:", r"^a:arm:",
    r"^o:arm:", r"^o:mediatek:", r"^a:opera:", r"^a:telegram:", r"^a:whatsapp:", r"^a:google:pixel",
    r"^o:google:pixel", r"^a:microsoft:win32k", r"^a:microsoft:windows",
]


# Host operating systems: detected by Tephra, but a KEV CVE on them is rarely a network-reachable service.
HOST_OS = [r"^o:microsoft:windows_server", r"^o:debian:", r"^o:fedoraproject:", r"^o:redhat:enterprise_linux",
           r"^o:suse:", r"^o:opensuse:", r"^o:canonical:", r"^o:oracle:linux", r"^o:centos:", r"^o:redhat:linux"]


def norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


def stem_of(criteria):
    p = re.split(r"(?<!\\):", criteria)
    if len(p) < 5 or p[0] != "cpe" or p[1] != "2.3":
        return None
    return "%s:%s:%s" % (p[2], p[3].lower(), p[4].lower())


def vulnerable_stems(cve):
    out = set()
    for cfg in cve.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if m.get("vulnerable"):
                    s = stem_of(m.get("criteria", ""))
                    if s:
                        out.add(s)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--kev", required=True)
    ap.add_argument("--cve-feeds", required=True)
    ap.add_argument("--cpe-dict", help="nvdcpe-2.0-chunks, for product titles")
    ap.add_argument("--products", default="data/products")
    ap.add_argument("--out", required=True)
    ap.add_argument("--json")
    ap.add_argument("--top", type=int, default=300, help="rows in the Markdown table (the JSON has all)")
    ap.add_argument("--xenolith", help="Xenolith's docs/data/cves.json: order by its threat score")
    ap.add_argument("--xenolith-ref", default="", help="the Xenolith commit the file came from, for the report")
    a = ap.parse_args(argv)

    kev = json.load(open(a.kev, encoding="utf-8"))
    kv = {v["cveID"]: v for v in kev["vulnerabilities"]}
    found = {}
    for f in sorted(glob.glob(os.path.join(a.cve_feeds, "nvdcve-2.0-*.json.gz"))):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", item)
            if cve.get("id") in kv:
                found[cve["id"]] = vulnerable_stems(cve)
    per = collections.defaultdict(lambda: {"cves": set(), "also": set(), "latest": "", "ransomware": 0})
    unmapped = []
    for cid, k in kv.items():
        stems = found.get(cid) or set()
        soft = {s for s in stems if not s.startswith("h:")}
        use = soft or stems
        if not use:
            unmapped.append(cid)
            continue
        vendor = norm(k.get("vendorProject", ""))
        primary = {s for s in use if vendor and (norm(s.split(":")[1]) in vendor or vendor in norm(s.split(":")[1]))}
        for s in use:
            e = per[s]
            if primary and s not in primary:
                e["also"].add(cid)
                continue
            e["cves"].add(cid)
            e["latest"] = max(e["latest"], k.get("dateAdded", ""))
            if k.get("knownRansomwareCampaignUse") == "Known":
                e["ransomware"] += 1

    titles = {}
    if a.cpe_dict:
        want = set("cpe:2.3:" + s for s, e in per.items() if e["cves"])
        for f in sorted(glob.glob(os.path.join(a.cpe_dict, "*.json"))):
            for p in json.load(open(f, encoding="utf-8"))["products"]:
                c = p["cpe"]
                parts = re.split(r"(?<!\\):", c["cpeName"])
                stem = "cpe:2.3:%s:%s:%s" % (parts[2], parts[3].lower(), parts[4].lower())
                if stem in want and stem not in titles:
                    t = next((x["title"] for x in c.get("titles", []) if x.get("lang") == "en"), "")
                    ver = parts[5]
                    if ver not in ("*", "-", ""):
                        t = t.replace(ver, "")
                    titles[stem] = re.sub(r"\s+", " ", t).strip()

    # Tephra coverage by CPE stem
    cover = {}
    for f in sorted(glob.glob(os.path.join(a.products, "*.json"))):
        p = json.load(open(f, encoding="utf-8"))
        detect = any(not r.get("version_only") for r in p["rules"])
        version = bool(p.get("npm") or p.get("cdnjs")) or any(
            "(?P<v>" in r.get("match", "") or "{" in r.get("version", "") for r in p["rules"])
        for c in p.get("cpe", []):
            prev = cover.get(c)
            cover[c] = {"product": p["id"], "detect": detect or (prev or {}).get("detect", False),
                        "version": version or (prev or {}).get("version", False)}

    xs, xmethod = {}, ""
    if a.xenolith:
        xd = json.load(open(a.xenolith, encoding="utf-8"))
        xmethod = str(xd.get("method", ""))
        for cid, v in xd.get("cves", {}).items():
            t = (v.get("sc") or {}).get("t")
            if isinstance(t, (int, float)):
                xs[cid] = t
    rows = []
    for s, e in per.items():
        if not e["cves"]:
            continue
        stem = "cpe:2.3:" + s
        net = not any(re.search(pat, s) for pat in NOT_NETWORK + HOST_OS)
        c = cover.get(stem)
        status = "none" if not c else ("detect+version" if c["detect"] and c["version"] else
                                       "detect" if c["detect"] else "version-only")
        rows.append({"cpe": stem, "title": titles.get(stem, ""), "kev": len(e["cves"]), "also": len(e["also"]),
                     "host_os": any(re.search(pat, s) for pat in HOST_OS), "latest": e["latest"],
                     "ransomware": e["ransomware"], "network": net, "tephra": c["product"] if c else "",
                     "status": status, "xenolith": max((xs[c] for c in e["cves"] if c in xs), default=None),
                     "xenolith_cves": len([c for c in e["cves"] if c in xs])})
    rows.sort(key=lambda r: (-(r["xenolith"] if r["xenolith"] is not None else -1), -r["kev"],
                             r["latest"] and -int(r["latest"].replace("-", "")) or 0, r["cpe"]))
    net_rows = [r for r in rows if r["network"]]
    other = [r for r in rows if not r["network"] and not r["host_os"]]
    host = [r for r in rows if r["host_os"]]
    by_status = collections.Counter(r["status"] for r in net_rows)

    if a.xenolith:
        order = ("Order: the highest Xenolith threat score (method %s, benheise/Xenolith %s, %d scored CVEs) among the "
                 "product's KEV CVEs, then KEV CVE count, then newest KEV date; products with no CVE on Xenolith's "
                 "watchlist follow in KEV order." % (xmethod, a.xenolith_ref or "docs/data/cves.json", len(xs)))
    else:
        order = "Order: KEV CVE count, then newest KEV date."
    lines = ["# P2 target list: KEV-exploited products by NVD CPE product", "",
             "Generated by `tools/targets/kev_targets.py` from CISA KEV %s (%d CVEs) and the NVD CVE feeds; product "
             "names only. %s" % (kev.get("catalogVersion", "?"), len(kv), order), "",
             "**Network-reachable products: %d.** Tephra status: %s. %d KEV CVEs had no NVD configuration to map."
             % (len(net_rows), ", ".join("%s %d" % (k, v) for k, v in sorted(by_status.items())), len(unmapped)), "",
             "Status: `detect+version` a detection rule and a version rule; `detect` detection only; `version-only` "
             "only version-only rules (no way to detect it yet); `none` not in Tephra.", "",
             "| # | CPE product | NVD title | Xenolith | KEV | Newest | Ransomware | Tephra | Status |",
             "|---|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(net_rows[:a.top], 1):
        lines.append("| %d | `%s` | %s | %s | %d | %s | %d | %s | %s |" % (
            i, r["cpe"][8:], r["title"].replace("|", "/"), "" if r["xenolith"] is None else "%g" % r["xenolith"],
            r["kev"], r["latest"], r["ransomware"], r["tephra"] or "", r["status"]))
    if len(net_rows) > a.top:
        lines += ["", "The other %d network-reachable products (most with one KEV CVE, many of them one firmware per "
                  "device model) are in the JSON file." % (len(net_rows) - a.top)]
    lines += ["", "## Host operating systems (Tephra detects several; their KEV CVEs are mostly local or kernel)", "",
              ", ".join("`%s` (%d, %s)" % (r["cpe"][8:], r["kev"], r["status"]) for r in host), "",
              "## Set aside (not reached over the network as a service: kernels, browsers, desktop and mobile)", "",
              ", ".join("`%s` (%d)" % (r["cpe"][8:], r["kev"]) for r in other), ""]
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    open(a.out, "w", encoding="utf-8").write("\n".join(lines))
    if a.json:
        json.dump({"kev_catalog": kev.get("catalogVersion"), "rows": rows, "unmapped": sorted(unmapped)},
                  open(a.json, "w", encoding="utf-8"), indent=1)
    print("%d products (%d network-reachable): %s; %d CVEs unmapped" % (len(rows), len(net_rows), dict(by_status), len(unmapped)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
