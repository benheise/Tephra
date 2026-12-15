# Tephra

One fingerprint library for servers, services and applications, shared by Outcrop, Hinterland, Craton, Geophone
and Tideline. Every tool reports the same product ID, CPE and version for the same product, so Tideline can match
CVEs, KEV and EPSS once and line up the outside view (Outcrop) with the inside view (Hinterland).

Tephra is volcanic ash. Each eruption's ash carries its own chemical fingerprint, and geologists use it to recognise
the same layer at sites hundreds of kilometres apart.

## What is here

| | |
|---|---|
| `data/products/` | the library source: 1,130 products, 2,121 rules (2,267 in the build, with the generated CDN rules) |
| `dist/tephra.json` | the built library consumers vendor (`tephra build`) |
| `docs/SPEC.md` | the format, field vocabulary, regex dialect, matching and version rules: the contract |
| `CLEAN-ROOM.md` | how rules are written and checked, and what may never be read |
| `tephra/` | the reference engine, Go standard library only (Craton, Geophone, Tideline) |
| `python/tephra.py` | the engine for Python, standard library only (Outcrop) |
| `dotnet/Tephra.cs`, `Tephra.ps1` | the engine in C# 5 for Windows PowerShell 5.1 and PowerShell 7 (Hinterland) |
| `conformance/` | 365 cases every engine must pass identically (docs in `conformance/README.md`) |
| `cmd/tephra` | build, lint, CPE verification, conformance, match, explain, stats |
| `tools/vendor.sh`, `tools/check_vendored.py` | vendoring into a consumer, and the consumer's CI check (`docs/VENDORING.md`) |
| `tools/overlap/` | the CI-only overlap check against upstream sets (`CLEAN-ROOM.md`, section 5) |
| `tools/import/` | the one-time seed import and corpus import (kept as the record of how the seed was built) |
| `tools/targets/`, `docs/reports/` | the P2 target list: KEV-exploited products by NVD CPE product, with Tephra's coverage (in Xenolith threat-score order with `--xenolith`), and the review and inventory reports |
| `tools/schema/` | writes and checks Tideline's `observation/1` schema from `spec/vocabulary.json` |

## Using it

```sh
go run ./cmd/tephra match observation.json     # {"port":443,"fields":{"header:server":["nginx/1.25.3"]}}
go run ./cmd/tephra match response.json        # {"url":..,"status":200,"headers":[["Server","..."]],"body":".."}
go run ./cmd/tephra explain observation.json   # MATCH / FAIL per rule (Hinterland's -ExplainFingerprint)
```

Each detection carries `product`, `version`, `version_conflict`, `confidence`, `implied`, `cpe` (with the version),
`roles`, `tags` and the IDs of the `rules` behind it. Store the library `version` with it.

## Working on it

```sh
go run ./cmd/tephra lint            # must report 0 errors
go run ./cmd/tephra build           # dist/tephra.json and SHA256SUMS; commit both
go run ./cmd/tephra conformance     # add -update to rewrite the expected output, then review the diff
go test -race ./...
python3 -m unittest discover -s python
pwsh -NoProfile -File dotnet/Test-Tephra.ps1      # Windows PowerShell 5.1: powershell -File ...
```

A new rule needs a `basis` and `evidence` (CLEAN-ROOM.md). A new CPE needs `tephra verify-cpe -feed <dir>` with the
NVD CPE dictionary feed. A rule that changes detections changes conformance output: run `conformance -update` and
check the diff is what you meant.

## Status (2026-12-15)

P0 from the handoff brief: the spec, schema-by-lint, CPE verification, three engines passing one conformance corpus,
and a vendoring path with a checksum check. What the seed is and is not:

- **Seed:** Geophone's 656 technologies, Hinterland's built-in rules and its version rules (container, source,
  WordPress-lab and CDN-path evidence), and the 27 identify-paths entries, merged by CPE and name (860 products). 473 CPEs then, all found
  in the NVD CPE dictionary (13 are deprecated there; their successors were added beside them).
- **Inventory pass** (`docs/reports/inventory-2026-12-12.md`): every detection and signature in Outcrop, Hinterland,
  Craton, Geophone, Tideline and Xenolith was checked against Tephra, and the gaps were filled from primary evidence:
  Outcrop's own signals (mail and FTP greetings from the lab, default certificates, edge headers, WAF block pages),
  88 WordPress plugins and themes from the lab, 17 JavaScript libraries from npm, and GeoServer, LiteLLM, Apache Axis,
  Samba and FluxBB from their sources. Hinterland's checklist went from 297 missing names to 191; the rest are listed
  there with the reason. Library: 978 products, 1,780 rules (1,910 built), 593 CPEs, all in the NVD dictionary.
- **Basis:** 287 rules `lab`, 203 `source`, 152 `npm`, 713 `docs`, 44 `observed` (a production service the vendor
  runs, fetched with a plain request), and 381 `unrecorded` (Hinterland's built-ins, whose kind of evidence the pack
  did not record). The overlap check is the control for those.
- **Overlap check, first run** (`docs/reports/overlap-2026-12-12.md`): 227 rules were identical to an upstream
  pattern after normalisation and 195 shared a literal run of 24+ characters (422 findings, 416 rules after the
  seed's merges). **Review** (`docs/reports/overlap-review-2026-12-12.md`): each one was confirmed on its own from
  primary evidence: 280 confirmed, 49 rewritten, 87 retired (52 with no primary evidence, 18 duplicates, 17 replaced
  by the generated CDN rules). `tools/overlap/allow.json` ties each allowance to a hash of the reviewed pattern.
  **Second pass** (`docs/reports/overlap-review-2-2026-12-12.md`): the 110 findings on the inventory content (6
  identical, 104 shared-literal) were each confirmed; 440 allowances.
- **Held back:** 44 Hinterland version rules (39 products) whose evidence came from published samples
  (`data/reverify-queue.json`); Mailman and FluxBB were re-verified from their own source.
- **P2 targets** (`docs/reports/p2-kev-targets.md`, KEV 2026.12.11): 1,689 network-reachable CPE products, ordered
  by Xenolith's threat score (method 1.3). In that order Tephra detects 10 of the top 25 and 14 of the top 50, with a
  version for 4 and 6 of them; the top of the list is commercial appliances and suites whose evidence needs their own
  images. Many of the 1,541 uncovered entries are one firmware CPE per device model (Zyxel ATP, SonicWall SMA) that
  one rule family covers.
- **Gap measurement** (`docs/reports/gap-2026-12-12.md`, then `docs/reports/gap-2026-12-13.md` after closing):
  a names-only checklist of the upstream sets (CI) and side-by-side runs against Hinterland 3.3.0 with its packs.
  PR #2 and #3 added self-hosted JavaScript library file names, detection for products that had only version rules,
  server and banner products and favicons from our own lab images, and 10 products from two fresh hold-outs. On our
  captures, Hinterland-only rule detections fell from 127 to 18 (replay) and from 19 to 12 (live). What is left is
  Hinterland false positives, response features (HSTS, Basic) and libraries hidden inside bundles. On 15 fresh
  images, Tephra had named 7 primary products and Hinterland 9; neither knew 6 of them, which are now added. Name
  coverage of the upstream sets is still 8% (webappanalyzer) and 14% (Recog), mostly SaaS and marketing names that
  can't be run in a lab.
- **ghcr.io batch 1** (`docs/reports/lab-batch-ghcr-1-2026-12-13.md`): 18 self-hosted application images (Servarr
  apps, download clients, media servers, dashboards). Before, Tephra named 0 of the 18 primary products and Hinterland
  2. All 18 are now covered from the lab runs, plus Lidarr and Readarr from source. The containers and images were
  deleted after the batch.
- **ghcr.io batch 2** (`docs/reports/lab-batch-ghcr-2-2026-12-14.md`): 20 more LinuxServer.io images (download
  managers, media tools, monitoring, backup, home automation). Neither tool named any of the 20 before; all 20 are now
  covered, 12 with a version. Across both batches the primary product was unknown to both tools on 36 of 38 images.
- **The rest of the LinuxServer.io catalogue** (`docs/reports/lab-batches-linuxserver-2026-12-14.md`): 231 images,
  sorted into web apps, web desktops (Selkies, KasmVNC), tools and non-HTTP services; worked through in batches until
  no web app is left. Batch 3: 18 more web apps, none of them known to either tool before; `code-server:1` no longer
  matches the VS Code workbench every VS Code web server shares. Batch 4: the last 19, 8 with a database on a private
  network; 16 now covered, 2 with no signal tied to the product. Batch 5: the web desktops (Selkies, KClient for
  KasmVNC, Kasm Workspaces). The catalogue is exhausted: 85 of its 90 web apps are covered.
- **The Docker Official Images catalogue** (`docs/reports/lab-batches-official-2026-12-15.md`): all 141 entries of
  `docker-library/official-images` accounted for. The 24 with a web interface or a greeting that earlier sweeps hadn't
  run were run here. Before, Tephra named 9 of their primary products and Hinterland 10; neither knew 14 of them. Tephra
  now names 23, 17 with a version; MongoDB 9 no longer answers HTTP on its driver port. 14 products were added (among
  them ClickHouse, Logstash, KrakenD, Percona Server, Apache Storm, GeoNetwork and Silverpeas). 7 rules imported
  without evidence or from docs now have lab evidence.
- **Library now:** 1,144 products, 2,144 rules (2,290 built), 689 CPEs, all in the NVD dictionary. Basis: 563 `lab`,
  249 `source`, 198 `npm`, 713 `docs`, 44 `observed`, 377 `unrecorded`. Every overlap finding on the new rules was
  confirmed (`docs/reports/overlap-review-*.md`; 495 allowances).
- **Gaps:** 7 products have no detection rule of their own (`tephra stats` lists them). Node.js and Spring Framework
  are only ever implied. Cisco IMC, Cisco ISE, Dell PowerEdge, Konica Minolta MFPs and Polycom phones have no
  primary evidence we can get (no image, source or vendor document showing a response). 419 products have no vendor
  name yet: the NVD dictionary names a vendor only for products with a CPE, and those have one.

## Decisions (Ben's)

1. **Licence** for the data and the engines, after checking the employment agreement's IP clause. MIT, Apache-2.0
   or CC0 for the data all work for MIT Tideline and Apache-2.0 Geophone; GPLv3 accepts Apache-2.0, GPLv2-only does
   not. Until then there is no LICENSE file.
2. **Whether Tideline fingerprints centrally** (P1). Recommended: Tideline runs the Go engine at normalization and
   re-fingerprints history when the library changes.
3. **Tenant data:** may aggregated rule-hit counts and "looks unique but isn't" counts feed the library?
   Recommended: aggregate counts only, stated in the acceptable-use terms.
4. **Go library boundary:** the engine uses the standard library only, so this does not block Craton.
5. **Counsel review** of the clean-room and provenance process.
6. **Overlap findings:** decided: each finding is confirmed on its own, with no bulk allowance (done, see the
   review report).

## Next

- **P1:** `observation/1` is drafted in Tideline's schemas (benheise/Tideline PR #30, generated and checked by
  `tools/schema/observation.py`); Tideline running the engine waits on decision 2.
- **Consumers:** Craton's identify stage is the first switch-over (benheise/Craton PR #8, draft: re-vendor from the
  first `tephra-v*` tag); Geophone's sidecar next.
- **P2 content:** the Xenolith-ordered list, the 191 checklist names in the inventory report, the 44 queued version
  rules, and edge version rules, which need the appliances' own images (published hash tables are third-party data).
- **More lab images:** the LinuxServer.io catalogue is exhausted (`docs/reports/lab-batches-linuxserver-2026-12-14.md`).
  Next sources: projects' own images on ghcr.io and unused official images. One batch, then delete its containers and
  images.
