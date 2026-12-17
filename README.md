# Tephra

One fingerprint library for servers, services and applications, shared by Outcrop, Hinterland, Craton, Geophone
and Tideline. Every tool reports the same product ID, CPE and version for the same product, so Tideline can match
CVEs, KEV and EPSS once and line up the outside view (Outcrop) with the inside view (Hinterland).

Tephra is volcanic ash. Each eruption's ash carries its own chemical fingerprint, and geologists use it to recognise
the same layer at sites hundreds of kilometres apart.

## What is here

| | |
|---|---|
| `data/products/` | the library source: 1,144 products, 2,143 rules (2,289 in the build, with the generated CDN rules) |
| `dist/tephra.json` | the built library consumers vendor (`tephra build`) |
| `docs/SPEC.md` | the format, field vocabulary, regex dialect, matching and version rules: the contract |
| `CLEAN-ROOM.md` | how rules are written and checked, and what may never be read |
| `tephra/` | the reference engine, Go standard library only (Craton, Geophone, Tideline) |
| `python/tephra.py` | the engine for Python, standard library only (Outcrop) |
| `dotnet/Tephra.cs`, `Tephra.ps1` | the engine in C# 5 for Windows PowerShell 5.1 and PowerShell 7 (Hinterland) |
| `conformance/` | 421 cases every engine must pass identically: 380 on the library, 41 on the engine rules (docs in `conformance/README.md`) |
| `cmd/tephra` | build, lint, CPE verification, conformance, match, explain, stats |
| `tools/vendor.sh`, `tools/check_vendored.py` | vendoring into a consumer, and the consumer's CI check (`docs/VENDORING.md`) |
| `tools/overlap/` | the CI-only overlap check against upstream sets (`CLEAN-ROOM.md`, section 5) |
| `tools/timing/` | the check that no pattern is slow in a backtracking engine (Python, .NET) |
| `tools/release/` | what a release archive may hold, and that a changed library has a new `VERSION` |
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
python3 tools/timing/check.py       # no pattern is slow in Python or .NET
python3 tools/release/version.py    # a library that differs from the last release has a new VERSION
```

A new rule needs a `basis`, `evidence` that names something a reader can open, and an example or a conformance case
that fires it; lint checks all three (CLEAN-ROOM.md, docs/SPEC.md section 9). A new CPE needs `tephra verify-cpe -feed <dir>` with the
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
- **Adversarial review (2026-12-15):** four independent evaluators and a code review of the whole project. What
  it changed, and what the lines above overstate:
  - *Engines.* A hostile response could stall the Python and .NET engines for minutes, and the three engines
    disagreed on some inputs. Extraction is now a linear scanner in each engine, `(?i)` is ASCII-only everywhere, and
    72 patterns were bounded; `tools/timing/check.py` keeps it so.
  - *Evidence.* 824 rules carried one of three boilerplate strings from the Geophone import as their evidence. 160
    of them fire on a conformance case and now name it; 664 fire on none and are `unrecorded`, which is what they
    are. The basis counts in the bullets above are the old labels.
  - *Weak rules.* An `unrecorded` rule that is one unanchored pattern on a title or body is capped at confidence 60
    (302 rules). A page that only mentions such a product in its title is still reported, at 60
    (`conformance/cases/neg-2026-12-15-name-in-title-capped.json`): filter on confidence.
  - *Lab scores.* Every "Tephra names N of M" above was measured with the development scanner
    (`tools/sidebyside/tephra_scan.py`), which requests every probe path in the library and follows each probe's
    redirects. No tool does that: Craton's hinterland requests 16 fixed identify paths and outcrop follows no
    redirect on a probe, so a tool's result is at or below those figures (an evaluator's replay of the official
    images batch with the tools' policies gave 20 of 24, not 23; not rerun here, the images are deleted). The
    scanner now takes `--policy`; report a score with the policy that produced it.
  - *Overlap allowances.* Each finding has its own entry, as decided, but not each entry was a separate judgement:
    about 130 of the 490 share a text written once for a class (a WordPress plugin's install folder, a product's
    own page title) and filled in per rule by a script. An allowance states where our pattern came from. It does
    not compare it with the upstream pattern, which the author never reads. A second person's confirmation is an
    open decision (below).
  - *Tests.* 546 of the 2,143 authored rules fire in a case and 982 have an example; 967 have neither, all but 18
    of them `unrecorded`. Lint now refuses a new evidenced rule without one or the other, and there are 16 negative
    cases (there were none).
  - *Versions.* The three releases so far (`tephra-v1.0.0`, `v1.1.0`, `v1.1.1`) were all built as `2026.12.0`,
    and two different libraries carried that version. `VERSION` is now `2026.12.1`, and CI fails when a library
    that differs from the last release tag keeps its version.
- **Library now:** 1,144 products, 2,143 rules (2,289 built), 688 CPEs, all in the NVD dictionary. Basis: 558 `lab`,
  249 `source`, 163 `npm`, 89 `docs`, 44 `observed`, 1,040 `unrecorded`. 490 overlap allowances.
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
   review report). Open after the 2026-12-15 review: whether a second person confirms the allowances, since the
   author of a rule wrote its allowance, and about 130 were written per class by a script.
7. **Repository visibility and the releases so far:** the repository is public with no licence, so nobody may use
   it yet, and three tags are published. The conformance corpus holds pages our lab containers served and npm
   excerpts (CLEAN-ROOM.md, section 7), which are other projects' content in a public repository.
8. **Tag names:** `CLAUDE.md` says `tephra-v<YYYY.MM.N>`; the tags so far are `tephra-v1.x.y`. Either works with the
   version check, which compares content, but one scheme should be written down.
9. **Five rules whose inherited evidence shows the upstream rule was looked at** (`data/products.provenance.md`):
   rewrite by someone who has not seen it, or retire.
10. **Protect `.github/`:** the overlap check now comes from the base branch on a pull request, but the workflow
    file is the pull request's own. A required review for `.github/` is a repository setting.

## Next

- **P1:** `observation/1` is drafted in Tideline's schemas (benheise/Tideline PR #30, generated and checked by
  `tools/schema/observation.py`); Tideline running the engine waits on decision 2.
- **Consumers:** Craton vendors `tephra-v1.1.1` (benheise/Craton PR #46). The next release changes the engines:
  they extract `location` from a redirect themselves, so Craton drops its own adder for the same response when it
  re-vendors (its `internal/fingerprint` and `internal/inventory` tests show the value twice until it does), and
  `tools/vendor.sh` takes release tags only. Geophone's sidecar next.
- **P2 content:** the Xenolith-ordered list, the 191 checklist names in the inventory report, the 44 queued version
  rules, and edge version rules, which need the appliances' own images (published hash tables are third-party data).
- **More lab images:** the LinuxServer.io and Docker Official Images catalogues are exhausted
  (`docs/reports/lab-batches-linuxserver-2026-12-14.md`, `lab-batches-official-2026-12-15.md`). Next source: projects'
  own images on ghcr.io. One batch, then delete its containers and images; keep the scan output, and score the
  batch with a tool's probe policy as well as `all`.
- **The evidence debt:** 1,040 `unrecorded` rules. A lab or source check upgrades one; 949 of them have neither an
  example nor a case.
