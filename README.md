# Tephra

One fingerprint library for servers, services and applications, shared by Outcrop, Hinterland, Craton, Geophone
and Tideline. Every tool reports the same product ID, CPE and version for the same product, so Tideline can match
CVEs, KEV and EPSS once and line up the outside view (Outcrop) with the inside view (Hinterland).

Tephra is volcanic ash. Each eruption's ash carries its own chemical fingerprint, and geologists use it to recognise
the same layer at sites hundreds of kilometres apart.

## What is here

| | |
|---|---|
| `data/products/` | the library source: 866 products, 1,688 rules (1,792 in the build, with the generated CDN rules) |
| `dist/tephra.json` | the built library consumers vendor (`tephra build`) |
| `docs/SPEC.md` | the format, field vocabulary, regex dialect, matching and version rules: the contract |
| `CLEAN-ROOM.md` | how rules are written and checked, and what may never be read |
| `tephra/` | the reference engine, Go standard library only (Craton, Geophone, Tideline) |
| `python/tephra.py` | the engine for Python, standard library only (Outcrop) |
| `dotnet/Tephra.cs`, `Tephra.ps1` | the engine in C# 5 for Windows PowerShell 5.1 and PowerShell 7 (Hinterland) |
| `conformance/` | 256 cases every engine must pass identically (docs in `conformance/README.md`) |
| `cmd/tephra` | build, lint, CPE verification, conformance, match, explain, stats |
| `tools/vendor.sh`, `tools/check_vendored.py` | vendoring into a consumer, and the consumer's CI check (`docs/VENDORING.md`) |
| `tools/overlap/` | the CI-only overlap check against upstream sets (`CLEAN-ROOM.md`, section 5) |
| `tools/import/` | the one-time seed import and corpus import (kept as the record of how the seed was built) |
| `tools/targets/`, `docs/reports/` | the P2 target list: KEV-exploited products by NVD CPE product, with Tephra's coverage |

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

## Status (2026-12-12)

P0 from the handoff brief: the spec, schema-by-lint, CPE verification, three engines passing one conformance corpus,
and a vendoring path with a checksum check. What the seed is and is not:

- **Seed:** Geophone's 656 technologies, Hinterland's built-in rules and its version rules (container, source,
  WordPress-lab and CDN-path evidence), and the 27 identify-paths entries, merged by CPE and name. 472 CPEs, all found
  in the NVD CPE dictionary (13 are deprecated there; their successors were added beside them).
- **Basis:** 138 rules `lab`, 123 `npm`, 16 `source`, 905 `docs`, and 506 `unrecorded` (Hinterland's built-ins, whose
  kind of evidence the pack did not record). The overlap check is the control for those.
- **Overlap check, first run** (`docs/reports/overlap-2026-12-12.md`): 227 rules are identical to an upstream
  pattern after normalisation (106 of them 12 characters or fewer: cookie names, header names, titles) and 195
  share a literal run of 24+ characters. 110 of the identical ones came from Geophone and 109 from Hinterland's
  built-ins. Each is to be rewritten from primary evidence or allowed with that evidence; the Overlap workflow fails
  until then.
- **Held back:** 46 Hinterland version rules (41 products) whose evidence came from published samples
  (`data/reverify-queue.json`).
- **P2 targets** (`docs/reports/p2-kev-targets.md`, KEV 2026.12.11): 1,689 network-reachable CPE products. Tephra
  detects 18 of the top 25 and 29 of the top 50, but gives a version for only 7 and 11 of them. Many of the 1,548
  uncovered entries are one firmware CPE per device model (Zyxel ATP, SonicWall SMA) that one rule family covers.
- **Gaps:** 20 products have only version-only rules: their detection came from the GPL/BSD packs (`lint -v`
  lists them). 421 products have no vendor name yet.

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
6. **Overlap findings:** whether short identical patterns that are bare facts (cookie and header names) may be
   allowed in bulk after a lab or documentation check, or must each be confirmed.

## Next

P1 (`observation/1` in tideline-schemas from `spec/vocabulary.json`; Tideline runs the Go engine), the first
consumer switch-overs (Geophone's sidecar reading `tephra.json`, then Craton's identify stage), and P2 content:
detection and version rules for the KEV-mapped products, starting with edge devices, remote access, file transfer
and management consoles.
