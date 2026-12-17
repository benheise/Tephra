# CLAUDE.md

## What this repository is

Tephra: the shared fingerprint library for Outcrop, Hinterland, Craton, Geophone (zap-hardened) and Tideline.
`data/products/` is the source, `dist/tephra.json` the build consumers vendor, `docs/SPEC.md` the contract, and three
engines (Go `tephra/`, Python `python/tephra.py`, C# 5 `dotnet/Tephra.cs`) must agree on every case in `conformance/`.
Read `docs/SPEC.md` and `CLEAN-ROOM.md` before changing rules or engines.

## Rules that are not negotiable

- **Clean room (CLEAN-ROOM.md).** Never open webappanalyzer, Recog, fingerprintx, Nerva, nuclei-templates or WhatWeb
  pattern, regex, version or example files, nor Hinterland's `WebInventory.rules.wappalyzer.json` and
  `WebInventory.rules.recog.json`. Upstream sets are a coverage checklist only, taken from a script that prints
  product names and categories. Never run `tools/overlap/check.py` against real upstream data: it runs in CI only.
- **Every rule has a basis and evidence** from primary sources: our lab (image digest and capture), the product's
  source or templates, vendor docs/RFCs/IANA, npm package files, Geophone field tests, sanitised captures. US
  government data (NVD CPE dictionary, CISA KEV) is usable as is. Never give a rule a basis its evidence does not
  show: 1,040 imported rules are `unrecorded`, and one stays so until it is written again, from primary evidence, by
  someone who has not read the old pattern (CLEAN-ROOM.md, "Leaving `unrecorded`"). A capture it fires on is not enough.
  If you have read a product's rules in this session, you cannot do that rewrite: say so and leave it. A new
  evidenced rule needs an example or a conformance case that fires it. Write each overlap allowance for its own
  rule; never fill one in by script.
- **IDs are forever.** Product and rule IDs are never renamed or reused; a removed one goes to `data/retired.json`.
- **One regex dialect** (docs/SPEC.md, section 5): no `\d \w \s`, `(?P<name>)` groups, flags only at the start, no
  nested quantifiers. `tephra lint` enforces it.
- **Engines change together.** A change to matching or extraction lands in all three engines and gets a case in
  `conformance/engine/cases/` in the same pull request. Engines use their standard library only; the C# stays C# 5
  (Windows PowerShell 5.1's Add-Type).
- **No third-party content** beyond the conformance corpus the handoff allows (our lab pages, permissively licensed
  npm excerpts). No CUI anywhere.
- **No licence file** until Ben decides (README, "Decisions").

## Checks to run before committing

```sh
gofmt -l .                                   # must print nothing
go vet ./... && go test -race ./...
go run ./cmd/tephra lint                     # 0 errors
go run ./cmd/tephra build && git diff --exit-code -- dist SHA256SUMS
go run ./cmd/tephra conformance
python3 -m unittest discover -s python && python3 -m unittest discover -s tools/overlap && python3 -m unittest discover -s tools/rewrite
python3 tools/timing/check.py                # no pattern is slow in a backtracking engine
pwsh -NoProfile -File dotnet/Test-Tephra.ps1
shellcheck tools/vendor.sh
python3 tools/release/check.py               # the release would ship no Claude or dev file, and nothing missing
python3 tools/release/version.py             # a library that differs from the last release tag has a new VERSION
```

## Conventions

- Tags (`tephra-v<YYYY.MM.N>`) are created by Ben; sessions cannot push tags. Bump `VERSION` in the first pull
  request that changes the library after a release (`tools/release/version.py` fails otherwise).
- A lab score is reported with the scanner policy that produced it (`tools/sidebyside/tephra_scan.py --policy`).
- Conformance cases hold no session cookie, CSRF token, nonce or key: replace them with zeros.
- Don't merge pull requests unless Ben asks.
- `CLAUDE.md` is tracked here but never released. `.gitattributes` marks it, `.claude/` and the development files
  `export-ignore`; `tools/release/check.py` (CI) fails if one would ship or a required file would not. A new
  development-only file gets an `export-ignore` line and an `excluded` entry in `tools/release/release.json` in the
  same pull request.
