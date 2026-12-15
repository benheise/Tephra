# Provenance: data/products/

- Data set: fingerprint rules (products and their rules)
- Built: 2026-12-12 by a Claude session working from the handoff brief (`fingerprint-library-handoff-2026-12-11.md`)
- Build method: `python3 tools/import/seed.py --geophone <Geophone> --hinterland <Hinterland> --out data --verified data/verified-cpe.json`,
  then `tephra verify-cpe -feed <nvdcpe-2.0-chunks>`. Hand edits after the seed are recorded in commit history.
- Sources:
  | Entries | Source | Retrieved | Notes |
  |---|---|---|---|
  | 656 Geophone technologies (`legacy.geophone`) | benheise/Geophone `sidecar/fingerprints/technologies.json` at 99d9d3d | 2026-12-12 | white-room, Apache-2.0; per-entry basis lab / npm / docs carried to every rule |
  | Hinterland built-in rules (`legacy` `hinterland:b:*`) | benheise/Hinterland `src/builtin-rules.json` (pack 2.6.0) at 94a0998 | 2026-12-12 | written for Hinterland; basis `unrecorded` (the pack did not record the kind of evidence per rule) |
  | Hinterland version rules (`hinterland:v:*`) | `src/version-rules.json` and `tools/version/rules.py` at 94a0998 | 2026-12-12 | classes container -> `lab`, source -> `source`, wordpress -> `lab`, library -> `docs`; class `sample` held back (`data/reverify-queue.json`) |
  | 27 identify-paths entries (`identify-paths:*`) | `src/identify-paths.json` (schema 1) at 94a0998, identical in Outcrop and Craton | 2026-12-12 | `verified_lab: true` -> `lab` with the lab note; others `docs` and `unverified` |
  | CPE stems | NVD CPE dictionary feed `nvdcpe-2.0.tar.gz` (last modified 2026-12-10) | 2026-12-12 | `data/verified-cpe.json`; deprecated stems kept, their successors added beside them |
  | roles, categories, appliance flags | Tephra's own assignment by category (seed.py `CATEGORY_ROLES`, `APPLIANCE_CATEGORIES`) and Hinterland's flags | 2026-12-12 | review per product |
- Hand rewrites in the import (seed.py `MANUAL`, `GEOPHONE_PATCH`): Hinterland rules with name templates split into
  one rule per product; lookarounds and duplicate group names (which RE2 or Python reject) rewritten as conditions or
  `|int` templates; one Geophone pattern simplified for the nested-quantifier lint. `tools/import/report.json` lists
  every merge, split, rename and hold-back.
- Clean room: CLEAN-ROOM.md. The import read none of webappanalyzer, Recog, fingerprintx, Nerva, nuclei-templates or
  WhatWeb, and neither of Hinterland's GPL/BSD packs.
- Corrections after the adversarial review of 2026-12-15:
  - The "per-entry basis lab / npm / docs carried to every rule" of the Geophone import was a label for the
    technology, not evidence for each rule. 160 of those rules fire on a conformance case and now name it; the
    other 664 are `unrecorded`.
  - `code-server:1` was rewritten in place on 2026-12-14 to read a different signal (the `codeServerVersion`
    setting instead of the VS Code workbench markup). By the rule that IDs are forever it should have been retired
    and the new signal given a new ID. It is left as it is: `tephra-v1.1.0` and `tephra-v1.1.1` shipped the new
    meaning under that ID, and renumbering now would change it a second time. A pattern may be tightened under its
    ID; a rule that reads a different signal gets a new one.
- Known exposures: the evidence text of five rules, inherited from Hinterland's version rules, shows that an
  upstream rule had been looked at when the Hinterland rule was written. Each pattern is also supported by our own
  lab run or the product's source, which the evidence names, and none was flagged as identical by the overlap
  check, but they were not written clean-room. The text is kept as the record. Each needs a rewrite by someone who
  has not seen the upstream rule, or retirement (Ben's decision).
  | Rule | What its evidence says |
  |---|---|
  | `argocd:3` | names the nuclei template that reads the same field |
  | `gitea:8` | compares itself with the webappanalyzer Gitea pattern |
  | `mattermost:5` | names the nuclei template that reads the same header |
  | `n8n:3` | names the nuclei template that decodes the same tag |
  | `xwiki:3` | says where the webappanalyzer XWiki rules do and do not fire |
- Reviewed by: (pending: Ben)
