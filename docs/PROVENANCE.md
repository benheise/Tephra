# Provenance records

Every data set in `data/` has a provenance record next to it, named `<file or directory>.provenance.md`. A data set
without one fails review. The record shows the data is ours: where each fact came from, how the set was built, and
when. Inside the product files, each rule also carries its own `basis` and `evidence` (docs/SPEC.md, section 9).

This is Craton's template (`docs/PROVENANCE.md` in benheise/Craton), used unchanged so the tools keep one format.

## Allowed sources

- Vendor documentation and advisories (product names, default paths, header and banner formats).
- RFCs and IANA registries.
- US government data, which is not subject to copyright in the US: the NVD CPE dictionary, CISA KEV.
- Our own observations: lab responses, scan results, `-ExplainFingerprint` and `tephra explain` output, Tideline
  history (aggregate counts only), Geophone field tests.

## Not allowed

- Another project's data files, in whole or in part, even reformatted (webappanalyzer, Recog, nuclei-templates,
  WhatWeb, fingerprintx, Nerva, tool-bundled lists).
- Looking at the replaced project's data while building ours (CLEAN-ROOM.md).

## Record template

```markdown
# Provenance: data/<file>

- Data set: <fingerprint rules | CPE verification | ...>
- Built: <YYYY-MM-DD> by <name>
- Build method: <script path and arguments, or "hand-written">
- Sources:
  | Entries | Source | Retrieved | Notes |
  |---|---|---|---|
  | <ids or count> | <URL or "lab observation: <run id>"> | <date> | <...> |
- Clean room: <not applicable | CLEAN-ROOM.md; author confirms not having read the replaced project's data>
- Reviewed by: <name>, <date>
```
