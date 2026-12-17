# Clean-room rules

Tephra replaces fingerprint data the tools used under other projects' licences (webappanalyzer, GPL-3; Rapid7
Recog, BSD-2; the data behind httpx tech detection, Nerva and fingerprintx) with rules we write ourselves. These
rules are binding for everyone who adds or changes a rule, person or AI session. They come from Ben's decisions in
the compiled-rewrite discussion, the identify-paths plan, the xenolith-scanner work and the Sibylline
consolidation. They are not legal advice; counsel review of the process is an open decision (README, "Decisions").

## 1. Upstream sets are a coverage checklist only

webappanalyzer, Recog, fingerprintx, Nerva, nuclei-templates and WhatWeb may tell us **which products to cover**.
Nothing else.

- Never open their pattern, regex, version or example files while writing rules. This includes Hinterland's
  `WebInventory.rules.wappalyzer.json` and `WebInventory.rules.recog.json`, which are converted copies.
- Get the checklist from a script that outputs product names and categories only, and work from that output.
  That script is `tools/overlap/checklist.py`; it runs in the Overlap workflow (artifact `coverage-checklist`) and
  marks each name with the Tephra product that covers it.

## 2. Write every rule from primary evidence, and record which kind

Each rule has a `basis` and `evidence` (docs/SPEC.md, section 9):

| Basis | Evidence |
|---|---|
| `lab` | the product's own container or image, run in our lab; name the image digest and the capture (a conformance case, where one was kept) |
| `source` | the product's source or page templates; name the file |
| `docs` | vendor documentation, RFCs, IANA registries; give the URL |
| `npm` | the files the package publishes on npm |
| `field` | Geophone's field test (`scripts/fingerprint-field.py`): hosts identified as the product independently |
| `capture` | a sanitised lab or field capture (`tools/sanitize-capture.py` in the tool repositories) |
| `observed` | a production service the vendor operates (its own site, or a hosted platform or edge it runs), fetched with a plain request: no forged headers, malformed paths or other crafted input; give the URL, the date and the value seen |

| `unrecorded` | the rule was imported without evidence of its own; say where it came from. This is a debt, not a kind of evidence, and it is paid only by a rewrite (below) |

US government data is usable as is: the NVD CPE dictionary and CISA KEV.

**Leaving `unrecorded` (Ben's decision, 2026-12-17).** A capture that an `unrecorded` rule fires on shows that the
pattern is true of the product. It does not show where the pattern came from, so it does not make the rule `lab`. An
`unrecorded` rule becomes `lab` (or `source`, `docs`) only when it is written again:

1. by someone who has not read the old pattern, nor any upstream pattern for that product: a person, or a session
   that has not opened the product's file in `data/products/` and is told not to;
2. from primary evidence alone: a Tephra-Vault profile of the product, its source, its documentation;
3. as a new rule with a new ID. The old rule is retired to `data/retired.json` in the same pull request, with the
   new ID named as its replacement.

`tools/rewrite/blind.py` does the bookkeeping without showing a pattern: `ids` lists a product's unrecorded rule IDs,
`add` adds a rule from a file the rewriter wrote, `retire` retires an old ID in favour of new ones, and `check` runs
lint and conformance reporting only counts and rule IDs.

The author of the old rule, and any session that has worked on the product's rules, cannot do the rewrite. Tephra-Vault's
`emit` lists which `unrecorded` rules a profile confirms: that list says which rewrites are worth doing first, and
nothing more.

Never give a rule a basis its evidence does not show. `tephra lint` refuses evidence that names nothing a reader can
open, evidence that names a conformance case the rule does not fire on, and a new evidenced rule with neither an
example nor a case (docs/SPEC.md, section 9).

## 3. Don't reshape someone else's list

Facts can't be protected, but a curated selection and ordering of them can. Build our own selection (from our
targets: KEV-mapped products, Tideline's rule-hit counts, lab and field results), in our own order, with our own
categories and roles.

## 4. Keep provenance

Each data set has a provenance record (`docs/PROVENANCE.md` is the template; `data/products.provenance.md` is the
record for the product files). Each rule records its basis and evidence. Specs and commit history are kept as proof
of origin: write rules in small, reviewable commits that name their evidence.

## 5. Separate authoring from checking

`tools/overlap/check.py` compares Tephra's patterns with the upstream sets. It flags patterns that are identical
after normalisation, and patterns that share a long literal run with an upstream pattern (the regex counterpart of
Sibylline's 8-word overlap lint). It runs **only in CI** (`.github/workflows/overlap.yml`), which fetches the
upstream sets at pinned commits; its report names Tephra rule IDs and upstream file names, never upstream content.
The person or session authoring rules never runs it locally and never reads upstream data. A flagged rule is
rewritten from primary evidence or, where the overlap is an unavoidable fact (a product's literal page title, seen
in our lab), listed in `tools/overlap/allow.json` with that evidence. Each finding is confirmed on its own: there is
no bulk allowance. Write each allowance for its rule, from that rule's evidence; do not fill a shared text in by
script (about 130 of the first 490 were written that way, see "State of the record"). The check fails on a shared
literal run as it does on an identical pattern (`--strict`), and a pull request is judged by the base branch's copy
of the check.

What an allowance is: the author's statement of where our pattern came from. The author never sees the upstream
pattern, so an allowance does not say the two were compared, and it cannot. An allowance records the kinds of overlap it covers, the basis, the evidence, the review date and
a hash of the rule's field and patterns as reviewed; it lapses when the pattern changes, so a changed rule is
reviewed again. `check.py --verify-allow` checks the allowances against the library without upstream data, and CI
runs it.

## 6. Hinterland's sample-evidenced version rules

Hinterland's version-only rules of evidence class `sample` took their evidence from published samples (WhatWeb
passive plugins, nuclei-templates, Recog examples, webappanalyzer patterns). The handoff counted 37 at Hinterland
2.3.2; `tools/version/rules.py` now has 46, for 41 products. The seed import did **not** bring them in. `data/reverify-queue.json` lists them by Hinterland rule ID and product name only;
each gets a new rule from the product's own image or source, or stays out.

## 7. No third-party content in the repository

Field and lab captures stay local. Only sanitised captures and our own rules are committed. The conformance corpus
is the exception the handoff allows: pages our lab containers served (Geophone's `corpus/lab`) and excerpts of
permissively licensed npm packages (Geophone stored only those; each case's notes name the licence). They are test
data and do not ship: `.gitattributes` keeps `conformance/` out of release archives.

## 8. Ownership

Ben checks the employment agreement's IP clause before a licence is chosen. Until then the repository has no
licence file.

## State of the record (adversarial review, 2026-12-15)

Where the practice fell short of these rules, so that nobody reads the record as cleaner than it is:

- **Evidence.** 824 imported rules had a boilerplate string as evidence. 160 now name the conformance case that
  shows them; 664 are `unrecorded`. With Hinterland's built-ins that is 1,040 of 2,143 rules with no evidence of
  their own. The overlap check is the only control on those.
- **Allowances.** About 130 share a text written per class and filled in by a script, and every allowance was
  written by the author of its rule. No second person has confirmed any.
- **Exposure.** Five rules inherited evidence text showing that the upstream rule had been looked at when the
  Hinterland rule was written (`data/products.provenance.md`, "Known exposures").
- **Sign-off.** The provenance record of `data/products/` is not yet reviewed by Ben, and counsel has not reviewed
  the process.

## What the seed import did

`tools/import/seed.py` built the first `data/products` from Ben's own sources only: Geophone's `technologies.json`
(white-room, Apache-2.0), Hinterland's `builtin-rules.json`, its version rules (container, source, WordPress-lab and
CDN-path classes) and the shared `identify-paths.json`. It reads no upstream data and neither Hinterland GPL/BSD
pack. Hinterland's built-in rules carry basis `unrecorded`: the pack says its patterns were written for Hinterland,
but it did not record the kind of evidence per rule, and its header calls the pack "Recog/Wappalyzer/Nmap-inspired".
The overlap check (section 5) is the control for those rules; any it flags is rewritten.
