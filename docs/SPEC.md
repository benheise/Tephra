# Tephra library specification (format `tephra/1`)

Tephra is one fingerprint library for servers, services and applications, shared by Outcrop, Hinterland, Craton,
Geophone and Tideline. This document is the contract between the data and the engines. Where an engine and this
text disagree, the conformance suite (`conformance/`) decides, and one of them is fixed.

Three engines implement it: the reference engine in Go (`tephra/`), Python with the standard library
(`python/tephra.py`) and C# 5 for Windows PowerShell 5.1 and PowerShell 7 (`dotnet/Tephra.cs`). For every
conformance case they must extract the same fields and return the same detections.

## 1. Files

| Path | What it is |
|---|---|
| `data/products/<id>.json` | the source: one product per file, edited by hand (or by `tools/import/seed.py` for the seed) |
| `data/verified-cpe.json` | every product CPE, with the date it was found in the NVD CPE dictionary (`tephra verify-cpe`) |
| `data/retired.json` | product and rule IDs that were removed; they are never used again |
| `data/reverify-queue.json` | Hinterland version rules held back under clean-room rule 6 (product names only) |
| `spec/vocabulary.json` | the fixed vocabularies: fields, kinds, basis, roles, tags, categories |
| `dist/tephra.json` | the built library that consumers vendor (`tephra build`); never edited by hand |
| `SHA256SUMS` | checksums of `dist/tephra.json`, `spec/vocabulary.json` and the engine files |

`VERSION` holds the library version, `YYYY.MM.N` (for example `2026.12.0`). Every detection a consumer stores
should record it, so Tideline can re-fingerprint history when it changes.

## 2. Products

A product is anything Tephra can name: an application, an operating system, a hardware product, or a
*condition* of a service (a directory listing, a vendor default certificate).

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | stable ID: lower-case words joined by hyphens. Never renamed or reused; a removed ID goes to `data/retired.json` |
| `name` | yes | display name |
| `vendor` | recommended | display vendor (`lint -v` lists products without one) |
| `kind` | yes | `app`, `os`, `hw` or `condition` |
| `category` | yes | one of `spec/vocabulary.json` `categories` |
| `roles` | no | what the product is for, from the role vocabulary (`mgmt`, `vpn-portal`, `remote-support`, `mft`, `edge-appliance`, ...). Roles turn a detection into a finding (Sibylline) |
| `appliance` | no | `true` for appliances and devices (firmware, not an installable package) |
| `cpe` | no | CPE stems `cpe:2.3:<a\|o\|h>:<vendor>:<product>`, each in `data/verified-cpe.json`. A condition has none |
| `website`, `npm`, `cdnjs`, `eol` | no | the product's site (https), npm package, cdnjs library name and endoflife.date slug |
| `implies`, `excludes`, `requires` | no | product IDs (section 6) |
| `aliases` | no | other names sensors used for the product, for mapping old detections |
| `legacy` | no | where the product came from: `{"geophone": "<id>", "hinterland": ["<name>"], "identify_paths": ["<id>"]}` |
| `notes` | no | free text for reviewers |
| `rules` | yes | the rules (section 3); may be empty for a product only ever implied |

Lists (`roles`, `cpe`, `implies`) are kept sorted. Two products should not share a name or alias; `lint -v` warns.

## 3. Rules

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | `<product id>:<n>`; never reused (section 1) |
| `field` | yes | the observation field it reads (section 4) |
| `match` | no | a pattern (section 5). Without one, the rule fires when the field is present, whatever its value |
| `and` | no | conditions: `{"field", "match", "not"}`. Each needs some value of its field to match (`match` absent: the field present); with `not: true`, none may. A condition on an absent field fails, or passes with `not` |
| `ports` | no | the rule runs only when the observation's port is one of these (an unknown port, 0, never matches) |
| `decode` | no | `base64`: the value is base64 text and the pattern runs on its decoding (section 7) |
| `version` | no | version template (section 8). Default: `{v}` when the pattern has a group `v`; otherwise no version |
| `version_only` | no | the rule never detects the product; it only gives a version to a product another rule detected or that is implied |
| `confidence` | no | 1-100, default 85. Not on version-only rules. One unanchored `title` or `body` pattern with no condition says a page mentions the product, not that it is the product: keep it at 70 or below unless the evidence shows the product's own markup, and at 60 or below when the rule's evidence is not recorded (lint) |
| `roles` | no | roles this rule shows, added to the product's (the FortiGate rules on `/remote/login` add `vpn-portal`) |
| `tags` | no | facts about the response: `default-page`, `default-cert` |
| `probe` | for `path:` fields | the fixed path a sensor requests: `{"path", "when": "identify"\|"version", "follow_redirects": 0-3, "ports_hint": [...]}` |
| `unverified` | no | the rule runs only when the consumer opts in (identify-paths' `--include-unverified`) |
| `basis` | yes | the kind of evidence (section 9) |
| `evidence` | yes | what the evidence is: image digest, file, URL, capture name |
| `examples` | no | `[{"value", "version"}]`: the pattern applied to `value` must match and give `version` (conditions are not applied). Every engine runs them |
| `legacy` | no | IDs of the rules this one came from (`hinterland:b:iis`, `identify-paths:jenkins`) |

The build adds two fields to `dist/tephra.json` that are never written in `data/`: `prefilter` (section 10) and
`generated` (`cdn` for the rule the build writes for products with an `npm` or `cdnjs` name: it reads the version
from jsDelivr, unpkg, esm.sh, cdnjs and Google Hosted Libraries URLs in the `script` field).

## 4. Fields

An observation is a port (0 when unknown) and named fields, each a list of strings in the order the sensor saw
them. `spec/vocabulary.json` lists the field names; this is also the draft of Tideline's `observation/1` schema.

- Names are exact and case-sensitive. The parts the vocabulary lower-cases are lower-cased with ASCII rules only:
  `header:<name>`, `meta:<name>`, `cookie:<name>`.
- `path:<p>.<field>` is a field of the response to the fixed-path probe `<p>`, with `<p>` exactly as requested
  (case kept): `path:/OA_HTML/AppsLogin.status`, `path:/api/version.header:x-version`. Sensors must not add
  `path:` fields for a response whose body equals the host's soft-404 baseline.
- A probe's `follow_redirects` (0 when absent) is how many redirects on the same host and port the sensor may
  follow for that path; the fields are then those of the last response. A sensor that follows fewer sees the
  redirect instead: its `path:<p>.status` is the 3xx status and `path:<p>.location` the first `Location` value.
  A rule that reads the page behind a redirect is out of reach for such a sensor, so a product whose only signal
  is behind one gets a second rule on the redirect itself (`silverpeas:2` beside `silverpeas:1`). Which probes a
  sensor requests, and whether it follows redirects, is the sensor's policy and decides what it can detect: the
  library's results on a lab run are those of the sensor that made the run.
- Values of single-line fields hold no line break. Multi-line fields: `body`, `js`, `css`, `robots`, `banner`,
  `snmp.sysdescr` and `path:<p>.body|js|css`. The engines' HTTP extraction keeps to this: in a header, meta, script
  or link value each CR and LF becomes a space, and the value is then trimmed. A sensor that fills fields itself
  does the same.
- `body` is at most 1 MiB; sensors cap it, engines never truncate.
- Join keys (`cert.sha256`, `ssh.hostkey.sha256`, `snmp.engineid`) identify one machine. Rules rarely read them;
  P3 adds the list of values that look unique but are not.

### Extracting fields from HTTP

Sensors that hold an HTTP response can let the engine extract fields (`ExtractHTTP` / `extract_http` /
`Http.Extract`). For prefix `P` (empty for the service's page, `path:<p>.` for a probe):

1. Each header adds `P header:<lower-case name>` = the value trimmed. A `Set-Cookie` value's part before the first
   `;` is split at its first `=`: the trimmed name (if not empty) goes to `P cookie`, the trimmed value to
   `P cookie:<lower-case name>`. The request's `Cookie` pairs, when the sensor has them, are added the same way.
2. `P status` = the status code; `url` = the final URL (page only). A response with a 3xx status adds the value
   of its first `Location` header, when not empty, as `P location`: the first is where a client goes. (A sensor
   that follows redirects adds the earlier hops' values to `location` itself, since the engine sees only the
   response it is given, and must not add this response's value a second time.)
3. The media type is the first `Content-Type` header's value up to `;`, trimmed and lower-cased; the first header
   decides even when its value is empty. A JavaScript
   response (`application/javascript`, `text/javascript`, `application/x-javascript`, `application/ecmascript`,
   `text/ecmascript`, or a path ending `.js` with no, `text/plain` or `application/octet-stream` type) adds its body
   as `P js` and, for the page, its URL as `script`. `text/css` adds `P css`. Anything else adds `P body`, and for
   the page the HTML fields below; for a probe, only `P title`.
4. HTML fields come from the body with comments removed: each `<!--` up to the next `-->` after it. An unclosed
   `<!--` stays, with what follows it.
   - `title`: the text of the first title element, entities decoded, runs of `[ \t\n\v\f\r]` replaced by one
     space, trimmed; added when not empty. A title element is `<title>`, or `<title`, one of `[\t\n\f\r ]` and
     anything up to the next `>`; its text runs to the next `</title`.
   - each `meta`, `script` and `link` tag, at most 128 of each. A tag is `<`, the name, then `>` or `/>`, or one of
     `[\t\n\f\r ]` and attribute text up to the first `>` outside quotes. In attribute text a `"` or `'` opens a
     string that ends at the next same quote. A tag whose string never closes, or that no `>` ends, is not a tag:
     the scan goes on from the character after its `<`, so a tag written inside it is still read. Attributes are
     matched in the attribute text with
     ``([A-Za-z_:][-A-Za-z0-9_:.]*)(?:[\t\n\f\r ]*=[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r "'=<>`]+)))?``;
     names are lower-cased and the first occurrence of a name wins.
     - `meta`: key = `name`, else `property`, else `http-equiv`; skipped without a key or without a `content`
       attribute; adds `meta:<key lower-cased>` = `content`, entities decoded.
     - `script`: a non-empty `src`, entities decoded, adds `script`.
     - `link`: a non-empty `href` whose `rel` (lower-cased, white space collapsed) contains the word `stylesheet`,
       `preload` or `modulepreload` adds `link`, entities decoded.

   Tag names (`title`, `meta`, `script`, `link`) match in either case, ASCII letters only. Meta keys and meta,
   script and link values are single-line values (CR and LF become spaces, then trimmed).

   This is text scanning, not an HTML parser: a tag written inside a script's text is read too. The engines agree
   on it exactly, which is the point. The comment, title and tag rules are the languages of the patterns
   `(?s)<!--.*?-->`, `(?is)<title(?:[\t\n\f\r ][^>]*)?>(.*?)</title` and
   `(?i)<(meta|script|link)([\t\n\f\r ](?:[^>"']|"[^"]*"|'[^']*')*)?/?>` with ASCII-only case, and each engine's
   tests compare its scanner with them. An engine must not run them as patterns over a page: a backtracking engine
   takes quadratic time on a page of unclosed comments, titles or tags (about 40 seconds for 80 KB). The scanners
   are linear: the tag scanner remembers the quotes from which a tag cannot close, so a failed tag is not read
   again.
5. Entities decoded: `&amp;` `&lt;` `&gt;` `&quot;` `&apos;` `&nbsp;` (U+00A0) and numeric references (`&#NN;`,
   `&#xHH;`); an invalid number becomes U+FFFD. Other named entities stay as written.
6. *Trimmed* means ASCII white space only (space, tab, LF, VT, FF, CR): Go, .NET and Python disagree about the
   rest.

## 5. Regular expressions: the portable dialect

Patterns must mean the same thing in Go's RE2, .NET and Python's `re`. `tephra lint` enforces this:

- ASCII only. Write a Latin-1 character as `\xHH` (all three read it as that code point).
- No `\d \D \w \W \s \S`: .NET and Python match Unicode with them. Write `[0-9]`, `[0-9A-Za-z_]`,
  `[\t\n\f\r ]`.
- `\b` and `\B` are allowed outside classes; every engine treats them as ASCII word boundaries (Python compiles
  with `re.ASCII`, the .NET engine rewrites them as ASCII lookarounds).
- Named groups only as `(?P<name>...)` (the .NET engine rewrites them), each name once; a group other than `v` must
  be used by the version template; conditions capture nothing.
- Inline flags only `i`, `m`, `s`, and global ones only at the very start (`(?i)...`); scoped groups such as
  `(?s:.)` are fine.
- Not allowed: lookaround, backreferences, atomic groups and possessive quantifiers (RE2 lacks them), `\A \z \Z`,
  `\Q...\E`, `\p{..}`, POSIX classes, `\x{...}`, `{,n}`, `-[` inside a class (.NET class subtraction), `\b` inside a
  class, repeat counts above 1000.
- `$` is the very end of the value, unless `(?m)` starts the pattern (then it is also the end of each line). Go
  reads it so; the Python engine compiles such a `$` as `\Z` and the .NET engine as `\z`, because their own `$` also
  matches before a final newline. On a multi-line field a `$` needs `(?m)` all the same (lint): a body rarely ends
  where a pattern wants it to. `(?m)` only as a global flag: a scoped `(?m:...)` is not allowed.
- No `\xHH` above `7F` under `(?i)`: Go and .NET fold Latin-1 letters, Python does not.
- No nested quantifiers whose body can match the same text several ways (`(a+)+`, `(?:a*b*)*`): RE2 runs in linear
  time, .NET and Python backtrack. Lint rejects these; the timing check below catches the slower shapes it cannot
  see. A body with a mandatory single character at its top level, as in
  `(?:\.[0-9]+)+`, is fine.
- A pattern must not match the empty string (omit `match` to test presence) or start with `.*`.

Matching is leftmost-first search (not anchored unless the pattern says so).

`(?i)` ignores the case of ASCII letters only. Python does that by itself (`re.ASCII`). Go and .NET would also fold
a few other letters onto ASCII ones (U+212A KELVIN SIGN onto `k`, U+017F LONG S onto `s`, and in .NET U+0130 and
U+0131 onto `i`), and what a host sends is not ours to keep free of them. So those engines match on a copy of the
value in which these letters are replaced by characters of the same length that fold onto nothing (Go: U+FFFD and
U+0180; .NET: U+FFFD), and read what a pattern captured from the value itself. A pattern is ASCII, so it cannot
tell the copy from the value in any other way.

One residual difference remains, kept out of rules and fixtures: .NET counts a character outside the Basic
Multilingual Plane as two for `.` and for repetition counts.

The .NET engine stops a match after 200 ms. A match that times out counts as no match, and a condition that
times out without a match fails its rule, `not` or not. `Library.Match(o, includeUnverified, out timeouts)` gives
the number of timeouts: above zero, a detection may be missing, and the sensor records the observation as
incomplete. Go's engine is linear and needs no limit. Python's has none, so the patterns themselves must
not be slow: `tools/timing/check.py` (CI) searches every pattern, as the Python engine compiles it, on values built
from the pattern to make a backtracking engine work hard, at 2, 16 and 64 KiB, and fails a pattern that takes
longer than 0.5 s at 64 KiB (a linear pattern takes milliseconds). A repeat that scans for a later literal gets an
upper limit (`<input[^>]{1,512}name="..."`, not `[^>]+`), and two neighbouring repeats must not accept the same
characters (`[0-9]+[^<]*` reads a run of digits in every possible split).

## 6. Matching

For an observation and options (`include_unverified`, default false):

1. Rules run in library order (products by ID, rules as written). A rule is skipped when it is `unverified` and
   the option is off, when it has `ports` and the observation's port is not one of them, or when its field is
   absent.
2. The rule tries each value of its field in order. With a `prefilter`, a value that holds none of its literals
   (after folding, section 10) is skipped; with `decode: base64` a value that does not decode is skipped. The first
   value the pattern matches (or the first value at all, for a rule without `match`) decides: the rule fires if its
   conditions hold, and otherwise does not fire.
3. A fired rule gives a version from its template (section 8); a version-only rule that gives none is dropped.
4. Per product: a product with a fired detection rule is *detected*; its confidence is the highest of those rules'
   confidences. Version-only hits alone detect nothing.
5. Implications, to a fixed point: each detected product's `implies` adds the target as *implied* when it is not
   detected; an implied product's confidence is the highest of the products that imply it. An implied product
   keeps the version-only hits it had, so it can carry a version.
6. Then, all against the same set: a product whose `requires` names a product not in the set is removed, and every
   product an `excludes` names is removed.
7. Each remaining product gives one detection: `product`, `version`, `version_conflict`, `confidence`, `implied`,
   `cpe` (each stem with the version, section 8; without a version when `version_conflict` is set, because two
   sources of the same rank disagree and a wrong version makes a wrong vulnerability match), `roles` (the product's and its fired rules', sorted), `tags`
   (sorted), `rules` (the IDs of every rule that contributed, sorted), and `evidence` (text, not compared across
   engines). Detections are sorted by product ID; lists are sorted by byte order.

## 7. Base64

`decode: base64` (n8n's release in a base64 meta tag): the value is trimmed; it must be non-empty, at most 65,536
characters, and only `A-Z a-z 0-9 + / - _ =`. `-` and `_` become `+` and `/`, trailing `=` is dropped, a length of
1 modulo 4 is rejected, and the rest must decode to valid UTF-8. A rule with `decode` has no prefilter.

## 8. Versions

- A template is literal text and `{group}` references, optionally `{group|int}` (leading zeros removed; `06` -> `6`,
  `00` -> `0`). A group that did not take part gives the empty string. The result is trimmed.
- Full stops at the end of a version are dropped (`9.0.1.` at the end of a sentence is `9.0.1`). A version must
  then match `^[0-9][0-9A-Za-z.+_~()-]{0,63}$` (parentheses for Cisco IOS releases such as `15.2(7)E8`).
  Anything else is dropped; the detection stands without it.
- A template without a reference is a version written into the rule (a favicon's `2.0+`).
- Each hit has a rank: 3 for a version captured by a detection rule, 2 for one captured by a version-only rule,
  1 for one written into a rule. The product's version is the highest rank, then the most components (split on
  `. - _ + ~`), then the longest, then the greatest in byte order. Then any version of any rank that *refines* the
  choice (the choice followed by a separator and more: `11` -> `11.4.14`) replaces it, the most specific first.
  `version_conflict` is true when another version of the chosen rank does not agree with the result (is not the
  result or a prefix it refines).
- CPE names: `<stem>:<version>:*:*:*:*:*:*:*` with every character other than `A-Z a-z 0-9 . _ -` escaped with a
  backslash; no version gives `*`.

## 9. Basis and evidence

Every rule records the kind of evidence behind it (`spec/vocabulary.json` `basis`): `lab` (seen in a running copy;
the capture is named), `source` (the product's own code or templates), `npm` (the published package files), `docs`
(vendor documentation, RFCs, IANA), `field` (Geophone's field test), `capture` (a sanitised capture), `observed`
(a production service the vendor operates, fetched with a plain request), and `unrecorded` for rules whose
evidence was not recorded per rule: Hinterland's built-in pack, and the Geophone rules that came with only the
technology's kind of evidence and fire on no conformance case. An `unrecorded` rule is replaced by a rewrite (`CLEAN-ROOM.md`, "Leaving `unrecorded`"), not relabelled, when it is
next checked. `CLEAN-ROOM.md` says what may and may not serve as evidence.

`tephra lint` holds the record to its word:

- Evidence for `lab`, `source`, `npm` and `observed` names something a reader can open: a URL or host, an image
  digest, a commit, a file, a version, a dated capture or a conformance case. `docs` evidence without a URL is a
  warning.
- Evidence that names a conformance case names one that exists and that the rule fires on.
- A rule of any basis but `unrecorded` has an example or fires on a conformance case. `data/uncovered.json` lists
  the rules that had neither on 2026-12-15; the list only gets shorter.
- An `unrecorded` rule that is a single pattern on `title` or `body`, with no condition and not anchored at both
  ends, has a confidence of at most 60.

## 10. Prefilter

The build parses each pattern with Go's `regexp/syntax` and writes `prefilter`: folded literals of which every
match must contain at least one (each at least 3 ASCII characters; Geophone's algorithm). Engines fold the value
the same way and skip the pattern when none is a substring. Folding maps `A-Z` to `a-z`, and U+212A (Kelvin sign)
to `k`, U+017F (long s) to `s`, U+0130 and U+0131 to `i`, so the prefilter can only be more permissive than any
engine's case-insensitive matching. It changes speed, never results; the conformance runners check that by running
every case with the prefilter on and off.

## 11. Compatibility

- Adding products or rules, or optional fields to the format, keeps `tephra/1`. Engines ignore fields they do not
  know, so a newer library still loads in an older engine; `tephra build` and `lint` reject unknown fields in
  `data/`. A new field that changes which products are detected needs engine support in all three engines and a
  conformance case, in the same pull request.
- Changing what an existing field means, or the matching rules above, is `tephra/2`. Engines read one format.
  A fix that makes the engines agree where they differed, or keep to what this document already said, stays
  `tephra/1`: the end-of-value `$`, ASCII-only `(?i)` and tag names, single-line values without line breaks, the
  first `Content-Type`, and `location` from a 3xx response (2026-12) changed results only on input the engines
  read differently before.
- A library that is damaged does not load, in any engine: no products, a `null` product, rule or condition, a
  value of the wrong type, a product or rule ID used twice, or (Go) data after the library.
- The vocabulary grows by pull request: a new field, role, tag or category is added to `spec/vocabulary.json`
  with the first rule that uses it.
