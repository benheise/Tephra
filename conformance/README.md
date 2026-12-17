# Conformance corpus

Every engine (Go `tephra/`, Python `python/tephra.py`, .NET `dotnet/Tephra.cs`) must give exactly the same output
for every case here. The runners:

```sh
go run ./cmd/tephra conformance                    # reference engine; also part of go test
python3 -m unittest discover -s python             # Python
pwsh -NoProfile -File dotnet/Test-Tephra.ps1       # .NET (CI also runs it on Windows PowerShell 5.1)
```

Each runner also runs every case with the prefilter off and fails if anything changes.

## Two suites

| Suite | Library | Cases | What it tests |
|---|---|---|---|
| `cases/` | `dist/tephra.json` | 380 | real responses: Geophone's lab pages (45 products run in containers) and npm excerpts (180 files of permissively licensed packages), 137 Tephra lab captures (`lab-*`), and 18 hand-written cases (`neg-*`, `pos-*`): pages that are no product, look-alikes, and known limits |
| `engine/cases/` | `engine/library.json`, built from `engine/products.json` | 41 | every matching rule in docs/SPEC.md: implications, version ranking and refinement, conflicts, conditions, ports, probes, base64, templates, CPE escaping, ASCII word boundaries, case folding, `$`, redirects, HTML extraction edge cases |

The engine suite has its own small library, so library changes never move it. Rebuild it after editing
`engine/products.json`: `go run ./cmd/tephra build -src conformance/engine/products.json -out conformance/engine/library.json`.

## Case format

```json
{
 "name": "geophone-lab-grafana",
 "source": "where the input came from",
 "notes": "optional",
 "options": {"include_unverified": false},
 "port": 3000,
 "observation": {"field": ["value"]},
 "http": {"url": "...", "status": 200, "headers": [["Name", "value"]], "body": "..."},
 "probes": {"/path": {"status": 200, "headers": [], "body": "..."}},
 "require": {"grafana": "13.0.2"},
 "absent": ["product-id"],
 "extracted": {"title": ["Grafana"]},
 "expect": [{"product": "grafana", "version": "13.0.2", "...": "..."}]
}
```

- Input is `observation` (fields given directly), `http` (the engine extracts the fields) and `probes` (responses to
  fixed paths, extracted under `path:<p>.`), in any combination.
- `require` is what the evidence says: each product must be detected; `""` means presence only, `"*"` any version,
  anything else that exact version. `absent` lists products that must not be detected. These are the human truth.
- `extracted` (fields the engine extracted, without the bulky `body`, `js`, `css` and `robots`) and `expect` (every
  detection, without evidence text) are the reference engine's output. `tephra conformance -update` rewrites them;
  review the diff, since it shows exactly what a rule change does.

## Adding cases

- A lab capture: run the product in the lab, save the response, and add a case with `require` from what the lab
  showed. Hinterland's `vlab.py` recordings and sanitised identify-paths captures (`tools/sanitize-capture.py`) belong
  here once they are sanitised.
- Never add a page captured from a host you do not own, or anything with credentials, cookies' values from real
  sessions, or customer data. No CUI.
- Lab sessions count: replace every session cookie, CSRF token, nonce and key with zeros of the same shape (or
  `redacted` for a cookie) before committing, then run `conformance -update` and check that no detection changed.
  The runner refuses a captured case whose `Set-Cookie` still carries a value.
- A hand-written case says so in `source` ("constructed ..."). Use `absent` for what must not be detected: a
  product's name in running text, a look-alike, a plain page.
- A run with no cases fails: an empty or misplaced corpus is an error, not a pass.
- The corpus is test data and never ships (`.gitattributes`).
