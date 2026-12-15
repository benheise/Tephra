# Vendoring Tephra into a tool

Consumers keep a checksummed copy of the library and their engine, the way they vendor `tideline-schemas`. Nothing
is fetched at run time and no package manager is involved, so Hinterland stays install-free and Craton keeps its
no-third-party-module rule (Tephra is first-party and its Go engine uses the standard library only).

## Vendoring

From a clean Tephra checkout at a `tephra-v*` tag (Ben creates tags; `git tag -l 'tephra-v*'` lists them). `TAG`
below is the tag's name, for example `tephra-v1.1.1`:

```sh
git -C ../Tephra checkout "$TAG"
../Tephra/tools/vendor.sh ../Tephra "$TAG" internal/tephra go        # Craton, Geophone, Tideline
../Tephra/tools/vendor.sh ../Tephra "$TAG" third_party/tephra python  # Outcrop
../Tephra/tools/vendor.sh ../Tephra "$TAG" vendor/tephra dotnet       # Hinterland
```

The destination receives `tephra.json`, the engine files (flat), `SHA256SUMS` (their lines of Tephra's
`SHA256SUMS`), `VENDORED.txt` (tag, commit, library version, the library's SHA-256, engines) and
`check_vendored.py`.

`vendor.sh` refuses a name that is not a `tephra-v*` tag, a checkout that is not at the tag, and a checkout whose
library, engine files, `SHA256SUMS` or `check_vendored.py` differ from the tag's. The library version alone does
not identify a release (several tags can carry one version): the tag, the commit and the library's SHA-256 in
`VENDORED.txt` do.

| Engine | Files | Notes |
|---|---|---|
| `go` | `tephra.go`, `extract.go` | package `tephra`; import it from where you vendored it |
| `python` | `tephra.py` | Python 3.8+, standard library; `import tephra` |
| `dotnet` | `Tephra.cs`, `Tephra.ps1` | C# 5; Hinterland embeds `Tephra.cs` in its build (a C# here-string, like `engine.cs`) |

Vendor only from a tag: a branch can carry library or engine changes that are not released together.

## Checking in CI

```sh
python3 internal/tephra/check_vendored.py internal/tephra
```

It fails when a file differs from `SHA256SUMS`, a Tephra file is present but unlisted, `VENDORED.txt` is missing,
the version or the library checksum it names is not that of `tephra.json`, or the copy was vendored from a commit
that is not a release tag.

That shows the copy has not changed since it was vendored. It cannot show the copy is what the tag holds, because
the checksums travel with the files. `--tephra <checkout at the same tag>` does: it checks the copy against that
checkout's `SHA256SUMS`. Run it in each consumer's CI (it needs a checkout of Tephra at the tag `VENDORED.txt`
names), which also keeps every tool on identical files.

## Using the engine

```go
lib, err := tephra.Load("internal/tephra/tephra.json")   // or tephra.Parse(bytes.NewReader(embedded))
obs := &tephra.Observation{Port: 443, Fields: map[string][]string{}}
tephra.ExtractHTTP(obs, "", &tephra.HTTPResponse{URL: u, Status: 200, Headers: hdrs, Body: body})
for _, d := range lib.Match(obs, tephra.Options{}) { ... }    // d.Product, d.Version, d.CPE, d.Roles, d.Rules
```

```python
lib = tephra.load("third_party/tephra/tephra.json")
obs = tephra.Observation(port=443)
tephra.extract_http(obs, "", {"url": u, "status": 200, "headers": [["Server", "nginx"]], "body": body})
lib.match(obs)
```

```powershell
. .\vendor\tephra\Tephra.ps1
$lib = Import-TephraLibrary -Path .\vendor\tephra\tephra.json
$obs = New-TephraObservation -Port 443
Add-TephraHttpResponse -Observation $obs -Url $u -Status 200 -Headers @(,@('Server', 'nginx')) -Body $body
Invoke-TephraMatch -Library $lib -Observation $obs
```

A sensor that already has its own fields (Hinterland's observation dictionary, Outcrop's TSV columns) maps them to
the field names in `spec/vocabulary.json` instead of extracting again; `docs/SPEC.md`, section 4, gives the exact
form of each.

## Moving a tool onto Tephra

Follow the handoff brief's rule for every removal: run old and new side by side on the lab and on stored history;
every CPE-bearing detection the old data produced must come from Tephra or be listed as accepted for removal with a
reason (Ben signs off the list); only then delete the old data. Each product's `legacy` field maps the tool's old
names and IDs to Tephra's (`legacy.geophone`, `legacy.hinterland`, each rule's `legacy` IDs).
