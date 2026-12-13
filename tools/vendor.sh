#!/usr/bin/env bash
# Copies the Tephra library and the engines a consumer needs from a Tephra checkout at a tag into one directory of
# the consumer, with their lines of Tephra's SHA256SUMS and a VENDORED.txt naming the tag and commit
# (docs/VENDORING.md). Vendor only from a tephra-v* tag.
#
#   tools/vendor.sh <tephra-checkout> <tag> <dest-dir> <go|python|dotnet>...
#
# dest-dir receives tephra.json, the engine files (flat), SHA256SUMS, VENDORED.txt and check_vendored.py, which the
# consumer runs in CI:  python3 <dest-dir>/check_vendored.py <dest-dir>
set -euo pipefail
T=${1:?Tephra checkout}; REF=${2:?tag}; DEST=${3:?destination directory}; shift 3
[ $# -gt 0 ] || { echo "name at least one engine: go, python or dotnet" >&2; exit 2; }
[ -f "$T/SHA256SUMS" ] || { echo "no SHA256SUMS in $T" >&2; exit 1; }
commit=$(git -C "$T" rev-parse --short=12 "$REF^{commit}")
head=$(git -C "$T" rev-parse --short=12 HEAD)
[ "$commit" = "$head" ] || { echo "$T is at $head, not $REF ($commit): check out the tag first" >&2; exit 1; }
(cd "$T" && sha256sum -c --quiet SHA256SUMS)
files=(dist/tephra.json)
for e in "$@"; do
  case "$e" in
    go) files+=(tephra/tephra.go tephra/extract.go) ;;
    python) files+=(python/tephra.py) ;;
    dotnet) files+=(dotnet/Tephra.cs dotnet/Tephra.ps1) ;;
    *) echo "unknown engine $e (go, python, dotnet)" >&2; exit 2 ;;
  esac
done
mkdir -p "$DEST"
rm -f "$DEST/SHA256SUMS"
for f in "${files[@]}"; do
  cp "$T/$f" "$DEST/$(basename "$f")"
  line=$(grep -E "  $f\$" "$T/SHA256SUMS") || { echo "$f is not in $T/SHA256SUMS" >&2; exit 1; }
  echo "${line%%  *}  $(basename "$f")" >> "$DEST/SHA256SUMS"
done
cp "$T/tools/check_vendored.py" "$DEST/check_vendored.py"
version=$(cat "$T/VERSION")
cat > "$DEST/VENDORED.txt" <<TXT
Vendored from benheise/Tephra at $REF (commit $commit), library version $version, engines: $*.
Files and checksums are Tephra's own (SHA256SUMS lists their lines of Tephra's SHA256SUMS). Do not edit them here:
change them in Tephra, tag a tephra-v* release and vendor again with Tephra's tools/vendor.sh.
check_vendored.py (run it in CI) fails when a file differs from SHA256SUMS or the versions disagree.
TXT
python3 "$DEST/check_vendored.py" "$DEST"
