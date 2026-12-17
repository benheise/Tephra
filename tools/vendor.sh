#!/usr/bin/env bash
# Copies the Tephra library and the engines a consumer needs from a Tephra checkout at a tag into one directory of
# the consumer, with their lines of Tephra's SHA256SUMS and a VENDORED.txt naming the tag and commit
# (docs/VENDORING.md). It vendors only from a tephra-v* tag, and only files that are exactly the tag's: the checkout
# must be at the tag, and the files and SHA256SUMS it copies must be the ones committed there.
#
#   tools/vendor.sh <tephra-checkout> <tag> <dest-dir> <go|python|dotnet>...
#
# dest-dir receives tephra.json, the engine files (flat), SHA256SUMS, VENDORED.txt and check_vendored.py, which the
# consumer runs in CI:  python3 <dest-dir>/check_vendored.py <dest-dir>
# TEPHRA_VENDOR_UNTAGGED=1 lets any commit stand in for the tag: for Tephra's own CI, which tests this script before a
# tag exists. VENDORED.txt then says so, and a consumer must not ship such a copy.
set -euo pipefail
T=${1:?Tephra checkout}; REF=${2:?tag}; DEST=${3:?destination directory}; shift 3
[ $# -gt 0 ] || { echo "name at least one engine: go, python or dotnet" >&2; exit 2; }
[ -f "$T/SHA256SUMS" ] || { echo "no SHA256SUMS in $T" >&2; exit 1; }
untagged=""
case "$REF" in
  tephra-v*) git -C "$T" rev-parse -q --verify "refs/tags/$REF^{commit}" >/dev/null || { echo "$REF is not a tag in $T" >&2; exit 1; } ;;
  *) [ "${TEPHRA_VENDOR_UNTAGGED:-}" = 1 ] || { echo "$REF is not a tephra-v* tag: vendor only from a release tag" >&2; exit 1; }
     untagged=" UNTAGGED (not a release: do not ship)" ;;
esac
commit=$(git -C "$T" rev-parse --short=12 "$REF^{commit}")
head=$(git -C "$T" rev-parse --short=12 HEAD)
[ "$commit" = "$head" ] || { echo "$T is at $head, not $REF ($commit): check out the tag first" >&2; exit 1; }
files=(dist/tephra.json)
for e in "$@"; do
  case "$e" in
    go) files+=(tephra/tephra.go tephra/extract.go) ;;
    python) files+=(python/tephra.py) ;;
    dotnet) files+=(dotnet/Tephra.cs dotnet/Tephra.ps1) ;;
    *) echo "unknown engine $e (go, python, dotnet)" >&2; exit 2 ;;
  esac
done
# what is copied must be what the tag holds: no local change to the files, to the checksums or to the checker
git -C "$T" diff --quiet "$REF" -- SHA256SUMS tools/check_vendored.py "${files[@]}" ||
  { echo "$T differs from $REF in the files to vendor: use a clean checkout of the tag" >&2; exit 1; }
(cd "$T" && sha256sum -c --quiet SHA256SUMS)
libsum=$(sha256sum "$T/dist/tephra.json"); libsum=${libsum%% *}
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
Vendored from benheise/Tephra at $REF (commit $commit)$untagged, library version $version, engines: $*.
Library sha256: $libsum
Files and checksums are Tephra's own (SHA256SUMS lists their lines of Tephra's SHA256SUMS). Do not edit them here:
change them in Tephra, tag a tephra-v* release and vendor again with Tephra's tools/vendor.sh.
check_vendored.py (run it in CI) fails when a file differs from SHA256SUMS or the versions disagree.
TXT
if [ -n "$untagged" ]; then python3 "$DEST/check_vendored.py" "$DEST" --allow-untagged; else python3 "$DEST/check_vendored.py" "$DEST"; fi
