#!/usr/bin/env python3
"""Write Tideline's observation/1 JSON Schema from spec/vocabulary.json (handoff P1).

observation/1 is the bounded evidence a sensor ships for one service, beside its existing records, so that
Tideline can run the shared engine at normalization and re-fingerprint stored runs when the library changes.
Its field names are exactly Tephra's observation vocabulary; this script keeps the two in step.

  python3 tools/schema/observation.py --out <Tideline checkout>/schemas/schemas/observation.1.json
  python3 tools/schema/observation.py --check <file>      # exit 1 if the file differs from what would be written

The schema follows the tideline-schemas rules (schemas/README.md in benheise/Tideline): $id
urn:tideline:schema:observation/1, x-tideline-schema, x-minor, and "x-status": "draft" until a sensor ships it.
Every property a version lists is required; a field added later carries x-since-minor and is optional.
Standard library only.
"""
import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Caps on shipped evidence. The engine itself takes a body of up to 1 MiB (docs/SPEC.md, section 4); what a sensor
# ships to Tideline is smaller: the rules that need a full page stay on the sensor ("sensor-only").
MULTILINE_MAX = 65536      # characters per value of body, js, css, robots, banner, snmp.sysdescr, path:<p>.body|js|css
MULTILINE_ITEMS = 4        # values per multi-line field
LINE_MAX = 4096            # characters per value of every other field
LINE_ITEMS = 64            # values per field
FIELDS_MAX = 512           # field names per observation

TOKEN = r"[!#$%&'*+.^_`|~0-9a-z-]+"          # a lower-cased HTTP header name (RFC 9110 token)
NAME = r"[^\sA-Z]+"                            # a lower-cased cookie or meta name without white space
PATH = r"/[^\s]*"                              # a probe path as requested


def name_patterns(vocab):
    """(regex, multiline) for every field name the vocabulary allows."""
    exact_single, exact_multi = [], []
    for name, d in vocab["fields"].items():
        if "<" in name:
            continue
        (exact_multi if d.get("multiline") else exact_single).append(re.escape(name))
    pats = [
        ("^(?:%s)$" % "|".join(sorted(exact_single)), False),
        ("^(?:%s)$" % "|".join(sorted(exact_multi)), True),
        ("^header:%s$" % TOKEN, False),
        ("^cookie:%s$" % NAME, False),
        ("^meta:%s$" % NAME, False),
        ("^path:%s\\.(?:status|location|title|cookie|header:%s|cookie:%s)$" % (PATH, TOKEN, NAME), False),
        ("^path:%s\\.(?:body|js|css)$" % PATH, True),
    ]
    return pats


def values(multiline):
    return {"type": "array", "minItems": 1, "maxItems": MULTILINE_ITEMS if multiline else LINE_ITEMS,
            "items": {"type": "string", "maxLength": MULTILINE_MAX if multiline else LINE_MAX}}


def vocabulary_hash(vocab):
    """SHA-256 of the field names and their multi-line flags: changes only when the vocabulary does."""
    import hashlib
    doc = sorted([name, bool(d.get("multiline"))] for name, d in vocab["fields"].items())
    return hashlib.sha256(json.dumps(doc, separators=(",", ":")).encode("utf-8")).hexdigest()


def build(vocab):
    pats = name_patterns(vocab)
    names_any = "|".join("(?:%s)" % p[1:-1] for p, _ in pats)
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:tideline:schema:observation/1",
        "title": "Service observation (fingerprint evidence)",
        "description": (
            "Draft. The bounded evidence a sensor saw for one service, shipped beside its existing records so that "
            "Tideline can run the shared fingerprint engine (Tephra) at normalization and re-fingerprint stored runs "
            "when the library changes. One JSON line per observed service. fields holds named observation fields, "
            "each a list of strings in the order the sensor saw them; the names are exactly Tephra's vocabulary "
            "(docs/SPEC.md section 4, spec/vocabulary.json), written by tools/schema/observation.py in benheise/Tephra. "
            "Multi-line fields (body, js, css, robots, banner, snmp.sysdescr, path:<p>.body|js|css) are capped at "
            "%d characters a value and %d values; every other field at %d characters and %d values. A sensor that cut "
            "a value lists the field in truncated. Join keys (cert.sha256, ssh.hostkey.sha256, snmp.engineid) identify "
            "one machine." % (MULTILINE_MAX, MULTILINE_ITEMS, LINE_MAX, LINE_ITEMS)),
        "x-tideline-schema": "observation/1",
        "x-minor": 0,
        "x-status": "draft",
        "x-producer": "every sensor (Outcrop, Hinterland, Craton, Geophone), beside its own records",
        "x-vocabulary": "Tephra spec/vocabulary.json fields, sha256 %s" % vocabulary_hash(vocab),
        "type": "object",
        "additionalProperties": True,
        "required": ["host", "ip", "port", "scheme", "observed_at", "library", "fields", "truncated"],
        "properties": {
            "host": {"type": "string", "minLength": 1, "maxLength": 253,
                     "description": "the name or address the sensor connected to"},
            "ip": {"type": "string", "maxLength": 45, "description": "the address it connected to; \"\" when unknown"},
            "port": {"type": "integer", "minimum": 0, "maximum": 65535, "description": "0 when unknown"},
            "scheme": {"enum": ["http", "https", "tcp", "udp", ""], "description": "how the service was reached"},
            "observed_at": {"type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$",
                            "description": "when the service answered, RFC 3339 with an offset"},
            "library": {"type": "string", "maxLength": 64,
                        "description": "the Tephra version behind the sensor's own detections in its records; \"\" when it ran none"},
            "fields": {
                "type": "object",
                "maxProperties": FIELDS_MAX,
                "propertyNames": {"pattern": "^(?:%s)$" % names_any},
                "patternProperties": {p: values(m) for p, m in pats},
                "additionalProperties": False,
            },
            "truncated": {"type": "array", "maxItems": FIELDS_MAX, "uniqueItems": True,
                          "items": {"type": "string", "pattern": "^(?:%s)$" % names_any},
                          "description": "fields whose values the sensor cut to the caps"},
        },
    }
    return schema


def render(schema):
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--vocabulary", default=os.path.join(ROOT, "spec", "vocabulary.json"))
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--out")
    g.add_argument("--check")
    a = ap.parse_args(argv)
    vocab = json.load(open(a.vocabulary, encoding="utf-8"))
    text = render(build(vocab))
    if a.check:
        cur = open(a.check, encoding="utf-8").read() if os.path.exists(a.check) else ""
        if cur != text:
            print("%s differs from what spec/vocabulary.json gives; run tools/schema/observation.py --out" % a.check)
            return 1
        print("%s matches spec/vocabulary.json" % a.check)
        return 0
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    open(a.out, "w", encoding="utf-8").write(text)
    print("wrote %s" % a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
