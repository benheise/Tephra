"""Tephra engine for Python (standard library only; Python 3.8 or later).

Loads a built Tephra library (dist/tephra.json), extracts fields from HTTP responses and matches observations
the way the reference Go engine does (docs/SPEC.md). Outcrop embeds or vendors this file; the conformance suite
(python/test_tephra.py) checks it gives the Go engine's detections for every case in conformance/.

    import tephra
    lib = tephra.load("tephra.json")
    obs = tephra.Observation(port=443)
    tephra.extract_http(obs, "", {"url": url, "status": 200, "headers": [["Server", "nginx/1.25.3"]], "body": html})
    for d in lib.match(obs):
        print(d["product"], d["version"], d["cpe"])
"""
import base64
import binascii
import json
import re

FORMAT = "tephra/1"
DEFAULT_CONFIDENCE = 85
MAX_TAGS = 128

__all__ = ["FORMAT", "Library", "Observation", "load", "loads", "extract_http", "html_fields", "decode_entities",
           "fold", "decode_base64", "cpe_with_version", "valid_version", "trim", "single_line", "strip_comments",
           "find_title", "scan_tags"]

_WS = " \t\n\v\f\r"
_VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_~()-]{0,63}$", re.ASCII)
_TPL = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?:\|([a-z]+))?\}", re.ASCII)
_SEP = ".-_+~"

# Extraction (docs/SPEC.md, "Extracting fields from HTTP"), the same as the Go engine's. Comments, the title and
# the tags are found by the scanners below in time linear in the page; these patterns only find a literal, or run on
# one tag's attributes or one value. (`re` backtracks: as whole-page patterns they took quadratic time on a page of
# unclosed comments or tags.) With re.ASCII, (?i) ignores the case of ASCII letters only.
_TITLE_OPEN = re.compile(r"<title", re.ASCII | re.IGNORECASE)
_TITLE_CLOSE = re.compile(r"</title", re.ASCII | re.IGNORECASE)
_TAG_OPEN = re.compile(r"<(meta|script|link)", re.ASCII | re.IGNORECASE)
_SPECIAL = re.compile(r"""[>"']""")
_SP = "\t\n\f\r "
_MFLAG = re.compile(r"\(\?[is]*m[is]*\)")
_ATTR = re.compile(r"""([A-Za-z_:][-A-Za-z0-9_:.]*)(?:[\t\n\f\r ]*=[\t\n\f\r ]*(?:"([^"]*)"|'([^']*)'|([^\t\n\f\r "'=<>`]+)))?""", re.ASCII)
_ENTITY = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|amp|lt|gt|quot|apos|nbsp);", re.ASCII)
_SPACE = re.compile(r"[ \t\n\v\f\r]+", re.ASCII)
_NAMED = {"&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'", "&nbsp;": " "}
_JS_TYPES = {"application/javascript", "text/javascript", "application/x-javascript", "application/ecmascript",
             "text/ecmascript"}
_B64 = re.compile(r"^[A-Za-z0-9+/=_-]+$", re.ASCII)
_FOLD = {0x212A: "k", 0x017F: "s", 0x0130: "i", 0x0131: "i"}


def trim(s):
    """Remove ASCII white space from both ends (the engines agree on no other white space)."""
    return s.strip(_WS)


def single_line(s):
    """The value of a single-line field: each CR and LF becomes a space, then the value is trimmed."""
    if "\r" in s or "\n" in s:
        s = s.replace("\r", " ").replace("\n", " ")
    return s.strip(_WS)


def _pattern(p):
    """A pattern of the portable dialect as `re` reads it: `$` means the very end of the value, as in Go, unless
    the pattern starts with a global (?m). (`re` would also match before a final newline.)"""
    if "$" not in p or _MFLAG.match(p):
        return p
    out, i, in_class, first = [], 0, False, False
    while i < len(p):
        c = p[i]
        if c == "\\" and i + 1 < len(p):
            out.append(p[i:i + 2])
            i += 2
            first = False
            continue
        if in_class:
            if c == "]" and not first:
                in_class = False
            out.append(c)
            first = False
        elif c == "[":
            in_class, first = True, True
            out.append(c)
            if i + 1 < len(p) and p[i + 1] == "^":
                out.append("^")
                i += 1
        else:
            out.append("\\Z" if c == "$" else c)
        i += 1
    return "".join(out)


def valid_version(s):
    return bool(_VERSION.match(s))


def fold(s):
    """Lower-case for the literal prefilter: ASCII letters and the letters that case-fold onto them."""
    if s.isascii():
        return s.lower()
    out = []
    for ch in s:
        o = ord(ch)
        if 65 <= o <= 90:
            out.append(chr(o + 32))
        elif o in _FOLD:
            out.append(_FOLD[o])
        else:
            out.append(ch)
    return "".join(out)


def decode_base64(v):
    """UTF-8 text of a base64 value (standard or URL alphabet, padding optional), or None."""
    t = trim(v)
    if not t or len(t) > 65536 or not _B64.match(t):
        return None
    t = t.replace("-", "+").replace("_", "/").rstrip("=")
    if len(t) % 4 == 1:
        return None
    try:
        b = base64.b64decode(t + "=" * (-len(t) % 4), validate=True)
        return b.decode("utf-8", "strict")
    except (binascii.Error, ValueError):
        return None


def cpe_with_version(stem, version):
    if not version:
        return stem + ":*:*:*:*:*:*:*:*"
    v = "".join(ch if (ch.isascii() and (ch.isalnum() or ch in "._-")) else "\\" + ch for ch in version)
    return stem + ":" + v + ":*:*:*:*:*:*:*"


def _parts(v):
    return len([x for x in re.split(r"[.\-_+~]", v) if x])


def _better(a, b):
    if not b:
        return True
    pa, pb = _parts(a), _parts(b)
    if pa != pb:
        return pa > pb
    if len(a) != len(b):
        return len(a) > len(b)
    return a > b


def _refines(a, b):
    return len(a) > len(b) + 1 and a.startswith(b) and a[len(b)] in _SEP


class _Rule:
    __slots__ = ("id", "product", "field", "re", "conds", "ports", "b64", "tpl", "fixed", "version_only",
                 "confidence", "roles", "tags", "unverified", "prefilter", "raw")

    def __init__(self, d, product):
        self.raw = d
        self.id = _typed(d, "id", str, "a rule of %s" % product["id"], required=True)
        self.product = product
        where = "rule %s" % self.id
        self.field = _typed(d, "field", str, where, required=True)
        m = _typed(d, "match", str, where) or ""
        self.re = re.compile(_pattern(m), re.ASCII) if m else None
        self.conds = []
        for c in _typed(d, "and", list, where) or []:
            if not isinstance(c, dict):
                raise ValueError("%s: a condition is not an object" % where)
            cm = _typed(c, "match", str, where) or ""
            self.conds.append((_typed(c, "field", str, where, required=True),
                               re.compile(_pattern(cm), re.ASCII) if cm else None, bool(_typed(c, "not", bool, where))))
        self.ports = _typed(d, "ports", list, where) or []
        if any(type(x) is not int for x in self.ports):
            raise ValueError("%s: ports must be numbers" % where)
        for k, t in (("decode", str), ("version", str), ("version_only", bool), ("confidence", int), ("roles", list),
                     ("tags", list), ("unverified", bool), ("prefilter", list)):
            _typed(d, k, t, where)
        dec = d.get("decode", "")
        if dec not in ("", "base64"):
            raise ValueError("rule %s: unknown decode %r" % (self.id, dec))
        self.b64 = dec == "base64"
        tpl = d.get("version", "")
        if not tpl and self.re is not None and "v" in self.re.groupindex:
            tpl = "{v}"
        self.tpl = _parse_template(tpl, self)
        self.fixed = bool(tpl) and "{" not in tpl
        self.version_only = bool(d.get("version_only"))
        self.confidence = d.get("confidence", 0) or 0
        self.roles = d.get("roles", [])
        self.tags = d.get("tags", [])
        self.unverified = bool(d.get("unverified"))
        self.prefilter = d.get("prefilter") or []

    def expand(self, m):
        out = []
        for lit, group, flt in self.tpl:
            if group is None:
                out.append(lit)
                continue
            v = (m.group(group) if m is not None else None) or ""
            if flt == "int":
                v = v.lstrip("0") or ("0" if v else "")
            out.append(v)
        return trim("".join(out))

    def fire(self, obs, folded):
        """(fired, version, evidence) for one observation."""
        vals = obs.fields.get(self.field)
        if vals is None:
            return False, "", ""
        for i, v in enumerate(vals):
            m = None
            text = v
            if self.re is not None:
                if self.b64:
                    text = decode_base64(v)
                    if text is None:
                        continue
                elif Library.use_prefilter and self.prefilter:
                    f = folded.get(self.field)
                    if f is None:
                        f = [None] * len(vals)
                        folded[self.field] = f
                    if f[i] is None:
                        f[i] = fold(vals[i])
                    if not any(lit in f[i] for lit in self.prefilter):
                        continue
                m = self.re.search(text)
                if m is None:
                    continue
            if not self.conds_ok(obs):
                return False, "", ""
            ver = ""
            if self.re is not None:
                ver = self.expand(m)
            elif self.fixed:
                ver = self.expand(None)
            ver = ver.rstrip(".")  # "9.0.1." at the end of a sentence is 9.0.1
            if ver and not valid_version(ver):
                ver = ""
            ev = m.group(0) if m is not None else text
            return True, ver, self.field + "=" + ev[:120]
        return False, "", ""

    def conds_ok(self, obs):
        for field, rx, neg in self.conds:
            hit = any(rx is None or rx.search(v) for v in obs.fields.get(field, []))
            if hit == neg:
                return False
        return True


def _typed(d, key, typ, where, required=False):
    """d[key] when it has the type the format gives it; a wrong type, or a missing required key, is an error (the
    Go engine's decoder rejects the same libraries)."""
    v = d.get(key)
    if v is None:
        if required:
            raise ValueError("%s has no %s" % (where, key))
        return None
    if type(v) is not typ or (required and not v):
        raise ValueError("%s: %s must be %s" % (where, key, {str: "a non-empty string" if required else "a string", list: "a list",
                                                             bool: "true or false", int: "a number", dict: "an object"}[typ]))
    return v


def _parse_template(t, rule):
    out = []
    last = 0
    for m in _TPL.finditer(t):
        if m.start() > last:
            out.append((t[last:m.start()], None, None))
        if m.group(2) not in (None, "int"):
            raise ValueError("rule %s: unknown template filter %r" % (rule.id, m.group(2)))
        g = m.group(1)
        if rule.re is None or g not in rule.re.groupindex:
            raise ValueError("rule %s: version template names group %r, which the match does not have" % (rule.id, g))
        out.append(("", g, m.group(2)))
        last = m.end()
    if last < len(t):
        out.append((t[last:], None, None))
    for lit, _, _ in out:
        if "{" in lit or "}" in lit:
            raise ValueError("rule %s: bad version template %r" % (rule.id, t))
    return out


class Observation:
    """Named fields (docs/SPEC.md, "Fields") and the port of one service."""
    __slots__ = ("port", "fields")

    def __init__(self, port=0, fields=None):
        self.port = port or 0
        self.fields = {k: list(v) for k, v in (fields or {}).items()}

    def add(self, k, v):
        self.fields.setdefault(k, []).append(v)


class Library:
    use_prefilter = True

    def __init__(self, data):
        if data.get("format") != FORMAT:
            raise ValueError("library format %r, this engine reads %r" % (data.get("format"), FORMAT))
        self.version = data.get("version", "")
        self.products = {}
        self.rules = []
        products = _typed(data, "products", list, "the library")
        if not products:
            raise ValueError("the library has no products")
        ids = set()
        for p in products:
            if not isinstance(p, dict):
                raise ValueError("a product is not an object")
            pid = _typed(p, "id", str, "a product", required=True)
            if pid in self.products:
                raise ValueError("duplicate product %r" % pid)
            self.products[pid] = p
            for k in ("implies", "excludes", "requires", "roles", "cpe"):
                _typed(p, k, list, "product %s" % pid)
            for r in _typed(p, "rules", list, "product %s" % pid) or []:
                if not isinstance(r, dict):
                    raise ValueError("a rule of %s is not an object" % pid)
                rule = _Rule(r, p)
                if rule.id in ids:
                    raise ValueError("duplicate rule %r" % rule.id)
                ids.add(rule.id)
                self.rules.append(rule)
        for p in self.products.values():
            for k in ("implies", "excludes", "requires"):
                for q in p.get(k, []):
                    if q not in self.products:
                        raise ValueError("%s links to unknown product %r" % (p["id"], q))

    def match(self, obs, include_unverified=False):
        """Detections for one observation, sorted by product id (docs/SPEC.md, "Matching")."""
        folded = {}
        hits = {}
        for r in self.rules:
            if r.unverified and not include_unverified:
                continue
            if r.ports and obs.port not in r.ports:
                continue
            ok, ver, ev = r.fire(obs, folded)
            if not ok:
                continue
            if r.version_only and not ver:
                continue
            if not ver:
                rank = 0
            elif r.fixed:
                rank = 1
            elif r.version_only:
                rank = 2
            else:
                rank = 3
            conf = 0 if r.version_only else (r.confidence or DEFAULT_CONFIDENCE)
            hits.setdefault(r.product["id"], []).append((r, ver, rank, conf, ev))
        return self._aggregate(hits)

    def _aggregate(self, hits):
        det = {}
        for pid, hs in hits.items():
            explicit = [h for h in hs if not h[0].version_only]
            if explicit:
                det[pid] = {"explicit": True, "conf": max(h[3] for h in explicit), "hits": hs}
        changed = True
        while changed:
            changed = False
            for pid in sorted(det):
                a = det[pid]
                for q in self.products[pid].get("implies", []):
                    b = det.get(q)
                    if b is None:
                        b = det[q] = {"explicit": False, "conf": 0, "hits": hits.get(q, [])}
                        changed = True
                    if not b["explicit"] and a["conf"] > b["conf"]:
                        b["conf"] = a["conf"]
                        changed = True
        drop = set()
        for pid, a in det.items():
            p = self.products[pid]
            if any(q not in det for q in p.get("requires", [])):
                drop.add(pid)
            drop.update(p.get("excludes", []))
        out = []
        for pid in sorted(det):
            if pid in drop:
                continue
            a, p = det[pid], self.products[pid]
            version, conflict = _pick_version(a["hits"])
            roles, tags, ids = set(p.get("roles", [])), set(), set()
            ev = []
            for r, ver, rank, conf, e in a["hits"]:
                ids.add(r.id)
                roles.update(r.roles)
                tags.update(r.tags)
                ev.append(r.id + " " + e)
            out.append({
                "product": pid, "version": version, "version_conflict": conflict, "confidence": a["conf"],
                "implied": not a["explicit"],
                # on a conflict the CPE names the product, not a version
                "cpe": [cpe_with_version(c, "" if conflict else version) for c in p.get("cpe", [])],
                "roles": sorted(roles), "tags": sorted(tags), "rules": sorted(ids), "evidence": ev,
            })
        return out

    def test_examples(self):
        """Run every rule's examples; returns the failures."""
        out = []
        for r in self.rules:
            for i, ex in enumerate(r.raw.get("examples", [])):
                obs = Observation(fields={r.field: [ex["value"]]})
                conds, r.conds = r.conds, []
                ok, ver, _ = r.fire(obs, {})
                r.conds = conds
                if not ok:
                    out.append("%s example %d: no match" % (r.id, i + 1))
                elif "version" in ex and ver != ex["version"]:
                    out.append("%s example %d: version %r, want %r" % (r.id, i + 1, ver, ex["version"]))
        return out


def _pick_version(hs):
    best, rank = "", 0
    for _, ver, rk, _, _ in hs:
        if not ver:
            continue
        if rk > rank or (rk == rank and _better(ver, best)):
            best, rank = ver, rk
    if not best:
        return "", False
    while True:
        nxt = best
        for _, ver, _, _, _ in hs:
            if ver and _refines(ver, best) and _better(ver, nxt):
                nxt = ver
        if nxt == best:
            break
        best = nxt
    conflict = any(ver and rk == rank and ver != best and not _refines(best, ver) for _, ver, rk, _, _ in hs)
    return best, conflict


def load(path):
    with open(path, encoding="utf-8") as f:
        return Library(json.load(f))


def loads(text):
    return Library(json.loads(text))


# ------------------------------------------------------------------------------------------------ HTTP fields

def decode_entities(s):
    if "&" not in s:
        return s

    def rep(m):
        e = m.group(0)
        if e in _NAMED:
            return _NAMED[e]
        n = int(e[3:-1], 16) if e[2] in "xX" else int(e[2:-1], 10)
        if n <= 0 or n > 0x10FFFF or 0xD800 <= n <= 0xDFFF:
            return "�"
        return chr(n)
    return _ENTITY.sub(rep, s)


def _attrs(s):
    out = {}
    for m in _ATTR.finditer(s or ""):
        k = _lower_ascii(m.group(1))
        if k not in out:
            out[k] = (m.group(2) or "") + (m.group(3) or "") + (m.group(4) or "")
    return out


def _has_attr(s, name):
    return any(_lower_ascii(m.group(1)) == name for m in _ATTR.finditer(s or ""))


def strip_comments(s):
    """Remove each "<!--" up to the next "-->" after it; an unclosed "<!--" stays, with what follows."""
    i = s.find("<!--")
    if i < 0:
        return s
    out, last = [], 0
    while i >= 0:
        end = s.find("-->", i + 4)
        if end < 0:
            break
        out.append(s[last:i])
        last = end + 3
        i = s.find("<!--", last)
    out.append(s[last:])
    return "".join(out)


def find_title(page):
    """The text of the first title element, or None: after "<title>" or "<title", white space and anything up to
    the next ">", the text up to the next "</title"."""
    i, n = 0, len(page)
    while True:
        m = _TITLE_OPEN.search(page, i)
        if m is None:
            return None
        k = m.end()
        if k >= n:
            return None
        if page[k] == ">":
            k += 1
        elif page[k] in _SP:
            k = page.find(">", k)
            if k < 0:
                return None  # no later title can close its tag either
            k += 1
        else:
            i = m.start() + 1
            continue
        e = _TITLE_CLOSE.search(page, k)
        return None if e is None else page[k:e.start()]


def scan_tags(page):
    """Yield (name, attribute text) for every meta, script and link tag of a page, in order. A tag is "<", the name,
    then ">" or "/>", or white space and attribute text up to the first ">" outside quotes; a quote opens a string
    that ends at the next same quote. A tag whose string never closes, or that no ">" ends, is not a tag, and the
    scan goes on from the character after its "<". The scan remembers the quotes from which a tag cannot close, so
    no part of the page is read again for a tag that fails: the time is linear in the page."""
    n = len(page)

    def special(p):
        m = _SPECIAL.search(page, p)
        return n if m is None else m.start()

    fail = None           # fail[q]: attribute text that reaches the quote at q, outside a string, never closes
    start, first = -1, -1  # first: the first of > " ' at or after start, n when there is none
    i = 0
    while True:
        m = _TAG_OPEN.search(page, i)
        if m is None:
            return
        i, k = m.start(), m.end()
        name = _lower_ascii(m.group(1))
        if k >= n:
            return
        c = page[k]
        if c == ">":
            yield name, ""
            i = k + 1
            continue
        if c == "/" and k + 1 < n and page[k + 1] == ">":
            yield name, ""
            i = k + 2
            continue
        if c not in _SP:
            i += 1
            continue
        if start < 0 or k + 1 > first:
            start, first = k + 1, special(k + 1)
        q, end, chain = first, -1, []
        while q < n and not (fail is not None and fail[q]):
            if page[q] == ">":
                end = q
                break
            chain.append(q)
            c = page.find(page[q], q + 1)
            if c < 0:
                break
            q = special(c + 1)
        if end < 0:
            if chain:
                if fail is None:
                    fail = bytearray(n)
                for x in chain:
                    fail[x] = 1
            i += 1
            continue
        yield name, page[k:end]
        i = end + 1


def html_fields(obs, body):
    """Add title, meta, script and link fields of a page."""
    page = strip_comments(body)
    t = find_title(page)
    if t is not None:
        t = trim(_SPACE.sub(" ", decode_entities(t)))
        if t:
            obs.add("title", t)
    n = {}
    for tag, text in scan_tags(page):
        if n.get(tag, 0) >= MAX_TAGS:
            continue
        n[tag] = n.get(tag, 0) + 1
        a = _attrs(text)
        if tag == "meta":
            key = a.get("name") or a.get("property") or a.get("http-equiv") or ""
            if not key or not _has_attr(text, "content"):
                continue
            obs.add("meta:" + _lower_ascii(single_line(decode_entities(key))), single_line(decode_entities(a.get("content", ""))))
        elif tag == "script":
            src = single_line(decode_entities(a.get("src", "")))
            if src:
                obs.add("script", src)
        else:
            rel = " " + _SPACE.sub(" ", _lower_ascii(a.get("rel", ""))) + " "
            href = single_line(decode_entities(a.get("href", "")))
            if href and (" stylesheet " in rel or " preload " in rel or " modulepreload " in rel):
                obs.add("link", href)


def _lower_ascii(s):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _add_header(obs, prefix, name, value):
    k = _lower_ascii(trim(name))
    v = single_line(value)
    obs.add(prefix + "header:" + k, v)
    if k == "set-cookie":
        _add_cookie(obs, prefix, v.split(";", 1)[0])


def _add_cookie(obs, prefix, pair):
    if "=" not in pair:
        return
    name, val = pair.split("=", 1)
    name = trim(name)
    if not name:
        return
    obs.add(prefix + "cookie", name)
    obs.add(prefix + "cookie:" + _lower_ascii(name), trim(val))


def media_type(ct):
    return _lower_ascii(trim(ct.split(";", 1)[0]))


def _is_js(mime, url):
    if mime in _JS_TYPES:
        return True
    path = re.split(r"[?#]", url, maxsplit=1)[0]
    return _lower_ascii(path).endswith(".js") and mime in ("", "text/plain", "application/octet-stream")


def extract_http(obs, prefix, resp):
    """Add the fields of one HTTP response (a dict: url, status, headers [[name, value], ...], body,
    request_cookies). prefix is "" for the service's page or "path:<p>." for a probe response."""
    ct, redirect = None, False
    status = resp.get("status") or 0
    for name, value in resp.get("headers") or []:
        _add_header(obs, prefix, name, value)
        k = _lower_ascii(trim(name))
        if k == "content-type":
            if ct is None:  # the first one decides, even when it is empty
                ct = value
        elif k == "location" and not redirect and 300 <= status <= 399:  # the first one is where a client goes
            redirect = True
            if single_line(value):
                obs.add(prefix + "location", single_line(value))
    for c in resp.get("request_cookies") or []:
        _add_cookie(obs, prefix, c)
    if status > 0:
        obs.add(prefix + "status", str(status))
    url = resp.get("url") or ""
    if url and prefix == "":
        obs.add("url", url)
    body = resp.get("body") or ""
    mime = media_type(ct or "")
    if not body:
        return
    if _is_js(mime, url):
        obs.add(prefix + "js", body)
        if prefix == "" and url:
            obs.add("script", url)
    elif mime == "text/css":
        obs.add(prefix + "css", body)
    else:
        obs.add(prefix + "body", body)
        if prefix == "":
            html_fields(obs, body)
        else:
            sub = Observation()
            html_fields(sub, body)
            if sub.fields.get("title"):
                obs.add(prefix + "title", sub.fields["title"][0])
