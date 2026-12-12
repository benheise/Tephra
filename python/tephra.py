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
           "fold", "decode_base64", "cpe_with_version", "valid_version", "trim"]

_WS = " \t\n\v\f\r"
_VERSION = re.compile(r"^[0-9][0-9A-Za-z.+_~()-]{0,63}$", re.ASCII)
_TPL = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?:\|([a-z]+))?\}", re.ASCII)
_SEP = ".-_+~"

# extraction patterns: the same as the Go engine's (docs/SPEC.md, "Extracting fields from HTTP")
_COMMENT = re.compile(r"(?s)<!--.*?-->", re.ASCII)
_TITLE = re.compile(r"(?is)<title(?:[\t\n\f\r ][^>]*)?>(.*?)</title", re.ASCII)
_TAG = re.compile(r"""(?i)<(meta|script|link)([\t\n\f\r ](?:[^>"']|"[^"]*"|'[^']*')*)?/?>""", re.ASCII)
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
        self.id = d["id"]
        self.product = product
        self.field = d["field"]
        m = d.get("match", "")
        self.re = re.compile(m, re.ASCII) if m else None
        self.conds = [(c["field"], re.compile(c["match"], re.ASCII) if c.get("match") else None, bool(c.get("not")))
                      for c in d.get("and", [])]
        self.ports = d.get("ports") or []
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
        for p in data["products"]:
            if p["id"] in self.products:
                raise ValueError("duplicate product %r" % p["id"])
            self.products[p["id"]] = p
            for r in p["rules"]:
                self.rules.append(_Rule(r, p))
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
                "implied": not a["explicit"], "cpe": [cpe_with_version(c, version) for c in p.get("cpe", [])],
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


def html_fields(obs, body):
    """Add title, meta, script and link fields of a page."""
    page = _COMMENT.sub("", body)
    m = _TITLE.search(page)
    if m:
        t = trim(_SPACE.sub(" ", decode_entities(m.group(1))))
        if t:
            obs.add("title", t)
    n = {}
    for m in _TAG.finditer(page):
        tag = _lower_ascii(m.group(1))
        if n.get(tag, 0) >= MAX_TAGS:
            continue
        n[tag] = n.get(tag, 0) + 1
        a = _attrs(m.group(2))
        if tag == "meta":
            key = a.get("name") or a.get("property") or a.get("http-equiv") or ""
            if not key or not _has_attr(m.group(2), "content"):
                continue
            obs.add("meta:" + _lower_ascii(decode_entities(key)), decode_entities(a.get("content", "")))
        elif tag == "script":
            if a.get("src"):
                obs.add("script", decode_entities(a["src"]))
        else:
            rel = " " + _SPACE.sub(" ", _lower_ascii(a.get("rel", ""))) + " "
            if a.get("href") and (" stylesheet " in rel or " preload " in rel or " modulepreload " in rel):
                obs.add("link", decode_entities(a["href"]))


def _lower_ascii(s):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _add_header(obs, prefix, name, value):
    k = _lower_ascii(trim(name))
    v = trim(value)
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
    ct = None
    for name, value in resp.get("headers") or []:
        _add_header(obs, prefix, name, value)
        if ct is None and _lower_ascii(trim(name)) == "content-type":
            ct = value
    for c in resp.get("request_cookies") or []:
        _add_cookie(obs, prefix, c)
    status = resp.get("status") or 0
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
