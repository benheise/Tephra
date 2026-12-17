"""Tephra side of the side-by-side run: for each host:port, GET / (same-host redirects, at most 3), /robots.txt and
the probe paths of a policy, with the same plain GETs a sensor makes, then match.
Writes tephra-<label>.json: {target: [{product, version, implied, rules}]}.

What the library detects depends on which paths the sensor asks for, so a score from this scanner is the score of
its policy, not of a tool:

  --policy all         every probe path the library names (identify and version), each followed as far as its rule
                       allows. No tool does this: it is the library's ceiling, and the policy behind every lab
                       score reported before 2026-12-15.
  --policy outcrop     the library's verified identify probes, no redirect followed on a probe (Craton's outcrop
                       with --identify-paths); add --version-paths for the version probes.
  --policy hinterland  the 16 fixed identify paths of Craton's hinterland (internal/inventory/extras.go), no
                       redirect followed on a probe; add --version-paths for the library's version probes.
  --policy none        the page and robots.txt only (either tool without its opt-in probes).

usage: tephra_scan.py [--policy P] [--version-paths] targets.txt out.json"""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import json, sys, ssl, http.client, urllib.parse
sys.path.insert(0, ROOT + '/python')
import tephra
LIB = tephra.load(ROOT + '/dist/tephra.json')
raw = json.load(open(ROOT + '/dist/tephra.json'))
# Craton hinterland's --identify-paths list (our own code: benheise/Craton internal/inventory/extras.go at dbd88f3)
HINTERLAND_PATHS = ["/owa/auth/logon.aspx", "/certsrv/", "/adfs/ls/idpinitiatedsignon.aspx", "/RDWeb/", "/remote/login",
                    "/global-protect/login.esp", "/+CSCOE+/logon.html", "/dana-na/auth/url_default/welcome.cgi",
                    "/vpn/index.html", "/version", "/api/health", "/api/v1/status/buildinfo",
                    "/rest/applinks/1.0/manifest", "/.well-known/openid-configuration", "/manager/html", "/v2/"]


def probes(policy, version_paths):
    """Probe path -> redirects to follow, for a policy. Unverified rules never run here, as in the tools' default."""
    out = {}
    for p in raw['products']:
        for r in p['rules']:
            pr = r.get('probe')
            if not pr:
                continue
            when = pr.get('when', 'identify')
            if policy == 'all':
                out[pr['path']] = max(out.get(pr['path'], 0), pr.get('follow_redirects', 0))
            elif when == 'version' and version_paths and policy in ('outcrop', 'hinterland'):
                out[pr['path']] = 0
            elif when == 'identify' and policy == 'outcrop' and not r.get('unverified'):
                out[pr['path']] = 0
    if policy == 'hinterland':
        for path in HINTERLAND_PATHS:
            out[path] = 0
    return out


PROBES = {}
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) tephra-side-by-side/1 (authorized lab inventory)'
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE  # loopback lab only


def get(scheme, hostport, path, follow):
    url = '%s://%s%s' % (scheme, hostport, path)
    chain = []  # the redirects followed before the final response: (headers, Location)
    for _ in range(follow + 1):
        u = urllib.parse.urlsplit(url)
        c = (http.client.HTTPSConnection(u.netloc, timeout=15, context=CTX) if u.scheme == 'https' else http.client.HTTPConnection(u.netloc, timeout=15))
        try:
            c.request('GET', (u.path or '/') + ('?' + u.query if u.query else ''), headers={'User-Agent': UA, 'Accept': '*/*'})
            r = c.getresponse()
            body = r.read(1048576).decode('utf-8', 'replace')
            hdrs = [[k, v] for k, v in r.getheaders()]
            st = r.status
        except Exception:
            return None
        finally:
            c.close()
        loc = r.getheader('Location')
        if st in (301, 302, 303, 307, 308) and loc:
            nxt = urllib.parse.urljoin(url, loc)
            if urllib.parse.urlsplit(nxt).netloc == u.netloc and _ < follow:
                chain.append((hdrs, loc))
                url = nxt
                continue
        return {'url': url, 'status': st, 'headers': hdrs, 'body': body, 'chain': chain}
    return None


def scan(target, scheme='http'):
    port = int(target.rsplit(':', 1)[1])
    obs = tephra.Observation(port=port)
    page = get(scheme, target, '/', 3)
    if page is None:
        return None
    tephra.extract_http(obs, '', page)
    # spec/vocabulary.json: location is each Location value in the redirect chain, and header:<name> each value of
    # a response header in the chain, so the redirects followed count as well as the final response
    for hdrs, loc in page['chain'] + ([(page['headers'], dict((k.lower(), v) for k, v in page['headers']).get('location'))]
                                       if page['status'] in (301, 302, 303, 307, 308) else []):
        if loc:
            obs.fields.setdefault('location', []).append(loc.strip())
        for k, v in hdrs:
            vals = obs.fields.setdefault('header:' + k.lower(), [])
            if v.strip() not in vals:
                vals.append(v.strip())
    rb = get(scheme, target, '/robots.txt', 0)
    if rb and rb['status'] == 200 and 'html' not in dict((k.lower(), v) for k, v in rb['headers']).get('content-type', ''):
        obs.fields.setdefault('robots', []).append(rb['body'])
    for path, follow in sorted(PROBES.items()):
        r = get(scheme, target, path, follow)
        if r is not None:
            tephra.extract_http(obs, 'path:%s.' % path, r)
    return [{'product': d['product'], 'version': d['version'], 'implied': d['implied'], 'rules': d['rules']} for d in LIB.match(obs)]


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--policy', choices=('all', 'outcrop', 'hinterland', 'none'), default='all')
    ap.add_argument('--version-paths', action='store_true')
    ap.add_argument('targets')
    ap.add_argument('out')
    a = ap.parse_args()
    PROBES = probes(a.policy, a.version_paths)
    targets = [l.strip() for l in open(a.targets) if l.strip()]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(16) as ex:
        res = dict(zip(targets, ex.map(scan, targets)))
    json.dump(res, open(a.out, 'w'), indent=0)
    print('policy %s%s: %d probe path(s);' % (a.policy, ' with version paths' if a.version_paths else '', len(PROBES)),
          len(res), 'targets,', sum(1 for v in res.values() if v is None), 'unreachable,', sum(len(v or []) for v in res.values()), 'detections')
