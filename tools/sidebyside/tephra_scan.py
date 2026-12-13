"""Tephra side of the side-by-side run: for each host:port, GET / (same-host redirects, at most 3), /robots.txt and
every probe path the library names (identify and version), with the same plain GETs a sensor makes, then match.
Writes tephra-<label>.json: {target: [{product, version, implied, rules}]}."""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import json, sys, ssl, http.client, urllib.parse
sys.path.insert(0, ROOT + '/python')
import tephra
LIB = tephra.load(ROOT + '/dist/tephra.json')
raw = json.load(open(ROOT + '/dist/tephra.json'))
PROBES = {}
for p in raw['products']:
    for r in p['rules']:
        pr = r.get('probe')
        if pr:
            PROBES[pr['path']] = max(PROBES.get(pr['path'], 0), pr.get('follow_redirects', 0))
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
    targets = [l.strip() for l in open(sys.argv[1]) if l.strip()]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(16) as ex:
        res = dict(zip(targets, ex.map(scan, targets)))
    json.dump(res, open(sys.argv[2], 'w'), indent=0)
    print(len(res), 'targets,', sum(1 for v in res.values() if v is None), 'unreachable,', sum(len(v or []) for v in res.values()), 'detections')
