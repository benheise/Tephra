"""Build the replay corpus: real product responses we captured ourselves (Tephra's conformance lab captures,
the WordPress lab captures, other lab captures). Writes corpus.json: [{name, source, status, headers, body}]."""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import json, glob, os, re
out = []
for f in sorted(glob.glob(ROOT + '/conformance/cases/geophone-lab-*.json')):
    c = json.load(open(f)); h = c['http']
    out.append({'name': os.path.basename(f)[:-5].replace('geophone-lab-', 'lab-'), 'source': 'tephra conformance (Geophone lab)',
                'status': h.get('status', 200), 'headers': h.get('headers', []), 'body': h.get('body', '')})
seen = set()
for f in sorted(glob.glob(_os.environ.get('SBS_LAB', '/nonexistent') + '/wp2/cap/*-front.html')):
    slug = os.path.basename(f)[:-len('-front.html')]
    seen.add(slug)
    out.append({'name': 'wp-' + slug, 'source': 'WordPress 7.2 lab (wp2)', 'status': 200,
                'headers': [['Content-Type', 'text/html; charset=UTF-8'], ['Link', '<http://127.0.0.1:8081/index.php?rest_route=/>; rel="https://api.w.org/"']],
                'body': open(f, encoding='utf-8', errors='replace').read()})
for f in sorted(glob.glob(_os.environ.get('SBS_LAB', '/nonexistent') + '/lab/cap/*.html')):
    b = os.path.basename(f)[:-5]
    if '.' in b or b in seen: continue
    hdr = []
    hf = f[:-5] + '.h'
    if os.path.exists(hf):
        for line in open(hf, encoding='latin-1').read().splitlines()[1:]:
            if ':' in line:
                k, v = line.split(':', 1); hdr.append([k.strip(), v.strip()])
    hdr = [x for x in hdr if x[0].lower() not in ('content-length', 'transfer-encoding', 'connection', 'content-encoding')] or [['Content-Type', 'text/html; charset=UTF-8']]
    out.append({'name': 'wp-' + b, 'source': 'WordPress 7.2 lab (first pass)', 'status': 200, 'headers': hdr,
                'body': open(f, encoding='utf-8', errors='replace').read()})
for f in sorted(glob.glob(_os.environ.get('SBS_LAB', '/nonexistent') + '/overlap/ev/lab/*.html')) + sorted(glob.glob(_os.environ.get('SBS_LAB', '/nonexistent') + '/lab/cap/atl/*.html')):
    out.append({'name': 'lab-' + os.path.basename(f)[:-5], 'source': 'lab capture', 'status': 200,
                'headers': [['Content-Type', 'text/html; charset=UTF-8']], 'body': open(f, encoding='utf-8', errors='replace').read()})
json.dump(out, open('corpus.json', 'w'))
print(len(out), 'responses;', sum(1 for x in out if x['name'].startswith('wp-')), 'WordPress')
