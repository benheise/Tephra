"""Compare Hinterland (with its packs) and Tephra on the same targets. Product level only: Hinterland detection names,
versions, kinds and the pack each came from (the prefix of its rule IDs); never its evidence or rule bodies.
usage: compare.py <hinterland jsonl> <tephra json> <label> [map.json]"""
import os as _os
ROOT = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import json, sys, collections, re
sys.path.insert(0, ROOT + '/tools/overlap')
import checklist
IDX = checklist.tephra_index(ROOT + '/dist/tephra.json', ROOT + '/data/products')
CPE = {}
NAME = {}
for p in json.load(open(ROOT + '/dist/tephra.json'))['products']:
    NAME[p['id']] = p['name']
import glob
for f in glob.glob(ROOT + '/data/products/*.json'):
    d = json.load(open(f))
    for c in d.get('cpe', []):
        CPE.setdefault(c, d['id'])
hl_file, t_file, label = sys.argv[1:4]
pmap = json.load(open(sys.argv[4])) if len(sys.argv) > 4 else {}
T = json.load(open(t_file))


def tmap(d):
    c = d.get('Cpe') or ''
    if c.startswith('cpe:2.3:'):
        stem = ':'.join(c.split(':')[:5])
        if stem in CPE:
            return CPE[stem]
    return checklist.covered(IDX, d['Name'])


rows = {}
for line in open(hl_file):
    r = json.loads(line)
    tgt = '%s:%s' % (r.get('IP') or r.get('Host'), r.get('Port'))
    dets = []
    for d in r.get('Detections') or []:
        packs = sorted({x.split(':')[0] for x in (d.get('Rules') or '').split(';') if x}) or ['?']
        dets.append({'name': d['Name'], 'version': d.get('Version') or '', 'kind': d.get('Kind'), 'packs': packs, 'tephra': tmap(d)})
    rows[tgt] = dets
stats = collections.Counter(); gaps = collections.Counter(); gap_unmapped = collections.Counter(); gap_mapped = collections.Counter()
gap_implied = collections.Counter(); tonly = collections.Counter(); vers = collections.Counter(); per = {}
for tgt, dets in rows.items():
    tds = {d['product']: d for d in (T.get(tgt) or [])}
    name = pmap.get(tgt.split(':')[-1], tgt)
    hset = {}
    for d in dets:
        k = d['tephra']
        if not k:   # a naming difference: a Tephra product found on the same target whose key contains, or is in, this name
            hk = checklist.key(d['name'])
            for tp in tds:
                tk = checklist.key(NAME.get(tp, tp))
                if len(hk) >= 4 and len(tk) >= 4 and (hk in tk or tk in hk):
                    k = tp
                    break
        k = k or ('?' + d['name'])
        if k not in hset or hset[k]['packs'] == ['?']:
            hset[k] = d
    both = [k for k in hset if k in tds]
    honly = [k for k in hset if k not in tds]
    t_only = [k for k in tds if k not in hset]
    per[name] = {'both': sorted(both), 'hinterland_only': sorted(hset[k]['name'] + ' [' + '+'.join(hset[k]['packs']) + ']' for k in honly),
                 'tephra_only': sorted(t_only)}
    for k in both:
        stats['both'] += 1
        hv, tv = hset[k]['version'], tds[k]['version']
        vers['same' if hv == tv else ('hinterland only' if hv and not tv else ('tephra only' if tv and not hv else ('both empty' if not hv else 'differ')))] += 1
    for k in honly:
        d = hset[k]
        if d['packs'] == ['?']:
            stats['hinterland only, implied'] += 1
            gap_implied[d['name']] += 1
            continue
        stats['hinterland only, by a rule'] += 1
        key = '+'.join(d['packs'])
        gaps[key] += 1
        (gap_unmapped if k.startswith('?') else gap_mapped)[d['name']] += 1
    for k in t_only:
        tonly[k] += 1
        stats['tephra only, implied' if tds[k]['implied'] else 'tephra only, by a rule'] += 1
out = {'label': label, 'targets': len(rows), 'stats': stats, 'versions_on_shared': vers, 'hinterland_only_by_pack': gaps,
       'hinterland_only_implied': gap_implied.most_common(), 'hinterland_only_unmapped_names': gap_unmapped.most_common(), 'hinterland_only_mapped_names': gap_mapped.most_common(),
       'tephra_only': tonly.most_common(), 'per_target': per}
json.dump(out, open('compare-%s.json' % label, 'w'), indent=1)
print(label, len(rows), 'targets', dict(stats), 'versions:', dict(vers))
print('hinterland-only by pack:', dict(gaps))
print('unmapped (Tephra has no product):', len(gap_unmapped), 'names;', 'mapped but not found here:', len(gap_mapped), 'names')
