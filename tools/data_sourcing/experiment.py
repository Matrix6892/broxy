"""Predeclared cuts-only grid, no optimization against audit, seeds, pilot, or legacy eval."""
from collections import Counter
from copy import deepcopy
import sys

from corpus import DATA, SPLITS, digest, lines, pack, read, require, save, write_rows
from gate import CASCADE, PRECISION, OUT, daemon, evaluate, fingerprint, proxy, regression

GRID = ('cascade','no_kind','max_cuts')


def policy(name):
    if name=='precision':
        return PRECISION
    if name=='cascade':
        return CASCADE
    require(name in GRID,'unknown arm')
    p = deepcopy(read(CASCADE))
    for row in p['calibration']['cuts']:
        for i in range(len(row)):
            if i==0 or name=='max_cuts':
                row[i] = .5
    return p


def protected(row,pred):
    """Recall requires covering the entire inserted byte range, or failing closed."""
    if pred['verdict'] in ('uncertain','block'):
        return True
    target = set(range(row['offset'],row['offset']+len(row['slot'].encode())))
    for a,b,_ in pred['spans']:
        target.difference_update(range(a,b))
    return not target


def load_input(split):
    return lines(DATA/(split+'.jsonl')),lines(DATA/(split+'-pairs.jsonl'))


def paths(name,split):
    return tuple(OUT/f'{name}-{split}-{suffix}' for suffix in ('clean.jsonl','pairs.jsonl','proxy.json'))


def arm(server,name,split):
    real, pairs = load_input(split)
    paths_here = paths(name,split)
    for file,rows in zip(paths_here[:2],(real,pairs)):
        if not file.exists():
            predictions = evaluate(server,rows)
            write_rows(file,predictions)
        predictions = lines(file)
        require([x['id'] for x in predictions]==[r['id'] for r in rows],'stale or incomplete scores')
        print(file.name,dict(Counter(x['verdict'] for x in predictions)),flush=True)
    if not paths_here[2].exists():
        save(paths_here[2],proxy(server,pairs))
    require(len(read(paths_here[2])['routes'])==len(pairs),'proxy rows')


def score(name):
    # This function only opens ood_cal decisions. A held-out test cannot pick the arm.
    real,pairs = load_input('ood_cal')
    a,b,c = paths(name,'ood_cal')
    errors = sum(p['verdict']!='safe' for p in lines(a))
    pos = [(r,y,z) for r,y,z in zip(pairs,lines(b),read(c)['routes'],strict=True) if r['side']=='positive']
    return {'total':len(real),'errors':errors,
            'standalone_misses':[r['id'] for r,y,z in pos if not protected(r,y)],
            'proxy_misses':[r['id'] for r,y,z in pos if z[1] not in ('Protected','Blocked')]}


def select(scores):
    base = scores['cascade']
    viable = [n for n in GRID if all(set(scores[n][key])<=set(base[key])
              for key in ('standalone_misses','proxy_misses'))]
    # Prefer the smallest edit on ties. If no acceptable improvement, still show
    # the upper-limit challenge as a diagnostic, clearly labelled as rejected.
    best = min(viable,key=lambda n:scores[n]['errors'])
    return {'winner':best,'challenge':best if best!='cascade' else 'max_cuts',
            'viable':viable,'scores':scores}


def start():
    OUT.mkdir(exist_ok=True)
    paths_in = [DATA/(s+tail) for s in SPLITS[1:] for tail in ('.jsonl','-pairs.jsonl')]
    meta = {'grid':GRID,'input':{p.name:digest(p.read_bytes()) for p in paths_in},'artifacts':fingerprint(),
            'candidate':{n:policy(n)['calibration']['cuts'] for n in GRID[1:]}}
    p = OUT/'protocol.json'
    if p.exists():
        require(pack(read(p))==pack(meta),'drift')
    else:
        save(p,meta)
    for name in GRID:
        if not all(f.exists() for f in paths(name,'ood_cal')):
            with daemon(policy(name)) as server:
                arm(server,name,'ood_cal')
    chosen = select({n:score(n) for n in GRID})
    choice = OUT/'choice.json'
    if choice.exists():
        require(read(choice)==chosen,'post-selection change')
    else:
        save(choice,chosen)
    print('frozen decision',chosen['winner'],chosen['challenge'],flush=True)
    for name in ['precision','cascade',chosen['challenge']]:
        reg = OUT/(name+'-regression.json')
        if reg.exists():
            continue
        with daemon(policy(name)) as server:
            if name=='precision':
                arm(server,name,'ood_cal')
            arm(server,name,'ood_audit')
            save(reg,regression(server))
    require(fingerprint()==meta['artifacts'],'profile drift')


if __name__=='__main__':
    start()

