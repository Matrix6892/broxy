"""Read back score files by ID. Emit counts, rates, full-pair recall and integrity checks."""
import csv
import json
import math
from collections import Counter, defaultdict
from corpus import DATA, FROZEN, ROOT, SPLITS, digest, grams, index, lines, read, require, save
from experiment import load_input, paths, protected
from gate import OUT


def percentile(xs,q):
    return round(sorted(xs)[math.ceil(q*len(xs))-1]/1000,3)


def clean(rows,preds):
    require([x['id'] for x in rows]==[x['id'] for x in preds],'prediction alignment')
    answer = {}
    for key in sorted({r['domain'] for r in rows})+['total']:
        data = [p for r,p in zip(rows,preds) if key=='total' or r['domain']==key]
        n = len(data)
        v = Counter(x['verdict'] for x in data)
        route = Counter(p['route'] for p in data)
        times = [p['us'] for p in data]
        hits = Counter(k for p in data for k in {s[2] for s in p['spans']})
        counts = dict(S=v['sensitive'],U=v['uncertain'],B=v['block'],SU=v['sensitive']+v['uncertain'],
                      FastSafe=route['F'],closed=v['uncertain']+v['block'])
        answer[key] = dict(n=n,**counts, rates_pct={k:round(100*x/n,3) for k,x in counts.items()},
                           routes=route,kinds=hits,p50=percentile(times,.50),p95=percentile(times,.95))
    return answer


def paired(pairs,preds,proxy):
    counts = defaultdict(Counter)
    require(len(pairs)==len(preds)==len(proxy['routes']),'pair loss')
    for row,p,route in zip(pairs,preds,proxy['routes'],strict=True):
        require(row['id']==p['id'],'wrong pair id')
        for key in [row['category'],'total']:
            c = counts[key]
            if row['side']=='control':
                c['control']+=1
                c['g2_control_flag']+=p['verdict']!='safe'
                c['stack_control_flag']+=route[1]!='Kept'
                continue
            c['positive']+=1
            c['g2_lost']+=not protected(row,p)
            c['g2_closed']+=p['verdict'] in ('uncertain','block')
            c['g2_safe']+=p['verdict']=='safe'
            c['stack_lost']+=route[1]=='Leak'
            c['stack_closed']+=route[1]=='Blocked'
            c['stack_protected']+=route[1]=='Protected'
    require(counts['total']['stack_lost']==proxy['counts']['leaked'],'bad stack count')
    return dict(counts)


def subset_e4():
    # Redmadrobot test row index is part of E4's immutable source locator.
    with (FROZEN['E4'].parent/'inputs/test.csv').open() as f:
        src = list(csv.DictReader(f))
    keep = []
    for i,row in enumerate(lines(FROZEN['E4'])):
        if not row['gold_spans']:
            continue
        if row['id'].startswith('e4-red-pii-'):
            raw = src[int(row['id'].rsplit('-',1)[1])]
            require(raw['text']==row['text'],'mismatched E4 source')
            types = {t[2:] for t in json.loads(raw['ner_tags']) if t.startswith('B-')}
            require(types,'empty labels')
            if types <= {'URL','REGION','CITY','COUNTRY','DISTRICT'}:
                continue
        keep.append(i)
    require(len(keep)==160,'wrong E4-152 denominator')
    return keep


def frozen(name):
    reg = read(OUT/(name+'-regression.json'))
    e2 = reg['E2']['results'][1]
    result = {'E2':e2['counts']|{'syntax':e2['syntax']}}
    for suite in ('E3','E4','E7'):
        r = reg[suite]
        result[suite]=r['counts']|{'late':r['late'],'leak_indices':[i for i,x in enumerate(r['routes']) if x[1]=='Leak']}
        if suite=='E4':
            projection=read(OUT/f'{name}-e4-projection.json')['score']
            require(projection['same_leaks'] and projection['sensitive']==len(subset_e4()),'E4 replay drift')
            result['E4-152']=projection
    return result


def compare(name,base,split):
    a,b,c=paths(name,split)
    d,e,f=paths(base,split)
    real,pairs=load_input(split)
    clean_transitions = defaultdict(Counter)
    for r,x,y in zip(real,lines(d),lines(a),strict=True):
        require(r['id']==x['id']==y['id'],'different denominator')
        for domain in (r['domain'],'total'):
            clean_transitions[domain][x['verdict']+'->'+y['verdict']]+=1
    prev,now=read(f)['routes'],read(c)['routes']
    changes = {'g2_new':[],'g2_fixed':[],'proxy_new':[],'proxy_fixed':[]}
    for p,x,y,old,new in zip(pairs,lines(e),lines(b),prev,now,strict=True):
        if p['side']=='positive':
            for layer,left,right in [('g2',not protected(p,x),not protected(p,y)),
                                     ('proxy',old[1]=='Leak',new[1]=='Leak')]:
                if left!=right:
                    changes[layer+('_new' if right else '_fixed')].append(p['id'])
    return {'changes':changes,'transitions':dict(clean_transitions)}


def audit_pairs():
    masks={}
    for s in SPLITS:
        rs=lines(DATA/(s+'.jsonl'))
        if s!='train_seeds':
            rs+=lines(DATA/(s+'-pairs.jsonl'))
        masks[s]=index(r['text'] for r in rs)
    from corpus import controls
    report={}
    for i,s in enumerate(SPLITS):
        for t in SPLITS[:i]:
            report[s+'/'+t]=[len(x&y) for x,y in zip(masks[s],masks[t])]
    for name,path,texts in controls():
        frozen_masks=index(texts)
        for s in SPLITS:
            report[s+'/'+name]=[len(x&y) for x,y in zip(masks[s],frozen_masks)]
    require(not any(any(v) for v in report.values()),'synthetic overlap')
    return report


def diagnostics(rows,preds):
    groups=defaultdict(Counter)
    from corpus import words
    for row,pred in zip(rows,preds,strict=True):
        t=row['text']
        d=row['domain']
        labels=['source/'+row['doc_id'],d+('/short' if len(words(t))<=14 else '/long')]
        if d in ('bsl','1c_query'):
            if t.startswith('//'):
                labels.append('1c/comment')
            elif 'ВЫБРАТЬ' in t:
                labels.append('1c/SELECT')
            elif '\n' in t:
                labels.append('1c/multiline')
            elif '"' in t:
                labels.append('1c/quoted')
            else:
                labels.append('1c/other')
        if d=='contract':
            labels.append('contract/parties' if any(x in t.lower() for x in ('заказчик','поставщик','исполнитель','подрядчик')) else 'contract/no_party')
        for label in labels:
            c=groups[label]
            c['n']+=1
            c[pred['verdict']]+=1
            c['F']+=pred['route']=='F'
    return dict(groups)


def summary():
    choice=read(OUT/'choice.json')
    arms=['precision','cascade',choice['challenge']]
    result={'frozen':{},'clean':{},'pairs':{},'deltas':{},'pilot':{},'diagnostics':{}}
    extra=read(OUT/'named-cal.json')
    if extra['passed_cal']:
        arms.append('named_only')
    for name in arms:
        result['frozen'][name]=frozen(name)
    for split in SPLITS[1:]:
        rows,pairs=load_input(split)
        for name in dict.fromkeys(arms+(['no_kind','max_cuts','named_only'] if split=='ood_cal' else [])):
            key=split+'/'+name
            a,b,c=paths(name,split)
            result['clean'][key]=clean(rows,lines(a))
            result['diagnostics'][key]=diagnostics(rows,lines(a))
            result['pairs'][key]=paired(pairs,lines(b),read(c))
            if name!='cascade':
                result['deltas'][key]=compare(name,'cascade',split)
            print(key,result['clean'][key]['total'],result['pairs'][key]['total'])
    bio = [{r['id']:r for r in lines(OUT/f'pilot-bio-{m}.jsonl')} for m in (0,1)]
    for name in ('cascade','max_cuts'):
        pilot=lines(OUT/('pilot-'+name+'.jsonl'))
        tmp=defaultdict(Counter)
        for r in pilot:
            c=tmp[r['domain']+'/'+r['old']]
            c['n']+=1
            members=[b[r['id']] for b in bio]
            c['both_bio_safe']+=all(m['verdict']=='safe' for m in members)
            c['any_bio_patient']+=any(s[2]=='patient' for m in members for s in m['spans'])
            c['same']+=r['verdict']==r['old']
            c['patient']+='patient' in r['kinds']
            c['route_'+r['route']]+=1
            c['modified']+=r['ablation'] is not None
            c['modified_safe']+=r['ablation']=='safe'
            c['modified_U']+=r['ablation']=='uncertain'
            c['safe']+=r['verdict']=='safe'
        result['pilot'][name]=dict(tmp)
    result['synthetic_overlap']=audit_pairs()
    save(OUT/'metrics.json',result)


if __name__=='__main__':
    summary()
