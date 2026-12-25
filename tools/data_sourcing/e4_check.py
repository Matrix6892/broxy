"""Recheck the complete E4 file, projecting the missing indices onto source BIO types."""
import csv
import json
from collections import Counter
from corpus import FROZEN, digest, lines, read, require, save
from gate import daemon, R3, OUT, run_local
from experiment import policy
from named import named_policy

OUTSIDE={'URL','REGION','CITY','COUNTRY','DISTRICT'}


def labels():
    with (FROZEN['E4'].parent/'inputs/test.csv').open() as f:
        raw=list(csv.DictReader(f))
    mapped=[]
    for row in lines(FROZEN['E4']):
        if not row['id'].startswith('e4-red-pii-'):
            mapped.append(['Hive']*len(row['gold_spans']))
            continue
        src=raw[int(row['id'].rsplit('-',1)[1])]
        text=src['text']
        require(text==row['text'],'E4 source drift')
        spans=[]
        offset=0
        for word,tag in zip(json.loads(src['tokens']),json.loads(src['ner_tags']),strict=True):
            a=text.index(word,offset)
            require(not text[offset:a].strip(),'missing token')
            offset=a+len(word)
            if tag.startswith('B-'):
                spans.append([a,offset,tag[2:]])
            elif tag.startswith('I-'):
                require(spans[-1][-1]==tag[2:],'BIO continuity')
                spans[-1][1]=offset
        label={text[a:b]:kind for a,b,kind in spans}
        require(all(label[text[a:b]]==kind for a,b,kind in spans),'mixed types')
        mapped.append([label[x['substring']] for x in row['gold_spans']])
    return mapped


def project(raw,tags):
    require(len(tags)==len(raw['routes'])==len(raw['missing']),'E4 denominator')
    counts=Counter()
    failed=[]
    by_type=Counter()
    for i,((_,outcome),missing,types) in enumerate(zip(raw['routes'],raw['missing'],tags)):
        require((outcome=='Leak')==bool(missing),'missing mismatch')
        lost={types[j] for j in missing}
        by_type.update(lost)
        if not set(types)-OUTSIDE:
            continue
        counts['sensitive']+=1
        counts['blocked_sensitive']+=int(outcome=='Blocked')
        if lost-OUTSIDE:
            failed.append(i)
    require(counts['sensitive']==160,'E4-152 denominator')
    return dict(counts,leaked=len(failed),leak_indices=failed,raw_missing_types=by_type)


def run():
    tags=labels()
    arms=['precision','cascade','max_cuts']
    if read(OUT/'named-cal.json')['passed_cal']:
        arms.append('named_only')
    for name in arms:
        with daemon(named_policy() if name=='named_only' else policy(name)) as server:
            full=run_local([R3,*server[:2],FROZEN['E4']],server)
        previous=read(OUT/f'{name}-regression.json')['E4']
        score=project(full,tags)
        score['same_leaks']=([v[1]=='Leak' for v in full['routes']]==[v[1]=='Leak' for v in previous['routes']])
        print(name,score,flush=True)
        save(OUT/f'{name}-e4-projection.json',dict(score=score,missing=full['missing'],routes=full['routes']))


if __name__=='__main__':
    run()

