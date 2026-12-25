"""Supplement the original hash-based replay without requerying successful cases."""
from concurrent.futures import ThreadPoolExecutor
from bs4 import BeautifulSoup
import re
from corpus import read, save, PILOT, lines, digest, write_rows, require
from gate import CASCADE, OUT, daemon, evaluate
from experiment import policy
from pilot import get, alter


def pages(spec):
    content=BeautifulSoup(get(spec['url']).decode(),'html.parser')
    out={}
    for p in content.select('.document-page__content > p:not([class])'):
        for sep in ('',' '):
            for body in (p.get_text(sep),p.get_text(sep,strip=True)):
                for stripped in (body,re.sub(r'<[0-9]+>','',body),re.sub(r'<[0-9]+>',' ',body)):
                    compact=' '.join(stripped.split())
                    punct=re.sub(r'\s+([,.:;)])',r'\1',compact)
                    for text in (compact,punct,punct.replace('( ','('),compact.replace('( ','(')):
                        out[digest(text)]=text
    return out


def supplemental():
    existing = {r['id'] for r in lines(OUT/'pilot-cascade.jsonl')}
    missing = [r for r in lines(PILOT/'evaluation.jsonl')
               if r['source'].startswith(('contract','order','cr_','money','yax'))
               and r['verdict']!='safe' and r['id'] not in existing]
    todo={x['source'] for x in missing}
    src=[s for s in read(PILOT/'sources.json') if s['source'] in todo and s['source'].startswith('contract')]
    recovered={}
    with ThreadPoolExecutor(2) as pool:
        for result in pool.map(pages,src):
            recovered.update(result)
    # Official annex, order 577н, rows 26, 27, 41. The group header and
    # one medication are absent from the decontaminated sample.
    # https://base.garant.ru/408324927/53f89421bbdaf741eb2d1ecc4ddb4c33/
    for atc,group,row in [('C09AA','Ингибиторы АПФ','Лизиноприл | 0,016 | мг | 10 | 3 650'),
                          ('C09AA','Ингибиторы АПФ','Рамиприл | 0,016 | мг | 5 | 1 825'),
                          ('N03AX','Другие противоэпилептические препараты','Габапентин | 0,021 | мг | 1 800 | 324 000')]:
        for prefix in [atc,group,atc+' '+group,atc+' | '+group]:
            text=prefix+' | '+row
            recovered[digest(text)]=text
    return [dict(r,text=recovered[r['sha256']]) for r in missing if r['sha256'] in recovered]


def run():
    rows=supplemental()
    print('supplemental matches',[r['id'] for r in rows],flush=True)
    if not rows:
        return
    updates={}
    for member in (0,1):
        with daemon(CASCADE,member=member) as server:
            updates[f'pilot-bio-{member}.jsonl']=evaluate(server,rows)
    changed=[dict(id=r['id'],text=alter(r)) for r in rows if alter(r) and alter(r)!=r['text']]
    for name in ('cascade','max_cuts'):
        with daemon(policy(name)) as server:
            raw=evaluate(server,rows)
            alt={x['id']:x['verdict'] for x in evaluate(server,changed)} if name=='cascade' else {}
            updates[f'pilot-{name}.jsonl']=[dict(id=r['id'],domain=r['domain'],sha256=r['sha256'],
                old=r['verdict'],ablation=alt.get(r['id']),verdict=p['verdict'],route=p['route'],
                kinds=sorted({s[2] for s in p['spans']})) for r,p in zip(rows,raw,strict=True)]
    for filename,extra in updates.items():
        current=lines(OUT/filename)
        require(not {r['id'] for r in extra}&{r['id'] for r in current},'duplicate replay')
        write_rows(OUT/filename,current+extra)
    counts=read(OUT/'pilot-coverage.json')
    for k in ('matched','blocked'):
        counts[k]+=len(rows)
    counts['modified']+=len(changed)
    save(OUT/'pilot-coverage.json',counts)


if __name__=='__main__':
    run()

