"""Post-selection replay only. Reconstruct by digest, never save raw downloads."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import re
import unicodedata
from bs4 import BeautifulSoup
from corpus import DATA, PILOT, read, lines, digest, write_rows, save, require
from sources import get
from gate import CASCADE, OUT, daemon, evaluate
from experiment import policy

def stored(spec,add):
    """Reapply pilot separators when the public URL serves only its navigation."""
    rows = [x for x in lines(DATA/'ood_cal.jsonl') if x['url']==spec['url']]
    name=spec['source']
    group=[]
    for r in sorted(rows,key=lambda x:int(re.search(r'\d+',x['locator'])[0])):
        s=r['text']
        add(s)
        if name=='order577_3':
            if re.match(r'^[A-Z]\d\d[A-Z][A-Z] ',s):
                group=s.split(' ',1)
                continue
            m=re.match(r'(.+?) ([0-9,]+) (мг|г|мкг|ЕД|МЕ) (\d+) ([\d ]+)$',s)
            if m and group:
                add(' | '.join(group+list(m.groups())))
                add(' | '.join([group[0]]+list(m.groups())))
                add(' | '.join([' '.join(group)]+list(m.groups())))
        elif name=='order577_icd':
            add(s.replace(' ',' | ',1))
        elif name.startswith('order577_1'):
            m=re.match(r'(\S+) (.+?) ([0-9,]+) ([\d ]+)$',s)
            if m:
                add(' | '.join(m.groups()))
    if name=='order577_icd':
        # Remaining public ICD descriptors from the same table, excluded from
        # this corpus by disjointness screening. Only exact pilot digests pass.
        for k,ending in {2:'поражением почек',4:'неврологическими осложнениями',
                         6:'другими уточненными осложнениями',8:'неуточненными осложнениями'}.items():
            add(f'E10.{k} | Инсулинзависимый сахарный диабет с {ending}')


def recover(spec):
    name = spec['source']
    selected = [x for x in lines(PILOT/'evaluation.jsonl') if x['source']==name]
    if not selected or not name.startswith(('contract','cr_','order','money','yax')):
        return []
    data = get(spec['url'])
    texts = {}
    def add(s):
        for v in [s,unicodedata.normalize('NFKC',s),s.replace('\xa0',' ')]:
            texts[digest(v)] = v
    stored(spec,add)
    if name.startswith(('money','yax')):
        src = data.decode('utf-8-sig').splitlines()
        for row in selected:
            a,b = map(int,row['locator'].split('_'))
            for start,end in ((a-1,b),(a,b+1),(a,b)):
                add('\n'.join(src[start:end]).strip())
                add('\n'.join(s.rstrip() for s in src[start:end]).strip())
    else:
        soup = BeautifulSoup(data.decode(),'html.parser')
        # Original pilot prefixed medication rows with the current ATC group.
        groups = []
        medications = []
        for tag in soup.select('tr'):
            cells = [' '.join(x.get_text(' ').split()) for x in tag.select('td')]
            cells = [c for c in cells if c]
            if len(cells)>=2 and re.match(r'^[A-Z]\d',cells[0]):
                groups.append(cells[:2])
            if len(cells)>=3:
                medications.append(' | '.join(cells))
        if name=='order577_3':
            for group in groups:
                for header in (' | '.join(group),' '.join(group),group[0],group[1], ' - '.join(group)):
                    for med in medications:
                        for sep in (' | ', ' ', ': ', ' — '):
                            add(header+sep+med)
        for tag in soup.select('.document-page__content p, .document-page__content tr'):
            for sep in ['',' ']:
                body=' '.join(tag.get_text(sep).split())
                add(re.sub(r'\s*<\d+>', '',body))
                add(re.sub(r'\s+([;,.])',r'\1',body))
                add(re.sub(r'\s*<\d+>\s*([,.;])',r'\1',body))
                add(' '.join(tag.get_text(sep).split()))
                cells = [' '.join(x.get_text(sep).split()) for x in tag.select('td')]
                add(' | '.join(cells))
                add(' | '.join(filter(None,cells)))
    return [{**row,'text':texts[row['sha256']]} for row in selected if row['sha256'] in texts]


def alter(r):
    s = r['text']
    if r['domain']=='procurement':
        return re.sub(r'(?i)контракт[а-я]*|поставщик[а-я]*|заказчик[а-я]*|товар[а-я]*|получател[а-я]*','объект',s)
    if r['domain']=='medical':
        return re.sub(r'\b[A-ZА-Я]\d[\d.A-ZА-Я]*\b','',s).strip(' |-')
    return re.sub(r'["|;=()\t\n]+',' ',s).strip()


def run():
    require((OUT/'choice.json').exists(),'pilot only after selection')
    with ThreadPoolExecutor(3) as pool:
        rows = sum(pool.map(recover, read(PILOT/'sources.json')),[])
    cases = [r for r in rows if r['verdict']!='safe']
    modified = [dict(id=r['id'],text=alter(r)) for r in cases if alter(r) and alter(r)!=r['text']]
    out = {'matched':len(rows),'blocked':len(cases),'modified':len(modified)}
    print(out,flush=True)
    for member in (0,1):
        with daemon(CASCADE,member=member) as server:
            preds = evaluate(server,cases)
            write_rows(OUT/f'pilot-bio-{member}.jsonl',preds)
    for name in ['cascade','max_cuts']:
        with daemon(policy(name)) as server:
            predictions = evaluate(server,cases)
            alts = evaluate(server,modified) if name=='cascade' else []
            alt = {x['id']:x['verdict'] for x in alts}
            stats = [dict(id=r['id'],domain=r['domain'],sha256=r['sha256'],old=r['verdict'],
                          ablation=alt.get(r['id']),verdict=p['verdict'],route=p['route'],
                          kinds=sorted({s[2] for s in p['spans']}))
                     for r,p in zip(cases,predictions,strict=True)]
            write_rows(OUT/f'pilot-{name}.jsonl',stats)
            print(name,Counter((r['domain'],r['old'],r['route']) for r in stats),flush=True)
    save(OUT/'pilot-coverage.json',out)


if __name__=='__main__':
    run()
