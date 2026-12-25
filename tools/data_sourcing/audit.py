"""Strict readback and aggregate-only inspection, including content streams on form pages."""
from collections import Counter
import csv
import re
import unicodedata
import pymupdf
from corpus import DATA, SPLITS, digest, lines, read, reject, require, save
from harvest import check
from metrics import audit_pairs


def inspect_pdf(entry):
    path=DATA/'forms'/entry['file']
    with pymupdf.open(path) as doc:
        require(len(doc)==1 and not doc.embfile_count() and not doc.is_encrypted,'invalid form')
        p=doc[0]
        require(not list(p.annots()) and not list(p.widgets()) and not p.get_images()
                and not p.get_links(),'non-text layers')
        objs=[doc.xref_object(i) for i in range(1,doc.xref_length())]
        require(not any(re.search(r'/(?:JavaScript|JS|Launch|OpenAction|EmbeddedFile|AcroForm|XFA)\b',s) for s in objs),
                'active action')
        require(not any(doc.metadata.get(k) for k in ('author','creator','subject','title')),'metadata')
        text=p.get_text()
        require(not re.search(r'[\w.+-]+@|\b\d{9,}\b|\+7[\s(]|\b[А-ЯЁ][а-яё]{2,} [А-ЯЁ][а-яё]{2,} [А-ЯЁ][а-яё]{2,}',text),'form field content')
        spans=p.get_texttrace()
        invisible=sum(t['type']==3 or t['opacity']==0 for t in spans)
        return dict(file=path.name,chars=len(text),spans=len(spans),invisible=invisible,
                    outside=sum(not p.rect.intersects(t['bbox']) for t in spans))


def audit():
    check()
    counters=Counter()
    sources=read(DATA/'manifest.json')['sources']
    require(not any(s.get('failure') for s in sources),'fetch failures')
    for src in sources:
        counters.update(src['counts'])
    result={'counts':counters,'sources':len(sources),'documents':{},'splits':{},
            'forms':[inspect_pdf(e) for e in read(DATA/'forms/pages.json')]}
    allrows=[]
    for split in SPLITS:
        rows=lines(DATA/(split+'.jsonl'))
        result['splits'][split]=Counter(r['domain'] for r in rows)
        allrows.extend(rows)
        for row in rows:
            v=unicodedata.normalize('NFKC',row['text'])
            require(reject(v,row['domain']) is None,'post-NFKC screen '+row['id'])
            result['documents'][row['doc_id']]=row['split']
    result['features']={'comments':sum(r['text'].startswith('//') for r in allrows),
        'bsl_quoted':sum('"' in r['text'] and r['domain']=='bsl' for r in allrows),
        'query_multiline':sum('\n' in r['text'] and r['domain']=='1c_query' for r in allrows),
        'query_literal':sum('ВЫБРАТЬ' in r['text'] and r['domain']=='1c_query' for r in allrows),
        'sql_no_cyrillic':sum(not re.search('[а-яА-ЯёЁ]',r['text']) and r['domain']=='sql' for r in allrows)}
    result['license']=Counter(r['license'] for r in allrows)
    result['joint_overlap']=audit_pairs()
    require(len(result['documents'])>=20 and 1000<=len(allrows)<=2500,'collection scope')
    print(result['features'],counters,flush=True)
    print([(f['file'],f['invisible'],f['outside']) for f in result['forms']])
    with (DATA/'source-counts.tsv').open('w',newline='') as f:
        fields=['doc_id','split','kind','license','candidates','kept','discarded','source_sha256','url']
        w=csv.DictWriter(f,fieldnames=fields,delimiter='\t',lineterminator='\n',extrasaction='ignore')
        w.writeheader()
        for s in sources:
            n=s['counts'].get('kept',0)
            w.writerow(s|{'kept':n,'discarded':s['candidates']-n})
    save(DATA/'qa.json',result)


if __name__=='__main__':
    audit()
