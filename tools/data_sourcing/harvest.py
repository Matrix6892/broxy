"""Fetch in memory, extract structural snippets, filter, partition, then seal."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import re

from bs4 import BeautifulSoup
import pymupdf
from corpus import (DATA, FILTERS, SPLITS, digest, exclusions, lines, partition,
                    read, reject, require, save, verify, write_rows)
from sources import get


def compact(s):
    return ' '.join(s.split())


def html(data, kind):
    soup = BeautifulSoup(data.decode(),'html.parser')
    body = soup.select_one('.document-page__content')
    require(body, 'missing normative section')
    if kind in ('medical','okpd'):
        for i, row in enumerate(body.select('tr')):
            cells = [compact(c.get_text(' ')) for c in row.select('td')]
            s = compact(' '.join(cells))
            if re.match(r'^(?:[A-ZА-Я]\d{2}|[A-ZА-Я]{1,2}\d{2}|\d\d\.\d)',s):
                yield 'tr'+str(i), kind, s
            elif (kind == 'medical' and len(cells) >= 4 and re.search('[а-я]',s)
                  and re.fullmatch(r'[\d., ]+',cells[-1])):
                yield 'tr'+str(i), kind, s
        return
    for i,p in enumerate(body.find_all('p',recursive=False)):
        s = compact(p.get_text())
        if kind == 'icd':
            if re.match(r'^[-– ]?[A-Z]\d\d(?:\.\d+)?\b',s):
                yield 'p'+str(i), 'medical', s
            continue
        if re.match(r'^(?:\d+(?:\.\d+)*[.)]|[а-я]\))\s',s):
            yield 'p'+str(i),kind,s


def bsl(data):
    source = data.decode('utf-8-sig').splitlines()
    i = 0
    while i < len(source):
        start, line = i, source[i].strip()
        i += 1
        if not line or line.startswith(('#','&')):
            continue
        if line.startswith('//') and not re.match(r'^//\s*(?:Возвращает|Функция|Проверяет|Получает|Добавляет|Если |Создает|Заполняет|Устанавливает|Выполняет|Формирует|Удаляет|Параметр|Поиск|Определяет|Обрабатывает)',line,re.I):
            continue
        block = [line]
        while i < len(source) and source[i].strip().startswith('|'):
            block.append(source[i].strip())
            i += 1
        if len(block) > 1 or re.search(r'\bВЫБРАТЬ\b',line,re.I):
            # Contiguous parts of the actual literal, preserving quotes and |.
            for k in range(0,len(block),5):
                part = '\n'.join(block[k:k+5])
                if re.search(r'ВЫБРАТЬ|ГДЕ|ИЗ\b|КАК\b|УПОРЯДОЧИТЬ|СОЕДИНЕНИЕ|СГРУППИРОВАТЬ|ПОМЕСТИТЬ',part,re.I):
                    yield f'L{start+k+1}', '1c_query', part
            continue
        if ('//' not in line or line.startswith('//')) and re.search(r'[=;("]|^//| Тогда$',line):
            yield f'L{start+1}', 'bsl', line


def sql(data, url):
    s = data.decode('cp1251' if 'dajet-data-messaging/' in url else 'utf-8-sig')
    if url.endswith('.cs'):
        for m in re.finditer(r'@?"(\s*select\s+[^"]+)"',s,re.I):
            yield 'char'+str(m.start(1)), 'sql', m[1].strip()
    else:
        src = s.splitlines()
        for i, line in enumerate(src):
            if re.match(r'^\s*(?:select|from|left join|inner join|where|group by|order by|case when)\s',line,re.I):
                chunk = '\n'.join(src[i:i+5]).split(';')[0].strip()
                if '--' not in chunk and '/*' not in chunk and '*/' not in chunk and 'dbo.Log1C' not in chunk:
                    yield 'L'+str(i+1),'sql',chunk


def pdf(data, entry):
    rows, pages = [], []
    with pymupdf.open(stream=data,filetype='pdf') as doc:
        require(not doc.is_encrypted and not doc.embfile_count(),'unexpected attachments')
        for n in entry['pages']:
            page = doc[n-1]
            text = page.get_text()
            require(len(text)>110 and not page.get_images() and not page.get_links()
                    and not list(page.widgets()) and not list(page.annots()),'PDF objects')
            require(not re.search(r'@|https?://|\d{9,}|\b[А-ЯЁ][а-яё]+ [А-ЯЁ][а-яё]+ [А-ЯЁ][а-яё]+\b|\+7\s*\(',text),'populated PDF')
            with pymupdf.open() as clean:
                clean.insert_pdf(doc,from_page=n-1,to_page=n-1,links=False,annots=False,widgets=False)
                clean.set_metadata({})
                blob = clean.tobytes(garbage=4,clean=True,deflate=True,no_new_id=True)
            pages.append((f"{entry['doc_id']}-p{n}.pdf",blob,n,page.rect.width,page.rect.height))
            for i,s in enumerate(text.splitlines()):
                if re.search(r'[а-яА-Я]{3}',s):
                    rows.append((f'P{n}L{i+1}','forms',compact(s)))
    return rows,pages


def process(entry):
    data = get(entry['url'])
    kind = entry['kind']
    pages = []
    if kind == 'form':
        rows,pages = pdf(data, entry)
    elif kind == 'bsl':
        rows = bsl(data)
    elif kind == 'sql':
        rows = sql(data, entry['url'])
    else:
        rows = html(data, kind)
    return entry | {'source_sha256':digest(data),'bytes':len(data)}, list(rows), pages


def collect(entry):
    try:
        from urllib.error import URLError
        try:
            return process(entry)
        except (URLError, TimeoutError):
            return process(entry)
    except Exception as e:
        return entry | {'failure': type(e).__name__ + ':' + str(getattr(e,'code','') or
                             (e if isinstance(e,ValueError) else ''))[:70]}, [], []


def build():
    plan = read(DATA/'plan.json')
    require(len({x['url'] for x in plan}) == len(plan), 'duplicate source')
    require(len({(x['doc_id'],x['split']) for x in plan}) == len({x['doc_id'] for x in plan}), 'mixed group')
    manifest, candidates, layouts, blobs = [], [], [], {}
    with ThreadPoolExecutor(3) as pool:
        for src, rows, pages in pool.map(collect, plan):
            stats = Counter()
            manifest.append(src | {'candidates':len(rows), 'counts':stats})
            if 'failure' in src:
                print('skip',src['doc_id'],src['failure'],flush=True)
                continue
            keys = {k:src[k] for k in ('url','doc_id','source_sha256','license','split')}
            for loc,domain,s in rows:
                why = reject(s, domain)
                if why:
                    stats[why] += 1
                    continue
                row = keys | {'id':digest(src['url']+'#'+loc)[:20], 'domain':domain,
                              'locator':loc,'text':s,'sha256':digest(s),'expected_verdict':'safe'}
                candidates.append((row,stats))
            for name,blob,n,w,h in pages:
                layouts.append(keys | {'file':name,'page':n,'width_pt':w,'height_pt':h,'sha256':digest(blob)})
                blobs[name] = blob
    print('structural',sum(s['candidates'] for s in manifest),'eligible',len(candidates),flush=True)
    splits = partition(candidates, exclusions(), {x['doc_id']:x['cap'] for x in plan})
    audit = verify(splits)
    for k,rs in splits.items():
        print(k,len(rs),dict(Counter(x['domain'] for x in rs)),flush=True)
        print(dict(Counter(x['doc_id'] for x in rs)),flush=True)
    for src in manifest:
        require(src['candidates']==sum(src['counts'].values()),'bad accounting')
    for k,rows in splits.items():
        write_rows(DATA/(k+'.jsonl'), rows)
    forms = DATA/'forms'
    forms.mkdir(exist_ok=True)
    for filename,blob in blobs.items():
        (forms/filename).write_bytes(blob)
    save(forms/'pages.json',layouts)
    save(DATA/'manifest.json',{'sources':manifest, 'filters':FILTERS})
    save(DATA/'overlap.json',audit)
    check()


def check():
    splits = {k: lines(DATA/(k+'.jsonl')) for k in SPLITS}
    rows = [x for rs in splits.values() for x in rs]
    require(len({r['id'] for r in rows})==len(rows),'duplicate id')
    sources = read(DATA/'manifest.json')['sources']
    lookup = {s['url']:s for s in sources}
    count = Counter(r['url'] for r in rows)
    for s in sources:
        require(count[s['url']]==s['counts'].get('kept',0) and s['candidates']==sum(s['counts'].values()),'count drift')
    for r in rows:
        require(all(lookup[r['url']][f]==r[f] for f in ['source_sha256','split','doc_id','license']),'provenance')
    require(verify(splits)==read(DATA/'overlap.json'),'changed input')
    forms = DATA/'forms'
    pages = read(forms/'pages.json')
    require(set(p.name for p in forms.glob('*.pdf'))=={f['file'] for f in pages},'stale pages')
    for page in pages:
        require(digest((forms/page['file']).read_bytes())==page['sha256'],'changed PDF')


if __name__ == '__main__':
    import sys
    if sys.argv[1:]==['--check']:
        check()
    else:
        require(sys.argv[1:]==['--build'] and not (DATA/'experiment').exists(), 'use --check on sealed data')
        build()
