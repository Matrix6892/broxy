"""Discover only normative sections, public blank forms and licensed modules."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
from urllib.parse import quote, urljoin, urlsplit
from urllib.request import urlopen, Request
from bs4 import BeautifulSoup
from corpus import DATA, PILOT, SPLITS, digest, read, require, save

# Each entry is the entire act or repository, not a paragraph, URL or module.
ACTS = [
    (0,195798,'contract',90), (1,380240,'contract',90), (2,352787,'contract',90),
    (0,444434,'contract',55), (2,358553,'contract',60),
    (0,377311,'medical',100), (1,466461,'medical',110), (2,420730,'medical',110),
    (1,487667,'icd',24), (2,491171,'icd',24), (0,422657,'icd',24),
    (0,61801,'law',75), (1,144624,'law',95), (2,116964,'law',95),
    (0,40241,'law',80), (1,61798,'law',80), (2,122855,'law',80),
    (0,163703,'okpd',95),
]
ARTICLES = {
    144624:'3 4 5 24 31 33 34 42 43 48 49 50 94 95',
    116964:'1 2 3 3.1 3.2 3.3 3.4 3.5 3.6 4 4.1 5 6 7',
    61801:'3 5 6 7 9 10 11 12 14 18 19 21',
    40241:'1 3 4 5 6 7 8 10 12 14 16 18 19 20',
    61798:'2 3 5 6 7 8 9 10 12 13 14 16 17',
    122855:'2 3 4 5 6 7 8 9 10 11 12 13 14 15',
}
REPOS = [
    (0,'SeiOkami/AdvancedGlobalSearchOneS','Apache-2.0','bsl',75),
    (0,'SeiOkami/CollectionMethodsOneS','MIT','bsl',65),
    (1,'fokusov/MyMoney','Apache-2.0','bsl',140),
    (2,'bia-technologies/yaxunit','Apache-2.0','bsl',140),
    (2,'sv-sand/object-filling-constructor','Apache-2.0','bsl',85),
    (2,'xDrivenDevelopment/xUnitFor1C','Apache-2.0','bsl',65),
    (1,'ivan816/simple-1c','MIT','sql',55),
    (2,'korolevpavel/xml-1c-event-to-sql','MIT','sql',36),
    (2,'dimamir64/get-metadata-1c-PG-MsSql','MIT','sql',30),
    (0,'zhichkin/dajet-data-messaging','MIT','sql',30),
]
PDFS = [
    (0,'profit','https://data.nalog.ru/html/sites/www.new.nalog.ru/docs/forms/income_decl.pdf',[1,2,3,4,5]),
    (1,'fns','https://data.nalog.ru/html/sites/www.new.nalog.ru/docs/about_fts/docs/form_ed7_3958.pdf',[1,5,10]),
    (2,'torg','https://tamali.net/forms/buchgalteriya/Tovarnaya_Nakladnaya_TORG-12/doc/torg-12.pdf',[1,2]),
    (2,'upd','https://kub-24.ru/wp-content/uploads/upd-blank-pustoy.pdf',[1]),
]
HOSTS = {'www.consultant.ru','api.github.com','raw.githubusercontent.com',
         'data.nalog.ru','tamali.net','kub-24.ru'}


def get(url):
    u = urlsplit(url)
    require(u.scheme == 'https' and u.netloc in HOSTS, 'source outside public allowlist')
    with urlopen(Request(url,headers={'User-Agent':'Mozilla/5.0'}), timeout=14) as response:
        require(response.geturl() == url, 'unexpected redirect')
        data = response.read(12_000_001)
        require(0 < len(data) <= 12_000_000, 'invalid size')
        return data


def section(family,act,title):
    if family == 'contract':
        return re.match(r'^(?:[IVX]+|\d{1,2})\.\s',title) and not re.search(
            r'подписи|реквизиты|приложени', title, re.I)
    if family == 'medical':
        return re.match(r'^(?:Приложение.*Стандарт|[12]\.\d\.|3\. Перечень лекарств)',title,re.I)
    if family == 'icd':
        return re.match(r'1\.4\.?\s+Особенности кодирования',title,re.I)
    if family == 'law':
        m = re.match(r'Статья ([0-9.]+)\. ',title)
        return m and m[1] in ARTICLES[act].split()
    return re.match(r'^(?:21|26|32|62) ',title)


def index_act(item):
    k,act,family,limit = item
    doc_id = f'LAW_{act}'
    base = f'https://www.consultant.ru/document/cons_doc_{doc_id}/'
    soup = BeautifulSoup(get(base).decode(),'html.parser')
    urls = {}
    for a in soup.select(f'a[href*="{doc_id}/"]'):
        title = a.get_text(' ',strip=True)
        if section(family,act,title):
            url = urljoin(base,a['href'])
            require(re.fullmatch(re.escape(base)+'[0-9a-f]{40}/',url),'unexpected section')
            urls[url] = title[:145]
    license_id = {'okpd':'RU-official-classifier','icd':'ICD-facts-only'}.get(family,'RU-official-act')
    return [dict(url=url, doc_id=doc_id, kind=family, split=SPLITS[k], cap=limit,
                 license=license_id, section=title) for url,title in list(urls.items())[:16]]


def code(item):
    k,repo,lic,kind,cap = item
    api = 'https://api.github.com/repos/'+repo
    from_pilot = read(PILOT/'sources.json') + read(PILOT/'sql-sources.json')['sources']
    pinned = [s for s in from_pilot if '/'+repo+'/' in s['url']]
    rev = pinned[0]['version'] if pinned else json.loads(get(api+'/commits/HEAD'))['sha']
    require(re.fullmatch('[a-f0-9]{40}',rev),'revision')
    tree = json.loads(get(api+'/git/trees/'+rev+'?recursive=1'))['tree']
    raw = f'https://raw.githubusercontent.com/{repo}/{rev}/'
    license_url = raw + next(f['path'] for f in tree if f['path'].lower() in ('license','license.txt','license.md'))
    blob = get(license_url)
    marker = b'Apache License' if lic == 'Apache-2.0' else b'Permission is hereby granted'
    require(marker.lower() in blob.lower(), 'license mismatch')
    paths = []
    for f in tree:
        path = f['path']
        if not 300 <= f.get('size',0) <= 290000:
            continue
        if kind == 'sql':
            if not (path.endswith('.sql') or (path.startswith('Tests/Sql/') and path.endswith('.cs'))):
                continue
        elif not path.endswith('.bsl') or re.search(
                'сертификат|парол|Пользовател|Авторизац|Контактн|Персональн|ОбменДанными',path,re.I):
            continue
        if 'yaxunit' in repo and 'demo-configuration/' not in path:
            continue
        if 'object-filling' in repo and ('/Documents/' not in path or not path.endswith('ObjectModule.bsl')):
            continue
        paths.append((f['size'],path))
    urls = list(dict.fromkeys([s['url'] for s in pinned]+[raw+quote(p) for _,p in sorted(paths,reverse=True)]))
    return [dict(url=url, doc_id=repo, kind=kind, split=SPLITS[k], cap=cap, revision=rev,
                 license=lic, license_url=license_url, license_sha256=digest(blob))
            for url in urls[:12]]


def discover():
    require(not (DATA/'manifest.json').exists(),'refuse to replace the source plan of a collected corpus')
    plan = []
    def one(item):
        try:
            entries = (code if isinstance(item[1],str) else index_act)(item)
            print(item[1],len(entries),flush=True)
            return entries
        except Exception as e:
            print(item[1],type(e).__name__,getattr(e,'code',None),flush=True)
            return []
    with ThreadPoolExecutor(3) as pool:
        for result in pool.map(one,ACTS+REPOS):
            plan.extend(result)
    plan.extend(dict(url=url,doc_id=doc,kind='form',pages=pages,cap=70,split=SPLITS[k],
                     license='RU-blank-form-local-only') for k,doc,url,pages in PDFS)
    require(len({x['doc_id'] for x in plan}) >= 20,'too few documents')
    save(DATA/'plan.json', plan)


if __name__ == '__main__':
    discover()
