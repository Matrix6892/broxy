"""Offline invariants. Never write rejected text, holdout text or model inputs to logs."""
from collections import Counter
from hashlib import sha256
from itertools import combinations
from pathlib import Path
import json
import os
import re
import tarfile
import unicodedata


def _resolve_root():
    env = os.environ.get('BROXY_STATE_ROOT')
    if env:
        return Path(env)
    cand = Path(__file__).resolve().parents[2]
    if (cand / '.broxy').is_dir():
        return cand
    git_marker = cand / '.git'
    if git_marker.is_file():
        line = git_marker.read_text(encoding='utf-8').strip()
        if line.startswith('gitdir:'):
            gitdir = Path(line.split(':', 1)[1].strip())
            if not gitdir.is_absolute():
                gitdir = (cand / gitdir).resolve()
            commondir_file = gitdir / 'commondir'
            if commondir_file.is_file():
                common = Path(commondir_file.read_text(encoding='utf-8').strip())
                if not common.is_absolute():
                    common = (gitdir / common).resolve()
                if (common.parent / '.broxy').is_dir():
                    return common.parent
    return cand


ROOT = _resolve_root()
DATA = ROOT / '.broxy/public-ru-ood-v2'
PILOT = ROOT / '.broxy/nextgen-wave/track3-public-data'
SPLITS = ('train_seeds', 'ood_cal', 'ood_audit')
SEALED = ROOT / '.broxy/gate2-round2/sealed'
FROZEN = {
    'E2-controls': '6-cascade/bsl_sql_clean', 'E3': '3/names/e3', 'E4': '4/e4/e4',
    'E5': '45/e5/holdout', 'E6': '5/e6/holdout', 'E7': '5/e7/holdout',
    'public4': '4/public4/controls', 'public88medical': '3/public/medical',
    'public88offers': '3/public/offers', 'R3val': '3/data1/val',
    'R3replayVal': '3/datareplay/val', 'challenge': '2/input/challenge',
    'gray': '2/input/ru_gray_zone_corpus', 'holdout': '2/data1/holdout',
}
FROZEN = {k: ROOT / f'.broxy/gate2-round{v}.jsonl' for k,v in FROZEN.items()}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def read(path):
    return json.loads(path.read_text())


def lines(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def pack(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def save(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + '\n')


def write_rows(path, rows):
    path.write_text(''.join(pack(row) + '\n' for row in rows))


def words(s):
    return tuple(re.findall(r'[^\W_]+', unicodedata.normalize('NFKC', s).casefold().replace('ё', 'е')))


def grams(w):
    return set(zip(w, w[1:], w[2:], w[3:], w[4:]))


def nerel():
    with tarfile.open(SEALED / 'nerel.tgz') as tar:
        for member in tar:
            if member.isfile() and re.search(r'/NEREL-v1\.1/(?:dev|test)/[^/]+\.txt$', member.name):
                yield tar.extractfile(member).read().decode('utf-8-sig')


def controls():
    # All NEREL dev/test windows strictly cover the E2 dev-r2 selection.
    yield 'E2-NEREL', SEALED / 'nerel.tgz', list(nerel())
    for filename in ['strings.os','select.sql']:
        path = SEALED / filename
        yield filename, path, [path.read_text()]
    for name, path in FROZEN.items():
        yield name, path, [row['text'] for row in lines(path)]


def index(texts):
    normalized, windows = set(), set()
    for s in texts:
        w = words(s)
        normalized.add(w)
        windows.update(grams(w))
    return normalized, windows


def exclusions():
    docs, windows = set(), set()
    for _, _, texts in controls():
        a, b = index(texts)
        docs.update(a)
        windows.update(b)
    return docs, windows


def verify(splits):
    require(set(splits) == set(SPLITS), 'missing split')
    masks, audit = {}, {'pairs': {}, 'frozen': {}}
    for name, rows in splits.items():
        require(rows, 'empty split')
        for r in rows:
            require(r['split'] == name and digest(r['text']) == r['sha256'], 'corrupt row')
            require(not reject(r['text'],r['domain']), 'unfiltered row')
        a, b = index(r['text'] for r in rows)
        require(len(a) == len(rows), 'duplicate inside split')
        masks[name] = a, b
    for i,j in combinations(SPLITS, 2):
        left, right = splits[i], splits[j]
        audit['pairs'][i+'/'+j] = {
            key: len({r[key] for r in left} & {r[key] for r in right})
            for key in ('doc_id','url','source_sha256','sha256')
        } | {'normalized': len(masks[i][0] & masks[j][0]), 'fivegrams': len(masks[i][1] & masks[j][1])}
    for label,path,texts in controls():
        a,b = index(texts)
        audit['frozen'][label] = {'rows':len(texts), 'path':str(path.relative_to(ROOT)),
                                  'sha256':digest(path.read_bytes())}
        for k, (docs,windows) in masks.items():
            audit['pairs'][k+'/'+label] = {'normalized':len(docs & a), 'fivegrams':len(windows & b),
                                           'exact':len({r['text'] for r in splits[k]} & set(texts))}
    require(audit['frozen']['E2-NEREL']['rows'] == 187, 'missing NEREL documents')
    require(not any(any(x.values()) for x in audit['pairs'].values()), 'cross-split overlap')
    return audit


FILTERS = {
    'controls': r'[\x00-\x08\x0b-\x1f\u200b-\u200f\u202a-\u202e\ufeff\ufffd]',
    'contact': r'@|(?i:https?://|www\.|mailto|[а-яa-z0-9-]+\.(?:ru|com|org|net)\b|(?:телефон|факс|почта|e-mail)\s*[:=]\s*\S)',
    'number': r'\d{8,}|(?<!\d)(?:\d[\s()+\-\.]*){10,}|[IVXLC]+[-–][А-ЯЁ]{2}\s*(?:No|№)?\s*\d{6}',
    'credential': r'(?i:pkoroloev|[a-z0-9]+\\[a-z]|password|secret|token|парол|ключдоступа|токен|авторизац|bearer|ssh-|private key|api[_ -]?key|[a-z0-9+/=_-]{26,}|(?:\d{1,3}\.){3}\d{1,3}\b)',
    'initials': r'\b[А-ЯЁA-Z]\.\s*[А-ЯЁA-Z]\.|\b[А-ЯЁ][а-яё]{2,}\s+[А-ЯЁ]\.',
    'name': r'\b[А-ЯЁA-Z][а-яёa-z]{2,}(?:[- ]+[А-ЯЁA-Z][а-яёa-z]{2,}){1,}\b|(?i:\b[а-яё-]{2,}(?:ович|евич|овна|евна|кызы|оглы|швили|янц|овский|евский)\b)',
    'address': r'(?i:\b(?:улица|ул\.|пер\.|проспект|пр-кт|кв\.|д\.|квартира|дом|корп\.)\s*[\dА-Яё]|\b(?:место жительства|место рождения|дата рождения|проживает|зарегистрирован по))',
    'metadata': r'(?i:составил|автор[ :]|сopyright|copyright|разработчик|подписан[оа]?\s+электронн|паспорт\s*\d|серия\s*\d|фио\s*[:=]\s*[а-яё]|председатель|министр\s|реберга|кокрофта|консультантплюс|запросить доступ|обратн[а-я]+ связь|судебной практики|редакци[ия]|в ред\.|введен[ао]? федеральным законом|см\. текст|утратил[ао]? силу|©|https?:|ИП\s+[А-Я][а-я]+)',
}
PATTERNS = [(k,re.compile(v)) for k,v in FILTERS.items()]


def reject(text, domain=None):
    if not 18 <= len(text) <= 530 or len(words(text)) < 3 or (domain!='sql' and not re.search('[А-Яа-яЁё]',text)):
        return 'shape'
    return next((name for name,rx in PATTERNS if rx.search(text)), None)


def partition(candidates, deny, limit):
    """Input groups fixed in the source plan. Hash order, no model feedback."""
    docs, windows = deny
    sets = {k:set() for k in SPLITS}
    kept = {k:[] for k in SPLITS}
    seen, totals = set(), Counter()
    for row, stats in sorted(candidates, key=lambda x:(x[0]['domain']!='1c_query', not x[0]['text'].startswith('//'), x[0]['sha256'],x[0]['id'])):
        split = row['split']
        w = words(row['text'])
        g = grams(w)
        if w in docs or g & windows:
            reason = 'holdout'
        elif w in seen:
            reason = 'duplicate'
        elif any(g & other for k,other in sets.items() if k != split):
            reason = 'cross_5gram'
        elif totals[row['doc_id']] >= limit[row['doc_id']]:
            reason = 'cap'
        else:
            reason = 'kept'
            totals[row['doc_id']] += 1
            seen.add(w)
            kept[split].append(row)
            sets[split].update(g)
        stats[reason] += 1
    return kept
