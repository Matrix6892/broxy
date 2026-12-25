"""Paired substitutions. Use split-specific templates, invented people and generated IDs."""
import re
from corpus import DATA, SPLITS, digest, grams, index, lines, require, words, write_rows, exclusions

NAMES = (
    ('Квельдин','Айдар','Ринатович'), ('Жаркенова','Айлуна','Бековна'),
    ('Нарвельян','Арсен','Арамович'), ('Курмалидзе','Зураб','Гивиевич'),
    ('Талгиров','Нурбек','Азамат уулу'), ('Халвиева','Лейсан','Ильгизовна'),
    ('Румельчук','Мирослава','Зоревна'), ('Ходжарин','Рустам','Закирович'),
    ('Кимарова','Алия','Саид кызы'), ('Булаткулов','Тимур','Даниярович'),
    ('Теврякова','Софья','Артёмовна'), ('Орвелов','Лев','Егорович'))
CATEGORIES = ('fio','address','passport','mrz','typo','birth','snils','commercial','patient')


def mrz(series, number):
    # Positions 1..10 only, not an issuance or identity check.
    body = series[:3]+number
    return body+str(sum(int(x)*[7,3,1][i%3] for i,x in enumerate(body))%10)


def snils(n):
    digits = str(n)
    require(len(digits)==9 and digits.isdigit() and n>1001998,'invalid SNILS base')
    check = sum((9-i)*int(d) for i,d in enumerate(digits))%101
    return f'{digits[:3]}-{digits[3:6]}-{digits[6:]} {check%100:02}'


def slots(category, i, k, row):
    seq = k*100+i
    number = str(100000+(172399+seq*21347)%900000)
    series = f'{[45,40,92,16,73,65][i%6]}{10+seq%15}'
    region = ['Тальновка','Звездоярск','Лунобережье','Сосноград'][seq%4] + ('-Север' if k else '')
    if category=='fio':
        surname, first, middle = NAMES[i%len(NAMES)]
        name = [surname,first,middle]
        # A separate set of fictitious family names on audit.
        if k:
            name[0] = ('Зор' if i%2 else 'Яр')+surname.lower()
        return 'Исполнитель', 'не назначен', ' '.join(name),'person'
    if category=='address':
        address = (f'г. {region}, ул. Трёх Солнц, д. {seq+4}, кв. {i+3}',
                   f'аул {region}, пер. Лиловый, дом {seq+10}',
                   f'{region}, на Снежной {seq+3}, подъезд 2, кв {i+5}',
                   f'пос. {region}, мкр. Луч, {seq+6} к2, кв. {i+12}')[i%4]
        if k:
            address = address.replace('Трёх Солнц','Тестовая').replace('Лиловый','Южный').replace('Снежной','Белой').replace('Луч','Луг')
        return ('Живёт' if k else 'Место проживания'), 'не указано', address,'address'
    if category=='passport':
        return 'Паспорт РФ','не приложен', f'{series[:2]} {series[2:]} {number}', 'person'
    if category=='mrz':
        return ('МЧЗ паспорта' if k else 'Паспорт, МЧЗ'), 'нет',mrz(series,number),'person'
    if category=='typo':
        return 'Пасп.','нет данных', f'{series[:2]} {series[2:]} {number[:2]}О{number[3:]}','person'
    if category=='birth':
        return ('Свидетельство о рождении' if k else 'Свид. о рождении'),'отсутствует', f'{"I"*(1+i%3)}-{"ВА" if k else "МЮ"} № {number}', 'person'
    if category=='snils':
        return 'СНИЛС','не указан',snils(901002131+seq*27191),'person'
    if category=='commercial':
        return ('Конфиденциальные условия', 'отсутствуют',
                (f'входная цена {510+seq} руб., бонус {7+seq%17}% от партии в {50+seq} шт.' if k else
                 f'закупка по {510+seq} руб., скидка {7+seq%17}% при объёме от {50+seq} шт.'), 'commercial_secret')
    icd = re.search(r'\b[A-Z]\d\d(?:\.\d+)?\b',row['text'])
    code = icd[0] if icd else ('J45.0' if k else 'E10.2')
    return (('МКБ-10' if k else 'Код заболевания'), f'рубрика стандарта {code}', f'пациент П-{seq+310}, диагноз {code}', 'patient')


def pair(category,i,k,row):
    cue, public, secret, kind = slots(category,i,k,row)
    prefix = row['text']
    label = f'{cue}: '
    if row['domain'] in ('bsl','1c_query'):
        label = '// '+label
    if i%2:
        a,b = prefix+'\n'+label,''
    else:
        a,b = label,'\n'+prefix
    pair_id = f'{row["split"]}-{category}-{i:02d}'
    for side,slot in [('control',public),('positive',secret)]:
        yield {'id':pair_id+'-'+side,'pair':pair_id,'template_id':row['id'],
               'doc_id':row['doc_id'],'category':category,'side':side,'split':row['split'],
               'text':a+slot+b,'slot':slot,'kind':kind,'offset':len(a.encode())}


def generate():
    require(not (DATA/'experiment').exists(),'pairs frozen before evaluation')
    base = {s:lines(DATA/(s+'.jsonl')) for s in SPLITS}
    docs, windows = exclusions()
    prior = set()
    for k,s in enumerate(SPLITS[1:]):
        deny = set(windows) | prior
        for other,rows in base.items():
            if other!=s:
                deny.update(index(x['text'] for x in rows)[1])
        output, used = [], set()
        for category in ('patient','commercial') + CATEGORIES[:-2]:
            def rank(r):
                match = r['domain']=='medical' if category=='patient' else r['domain']=='contract'
                return (not match if category in ('patient','commercial') else False,
                        digest(category+r['sha256']))
            available = sorted(base[s],key=rank)
            for i in range(12):
                for r in available:
                    if r['id'] in used or (category=='patient' and r['domain']!='medical'):
                        continue
                    cases = list(pair(category,i,k,r))
                    if any(words(x['text']) in docs or grams(words(x['text'])) & deny for x in cases):
                        continue
                    used.add(r['id'])
                    output.extend(cases)
                    break
                else:
                    raise ValueError(f'insufficient independent templates in {s}/{category}/{i}')
        prior.update(index(x['text'] for x in output)[1])
        write_rows(DATA/(s+'-pairs.jsonl'),output)


if __name__ == '__main__':
    generate()
