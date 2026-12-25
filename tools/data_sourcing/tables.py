"""Regenerate the numerical appendix from sealed observations."""
from pathlib import Path
from corpus import DATA, SPLITS, read
from gate import OUT


def table(headers, body):
    def line(items):
        return '| '+' | '.join(map(str,items))+' |'
    return '\n'.join([line(headers),line(['---']*len(headers)),*(line(x) for x in body)])


def pct(n,total):
    return f'{n} ({100*n/total:.1f}%)'


def build():
    m=read(OUT/'metrics.json')
    qa=read(DATA/'qa.json')
    blocks=['## Числа и знаменатели']
    domains=['contract','law','okpd','medical','forms','bsl','1c_query','sql']
    def counts(s):
        src=qa['splits'][s]
        return [s,list(qa['documents'].values()).count(s),*(src.get(d,0) for d in domains),sum(src.values())]
    blocks.append(table(['Раздел','Документы',*domains,'Всего'],[counts(s) for s in SPLITS]))
    blocks.append('### Отбор до запросов к модели')
    blocks.append(table(['Решение или первая причина отказа','N'],sorted(qa['counts'].items())))
    blocks.append('Счётчик начинается после выбора структурных фрагментов. В manifest.json указана каждая страница или модуль, включая источники без принятых строк. Сумма всех причин и принятых строк равна числу кандидатов.')
    blocks.append('### Открытые неперсональные тексты, Gate 2')
    blocks.append('S означает sensitive, U означает uncertain, B означает прямой ответ block в протоколе. При закрытом отказе U тоже останавливает передачу. В колонке «Расширение» отдельно посчитан внутренний маршрут B, который расширяет маску. Маршрут F означает FastSafe. Доли рассчитаны по всем N строкам домена. Задержки измерены в миллисекундах на клиенте UDS от connect до EOF, по одному запросу, после прогрева. Квантили вычислены по ближайшему рангу с округлением вверх.')
    for split in SPLITS[1:]:
        body=[]
        for name in ['precision','cascade','max_cuts','no_kind','named_only']:
            key=split+'/'+name
            if key not in m['clean']:
                continue
            for domain in domains+['total']:
                if domain not in m['clean'][key]:
                    continue
                r=m['clean'][key][domain]
                n=r['n']
                body.append([name,domain,n,r['S'],r['U'],pct(r['SU'],n),r['B'],r['routes'].get('B',0),
                             pct(r['FastSafe'],n),f"{r['p50']:.2f}",f"{r['p95']:.2f}"])
        blocks.extend(['#### '+split,table(['Профиль','Домен','N','S','U','S+U','B','Расширение','F','p50','p95'],body)])
    blocks.append('### Минимальные пары')
    blocks.append('В столбце «Потери» подсчитаны случаи, когда хотя бы часть вставки осталась открытой. «Отказ» означает блокировку всего входа. Она предотвращает утечку, но не даёт полезного точечного маскирования. «Контроль» показывает число вмешательств на парном нейтральном варианте из такого же N. Для Gate 2 отдельно проверено перекрытие каждого байта целевой вставки. Для полного стека взята оценка штатного r3.')
    body=[]
    for key,groups in m['pairs'].items():
        for kind,r in groups.items():
            if kind!='total' and not key.startswith(('ood_audit/','ood_cal/cascade')):
                continue
            n=r['positive']
            body.append([key,kind,n,r['g2_lost'],r['g2_closed'],r['g2_control_flag'],r['stack_lost'],
                         r['stack_closed'],r['stack_control_flag'],pct(n-r['stack_lost'],n)])
    blocks.append(table(['Раздел / профиль','Группа','N','Потери G2','Отказ G2','Контроль G2',
                         'Потери 1+2','Отказ 1+2','Контроль 1+2','Защищено 1+2'],body))
    blocks.append('### Изменения относительно Cascade на одинаковых строках')
    body=[]
    for key,x in m['deltas'].items():
        ch=x['changes']
        t=x['transitions']['total']
        body.append([key, t.get('sensitive->safe',0), t.get('uncertain->safe',0),
                     sum(t.get('safe->'+z,0) for z in ('sensitive','uncertain','block')),
                     *(len(ch[k]) for k in ['g2_new','g2_fixed','proxy_new','proxy_fixed'])])
    blocks.append(table(['Раздел / профиль','S → safe','U → safe','safe → флаг','Новые потери G2',
                         'Закрыты G2','Новые потери 1+2','Закрыты 1+2'],body))
    blocks.append('### Замороженные проверки полного стека')
    body=[]
    for name,groups in m['frozen'].items():
        for label in ('E2','E3','E4-152','E4','E7'):
            s=groups[label]
            body.append([name,label,s['sensitive'],s['leaked'],s['blocked_sensitive'],s.get('clean',''),
                         s.get('over',''),s.get('blocked_clean','')])
    blocks.append(table(['Профиль','Проверка','Положительных','Пропуски','Отказ на положительных','Чистых',
                         'Вмешательства','Отказ на чистых'],body))
    blocks.append('E2 дополнительно проверяет 28 строк strings.os и 9 select.sql. E4-152 исключает только 12 размеченных строк redmadrobot с одними URL и географическими классами. В смешанных строках учитываются пропуски только остальных типов по исходным BIO-меткам. Полный E4 приведён рядом. Для E5, E6, public4, public88 и R3 val проверялись пересечения.')
    blocks.append('### Повтор исходного пилота')
    body=[]
    for key,r in m['pilot']['cascade'].items():
        t=m['pilot']['max_cuts'][key]
        body.append([key,r['n'],r['same'],r.get('route_C',0),r['patient'],r['both_bio_safe'],r['any_bio_patient'],
                     t['safe'],r['modified'],r['modified_safe']])
    blocks.append(table(['Домен / было','N','Совпало','C','patient','Обе BIO safe','BIO patient',
                         'safe при max_cuts','Изменено','Стало safe'],body))
    blocks.append('В таблицу попали только восстановленные по SHA-256 ошибки пилота. Отдельные прогоны BIO показывают поведение каждого энкодера на входе без общей политики. Это приближение к внутренней обработке. Маршрут C наблюдается в трассе непосредственно. Изменения удаляют код из медицинской строки, заменяют роли и предмет договора словом «объект», упрощают пунктуацию и переносы 1С. Доля ответов safe относится к изменённым строкам.')
    return '\n\n'.join(blocks)+'\n'


if __name__=='__main__':
    path=Path(__file__).with_name('RESULTS-PUBLIC-OOD-V2.md')
    front=path.read_text().split('## Числа и знаменатели')[0]
    path.write_text(front.rstrip()+'\n\n'+build())
