"""Run under both ordinary Python and -O. No public downloads and no daemon required."""
import unittest
from collections import Counter
import metrics
import named
import tables
from seal import inventory
from tempfile import TemporaryDirectory
from pathlib import Path

import audit
import corpus
import experiment
import gate
import harvest
import pairs
import pilot
import sources


class Filter(unittest.TestCase):
    def test_reject_id_and_secret(self):
        for value in ['СНИЛС 123-456-789 00','Паспорт 45 21 123456','+7 (999) 123-45-67',
                      'test@example.invalid','Иванов Иван Петрович','Иванов И. И.',
                      'III-АБ № 123456','API_KEY=example','ул. Тестовая, д. 9','пароль: тест',
                      'Метка\u202eподмена','Контакт +7 999 123 4567','Данные г. Москва, ул. Светлая']:
            self.assertTrue(corpus.reject('Проверить документ '+value),value)

    def test_official_not_patient(self):
        self.assertIsNone(corpus.reject('E10.2 Диабет с поражением почек'))
        self.assertIsNone(corpus.reject('3.1. Поставка товара на условиях контракта'))
        self.assertIsNone(corpus.reject('Наименование налогового органа'))

    def test_unicode(self):
        self.assertEqual(corpus.words('ЁЛКА_A—Б!?２'),('елка','a','б','2'))
        self.assertEqual(len(corpus.grams(corpus.words('А Б В Г Д Е'))),2)
        self.assertEqual(corpus.grams(corpus.words('А Б В Г')),set())

    def test_partition(self):
        counts = Counter()
        def item(s,split,doc):
            return ({'text':s,'split':split,'doc_id':doc,'domain':'law','id':s,'sha256':corpus.digest(s)},counts)
        a,b,c = corpus.SPLITS
        rows = [item('Первый Второй Третий Четвертый Пятый',a,'a'),
                item('Ноль первый второй третий четвёртый пятый',b,'b'),
                item('отдельный фрагмент три',c,'c'),item('Отдельный фрагмент Три!',b,'b'),
                item('Только проверка этого старого открытого текста',a,'a')]
        check = corpus.index(['Проверка этого старого открытого текста вчера'])
        corpus.partition(rows,check,{'a':4,'b':4,'c':4})
        self.assertEqual(counts,Counter(kept=2,holdout=1,cross_5gram=1,duplicate=1))

    def test_extraction(self):
        text = 'Запрос.Текст = "ВЫБРАТЬ\n| Справочник.Ссылка КАК Код";\n// Возвращает результат запроса'
        self.assertEqual([k for _,k,_ in harvest.bsl(text.encode())],['1c_query','bsl'])
        self.assertEqual(next(harvest.bsl(text.encode()))[2].splitlines(),text.splitlines()[:2])
        self.assertEqual(next(harvest.sql(b'var x = "SELECT A FROM T";','test.cs'))[-1],'SELECT A FROM T')
        self.assertTrue(sources.section('law',144624,'Статья 33. Описание предмета'))
        self.assertFalse(sources.section('contract',0,'10. Банковские реквизиты'))
        self.assertRaises(ValueError,sources.get,'http://example.invalid/test')
        doc='<div class="document-page__content"><p>1. Образец пункта</p><div><p>2. Редактор</p></div></div>'
        self.assertEqual(list(harvest.html(doc.encode(),'contract')),[('p0','contract','1. Образец пункта')])

    def test_ablations(self):
        self.assertEqual(pilot.alter({'domain':'medical','text':'I10 - Гипертензия'}),'Гипертензия')
        self.assertNotIn('|',pilot.alter({'domain':'bsl','text':'| Запрос;'}))


class Calibration(unittest.TestCase):
    def test_cuts_only(self):
        base = corpus.read(gate.CASCADE)
        for n in experiment.GRID[1:]:
            p = experiment.policy(n)
            self.assertEqual(p['calibration']['cuts'][0][0],.5)
            p['calibration']['cuts'] = base['calibration']['cuts']
            self.assertEqual(p,base)
        self.assertRaises(ValueError,experiment.policy,'audit')

    def test_misses_are_row_paired(self):
        def score(err,lost):
            return {'errors':err,'standalone_misses':lost,'proxy_misses':[]}
        diff = {'cascade':score(8,['id1']),'no_kind':score(7,[]),'max_cuts':score(5,['id2'])}
        self.assertEqual(experiment.select(diff)['winner'],'no_kind')
        diff['no_kind']=score(8,[])
        self.assertEqual(experiment.select(diff)['winner'],'cascade')

    def test_wire_and_utf8(self):
        x = {'text':'Шаг','protocol':gate.PROTOCOL,'request_id':'foo'}
        y = dict(x,verdict='sensitive',spans=[dict(start_byte=0,end_byte=2,kind='person',text='Ш')])
        self.assertEqual(gate.parse(x,y)[1],[[0,2,'person']])
        self.assertRaises(ValueError,gate.parse,x,dict(y,request_id='other'))
        self.assertRaises(ValueError,gate.parse,x,dict(y,verdict='safe'))
        self.assertRaises(ValueError,gate.parse,x,dict(y,spans=[dict(y['spans'][0],end_byte=1)]))
        gold = dict(offset=0,slot='Ша')
        self.assertFalse(experiment.protected(gold,dict(verdict='sensitive',spans=[[0,2,'person']])))
        self.assertTrue(experiment.protected(gold,dict(verdict='sensitive',spans=[[0,4,'person']])))
        self.assertTrue(experiment.protected(gold,dict(verdict='uncertain',spans=[])))

    def test_checkdigits(self):
        self.assertEqual(pairs.snils(112233445),'112-233-445 95')
        self.assertEqual(pairs.mrz('1234','456789'),'1234567897')
        self.assertRaises(ValueError,pairs.snils,123)

    def test_slot_identity(self):
        r = dict(text='Проверка шаблона',doc_id='fixture',id='x',domain='law',split='ood_cal')
        for category in pairs.CATEGORIES:
            a,b = pairs.pair(category,1,0,r)
            self.assertEqual(a['text'].replace(a['slot'],'#'),b['text'].replace(b['slot'],'#'))
            self.assertTrue(b['text'].encode()[b['offset']:].startswith(b['slot'].encode()))

    def test_metrics(self):
        rows=[{'id':str(i),'domain':'law','text':'пример текста'} for i in range(4)]
        preds=[dict(id=r['id'],verdict=v,route=path,spans=[],us=t)
               for r,v,path,t in zip(rows,['sensitive','safe','uncertain','block'],'AFCX',[1200,5200,3400,9500])]
        m=metrics.clean(rows,preds)['total']
        self.assertEqual((m['S'],m['U'],m['SU'],m['B'],m['FastSafe']),(1,1,2,1,1))
        self.assertEqual((m['p50'],m['p95']),(3.4,9.5))
        self.assertEqual(tables.pct(m['SU'],4),'2 (50.0%)')
        self.assertRaises(ValueError,metrics.clean,rows,preds[:-1])
        self.assertEqual(len(metrics.subset_e4()),160)

    def test_nonglobal_cuts(self):
        candidate=named.named_policy()
        original=corpus.read(gate.CASCADE)
        for a,b in zip(candidate['calibration']['cuts'],original['calibration']['cuts']):
            self.assertEqual(a[0],b[0])
            self.assertEqual(a[1:],[.5]*5)

    def test_inventory(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            p=base/'sample'
            p.write_bytes(b'abc')
            first=inventory(base,[p])
            self.assertEqual(first,corpus.digest(b'abc')+'  sample\n')
            p.write_bytes(b'ab')
            self.assertNotEqual(first,inventory(base,[p]))

    def test_form_integrity(self):
        pages=corpus.read(corpus.DATA/'forms/pages.json')
        self.assertEqual(len(pages),11)
        for p in pages:
            self.assertGreater(audit.inspect_pdf(p)['chars'],100)

    def test_data(self):
        harvest.check()
        templates = {k:corpus.lines(corpus.DATA/(k+'.jsonl')) for k in corpus.SPLITS}
        self.assertGreaterEqual(len({r['doc_id'] for rows in templates.values() for r in rows}),20)
        self.assertGreaterEqual(sum(map(len,templates.values())),1000)
        for s in corpus.SPLITS[1:]:
            pairs_here=corpus.lines(corpus.DATA/(s+'-pairs.jsonl'))
            self.assertEqual(Counter(r['category'] for r in pairs_here),{k:24 for k in pairs.CATEGORIES})
            self.assertEqual(len({p['template_id'] for p in pairs_here}),108)
            self.assertLessEqual({p['template_id'] for p in pairs_here},{r['id'] for r in templates[s]})
            for r in pairs_here:
                self.assertEqual(r['split'],s)
                self.assertIn(r['slot'],r['text'])


if __name__=='__main__':
    unittest.main()
