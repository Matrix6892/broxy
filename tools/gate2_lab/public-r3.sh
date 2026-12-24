#!/usr/bin/env bash
# Run from the project via vint-ramshift. Only --create writes anything.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
exec perl - "$@" <<'PERL'
use strict;
use warnings;
use utf8;
use Digest::SHA qw(sha256_hex);
use Encode qw(decode encode FB_CROAK);
use Fcntl qw(:flock);
use JSON::PP;
use POSIX qw(strftime);

my $dir = '.broxy/gate2-round3/public';
my $mode = shift // '--verify';
die "usage: --verify | --refetch | --create [verified HTML directory]\n"
    unless ($mode eq '--create' && @ARGV <= 1) ||
           (($mode eq '--verify' || $mode eq '--refetch') && !@ARGV);
my $source_dir = shift;
my %pins = (
    medical => '4aa232a6141396a23e01dd47b2d9451c9022b9b6cbb9911f13e98048cac502b6',
    offers  => 'af0575223086c6715e82381c5bb06d48f6f927c21452e0ea96f18a12b752de5e',
);
my @groups = sort keys %pins;
umask 0077;
die "unsafe path\n" if grep { -l $_ } ('.broxy', '.broxy/gate2-round3', $dir);
die "destination exists\n" if $mode eq '--create' && -e $dir;
my $base = 'https://legalacts.ru/doc/';
my $basis = 'Подп. 1 п. 6 ст. 1259 ГК РФ. Только текст нормативного акта РФ.';
sub utc { strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($_[0])) }
sub read_bytes {
    my ($path) = @_;
    die "missing or invalid file $path\n" unless -f $path && !-l $path && -s $path <= 4000000;
    open my $f, '<:raw', $path or die "open $path: $!\n";
    local $/;
    return scalar <$f>;
}

sub paragraphs {
    my ($html) = @_;
    my @p = $html =~ m{<p class="pBoth"[^>]*>(.*?)</p>}gs;
    for (@p) {
        s{</?a\b[^>]*>}{}g;
        s/&lt;/</g;
        s/&gt;/>/g;
        s/\s+/ /g;
        s/^ | $//g;
    }
    return @p;
}

my $json = JSON::PP->new->utf8->canonical;
sub line {
    my ($id,$text) = @_;
    return $json->encode({id => $id, text => $text, gold_spans => [], must_preserve => []})."\n";
}
sub row_id {
    my ($key,$p) = @_;
    return sprintf('e3-public-r3-%s-p%04d', lc($key), $p);
}

# Only constant slugs in DATA may determine a network request.
sub source {
    my ($key,$url) = @_;
    if (defined $source_dir) {
        my $path = "$source_dir/$key.html";
        return (read_bytes($path), utc((stat $path)[9]));
    }
    open my $fh, '-|', 'curl', '-q', '--proto', '=https', '-fsS',
        '--connect-timeout', '6', '--max-time', '22', '--max-filesize', '4000000',
        $url or die "curl $key\n";
    local $/;
    my $bytes = <$fh>;
    close $fh or die "download $key failed\n";
    return ($bytes, utc(time));
}

sub info {
    my ($key,$url) = @_;
    my ($raw,$at) = source($key,$url);
    my $hash = sha256_hex($raw);
    my $html = decode('UTF-8', $raw, FB_CROAK);
    my ($title) = $html =~ m{<h1[^>]*>(.*?)</h1>}s;
    die "$key: missing title\n" unless defined $title;
    $title =~ s/\s+/ /g;
    $title =~ s/^ | $//g;
    $title =~ s/&quot;/"/g;
    # Capture the act citation and the displayed edition, excluding site commentary.
    my ($act) = $title =~ /^((?:Приказ Минздрава России|Постановление Правительства РФ) от \d\d\.\d\d\.\d{4} N \d+н?(?: \((?:ред\.|с изм\.) от \d\d\.\d\d\.\d{4}\))?)/;
    die "$key: unexpected title\n" unless $act;
    my @p = paragraphs($html);
    return ({url=>$url, act=>$act, sha256=>$hash, retrieved_utc=>$at}, \@p);
}

sub check_text {
    my ($id,$text) = @_;
    die "unexpected paragraph $id\n" unless defined $text &&
        length($text) >= 65 && length($text) <= 650 && $text =~ /\.\z/ &&
        $text !~ /[<>&_@#\[\]]|\d{5}|https?:|www\.|(?:^|\s)[А-ЯЁ]\.\s*[А-ЯЁ]\./ &&
        $text !~ /(?:фамили|отчеств|паспорт|реквизит|адрес|подпис[ьи]|тел\.|СНИЛС|ИНН|БИК|ОГРН|почт[аы])/i;
}

my (%bytes,%docs,%files,%seen,@rows);
my $saved;
if ($mode ne '--create') {
    my $checks = read_bytes("$dir/SHA256SUMS");
    my $actual = '';
    for my $file ((map { "$_.jsonl" } @groups), 'manifest.json') {
        $actual .= sha256_hex(read_bytes("$dir/$file"))."  $file\n";
    }
    die "checksum mismatch\n" unless $checks eq $actual;
    $saved = $json->decode(read_bytes("$dir/manifest.json"));
}
my %lines = map { $_ => [split /\n/, read_bytes("$dir/$_.jsonl")] }
            ($mode eq '--verify' ? @groups : ());
my ($key,$group,$p);
my $page_changes = 0;
binmode DATA, ':encoding(UTF-8)';
while (<DATA>) {
    chomp;
    if (/^([MO]\d+) ([a-z0-9-]+)$/) {
        $key = $1;
        my $url = "$base$2/";
        $group = $key =~ /^M/ ? 'medical' : 'offers';
        my $record = $saved && $saved->{sources}{$key};
        if ($mode eq '--verify') {
            die "source mismatch $key\n" unless $record->{url} eq $url;
            $docs{$key} = $record;
        } else {
            ($docs{$key},$p) = info($key,$url);
            ++$page_changes if $record && $docs{$key}{sha256} ne $record->{sha256};
        }
        next;
    }
    die "bad selection\n" unless defined $key && /^(\d+) (.+)$/;
    my ($i,$topic) = (0+$1,$2);
    my $id = row_id($key,$i);
    my $text = $mode eq '--verify'
        ? $json->decode(shift @{$lines{$group}})->{text} : $p->[$i-1];
    check_text($id,$text);
    my $normalized = lc $text;
    $normalized =~ s/[^а-яёa-z]//g;
    die "duplicate $id\n" if $seen{$normalized}++;
    $bytes{$group} .= line($id,$text);
    $files{$group}{count}++;
    push @rows, {id=>$id, group=>$group, source=>$key, paragraph=>$i,
                 topic=>$topic, sha256=>sha256_hex(encode('UTF-8',$text))};
}
my %out;
for my $g (@groups) {
    $files{$g}{sha256} = sha256_hex($bytes{$g});
    die "$g: unreviewed content\n" unless $files{$g}{sha256} eq $pins{$g};
    $out{"$g.jsonl"} = $bytes{$g};
    die "$g: data mismatch\n" if $saved && $bytes{$g} ne read_bytes("$dir/$g.jsonl");
}
my $meta = {
    version=>'e3-public-r3-v1', frozen_utc=>($saved ? $saved->{frozen_utc} : utc(time)),
    split=>'external_test_only', split_unit=>'source', language=>'ru', jurisdiction=>'RU',
    basis=>$basis, basis_url=>'https://www.consultant.ru/document/cons_doc_LAW_64629/be05678dc42ddc67aae5be9ba9beebd367fb9a3f/',
    selector=>'p.pBoth (1-based in HTML order)', sources=>($saved ? $saved->{sources} : \%docs),
    files=>\%files, rows=>\@rows,
};
$out{'manifest.json'} = $json->pretty->encode($meta);
my @names = ((map { "$_.jsonl" } @groups), 'manifest.json');
$out{SHA256SUMS} = join '', map { sha256_hex($out{$_})."  $_\n" } @names;
if ($mode eq '--create') {
    mkdir $dir or die "mkdir $dir: $!\n";
    open my $lock, '<', $dir or die "directory lock\n";
    flock($lock,LOCK_EX|LOCK_NB) or die "destination busy\n";
    for my $name (@names,'SHA256SUMS') {
        my $path = "$dir/$name";
        open my $file, '>:raw', $path or die "write $path: $!\n";
        print {$file} $out{$name} or die "write $path: $!\n";
        close $file or die "close $path: $!\n";
        die "readback $name\n" unless read_bytes($path) eq $out{$name};
    }
} else {
    die "manifest mismatch\n" unless $out{'manifest.json'} eq read_bytes("$dir/manifest.json");
}
print "OK $mode ",scalar(keys %docs)," acts ",join(' ',map {"$_=$files{$_}{count}"} @groups),"\n";
print "Changed source HTML: $page_changes (selected bytes identical)\n" if $mode eq '--refetch';

__DATA__
M1 prikaz-minzdrava-rossii-ot-27042021-n-404n-ob-utverzhdenii
393 Холестерин
394 Гликемия натощак
395 Критерий курения
397 Избыточная масса тела
398 Ожирение
399 Физическая активность
401 Семейный сердечно-сосудистый риск
405 Семейный риск болезней дыхательных путей
M2 prikaz-minzdrava-rossii-ot-28102020-n-1166n-ob-utverzhdenii
254 Годовой объём плазмы
255 Число донаций крови
256 Суммарный объём компонентов
287 Отсчёт интервала между донациями
M3 prikaz-minzdrava-rossii-ot-14042025-n-211n-ob-utverzhdenii
70 Длительность профилактического осмотра
331 Основная группа по физкультуре
336 Подготовительная группа по физкультуре
344 Специальная подгруппа по физкультуре
M4 prikaz-minzdrava-rossii-ot-19122025-n-747n-o-porjadke
78 Сроки скрининга
96 Показания к неинвазивному тесту
138 Периодичность оценки при многоплодии
141 Направление в перинатальный центр
146 Плановое родоразрешение
149 Стационар при осложнениях
M5 prikaz-minzdrava-rossii-ot-03052024-n-220n-ob-utverzhdenii
12 Безопасность первой помощи
13 Отказ от помощи
16 Приоритет оказания помощи
20 Подручные средства
75 Судорожный приступ
76 Помощь с назначенными препаратами
M6 postanovlenie-pravitelstva-rf-ot-14052025-n-641-ob-utverzhdenii
217 Наблюдение за состоянием реципиента
M7 prikaz-minzdrava-rossii-ot-08042025-n-172n-ob-utverzhdenii
85 Потеря речи
86 Пороги слуха
109 Степень утраты трудоспособности
111 Продолжительность расстройства здоровья
113 Незначительные повреждения
115 Оценка длительных последствий
237 Острота зрения
248 Вестибулярные нарушения
O1 postanovlenie-pravitelstva-rf-ot-30122024-n-1994-ob-utverzhdenii
167 Подключение услуг
183 Плата за смену тарифа
184 Тариф на начало соединения
185 Единица тарификации
198 Срок оплаты
287 Округление стоимости соединения
341 Нарушение срока срочного соединения
O3 postanovlenie-pravitelstva-rf-ot-31122021-n-2607-ob-utverzhdenii
76 Форма заключения и оферта
184 Дифференциация тарифов
185 Валюта расчётов
194 Возврат аванса
209 Расчётный период
211 Возврат за недоступность услуги
215 Временное приостановление услуг
O4 postanovlenie-pravitelstva-rf-ot-07032025-n-293-o-porjadke
257 Предъявление платежных документов
260 Сверка расчётов
309 Ответственность сторон
311 Снижение платы за задержку вывоза
312 Непреодолимая сила
319 Продление договора
O5 postanovlenie-pravitelstva-rf-ot-27112025-n-1912-ob-utverzhdenii
44 Публичность договора
57 Подтверждение брони
88 Время заезда и выезда
91 Цена и состав услуг
106 Поздний выезд
109 Отказ и фактические расходы
O6 postanovlenie-pravitelstva-rf-ot-27052021-n-810-ob-utverzhdenii
52 Льготный проезд
73 Возврат по билетам со скидкой
82 Восстановление билета
91 Стоимость комплекта белья
94 Платное питание
101 Перевозка животных
O7 postanovlenie-pravitelstva-rf-ot-29072013-n-643
32 Предмет договора горячего водоснабжения
45 Расчётный месяц
46 Срок оплаты потребления
111 Неисправные приборы учёта
741 Момент заключения договора подключения
O8 postanovlenie-pravitelstva-rf-ot-29052025-n-783-ob-utverzhdenii
78 Акцепт оферты
135 Виды расчётов
148 Минимальный срок оплаты
192 Односторонний отказ
195 Расторжение за неуплату
201 Расходы на изменение договора
244 Неустойка за просрочку
O9 postanovlenie-pravitelstva-rf-ot-30052026-n-657-ob-utverzhdenii
28 Дистанционная оферта
29 Возникновение обязанности передачи
32 Ознакомление с товаром
34 Доступ к оферте
43 Повторная доставка
49 Расходы на возврат
50 Оплата через третье лицо
PERL
