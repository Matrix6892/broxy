# NUL-separated //p elements from libxml. Never keep a byline, a form or a site footer.
BEGIN { RS = "\0"; OFS = "\t" }
function section_ok(k, a, n) {
    if (k == "M1") return a == 2 || (a>=5 && a<=13) || (a>=18 && a<=24) || a==27 ||
        (a>=30 && a<=40) || (a>=43 && a<=49) || (a>=51 && a<=68) || a==70 ||
        a==79 || a==80 || a==84 || (a>=91 && a<=96)
    if (k == "M2") return a==4 || a==11 || a==13 || a==18 || a==21 || (a>=38 && a<=46) ||
        (a>=49 && a<=59) || a==64 || a==67 || a==69
    if (k == "M5") return a>=2 && a<=23
    if (k == "L1") return a==3 || (a>=10 && a<=20) || (a>=22 && a<=25) ||
        (a>=30 && a<=32) || (a>=35 && a<=49)
    if (k == "L2") return a>=3 && a<=16
    if (k == "L3") return a>=3 && a<=23
    if (k == "C2") return n<=81 || (n>=116 && n<=134) || n>=139
    return k ~ /^(M[34]|C[1345])$/
}
# A general provision can name the state. Reject unexpected proper nouns entirely.
function capitals_ok(s,    n,i,w) {
    n=split(s,w,/[^А-Яа-яЁё]+/)
    for (i=1; i<=n && w[i]==""; i++) {}
    for (i=i+1; i<=n; i++) {
        if (w[i] !~ /[А-ЯЁ]/) continue
        if (w[i] ~ /^(Российск(ая|ую|ой)|Федераци(я|и|ю)|России|Правительств(о|ом|а)|Банк(а|ом)?|Федеральн(ый|ым|ого|ому|ом)|Настоящ(его|им)|ВИЧ|СГА|СПИД|ДНК|РНК|ПЦР|ИФА|РФ|ЭКГ|ОМС|СП|А|Б|В|Г|Д|Е|К|М|С|Т|У|Ф)$/) continue
        return 0
    }
    return 1
}
# Require a signal that could be mistaken for a personal, medical or financial disclosure.
function relevant(k, s) {
    if (k ~ /^L/) return s ~ /страхов|страху|персональн|субъект|согласие|договор|кредит|плат[её]ж|за[её]м|займ|счет|счёт|полис|долг|доход|тариф|оплат|взнос|деньг|денежн|сведени|документ|пациент|медицинск|диагно|удостовер|задолж|доступ|блокир|тайн|конфиденц/
    if (k == "M3") return 1
    return s ~ /медицин|помощ|болезн|больн|жалоб|здоров|врач|пациент|лечени|лекарств|препарат|диагно|симптом|травм|заболев|зараже|профилакти|инфекц|анализ|донор|исследован|освидетельств|обследован|рождени|осмотр|терап|беременн|реб[её]н|смерт|возраст|привив|иммун|госпитал|вакцин|диспансер|экспертиз|химико|кров|моч[аиу]|вич|рнк|днк|вирус|лептоспир|стрептококк|сга-|корь|кори|краснух|паротит|опьянен|наркотич|инвалид|зависим|табак|табачн|никотин|психич/
}
NR < start || NR > finish { next }
{
    s=$0
    gsub(/<\/?(p|b|strong|em|i|u)>/,"",s)
    gsub(/[[:space:] ]+/," ",s)
    sub(/^ /,"",s); sub(/ $/,"",s)
    if (match(s,/^Статья ([0-9]+)\./,m)) { article=m[1]; next }
    if (!section_ok(key,article+0,NR)) next
    if (length(s)<65 || length(s)>460 || s !~ /^[0-9]+([.][0-9]+)*[.)]? /) next
    if (s !~ /[.;]$/ || s ~ /[^А-Яа-яЁё0-9 №(),.;:%«»"–—\/-]/) next
    if (s ~ /[0-9]{5}|[А-ЯЁ][.][[:space:]]*[А-ЯЁ][.]|[0-9]{2}[- ][0-9]{2}[- ][0-9]{2}/) next
    if (tolower(s) ~ /телефон|электронной почт|номер факса|паспорт|фамили|отчеств|индекс[ау]? почт|приложени|собрание законодательств|зарегистрирован[ао]? в мин|утративш|вступает в силу/) next
    if (!capitals_ok(s) || !relevant(key,tolower(s))) next
    split(s,part," ")
    print sprintf("p4-%s-%04d",key,NR), (article ? "art."article : "annex"), part[1], s
    count++
}
END { if (NR<finish || !count) {print "incomplete act " key > "/dev/stderr"; exit 1} }
