# Sourced inside public4.sh --test. Synthetic input only.
fplint --no-clippy "$tool/words.rs"
rustfmt --edition 2024 --check "$tool/words.rs"
clippy-driver --edition=2024 -D warnings "$tool/words.rs" -o "$work/clippy"
rustc --edition=2024 --test "$tool/words.rs" -o "$work/tests"
"$work/tests" --test-threads=1
if printf '\xff\n' | "$work/words" >/dev/null 2>&1; then exit 1; fi

# Overlap at the last window, four shared tokens, a repeated window inside this profile.
printf '%s\n' 'префикс ТЕСТ Ёмкости № 12,5 ведер' 'тест емкости 12,5 литров' \
    'тест емкости 12,5 литров за час' 'полностью отдельный текст ровно пять' |
    "$work/words" > "$work/cases"
printf 'Тест емкости 12.5 ведер.\n' | "$work/words" > "$work/banned"
gawk -v keep="$work/kept" -f "$tool/overlap.awk" "$work/cases" "$work/banned" > "$work/report"
cmp "$work/kept" <(printf '2\n4\n')
grep -Fxq $'banned\t1\t1\t1' "$work/report"
grep -Fxq $'internal\t4\t1\t1' "$work/report"
printf 'раз два три четыре\n' | "$work/words" > "$work/short"
if gawk -v keep="$work/reject" -f "$tool/overlap.awk" "$work/short" "$work/banned" >/dev/null; then
    exit 1
else
    [[ $? == 1 ]]
fi

# Reject fields, contacts, proper names, unsupported markup and footnotes.
printf '<p>%s</p>\0' 'Статья 2. Заголовок' \
    '1) правило <b>хранения</b> применяется к медицинским приборам,  находящимся на складе.' \
    '2) запись содержит фамилию врача и другие поля электронной формы для заполнения.' \
    '3) служебное уведомление о получении препарата передается по каналу связи @example.' \
    '4) информация о работе медицинского Телескопа с заглавной буквы внутри предложения.' \
    '5) медицинский прибор хранится в условиях, указанных в таблице<sup>2</sup>.' \
    '6) архивный экземпляр медицинского журнала хранится отдельно от основного набора записей.' |
    gawk -v key=M1 -v start=1 -v finish=6 -f "$tool/extract.awk" > "$work/extract"
[[ $(wc -l < "$work/extract") == 1 ]]
grep -Fq $'p4-M1-0002\tart.2\t1)\t1) правило хранения' "$work/extract"
echo 'public4 local checks passed'
