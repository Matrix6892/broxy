#!/usr/bin/env bash
# One reflective refinement, on synthetic R3 validation data only. Compare
# label changes at a fixed threshold. A lower cut is an independent ablation.
set -euo pipefail
umask 077
lab=tools/gate2_lab
val=.broxy/gate2-round3/data1/val.jsonl
e=.broxy/gate2-round4/evidence
base=ru_pii_person,ru_pii_location,ru_pii_date,ru_pii_phone,ru_pii_email,ru_pii
iter() {
    bash "$lab/bench-r4.sh" "$1" gliner4 dev "$2" "$3"
    jq -s --slurpfile data "$e/$1/dev.json" '
        $data[0].routes as $routes | if length!=($routes|length) then error("routes") else
        [to_entries[]|{category:(.value.gold_spans[0].kind // "safe"),status:$routes[.key][1]}]
        |group_by(.category)|map({category:.[0].category,failures:map(select(.status=="Leak"))|length})
        end' "$val" > "$e/$1/error-types.json"
}
iter glabel0 "$base" 0.5
labels=$base
while read -r category;do
    case $category in
        person) labels+=',фамилия имя отчество' ;;
        employee) labels+=',сведения о сотруднике' ;;
        address) labels+=',домашний адрес' ;;
        commercial_secret) labels+=',конфиденциальные условия сделки' ;;
        patient) labels+=',данные пациента и диагноз' ;;
        *) exit 1 ;;
    esac
done < <(jq -r '.[]|select(.failures>0)|.category' "$e/glabel0/error-types.json")
[[ $labels != "$base" ]]
iter glabel1 "$labels" 0.5
iter glabel2 "$labels" 0.3
jq -s 'map({bad:.counts.leaked,blocked:.blocked,over:.counts.over,p95:.p95_us})
     |to_entries|sort_by(.value.bad,.value.blocked,.value.over,.value.p95)' "$e"/glabel{0,1,2}/dev.json > "$e/labels.json"
sha256sum "$e"/glabel{0,1,2}/{error-types,dev}.json "$e"/glabel{0,1,2}/backend.txt "$e/labels.json" > "$e/labels.sha256"
