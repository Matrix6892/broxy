#!/usr/bin/env bash
# Rebuild the signed R4 baseline in an isolated RAM slot. No corpus text on stdout.
set -euo pipefail
set -eu;umask 077;date -u; old=.broxy/gate2-round2;prev=.broxy/gate2-round3;b=.broxy/gate2-round4;lab=tools/gate2_lab;d=.broxy/gate2-round45;e=$d/evidence;
[[ $(stat -f -c %T "${TMPDIR:?}") == tmpfs && $(stat -f -c %T "${CARGO_TARGET_DIR:?}") == tmpfs ]]
e="$d/${1:?new diagnostic directory}"
[[ $1 =~ ^[a-z0-9_-]+$ ]]
mkdir "$e"
sha256sum --strict --quiet -c "$d/base.sha256"
root=$PWD
work=$(mktemp -d "$TMPDIR/d45.XXXXXX")
pid=
trap 'if [[ -n $pid ]];then kill "$pid" 2>/dev/null || true;wait "$pid"||true;fi;rm -rf -- "$work"' EXIT
(cd "$b/e4";sha256sum --strict --quiet -c SHA256SUMS)
sha256sum --strict --quiet -c "$b/SHA256SUMS"
git archive fbe4178 |tar -xf - -C "$work"
tar -xzf "$d/baseline.tgz" -C "$work"
cd "$work"
g=crates/broxy-gate2d
sed -i '/let reply = chain.predict/i\        eprintln!("{{\\"start\\":true}}");' "$g/src/shell/defense.rs"
cat >>"$g/src/shell/defense/arbiter.rs" <<'RS'
fn geometry(text:&str,hits:&[Hit])->Vec<(usize,usize)>{hits.iter().flat_map(|h|text.match_indices(&h.substring).map(|(a,s)|(a,a+s.len()))).collect()}
RS
sed -i '/let (observed, mut hits)/a\        eprintln!("{}",serde_json::json!({"hits":geometry(text,&hits),"refs":observed.ctx.refs,"anchor":format!("{:?}",observed.ctx.anchor),"kinds":observed.kinds,"genre":observed.ctx.genre}));' "$g/src/shell/defense/arbiter.rs"
sed -i '/let (out, n) = reverify::structured_local/i\                eprintln!("{}",serde_json::json!({"exact":geometry(text,&hits),"force":vote==Decision::Clause}));' "$g/src/shell/defense/arbiter.rs"
sed -i '/    let retained = sample/i\    eprintln!("{}",serde_json::json!({"masks":masked.iter().map(|r|(r.start,r.end)).collect::<Vec<_>>()}));' "$g/src/shell/audit.rs"
sed -i '/    let (outcome, kept) = inspect_retained/i\    eprintln!("{}",serde_json::json!({"gold":item.sample.gold.iter().map(|r|(r.start,r.end)).collect::<Vec<_>>(),"indices":item.sample.text.char_indices().map(|(i,_)|i).collect::<Vec<_>>()}));' "$g/examples/r3.rs"
cat >"$g/examples/types45.rs" <<'RS'
#[path = "e4/input.rs"] mod input;
use broxy_gate2d::{domain::corpus::decode,shell::Result};
fn main()->Result<()>{
    let p=std::path::Path::new(".broxy/gate2-round4/e4/inputs");
    let mut map=std::collections::BTreeMap::new();
    for (k,n) in [("domain",900),("entity",910)]{
        for r in input::hive(p,k,n)?{map.insert(r.id.to_owned(),r);}
    }
    input::csv(&p.join("test.csv"),2841,|i,row|{if let Ok(r)=input::red(i,row){map.insert(r.id.to_owned(),r);} Ok(())})?;
    for l in std::fs::read_to_string(p.join("../e4.jsonl"))?.lines(){
        let row=decode(l)?;
        let src=map.get(&row.id).ok_or("missing")?;
        if row.text!=src.text {return Err("mismatch".into());}
        let mut shapes=vec![];
        for h in row.gold_spans{
            let r=src.spans.iter().find(|s|s.text==h.substring).ok_or("span")?;
            let mut pattern=String::new();let mut last=' ';let mut n=0;
            for c in h.substring.chars().chain(std::iter::once('\0')){
                let k=if c.is_ascii_digit(){'D'}else if c.is_ascii_alphabetic(){'L'}else if c.is_alphabetic(){'R'}else if c.is_whitespace(){'_'}else if c=='\0'{'\0'}else{'-'};
                if k!=last && n>0{pattern.push(last);pattern.push_str(&n.to_string());n=0;}
                last=k;n+=1;
            }
            let before=src.text.get(..r.start).ok_or("before")?.to_lowercase();
            let nearby=before.get(before.ceil_char_boundary(before.len().saturating_sub(95))..).ok_or("near")?;
            let anchor=["паспорт","сери","номер","cvv","cvc","код","пин","карт","token","токен","секрет","ключ","водит","прав","счёт","счет","рожд","удостовер","api","инн","снилс","полис","адрес","ip","тел","сайт","ссыл","почт"].iter().any(|k|nearby.contains(k));
            shapes.push(serde_json::json!([r.label,pattern,anchor]));
        }
        println!("{}",serde_json::json!([src.group.starts_with("red"),shapes]));
    }
    Ok(())
}
RS
cargo build --offline --locked -qp broxy-gate2d --bin broxy-gate2d --example r3 --example types45
cd "$root"; bin=$CARGO_TARGET_DIR/debug; "$bin/examples/types45" > "$work/labels"

cat "$work/labels" | jq -sc --slurpfile rows "$b/e4/e4.jsonl" '. as $all | [range(length) as $i|$rows[$i] as $x|if ($all[$i][1]|length)!=($x.gold_spans|length) then error("count") else [range($x.gold_spans|length) as $j | $x.gold_spans[$j].substring as $s|range($x.text|indices($s)|length)|$all[$i][1][$j][0]] end]' > "$e/e4-labels.json"; jq -c '[length,(map(length)|add)]' "$e/e4-labels.json"
for tag in dual3-dynamic r3fixed;do
    for part in e3 e4 local;do
        case "$part" in e3) data="$prev/names/e3.jsonl";; e4) data="$b/e4/e4.jsonl";; local) data="$b/local4/local.jsonl";;esac
        sock="$work/test.sock";trace="$work/routes"
        "$bin/broxy-gate2d" bench-policy "$b/evidence/$tag/policy.json" "$sock" "$trace" 2>"$work/arb" & pid=$!
        for ((i=0;i<400;i++));do if [[ -S $sock ]];then break;fi;kill -0 "$pid";sleep .1;done
        "$bin/examples/r3" "$sock" "$trace" "$data" 2>"$work/proxy" > "$work/result" || { echo "trace error";exit 1;}
        kill "$pid";wait "$pid"||true;pid=;rm -f "$sock" "$trace"
        jq -e --slurpfile baseline "$b/evidence/$tag/$part.json" '[.counts,.kept,.routes]==($baseline[0]|[.counts,.kept,.routes])' "$work/result" >/dev/null || echo drift
        jq -n --slurpfile a "$work/arb" --slurpfile p "$work/proxy" --slurpfile run "$work/result" --slurpfile labels "$work/labels" --arg part "$part" '
def rows: reduce .[] as $x ([]; if $x.start==true or $x.gold!=null then .+[$x] else .[-1]+=$x end);
($a|rows) as $arb|($p|rows) as $proxy|
if (($arb|length)!=($proxy|length) or ($proxy|length)!=$run[0].n) then error("trace count") else
[range($run[0].n) as $i|($arb[$i]+$proxy[$i]) as $x|
($run[0].routes[$i]) as $event|
($x.indices | map(. as $v|select(all($x.gold[]; .[0]>$v or .[1]<=$v)))) as $use|
($use|map(. as $v|select($event[1]=="Blocked" or any($x.masks[]?;.[0]<=$v and .[1]>$v)))) as $lost|
{route:([$event[0]]|implode),result:$event[1],positive:($x.gold|length>0),hits:(if $x.hits==null then -1 else ($x.hits|length) end),refs:$x.refs,anchor:$x.anchor,genre:$x.genre,kinds:$x.kinds,loss:($lost|length),useful:($use|length),forced:($x.force//false),len:($x.indices|length),
source: (if $part=="e4" and $labels[$i][0] then "red" else "other" end),
miss:(if $part=="e4" and $event[1]=="Leak" then [range($x.gold|length) as $j |$x.gold[$j] as $g|select(any(range($g[0];$g[1]); . as $v|all($x.masks[]?; .[0]>$v or .[1]<=$v))) | $labels[$i][1][$j]] else [] end),
orig:([$lost[]|. as $v|select(any($x.hits[]?;.[0]<=$v and .[1]>$v))]|length),
exact:([$lost[]|. as $v|select(any($x.exact[]?;.[0]<=$v and .[1]>$v))]|length)}] end' > "$work/reduced"
        cp "$work/reduced" "$e/$tag-$part.json"
        jq -c --arg tag "$tag" --arg part "$part" '[$tag,$part,length,(map(.loss)|add)]' "$work/reduced"
    done
done
date -u
sha256sum "$e/"*.json > "$e/diagnosis.sha256"
