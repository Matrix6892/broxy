#!/usr/bin/env bash
set -euo pipefail
[[ ${DRILL:?} == /*/broxy-drill.???????? && $DRILL != *..* && -d $DRILL && -O $DRILL && $1 == --user ]]
shift
if [[ $1 == show ]]; then
    [[ $3 == -p && $5 == --value ]]
    printf '%s %s %s\n' "$1" "$2" "$4" >"$DRILL/request"
else
    printf '%s %s\n' "$1" "${2:-}" >"$DRILL/request"
fi
IFS= read -r -t 20 reply <"$DRILL/reply"
if [[ $reply == FAIL5 ]]; then exit 5; fi
[[ $reply != FAIL ]]
printf '%s\n' "$reply"
