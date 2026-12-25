#!/usr/bin/env bash
# Embedded by the fixed-catalogue sender. No remote endpoint or credential in argv.
set +x
set -eu
ulimit -c 0
. "$HOME/.config/deepseek/env" >/dev/null 2>&1
[[ ${DEEPSEEK_BASE_URL:-} == https://api.deepseek.com && -n ${DEEPSEEK_API_KEY:-} ]]
export DEEPSEEK_API_KEY
exec curl --disable --silent --fail --proto '=https' --connect-timeout 20 --max-time 155 --max-filesize 262144 \
    --variable %DEEPSEEK_API_KEY --expand-header 'Authorization: Bearer {{DEEPSEEK_API_KEY}}' \
    --header 'Content-Type: application/json' --data-binary @- https://api.deepseek.com/chat/completions
