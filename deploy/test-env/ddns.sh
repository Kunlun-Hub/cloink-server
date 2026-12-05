#!/usr/bin/env bash
# 把 Cloudflare 上的一条 A 记录更新为当前公网 IP.
#
# 数据源: 解析 DDNS_SOURCE_NAME (默认 ddns-cmcc.4w.ink) 的 A 记录得到公网 IP,
# 适合动态 PPPoE 环境. 目标记录由 ZONE_ID + RECORD_ID 定位, 记录名取自
# DDNS_RECORD_NAME (默认 DOMAIN), 内容与当前 IP 不同时才 PATCH.
#
# 用法:
#   ./ddns.sh                 # 正常更新
#   DDNS_DRY_RUN=1 ./ddns.sh  # 只打印变更, 不调用 PATCH
#
# .env 中需要: CF_DNS_API_TOKEN, ZONE_ID, RECORD_ID, DOMAIN (或 DDNS_RECORD_NAME)
# 依赖: curl, dig 或 getent, jq 或 python3.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ ! -f .env ]]; then
  echo "缺少 .env; 先执行: cp .env.example .env 并填写" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1091
source ./.env
set +a

DDNS_SOURCE_NAME="${DDNS_SOURCE_NAME:-ddns-cmcc.4w.ink}"
DDNS_RECORD_NAME="${DDNS_RECORD_NAME:-${DOMAIN:-}}"
ZONE_ID="${ZONE_ID:-${CF_ZONE_ID:-}}"
RECORD_ID="${RECORD_ID:-${CF_RECORD_ID:-}}"
DDNS_DRY_RUN="${DDNS_DRY_RUN:-0}"

: "${CF_DNS_API_TOKEN:?必须在 .env 中设置 CF_DNS_API_TOKEN}"
: "${ZONE_ID:?必须在 .env 中设置 ZONE_ID}"
: "${RECORD_ID:?必须在 .env 中设置 RECORD_ID}"
: "${DDNS_RECORD_NAME:?必须在 .env 中设置 DOMAIN 或 DDNS_RECORD_NAME}"

if ! command -v curl >/dev/null 2>&1; then
  echo "缺少 curl" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
  echo "需要 jq 或 python3 来解析 Cloudflare 响应" >&2
  exit 1
fi

log() {
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"
}

is_ipv4() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
}

resolve_source_ip() {
  local name="$1" ip=""
  if command -v dig >/dev/null 2>&1; then
    ip="$(dig +short A "$name" 2>/dev/null | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | head -n1 || true)"
  fi
  if [[ -z "$ip" ]] && command -v getent >/dev/null 2>&1; then
    ip="$(getent ahostsv4 "$name" 2>/dev/null | awk 'NR==1{print $1}' || true)"
  fi
  printf '%s' "$ip"
}

json_success() {
  if command -v jq >/dev/null 2>&1; then
    jq -e '.success == true' >/dev/null
  else
    python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("success") is True else 1)'
  fi
}

json_content() {
  if command -v jq >/dev/null 2>&1; then
    jq -r '.result.content // empty'
  else
    python3 -c 'import json,sys; r=json.load(sys.stdin).get("result") or {}; print(r.get("content") or "")'
  fi
}

new_ip="$(resolve_source_ip "$DDNS_SOURCE_NAME")"
if [[ -z "$new_ip" ]] || ! is_ipv4 "$new_ip"; then
  log "无法解析 ${DDNS_SOURCE_NAME} 的 IPv4 地址 (得到 '${new_ip}')"
  exit 1
fi

api="https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/dns_records/${RECORD_ID}"
auth="Authorization: Bearer ${CF_DNS_API_TOKEN}"

resp="$(curl -fsS --max-time 15 -H "$auth" -H "Accept: application/json" "$api")" ||
  {
    log "获取 Cloudflare 记录失败"
    exit 1
  }
json_success <<<"$resp" || {
  log "Cloudflare 返回失败: $resp"
  exit 1
}
current_ip="$(json_content <<<"$resp")"

if [[ "$current_ip" == "$new_ip" ]]; then
  log "${DDNS_RECORD_NAME} 已是 ${new_ip}, 无需更新"
  exit 0
fi

log "${DDNS_RECORD_NAME}: ${current_ip:-<empty>} -> ${new_ip}"
if [[ "$DDNS_DRY_RUN" == "1" ]]; then
  log "DDNS_DRY_RUN=1, 跳过 PATCH"
  exit 0
fi

body="$(printf '{"content":"%s"}' "$new_ip")"
resp="$(curl -fsS --max-time 15 -X PATCH \
  -H "$auth" -H "Content-Type: application/json" \
  --data "$body" "$api")" ||
  {
    log "PATCH ${DDNS_RECORD_NAME} 失败"
    exit 1
  }
json_success <<<"$resp" || {
  log "PATCH 返回失败: $resp"
  exit 1
}

log "已更新 ${DDNS_RECORD_NAME} -> ${new_ip}"
