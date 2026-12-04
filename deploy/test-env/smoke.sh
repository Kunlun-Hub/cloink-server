#!/usr/bin/env bash
# 部署后冒烟检查:
#   1. Dashboard 首页返回 200
#   2. 管理服务健康检查 /health 返回 healthy
#   3. OIDC discovery (Dex) 返回 issuer/authorization_endpoint
#   4. traefik/dashboard/netbird-server 容器处于 running 且健康
#
# 用法:
#   ./smoke.sh [base-url]
# base-url 也可以来自环境变量 TEST_BASE_URL; 都为空时用 .env 的
# DOMAIN/PUBLIC_PORT 拼出 https://<domain>:<port>.
#
# 在非部署主机上只做 HTTP 检查时: SMOKE_SKIP_CONTAINERS=1 ./smoke.sh <url>
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

BASE_URL="${1:-${TEST_BASE_URL:-}}"
if [[ -z "$BASE_URL" ]]; then
  if [[ -f .env ]]; then
    set -a
    # shellcheck disable=SC1091
    source ./.env
    set +a
  fi
  : "${DOMAIN:?未提供 base-url, 且 .env 中没有 DOMAIN}"
  BASE_URL="https://${DOMAIN}:${PUBLIC_PORT:-8443}"
fi
BASE_URL="${BASE_URL%/}"

# 首次部署时证书可能还在签发, 用重试覆盖 ACME + 服务启动窗口.
CURL_OPTS=(--silent --show-error --max-time 20 --retry 20 --retry-delay 5 --retry-all-errors)
if [[ "${SMOKE_INSECURE:-0}" == "1" ]]; then
  CURL_OPTS+=(-k)
fi

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

http_status() {
  local url="$1"
  # keep the body in a temp file so a failed status can print a hint
  curl "${CURL_OPTS[@]}" --output /dev/null --write-out '%{http_code}' "$url" 2>/dev/null || true
}

echo "==> 检查 Dashboard: ${BASE_URL}/"
status="$(http_status "${BASE_URL}/")"
[[ "$status" == "200" ]] || fail "Dashboard 返回 HTTP ${status:-000}, 期望 200"

echo "==> 检查管理服务健康端点: ${BASE_URL}/health"
health_file="$(mktemp)"
trap 'rm -f "$health_file"' EXIT
status="$(curl "${CURL_OPTS[@]}" --output "$health_file" --write-out '%{http_code}' "${BASE_URL}/health" 2>/dev/null || true)"
[[ "$status" == "200" ]] || fail "健康端点返回 HTTP ${status:-000}, 期望 200"
grep -Eq '"status"[[:space:]]*:[[:space:]]*"healthy"' "$health_file" ||
  fail "健康端点未返回 status=healthy: $(head -c 300 "$health_file")"

echo "==> 检查 OIDC discovery: ${BASE_URL}/oauth2/.well-known/openid-configuration"
oidc_file="$(mktemp)"
trap 'rm -f "$health_file" "$oidc_file"' EXIT
status="$(curl "${CURL_OPTS[@]}" --output "$oidc_file" --write-out '%{http_code}' "${BASE_URL}/oauth2/.well-known/openid-configuration" 2>/dev/null || true)"
[[ "$status" == "200" ]] || fail "OIDC discovery 返回 HTTP ${status:-000}, 期望 200"
grep -q '"issuer"' "$oidc_file" || fail "OIDC discovery 缺少 issuer"
grep -q '"authorization_endpoint"' "$oidc_file" || fail "OIDC discovery 缺少 authorization_endpoint"

if [[ "${SMOKE_SKIP_CONTAINERS:-0}" == "1" ]]; then
  echo "==> 跳过容器检查 (SMOKE_SKIP_CONTAINERS=1)"
else
  command -v docker >/dev/null 2>&1 || fail "找不到 docker; 若要只做 HTTP 检查, 设置 SMOKE_SKIP_CONTAINERS=1"
  echo "==> 检查容器状态"
  for svc in traefik dashboard netbird-server; do
    cid="$(docker compose ps -q "$svc" 2>/dev/null || true)"
    [[ -n "$cid" ]] || fail "容器 $svc 未运行 (docker compose ps 无输出)"
    state="$(docker inspect -f '{{.State.Status}}' "$cid" 2>/dev/null || echo unknown)"
    [[ "$state" == "running" ]] || fail "容器 $svc 状态为 $state, 期望 running"
    health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null || echo none)"
    if [[ "$health" != "none" && "$health" != "healthy" ]]; then
      fail "容器 $svc 健康状态为 $health, 期望 healthy"
    fi
    echo "    $svc: running (health=$health)"
  done
fi

echo "OK: 冒烟检查全部通过 (${BASE_URL})"
