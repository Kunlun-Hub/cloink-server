#!/usr/bin/env bash
# 从 .env 生成运行时文件:
#   config.yaml          netbird-server 配置 (含密钥, 600)
#   dashboard.env        dashboard 环境变量
#   traefik/traefik.yml  Traefik 静态配置 (含 ACME 解析器)
#   traefik/dynamic.yml  Traefik 路由
#   secrets.env          首次运行时生成的密钥, 之后重复使用 (600)
#
# 幂等: 重复执行不会轮换密钥; 改 .env 后重跑即可更新生成文件.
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

: "${DOMAIN:?必须在 .env 中设置 DOMAIN}"
: "${ACME_EMAIL:?必须在 .env 中设置 ACME_EMAIL, 用于证书到期通知}"
PUBLIC_PORT="${PUBLIC_PORT:-8443}"
STUN_PORT="${STUN_PORT:-3478}"
LOG_LEVEL="${LOG_LEVEL:-info}"
ACME_DNS_PROVIDER="${ACME_DNS_PROVIDER:-cloudflare}"
ACME_DNS_RESOLVERS="${ACME_DNS_RESOLVERS:-223.5.5.5:53,119.29.29.29:53}"
ACME_DNS_DELAY="${ACME_DNS_DELAY:-0}"

[[ "$ACME_DNS_DELAY" =~ ^[0-9]+$ ]] || {
  echo "ACME_DNS_DELAY 必须是非负整数秒" >&2
  exit 1
}

# 兼容旧 .env: test 是 2026-08 feature 分支的旧 dashboard 镜像.
if [[ "${DASHBOARD_TAG:-main}" == "test" ]]; then
  echo "警告: DASHBOARD_TAG=test 是旧的 feature 镜像; 建议在 .env 中改为 main." >&2
fi

# 把逗号分隔的解析器转成 YAML flow 列表, 供静态配置里的
# dnsChallenge.resolvers 使用.
acme_resolvers_yaml=""
IFS=',' read -r -a acme_resolver_list <<<"$ACME_DNS_RESOLVERS"
for resolver in "${acme_resolver_list[@]}"; do
  resolver="${resolver//[[:space:]]/}"
  [[ -n "$resolver" ]] || continue
  acme_resolvers_yaml+="\"${resolver}\", "
done
[[ -n "$acme_resolvers_yaml" ]] || {
  echo "ACME_DNS_RESOLVERS 不能为空" >&2
  exit 1
}
acme_resolvers_yaml="[${acme_resolvers_yaml%, }]"

command -v openssl >/dev/null 2>&1 || {
  echo "缺少 openssl; 请先安装" >&2
  exit 1
}

if [[ ! -f secrets.env ]]; then
  echo "生成新密钥 -> secrets.env"
  (umask 077 && {
    printf 'AUTH_SECRET=%s\n' "$(openssl rand -base64 32 | tr -d '\n')"
    printf 'STORE_ENCRYPTION_KEY=%s\n' "$(openssl rand -base64 32 | tr -d '\n')"
    printf 'SESSION_COOKIE_ENCRYPTION_KEY=%s\n' "$(openssl rand -base64 32 | tr -d '\n')"
  } > secrets.env)
fi

set -a
# shellcheck disable=SC1091
source ./secrets.env
set +a

: "${AUTH_SECRET:?secrets.env 缺少 AUTH_SECRET}"
: "${STORE_ENCRYPTION_KEY:?secrets.env 缺少 STORE_ENCRYPTION_KEY}"
: "${SESSION_COOKIE_ENCRYPTION_KEY:?secrets.env 缺少 SESSION_COOKIE_ENCRYPTION_KEY}"

render() {
  local template="$1" output="$2"
  sed \
    -e "s|__DOMAIN__|${DOMAIN}|g" \
    -e "s|__PUBLIC_PORT__|${PUBLIC_PORT}|g" \
    -e "s|__STUN_PORT__|${STUN_PORT}|g" \
    -e "s|__LOG_LEVEL__|${LOG_LEVEL}|g" \
    -e "s|__AUTH_SECRET__|${AUTH_SECRET}|g" \
    -e "s|__STORE_ENCRYPTION_KEY__|${STORE_ENCRYPTION_KEY}|g" \
    -e "s|__SESSION_COOKIE_ENCRYPTION_KEY__|${SESSION_COOKIE_ENCRYPTION_KEY}|g" \
    -e "s|__ACME_EMAIL__|${ACME_EMAIL}|g" \
    -e "s|__ACME_DNS_PROVIDER__|${ACME_DNS_PROVIDER}|g" \
    -e "s|__ACME_DNS_RESOLVERS__|${acme_resolvers_yaml}|g" \
    -e "s|__ACME_DNS_DELAY__|${ACME_DNS_DELAY}|g" \
    "$template" >"$output"
}

render config.yaml.tmpl config.yaml
chmod 600 config.yaml

render dashboard.env.tmpl dashboard.env
chmod 600 dashboard.env

render traefik/traefik.yml.tmpl traefik/traefik.yml
render traefik/dynamic.yml.tmpl traefik/dynamic.yml

echo "已生成:"
echo "  config.yaml"
echo "  dashboard.env"
echo "  traefik/traefik.yml"
echo "  traefik/dynamic.yml"
echo "对外地址: https://${DOMAIN}:${PUBLIC_PORT}"
