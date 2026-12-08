# Cloink 测试环境部署

本目录是 `ohoimager/cloink-new-server`（Management + Signal + Relay + STUN 合体镜像）
与 `ohoimager/cloink-new-dashboard` 的测试环境编排。设计前提：

- 机器有公网 IP，但 **80/443 不可用**，对外只开 **8443/tcp**。
- TLS 两种模式：`CERT_MODE=acme`（DNS-01 自动签发，默认）或
  `CERT_MODE=custom`（挂载已有证书；测试机使用 certd 签发的 `*.4w.ink` 通配证书）。
- STUN 使用 **3478/udp**。
- 部署由 GitHub Actions 自托管 runner（标签 `cloink-test`）执行。

## 目录内容

| 文件 | 作用 |
| --- | --- |
| `docker-compose.yml` | traefik + dashboard + netbird-server，proxy/crowdsec 为可选 profile |
| `traefik/traefik.yml.tmpl` | 静态配置模板（入口、file provider、ACME 解析器），渲染为 `traefik/traefik.yml` |
| `traefik/dynamic.yml.tmpl` | 路由模板，`render.sh` 渲染为 `traefik/dynamic.yml` |
| `config.yaml.tmpl` | 合体服务配置模板，渲染为 `config.yaml` |
| `dashboard.env.tmpl` | Dashboard 环境变量模板 |
| `render.sh` | 从 `.env` 生成上述运行时文件，并首次生成 `secrets.env` |
| `.env.example` | 全部可配置项（中文注释），复制为 `.env` |
| `smoke.sh` | 部署后检查 Dashboard / 健康端点 / OIDC / 容器状态 |
| `ddns.sh` | 动态公网 IP：解析数据源域名并 PATCH Cloudflare A 记录 |
| `.github/workflows/deploy-test.yml` | CI 部署 + 失败自动回滚 |

运行时生成且不应提交：`.env`、`secrets.env`、`config.yaml`、`dashboard.env`、
`traefik/traefik.yml`、`traefik/dynamic.yml`、custom 模式的证书目录 `certs/`
（见 `.gitignore`）。

## 1. 服务器要求

| 项目 | 要求 |
| --- | --- |
| 系统 | Ubuntu 22.04/24.04 或 Debian 12（其他发行版需自行调整 runner 安装） |
| Docker | 24+，含 Compose v2（`docker compose version` 可用） |
| 资源 | 最低 1 vCPU / 1 GB 内存 / 10 GB 磁盘 |
| 工具 | `openssl`、`curl`、`bash`、`git`；ddns.sh 另需 `jq` 或 `python3` |

```bash
# Docker 官方安装脚本
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"   # 重新登录后生效
docker compose version
```

### DNS 与端口

1. 在 DNS 服务商添加 **A 记录**：`vpn.example.com -> <公网 IP>`。
2. 防火墙/安全组放行：

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| 8443 | TCP | Dashboard / Management API / gRPC / Dex / Relay 的 HTTPS |
| 3478 | UDP | STUN |

8443 上的管理端 h2c 路由必须同时覆盖 management、signal、proxy、flow 四个 gRPC
服务（`/management.ManagementService/`、`/signalexchange.SignalExchange/`、
`/management.ProxyService/`、`/flow.FlowService/`）；漏掉任一前缀该服务会被
dashboard 兜底路由命中并返回 404，例如 flow 流会报 `should have headers`。

**不需要 80/443**：没有发布这两个端口；acme 模式走 DNS-01，custom 模式直接加载
证书文件。

### NAT / 端口转发（云主机或路由器）

- 外部 `8443/tcp -> 宿主机 8443/tcp`
- 外部 `3478/udp -> 宿主机 3478/udp`

合体服务的容器通过 `extra_hosts` 把 `<domain>` 解析到 `host-gateway`，因此 relay
健康检查会连到宿主上的 Traefik，而不是回环访问公网 IP。只要宿主本机能访问
8443 即可；若宿主防火墙拦截了自身发布端口，健康检查仍会失败。

合体模式的已知限制：`/health` 可能返回 **503**（relay 与 management 复用端口，
`listeners` 为 `null`），此时只要 `certificate_valid=true`，`smoke.sh` 会打印
WARN 但不判失败。

## 2. 证书：ACME 或 certd 通配证书

证书来源由 `CERT_MODE` 决定：

| 变量 | 说明 |
| --- | --- |
| `CERT_MODE` | `acme`（默认，Traefik 用 DNS-01 自动签发）或 `custom`（加载已有证书） |
| `CERT_DIR` | custom 模式宿主机证书目录，默认 `./certs`，挂载到容器 `/certs` |
| `CERT_FULLCHAIN` | 证书链文件名，默认 `fullchain.pem` |
| `CERT_KEY` | 私钥文件名，默认 `privkey.pem` |

`render.sh` 按模式生成动态配置：acme 模式的路由用 `certResolver: letsencrypt`；
custom 模式的路由用 `tls: {}`，并在 `traefik/dynamic.yml` 末尾追加
`tls.certificates` 指向 `/certs/<file>`。证书文件只在 Traefik 启动时读取。

### 2.1 测试环境：certd 通配证书（CERT_MODE=custom）

测试机当前使用 **10.10.10.10 上 certd 签发的 `*.4w.ink` 通配证书**
（Let's Encrypt，有效期到 **2026-12-29**），不再走 ACME DNS-01。`.env`：

```dotenv
CERT_MODE=custom
CERT_DIR=./certs
CERT_FULLCHAIN=fullchain.pem
CERT_KEY=privkey.pem
DOMAIN=vpn.4w.ink   # 必须被通配证书覆盖（*.4w.ink 只覆盖一级）
```

`CERT_DIR` 相对 Compose 项目目录，`./certs` 即 `/opt/cloink-test/certs`。
分发与权限：

```bash
install -d -m 700 /opt/cloink-test/certs
install -m 600 fullchain.pem /opt/cloink-test/certs/fullchain.pem
install -m 600 privkey.pem   /opt/cloink-test/certs/privkey.pem
cd /opt/cloink-test && ./render.sh && docker compose up -d
```

- 证书文件 `chmod 600`，目录至少 `700`（目录没有执行位无法进入），由 root
  或 runner 用户持有。
- `fullchain.pem` 必须包含叶子证书 + 中间证书；只放叶子会让部分客户端校验失败。
- 续期/重新分发后必须 **重启 Traefik**：证书文件不是动态配置，执行
  `docker compose restart traefik` 才会重新加载。
- certd 的 `cert.yaml` 是幂等的：重复执行签发/续期不会叠加变更；分发脚本也应
  幂等（先比较 `sha256sum`，内容相同就不重启）。
- 验证：
  `openssl s_client -connect <domain>:8443 -servername <domain> </dev/null 2>/dev/null | openssl x509 -noout -dates`

### 2.2 DNS-01（CERT_MODE=acme，默认）

DNS 验证由 [lego](https://go-acme.github.io/lego/dns/) provider 完成，provider 名称和
凭据都来自 `.env`：

| 变量 | 说明 |
| --- | --- |
| `ACME_EMAIL` | 证书到期通知邮箱，acme 模式必填 |
| `ACME_DNS_PROVIDER` | provider 名称，默认 `cloudflare` |
| `ACME_DNS_RESOLVERS` | 校验用递归 DNS，默认 `223.5.5.5:53,119.29.29.29:53`（海外可改为 1.1.1.1/8.8.8.8） |
| `ACME_DNS_DELAY` | TXT 记录传播慢时增加等待秒数（阿里云/腾讯云建议 60-120） |

这些值由 `render.sh` 写进 `traefik/traefik.yml` 的 `certificatesResolvers`。解析器
必须放在静态配置里：与 `--configFile` 同时使用时，命令行
`--certificatesresolvers.*` 不会注册，且 CLI 只接受全小写参数名。

### Cloudflare（默认）

1. 创建一个仅对目标 zone 有 **Zone → DNS → Edit** 权限的 API Token。
2. 写入 `.env`：

```dotenv
ACME_DNS_PROVIDER=cloudflare
CF_DNS_API_TOKEN=<token>
# 仅当使用 Global API Key 时才需要：
CF_API_EMAIL=you@example.com
```

### 阿里云

```dotenv
ACME_DNS_PROVIDER=alidns
ALICLOUD_ACCESS_KEY=<AccessKeyId>
ALICLOUD_SECRET_KEY=<AccessKeySecret>
ALICLOUD_REGION_ID=cn-hangzhou
ACME_DNS_DELAY=120
```

### 腾讯云

```dotenv
ACME_DNS_PROVIDER=tencentcloud
TENCENTCLOUD_SECRET_ID=<SecretId>
TENCENTCLOUD_SECRET_KEY=<SecretKey>
TENCENTCLOUD_REGION=ap-guangzhou
ACME_DNS_DELAY=120
```

其他 lego provider 同理：设置 `ACME_DNS_PROVIDER` 和该 provider 的凭据环境变量即可
（变量名见 lego 文档，需要额外变量时在 `docker-compose.yml` 的 traefik
`environment` 中补充）。

## 3. 配置如何生成

`render.sh` 复用 `infrastructure_files/getting-started.sh` 的输出形状：

- `config.yaml` 对应 `render_combined_yaml()`；
- `dashboard.env` 对应 `render_dashboard_env()`；
- `traefik/traefik.yml` 由 `traefik/traefik.yml.tmpl` 渲染，acme 模式包含
  静态 `certificatesResolvers.letsencrypt`，custom 模式会删掉该块；
- `traefik/dynamic.yml` 由 `traefik/dynamic.yml.tmpl` 渲染，`__ROUTER_TLS__`
  按模式替换为 `tls: { certResolver: letsencrypt }` 或 `tls: {}`，custom 模式
  额外追加 `tls.certificates`；
- 路由等价于 `render_docker_compose_traefik_builtin()` 生成的 Traefik 标签，
  这里改成 file provider + 模板。

与 getting-started 默认值的差异：

| 项目 | getting-started 默认 | 本测试环境 |
| --- | --- | --- |
| 对外端口 | 443 | **8443**（`PUBLIC_PORT`） |
| TLS | TLS-01（需要 443） | acme: DNS-01；custom: 挂载 certd 证书 |
| Traefik 发布端口 | 80 + 443 | **仅 8443** |
| ACME 解析器位置 | CLI 参数 | 仅 acme 模式，写在静态配置 `certificatesResolvers` |
| 路由来源 | Docker labels | file provider（`traefik/dynamic.yml`） |
| 信任前置代理 | 固定 Traefik IP | `trustedHTTPProxiesCount: 1` |

镜像 tag 默认值：`SERVER_TAG=test`；`DASHBOARD_TAG=main`。dashboard 的 `test`
tag 是 feature 分支的旧镜像（2026-08），main 分支推送的是 `main`/`latest`，
不要再用 `test`。已有 `.env` 若还写着 `DASHBOARD_TAG=test`，请改成 `main`
（或删掉该行使用默认值），否则仍会拉旧镜像；`render.sh` 发现时会打印警告。

`render.sh` 会在首次运行时生成并保存三个密钥到 `secrets.env`（权限 600），后续
重复执行沿用，不会轮换：

- `AUTH_SECRET`（Relay 认证）
- `STORE_ENCRYPTION_KEY`（存储字段加密，base64 32 字节）
- `SESSION_COOKIE_ENCRYPTION_KEY`（内置 Dex 会话 Cookie，base64 32 字节）

## 4. 安装 GitHub Actions 自托管 Runner

以专用用户 `runner` 为例（若直接使用当前用户，请保证该用户在 `docker` 组）：

```bash
sudo useradd -m -s /bin/bash runner
sudo usermod -aG docker runner

# 在 GitHub: Settings -> Actions -> Runners -> New self-hosted runner 获取 token
sudo -u runner -H bash <<'EOF'
mkdir -p ~/actions-runner && cd ~/actions-runner
curl -fsSL -o runner.tar.gz \
  https://github.com/actions/runner/releases/download/v2.319.1/actions-runner-linux-x64-2.319.1.tar.gz
tar xzf runner.tar.gz
./config.sh \
  --url https://github.com/Kunlun-Hub/cloink-server \
  --token <RUNNER_TOKEN> \
  --labels cloink-test \
  --unattended \
  --work _work
sudo ./svc.sh install runner
sudo ./svc.sh start
EOF
```

确认 runner 在线且标签包含 `cloink-test`：仓库 Settings → Actions → Runners。

### 部署目录

选择一个**持久**目录（不要放在 runner 的 `_work` 里，checkout 会清理未跟踪文件）：

```bash
sudo install -d -o runner -g runner /opt/cloink-test
sudo -u runner cp /path/to/cloink-server/deploy/test-env/.env.example /opt/cloink-test/.env
sudo -u runner chmod 600 /opt/cloink-test/.env
sudo -u runner vi /opt/cloink-test/.env
```

在仓库 **Settings → Secrets and variables → Actions → Variables** 添加：

| 变量 | 说明 |
| --- | --- |
| `TEST_DEPLOY_PATH` | 部署目录，例如 `/opt/cloink-test` |
| `TEST_BASE_URL` | 可选，例如 `https://vpn.example.com:8443`；留空时 `smoke.sh` 用 `.env` 拼 |

部署不需要 GitHub Secrets：DNS Token 只保存在服务器的 `.env`。工作流
（`deploy-test.yml`）负责把本目录代码同步到 `TEST_DEPLOY_PATH`，并保留
`.env` / `secrets.env` / 生成文件。

## 5. 首次部署

`.env` 准备好后，任选一种方式触发 `.github/workflows/deploy-test.yml`：

- GitHub UI → Actions → **Deploy test environment** → Run workflow；
- 服务器上手动执行一次等价流程：

```bash
cd /opt/cloink-test
# 从仓库同步代码文件（首次可手工 cp，之后由 workflow 完成）
cp -a /path/to/cloink-server/deploy/test-env/. .
chmod +x render.sh smoke.sh
./render.sh
docker compose pull
docker compose up -d
./smoke.sh
```

`smoke.sh` 应输出 `OK: 冒烟检查全部通过`。首次签发证书可能要等几十秒，Traefik
会异步完成 ACME 流程；若失败先看 `docker compose logs traefik`。

### 触发时机

- `workflow_run`：`Build and push Cloink server` 在 `main` 上成功结束后自动部署；
- `repository_dispatch`（`deploy-test`）：供 dashboard 仓库在镜像构建后调用；
- `workflow_dispatch`：手动。

Dashboard 仓库可这样触发（需要对该仓库有写权限的 token）：

```bash
curl -X POST \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  https://api.github.com/repos/Kunlun-Hub/cloink-server/dispatches \
  -d '{"event_type":"deploy-test"}'
```

## 6. 回滚

### 自动回滚

工作流在 `docker compose pull` 前记录当前容器的镜像 tag 与 image ID 到
`.rollback/`。任意后续步骤失败时，会把旧 image ID 重新打回原 tag 并
`docker compose up -d`，然后让 job 保持失败状态。

### 手动回滚

```bash
cd /opt/cloink-test
# 方式一：在 .env 固定上一版 tag
sed -i 's/^SERVER_TAG=.*/SERVER_TAG=sha-<oldsha>/' .env
./render.sh
docker compose pull netbird-server
docker compose up -d
./smoke.sh

# 方式二：使用工作流记录的旧镜像
docker tag "$(cat .rollback/netbird-server.id)" "$(cat .rollback/netbird-server.image)"
docker compose up -d
```

> SQLite 存储是向前迁移的。若新版本已升级数据库结构，回滚旧镜像可能失败；
> 升级前建议先备份 `netbird-data` 卷。

## 7. 日志

```bash
cd /opt/cloink-test
docker compose logs -f traefik        # 访问日志、ACME 证书流程
docker compose logs -f netbird-server # 合体服务（Management/Signal/Relay/Dex）
docker compose logs -f dashboard
docker compose ps                     # 容器与健康状态
docker compose exec traefik ls -l /acme   # acme.json 所在卷
```

容器日志已限制为 `50m × 3`，避免占满磁盘。

## 8. 客户端接入

对外入口统一是 `https://<DOMAIN>:<PUBLIC_PORT>`（默认 8443）。

- **CLI**：
  ```bash
  netbird up --management-url https://vpn.example.com:8443
  ```
- **桌面端**：登录页选择“使用自定义 Management Server”，填
  `https://vpn.example.com:8443`。
- **Android**：高级设置 / Advanced → Management Server 填
  `https://vpn.example.com:8443`。

Relay 会自动下发为 `rels://vpn.example.com:8443`，STUN 为
`stun:vpn.example.com:3478`（或 IP:3478）。客户端所在网络需要能访问 8443/tcp
和 3478/udp。

## 9. MCP 服务端（可选）

服务端 v0.85.0 起提供 MCP（Model Context Protocol）端点 `/api/mcp`，默认关闭。
在 `.env` 中设置后重新拉起服务端即可启用：

```dotenv
MCP_ENABLED=true
```

`docker-compose.yml` 把它作为 `NB_MCP_ENABLED` 传给 `netbird-server`：

```bash
cd /opt/cloink-test
vi .env              # MCP_ENABLED=true
docker compose up -d netbird-server
```

连接地址统一是 `https://<DOMAIN>:<PUBLIC_PORT>/api/mcp`。Dashboard 的
**设置 → MCP** 页面会给出各客户端的接入命令。认证方式有两种：

- **个人访问令牌（PAT）**：在 Dashboard 创建 PAT，客户端按
  `Authorization: Token nbp_...` 发送；
- **MCP OAuth**：客户端只填 URL，由服务端内置的授权服务器完成登录。OAuth 需要
  支持 PKCE 的 IdP；本环境使用镜像内置的 Dex，无需额外配置。若改用外部 IdP，需把
  `https://<DOMAIN>:<PUBLIC_PORT>/api/mcp/auth/callback` 加入其允许的回调地址。

保持 `MCP_ENABLED=false`（默认）时端点不挂载，现有部署行为不变。

## 10. 动态公网 IP（ddns.sh）

家宽 PPPoE 重拨后公网 IP 会变。`ddns.sh` 解析数据源域名得到当前公网 IP，与
Cloudflare 上的 A 记录比较，不同才 PATCH：

```bash
cd /opt/cloink-test
DDNS_DRY_RUN=1 ./ddns.sh   # 先看将要做的变更
./ddns.sh                  # 实际更新
```

`.env` 中需要：

| 变量 | 说明 |
| --- | --- |
| `DDNS_SOURCE_NAME` | 数据源域名，默认 `ddns-cmcc.4w.ink`；换成自己的 DDNS/回显域名即可 |
| `DDNS_RECORD_NAME` | 要更新的 A 记录名，留空则用 `DOMAIN` |
| `ZONE_ID` | Cloudflare zone ID |
| `RECORD_ID` | 该 A 记录的 record ID |
| `CF_DNS_API_TOKEN` | 与 ACME 共用的 Cloudflare API Token（需要 DNS Edit 权限） |
| `DDNS_DRY_RUN` | 设为 `1` 时只打印，不 PATCH |

依赖 `curl`、`dig` 或 `getent`、`jq` 或 `python3`。A 记录 TTL 建议设小
（60-120 秒），让 DNS 尽快跟上 IP 变化。

crontab 每 5 分钟执行（用拥有 `.env` 的用户，脚本会自己 `cd` 到所在目录）：

```cron
*/5 * * * * /opt/cloink-test/ddns.sh >> /var/log/cloink-ddns.log 2>&1
```

日志按需用 logrotate 切割。部署工作流也会把 `ddns.sh` 同步到
`TEST_DEPLOY_PATH`，`.env` 不会被覆盖。

## 11. 可选服务

```bash
# 身份感知反向代理
docker compose --profile proxy up -d

# CrowdSec 引擎（还需在 Traefik 启用 bouncer 插件与中间件才会生效）
docker compose --profile crowdsec up -d
```

`proxy` 需要 `.env` 中有效的 `PROXY_TOKEN`，可用：

```bash
docker compose exec netbird-server \
  /go/bin/netbird-server admin token create --name default-proxy \
  --config /etc/netbird/config.yaml
```

注意：proxy 自身签发证书只支持 `tls-alpn-01` / `http-01`，都依赖公网 443；
在本环境（80/443 不可用）下启用 proxy 需要额外方案（例如自带证书或另找
443 入口）。它不是核心部署的一部分，默认不启动。

## 12. 安全清单

- `.env` 与 `secrets.env` 权限 600，永不提交；泄漏 DNS Token 后立即吊销重发。
- 只发布 8443/tcp 与 3478/udp，不发布 80/443。
- 定期备份 `netbird-data` 卷（SQLite 数据库与 Dex 数据）。
- 测试环境也建议开启主机防火墙，仅放行上述端口与 SSH。

## 13. 版本发布签名密钥（可选）

客户端用内置的 Ed25519 公钥校验应用内更新元数据；生产公钥编译在客户端里。
私有部署要用自己的密钥对时，服务端和该部署的客户端构建必须使用同一对密钥。

生成密钥对（私钥只留在服务器上，不要提交）：

```bash
sudo install -d -m 700 /opt/cloink-test/release-keys
openssl genpkey -algorithm ED25519 -out /tmp/signing-key.pem
sudo install -m 600 /tmp/signing-key.pem /opt/cloink-test/release-keys/signing-key.pem
rm /tmp/signing-key.pem
# 公钥: SubjectPublicKeyInfo DER 的 base64
openssl pkey -in /opt/cloink-test/release-keys/signing-key.pem -pubout -outform DER | base64 -w0
```

在 `.env` 中同时设置两个值：

```dotenv
RELEASE_KEY_DIR=./release-keys
RELEASE_SIGNING_KEY_FILE=/etc/cloink/release-keys/signing-key.pem
RELEASE_PUBLIC_KEY_B64=<上一步输出的 base64>
```

`docker-compose.yml` 把它们作为 `NB_VERSION_RELEASE_SIGNING_KEY_FILE` 和
`CLOINK_RELEASE_PUBLIC_KEY` 传给 `netbird-server`，并把 `RELEASE_KEY_DIR`
只读挂载到 `/etc/cloink/release-keys`。两个变量都留空时，服务端不签名，
客户端继续使用内置的生产公钥。

配置了 `NB_VERSION_RELEASE_SIGNING_KEY_FILE` 后，服务端会给每个带 SHA256 的
发布元数据自动补上签名，无需手工签名；启动时会用
`CLOINK_RELEASE_PUBLIC_KEY`（未设置则用内置公钥）校验私钥是否匹配，不匹配会
打印错误日志并停止自动签名。

该部署的客户端构建需要用同一个公钥：

```bash
go build -ldflags "-X github.com/netbirdio/netbird/version.UpdatePublicKeyBase64=<base64>" ./client
```

私钥只放在服务器上，泄漏后重新生成密钥对并重新构建客户端。
