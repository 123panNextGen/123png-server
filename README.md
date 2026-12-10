# 123png-server

新一代云端存储解决方案的服务端。基于 Go + PostgreSQL，提供**内容寻址去重**、**zstd 压缩**、**流式上传下载**、**回收站**与**审计日志**的 HTTP 存储服务。

[![CI](https://github.com/123panNextGen/123png-server/actions/workflows/ci.yml/badge.svg)](https://github.com/123panNextGen/123png-server/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)

> 当前版本为 `v0.10`：新增**P2P 直连下载**（服务器只做鉴权、manifest 与签名票据，客户端缓存分片直传，失败自动回退服务器）；`v0.9` 引入审计告警 Webhook，`v0.8` 引入 `admin verify` 双向一致性检查，`v0.7` 完成上传/压缩性能优化，`v0.6` 引入 API Key 过期与原子轮换。剩余路线见 [TODO.md](TODO.md)。

## 特性

- **多用户**：用户名/邮箱注册、bcrypt 密码哈希、`ses_` 登录会话（仅存哈希、可撤销、可过期、可列出登录设备并按设备撤销）、用户级文件/分享隔离；保留 API Key 作为编程凭证，并支持用户自助创建/撤销。
- **内容去重**：以明文 SHA-256 为内容地址，相同内容在磁盘与数据库中只保存一份；文件记录与物理 Blob 分离，删除最后一个引用时才回收数据。
- **分片/断点续传**：`POST /api/v1/uploads` 创建会话，分片可乱序/重传，`GET` 查询已收分片后续传，`POST .../complete` 流式校验哈希并组装；会话过期由 GC 清理。
- **P2P 直连下载**：peer 注册缓存哈希，服务器签发短时 Ed25519 票据与 X25519 包装密钥；客户端按分片 SHA-256 校验、AES-GCM 传输、断点续传，失败自动回退服务器 Range。SDK 可选 UPnP/NAT-PMP 自动端口映射；默认仅同一用户 peer，P2P/公共分享 P2P 均需显式开启。
- **秒传**：`HEAD /api/v1/blobs/{hash}` 预检 + `POST /api/v1/files/instant` 直接创建文件记录。仅允许对**自己已拥有**的内容秒传，避免跨租户探测/窃取。
- **签名分享**：为文件创建 `shr_` 令牌链接，支持过期时间、最大下载次数与可选 bcrypt 密码保护；令牌仅存 SHA-256，密码只通过 `X-Share-Password` 传输，可随时撤销，公开下载无需 API Key，支持 `Range`/`ETag`。
- **自适应压缩**：默认 zstd（级别可配），对不可压缩内容采样预判并跳过、压缩无收益时回退原文；编码器低内存复用，服务端流式哈希复用避免重复计算；每个 Blob 自带描述头。
- **Range 下载**：支持单段 `Range`（含后缀范围）、`If-Range`、`206/416`，raw Blob 直接 seek，zstd Blob 流式跳过。
- **可靠写入**：上传全程流式落盘、临时文件 + `fsync` + 原子 rename；读取校验头部，离线 `verify` 校验全量哈希；GC 回收崩溃残留与无引用数据（带保护窗口）。
- **回收站**：软删除默认保留 `STORAGE_TRASH_RETENTION`（默认 7 天），可随时 `restore`，支持 `purge` 立即物理删除与批量删除；GC 到期自动清空。
- **审计日志**：上传/秒传/下载/删除/恢复/清除/分享创建/撤销/分享下载均落库（actor、文件、哈希、大小、request id、来源 IP），`admin audit` 可检索，按 `AUDIT_RETENTION` 自动裁剪。
- **审计告警**：可配置 Webhook，按动作过滤异步投递（默认 purge/审计失败），带 HMAC 签名、重试、有界队列与投递指标。
- **配额**：按用户的文件数/字节数配额与全局存储上限（0 表示不限制），超限返回 `507`。
- **安全默认**：API Key/会话令牌仅存 SHA-256（明文只出现一次），密码使用 bcrypt；API Key 支持过期与原子轮换，撤销/轮换立即失效；`crypto/rand`、常量时间比较、作用域、按用户令牌桶限流、文件名/媒体类型白名单/大小校验、结构化日志脱敏。
- **可观测**：`/healthz`、`/readyz`、Prometheus `/metrics`（HTTP、上传/下载、GC、完整性校验、P2P 票据/manifest），后台定期抽样校验 Blob。
- **可运维**：内嵌迁移（含回收站/审计）、`admin` CLI（Key、GC、审计、统计、双向一致性校验、临时文件）、优雅停机、可选直接 TLS。
- **工程化**：`make` 构建/测试/基准/lint；CI 覆盖 lint、`-race` 单测、真实 PostgreSQL 集成测试、端到端 smoke、`govulncheck`、镜像构建；tag 自动发布多平台二进制与 GHCR 镜像。

## 架构

```
                    ┌──────────────────────────── 123png-server ───────────────────────────┐
 Client ──HTTPS──▶  │  reverse proxy (可选)  ──▶  HTTP API ──▶ service ──┬──▶ PostgreSQL     │
                    │                  auth / rate limit / audit       │  (元数据/回收站/   │
                    │                  metrics / logging                │   引用计数/审计)   │
                    └───────────────────────────────────────────────────┴──▶ 本地 Blob Store  │
                                                              content-addressed + zstd
```

详细设计见 [docs/architecture.md](docs/architecture.md)、[docs/storage.md](docs/storage.md) 与 [docs/p2p.md](docs/p2p.md)。

## 快速开始

### Docker Compose

```bash
cp .env.example .env          # 至少修改 POSTGRES_PASSWORD
docker compose up -d --build

# 创建管理员账户（首次部署，密码可登录）
docker compose exec server admin create-user -username admin -password 'change-me-please' -admin
# 或创建 API Key（token 只显示一次；默认生成机器用户）
docker compose exec server admin create-key -name dev -scopes read,write
# 输出形如：token:  pnk_xxxxxxxx...

# 浏览器/客户端注册并登录（默认开放注册）
curl -sS -X POST http://127.0.0.1:8080/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","email":"alice@example.com","password":"alice-password-123"}' 

TOKEN=pnk_xxxxxxxx...
printf 'hello 123png' > hello.txt
curl -sS -X POST http://127.0.0.1:8080/api/v1/files \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-File-Name: hello.txt" \
  --data-binary @hello.txt

# 相同内容再次上传会命中去重（响应中 "deduplicated": true）
```

### 本地运行

```bash
createdb 123png
export DATABASE_URL='postgres://127.0.0.1:5432/123png?sslmode=disable'
export STORAGE_DIR=./data/blobs

make build
./bin/admin migrate
./bin/admin create-user -username admin -password 'change-me-please' -admin
./bin/admin create-key -name ci -scopes read,write -user admin
./bin/123png-server
```

## API 一览

| 方法 | 路径 | 作用域 | 说明 |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/register` | 公开 | 注册并返回登录会话 |
| `POST` | `/api/v1/auth/login` | 公开 | 用户名/邮箱 + 密码登录 |
| `POST` | `/api/v1/auth/logout` | 认证 | 撤销当前会话 |
| `GET` | `/api/v1/me` | `read` | 当前用户资料 |
| `GET`/`POST` | `/api/v1/me/api-keys` | `read`/`write` | 自助管理 API Key |
| `GET`/`DELETE` | `/api/v1/me/sessions[/{id}]` | `read`/`write` | 列出登录设备、按设备撤销、撤销其他设备 |
| `DELETE` | `/api/v1/me/api-keys/{id}` | `write` | 撤销自己的 API Key |
| `POST` | `/api/v1/me/api-keys/{id}/rotate` | `write` | 原子轮换：创建新 Key 并撤销旧 Key |
| `GET`/`PATCH` | `/api/v1/admin/users[/{id}]` | `admin` | 管理员查看/禁用用户、授予管理员 |
| `POST` | `/api/v1/files` | `write` | 上传原始字节流，`X-File-Name` 指定文件名 |
| `POST` | `/api/v1/uploads` | `write` | 创建分片上传会话 |
| `GET` | `/api/v1/uploads[/{id}]` | `read` | 列出/查询可续传会话与已收分片 |
| `PUT` | `/api/v1/uploads/{id}/parts/{part}` | `write` | 上传/替换单个分片 |
| `POST` | `/api/v1/uploads/{id}/complete` | `write` | 校验并组装分片，创建文件 |
| `DELETE` | `/api/v1/uploads/{id}` | `write` | 中止分片上传并删除分片 |
| `POST` | `/api/v1/files/instant` | `write` | 秒传：为自己已拥有的 hash 新建文件记录 |
| `POST` | `/api/v1/files/batch-delete` | `write` | 批量软删除/清除（≤1000 个） |
| `POST` | `/api/v1/files/batch-restore` | `write` | 批量从回收站恢复 |
| `GET` | `/api/v1/files?state=active\|deleted\|all` | `read` | 分页列出（`limit`、`cursor`） |
| `GET` | `/api/v1/files/{id}` | `read` | 文件元数据 |
| `GET` | `/api/v1/files/{id}/content` | `read` | 下载内容，支持 `ETag`/`If-None-Match`/`Range`/`HEAD` |
| `POST` | `/api/v1/files/{id}/restore` | `write` | 从回收站恢复 |
| `DELETE` | `/api/v1/files/{id}[?purge=true]` | `write` | 软删除或立即清除 |
| `GET`/`HEAD` | `/api/v1/blobs/{hash}` | `read` | 秒传预检（仅限自己拥有的内容） |
| `POST` | `/api/v1/files/{id}/shares` | `write` | 创建分享链接（过期/次数限制） |
| `GET` | `/api/v1/shares?file_id=` | `read` | 列出自己的分享（不返回令牌） |
| `DELETE` | `/api/v1/shares/{id}` | `write` | 撤销分享 |
| `GET`/`HEAD` | `/api/v1/shares/{token}/content` | 公开 | 通过分享令牌下载（支持 Range） |
| `POST`/`GET`/`PUT`/`DELETE` | `/api/v1/p2p/peers[/{id}]` | `write`/`read` | 注册、列出、心跳、删除 P2P 缓存节点 |
| `GET` | `/api/v1/files/{id}/p2p` | `read` | 获取分片 manifest 与签名 peer 票据 |
| `GET` | `/api/v1/shares/{token}/p2p` | 公开/需开启 | 分享文件的 P2P manifest（默认关闭） |
| `GET` | `/api/v1/whoami` | `read` | 当前 Key 信息 |
| `GET` | `/healthz` `/readyz` `/metrics` | - | 存活/就绪/指标 |

认证：登录会话或 API Key 均可使用 `Authorization: Bearer <token>`；API Key 也可用 `X-API-Key`。文件、分享、配额均按**用户**隔离。
完整请求/响应、错误码、Range 与回收站语义见 [docs/api.md](docs/api.md)。

## 配置

全部通过环境变量注入，**无内置密钥**；格式错误会阻止启动。必填项：

| 变量 | 说明 |
| --- | --- |
| `DATABASE_URL` | PostgreSQL 连接串（生产环境务必使用 `sslmode=require` 或 `verify-full`） |
| `STORAGE_DIR` | Blob 存储根目录（需可写，建议独立磁盘/卷） |

常用项：`HTTP_ADDR`、`HTTP_TLS_CERT`/`HTTP_TLS_KEY`、`MAX_UPLOAD_BYTES`、`STORAGE_COMPRESSION`、`STORAGE_TRASH_RETENTION`、`STORAGE_VERIFY_INTERVAL`、`QUOTA_MAX_*`、`UPLOAD_CONTENT_TYPE_ALLOWLIST`、`AUTH_REGISTRATION_ENABLED`、`AUTH_SESSION_TTL`、`AUTH_BCRYPT_COST`、`AUTH_RATE_LIMIT_RPS`、`LOG_LEVEL`。完整列表与调优建议见 [docs/configuration.md](docs/configuration.md)。

## 开发

```bash
make help              # 全部目标
make build             # bin/123png-server 与 bin/admin
make test              # 单元测试
make test-race         # 竞态检测（并发改动必须执行）
make cover             # 覆盖率
make bench             # 基准测试
make lint              # golangci-lint（make tools 安装）
make vuln              # govulncheck
make docker            # 构建镜像
```

集成测试需要 PostgreSQL：

```bash
export TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/testdb?sslmode=disable'
go test -race ./...
```

端到端 smoke（需要已启动的服务与 token；建议使用无 `admin` 作用域的 Key）：

```bash
BASE_URL=http://127.0.0.1:8080 TOKEN=pnk_... make smoke
```

备份与恢复：

```bash
DATABASE_URL=... STORAGE_DIR=/data/blobs BACKUP_DIR=/backups ./scripts/backup.sh
DATABASE_URL=... STORAGE_DIR=/data/blobs ./scripts/restore.sh /backups/<ts> --force
```

CI/CD 说明见 [docs/ci-cd.md](docs/ci-cd.md)。

## 目录结构

```
cmd/
  123png-server/      # HTTP 服务入口
  admin/              # 运维 CLI（迁移/Key/GC/审计/校验）
internal/
  account/            # 注册、登录、会话、自助 API Key、管理员用户管理
  api/                # 路由、处理器、Range、错误映射
  auth/               # API Key/会话解析、作用域、TTL 缓存
  config/             # 环境变量解析与校验（失败即报错）
  db/                 # 连接池、内嵌迁移执行器
  domain/             # 领域类型、游标、审计事件、哨兵错误
  httpserver/         # 请求 ID/元数据、恢复、访问日志、指标中间件
  logging/            # slog 初始化
  metrics/            # 零依赖 Prometheus 文本暴露
  ratelimit/          # 按用户令牌桶
  reqmeta/            # 请求元数据上下文（审计关联）
  service/            # 上传/秒传/下载/删除/恢复/GC/校验用例
  storage/blob/       # 内容寻址 Blob 存储（原子写、zstd、校验）
  store/postgres/     # 元数据仓储（引用计数、回收站、审计、分页）
  version/            # 构建信息
migrations 内嵌于 internal/db/migrations/
docs/                 # 架构、存储、API、配置、运维、CI/CD
scripts/              # 容器入口、smoke、备份/恢复
```

## 文档

- [架构与请求流程](docs/architecture.md)
- [存储与去重设计](docs/storage.md)
- [HTTP API（含分享链接）](docs/api.md)
- [OpenAPI 3 规范](docs/openapi.yaml)
- [配置参考](docs/configuration.md)
- [运维手册（含备份/恢复）](docs/operations.md)
- [CI/CD](docs/ci-cd.md)
- [路线图 / TODO](TODO.md)

## 安全说明（摘要）

- 服务不强制内置 TLS：可配置 `HTTP_TLS_CERT`/`HTTP_TLS_KEY` 直接启用（最低 TLS 1.2），或部署在反向代理之后。
- 密码使用 bcrypt（成本可配），会话令牌/API Key 均只存 SHA-256；**注册默认开放**，私部署请设置 `AUTH_REGISTRATION_ENABLED=false` 并通过 `admin create-user` 开账户。
- 邮箱验证、密码找回邮件、2FA 尚未实现（见 TODO）；管理员可通过 `admin reset-password` 重置密码。
- 数据静态加密尚未实现（见 TODO）；请依赖磁盘/卷加密（LUKS、云盘加密）。
- 去重是全局的，但**秒传与 hash 预检仅对已拥有该内容的用户可见**；正常上传仍会返回 `deduplicated`，强多租户场景建议改为租户内去重或客户端加密（见 TODO）。
- 审计日志记录操作元数据，不记录文件内容或明文 token。
- 不要提交 `.env`、证书或真实 token；Key/会话明文只返回一次，服务端仅存哈希。

## 许可证

[MIT](LICENSE)
