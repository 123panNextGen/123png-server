# 123png-server

新一代云端存储解决方案的服务端。基于 Go + PostgreSQL，提供**内容寻址去重**、**zstd 压缩**、**流式上传下载**的 HTTP 存储服务。

[![CI](https://github.com/123panNextGen/123png-server/actions/workflows/ci.yml/badge.svg)](https://github.com/123panNextGen/123png-server/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)](go.mod)

> 当前版本为 `v0.x` 基础框架：核心上传/下载/删除/去重、鉴权、限流、可观测性、迁移、GC、CLI、CI/CD 均已实现并通过端到端测试。未实现的能力见 [TODO.md](TODO.md)。

## 特性

- **内容去重**：以明文 SHA-256 为内容地址，相同内容在磁盘与数据库中只保存一份；文件记录与物理 Blob 分离，删除最后一个引用时才回收数据。
- **自适应压缩**：默认 zstd（级别可配），压缩无收益或小于阈值时自动回退为原文存储；每个 Blob 自带描述头，读取不依赖数据库即可自解释。
- **可靠写入**：上传全程流式落盘（不占用大内存）、临时文件 + `fsync` + 原子 rename；读路径校验头部与内容哈希；后台/CLI GC 回收崩溃残留与无引用数据（带保护窗口）。
- **安全默认**：仅保存 API Key 的 SHA-256（明文只出现一次）、`crypto/rand` 生成、常量时间比较、最小作用域、按 Key 令牌桶限流、上传体积/文件名/媒体类型校验、请求 ID 全链路、结构化日志不打印敏感内容。
- **可观测**：`/healthz`、`/readyz`、Prometheus `/metrics`（HTTP 与存储业务指标）、JSON 访问日志。
- **可运维**：内嵌版本化迁移（并发安全）、`admin` CLI（建/列/吊销 Key、GC、统计、完整性校验、清理临时文件）、优雅停机。
- **工程化**：`make` 构建/测试/基准/lint，CI 覆盖 lint、`-race` 单测、真实 PostgreSQL 集成测试、端到端 smoke、`govulncheck`、镜像构建；打 tag 自动发布多平台二进制与 GHCR 镜像。

## 架构

```
                    ┌──────────────────────────── 123png-server ───────────────────────────┐
 Client ──HTTPS──▶  │  reverse proxy (TLS)  ──▶  HTTP API ──▶ service ──┬──▶ PostgreSQL     │
                    │                        auth / rate limit        │    (元数据/引用计数) │
                    │                        metrics / logging         └──▶ 本地 Blob Store   │
                    └──────────────────────────────────────────────────────────────────────┘
                                                              content-addressed + zstd
```

详细设计见 [docs/architecture.md](docs/architecture.md) 与 [docs/storage.md](docs/storage.md)。

## 快速开始

### Docker Compose

```bash
cp .env.example .env          # 至少修改 POSTGRES_PASSWORD
docker compose up -d --build

# 创建 API Key（token 只显示一次）
docker compose exec server admin create-key -name dev -scopes read,write
# 输出形如：token:  pnk_xxxxxxxx...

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
# 1. 准备数据库与存储目录
createdb 123png
export DATABASE_URL='postgres://127.0.0.1:5432/123png?sslmode=disable'
export STORAGE_DIR=./data/blobs

# 2. 构建并初始化
make build
./bin/admin migrate
./bin/admin create-key -name local -scopes read,write

# 3. 启动
./bin/123png-server
```

> 兼容性说明：服务默认以 JSON 输出日志，`HTTP_ADDR` 默认 `:8080`。

## API 一览

| 方法 | 路径 | 作用域 | 说明 |
| --- | --- | --- | --- |
| `POST` | `/api/v1/files` | `write` | 上传原始字节流，`X-File-Name` 指定文件名 |
| `GET` | `/api/v1/files` | `read` | 分页列出文件（`limit`、`cursor`） |
| `GET` | `/api/v1/files/{id}` | `read` | 文件元数据 |
| `GET` | `/api/v1/files/{id}/content` | `read` | 下载内容，支持 `ETag`/`If-None-Match` 与 `HEAD` |
| `DELETE` | `/api/v1/files/{id}` | `write` | 删除文件（最后一个引用触发 Blob 回收） |
| `GET` | `/api/v1/whoami` | `read` | 当前 Key 信息 |
| `GET` | `/healthz` `/readyz` `/metrics` | - | 存活/就绪/指标 |

认证：`Authorization: Bearer <token>` 或 `X-API-Key: <token>`。
完整请求/响应、错误码与分页约定见 [docs/api.md](docs/api.md)。

## 配置

全部通过环境变量注入，**无内置密钥**。必填项：

| 变量 | 说明 |
| --- | --- |
| `DATABASE_URL` | PostgreSQL 连接串（生产环境务必使用 `sslmode=require` 或 `verify-full`） |
| `STORAGE_DIR` | Blob 存储根目录（需可写，建议独立磁盘/卷） |

常用项：`HTTP_ADDR`、`MAX_UPLOAD_BYTES`、`STORAGE_COMPRESSION`、`STORAGE_ZSTD_LEVEL`、`AUTH_RATE_LIMIT_RPS`、`LOG_LEVEL`。完整列表、默认值与调优建议见 [docs/configuration.md](docs/configuration.md)。

## 开发

```bash
make help              # 查看全部目标
make build             # 构建 bin/123png-server 与 bin/admin
make test              # 单元测试
make test-race         # 竞态检测（并发改动必须执行）
make cover             # 覆盖率
make bench             # 基准测试（Blob/去重路径）
make lint              # golangci-lint（make tools 安装）
make vuln              # govulncheck
make docker            # 构建镜像
```

集成测试需要一个可用的 PostgreSQL：

```bash
export TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/testdb?sslmode=disable'
go test -race ./...
```

端到端 smoke（需要已启动的服务与 token）：

```bash
BASE_URL=http://127.0.0.1:8080 TOKEN=pnk_... make smoke
```

CI/CD 说明见 [docs/ci-cd.md](docs/ci-cd.md)。

## 目录结构

```
cmd/
  123png-server/      # HTTP 服务入口
  admin/              # 运维 CLI（迁移/Key/GC/校验）
internal/
  api/                # 路由、处理器、错误映射
  auth/               # API Key、作用域、TTL 缓存
  config/             # 环境变量解析与校验（失败即报错）
  db/                 # 连接池、内嵌迁移执行器
  domain/             # 领域类型、游标、哨兵错误
  httpserver/         # 请求 ID、恢复、访问日志、指标中间件
  logging/            # slog 初始化
  metrics/            # 零依赖 Prometheus 文本暴露
  ratelimit/          # 按 Key 令牌桶
  service/            # 上传/下载/删除/GC 用例
  storage/blob/       # 内容寻址 Blob 存储（原子写、zstd、校验）
  store/postgres/     # 元数据仓储（引用计数、分页、事务）
  version/            # 构建信息
migrations 内嵌于 internal/db/migrations/
docs/                 # 架构、存储、API、配置、运维、CI/CD
scripts/              # 容器入口、smoke 测试
```

## 文档

- [架构与请求流程](docs/architecture.md)
- [存储与去重设计](docs/storage.md)
- [HTTP API](docs/api.md)
- [配置参考](docs/configuration.md)
- [运维手册](docs/operations.md)
- [CI/CD](docs/ci-cd.md)
- [路线图 / TODO](TODO.md)

## 安全说明（摘要）

- 服务不内置 TLS：必须部署在 TLS 反向代理之后，或仅在可信内网使用。
- 数据静态加密尚未实现（见 TODO）；请依赖磁盘/卷加密（LUKS、云盘加密）。
- 去重是全局的（跨 Key），响应会暴露“该内容是否已存在”这一信息；多租户场景需改为租户内去重或客户端加密后再上传。
- 不要提交 `.env`、证书或真实 token；Key 明文只输出一次，服务端仅存哈希。

## 许可证

[MIT](LICENSE)
