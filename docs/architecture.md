# 架构

## 总览

```
            ┌─────────────────────────── 123png-server 单进程 ───────────────────────────┐
  Client ──▶│ TLS 反向代理 ──▶ HTTP 中间件链 ──▶ API ──▶ Service ──┬──▶ Repository ──▶ PostgreSQL
            │   (request id / access log                │          │      (pgxpool)
            │    metrics / panic recover)               │          └──▶ Blob Store（本地文件系统）
            │                              auth / scope / rate limit          (内容寻址 + zstd)
            └────────────────────────────────────────────────────────────────────────────┘
```

- **单实例、单写入者**：本地 Blob 目录由进程独占。多实例共享同一目录的行为未定义（见 TODO）。
- **无状态 API 层**：所有持久状态在 PostgreSQL 与 Blob 目录；API 进程可随时重启。
- **数据库是元数据与引用计数的唯一事实来源**；Blob 文件自描述（含哈希与大小），便于离线校验与灾难恢复。

## 分层与依赖方向

```
cmd/*            → 装配（config, logger, db, store, service, api）
internal/api     → internal/service（接口定义在 consumer）、domain、auth、httpserver
internal/service → domain、blob、auth.Principal
internal/store/postgres → domain、auth（实现 auth.Store）
internal/storage/blob   → 仅标准库 + zstd
internal/domain  → 仅 uuid + blob.Codec
```

- 接口定义在使用方（`service.Repository`、`api.Service`、`auth.Store`），便于替换/测试。
- `internal/*` 不对外暴露，避免形成公共 API 兼容负担。
- 依赖注入全部在 `cmd/` 完成，便于集成测试替换。

## 请求流程

### 上传 `POST /api/v1/files`

1. 中间件：request id → 访问日志 → 指标 → panic 恢复 → 路由。
2. 鉴权：解析 Bearer/X-API-Key → 形状校验 → `auth.CachedStore` 查 DB（负缓存）→ 作用域校验 → 令牌桶限流。
3. Handler：读取 `X-File-Name`/`?name`、可选 `X-File-Id`；`Content-Length` 超限提前 413；`http.MaxBytesReader` 兜底。
4. Service：
   - 文件名与媒体类型校验（拒绝路径分隔符、控制字符、超长）。
   - 流式写入同文件系统的临时文件，同时计算 SHA-256，超限即中止。
   - 查询 Blob 元数据：存在则跳过写入（并 `Stat` 校验物理文件，缺失则自愈重写）。
   - 不存在则 `blob.Put`：压缩（或不压缩）→ 写头 → fsync → 原子 rename。
   - 事务内 `INSERT blobs ... ON CONFLICT DO UPDATE ref_count+1` + `INSERT files`；唯一冲突回滚。
   - 若 `X-File-Id` 已存在且内容一致 → 幂等返回原记录（`200`）；内容不一致 → `409`。
5. 响应 `201/200`，返回元数据与 `Location`，`deduplicated` 表示是否复用了已有 Blob。

### 下载 `GET /api/v1/files/{id}/content`

1. 查询文件元数据，校验所有权（owner 或 `admin`）。
2. 打开 Blob：校验头部 magic/codec/哈希/大小，按 codec 返回解压流。
3. 设置 `ETag`（内容 SHA-256）、`Content-Type`、`Content-Length`、`Content-Disposition`、`X-Content-Type-Options: nosniff`、`Cache-Control: private`。
4. `If-None-Match` 命中返回 `304`；`HEAD` 只返回头部；否则流式写出（不整块读入内存）。
5. 流式写出失败时无法回滚状态码，只能记录日志（连接中断由客户端感知）。

### 删除 `DELETE /api/v1/files/{id}`

1. 事务内 `SELECT ... FOR UPDATE`，校验所有权（admin 可跨租户）。
2. 删除文件行 → `UPDATE blobs SET ref_count = ref_count - 1 RETURNING ref_count`。
3. `ref_count <= 0` 时删除 Blob 行；提交事务。
4. 事务成功后删除物理文件；物理删除失败只记录日志并交由 GC 兜底（元数据已删除，不会产生悬挂引用）。

### GC

两种触发方式：`STORAGE_GC_INTERVAL` 后台协程、`admin gc`（可 `-dry-run`）。

- **无引用元数据**：删除 `ref_count = 0` 且早于保护窗口的行，同时删除物理文件。
- **孤儿文件**：遍历目录，若文件在 DB 中无对应行且修改时间早于保护窗口，则删除。
- 保护窗口（`STORAGE_GC_RETENTION`）避免与“已写入文件、尚未提交元数据”的并发上传竞争；必须大于一次上传的最大耗时。

## 数据模型

```
api_keys(id PK, name, key_hash UNIQUE, key_prefix, scopes text[], created_at, revoked_at)
blobs(hash PK bytea(32), size_bytes, stored_bytes, codec smallint, ref_count, created_at)
files(id PK, owner_id FK→api_keys, blob_hash FK→blobs, name, content_type, size_bytes, created_at)
```

- `blobs.hash` 是明文 SHA-256；`files` 与 `blobs` 是 N:1。
- `ref_count` 与 `files` 行在同一事务内变更，保证一致性；数据库约束（`ref_count >= 0`）兜底。
- `files (owner_id, created_at DESC, id DESC)` 支撑 keyset 分页；`blobs (created_at) WHERE ref_count = 0` 支撑 GC 扫描。
- 软删除 Key：`revoked_at` 非空即拒绝认证；文件仍保留（所有者 Key 行因 FK `ON DELETE RESTRICT` 不可物理删除）。

## 一致性与故障语义

| 场景 | 行为 |
| --- | --- |
| 上传中断/进程崩溃 | 临时文件残留（启动/CLI 清理）；不会产生半可见 Blob（原子 rename） |
| Blob 已写、元数据提交失败 | 物理孤儿文件，GC 回收；DB 无引用 |
| 元数据提交成功、物理文件丢失 | 下载报错并记录 ERROR；再次上传同内容会自愈重写（`Stat` 检测缺失） |
| 删除时物理文件删除失败 | 元数据已删；GC 回收孤儿文件 |
| 并发上传相同内容 | `ON CONFLICT` 保证 Blob 行唯一、`ref_count` 正确；物理内容相同，重复 rename 无害 |
| 事务回滚 | `ref_count` 变更一并回滚 |

## 并发模型

- HTTP 每请求一个 goroutine；无共享可变全局状态（除缓存、限流器、指标，均有锁/原子）。
- 上传：不做全局并发限制（TODO），每请求单线程压缩；zstd encoder 通过 `sync.Pool` 复用（并发度 1，控制内存）。
- 下载：每请求一个解压器 + 文件句柄；`defer Close` 归还解码器与句柄。
- 后台任务：限流器清理（每 5 分钟）、GC（按配置间隔），均受根 context 控制，退出时停止。
- 优雅停机：收到 SIGINT/SIGTERM 后停止接收新连接，等待在途请求（`HTTP_SHUTDOWN_TIMEOUT`），再关闭连接池。

## 可观测性

- **日志**：slog JSON（可切 text），字段包含 `request_id`、`method`、`path`、`status`、`bytes`、`duration_ms`、`api_key_id`（仅 ID，不含 token）。错误日志带上下文（file_id/hash）。
- **指标**（`/metrics`）：
  - `http_requests_total{method,route,status}`、`http_request_duration_seconds{method,route}`（直方图）
  - `storage_uploads_total{result=new_blob|deduplicated|idempotent}`、`storage_bytes_uploaded_total`
  - `storage_files_deleted_total`、`storage_downloads_total{result=served|failed}`、`storage_gc_blobs_deleted_total`
- **探针**：`/healthz` 仅进程存活；`/readyz` 带 3s 超时 Ping 数据库，失败返回 503。

## 安全设计

- **认证**：256-bit 随机 token（`pnk_` 前缀），服务端仅保存 SHA-256；查询按哈希索引，命中后再常量时间比较。
- **授权**：作用域 `read`/`write`/`admin`，`admin` 隐含全部；资源级校验（owner）在服务端完成，默认拒绝。
- **输入**：所有外部输入（文件名、媒体类型、UUID、limit/cursor、请求体大小）均校验；路径完全由哈希派生，不接受用户路径。
- **资源耗尽**：上传大小上限、请求头大小上限、读头超时、令牌桶限流、数据库语句超时、`io.ReadAll` 仅用于测试。
- **信息泄露**：错误响应不包含内部细节；日志不打印 token/内容；`/metrics` 无敏感信息（但建议内网暴露）。
