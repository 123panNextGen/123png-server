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
cmd/*            → 装配（config, logger, db, store, service, account, api）
internal/api     → internal/service、internal/account（接口定义在 consumer）、domain、auth、httpserver
internal/account → domain、auth、bcrypt、reqmeta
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
2. 鉴权：解析 Bearer/X-API-Key → `auth.Resolver` 区分 `pnk_`/`ses_` → API Key 走 `CachedStore`（负缓存）并校验撤销/到期/用户状态，会话查 `sessions` 并校验过期/撤销/用户状态 → 作用域校验 → 按用户令牌桶限流。
3. Handler：读取 `X-File-Name`/`?name`、可选 `X-File-Id`；`Content-Length` 超限提前 413；`http.MaxBytesReader` 兜底。
4. Service：
   - 文件名与媒体类型校验（拒绝路径分隔符、控制字符、超长；可配置 MIME 白名单）。
   - 配额检查（按用户文件数/字节、全局存储上限）。
   - 流式写入同文件系统的临时文件，同时计算 SHA-256，超限即中止。
   - 查询 Blob 元数据：存在则跳过写入（并 `Stat` 校验物理文件，缺失则自愈重写）。
   - 不存在则 `blob.Put`：压缩（或不压缩）→ 写头 → fsync → 原子 rename。
   - 事务内 `INSERT blobs ... ON CONFLICT DO UPDATE ref_count+1` + `INSERT files`；唯一冲突回滚。
   - 若 `X-File-Id` 已存在且内容一致 → 幂等返回原记录（`200`）；内容不一致 → `409`。
5. 响应 `201/200`，返回元数据与 `Location`，`deduplicated` 表示是否复用了已有 Blob。

### 分片上传 `POST /api/v1/uploads`

1. 创建会话：校验文件名/媒体类型/精确大小/分片大小，生成会话 id 与目标文件 id（用于完成幂等），写入 `upload_sessions`，返回 `part_size` 与过期时间。
2. 上传分片：校验所有者、会话状态（仅 `active`）、未过期、片号范围与期望大小；`upload.Store` 以临时文件 + `fsync` + rename 原子写入 `STORAGE_DIR/tmp/uploads/<session>/part-N`，同时计算分片 SHA-256；随后条件写入 `upload_parts`（仅会话仍活跃时成功）。
3. 完成：把会话从 `active` 原子置为 `completing`（防止并发重复组装），校验分片齐全/顺序/大小/哈希，流式拼接并计算整体 SHA-256，校验声明哈希与配额，复用普通上传的 `ensureBlob` + `registerFile`；成功后置 `completed`、删除分片。
4. 失败会释放回 `active` 以便重试；若进程在文件注册后、会话完成前崩溃，重试通过 `file_id` 幂等识别并补完状态。
5. 中止：置 `aborted` 并删除分片；过期会话由 GC 删除元数据与分片。

### 秒传 `POST /api/v1/files/instant`

1. 客户端先 `GET/HEAD /api/v1/blobs/{hash}` 预检；服务端仅在**调用者已拥有该内容的活跃文件**（或 `admin`）时返回 `200` 与大小，避免跨租户探测。
2. 秒传请求携带 `hash/name/size`：服务端再次校验归属、`size` 与 Blob 元数据一致、物理文件存在。
3. 配额检查后直接插入 `files` 行（`INSERT blobs ... ON CONFLICT ref_count+1`），不传输字节；审计 `file.instant`。
4. 同样支持 `file_id` 幂等重试。

### 分享链接 `POST /api/v1/files/{id}/shares`

1. 校验所有权与文件状态（回收站拒绝）；生成 `shr_` 令牌（256-bit），仅保存 SHA-256 与展示前缀。
2. 可选过期时间/最大下载次数；审计 `share.create`，令牌只在响应中返回一次。
3. 公开下载 `GET /api/v1/shares/{token}/content`：按令牌哈希解析 → 校验未撤销/未过期/未耗尽 → `UPDATE ... download_count+1` 原子消费（HEAD 不消费）→ 打开 Blob 流式返回，复用 Range/ETag 逻辑。
4. 文件软删除后链接不可解析；清除文件时 `ON DELETE CASCADE` 删除分享记录。审计 `share.download`（actor 为分享所有者，outcome=shared）与 `share.revoke`。

### 回收站与清除

- 默认删除是软删除：`files.deleted_at` 置为当前时间，**不改变引用计数**；列表默认排除，`state=deleted` 可查看自己的回收站（admin 可跨租户）。
- 恢复：清空 `deleted_at`，幂等。
- 清除（`purge=true` 或 GC 到期）：事务内删除行并 `ref_count-1`，归零时删除 Blob 行；提交后删除物理文件。
- 批量删除逐个执行同一逻辑，单个失败不影响其他项，并分别记录审计。

### 下载 `GET /api/v1/files/{id}/content`

1. 查询文件元数据，校验所有权（owner 或 `admin`）。
2. 打开 Blob：校验头部 magic/codec/哈希/大小，按 codec 返回解压流。
3. 设置 `ETag`（内容 SHA-256）、`Content-Type`、`Content-Length`、`Content-Disposition`、`X-Content-Type-Options: nosniff`、`Cache-Control: private`。
4. `If-None-Match` 命中返回 `304`；`HEAD` 只返回头部；否则流式写出（不整块读入内存）。
5. 流式写出失败时无法回滚状态码，只能记录日志（连接中断由客户端感知）。

### 删除 / 清除

1. 事务内 `SELECT ... FOR UPDATE`，校验所有权（admin 可跨租户）。
2. 软删除仅设置 `deleted_at`（幂等），引用计数不变。
3. 清除时删除文件行 → `UPDATE blobs SET ref_count = ref_count - 1 RETURNING ref_count`；归零删除 Blob 行；提交。
4. 事务成功后删除物理文件；物理删除失败只记录日志并交由 GC 兜底（元数据已删除，不会产生悬挂引用）。
5. 每个操作写入 `audit_events`（actor、file、hash、size、request_id、remote_addr），失败仅告警，不影响主流程。

### GC

两种触发方式：`STORAGE_GC_INTERVAL` 后台协程、`admin gc`（可 `-dry-run`）。

- **跨实例租约**：GC 启动前通过 `pg_try_advisory_lock` 获取租约；未获取到时返回 `skipped=true`，避免多实例/多任务并发 GC。
- **过期回收站**：删除 `deleted_at` 早于 `STORAGE_TRASH_RETENTION` 的文件并回收 Blob（审计 outcome=expired）。
- **无引用元数据**：删除 `ref_count = 0` 且早于保护窗口的行，同时删除物理文件。
- **孤儿文件**：遍历目录，若文件在 DB 中无对应行且修改时间早于保护窗口，则删除。
- **过期分片会话**：删除 `expires_at` 已过的 `upload_sessions` 与 `tmp/uploads/<id>/`。
- **审计裁剪**：删除早于 `AUDIT_RETENTION` 的事件（`0` 关闭）。
- 保护窗口（`STORAGE_GC_RETENTION`）避免与“已写入文件、尚未提交元数据”的并发上传竞争；必须大于一次上传的最大耗时。

### 账户与登录

- 注册：校验用户名/邮箱/密码 → bcrypt 哈希 → 插入 `users`（用户名/邮箱唯一，大小写不敏感）→ 创建 `ses_` 会话并返回令牌（仅存 SHA-256）。
- 登录：按用户名或邮箱查用户 → bcrypt 校验（未知用户也执行一次假哈希比较，降低时序泄露）→ 校验状态 → 创建会话 → 记录 `last_login_at`。
- 会话校验：`FindSessionByHash` 联表用户；解析器检查 `expires_at`/`revoked_at` 与用户状态；管理员用户会话自动获得 `admin` 作用域。
- 禁用用户：撤销全部会话 + 清空 API Key 鉴权缓存；API Key 认证也会联表检查用户状态。
- 登录时顺带清理该用户已过期/已撤销的会话，避免表无限增长。
- API Key 属于用户（`api_keys.user_id`）；文件/分享/配额均按 `users.id` 隔离，同一用户的多个 Key/会话共享文件。

## 数据模型

```
users(id PK, username, email, password_hash, is_admin, status, created_at, updated_at, last_login_at)
sessions(id PK, user_id FK→users, token_hash UNIQUE, token_prefix, created_at, expires_at, last_seen_at, revoked_at)
api_keys(id PK, user_id FK→users, name, key_hash UNIQUE, key_prefix, scopes text[], created_at, expires_at, revoked_at)
blobs(hash PK bytea(32), size_bytes, stored_bytes, codec smallint, ref_count, created_at)
files(id PK, owner_id FK→users, blob_hash FK→blobs, name, content_type, size_bytes, created_at, deleted_at)
shares(id PK, file_id FK→files, owner_id FK→users, token_hash UNIQUE, token_prefix, expires_at, max_downloads, download_count, created_at, revoked_at)
upload_sessions(id PK, owner_id FK→users, name, content_type, size_bytes, part_size, hash bytea NULL, status, file_id uuid, created_at, expires_at, completed_at)
upload_parts(upload_id FK→upload_sessions, part_number, size_bytes, hash bytea, created_at, PK(upload_id, part_number))
audit_events(id PK, created_at, actor_key_id, action, outcome, file_id, blob_hash, size_bytes, request_id, remote_addr, details)
```

- `files.owner_id`、`shares.owner_id` 外键指向 `users`（迁移 0004）。历史数据通过“为每个旧 API Key 创建一个 id 相同的 legacy 用户”保持可访问。
- `blobs.hash` 是明文 SHA-256；`files` 与 `blobs` 是 N:1。
- `ref_count` 与 `files` 行在同一事务内变更，保证一致性；数据库约束（`ref_count >= 0`）兜底。
- `files` 的活跃/回收站部分索引支撑分页与回收站扫描；`blobs (created_at) WHERE ref_count = 0` 支撑 GC 扫描；`audit_events` 按时间/actor/action 建索引。
- 软删除 Key：`revoked_at` 非空即拒绝认证；文件归属于用户，不随 Key 删除而丢失。

## 一致性与故障语义

| 场景 | 行为 |
| --- | --- |
| 上传中断/进程崩溃 | 临时文件残留（启动/CLI 清理）；分片上传可从 `GET /uploads/{id}` 恢复，过期后 GC 清理；不会产生半可见 Blob（原子 rename） |
| 分片完成时崩溃 | 会话停在 `completing`；若文件已注册，重试可补完状态；否则过期后由 GC 清理 |
| 分片损坏/大小不符 | 完成时校验分片哈希与大小并返回 `400`，会话释放回 `active` 可重传 |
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
- **审计**：`audit_events` 持久化上传/秒传/下载/删除/恢复/清除；`admin audit` 查询，按保留期裁剪。审计写入失败只告警（不阻塞主操作）。
- **指标**（`/metrics`）：
  - `http_requests_total{method,route,status}`、`http_request_duration_seconds{method,route}`（直方图）
  - `storage_uploads_total{result=new_blob|deduplicated|idempotent}`、`storage_bytes_uploaded_total`
  - `storage_files_deleted_total{result=soft|purged}`、`storage_files_restored_total`
  - `storage_downloads_total{result=served|failed}`、`storage_gc_blobs_deleted_total`
  - `storage_blob_verifications_total{result=checked|failed}`
- **探针**：`/healthz` 仅进程存活；`/readyz` 带 3s 超时 Ping 数据库，失败返回 503。

## 安全设计

- **认证**：API Key（`pnk_`）与登录会话（`ses_`）均为 256-bit 随机 token，服务端仅保存 SHA-256；查询按哈希索引，命中后再常量时间比较。密码使用 bcrypt（成本可配），未知用户也执行假哈希比较以减少时序差异。
- **Key 生命周期**：`api_keys.expires_at` 可选（NULL 永不过期），每次鉴权都检查；轮换在单事务中插入新 Key 并撤销旧 Key，随后清除旧 Key 缓存，旧令牌立即失效。
- **注册策略**：默认开放自注册（`AUTH_REGISTRATION_ENABLED`），可通过 CLI 预创建账户并关闭注册；管理员角色只能由 CLI/现有管理员授予。
- **授权**：作用域 `read`/`write`/`admin`，`admin` 隐含全部；资源级校验按 `user_id` 在服务端完成，默认拒绝；会话/API Key 失效后立即拒绝（API Key 缓存可被撤销/禁用操作主动清空）。
- **输入**：所有外部输入（文件名、媒体类型、UUID、limit/cursor、hash、JSON、请求体大小）均校验；路径完全由哈希派生，不接受用户路径。可选的 MIME 白名单在服务端强制。
- **去重探测**：全局去重仍会通过正常上传的 `deduplicated` 字段暴露“内容是否存在”；秒传/预检则严格限制为已拥有该内容的用户（`admin` 可全局探测）。多租户需租户内去重或客户端加密（见 TODO）。
- **资源耗尽**：上传大小上限、请求头大小上限、读头超时、令牌桶限流、数据库语句超时、`io.ReadAll` 仅用于测试。
- **信息泄露**：错误响应不包含内部细节；日志不打印 token/内容；`/metrics` 无敏感信息（但建议内网暴露）。


## P2P 控制面

`internal/p2p` 只负责控制面：peer 注册/心跳、分片 manifest 缓存、同用户 peer 发现和 Ed25519 传输票据。文件字节不经过服务器；客户端通过 `PeerNode` 直连另一个客户端，AES-GCM 传输并用 manifest 的每片 SHA-256 校验。详细协议、安全边界与 NAT 限制见 [p2p.md](p2p.md)。
