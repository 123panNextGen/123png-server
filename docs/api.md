# HTTP API

Base path: `/api/v1`。除健康检查、指标、注册/登录、分享下载/分享 P2P manifest 外，所有接口都需要认证。

## 认证

支持两种凭证（均放在 `Authorization: Bearer <token>`，API Key 也可放在 `X-API-Key`）：

| 凭证 | 格式 | 说明 |
| --- | --- | --- |
| 登录会话 | `ses_` + 43 字符 | 注册/登录返回，默认 30 天；可登出撤销 |
| API Key | `pnk_` + 43 字符 | 编程访问；支持可选过期时间与原子轮换，用户通过 `/api/v1/me/api-keys` 自助管理 |

- 作用域：`read`（读元数据/内容）、`write`（上传/删除/恢复/分享）、`admin`（跨用户访问、用户管理、全局 hash 预检）。
- 会话的作用域固定为 `read`+`write`，管理员用户的会话额外拥有 `admin`。
- API Key 的作用域在创建时指定；只有持有 `admin` 作用域的凭证才能创建 `admin` 作用域的 Key。
- 失败返回 `401`，响应头 `WWW-Authenticate: Bearer realm="123png"`。
- 每个用户默认 50 rps / burst 100 的令牌桶限流，超限返回 `429` 与 `Retry-After: 1`；注册/登录按来源 IP 限流。

## 账户与用户

### 注册

```
POST /api/v1/auth/register
Content-Type: application/json

{"username":"alice","email":"alice@example.com","password":"alice-password-123"}
```

- 用户名 3–32（字母/数字开头，可含 `.` `_` `-`）；密码 8–72 字节；邮箱可选且唯一（大小写不敏感）。
- 默认开放注册；服务端可用 `AUTH_REGISTRATION_ENABLED=false` 关闭，关闭后返回 `403`。
- `201 Created`，创建用户并直接返回登录会话（邮箱验证尚未实现）：

```json
{
  "user": {
    "id": "…", "username": "alice", "email": "alice@example.com",
    "is_admin": false, "status": "active",
    "created_at": "…", "updated_at": "…", "last_login_at": "…"
  },
  "session": {
    "token": "ses_…", "session_id": "…", "expires_at": "…"
  }
}
```

### 登录 / 登出

```
POST /api/v1/auth/login
{"login":"alice","password":"alice-password-123"}

POST /api/v1/auth/logout      # 需要认证，撤销当前会话
```

- `login` 可填用户名或邮箱；错误统一返回 `401 invalid_credentials`（避免枚举用户）；禁用账户返回 `403`。
- 登录成功后返回与注册相同的结构（新会话）。
- 登出 `204`；使用 API Key 调用时为幂等 no-op。

### 当前用户

```
GET /api/v1/me
```

返回 `User` 对象（不包含密码哈希）。

### 自助 API Key

```
GET    /api/v1/me/api-keys
POST   /api/v1/me/api-keys                     {"name":"ci","scopes":["read","write"],"expires_in_seconds":2592000}
POST   /api/v1/me/api-keys/{id}/rotate         {"expires_in_seconds":2592000}
DELETE /api/v1/me/api-keys/{id}
```

- `POST` 返回 `201`：`{"key":{…},"token":"pnk_…"}`；令牌**只返回一次**。
- `expires_in_seconds` 可选：`0`/省略表示永不过期，最大 10 年；到期后鉴权返回 `401`（`ErrKeyExpired`）。
- 轮换：`POST .../{id}/rotate` 原子地创建同名称/同作用域的新 Key 并撤销旧 Key，返回新令牌；旧令牌立即失效（同时清空鉴权缓存）。
  - 省略 `expires_in_seconds` 时沿用旧 Key 的到期策略；显式 `0` 表示改为永不过期。
  - 已撤销/不属于当前用户的 Key 返回 `404`。
- 列表返回 `expires_at`（可能为空），不返回令牌；撤销立即生效。
- 只有管理员凭证可创建 `admin` 作用域 Key。

### 登录会话管理

```
GET    /api/v1/me/sessions?limit=100
DELETE /api/v1/me/sessions/{id}
DELETE /api/v1/me/sessions        # 撤销除当前会话外的全部会话
```

- 列出当前用户未撤销、未过期的会话，按创建时间倒序；不返回会话令牌或哈希。
- 每项包含 `id`、`created_at`、`expires_at`、`last_seen_at`、`user_agent`、`remote_addr`、`current`。
- `DELETE /me/sessions/{id}` 只能撤销自己的会话；不存在返回 `404`。
- `DELETE /me/sessions` 使用会话凭证时保留当前会话；使用 API Key 时没有“当前会话”，会撤销全部会话，返回 `{"revoked": n}`。
- 撤销立即生效（会话校验不依赖缓存）。

### 管理员用户管理

```
GET   /api/v1/admin/users?limit=100
PATCH /api/v1/admin/users/{id}   {"status":"disabled"}   # 或 {"is_admin":true}
```

- 需要 `admin` 作用域。
- 禁用用户会撤销其所有会话，并使其 API Key 立即失效（缓存被清空）。
- 不允许管理员禁用自己或移除自己的管理员角色。
- 管理员账户通过 CLI 创建：`admin create-user -username admin -password '…' -admin`。

## 通用约定

- 请求/响应均为 JSON（上传/下载为原始字节）。
- 响应头包含 `X-Request-Id`；客户端可传入 ≤128 可见 ASCII 自定义值，服务端回显。
- 时间为 UTC RFC3339。
- 分页使用 keyset 游标：`next_cursor` 为空表示结束。
- 错误响应：

```json
{
  "error": {
    "code": "not_found",
    "message": "file not found",
    "request_id": "0f6c2b0e1d8e4a51b7c3d2e1f0a9b8c7"
  }
}
```

| HTTP | code | 含义 |
| --- | --- | --- |
| 400 | `invalid_request` | 参数/文件名/媒体类型/UUID/hash/JSON 非法 |
| 401 | `unauthorized` | 缺少或无效凭证 |
| 401 | `invalid_credentials` | 用户名/邮箱或密码错误 |
| 403 | `forbidden` | 缺少作用域、非所有者、账户被禁用或注册已关闭 |
| 404 | `not_found` | 文件/内容/上传会话/路由不存在（含不在回收站中的文件或非所有者的上传会话） |
| 409 | `conflict` | `X-File-Id`/`file_id` 已存在但内容/所有者不同，文件在回收站，或分片会话已完成/中止/正在完成 |
| 410 | `gone` | 分片会话已过期；分享链接过期/撤销/次数耗尽 |
| 413 | `too_large` | 请求体超过 `MAX_UPLOAD_BYTES` 或分片大小 |
| 416 | `range_not_satisfiable` | `Range` 无法满足（响应含 `Content-Range: bytes */<size>`） |
| 429 | `rate_limited` | 超出用户限流 |
| 500 | `internal` | 内部错误（详情仅记录在服务端日志） |
| 504 | `timeout` | 请求超时 |
| 507 | `quota_exceeded` | 超出用户或全局配额 |

## 数据结构

```json
{
  "id": "3f0c2f96-7a1e-4f0e-9e57-2f4a1d8c9b11",
  "name": "report.pdf",
  "content_type": "application/pdf",
  "size": 1048576,
  "hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "etag": "\"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"",
  "created_at": "2026-01-02T03:04:05.123456789Z",
  "deleted_at": "2026-01-03T04:05:06Z",
  "deduplicated": false
}
```

- `hash`：明文 SHA-256（小写 hex）；`etag` 为带引号的强 ETag。
- `deleted_at` 仅在回收站条目中出现。
- `deduplicated=true`：本次上传/秒传复用了已存在的物理 Blob。

## 上传文件

```
POST /api/v1/files
```

| 位置 | 名称 | 必填 | 说明 |
| --- | --- | --- | --- |
| Header | `X-File-Name` | 二选一 | 文件名（UTF-8，≤255 字节，禁止 `/`、`\`、控制字符） |
| Query | `name` | 二选一 | 文件名的 URL 编码形式，`X-File-Name` 优先 |
| Header | `Content-Type` | 否 | 媒体类型；配置白名单时超出范围返回 `400` |
| Header | `X-File-Id` | 否 | 客户端指定 UUID，用于幂等重试 |
| Body | 原始字节 | 是 | 支持 `Content-Length` 与 chunked |

- `201 Created`：新建文件（`deduplicated` 表示是否复用 Blob）。
- `200 OK`：相同 `X-File-Id` 与内容的重试。
- `409 Conflict`：同 ID 不同内容/所有者，或目标文件仍在回收站。
- `507`：超出配额（按用户文件数/字节或全局存储上限）。
- 超过 `MAX_UPLOAD_BYTES` 返回 `413`；请求体不会整体读入内存。

```bash
curl -i -X POST http://127.0.0.1:8080/api/v1/files \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-File-Name: hello.txt" \
  -H "Content-Type: text/plain" \
  --data-binary @hello.txt
```

## 分片 / 断点续传

适合大文件与不稳定网络。服务端保存会话元数据与已上传分片，客户端可在重连后查询已收分片并只补传缺失部分。

### 创建会话

```
POST /api/v1/uploads
Content-Type: application/json

{"name":"big.bin","content_type":"application/octet-stream","size":10485760,"hash":"<可选 sha256>","part_size":8388608}
```

- `size` 必填且必须精确；`part_size` 可选（1MiB–64MiB，默认 `UPLOAD_PART_SIZE`）。
- `201` 返回会话（`Location: /api/v1/uploads/{id}`），包含 `part_size`、`parts_total`、`expires_at`。
- 分片编号从 `1` 开始；除最后一片外，每片必须**恰好** `part_size` 字节，最后一片为剩余字节。
- `hash` 可选；声明后在完成时强制校验。
- 每用户同时活跃会话上限 `UPLOAD_MAX_ACTIVE_SESSIONS`（默认 20），超出返回 `507`。

### 上传分片

```
PUT /api/v1/uploads/{id}/parts/{part}
Content-Type: application/octet-stream
<原始分片字节>
```

- `200` 返回 `part_number`、`size`、`hash`、`etag`。
- 重复上传同一分片会原子替换（幂等），可用于重试。
- 分片大小不符返回 `400`；过大返回 `413`；会话过期返回 `410`；已完成/中止返回 `409`。

### 查询与续传

```
GET /api/v1/uploads/{id}
GET /api/v1/uploads?limit=100
```

- 详情返回 `uploaded_bytes` 和已收到的 `parts`；客户端据 `parts_total` 补传缺失编号。
- 列表只返回未完成且未过期的会话。
- 需要会话所有者或 `admin`。

### 完成 / 中止

```
POST   /api/v1/uploads/{id}/complete   # 可带 {"hash":"..."}，也可空 body
DELETE /api/v1/uploads/{id}            # 中止并删除分片，204
```

- 完成时服务端校验所有分片齐全、大小与 SHA-256，再流式组装为 Blob；`201` 返回与普通上传相同的文件对象，`200` 表示重复完成（幂等）。
- 完成时重新检查配额；`507` 时保留会话，可调整后重试。
- 中止已完成会话返回 `409`。
- 会话过期后 GC 会删除分片；过期会话不能续传或完成。

```bash
# 创建 → 上传 → 完成
curl -sS -X POST "$BASE/api/v1/uploads" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"name":"big.bin","size":10485760}'
curl -sS -X PUT "$BASE/api/v1/uploads/$ID/parts/1" -H "$AUTH" \
  --data-binary @part1.bin
curl -sS -X POST "$BASE/api/v1/uploads/$ID/complete" -H "$AUTH"
```

## 秒传

### 预检

```
GET  /api/v1/blobs/{hash}
HEAD /api/v1/blobs/{hash}
```

- 仅当当前用户拥有该内容的**活跃文件**时返回 `200`（管理员可全局探测）。
- 响应头：`ETag`、`X-Blob-Hash`、`X-Blob-Size`。
- GET 响应体：`{"exists":true,"hash":"...","size":123}`。
- 不拥有该内容时返回 `404`（不泄露全局存在性）。

### 创建文件记录

```
POST /api/v1/files/instant
Content-Type: application/json

{
  "hash": "<64 hex sha256>",
  "name": "copy.txt",
  "content_type": "text/plain",
  "size": 123,
  "file_id": "optional-uuid"
}
```

- 仅能为当前 Key 已拥有的内容创建新文件记录（无需再次传输字节）。
- `201` 成功；`200` 幂等重试；`404` 不拥有该内容/Blob 不存在；`400` size 与已存内容不符；`507` 配额超限。

## 列出文件

```
GET /api/v1/files?state=active&limit=100&cursor=<opaque>
```

- `state`：`active`（默认）、`deleted`（回收站）、`all`。
- `limit`：1–1000，默认 100。
- 普通 Key 只能看到自己的文件（含自己的回收站）；`admin` 可看到全部。
- 排序：`created_at DESC, id DESC`。

```json
{
  "items": [ /* File */ ],
  "next_cursor": "MTc2NzIy..."
}
```

## 获取元数据

```
GET /api/v1/files/{id}
```

回收站中的文件对普通 Key 返回 `404`；`admin` 可读取。

## 下载内容

```
GET  /api/v1/files/{id}/content
HEAD /api/v1/files/{id}/content
```

响应头：

| 头 | 说明 |
| --- | --- |
| `Content-Type` | 上传时记录的媒体类型 |
| `Content-Length` | 本次响应体长度（Range 时为该段长度） |
| `ETag` | 内容 SHA-256（强 ETag） |
| `Content-Disposition` | `attachment; filename=...`（非 ASCII 使用 RFC 2231） |
| `X-Content-Type-Options` | `nosniff` |
| `Cache-Control` | `private, max-age=0, must-revalidate` |
| `Accept-Ranges` | `bytes` |
| `Content-Range` | 仅 `206`/`416` 时出现 |

### Range

- 支持**单段**范围：`bytes=start-end`、`bytes=start-`、`bytes=-suffix`。
- 多段范围会被忽略（返回完整 `200`）。
- `If-None-Match` 命中时优先返回 `304`。
- `If-Range` 仅支持强 ETag；校验失败返回完整 `200`。
- 不可满足范围返回 `416` + `Content-Range: bytes */<size>`。
- raw Blob 直接 `seek`；zstd Blob 需流式跳过前缀（CPU/IO 与 offset 成正比）。

```bash
curl -H "Authorization: Bearer $TOKEN" -H "Range: bytes=0-1023" \
  "http://127.0.0.1:8080/api/v1/files/$ID/content" -o part.bin
```

## 删除文件

```
DELETE /api/v1/files/{id}
DELETE /api/v1/files/{id}?purge=true
```

- 默认软删除（进入回收站）：`204`，重复删除幂等。
- `purge=true`：立即物理删除；最后一个引用被删除时回收 Blob。
- 回收站条目仍占用 Blob 引用，直到 `purge` 或 GC 到期。

## 批量删除

```
POST /api/v1/files/batch-delete
Content-Type: application/json

{"ids": ["uuid1", "uuid2"], "purge": false}
```

- 最多 1000 个，自动去重；重复 ID 只处理一次。
- 返回 `{"deleted":[...],"errors":{"<uuid>":"..."}}`；单个失败不影响其余。
- 权限与审计与单文件删除一致。

## 批量恢复

```
POST /api/v1/files/batch-restore
Content-Type: application/json

{"ids": ["uuid1", "uuid2"]}
```

- 最多 1000 个，自动去重；逐项恢复，部分失败返回 `errors`，不影响其他项。
- 返回 `{"restored":[...],"errors":{"<uuid>":"..."}}`；普通 Key 仅能恢复自己的文件，`admin` 可跨所有者。

## 分享链接

分享链接使用独立的 `shr_` 令牌，**无需 API Key** 即可下载；令牌明文只在创建响应中出现一次，服务端仅保存 SHA-256。

### 创建

```
POST /api/v1/files/{id}/shares
Content-Type: application/json

{"expires_in_seconds": 86400, "max_downloads": 10, "password": "optional-8-72-bytes"}
```

- `expires_in_seconds`：可选，`0`/省略表示永不过期；上限 10 年。
- `max_downloads`：可选，`0` 表示不限；上限 10 亿。
- `password`：可选，8–72 字节；启用后下载与 P2P manifest 需要 `X-Share-Password`。
- 仅文件所有者或 `admin` 可创建；回收站中的文件返回 `409`。
- `201 Created`：

```json
{
  "share": {
    "id": "…", "file_id": "…", "token_prefix": "shr_ab12cd34",
    "expires_at": "2026-12-07T00:00:00Z", "max_downloads": 10,
    "download_count": 0, "password_protected": false,
    "created_at": "…", "active": true
  },
  "token": "shr_…",
  "url": "/api/v1/shares/shr_…/content"
}
```

> 令牌只返回这一次；丢失后需重新创建。

### 分享密码

创建时可传可选 `password`（8–72 字节）。服务端只保存 bcrypt 哈希，响应与列表仅返回 `password_protected`，不返回密码。

受保护分享的 `GET/HEAD /api/v1/shares/{token}/content` 和 `GET /api/v1/shares/{token}/p2p` 都必须带：

```http
X-Share-Password: <明文密码>
```

缺失返回 `401 share_password_required`，错误返回 `401 share_password_invalid`（带 `WWW-Authenticate: Share realm="123png"`）。密码错误与缺失都计入公开分享 IP 限流。

### 公开下载

```
GET  /api/v1/shares/{token}/content
HEAD /api/v1/shares/{token}/content
```

- 无需认证；支持 `ETag`/`If-None-Match`、单段 `Range`、`HEAD`。
- `HEAD` 不消耗下载次数；`GET` 成功后原子递增计数。密码保护的分享在 HEAD 时也必须提供密码。
- 过期、撤销或次数耗尽返回 `410 Gone`；令牌无效返回 `404`。
- 文件进入回收站后链接立即不可用（`404`）；恢复后重新可用。
- 公开下载按来源 IP 复用令牌桶限流（与 API Key 共享速率配置）。

### 列表与撤销

```
GET    /api/v1/shares?file_id=<uuid>&limit=100
DELETE /api/v1/shares/{id}
```

- 列表只返回元数据（含 `download_count`、`active`），**不返回令牌**；普通 Key 仅自己的分享，`admin` 可查看全部。
- 撤销立即生效，返回 `204`；重复撤销幂等。

## 恢复

```
POST /api/v1/files/{id}/restore
```

- 从回收站恢复，返回 `200` 与文件元数据；对未删除文件幂等。
- 普通 Key 仅能恢复自己的文件；`admin` 可跨所有者。

## 当前凭证

```
GET /api/v1/whoami
```

```json
{
  "user_id": "…", "username": "alice", "is_admin": false,
  "auth_method": "session", "session_id": "…",
  "name": "alice", "scopes": ["read", "write"]
}
```

API Key 认证时返回 `key_id` 而非 `session_id`，`auth_method` 为 `api_key`。

## 健康检查与指标

| 路径 | 说明 |
| --- | --- |
| `GET /healthz` | 进程存活，始终 `200`（JSON 含 version/commit） |
| `GET /readyz` | 3s 内 Ping 数据库；成功 `200`，失败 `503` |
| `GET /metrics` | Prometheus 文本格式（`METRICS_ENABLED=false` 时 404） |

## 版本与兼容

- 当前为 `v1` 路径前缀；不兼容变更将引入 `/api/v2`。
- 响应可能新增字段，客户端应忽略未知字段。
- 未实现：分享链接、Webhook、OpenAPI 规范、OIDC（见 [TODO.md](../TODO.md)）。

## P2P 下载

P2P 需要服务端 `P2P_ENABLED=true`；默认只对同一用户的 peer 路由，公共分享 P2P 还需 `P2P_SHARE_ENABLED=true`。客户端必须校验 manifest 中的每片 SHA-256。

### Peer 注册与心跳

```
POST   /api/v1/p2p/peers          # 注册；返回 peer 与 server_public_key
GET    /api/v1/p2p/peers?limit=100
PUT    /api/v1/p2p/peers/{id}     # 心跳/更新 endpoint、公钥、缓存哈希
DELETE /api/v1/p2p/peers/{id}
```

请求：

```json
{
  "name": "laptop",
  "endpoint": "https://peer.example:9443",
  "public_key": "<base64url X25519 32 字节>",
  "cached_hashes": ["<64 位 SHA-256>"]
}
```

- `endpoint` 仅接受绝对 `http(s)` URL，不能含凭证/query/fragment/`..`。
- 只接受当前用户拥有且活跃文件的哈希；其他哈希静默忽略。
- 注册返回 `201` 与 `server_public_key`/`server_key_id`；心跳返回 `200`。
- peer TTL 默认 5 分钟；过期后不再出现在 manifest 中。

### 文件 manifest

```
GET /api/v1/files/{id}/p2p
```

返回 `hash`、`size`、`chunk_size`、`chunk_count`、`chunk_hashes`、`manifest_etag` 与 `peers`。每个 peer 含：

```json
{
  "peer_id": "…",
  "name": "laptop",
  "endpoint": "https://peer.example:9443",
  "ticket": "<base64url 票据>",
  "key": "<base64url 32 字节 AES 密钥>",
  "expires_at": "…"
}
```

### 公共分享 manifest

```
GET /api/v1/shares/{token}/p2p
```

需要 `P2P_SHARE_ENABLED=true`。有 peer 时该请求消耗一次分享下载额度；若 P2P 失败后回退普通下载，可能再消耗一次。分享 P2P 会向令牌持有者暴露 owner peer 地址，默认关闭。

### 数据面（peer 实现）

```
GET <peer.endpoint>/p2p/v1/chunks/<file-hash>/<index>
Authorization: Bearer <ticket>
X-123png-Chunk-SHA256: <分片 SHA-256>
```

响应体为 `nonce(12) || AES-256-GCM(分片明文)`。下载者解密并校验哈希后才写盘。完整协议、票据二进制布局与安全边界见 [p2p.md](p2p.md)。

### 错误

| HTTP | code | 说明 |
| --- | --- | --- |
| 404 | `p2p_disabled` | P2P 未启用 |
| 404 | `not_found` | 文件/peer 不存在或无权访问 |
| 410 | `gone` | 分享过期/耗尽 |
| 429 | `rate_limited` | 公共分享 manifest 限流 |
