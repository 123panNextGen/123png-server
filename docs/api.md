# HTTP API

Base path: `/api/v1`。除健康检查与指标外，所有接口都需要 API Key。

## 认证

支持两种等价方式：

```http
Authorization: Bearer pnk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

```http
X-API-Key: pnk_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

- Token 格式：`pnk_` + 43 字符 base64url（32 字节随机数）。
- 作用域：`read`（读元数据/内容）、`write`（上传/删除）、`admin`（跨所有者访问与管理）。
- 失败返回 `401`，响应头包含 `WWW-Authenticate: Bearer realm="123png"`。
- 每个 Key 默认 50 rps / burst 100 的令牌桶限流，超限返回 `429` 与 `Retry-After: 1`。

## 通用约定

- 请求/响应均为 JSON（上传/下载为原始字节）。
- 响应头包含 `X-Request-Id`；客户端可传入自定义值（≤128 可见 ASCII），服务端会回显。
- 时间均为 UTC RFC3339（纳秒精度）。
- 分页使用 keyset 游标：响应 `next_cursor` 为空表示结束。
- 所有错误响应结构：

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
| 400 | `invalid_request` | 参数/文件名/媒体类型/UUID 非法 |
| 401 | `unauthorized` | 缺少或无效 Key |
| 403 | `forbidden` | 缺少作用域或非文件所有者 |
| 404 | `not_found` | 文件或路由不存在 |
| 409 | `conflict` | `X-File-Id` 已存在但内容/所有者不同 |
| 413 | `too_large` | 请求体超过 `MAX_UPLOAD_BYTES` |
| 429 | `rate_limited` | 超出 Key 限流 |
| 500 | `internal` | 内部错误（详情仅记录在服务端日志） |
| 504 | `timeout` | 请求超时/客户端取消后的服务端超时 |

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
  "deduplicated": false
}
```

`hash` 为明文 SHA-256（小写 hex），`etag` 是带引号的强 ETag。`deduplicated=true` 表示本次上传复用了已存在的物理 Blob。

## 上传文件

```
POST /api/v1/files
```

| 位置 | 名称 | 必填 | 说明 |
| --- | --- | --- | --- |
| Header | `X-File-Name` | 二选一 | 文件名（UTF-8，≤255 字节，禁止 `/`、`\`、控制字符） |
| Query | `name` | 二选一 | 文件名的 URL 编码形式，`X-File-Name` 优先 |
| Header | `Content-Type` | 否 | 媒体类型，非法时回退 `application/octet-stream` |
| Header | `X-File-Id` | 否 | 客户端指定 UUID，用于幂等重试 |
| Body | 原始字节 | 是 | 支持 `Content-Length` 与 chunked |

- `201 Created`：新建文件（可能复用了已有 Blob）。
- `200 OK`：`X-File-Id` 命中相同内容的既有文件（幂等重试）。
- `Location: /api/v1/files/{id}`。
- `409 Conflict`：同一 `X-File-Id` 已存在，但内容哈希或所有者不一致。
- 超过 `MAX_UPLOAD_BYTES` 返回 `413`；请求体不会整体读入内存。

示例：

```bash
curl -i -X POST http://127.0.0.1:8080/api/v1/files \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-File-Name: hello.txt" \
  -H "Content-Type: text/plain" \
  --data-binary @hello.txt
```

## 列出文件

```
GET /api/v1/files?limit=100&cursor=<opaque>
```

- `limit`：1–1000，默认 100。
- `cursor`：上一页返回的 `next_cursor`。
- 普通 Key 仅能看到自己的文件；`admin` 可看到全部。
- 按 `created_at DESC, id DESC` 排序。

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

返回 `File`；非所有者返回 `403`，不存在返回 `404`。

## 下载内容

```
GET /api/v1/files/{id}/content
HEAD /api/v1/files/{id}/content
```

响应头：

| 头 | 说明 |
| --- | --- |
| `Content-Type` | 上传时记录的媒体类型 |
| `Content-Length` | 明文大小 |
| `ETag` | 内容 SHA-256（强 ETag） |
| `Content-Disposition` | `attachment; filename=...`（非 ASCII 使用 RFC 2231 编码） |
| `X-Content-Type-Options` | `nosniff` |
| `Cache-Control` | `private, max-age=0, must-revalidate` |

- `If-None-Match` 命中则返回 `304 Not Modified`（无响应体）。
- `HEAD` 返回与 GET 相同的头部，无响应体。
- **不支持** `Range`：请求中的 `Range` 会被忽略并返回完整内容（见 TODO）。

```bash
curl -fL -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8080/api/v1/files/$ID/content" -o out.bin
```

## 删除文件

```
DELETE /api/v1/files/{id}
```

- `204 No Content`（幂等性：重复删除返回 `404`）。
- 最后一个引用被删除时，物理 Blob 立即回收；回收失败由 GC 兜底。

## 当前 Key

```
GET /api/v1/whoami
```

```json
{
  "key_id": "0b0e...",
  "name": "dev",
  "scopes": ["read", "write"]
}
```

## 健康检查与指标

| 路径 | 说明 |
| --- | --- |
| `GET /healthz` | 进程存活，始终 `200`（JSON 含 version/commit） |
| `GET /readyz` | 3s 内 Ping 数据库；成功 `200 {"status":"ready"}`，失败 `503 {"status":"not_ready"}` |
| `GET /metrics` | Prometheus 文本格式（`METRICS_ENABLED=false` 时返回 404） |

## 错误示例

```json
{
  "error": {
    "code": "invalid_request",
    "message": "file name contains illegal characters",
    "request_id": "9a1f..."
  }
}
```

## 版本与兼容

- 当前为 `v1` 路径前缀；不兼容变更将引入 `/api/v2`。
- 响应中可能新增字段，客户端应忽略未知字段。
- 未实现的 `Range`、软删除、分享链接等在 [TODO.md](../TODO.md) 中跟踪。
