# 配置参考

所有配置通过环境变量注入。**格式错误会阻止启动**（不会静默回退默认值），必填项缺失同样报错。

## 必填

| 变量 | 示例 | 说明 |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://user:pass@host:5432/db?sslmode=require` | PostgreSQL 连接串。生产环境使用 `sslmode=require`/`verify-full` |
| `STORAGE_DIR` | `/data/blobs` | Blob 根目录，需可写；建议独立卷 |

## HTTP

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `HTTP_ADDR` | `:8080` | 监听地址（host:port） |
| `HTTP_READ_HEADER_TIMEOUT` | `10s` | 读取请求头超时（防 slowloris） |
| `HTTP_IDLE_TIMEOUT` | `120s` | keep-alive 空闲超时 |
| `HTTP_SHUTDOWN_TIMEOUT` | `25s` | 优雅停机等待在途请求的时间 |
| `HTTP_MAX_HEADER_BYTES` | `1048576` | 请求头大小上限 |
| `MAX_UPLOAD_BYTES` | `536870912` | 单次上传明文大小上限（512MiB，最大 100GiB） |
| `METRICS_ENABLED` | `true` | 是否暴露 `/metrics` |
| `HTTP_TLS_CERT` | 空 | 直接 TLS 证书路径；与 `HTTP_TLS_KEY` 必须同时设置 |
| `HTTP_TLS_KEY` | 空 | 直接 TLS 私钥路径；启用后最低 TLS 1.2 |

> 未设置 `HTTP_READ_TIMEOUT`/`HTTP_WRITE_TIMEOUT`：大文件上传下载会超过常见固定超时。慢客户端由读头超时、连接空闲超时、请求体上限与反向代理层限制共同约束。

## 数据库

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `DB_MAX_CONNS` | `20` | 连接池最大连接数 |
| `DB_MIN_CONNS` | `2` | 连接池最小连接数（0–MaxConns） |
| `DB_CONNECT_TIMEOUT` | `10s` | 建立连接超时 |
| `DB_MAX_CONN_LIFETIME` | `1h` | 连接最大存活时间 |
| `DB_MAX_CONN_IDLE_TIME` | `15m` | 连接最大空闲时间 |
| `DB_STATEMENT_TIMEOUT` | `30s` | 会话级 `statement_timeout` |

启动时自动执行内嵌迁移（带 advisory lock，支持多实例并发启动）。

## Blob 存储

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `STORAGE_FSYNC` | `true` | 写入后 fsync 文件与父目录；仅在明确接受崩溃丢数据时关闭 |
| `STORAGE_COMPRESSION` | `zstd` | `zstd` 或 `none` |
| `STORAGE_ZSTD_LEVEL` | `3` | zstd 级别 1–22；越高越省空间越耗 CPU |
| `STORAGE_MIN_COMPRESS_BYTES` | `512` | 小于该明文字节数不压缩 |
| `STORAGE_GC_INTERVAL` | `0` | 后台 GC 间隔；`0` 关闭（改用 cron 执行 `admin gc`） |
| `STORAGE_GC_RETENTION` | `1h` | GC 保护窗口，必须大于一次上传的最大耗时 |
| `STORAGE_TRASH_RETENTION` | `168h` | 回收站保留时间；到期由 GC 物理清除（`0` 表示下次 GC 立即清除） |
| `STORAGE_VERIFY_INTERVAL` | `0` | 后台完整性校验间隔；`0` 关闭 |
| `STORAGE_VERIFY_LIMIT` | `100` | 每轮校验的 Blob 数量（按哈希字典序续扫、循环） |
| `AUDIT_RETENTION` | `2160h`（90 天） | 审计事件保留时间；`0` 不裁剪 |
| `ALERT_WEBHOOK_URL` | 空 | 审计告警 Webhook；空表示关闭。仅支持 `http(s)` |
| `ALERT_WEBHOOK_SECRET` | 空 | HMAC-SHA256 签名密钥；设置时至少 16 字节，建议生产启用 |
| `ALERT_EVENTS` | `file.purge,audit.failure` | 逗号分隔的动作或前缀（`share.*`）；默认覆盖 purge 与审计写入失败 |
| `ALERT_TIMEOUT` | `5s` | 单次 Webhook 请求超时 |
| `ALERT_QUEUE_SIZE` | `256` | 异步投递队列上限；满时丢弃并计入 `audit_alerts_total{result="dropped"}` |

## 上传限制与配额

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `UPLOAD_CONTENT_TYPE_ALLOWLIST` | 空 | 逗号分隔的媒体类型白名单，支持 `text/*`、`image/*`；空表示不限制。未匹配返回 `400` |
| `UPLOAD_PART_SIZE` | `8388608` | 分片默认大小（1MiB–64MiB）；单次上传最多 10000 片，因此 `MAX_UPLOAD_BYTES` 不能超过 `UPLOAD_PART_SIZE × 10000` |
| `UPLOAD_SESSION_TTL` | `24h` | 分片上传会话有效期；过期后不能续传/完成，GC 会清理分片 |
| `UPLOAD_MAX_ACTIVE_SESSIONS` | `20` | 每用户同时活跃的分片会话上限；超出返回 `507`，防止未完成会话耗尽磁盘 |
| `QUOTA_MAX_BYTES_PER_KEY` | `0` | 每个 Key 的活跃文件明文总字节上限，`0` 不限 |
| `QUOTA_MAX_FILES_PER_KEY` | `0` | 每个 Key 的活跃文件数上限，`0` 不限 |
| `QUOTA_MAX_STORAGE_BYTES` | `0` | 全局已存储（压缩后）字节上限，`0` 不限；仅在新 Blob 写入时检查 |

> 配额统计只计算活跃文件（回收站不计入），删除到回收站后可立即释放配额；但回收站仍占用物理空间，直到清除/GC。全局配额使用新数据的明文大小做保守估算。

## P2P 下载

P2P 默认关闭；启用前请阅读 [P2P 设计与安全](p2p.md)。所有 peer 只服务同一用户的文件；公共分享 P2P 需显式开启。

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `P2P_ENABLED` | `false` | 总开关；开启时 `P2P_SIGNING_KEY` 必填 |
| `P2P_SHARE_ENABLED` | `false` | 允许公共分享 P2P；会把 owner peer 地址暴露给令牌持有者 |
| `P2P_CHUNK_SIZE` | `4194304` | 分片大小（1–64 MiB）；已有 manifest 固定原大小 |
| `P2P_TICKET_TTL` | `10m` | 传输票据有效期（≤1h） |
| `P2P_PEER_TTL` | `5m` | peer 广告有效期（≤1h）；心跳应更频繁 |
| `P2P_MAX_PEERS` | `8` | 单次 manifest 返回 peer 上限（1–64） |
| `P2P_MAX_CHUNKS` | `100000` | 单文件最大分片数（1–1000000） |
| `P2P_MAX_CACHED_HASHES` | `256` | 每 peer 缓存哈希声明上限（1–4096） |
| `P2P_SIGNING_KEY` | 空 | base64url 32 字节 Ed25519 seed；多实例必须一致，轮换后旧 peer 需重新心跳 |

> 生成密钥：`python3 -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())'`。P2P 无 NAT 穿透：peer 需公网可达/端口映射/同局域网，否则客户端自动回退服务器。

## 认证与限流

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AUTH_CACHE_TTL` | `30s` | Key 查询缓存 TTL；`0` 禁用缓存 |
| `AUTH_CACHE_NEGATIVE_TTL` | `5s` | 未找到 Key 的负缓存 TTL（降低暴力尝试对 DB 的压力） |
| `AUTH_RATE_LIMIT_RPS` | `50` | 每用户每秒令牌数；`0` 禁用限流 |
| `AUTH_RATE_LIMIT_BURST` | `100` | 每用户突发容量；限流开启时必须 > 0 |

> 分享密码使用 bcrypt，工作因子复用 `AUTH_BCRYPT_COST`。吊销 Key 后最长需 `AUTH_CACHE_TTL` 才生效（缓存）。需要立即生效时重启服务或等待 TTL 自然过期。

## 日志

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error` |
| `LOG_FORMAT` | `json` | `json` 或 `text` |

日志不包含 token、密钥或文件内容；访问日志包含 `api_key_id`（仅 UUID）。

## 调优建议

- **高吞吐小文件**：`AUTH_CACHE_TTL` 保持 30s，`STORAGE_MIN_COMPRESS_BYTES` 调大（如 4096）以减少无效压缩；`DB_MAX_CONNS` 与 PostgreSQL `max_connections` 匹配。
- **大文件/省空间**：`STORAGE_ZSTD_LEVEL` 3–6；`MAX_UPLOAD_BYTES` 按业务调整；确保 `STORAGE_DIR` 与临时目录同盘且有余量（上传峰值 ≈ 2×单文件大小）。超大文件优先使用分片上传：临时分片与组装 spool 都在 `STORAGE_DIR/tmp` 下。
- **分片上传**：`UPLOAD_PART_SIZE` 越大，请求数越少但失败重传成本越高；8–16MiB 适合多数网络。客户端需按返回的 `part_size` 切片。
- **完整性**：生产建议开启 `STORAGE_VERIFY_INTERVAL=24h` 与 `STORAGE_VERIFY_LIMIT`，并对 `storage_blob_verifications_total{result="failed"}` 告警。
- **回收站**：按业务合规要求设置 `STORAGE_TRASH_RETENTION`；注意回收站会继续占用磁盘。
- **稳定性**：保持 `STORAGE_FSYNC=true`；GC 保护窗口 ≥ 最大上传耗时（含慢客户端），否则可能与上传竞态。
- **内存**：每请求使用固定缓冲区（上传 64KiB、Blob 读写 256KiB、下载 32KiB）+ zstd 编码器（低内存模式）；并发上传数直接影响内存，建议在网关层限制并发。
- **压缩取舍**：`STORAGE_ZSTD_LEVEL=1` 更快但压缩率略低；`6` 在本项目文本/JSON 样本上约省 5–8% 空间，但 CPU 约增加 35%。默认 `3` 平衡延迟与存储。已压缩媒体会通过采样预判跳过压缩。

## 示例：最小化生产配置

```bash
DATABASE_URL='postgres://123png:********@db.internal:5432/123png?sslmode=verify-full'
STORAGE_DIR=/var/lib/123png/blobs
HTTP_ADDR=127.0.0.1:8080          # 仅由同机反向代理访问
MAX_UPLOAD_BYTES=2147483648
STORAGE_GC_INTERVAL=1h
STORAGE_GC_RETENTION=2h
STORAGE_TRASH_RETENTION=168h
STORAGE_VERIFY_INTERVAL=24h
STORAGE_VERIFY_LIMIT=200
QUOTA_MAX_STORAGE_BYTES=1099511627776
LOG_LEVEL=info
LOG_FORMAT=json
```
