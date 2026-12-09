# 运维手册

## 部署拓扑

推荐：

```
Internet ──TLS──▶ Caddy/Nginx（限流、超时、请求体限制）──▶ 123png-server（127.0.0.1:8080）
                                                              ├──▶ PostgreSQL（TLS）
                                                              └──▶ 本地数据卷（加密盘）
```

- 推荐由反向代理终止 TLS（后端仅监听回环/内网）；也可通过 `HTTP_TLS_CERT`/`HTTP_TLS_KEY` 让服务直接启用 HTTPS（最低 TLS 1.2）。
- 数据库连接生产环境使用 `sslmode=verify-full`。
- 数据卷启用磁盘加密（LUKS/云盘加密），静态加密能力见 TODO。

### 反向代理示例（Caddy）

```caddyfile
storage.example.com {
    request_body {
        max_size 512MB
    }
    reverse_proxy 127.0.0.1:8080 {
        transport http {
            read_timeout 30m
            write_timeout 30m
        }
    }
}
```

## 首次部署

```bash
# 1. 初始化数据库（也可在启动时自动执行）
./admin migrate

# 2. 创建管理员账户（可登录控制台/API）
./admin create-user -username admin -password 'change-me-please' -admin

# 3. 为服务/CI 创建 API Key（token 只显示一次）
./admin create-key -name prod-app -scopes read,write -user admin

# 4. 启动
./123png-server
```

- 注册默认开放；私部署建议在配置中设置 `AUTH_REGISTRATION_ENABLED=false`，改用 `admin create-user` 开账户。
- 旧版本升级到 0004 迁移时会为每个历史 API Key 创建一个同 id 的 `legacy-<hex>` 用户，历史文件/分享仍归属并可访问；建议逐步创建正式用户并迁移/重建 Key。

容器镜像入口为 `docker-entrypoint.sh`，默认执行 `123png-server`；执行 CLI：`docker compose exec server admin list-keys`。

## 日常运维

| 任务 | 命令 |
| --- | --- |
| 查看迁移状态 | `admin migrate`（输出 up to date 或已应用列表） |
| 创建 Key | `admin create-key -name <name> -scopes read,write [-expires-in 720h]` |
| 列出 Key | `admin list-keys`（显示所属用户、prefix、到期时间与状态） |
| 创建用户 | `admin create-user -username alice -email a@example.com -password '…' [ -admin ]` |
| 列出用户 | `admin list-users` |
| 重置密码 | `admin reset-password -user alice -password '…'`（撤销该用户全部会话） |
| 禁用/启用用户 | `admin set-user-status -user alice -status disabled|active` |
| 授予/撤销管理员 | `admin set-admin -user alice -admin=false` |
| 吊销 Key | `admin revoke-key -id <uuid>` |
| 轮换 Key | `admin rotate-key -id <uuid> [-expires-in 720h]`（省略/`-1` 沿用旧到期策略） |
| 容量统计 | `admin stats`（文件数、Blob 行、逻辑/物理字节） |
| 垃圾回收 | `admin gc -dry-run` 预览；`admin gc -retention 1h -trash-retention 168h` 执行 |
| 完整性校验 | `admin verify -limit 1000`（默认磁盘哈希 + DB→磁盘存在性；可省略 `-limit` 全量）；或开启 `STORAGE_VERIFY_INTERVAL` |
| 审计检索 | `admin audit -limit 50 -action file.delete -key <uuid>`（输出含 request_id/来源 IP） |
| 审计导出 | `admin audit -since 24h -format csv > audit.csv`（也可按 `-file`/`-hash`/`-until` 过滤） |
| 清理临时文件 | `admin clean-tmp -age 24h` |
| 版本信息 | `admin version` / `123png-server` 启动日志 |

### P2P 调度

- P2P 默认关闭；启用需统一配置 `P2P_SIGNING_KEY`（多实例必须一致）并重启。轮换密钥后，现有 peer 在下一次心跳前可能无法验证新票据，客户端会回退服务器。
- peer 需公网可达地址/端口映射，或与下载者同局域网；SDK 可选 UPnP/NAT-PMP 自动映射，路由器不支持时需手动映射。无 STUN/TURN/WebRTC 打洞；无法直连时自动回退服务器 Range。
- 监控 `p2p_manifests_total`（首次大文件 manifest 计算会读/解压 Blob）、`p2p_tickets_total`、`p2p_peer_operations_total`。
- 审计动作：`p2p.peer.create`、`p2p.peer.update`、`p2p.peer.delete`、`p2p.manifest`。
- 公共分享 P2P 默认关闭（`P2P_SHARE_ENABLED=false`），避免向分享令牌持有者暴露 owner peer 地址；开启前评估隐私与下载计数语义。
- 过期 peer 行有 24 小时宽限期，启动和每轮 GC 会删除；`admin gc` 输出 `p2p_peers_deleted`。

### GC 调度

二选一：

1. 进程内：`STORAGE_GC_INTERVAL=1h`（单实例推荐）；
2. 外部 cron（推荐多实例/可控窗口）：

```cron
17 * * * * /usr/local/bin/admin gc -retention 2h >> /var/log/123png-gc.log 2>&1
```

保护窗口必须大于最慢的一次上传（含客户端慢速上传）。GC 与上传并发是安全的，但窗口过小会误删刚写入、尚未提交元数据的 Blob。

GC 使用数据库 advisory lock 做跨实例互斥：同一时刻只有一个 GC 在跑，其余运行会输出 `skipped=true` 并正常退出。该租约只防止并发 GC，**不**使多个实例共享同一 `STORAGE_DIR` 变成受支持拓扑。

### 分片上传

- 会话默认 24h（`UPLOAD_SESSION_TTL`）；过期后客户端收到 `410`，需重新创建。
- 分片暂存在 `STORAGE_DIR/tmp/uploads/`；完成前不产生 Blob。GC 会删除过期会话的元数据与分片。
- 客户端通过 `GET /api/v1/uploads/{id}` 获取已收分片，只补传缺失编号；单片刻度由创建响应中的 `part_size` 决定。
- `admin gc` 输出新增 `uploads_deleted` 计数；磁盘空间未释放时检查 `admin gc -dry-run`。
- 分片上传依赖本地暂存目录，与当前“单实例独享本地存储”的部署假设一致。

### 审计告警

配置 `ALERT_WEBHOOK_URL` 后，选中的审计事件会异步 POST 到 Webhook（不阻塞请求）：

- 默认事件：`file.purge`、`audit.failure`（审计写入数据库失败）。
- 可用 `ALERT_EVENTS` 增加 `share.download`、`share.*`、`user.status` 等；支持精确动作与 `前缀.*`。
- 请求头：`X-123png-Event`、`X-123png-Timestamp`、`X-123png-Signature`（`sha256=HMAC(secret, "<timestamp>.<body>")`）。
- 有界队列（`ALERT_QUEUE_SIZE`）+ 3 次重试；失败/丢弃记录日志与 `audit_alerts_total{result="sent|failed|dropped"}`。
- 告警是尽力而为的旁路，**不是**审计事实来源；审计仍以 PostgreSQL 表为准。异常分享下载的阈值判断建议在接收端按事件聚合。
- 可用 `ALERT_EVENTS=share.download` 投递样本，再在告警系统做速率/基线规则。

### 回收站与合规

- 删除文件默认进入回收站（`STORAGE_TRASH_RETENTION`，默认 7 天）。回收站继续占用磁盘与 Blob 引用。
- 立即释放：`DELETE /api/v1/files/{id}?purge=true` 或批量 `POST /api/v1/files/batch-delete {"purge":true}`。
- 恢复：`POST /api/v1/files/{id}/restore`；普通 Key 只能操作自己的文件，`admin` 可跨所有者。
- 合规要求“不可恢复删除”时，在 `purge` 后仍需依赖磁盘/备份的保留策略（备份中可能仍存在）。
- 回收站条目在 `state=deleted` 列表中可见，包含 `deleted_at`。

### 审计日志

- `audit_events` 记录上传/秒传/下载/删除/恢复/清除，字段：actor key、action、outcome、file、hash、size、request_id、remote_addr、时间。
- 审计写入失败仅告警，不阻塞业务；建议对日志中的 `record audit event failed` 告警。
- `AUDIT_RETENTION` 控制保留期（默认 90 天，`0` 不裁剪）；合规需要更长保留时请定期导出到外部 SIEM。
- 检索参数：`-since`/`-until`（RFC3339 或相对时长，如 `-since 24h`）、`-action`、`-key`、`-file`、`-hash`、`-limit`（1–1000）、`-format table|csv`。
- 建议每日导出（cron，注意转义 `%`）：

```cron
5 3 * * * cd /opt/123png && DATABASE_URL="$DATABASE_URL" STORAGE_DIR=/data/blobs \
  ./admin audit -since 24h -format csv > /var/log/123png/audit-$(date +\%F).csv
```

- 输出为 UTF-8 CSV，含时间、action、outcome、actor、file、size、hash、request_id、remote_addr；可直接导入 SIEM/日志平台。
- 不记录 token、文件名以外的内容、文件字节。

### 配额管理

- `QUOTA_MAX_FILES_PER_KEY` / `QUOTA_MAX_BYTES_PER_KEY` / `QUOTA_MAX_STORAGE_BYTES`，`0` 表示不限制；超限返回 `507 quota_exceeded`。
- 配额按活跃文件计算，删除到回收站即释放；但物理空间要等 purge/GC 才回收。
- 全局配额在新 Blob 写入时按明文大小保守估算；去重写入不受全局上限影响。

### 账户与注册

- 注册接口：`POST /api/v1/auth/register`，默认开放；关闭后返回 `403`。
- 密码策略：8–72 字节，bcrypt 成本由 `AUTH_BCRYPT_COST` 控制。
- 会话 TTL `AUTH_SESSION_TTL`（默认 30 天）；登出/禁用用户/重置密码会撤销会话。
- 禁用用户或撤销 API Key 会主动清空当前进程的鉴权缓存；通过 CLI 在其他进程操作时，服务端缓存最多 `AUTH_CACHE_TTL` 后生效。
- 邮箱验证、找回密码邮件、2FA、会话列表尚未实现（见 TODO）；遗忘密码由管理员 `reset-password` 处理。
- 审计事件 `user.register`/`user.login`/`user.logout`/`user.status`/`key.create`/`key.revoke`/`key.rotate` 可在 `admin audit -action ...` 中查看。

### Key 轮换

- 用户自助：`POST /api/v1/me/api-keys/{id}/rotate`（原子创建同权限新 Key + 撤销旧 Key，旧令牌立即失效）。
- 管理员 CLI：`admin rotate-key -id <uuid> [-expires-in 720h]`；`-expires-in` 省略/`-1` 沿用旧到期策略，`0` 表示永不过期。
- 创建时可直接指定有效期：`admin create-key -expires-in 720h` 或 API `expires_in_seconds`（最大 10 年）。
- 到期 Key 在鉴权时返回 `401`；`admin list-keys` 状态显示 `expired`。鉴权缓存保存到期时间，因此缓存不会延长 Key 生命周期。

### 手工轮换流程

需要保留旧 Key 一段时间时：

1. `admin create-key` 创建新 Key；
2. 客户端切换；
3. 观察旧 Key 用量（访问日志 `api_key_id`）；
4. `admin revoke-key -id <old>`；
5. API/HTTP 撤销会立即清空当前进程缓存；通过 CLI 在其他进程撤销时，最多 `AUTH_CACHE_TTL` 后完全失效。

## 监控与告警

采集 `/metrics`（建议由内网 Prometheus 抓取，勿公网暴露）。建议告警：

| 指标 | 建议 |
| --- | --- |
| `http_requests_total{status=~"5.."}` | 5xx 比例 > 1% 持续 5m |
| `http_request_duration_seconds` P99 | 超过业务 SLO |
| `storage_gc_blobs_deleted_total` | 异常飙升可能意味着上传失败或 GC 误配 |
| `audit_alerts_total{result="failed"}` | Webhook 持续失败，检查 URL/网络/接收端 |
| `audit_alerts_total{result="dropped"}` | 告警队列满，需扩容或降低事件量 |
| `/readyz` | 连续失败 3 次告警（数据库不可用） |
| 磁盘使用率 | Blob 卷 > 80% |
| PostgreSQL | 连接数接近 `max_connections`、慢查询 |

日志建议采集 JSON 并按 `request_id` 聚合；错误日志包含 `file_id`/`hash` 便于定位。

## 备份与恢复

脚本（需要 PATH 中有 `pg_dump`/`pg_restore`，可选 `zstd`）：

```bash
# 备份：DB 自定义格式 + Blob 归档 + SHA256SUMS + manifest
DATABASE_URL=... STORAGE_DIR=/data/blobs BACKUP_DIR=/backups ./scripts/backup.sh

# 恢复（破坏性，必须显式 --force；建议先在空环境验证）
DATABASE_URL=... STORAGE_DIR=/data/blobs ./scripts/restore.sh /backups/<ts> --force
```

- 备份对象：PostgreSQL（含 `users`/`sessions`/`api_keys`/`audit_events`）+ `STORAGE_DIR`。**必须保证一致性顺序**。
- 流程：
  1. 暂停 GC（或确保窗口大于备份时长）或使用卷快照；
  2. 数据库 `pg_dump`/快照；
  3. Blob 目录归档（脚本排除 `tmp/`，保留 mtime）；
  4. 恢复：先恢复 Blob，再恢复数据库；
  5. 校验：`admin migrate`（如版本更新）、`admin gc -dry-run`（应无大量孤儿）、`admin verify -limit 1000` 抽样、跑 smoke。
- 注意：删除是“先 DB 后文件”，因此“DB 有行、文件缺失”属于磁盘损坏；“文件有、DB 无行”是可安全回收的孤儿。
- 回收站与审计表也在数据库中；恢复后按原保留策略继续。
- 演练建议每季度一次，记录 RTO/RPO。脚本本身不包含加密：备份目录请放在加密卷，或自行用 age/GPG 加密。

## 故障排查

### 启动失败

| 日志/现象 | 排查 |
| --- | --- |
| `invalid configuration` | 按错误提示修正环境变量（格式错误不会被忽略） |
| `ping postgres` | 检查 `DATABASE_URL`、网络、`sslmode`、pg_hba |
| `init blob store` | `STORAGE_DIR` 权限（容器内 uid 10001）、磁盘可写、空间 |
| `apply migration` | 数据库权限、迁移锁等待、DDL 冲突 |

### 上传失败

- `413`：`MAX_UPLOAD_BYTES` 或反向代理 `client_max_body_size` 限制。
- `400`：文件名包含 `/`、`\`、控制字符或超长；`X-File-Id` 非 UUID；声明长度与实际不符。
- `409`：`X-File-Id` 重试但内容不同（客户端 bug 或重放）；分片会话已完成/中止/正在完成。
- 分片 `400`：片号越界、非末片不等于 `part_size`、末片大小不符或分片哈希损坏。
- 分片 `410`：会话过期；重新 `POST /api/v1/uploads`。
- `500`：查看日志中的 `store blob`/`register file` 错误；检查磁盘空间与 inode。
- `507`：配额超限；检查 `admin stats`、用户用量或全局存储上限。
- 登录 `401 invalid_credentials`：用户名/邮箱或密码错误（不会区分用户是否存在）。
- 登录/接口 `403`：账户被禁用、注册已关闭或凭证缺少所需作用域；用 `admin list-users` / `admin set-user-status` 检查。
- `416`：Range 超出文件大小；检查 `Content-Range` 返回的总大小。

### 下载 500 / 内容缺失

日志出现 `blob payload missing for file`：DB 行存在但物理文件丢失（磁盘损坏/误删/备份顺序错误）。

1. 从备份恢复对应 Blob（路径由哈希决定）；
2. 或让客户端重新上传相同内容（会自愈重写）；
3. 记录事件并运行 `admin verify` 评估影响范围；
4. 若开启了后台校验，检查 `storage_blob_verifications_total{result="failed"}` 与 `blob verification failed` 日志。

### 磁盘增长异常

- `admin stats` 对比 `plaintext_bytes` 与 `stored_bytes`；压缩/去重比例异常时检查 `STORAGE_COMPRESSION`。
- 检查 `STORAGE_DIR/tmp` 是否堆积（崩溃残留、上传超时）；运行 `admin clean-tmp -age 1h`。
- 执行 `admin gc -dry-run` 查看孤儿数量；确认保护窗口后再执行。

### 高延迟

- 检查数据库连接池饱和度与慢查询（`DB_STATEMENT_TIMEOUT` 会中止超时语句）。
- 大文件下载受磁盘吞吐限制；确认 `STORAGE_DIR` 所在盘 IO。
- zstd 级别过高会占用 CPU；用 `admin stats` 与基准测试评估压缩收益。

## 升级

1. 阅读 Release Notes 与迁移说明；
2. 备份数据库与 Blob；
3. 滚动重启（单实例为停机重启）；
4. 启动时自动执行迁移；确认 `/readyz` 正常；
5. 运行 `scripts/smoke.sh` 验证核心链路。

## 安全清单

- [ ] 反向代理启用 TLS（1.2+），HSTS；
- [ ] 数据库 TLS 与最小权限账号；
- [ ] Blob 卷磁盘加密、备份加密；
- [ ] `/metrics`、`/readyz` 仅内网可达；
- [ ] Key 存入密钥管理系统，定期轮换；
- [ ] 限制容器权限（只读根文件系统、非 root、seccomp）；
- [ ] 日志采集脱敏，禁止打印请求体；
- [ ] 定期 `govulncheck` 与镜像扫描。
