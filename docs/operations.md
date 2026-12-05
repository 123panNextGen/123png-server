# 运维手册

## 部署拓扑

推荐：

```
Internet ──TLS──▶ Caddy/Nginx（限流、超时、请求体限制）──▶ 123png-server（127.0.0.1:8080）
                                                              ├──▶ PostgreSQL（TLS）
                                                              └──▶ 本地数据卷（加密盘）
```

- 服务本身不终止 TLS，必须由反向代理完成；后端仅监听回环/内网地址。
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

# 2. 创建 Key（token 只显示一次，立即存入密钥管理系统）
./admin create-key -name prod-app -scopes read,write

# 3. 启动
./123png-server
```

容器镜像入口为 `docker-entrypoint.sh`，默认执行 `123png-server`；执行 CLI：`docker compose exec server admin list-keys`。

## 日常运维

| 任务 | 命令 |
| --- | --- |
| 查看迁移状态 | `admin migrate`（输出 up to date 或已应用列表） |
| 创建 Key | `admin create-key -name <name> -scopes read,write` |
| 列出 Key | `admin list-keys`（仅显示 prefix，不含明文） |
| 吊销 Key | `admin revoke-key -id <uuid>` |
| 容量统计 | `admin stats`（文件数、Blob 行、逻辑/物理字节） |
| 垃圾回收 | `admin gc -dry-run` 预览；`admin gc -retention 1h` 执行 |
| 完整性校验 | `admin verify -limit 1000`（全量可省略 `-limit`，耗时与数据量成正比） |
| 清理临时文件 | `admin clean-tmp -age 24h` |
| 版本信息 | `admin version` / `123png-server` 启动日志 |

### GC 调度

二选一：

1. 进程内：`STORAGE_GC_INTERVAL=1h`（单实例推荐）；
2. 外部 cron（推荐多实例/可控窗口）：

```cron
17 * * * * /usr/local/bin/admin gc -retention 2h >> /var/log/123png-gc.log 2>&1
```

保护窗口必须大于最慢的一次上传（含客户端慢速上传）。GC 与上传并发是安全的，但窗口过小会误删刚写入、尚未提交元数据的 Blob。

### Key 轮换

1. `admin create-key` 创建新 Key；
2. 客户端切换；
3. 观察旧 Key 用量（访问日志 `api_key_id`）；
4. `admin revoke-key -id <old>`；
5. 缓存最多 `AUTH_CACHE_TTL` 后完全失效。

## 监控与告警

采集 `/metrics`（建议由内网 Prometheus 抓取，勿公网暴露）。建议告警：

| 指标 | 建议 |
| --- | --- |
| `http_requests_total{status=~"5.."}` | 5xx 比例 > 1% 持续 5m |
| `http_request_duration_seconds` P99 | 超过业务 SLO |
| `storage_gc_blobs_deleted_total` | 异常飙升可能意味着上传失败或 GC 误配 |
| `/readyz` | 连续失败 3 次告警（数据库不可用） |
| 磁盘使用率 | Blob 卷 > 80% |
| PostgreSQL | 连接数接近 `max_connections`、慢查询 |

日志建议采集 JSON 并按 `request_id` 聚合；错误日志包含 `file_id`/`hash` 便于定位。

## 备份与恢复

- 备份对象：PostgreSQL + `STORAGE_DIR`。**必须保证一致性顺序**。
- 流程：
  1. 暂停 GC（或确保窗口大于备份时长）；
  2. 数据库快照/`pg_dump`；
  3. Blob 目录快照（rsync/snapshot，保留 mtime）；
  4. 恢复：先恢复 Blob，再恢复数据库；
  5. 校验：`admin gc -dry-run`（应无大量孤儿）、`admin verify -limit 1000` 抽样。
- 注意：删除是“先 DB 后文件”，因此“DB 有行、文件缺失”属于磁盘损坏；“文件有、DB 无行”是可安全回收的孤儿。
- 演练建议每季度一次，记录 RTO/RPO。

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
- `409`：`X-File-Id` 重试但内容不同（客户端 bug 或重放）。
- `500`：查看日志中的 `store blob`/`register file` 错误；检查磁盘空间与 inode。

### 下载 500 / 内容缺失

日志出现 `blob payload missing for file`：DB 行存在但物理文件丢失（磁盘损坏/误删/备份顺序错误）。

1. 从备份恢复对应 Blob（路径由哈希决定）；
2. 或让客户端重新上传相同内容（会自愈重写）；
3. 记录事件并运行 `admin verify` 评估影响范围。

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
