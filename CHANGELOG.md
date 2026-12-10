# Changelog

本项目遵循 [Semantic Versioning](https://semver.org/) 与 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

### Added

- P2P 直连下载：peer 注册/心跳、按内容哈希发现缓存节点、每片 SHA-256 manifest、Ed25519 票据、X25519+HKDF 包装的 AES-256-GCM 内容密钥、断点续传与服务器 Range 回退。
- 迁移 `0007_p2p.sql`：`p2p_peers`、`p2p_peer_blobs`、`p2p_manifests`；同用户 peer 路由，公共分享 P2P 默认关闭。
- P2P API：`/api/v1/p2p/peers`、`/api/v1/files/{id}/p2p`、`/api/v1/shares/{token}/p2p`；OpenAPI/契约测试与审计/指标。
- 配置：`P2P_*`（默认关闭；启用需 `P2P_SIGNING_KEY`）。
- 登录会话管理：`GET/DELETE /api/v1/me/sessions[/{id}]`，记录登录 User-Agent/来源地址，支持按设备撤销和保留当前会话撤销其他；审计 `session.revoke*`。
- 分享密码保护：bcrypt 哈希、`X-Share-Password`、P2P manifest 同样校验；响应/列表只暴露 `password_protected`。
- 运维：启动/GC 清理过期超过 24h 的 peer 广告；`admin gc` 输出 `p2p_peers_deleted`。

- 审计告警 Webhook：按动作/前缀过滤、异步有界队列、HMAC-SHA256 签名、超时与 3 次重试；默认投递 `file.purge`/`audit.failure`，可配置 `share.*`。
- 新增 `audit_alerts_total{result=sent|failed|dropped}` 指标；关闭时排空队列。
- `admin verify` 默认双向一致性检查：新增 `ListBlobsAfter` 游标遍历，检测 DB 有行但物理 Blob 缺失/大小不符；支持 `-disk`/`-db` 单独运行。
- 性能：上传路径复用 spool 阶段计算的 SHA-256（`PutTrusted`），避免第二次全量哈希；Service 上传基准约 6.7ms → 3.2ms（4MiB）。
- 性能：zstd 编码器启用低内存模式，上传/Blob 缓冲改为 64KiB/256KiB 并复用；不可压缩内容采样预判后跳过压缩，4MiB 不可压缩写入约 6.1ms → 4.4ms。
- 新增 `internal/storage/blob/benchmark_test.go`、`internal/service/benchmark_test.go` 与性能基线文档。
- API Key 生命周期：可选 `expires_at`（迁移 0006）、逐次鉴权过期检查、单事务原子轮换（`POST /me/api-keys/{id}/rotate`、`admin rotate-key`）、`admin create-key -expires-in`。
- `admin list-keys` 显示到期时间与 `expired` 状态；审计新增 `key.rotate`。
- OpenAPI/smoke/测试覆盖 Key 过期与轮换。
- 分片/断点续传上传：`POST /api/v1/uploads`、分片 PUT、查询/列表、完成、中止；`upload_sessions`/`upload_parts`（迁移 0005）。
- 分片原子落盘与完成时全量校验（数量/大小/每片 SHA-256/整体 SHA-256/配额），`active → completing → completed` 防并发重复组装。
- GC 清理过期分片会话与暂存目录；`admin gc` 增加 `uploads_deleted`。
- 多用户账户体系：注册、用户名/邮箱登录、`ses_` 会话（仅存哈希、TTL/撤销）、bcrypt 密码。
- 用户级文件/分享/配额隔离；API Key 归属用户，支持自助创建/撤销。
- 管理员用户管理 API 与 CLI（列出、禁用/启用、授予/撤销管理员、重置密码）。
- 迁移 `0004_users_sessions.sql`：历史 API Key 自动映射为 legacy 用户，历史数据保持可访问。
- 鉴权缓存主动失效：撤销 Key、禁用用户、重置密码后立即生效。
- 签名分享链接（`shr_` 令牌）：过期时间、最大下载次数、撤销、公开 Range 下载、审计；令牌仅存 SHA-256。
- 迁移 `0003_shares.sql`；分享管理 API 与 smoke 覆盖。
- 批量恢复接口 `POST /api/v1/files/batch-restore`。
- `admin audit` 支持时间范围、actor/file/hash 过滤与 CSV 导出。
- OpenAPI 3 规范 `docs/openapi.yaml`，附带路由/$ref/安全声明契约测试。
- GC 跨实例 advisory lock 租约；并发 GC 返回 `skipped=true`。
- OpenAPI/smoke/文档覆盖账户与分片上传流程。

### Changed

- `files.owner_id` / `shares.owner_id` 语义由 API Key 变为用户；同一用户的多个 Key/会话共享资源。
- `whoami` 返回 `user_id`/`username`/`is_admin`/`auth_method`；权限与配额按用户计算。
- `admin gc` 输出新增 `uploads_deleted`；上传临时目录新增 `tmp/uploads/`。

### Planned

见 [TODO.md](TODO.md)。

## [0.2.0] - 2026-12-06

### Added

- Range 下载（单段/后缀/If-Range/206/416），raw Blob 直接 seek。
- 秒传：所有者范围 hash 预检（`/api/v1/blobs/{hash}`）与免传输建文件（`/api/v1/files/instant`）。
- 回收站：软删除、`state` 过滤、恢复、`purge`、到期 GC；批量删除接口。
- 审计日志：`audit_events`、请求元数据关联、`admin audit`、保留期裁剪。
- 配额：按 Key 文件数/字节、全局存储上限，`507` 错误码。
- 直接 TLS（`HTTP_TLS_CERT`/`HTTP_TLS_KEY`，最低 TLS 1.2）。
- MIME 白名单（`UPLOAD_CONTENT_TYPE_ALLOWLIST`）。
- 后台 Blob 完整性校验（间隔、批量、游标续扫、指标）。
- `scripts/backup.sh` / `scripts/restore.sh` 备份恢复工具。
- 新迁移 `0002_soft_delete_audit.sql`；配置启动即校验非法值。
- 文档、smoke、集成测试覆盖上述能力。

### Changed

- 删除语义由立即删除改为软删除（回收站）；物理删除需 `purge=true` 或 GC 到期。
- 列表接口新增 `state` 参数，默认仅返回活跃文件。
- 指标 `storage_files_deleted_total` 增加 `result` 标签；新增恢复/校验指标。
- 去重/秒传探测按所有者隔离，避免跨租户内容探测。

## [0.1.0] - 2026-01-01

首个基础框架版本。

### Added

- HTTP API（`/api/v1`）：上传、元数据、列表（keyset 分页）、内容下载（`ETag`/`If-None-Match`/`HEAD`）、删除、`whoami`。
- 内容寻址 Blob 存储：SHA-256 去重、zstd 自适应压缩、自描述文件头、分片目录。
- 可靠写入：流式上传、临时文件、`fsync` + 原子 rename、写入/读取完整性校验。
- 引用计数与级联清理：文件与 Blob 分离，最后一个引用删除时回收物理数据。
- API Key 认证：256-bit 随机 token、仅存 SHA-256、恒定时间比较、`read`/`write`/`admin` 作用域、TTL 缓存、按 Key 令牌桶限流。
- 安全校验：文件名/媒体类型/UUID/分页参数、上传体积上限、请求头上限、路径不可注入。
- 可观测性：JSON 结构化日志、请求 ID、panic 恢复、访问日志、Prometheus 指标、`/healthz`、`/readyz`。
- 运维能力：内嵌版本化迁移（advisory lock）、优雅停机、临时文件清理、后台/CLI GC、完整性校验、`admin` CLI。
- 工程化：Makefile、Dockerfile（多阶段、非 root）、docker-compose、smoke 脚本、golangci-lint 配置。
- CI/CD：lint、vet、`-race` 单元测试、PostgreSQL 集成测试、端到端 smoke、`govulncheck`、镜像构建；tag 发布多平台二进制与 GHCR 多架构镜像。
- 文档：README、架构、存储设计、API、配置、运维、CI/CD、贡献指南、TODO/路线图。
