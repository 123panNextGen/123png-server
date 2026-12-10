# TODO / Roadmap

按优先级分组，`P0` 为上线前应完成，`P1` 为近期增强，`P2` 为长期方向。
完成项请标注对应 PR/commit，并同步测试与文档。

## 已完成

### v0.1 基础框架

- [x] HTTP API：上传、下载、元数据、列表（keyset 分页）、删除、whoami
- [x] 内容寻址去重（SHA-256），文件与 Blob 引用计数分离
- [x] zstd 自适应压缩（无收益回退原文），自描述 Blob 头
- [x] 流式上传、`fsync` + 原子 rename、内容哈希校验
- [x] API Key 鉴权（仅存哈希）、作用域、TTL 缓存、按 Key 限流
- [x] 文件名/媒体类型/大小校验，路径穿越防护
- [x] 结构化日志、请求 ID、Panic 恢复、访问日志
- [x] Prometheus 指标、健康/就绪探针
- [x] 内嵌迁移、并发迁移锁、admin CLI（migrate/create-key/list-keys/revoke-key/gc/stats/verify/clean-tmp）
- [x] GC：无引用行、无元数据文件、保护窗口
- [x] 优雅停机、HTTP 超时与响应头限制
- [x] 单元测试（`-race`）、PostgreSQL 集成测试、端到端 smoke
- [x] CI（lint/test/集成/e2e/docker/govulncheck）、Release（多平台二进制 + GHCR）

### v0.2 能力增强

- [x] **Range 下载**：单段 `Range`（含后缀）、`If-Range`、`206/416`、`Accept-Ranges`；raw 直接 seek，zstd 流式跳过
- [x] **秒传**：`HEAD/GET /api/v1/blobs/{hash}` 所有者范围预检 + `POST /api/v1/files/instant` 免传输建文件记录
- [x] **回收站**：软删除、`state=active|deleted|all`、恢复、`purge` 立即清除、到期 GC
- [x] **批量删除**：`POST /api/v1/files/batch-delete`（≤1000，逐项结果，部分失败不中断）
- [x] **审计日志**：`audit_events` 表、请求元数据关联、`admin audit` 检索、`AUDIT_RETENTION` 裁剪
- [x] **配额**：按 Key 文件数/字节 + 全局存储上限，`507 quota_exceeded`
- [x] **直接 TLS**：`HTTP_TLS_CERT`/`HTTP_TLS_KEY`，最低 TLS 1.2
- [x] **MIME 白名单**：`UPLOAD_CONTENT_TYPE_ALLOWLIST`（精确类型 + `type/*`）
- [x] **后台完整性校验**：`STORAGE_VERIFY_INTERVAL`/`STORAGE_VERIFY_LIMIT`，游标续扫 + 指标
- [x] **备份/恢复工具**：`scripts/backup.sh`、`scripts/restore.sh`（校验和、manifest、显式 `--force`）
- [x] 配置启动即校验（格式错误不允许静默回退）
- [x] 文档与 smoke 覆盖新能力

### v0.4 多用户

- [x] **用户注册/登录**：用户名+邮箱+bcrypt 密码；`POST /auth/register`、`/auth/login`、`/auth/logout`
- [x] **登录会话**：`ses_` 令牌仅存 SHA-256，TTL 可配、可撤销、会话过期/用户禁用即时校验
- [x] **用户级资源隔离**：文件、回收站、分享、配额全部按 `users.id` 归属
- [x] **API Key 归属用户**：自助创建/列表/撤销，`admin` 作用域需管理员凭证；撤销立即失效
- [x] **管理员用户管理**：列出用户、禁用/启用、授予/撤销管理员；禁用撤销全部会话
- [x] **账户 CLI**：`create-user`、`list-users`、`reset-password`、`set-user-status`、`set-admin`
- [x] **迁移 0004**：历史 API Key 自动映射为同 id 的 legacy 用户，历史文件/分享保持可访问
- [x] **会话卫生**：登录时清理该用户过期/已撤销会话
- [x] **文档/OpenAPI/smoke** 覆盖注册、登录、自助 Key 与管理员接口

### v0.9 审计告警

- [x] **Webhook 投递**：异步、有界队列、3 次退避重试、请求超时
- [x] **签名**：`X-123png-Signature: sha256=HMAC(secret, "<timestamp>.<body>")`
- [x] **规则过滤**：精确动作与 `前缀.*`；默认 purge/审计失败
- [x] **审计失败告警**：数据库写入失败时额外投递 `audit.failure`（保留原动作）
- [x] **可观测**：`audit_alerts_total{result=sent|failed|dropped}`，关闭时排空队列
- [ ] **异常分享下载检测**：服务端阈值/基线（当前由告警接收端聚合）

### v0.8 一致性检查

- [x] **DB→磁盘校验**：`ListBlobsAfter` 游标分页遍历 Blob 行，检查物理文件存在/头部大小
- [x] **CLI**：`admin verify` 默认双向；`-db`/`-disk` 可单独运行，输出 `db_checked`/`missing`
- [x] **测试/文档**：分页单测与运维流程更新
- [ ] **自动修复/告警**：缺失 Blob 的自动重建（从备份/副本）与 Prometheus 告警

### v0.7 性能与压缩

- [x] **避免重复哈希**：spool 阶段已计算 SHA-256，Blob 写入走 `PutTrusted`，不再二次全量哈希
- [x] **压缩预判**：≥256KiB 采样 3 段，压缩率 ≥0.95 直接 raw，避免完整压缩 + 回退重写
- [x] **低内存编码器**：zstd `WithLowerEncoderMem`，编码/解码池化
- [x] **缓冲复用**：上传 64KiB、Blob 复制 256KiB、下载 32KiB，减少每请求分配
- [x] **基准**：4MiB 上传/压缩/读取基准 + 改动前后对比文档
- [ ] **流式直写**：消除 spool 临时文件（PutStream/边读边写）、并行压缩、零拷贝下载
- [ ] **CI 性能回归门槛**：benchmark 结果入库并设置阈值

### v0.6 API Key 生命周期

- [x] **过期时间**：`api_keys.expires_at`（迁移 0006），鉴权逐次校验，缓存不延长有效期
- [x] **原子轮换**：单事务创建同权限新 Key + 撤销旧 Key，立即失效旧缓存
- [x] **自助/CLI**：`POST /me/api-keys/{id}/rotate`、`admin rotate-key`、`create-key -expires-in`
- [x] **可观测**：`admin list-keys` 显示到期/过期状态；审计 `key.rotate`
- [ ] **IP/UA 限制与自动定时轮换**：按来源限制 Key、到期前自动生成新 Key

### v0.5 分片上传

- [x] **分片会话**：`upload_sessions`/`upload_parts`（迁移 0005），所有者隔离、状态机、过期时间
- [x] **分片 API**：创建、上传/替换分片、查询已收分片、列表、完成、中止
- [x] **断点续传**：乱序上传、幂等重传、`uploaded_bytes` 与已收分片列表
- [x] **原子分片存储**：`STORAGE_DIR/tmp/uploads/<id>/part-N`，临时文件 + fsync + rename
- [x] **完成校验**：分片数量/顺序/大小/哈希、整体 SHA-256、声明哈希、配额，流式组装
- [x] **并发安全**：`active → completing → completed` 状态机防止重复组装；完成幂等
- [x] **GC**：清理过期会话与分片，`admin gc` 输出 `uploads_deleted`
- [x] **文档/OpenAPI/smoke/集成测试** 覆盖完整流程

### v0.10 P2P 下载

- [x] **服务器辅助直连**：peer 注册/心跳、同用户缓存发现、按内容哈希路由
- [x] **完整性**：分片 SHA-256 manifest、整文件 SHA-256、最终原子替换
- [x] **安全票据**：Ed25519 签名、peer/文件/过期绑定、X25519+HKDF 包装内容密钥
- [x] **传输加密**：AES-256-GCM 分片响应；peer 不持有服务器私钥
- [x] **客户端**：`PeerNode` 缓存节点、同步/异步 P2P 下载、断点续传、服务器 Range 回退
- [x] **默认拒绝**：P2P 默认关闭、公共分享 P2P 默认关闭、只路由同用户 peer、SSRF 默认拒绝私网
- [x] **可观测/审计**：`p2p_*` 指标、peer/manifest 审计、OpenAPI/契约测试
- [x] **UPnP / NAT-PMP**：客户端显式开启后自动映射一个 TCP 端口、续租与删除
- [ ] **STUN/TURN/WebRTC**：打洞/中继；当前仍需手动端口映射或同局域网
- [ ] **跨用户 swarm**：租户内/公开分享的隐私与配额策略
- [x] **服务端过期 peer 清理**：启动/GC 清理超过 24h 宽限期的广告
- [x] **客户端缓存上限**：`PeerNode(max_cache_bytes=...)` 按 mtime LRU 淘汰
- [ ] **带宽限制/健康评分**：peer 上传限速、失败退避与信誉
- [x] **票据续期**：文件下载临近过期/401 时刷新 manifest 与票据；分享保持整包回退

### P0：上线前

- [ ] **静态数据加密**：服务端信封加密（每对象 DEK + KMS/主密钥），密文哈希与去重策略需重新设计；需兼容现有明文 Blob（迁移方案）。
- [ ] **备份/恢复演练**：脚本已提供，但尚未在真实环境执行恢复演练并记录 RTO/RPO；建议每季度一次。
- [ ] **多实例部署验证**：当前设计假定单实例独享本地存储目录；如使用共享存储需验证 `fsync/rename` 语义与 GC 互斥（分布式锁或按节点分片）。
- [x] **审计导出**：`admin audit` 支持时间范围/actor/file/hash 过滤与 CSV 输出，可用于定期导出到 SIEM。
- [x] **审计告警投递**：Webhook（HMAC 签名、超时、3 次重试、有界队列、指标）；默认 `file.purge`/`audit.failure`，可配置 `share.download` 等动作。
- [ ] **异常检测规则**：分享下载速率/基线阈值在接收端聚合；服务端暂未内置异常检测。
- [ ] **对象存储后端**：把 `blob.Store` 抽象扩展到 S3/MinIO，满足多实例/容量扩展（接口已就绪，需实现与一致性测试）。

## P1：能力增强

- [x] **分片/断点续传上传**：multipart 会话、分片校验、会话恢复；配合秒传减少重复传输。
- [x] **分享与签名 URL**：`shr_` 令牌、过期时间、下载次数限制、撤销、公开 Range 下载、审计（仅存令牌哈希）。
- [x] **分享密码保护**：bcrypt 哈希、`X-Share-Password`、P2P manifest 校验
- [ ] **分享增强**：批量创建、访问统计报表、IP/UA 白名单。
- [ ] **OIDC/OAuth2 / SSO**：第三方登录与企业目录对接。
- [x] **会话列表与按设备撤销**：列出登录设备、撤销单个会话、保留当前会话撤销其他
- [ ] **账户安全增强**：邮箱验证、找回密码邮件、2FA/TOTP、登录失败锁定与告警。
- [x] **API Key 生命周期**：过期时间、原子轮换。
- [ ] **API Key 限制**：按 IP/UA 白名单、到期前自动轮换。
- [ ] **多租户隔离**：租户内去重（哈希加盐/命名空间）、跨租户访问审计与配额隔离。
- [ ] **Webhook/事件**：文件创建/删除/恢复事件（至少一次、签名、重试）。
- [x] **OpenAPI 3 规范**：`docs/openapi.yaml`，Go 契约测试校验路由、$ref 与公开接口安全声明。
- [ ] **OpenAPI 客户端生成**：基于规范生成 Go/TypeScript 客户端并纳入 CI。
- [ ] **病毒扫描/MIME 内容检测**：ClamAV 钩子、文件头与声明类型一致性校验。
- [ ] **客户端加密**：明确零知识模式下的去重边界与密钥管理。
- [x] **批量恢复接口**：`POST /api/v1/files/batch-restore`（≤1000，逐项结果）。
- [ ] **回收站管理增强**：按时间/前缀筛选、批量清除定时任务、管理 UI。
- [x] **审计查询增强**：时间范围（`-since`/`-until`）、`-key`/`-file`/`-hash` 过滤、`-format csv`。
- [ ] **审计分页**：基于 `(created_at,id)` 的游标分页，支持超大结果集导出。

## P1：可靠性与性能

- [ ] **多副本/纠删码**：单盘故障容忍；至少镜像副本。
- [x] **GC 互斥**：PostgreSQL advisory lock（`pg_try_advisory_lock`）租约，第二个并发 GC 会跳过并报告 `skipped=true`。
- [ ] **共享存储**：GC 互斥不等于多写者安全；同目录多实例仍需分布式存储/分片方案。
- [ ] **数据库降级**：读路径元数据缓存、连接池饱和快速失败、重试退避/熔断。
- [ ] **限流细化**：匿名按 IP、上传带宽限制、全局并发信号量、配额预留（避免并发上传绕过配额）。
- [ ] **大文件优化**：`io.Copy` 缓冲池、`sendfile`/splice 评估、zstd 多线程阈值实验。
- [ ] **基准与 pprof**：上传/下载吞吐、压缩率、Range 命中、P99 延迟基线；CI 性能回归门槛。
- [ ] **迁移策略**：破坏性 DDL 的 expand/contract 规范、回滚脚本与演练。
- [x] **双向一致性检查**：`admin verify` 默认同时扫描磁盘与数据库；`-db` 检测 DB 有行但物理文件缺失/大小不符，输出 `MISSING` 与退出码。
- [ ] **审计失败重试**：本地 WAL/队列，确保审计不丢（当前失败仅告警）。

## P2：产品化

- [ ] 图片/缩略图处理（标题 `123png` 暗示图片场景）：缩放、EXIF 清洗、格式转换。
- [ ] 配额计费与用量报表。
- [ ] 多区域复制与读缓存。
- [ ] 管理 Web UI 与租户自助 Key 管理。
- [ ] Kubernetes Helm Chart / Operator。
- [ ] 可观测性增强：OpenTelemetry Trace、Grafana 面板与告警规则模板。

## 已知限制（当前明确不支持）

- 下载仅支持单段 `Range`；多段范围返回完整内容。
- 秒传仅对“已拥有该内容”的 Key 开放；`admin` 可全局探测。正常上传仍会通过 `deduplicated` 暴露全局内容存在性。
- 无服务端静态加密；备份脚本不包含加密，需放到加密卷或自行加密。
- P2P 无 NAT 穿透，peer 需公网可达/端口映射/同局域网；只路由同用户 peer；公共分享 P2P 默认关闭；peer 缓存为明文。
- 注册不验证邮箱；无自助找回密码/2FA；遗忘密码需管理员 `reset-password`。
- 去重仍为全局（内容哈希跨用户共享）；秒传/预检已按用户过滤，但正常上传的 `deduplicated` 仍可能暴露全局内容存在性。
- 通过 CLI 禁用用户/撤销 Key 时无法通知其他进程的鉴权缓存，最长 `AUTH_CACHE_TTL` 后生效；通过 HTTP 管理接口操作会立即清空缓存。
- 单租户去重；多租户需租户内去重或客户端加密。
- 审计告警为尽力而为的旁路：队列满会丢事件，失败仅指标/日志；服务端不做异常分享下载阈值检测。
- 分片上传的总大小仍受 `MAX_UPLOAD_BYTES` 约束；分片暂存于本地 `STORAGE_DIR/tmp/uploads`，依赖单实例本地存储。
- 分片一旦开始 `complete` 即不可再追加；若进程在组装中途崩溃，会话保持 `completing`，过期后由 GC 清理，客户端需重新上传。
- 分片最小 1MiB、最多 10000 片；单文件超过 `part_size × 10000` 需调大 `UPLOAD_PART_SIZE`。
- 审计写入失败只告警，可能丢失个别事件；审计表不参与引用计数/GC 之外的业务逻辑。
- `admin verify` 默认执行磁盘哈希校验 + 数据库→磁盘存在性检查；也可用 `-disk=false`/`-db=false` 只跑一侧。
- 无多实例共享存储的协调机制；请勿让多个实例写入同一 `STORAGE_DIR`。
- `/metrics` 无鉴权，默认仅应在内网或经代理保护。
- 配额检查与创建文件不是原子预留，极端并发下可能短暂超出上限。
