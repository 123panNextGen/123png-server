# P2P 下载

P2P 下载让已缓存文件的客户端直接向其他可信客户端提供内容，服务器只负责**发现、鉴权和签名票据**，不再传输文件字节。它适合同一用户的多台设备、局域网，以及具有公网可达地址/端口映射的设备。

> 当前实现是**服务器辅助的直连 P2P**，不是完整 BitTorrent：没有 DHT、没有跨用户 swarm。SDK 可选 UPnP IGD / NAT-PMP 自动映射单个 TCP 端口；没有 STUN/TURN/WebRTC 打洞，路由器不支持时仍需手动端口映射。无法直连时客户端自动回退服务器下载，可靠性不受影响。

## 目标与非目标

目标：

- 降低服务器带宽：同一内容被多个客户端下载时，优先从附近缓存节点取分片。
- 内容完整性：每个分片都必须匹配服务器签发的 SHA-256 manifest，最终再校验整文件哈希。
- 传输机密性：P2P 数据使用 AES-256-GCM 加密，票据中的内容密钥只对目标 peer 和下载者可用。
- 默认拒绝：P2P 默认关闭；公共分享 P2P 默认关闭；只向同一所有者（同一用户）的 peer 路由。
- 可回退：peer 不可达、超时、票据失败或数据损坏时，按分片回退到服务器 `Range` 下载。

非目标（当前版本）：

- 跨租户/陌生用户 swarm。
- STUN/TURN/WebRTC 打洞；UPnP/NAT-PMP 由客户端 SDK 可选提供，服务端不参与。
- 客户端静态加密（peer 缓存是明文，依赖磁盘权限/全盘加密）。
- 服务器端 P2P 数据中继（那不会降低服务器带宽）。

## 架构

```
                 ┌──────────── 123png-server（控制面） ────────────┐
                 │ 用户鉴权 / 文件访问检查                         │
                 │ manifest（每片 SHA-256） + peer 列表            │
                 │ Ed25519 签名票据（绑定 peer、文件、过期时间）   │
                 └───────────────┬─────────────────────────────────┘
                                 │ HTTPS（认证）
                 ┌───────────────▼────────────────┐
                 │ Client A（下载者）              │
                 │ 1. GET /files/{id}/p2p         │
                 │ 2. 校验 manifest + 票据        │
                 │ 3. 直连 peer 取分片            │
                 │ 4. 解密 + SHA-256 校验 + 写盘  │
                 └───────────────┬────────────────┘
                                 │ HTTP(S) + AES-GCM
                 ┌───────────────▼────────────────┐
                 │ Client B（PeerNode 缓存节点）   │
                 │ 本地缓存 blob，按票据提供分片   │
                 │ 不持有服务器私钥               │
                 └────────────────────────────────┘
```

服务器不保存 P2P 数据流；manifest 只计算一次并缓存到 `p2p_manifests`，后续请求只做 DB 查询和票据签名。

## 协议

### 1. Peer 注册 / 心跳

客户端启动 `PeerNode` 时生成持久化的 X25519 密钥对，并向服务器注册：

```http
POST /api/v1/p2p/peers
Authorization: Bearer <API Key 或会话>

{
  "name": "laptop",
  "endpoint": "https://peer.example:9443",
  "public_key": "<base64url X25519 公钥>",
  "cached_hashes": ["<64 位 SHA-256>", "..."]
}
```

- 仅接受当前用户拥有且活跃的文件哈希；其他哈希会被忽略。
- `endpoint` 必须是绝对 `http(s)` URL，拒绝凭证、query、fragment 与 `..`。
- 返回 `peer`、`server_public_key`（Ed25519）与 `server_key_id`。
- 心跳使用 `PUT /api/v1/p2p/peers/{id}`，默认每 60 秒；peer TTL 默认 5 分钟。
- 删除使用 `DELETE /api/v1/p2p/peers/{id}`。

### 2. Manifest

```http
GET /api/v1/files/{id}/p2p
Authorization: Bearer <token>
```

返回：

```json
{
  "file_id": "…",
  "hash": "整文件 SHA-256",
  "size": 10485760,
  "chunk_size": 4194304,
  "chunk_count": 3,
  "chunk_hashes": ["…", "…", "…"],
  "manifest_etag": "…",
  "peers": [
    {
      "peer_id": "…",
      "name": "laptop",
      "endpoint": "https://peer.example:9443",
      "ticket": "base64url 票据",
      "key": "base64url 32 字节内容密钥",
      "expires_at": "…"
    }
  ],
  "expires_at": "…"
}
```

- Manifest 首次请求时由服务器流式读取明文 Blob 计算，随后写入 `p2p_manifests` 缓存；并发请求可能重复计算一次，但不会产生不一致。
- `chunk_size` 由 `P2P_CHUNK_SIZE` 决定；已有 manifest 固定当时的 chunk size。
- 只返回**同一所有者**且未过期的 peer；当前不跨用户路由。
- 公共分享的 manifest 默认关闭；启用 `P2P_SHARE_ENABLED=true` 后使用 `GET /api/v1/shares/{token}/p2p`。受密码保护的分享还需 `X-Share-Password`。存在 peer 时该请求会消耗一次分享下载额度；P2P 失败后回退普通分享下载可能再消耗一次（见“已知限制”）。

### 3. 票据与密钥包装

票据为固定 221 字节二进制，base64url 无填充：

| 偏移 | 长度 | 字段 |
| --- | --- | --- |
| 0 | 1 | 版本（1） |
| 1 | 16 | peer UUID |
| 17 | 32 | 文件 SHA-256 |
| 49 | 4 | chunk size（uint32 BE） |
| 53 | 4 | chunk count（uint32 BE） |
| 57 | 8 | 过期时间（Unix 秒，int64 BE） |
| 65 | 32 | 临时 X25519 公钥 |
| 97 | 12 | AES-GCM nonce |
| 109 | 48 | 被 peer 公钥包装的 32 字节内容密钥（32+16 tag） |
| 157 | 64 | Ed25519 签名（覆盖前 157 字节） |

生成过程：

1. 服务器为每个 peer 生成随机 32 字节内容密钥。
2. 生成临时 X25519 密钥，与 peer 的 X25519 公钥做 ECDH。
3. 使用 HKDF-SHA256（info=`123png-p2p-ticket-v1`）派生包装密钥。
4. AES-256-GCM 包装内容密钥；票据用 Ed25519 私钥签名。
5. 下载者从认证的 manifest 响应中得到内容密钥，peer 从票据中解包同一密钥。
6. 票据 TTL 默认 10 分钟；peer 验证签名、peer ID、文件哈希、分片边界与过期时间。

### 4. 数据面

```http
GET <peer.endpoint>/p2p/v1/chunks/<file-hash>/<index>
Authorization: Bearer <ticket>
X-123png-Chunk-SHA256: <该分片 SHA-256>
```

- peer 读取本地缓存，计算分片 SHA-256；若请求头给出预期值则必须一致，否则拒绝。
- 响应体：`nonce(12) || AES-256-GCM(content_key, 分片明文)`。
- 下载者解密后再次校验 SHA-256、长度与 manifest，写入选定偏移；不会把未校验数据写入最终文件。
- peer 仅提供 `GET`；健康检查 `GET /p2p/v1/health` 不敏感。

### 5. 断点续传与回退

- 下载先写 `<destination>.p2p-part`，状态写入 `<destination>.p2p.json`（bitfield + manifest ETag）。
- 已完成分片重启后跳过；最终整文件 SHA-256 校验通过后原子 `rename` 到目标。
- 无 peer、peer 超时、票据过期且无法刷新、响应损坏、AES-GCM 认证失败时，按分片回退服务器 `Range` 下载。文件下载会在票据临近过期/401 时先刷新 manifest 与票据。
- 失败不会产生可见的半文件；损坏的临时文件会保留供重试，最终校验失败则删除。

## 安全设计

- **控制面鉴权**：peer 注册/心跳/列表/删除都需要认证；文件 manifest 检查所有者或管理员；公共分享 manifest 使用分享令牌。
- **最小权限**：peer 只能被同一所有者的文件路由；不跨用户返回 endpoint，避免把其他用户的网络地址暴露给下载者。
- **票据短时有效**：Ed25519 签名 + 过期时间 + peer ID/文件哈希绑定；peer 不需要服务器私钥。
- **传输加密**：AES-256-GCM；内容密钥对目标 peer 用 X25519+HKDF 包装，下载者从认证响应取得。票据本身不包含明文内容密钥。
- **端到端完整性**：每片 SHA-256 + 整文件 SHA-256；服务器 manifest 是唯一信任源；peer 无法伪造内容。
- **SSRF 防护**：SDK 默认拒绝回环/私网/链路本地/保留地址；`allow_private_peers=True` 仅用于显式信任的局域网。服务器只做 URL 语法校验，不主动访问 peer。
- **资源限制**：分片大小和数量上限、peer 数量上限、缓存哈希数上限、票据 TTL、peer TTL、HTTP 请求超时/并发信号量、响应大小上限。
- **缓存权限**：`PeerNode` 缓存目录 0700、文件 0600；服务端不保存 peer 私钥。
- **审计**：`p2p.peer.create/update/delete` 与 `p2p.manifest` 写入审计；指标 `p2p_peer_operations_total`、`p2p_manifests_total`、`p2p_tickets_total`。

### 残余风险

- peer endpoint 会暴露给分享令牌持有者（公共分享 P2P 默认关闭以降低该风险）。
- 下载者默认的 SSRF 检查在 DNS 解析与 httpx 实际连接之间存在 TOCTOU；高安全环境应只允许固定公网 IP/HTTPS 并配合出口策略。
- 票据在 TTL 内可被重放；它只授权目标 peer 的特定内容，且不包含明文密钥。
- peer 缓存为明文；需要本地静态加密时请使用全盘加密或后续客户端加密方案。
- 分享下载计数在 P2P manifest 发放时消耗；失败回退普通下载可能重复计数。

## 配置

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `P2P_ENABLED` | `false` | 总开关 |
| `P2P_SHARE_ENABLED` | `false` | 是否允许公共分享使用 P2P；开启会把 owner peer 地址暴露给令牌持有者 |
| `P2P_CHUNK_SIZE` | `4194304` | 分片大小（1–64 MiB）；已有 manifest 不随配置改变 |
| `P2P_TICKET_TTL` | `10m` | 票据有效期（≤1h） |
| `P2P_PEER_TTL` | `5m` | peer 广告有效期（≤1h）；心跳间隔应小于该值 |
| `P2P_MAX_PEERS` | `8` | 单次 manifest 返回的 peer 上限（1–64） |
| `P2P_MAX_CHUNKS` | `100000` | 单文件最大分片数；限制 manifest 大小与内存 |
| `P2P_MAX_CACHED_HASHES` | `256` | 每个 peer 最多声明的缓存哈希数（1–4096） |
| `P2P_SIGNING_KEY` | 空 | base64url 编码的 32 字节 Ed25519 seed；`P2P_ENABLED=true` 时必填 |

生成密钥：

```bash
python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())'
```

密钥轮换后，旧 peer 需要重新注册/心跳获取新的 `server_public_key`；旧票据在 TTL 内仍有效但 peer 应使用新公钥验证。

## 运维

- 多实例部署必须使用相同 `P2P_SIGNING_KEY`，否则不同实例签发的票据互不兼容。
- `p2p_manifests` 可按普通表备份；丢失后会按需重新计算。
- 进程启动与 GC 每轮会清理过期超过 24 小时（`PeerCleanupGrace`）的 peer 行，避免离线设备广告无限增长；活跃 peer 不受影响。
- 监控 `p2p_manifests_total` 的突增（可能有人反复请求大文件 manifest）、`p2p_tickets_total` 与审计。
- 服务器只承担 manifest 计算与签名；大文件首次 manifest 计算仍有磁盘读/解压成本，建议设置 `P2P_CHUNK_SIZE` 与限流。

## 已知限制

- 无 STUN/TURN/WebRTC 打洞；SDK 可选 UPnP/NAT-PMP 映射端口，路由器不支持时需手动端口映射/公网地址，或与下载者同局域网。无法直连时回退服务器。
- 仅同一用户的 peer 参与；跨用户 swarm 需单独的隐私/租户策略。
- 公共分享 P2P 默认关闭；启用后下载计数语义为“manifest 发放时计数”。
- peer 广告/票据不持久化；peer 重启后重新注册缓存哈希。
- 过期 peer 行在 24 小时宽限期后由启动清理/GC 删除；`admin gc` 输出 `p2p_peers_deleted`。
- 文件下载过程中票据临近过期或 peer 返回 401 时，SDK 会重新获取 manifest 与票据（不重新计算分片）；公共分享不做票据刷新，失败时整包回退，避免按分片重复计数。
- SDK 已提供 `PeerNode(max_cache_bytes=...)` LRU 缓存上限与可选 UPnP/NAT-PMP；带宽限制、STUN/TURN/WebRTC、跨实例 peer 健康评分尚未实现。
