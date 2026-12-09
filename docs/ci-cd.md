# CI/CD

## 持续集成（`.github/workflows/ci.yml`）

触发：`push` 到 `main`、所有 `pull_request`。并发组按 ref 取消旧任务。

| Job | 内容 |
| --- | --- |
| `lint` | `golangci-lint`（配置见 `.golangci.yml`，含 `gosec`、`errorlint`、`revive` 等） |
| `test` | `go mod verify`、构建、`go vet`、`go test -race -cover`；使用 PostgreSQL 17 service 运行集成测试。API 包内的契约测试会校验 OpenAPI 与路由是否一致 |
| `e2e` | 构建二进制 → `admin migrate` → 创建 Key → 启动服务 → `scripts/smoke.sh`（注册/登录/自助 Key/上传/去重/Range/秒传/分享/回收站/恢复/purge） |
| `vuln` | `govulncheck ./...` 扫描已知漏洞 |
| `docker` | 构建镜像（不推送），使用 BuildKit 缓存 |

### CodeQL

仓库使用 GitHub **CodeQL 默认配置（default setup）** 进行代码扫描，由 GitHub 自动调度，无需工作流。

- 不要同时启用 advanced configuration（自定义 `codeql.yml`）：GitHub 会拒绝上传并报
  `CodeQL analyses from advanced configurations cannot be processed when the default setup is enabled`。
- 如确需自定义查询/构建（advanced configuration），请先在
  **Settings → Code security → Code scanning → CodeQL analysis** 中关闭 default setup，
  再重新加入自定义工作流。两者只能二选一。

集成测试通过 `TEST_DATABASE_URL` 启用；未设置时自动 `t.Skip`，本地无数据库也能跑单元测试：

```bash
export TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/testdb?sslmode=disable'
go test -race ./...
```

## 发布（`.github/workflows/release.yml`）

触发：推送 `v*` tag。

1. **binaries**：矩阵构建 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`（`CGO_ENABLED=0`，注入版本/commit/构建时间），打包 `tar.gz` 并附 README/LICENSE。
2. **release**：创建 GitHub Release，自动生成 release notes，上传全部归档。
3. **image**：多架构构建并推送 `ghcr.io/<owner>/<repo>`，标签来自 `docker/metadata-action`（语义化版本、`major.minor`、`sha`）。

权限：`contents: write`（Release）、`packages: write`（GHCR），使用内置 `GITHUB_TOKEN`，无需额外 secret。

### 发布流程

```bash
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

预发布：

```bash
git tag -a v0.2.0-rc.1 -m "v0.2.0-rc.1"
```

## 本地复现 CI

```bash
make tools            # 安装 golangci-lint 与 govulncheck
make fmt              # gofmt + go mod tidy
make lint
make test-race
make build
make docker
```

### 端到端 smoke

```bash
# 终端 1：启动依赖（示例）
docker compose up -d postgres
export DATABASE_URL='postgres://123png:...@127.0.0.1:5432/123png?sslmode=disable'
export STORAGE_DIR="$(mktemp -d)"

make build
./bin/admin migrate
TOKEN=$(./bin/admin create-key -name smoke -scopes read,write | awk '/^token:/ {print $2}')
./bin/123png-server &

# 终端 2
BASE_URL=http://127.0.0.1:8080 TOKEN="$TOKEN" make smoke
```

## 缓存与产物

- Go 模块/构建缓存由 `actions/setup-go` 的 `cache: true` 管理。
- 镜像构建使用 `cache-from/to: type=gha`，减少重复构建时间。
- 覆盖率报告作为 artifact 上传（`coverage.out`），可接入 Codecov 等平台（按需添加步骤）。
- 可在 Branch protection 中将 `lint`、`test`、`e2e`、`docker`、`vuln` 设为必需检查。

## 供应链安全建议

- 固定 Actions 版本（当前使用主版本标签，建议按需升级并审阅 CHANGELOG）。
- 启用 Dependabot（示例配置见 `.github/dependabot.yml`）。
- 定期运行 `govulncheck` 与镜像扫描（Trivy/Grype）。
- 发布镜像推荐开启 GitHub Artifact Attestations / cosign 签名（TODO）。
