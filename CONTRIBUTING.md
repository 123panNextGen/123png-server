# 贡献指南

## 开始之前

1. 阅读 [AGENTS.md](AGENTS.md)、[README.md](README.md) 与相关设计文档。
2. 大改动请先开 issue 说明动机、方案与影响范围。
3. 遵循 [Effective Go](https://go.dev/doc/effective_go) 与 Go Code Review Comments。

## 开发流程

```bash
make tools          # 安装 golangci-lint / govulncheck
make fmt
make test-race
make lint
make build
```

- 提交前必须通过：`build`、`lint`、`test -race`。
- 涉及并发、存储格式、数据一致性的改动需说明风险与兼容/迁移方案。
- 新增功能与 Bug 修复必须附带测试；性能敏感改动附 benchmark 对比。
- 不要为通过测试而修改或删除既有测试（除非测试本身有误并说明原因）。

## 提交信息

使用 Conventional Commits：

```
feat(api): add HEAD support for file content
fix(storage): fsync parent directory on blob commit
docs(readme): document X-File-Id idempotency
test(service): cover dedup reference counting
chore(deps): bump pgx to v5.13.0
```

- `type(scope): subject`，subject 使用祈使句、≤72 字符。
- 正文说明“为什么”，必要时附“影响范围/风险/迁移”。

## 分支与 PR

- 分支：`feat/...`、`fix/...`、`docs/...`、`chore/...`。
- PR 描述包含：变更原因、方案、影响范围、测试方式、风险点、回滚方式。
- 关联 issue（`Closes #123`）。
- CI 全绿后合并；破坏性变更需标注 `BREAKING CHANGE`。

## 安全

- 不要提交密钥、证书、真实用户数据或 `.env`。
- 发现安全问题请私下联系维护者，不要公开 issue 披露细节。
- 新增依赖前评估维护状况与安全记录，并运行 `govulncheck`。

## 文档

- 行为、配置、API 变更必须同步更新 `README.md`、`docs/`、`.env.example`。
- 未完成事项记入 [TODO.md](TODO.md)，不要用注释掩盖已知缺陷。
