# Changelog

本项目遵循 [Semantic Versioning](https://semver.org/) 与 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

### Planned

见 [TODO.md](TODO.md)。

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
