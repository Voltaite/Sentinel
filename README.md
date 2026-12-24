# Sentinel

Sentinel 是旁挂式网络 IDS，采用 SPAN 采集、Suricata 检测、Rust 控制面、ClickHouse 存储与 WebUI 运营。

当前状态：**v1.0.0** 定版；P1–P5 验收交付材料已备齐（自动 smoke、验收报告与移交记录在仓库 `docs/`），UAT 真实环境执行与验收签字待用户按 `docs/UAT.md` 完成；未验证项不视为已通过。

## 快速入口

- 架构设计：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 安装与卸载：[docs/INSTALL.md](docs/INSTALL.md)
- 管理员指南：[docs/ADMIN.md](docs/ADMIN.md)
- 用户指南：[docs/USER.md](docs/USER.md)
- 运行手册：[docs/RUNBOOK.md](docs/RUNBOOK.md)
- 升级与回滚：[docs/UPGRADE.md](docs/UPGRADE.md)
- 打包与校验：[docs/PACKAGING.md](docs/PACKAGING.md)
- 已知问题：[docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md)
- 变更记录与发布说明：[docs/CHANGELOG.md](docs/CHANGELOG.md)
- UAT 执行包（含判定表与签字页）：[docs/UAT.md](docs/UAT.md)
- UAT 自动 smoke 证据：[docs/UAT_EVIDENCE.md](docs/UAT_EVIDENCE.md)
- P5 验收报告：[docs/P5_ACCEPTANCE.md](docs/P5_ACCEPTANCE.md)
- 移交记录与培训提纲：[docs/HANDOVER.md](docs/HANDOVER.md)
- 全周期交付方案：[docs/PLAN.md](docs/PLAN.md)

发布包由 `scripts/package.sh` 生成到 `target/dist/`（`sentinel-1.0.0-linux-x86_64.tar.gz` 及其 `.sha256`），用 `scripts/verify-package.sh` 校验。

## 许可

Apache-2.0，见根目录 [LICENSE](LICENSE) 和 [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md)。

## 开发与门禁

```sh
bash scripts/ci.sh          # 运行默认门禁阶段（clickhouse/e2e/geoip 需环境变量，supply-chain 为 opt-in）
bash scripts/ci.sh fmt clippy test web openapi
scripts/remote.sh 'bash scripts/ci.sh'   # 在开发服务器同步工作树并执行
```
