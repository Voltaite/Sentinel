# Sentinel 发布说明与变更记录

## v1.0.0（2026-12-17）

Sentinel 首个正式版本 v1.0.0。单传感器旁挂式 IDS，覆盖 SPAN 采集、Suricata
检测、规则管理、告警运营、ClickHouse 存储、WebUI 驾驶舱与运维交付。

### 变更记录

#### P1 基础骨架

- 建立 Rust workspace（`crates/sentinel` 与 `crates/sentinel-eve`）与固定工具链。
- 实现 CLI、配置加载与 `doctor` 预检、ClickHouse schema 与 SQLite 迁移。
- 实现 EVE JSON 解析与 PCAP 回放（含时间线平移与 Suricata 回放模式）。
- 搭建 WebUI 静态站点与基础门禁。

#### P2 核心 IDS MVP

- 常驻管线：Suricata EVE socket 采集、spool v2 落盘与背压、ClickHouse 写入、
  alert 重试去重与流量/协议/告警/PCAP 入库。
- 规则管理：ET Open / abuse.ch 下载、`suricata -T` 校验、版本目录与
  `current` 切换、失败回滚、`prune` 与每日更新调度。
- 富化：资产表、离线 GeoIP 与事件类型归一化；告警关联与 syslog 外发。
- 本地认证、会话、RBAC 与审计；API 鉴权与令牌。

#### P3 WebUI 驾驶舱

- 内嵌静态 WebUI：登录、角色视图与路由守卫。
- 告警页：筛选、列表、详情抽屉、triage（确认/关闭/备注/抑制）、PCAP 下载、
  SSE 新告警提示与快捷键。
- 驾驶舱统计、规则/资产/传感器/设置页；配置 draft → validate → apply 流程与
  版本回滚、导入导出。
- OpenAPI 契约生成与前端 TypeScript schema 一致性门禁。

#### P4 运营加固

- 安全加固：统一安全响应头与 CSP、弱口令策略、PCAP 与密钥文件权限及路径穿越
  防护、CSRF/Bearer/RBAC 边界测试。
- 可观测性与故障行为：指标、告警与降级路径加固。
- 备份与恢复：严格一致性备份 bundle、`backup verify` 与 `restore` 演练。
- 升级与回滚：`sentinel migrate`、`schema status`、`upgrade.sh`、`rollback.sh`
  与自动回滚校验。
- 故障演练：覆盖 ClickHouse 不可用、spool 背压、磁盘满、Suricata 重启、服务被
  杀、坏规则与合成单向 EVE 事件场景（真实 SPAN 单向镜像未验证）。
- 发布包：`scripts/package.sh` 可复现打包、`manifest.json`/`SHA256SUMS`、
  `verify-package.sh`、负向打包测试与可选 Docker 镜像。
- 供应链与许可：依赖审计、许可证策略、SBOM 生成/校验与第三方许可文档。
- 稳定性与容量冒烟、文档与全量门禁收口。

#### P5 验收交付

- 版本定版为 `1.0.0`，同步 Cargo workspace、前端包、打包默认版本与安装文档。
- 新增本发布说明与变更记录，并纳入发布包文档清单。
- 重新生成 OpenAPI 契约、前端 schema 与 SBOM；补充根 `README.md` 快速入口。
- 验证 v1.0.0 发布包可构建、可打包、可通过功能验证校验。

> 验收边界：UAT 签字需用户执行；真实 SPAN、24 小时 soak、300 Mbps 线速与真实
> root systemd 安装/升级属 UAT 验证项，未经 UAT 不得视为已通过。P5 验收报告、
> UAT 记录与移交文档尚未交付。
