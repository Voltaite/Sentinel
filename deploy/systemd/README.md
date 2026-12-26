# Sentinel systemd 单元与安装约定

本目录提供 `sentinel.service`、`sentinel-control.socket`/`sentinel-control@.service`
（WebUI 管理员服务控制与 NTP 状态/下发/重新同步的 socket 激活 root helper）与
Suricata/ClickHouse 的 drop-in。P4 已提供安装脚本、发布包与运维文档：`scripts/install.sh`（从发布包或仓库安装）、
`scripts/package.sh`、`scripts/backup.sh`、`scripts/restore.sh`、
`scripts/upgrade.sh`、`scripts/rollback.sh`、`scripts/uninstall.sh`，以及
`docs/INSTALL.md`、`docs/PACKAGING.md`、`docs/UPGRADE.md`、`docs/RUNBOOK.md`、
`docs/ADMIN.md`。下面的目录约定与安装布局一致：

| 路径 | 用途 |
|---|---|
| `/usr/bin/sentinel` | 单二进制（API + 嵌入的 WebUI） |
| `/etc/sentinel/sentinel.toml` | 主配置（见 `config/sentinel.example.toml`） |
| `/etc/sentinel/rules/overrides/` | 规则覆盖文件（`disable/enable/modify.conf`） |
| `/etc/systemd/timesyncd.conf.d` | 空目录；NTP helper 写 `sentinel.conf`（安装不写文件） |
| `/etc/chrony/sources.d` | 仅当安装时 `/etc/chrony` 存在且非 symlink 时创建的空目录；helper 写 `sentinel.sources` |
| `/var/lib/sentinel` | SQLite、spool、GeoIP、规则版本、PCAP、备份暂存目录、升级/NTP 控制锁 |
| `/var/lib/sentinel/backups/clickhouse` | ClickHouse 备份/恢复暂存目录（`backups.allowed_path`） |
| `/var/log/sentinel` | 日志 |
| `/run/sentinel` | EVE socket、渲染出的 `suricata.yaml`、pid 文件 |

ClickHouse 密码与规则源 `auth_key` 可通过 WebUI 或 HTTP settings API
（`/api/v1/settings*`；CLI 没有 settings 子命令）写入 `<data_dir>/secrets/active/`
（目录 `0700`/文件 `0600`，`SENTINEL_SECRET_DIR` 可重定位），也可直接落在 TOML
`storage.clickhouse.password` / 配置或 secret 文件中由运维初始化。
代码当前**不读** `SENTINEL_CLICKHOUSE_PASSWORD` 或 `/etc/sentinel/environment`；
只读回退可读 `$CREDENTIALS_DIRECTORY`，但 systemd credential 作为可写主存储
与系统 keyring 属于后续阶段（见 `docs/PLAN.md` §6.11 与
`docs/KNOWN_ISSUES.md`）。

## 文件

- `sentinel.service`：Sentinel 主服务。
- `sentinel-control.socket`：WebUI 服务控制 socket（`/run/sentinel-control/control.sock`，
  `sentinel:sentinel-capture 0600`，`Accept=yes`，`MaxConnections=8`、
  `MaxConnectionsPerSource=2`、`TriggerLimitIntervalSec=10`、
  `TriggerLimitBurst=20`，仅 `sentinel` 用户可连接）。
- `sentinel-control@.service`：socket 激活的 root helper 模板（Python 3
  `service-control-helper.py`；六个固定动作：`guard-upgrade`（`release`/EOF 释放
  升级锁）、`restart-sentinel`（收到 `commit` 立即回第二个 `ok` 再延迟 2 秒重启，
  EOF/超时兜底无第二个 `ok`）、`reload-suricata`、`ntp-status`（只读返回状态
  JSON）、`apply-ntp`（写固定 NTP drop-in 并启停/重载服务，失败恢复旧文件与
  UnitFileState/ActiveState）、`ntp-resync`（仅重启 active NTP 服务；已安装但
  inactive 时返回 `ntp_no_service`）。`apply-ntp`/`ntp-resync` 使用独立 NTP 锁
  `/var/lib/sentinel/upgrade/.ntp-control.lock`，不取升级锁，`ntp-status` 不加锁；
  独立 cgroup，不改主服务权限边界，不安装 sudoers）。
  单元 `ReadWritePaths=-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d
  -/etc/chrony/sources.d`：`ProtectSystem=strict` 下只允许 helper 写
  `/var/lib/sentinel`（升级锁/NTP 锁/状态目录）与两处固定 NTP drop-in 目录
  （`sentinel.conf`/`sentinel.sources`，不存在的路径以 `-` 忽略）；NTP 配置
  目录由 `install.sh` 创建为空目录（`0755 root:root`），helper 不自行创建
  `/etc` 下目录。
- `suricata.service.d/sentinel.conf`：Suricata 的 resource drop-in；除资源限制外
  设 `TimeoutStartSec=1800`。
- `clickhouse-server.service.d/sentinel.conf`：ClickHouse 的 resource drop-in。

Suricata 的 `TimeoutStartSec=1800`：合并后 ~53.7 万条规则冷启动实测 877 秒，
systemd 默认超时或常见的 300 秒 drop-in 覆盖会在启动过程中杀掉 Suricata，导致
启动失败与采集中断。若另有排序靠后的 drop-in（如 `zz-*.conf`）也设置
`TimeoutStartSec`，会覆盖本 drop-in，需要清理；修改 drop-in 后用
`systemctl daemon-reload` 重载，并用
`systemctl show suricata -p TimeoutStartUSec` 核对。

控制 helper 的部署、权限、升级补齐与排障见 `docs/INSTALL.md` §2、
`docs/UPGRADE.md` §10、`docs/RUNBOOK.md` §2.1。

## 抓包权限方案

抓包在 Suricata，Sentinel 不再需要 `CAP_NET_RAW` / `CAP_NET_ADMIN`（单元里
已移除）。两边通过专用组 `sentinel-capture` 共享两处路径：

| 路径 | 属主/权限 | 说明 |
|---|---|---|
| `/run/sentinel` | `sentinel:sentinel-capture` `0750` | Suricata 需要穿过目录访问 socket |
| EVE socket | `sentinel:sentinel-capture` `0660` | `sentinel serve` 绑定后设 `0660` 并 `chown` 到 `suricata.socket_group`（默认 `sentinel-capture`） |
| `/var/lib/sentinel/pcap/ring` | `sentinel:sentinel-capture` `0770` | Suricata 写 PCAP（非 root 时需要组写） |
| `/var/lib/sentinel/pcap/flows`（及其 `YYYY/MM/DD`、`tmp`） | `sentinel:sentinel-capture` `0700`（文件 `0600`） | 运行时由 Sentinel 提取器创建并收紧为 0700；服务主组为 `sentinel-capture` 但 0700 下组权限无效，仅 `sentinel` 用户（及 root）可读；安装时不要预建为其他属主或放宽权限 |

`/etc/sentinel` 也使用 `root:sentinel-capture 0750`，配置文件
`root:sentinel-capture 0640`；Sentinel 以 `Group=sentinel-capture` 运行，因此
既能穿过目录读配置，又不把配置暴露给其他用户。

如果 Suricata 以 root 运行（Debian 默认单元即如此），它可以写 ring 目录，
组权限只是纵深防御。如果发行版把 Suricata 降到 `suricata` 用户/组，需要：

- 把该用户加入 `sentinel-capture`：`sudo usermod -aG sentinel-capture suricata`；
- ring 目录对组可写（安装命令用 `0770`，或等价 ACL）。

`sentinel.service` 用 `Group=sentinel-capture` 启动，因此它创建的 EVE socket
天然属于该组；代码仍会显式 `set_permissions 0660` 并按
`[suricata].socket_group` `chown`，组不存在时只 warn（dev 机没有该组也能跑）。
`sentinel serve` 还按 `[ingest].accept_uids` 用 `SO_PEERCRED` 校验连上来的
对端 uid；默认空 = 不限制，生产建议填 `[0]` 或 Suricata 的运行 uid。

## 备份与恢复权限

`sentinel backup create` 把备份包写成 0700 目录/0600 文件；包内
`secrets/active/` 含明文 secret，输出目录应放在受访问控制的本地盘或加密
存储上，并限制为 sentinel 运行用户可读。

ClickHouse 备份/恢复通过原生 `BACKUP DATABASE ... TO File(...)` /
`RESTORE DATABASE ... FROM File(...)` 实现，需要：

- ClickHouse 配置（例如 `/etc/clickhouse-server/config.d/backups.xml`）设置
  `<backups><allowed_path>/var/backups/clickhouse</allowed_path></backups>`；
- 该暂存目录对 ClickHouse 服务可写、对 sentinel 运行用户可读可删，并允许
  sentinel 在恢复时写入临时 zip（`sentinel backup restore` 会以 0644 写入后
  立即删除）。例如用共享组/ACL，或让脚本以同时能访问两边的用户运行；
- 容器部署时用 `--clickhouse-server-dir /var/backups/clickhouse` 与
  `--clickhouse-local-dir <宿主机挂载目录>` 指定同一目录的两侧路径。

`systemd` 单元 `ProtectSystem=strict` 已允许写 `/var/lib/sentinel`，因此默认
暂存目录 `/var/lib/sentinel/backups/clickhouse` 需要额外的组/ACL 让 ClickHouse
服务用户可进入并可写；若放在 `/var/backups/clickhouse`，需把该目录加入
ClickHouse 的 `allowed_path` 并确保 sentinel 用户可读可删。

## 备份与恢复

- 默认严格模式 `sentinel backup create` 在采集前后校验 SQLite/配置/密钥/
  PCAP/ClickHouse 状态不变，检测到并发写入会重试 3 次后失败；请在低写入
  窗口执行，或先停写 `serve`/采集写入端。需要不停写在线备份时显式使用
  `--allow-concurrent-writes`：manifest 标记 `consistency=concurrent`，
  恢复只做 ClickHouse 归档完整性与表结构校验，逐表行数/校验和标为 N/A；
  SQLite 快照、配置导出、secrets 与 PCAP 文件仍各自按哈希独立校验。
- `sentinel backup restore --force` 清理目标前会拒绝 `/`、空路径、含 `..`、
  symlink，以及等于/包含 `paths.data_dir`、`pcap_dir`、SQLite 父目录等受保护
  根的目录；PCAP 只清理受管的 `*.pcap.zst`/`tmp`，自定义
  `$SENTINEL_SECRET_DIR` 只清理一层普通文件。
- 恢复后的 applied 配置环境字段（路径、SQLite、ClickHouse url/database/user/
  spool_dir、PCAP/rules/GeoIP/server/suricata 路径）会覆盖为目标 config 文件
  的值，行为配置保留备份值。ClickHouse 密码/规则源 `auth_key` 来自恢复的
  active secret 文件；目标 config 的密码只用于 CLI 连接（为空/`***` 时用包内
  secret）。若目标 ClickHouse 实际密码与恢复的 secret 不同，需在启动
  `serve` 前通过 settings 导入/API 更新 secret；恢复后建议运行
  `sentinel doctor`，确认生成文件（`suricata.yaml`、`data_dir/generated/*`）
  是否需要下一次 settings apply/`capture render` 重新生成。
- 备份包含明文 active secret（0700 目录/0600 文件），不加密、不签名；请限制
  介质访问。进程被强杀等异常中断可能留下暂存目录临时 zip 或 `.restore-*`
  临时文件，需按命名清理。

## 升级与回滚

升级和回滚使用仓库根目录的脚本，脚本只操作 Sentinel 服务，不停 Suricata /
ClickHouse：

```sh
# 升级（默认 systemd 单元 sentinel；备份需 ClickHouse backups.allowed_path）
sudo scripts/upgrade.sh --new-binary /path/to/sentinel \
    --config /etc/sentinel/sentinel.toml --include-pcap

# 回滚到上一版二进制（默认保留升级后的数据；破坏性迁移用 --restore-backup ... --force）
sudo scripts/rollback.sh --config /etc/sentinel/sentinel.toml
```

脚本选项（`--service-mode pidfile`、`--state-dir`、`--backup-dir`、健康检查、
自动回滚、备份恢复）以及 `sentinel migrate` / `sentinel schema status`、配置与
规则回滚步骤见 `docs/UPGRADE.md`。`sentinel.service` 的 `ExecStart` 是单一路径
`/usr/bin/sentinel`，升级脚本默认从该 unit 解析当前二进制并由 `systemd` 停/启
服务。

## 安装

推荐使用安装脚本（会创建 `sentinel`/`sentinel-capture` 用户与组、设置目录
属主和权限、安装单元与 drop-in、生成配置并默认初始化 `admin` 管理员；支持
`--destdir` 隔离演练）：

```sh
sudo bash sentinel-<version>-linux-x86_64/share/sentinel/scripts/install.sh \
    --from sentinel-<version>-linux-x86_64.tar.gz
```

完整步骤、选项与卸载见 `docs/INSTALL.md`；手工安装等价步骤如下（`install.sh`
在 live root 会创建 `sentinel` 用户/组、`/etc/sentinel`、`/var/lib/sentinel`
及其 `pcap/ring` `0770`，并设置 `RuntimeDirectory=sentinel` 凭单元自动创建
`/run/sentinel`，权限 `0750`、属主 `sentinel:sentinel-capture`、重启保留）：

```sh
sudo install -D -m 0644 deploy/systemd/sentinel.service /etc/systemd/system/sentinel.service
sudo install -D -m 0644 deploy/systemd/sentinel-control.socket /etc/systemd/system/sentinel-control.socket
sudo install -D -m 0644 deploy/systemd/sentinel-control@.service /etc/systemd/system/sentinel-control@.service
sudo install -D -m 0755 scripts/service-control-helper.py /usr/lib/sentinel/scripts/service-control-helper.py
sudo install -D -m 0644 deploy/systemd/clickhouse-server.service.d/sentinel.conf \
    /etc/systemd/system/clickhouse-server.service.d/sentinel.conf
sudo install -D -m 0644 deploy/systemd/suricata.service.d/sentinel.conf \
    /etc/systemd/system/suricata.service.d/sentinel.conf
sudo install -d -o root -g root -m 0700 /var/lib/sentinel/upgrade
# NTP drop-in 目录只创建空目录，首次下发前不写配置；chrony 目录仅在已安装时创建
sudo install -d -o root -g root -m 0755 /etc/systemd/timesyncd.conf.d
[[ -d /etc/chrony && ! -L /etc/chrony ]] && \
    sudo install -d -o root -g root -m 0755 /etc/chrony/sources.d
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-control.socket sentinel.service
```

`install -D` 会创建 `*.service.d` 目录；非 `/usr` 前缀手工安装时需把
`sentinel-control@.service` 的 `ExecStart` 改成对应
`<prefix>/lib/sentinel/scripts/service-control-helper.py`（`install.sh` 会自动安全
重写并校验）。改完单元或 drop-in 后同样需要 `systemctl daemon-reload`。

## 首次启动前（手工安装时）

```sh
sudo groupadd --system sentinel-capture
sudo groupadd --system sentinel
sudo useradd --system --no-create-home --shell /usr/sbin/nologin -g sentinel -G sentinel-capture sentinel
sudo install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel /var/log/sentinel
sudo install -d -o sentinel -g sentinel-capture -m 0750 /run/sentinel
sudo install -d -o sentinel -g sentinel-capture -m 0770 /var/lib/sentinel/pcap/ring
sudo install -d -o root -g sentinel-capture -m 0750 /etc/sentinel
sudo install -o root -g sentinel-capture -m 0640 \
    config/sentinel.example.toml /etc/sentinel/sentinel.toml
# ClickHouse 密码可写进 TOML（文件组读权限已足够），也可稍后通过 settings
# 写入 <data_dir>/secrets/active/：
#   [storage.clickhouse]
#   password = "..."
```

`pcap.flows_dir` 运行时由提取器以 `0700` 创建/收紧（文件 `0600`），安装时不要
预建为其他属主或放宽权限；`/var/lib/sentinel/backups/clickhouse`（或自选
`/var/backups/clickhouse`）需加入 ClickHouse `backups.allowed_path` 并确保
ClickHouse 服务用户可写、`sentinel` 用户可读可删，见下方“备份与恢复权限”。

首次启动前用安装脚本默认流程或手工创建管理员（无默认账号）：

```sh
sudo sentinel --config /etc/sentinel/sentinel.toml user add admin --role admin
```

## 校验

```sh
systemd-analyze verify /etc/systemd/system/sentinel.service
systemctl status sentinel.service
journalctl -u sentinel.service -f
```

`systemd-analyze verify` 要求 `ExecStart` 指向的二进制存在；在没有安装
`/usr/bin/sentinel` 的开发机上，它会报 "Command ... is not executable"，
这属于预期告警，不是单元语法错误。

## 已知限制与后续阶段

- 安装脚本、发布包与运维文档已落地（见 `docs/INSTALL.md`、`docs/PACKAGING.md`、
  `docs/UPGRADE.md`、`docs/RUNBOOK.md`、`docs/ADMIN.md`）；真实 root live
  systemd 安装与宿主用户/组创建尚未在测试服务器实测，首次在目标机安装请按
  `docs/INSTALL.md` 人工逐项确认。
- secret 的主动存储是 `<data_dir>/secrets/active/`（0700/0600），只读回退可读
  `$CREDENTIALS_DIRECTORY`；不做系统 keyring / 可写 `LoadCredential=` 主存储
  （后续阶段，见 `sentinel.service` 内注释、`docs/PLAN.md` §6.11 与
  `docs/KNOWN_ISSUES.md`）。
- `ProtectSystem=strict` 只放行 `/var/lib/sentinel`、`/var/log/sentinel`、
  `/run/sentinel`；配置 apply 的生成文件写入 `run_dir`/`data_dir`，不写
  `/etc/sentinel`。如未来需要写 `/etc/sentinel`，要单独列 `ReadWritePaths`。
  控制 helper 是独立单元，另有 `ReadWritePaths` 放行 `/var/lib/sentinel` 与两个
  NTP drop-in 目录（`/etc/systemd/timesyncd.conf.d`、`/etc/chrony/sources.d`），
  不修改 `sentinel.service` 的路径边界。
- CSP 目前为兼容 SvelteKit 引导脚本和组件/ECharts 内联样式保留
  `script-src 'unsafe-inline'` 与 `style-src 'unsafe-inline'`；后续可评估改用
  nonce/hash 收紧。
- `/var/lib/sentinel/pcap/flows` 为 `0700`，`sentinel-capture` 组不能读取提取
  出的 PCAP；如需离线取证，应显式以 `sentinel` 用户或 root 访问。
- 备份目录包含明文 active secret（0700/0600），需限制访问；备份不加密、不
  签名，ClickHouse 暂存目录权限见“备份与恢复权限”。
