# Sentinel 安装、卸载与首次启动

本文说明如何从发布包安装 Sentinel、首次启动、卸载与目录权限。打包、校验与
可复现构建见 `docs/PACKAGING.md`；升级与回滚见发布包内
`/usr/share/doc/sentinel/UPGRADE.md` 和安装后的
`/usr/lib/sentinel/scripts/upgrade.sh`、`rollback.sh`。

发布包只包含 Sentinel 二进制、WebUI（已嵌入二进制）、systemd 单元与 drop-in、
配置模板、规则覆盖模板、Suricata 配置模板、运维脚本与文档。Suricata 和
ClickHouse 由系统包安装，Sentinel 只提供/安装自己的单元和资源配置 drop-in。

## 1. 构建与校验发布包

在仓库里生成发布包并校验（需要 `rust-toolchain.toml` 固定的工具链、pnpm 与
Node 24，详见 `docs/PACKAGING.md`）：

```sh
scripts/package.sh
scripts/verify-package.sh target/dist/sentinel-1.0.0-linux-x86_64.tar.gz
```

产物：

```text
target/dist/sentinel-<version>-linux-x86_64.tar.gz
target/dist/sentinel-<version>-linux-x86_64.tar.gz.sha256
```

校验失败会返回非零。`verify-package.sh` 要求 sidecar 存在且为严格单行、文件名
匹配；会检查归档成员安全（仅普通文件和目录、owner 0/0、无 symlink/hardlink/
设备/FIFO、无绝对路径/`..`/重复名、无 setuid/组外写）、解包权限、`SHA256SUMS`、
`manifest.json`、`bin/sentinel --version` 精确匹配、`config check`、内嵌 WebUI、
主机路径泄漏扫描，以及工具存在时的 `systemd-analyze verify`。

## 2. 安装

### 从发布包安装

tarball 安装必须先通过完整性校验：默认必须存在
`<tarball>.sha256`（严格单行，文件名与 tarball 基名一致，hash 匹配）；
`scripts/install.sh` 会拒绝缺失或不匹配的 sidecar，不会静默跳过。也可以显式用
`--sha256 <64位hex>` 替代 sidecar。两种方式都会在解包前校验归档成员并拒绝
symlink/hardlink/设备/FIFO、绝对路径、`..`、重复名、异常权限和超限条目。
tarball 与 sidecar 会先以 no-follow/普通文件检查复制到本次运行的 0700 私有
工作目录，后续所有 hash、sidecar、归档成员校验和解包都基于该私有副本；复制后
替换原路径不会影响已校验/已解包内容。tarball 安装与归档校验需要 `python3`。

```sh
tar -xzf sentinel-1.0.0-linux-x86_64.tar.gz
sudo bash sentinel-1.0.0-linux-x86_64/share/sentinel/scripts/install.sh \
    --from sentinel-1.0.0-linux-x86_64.tar.gz
```

也可以直接从仓库检出安装（先在仓库构建 release 二进制）：

```sh
scripts/package.sh
sudo bash scripts/install.sh --from .
```

从解包目录或仓库根安装时，sidecar 不适用，脚本直接检查必需文件是普通文件
且非 symlink。默认 `--from` 自动探测支持“仓库根”和“解包的发布包目录”；如果
脚本是已安装副本（位于 `<prefix>/lib/sentinel/scripts/`），它不会把已安装系统
当作包源，而是给出明确错误要求传入 `--from PATH`（升级请用 `scripts/upgrade.sh`
或携带发布包重新安装）。

`python3` 的用途：tarball 校验/解包、启用 systemd 时改写并校验单元文件、以及
`--init-admin` 口令生成。目录源 + `--no-systemd` + 非管理员初始化时不需要
python3；启用 systemd（含 `--destdir --systemd` 暂存单元）会在写任何目标文件前
检查 python3 并明确报错。

### 常用选项

| 选项 | 说明 |
|---|---|
| `--from PATH` | tarball、解包目录或仓库根；默认按脚本所在位置自动探测 |
| `--sha256 HEX` | tarball 的显式 sha256（64 位十六进制），替代 sidecar；只对 tarball 有效 |
| `--prefix PATH` | 安装前缀，默认 `/usr`（二进制 `/usr/bin/sentinel`）；以 `/` 开头、不能是 `/`，只允许 `[A-Za-z0-9._/-]`，且不能含 `.`/`..`/空组件；不同前缀会安全改写已安装单元的 `ExecStart` 并校验唯一 `ExecStart` 与安装路径一致 |
| `--destdir DIR` | 把目标路径暂存到 `DIR` 下；`DIR` 必须是绝对路径、非空、不含 `.`/`..`、不能解析为 `/` 且本身不能是 symlink |
| `--systemd` / `--no-systemd` | 是否安装 systemd 单元并操作服务；使用 `--destdir` 时默认 `--no-systemd` |
| `--no-user` | 跳过 `sentinel`/`sentinel-capture` 用户组创建与 `chown`；仍设置文件权限。`--destdir` 会自动强制该行为；live root 的 systemd 安装拒绝 `--no-user` |
| `--config PATH` | 用指定文件作为配置源（默认使用包内 `etc/sentinel/sentinel.toml`） |
| `--force` | 已有配置/覆盖文件与包内不同时，先备份为 `<file>.bak.<UTC 时间>` 再覆盖 |
| `--init-admin[=NAME]` | 创建管理员（默认 `admin`），随机一次性口令打印一次；与 `--destdir` 互斥 |
| `--no-admin` | 不创建管理员 |
| `--no-start` | systemd 模式下只 enable（`sentinel.service` 与 `sentinel-control.socket`），不启动/重启任何服务；需手动 `systemctl start sentinel-control.socket`（及 `sentinel.service`） |

### 安装布局（默认）

| 路径 | 属主/权限 | 说明 |
|---|---|---|
| `/usr/bin/sentinel` | `root:root` `0755` | 单二进制（API + 内嵌 WebUI） |
| `/etc/sentinel/sentinel.toml` | `root:sentinel-capture` `0640` | 主配置；来自 `config/sentinel.example.toml`，保留注释与默认值 |
| `/etc/sentinel` | `root:sentinel-capture` `0750` | 配置目录 |
| `/etc/sentinel/rules/overrides/` | `root:sentinel-capture` `0750` | `disable.conf`/`enable.conf`/`modify.conf`，覆盖文件 `0644` |
| `/etc/systemd/system/sentinel.service` | `root:root` `0644` | 主服务单元 |
| `/etc/systemd/system/sentinel-control.socket` | `root:root` `0644` | WebUI 服务控制 socket（`/run/sentinel-control/control.sock`，`sentinel:sentinel-capture` `0600`） |
| `/etc/systemd/system/sentinel-control@.service` | `root:root` `0644` | socket 激活的 root 控制 helper 模板单元（固定动作） |
| `/etc/systemd/system/suricata.service.d/sentinel.conf` | `root:root` `0644` | Suricata 资源限制 drop-in |
| `/etc/systemd/system/clickhouse-server.service.d/sentinel.conf` | `root:root` `0644` | ClickHouse 资源限制 drop-in |
| `/etc/systemd/timesyncd.conf.d` | `root:root` `0755` | 空目录；NTP helper 写 `sentinel.conf`（安装不写文件，helper 不自建目录） |
| `/etc/chrony/sources.d` | `root:root` `0755` | 仅当安装时 `/etc/chrony` 已存在且非 symlink 时创建的空目录；helper 写 `sentinel.sources` |
| `/usr/lib/sentinel/scripts/` | `root:root` `0755` | `backup.sh`、`restore.sh`、`upgrade.sh`、`rollback.sh`、`install.sh`、`uninstall.sh`、`service-control-helper.py` 与 `lib/` 共享校验库 |
| `/usr/share/sentinel/rules/` | `root:root` `0755` | 规则覆盖模板、README、许可说明 |
| `/usr/share/sentinel/suricata/` | `root:root` `0755` | `suricata-af-packet.yaml.tmpl`、`suricata-af-xdp.yaml.tmpl`、占位规则与 README |
| `/usr/share/sentinel/clickhouse/` | `root:root` `0755` | `backfill-et-classification.sql`（手工历史数据回填脚本，非自动迁移） |
| `/usr/share/doc/sentinel/` | `root:root` `0755` | `INSTALL.md`、`PACKAGING.md`、`UPGRADE.md`、`ADMIN.md`、`USER.md`、`RUNBOOK.md`、`KNOWN_ISSUES.md`、`CHANGELOG.md`、`LICENSE`、`THIRD_PARTY.md`、`SUPPLY_CHAIN.md`、`sbom/` |
| `/var/lib/sentinel` | `sentinel:sentinel` `0750` | SQLite、spool、GeoIP、规则版本等 |
| `/var/lib/sentinel/upgrade` | `root:root` `0700` | 升级/回滚状态目录与共享 `flock` 锁（`.upgrade-rollback.lock`） |
| `/var/lib/sentinel/pcap` | `sentinel:sentinel` `0750` | PCAP 根目录（`flows/` 运行时由提取器以 `0700` 创建，安装时不预建） |
| `/var/lib/sentinel/pcap/ring` | `sentinel:sentinel-capture` `0770` | Suricata 写 ring PCAP |
| `/var/log/sentinel` | `sentinel:sentinel` `0750` | 日志 |
| `/run/sentinel` | `sentinel:sentinel-capture` `0750` | EVE socket 与渲染出的 `suricata.yaml`；单元里同时设置 `RuntimeDirectory=sentinel` 以便 tmpfs 重启后按相同属主重建 |

安装脚本在 live root 上创建系统组 `sentinel-capture`、组 `sentinel` 和用户
`sentinel`（主组 `sentinel`、`nologin`、无 home），并把 `sentinel` 加入
`sentinel-capture` 补充组，便于以该用户运行需要读取 `/etc/sentinel` 的 CLI
命令。`sentinel.service` 以 `User=sentinel`、`Group=sentinel-capture` 运行。

如果 Suricata 以非 root 的 `suricata` 用户运行，还需把它加入
`sentinel-capture`（`sudo usermod -aG sentinel-capture suricata`），并确保
`/var/lib/sentinel/pcap/ring` 可组写（安装已设为 `0770`）。

### 配置与已有文件

- 已有 `/etc/sentinel/sentinel.toml` 不会被静默覆盖：内容相同则保留；内容不同
  则保留旧文件并打印 WARN；`--force` 会先复制为
  `/etc/sentinel/sentinel.toml.bak.<UTC 时间戳>` 再写入新配置。规则覆盖文件同理。
- 安装脚本幂等：重复执行会刷新二进制、脚本、模板、文档和单元，保留用户配置与
  数据目录。
- 安装后按需修改 `/etc/sentinel/sentinel.toml`：ClickHouse 连接与密码、监听地址
  （默认 `127.0.0.1:8080`，管理面不要直接暴露公网）、`auth.require_auth`
  （默认 `true`）、规则源（示例配置共列出 9 个源：默认四个源 `et/open`、
  `abuse.ch/sslbl-cert`、`abuse.ch/threatfox`、`abuse.ch/urlhaus`，以及 5 个
  持续更新源 `pawpatrules`、`the-hunters-ledger/open`、`offseq/mirage`、
  `ipfire/dbl`、`julioliraup/antiphishing`；`default_rule_sources()` 仍只含
  默认四源，仅未显式写 `[[rules.sources]]` 时生效。默认四源中的
  `abuse.ch/threatfox`、`abuse.ch/urlhaus` URL 模板含 `{auth_key}`，保持
  `[rules].enabled = false`；启用前确认网络与规则源许可，并在“设置 → 规则调度”
  的“规则源访问密钥”密码框或 secret store 配置 Auth-Key 后 apply、重启
  `sentinel serve`；未配置 Auth-Key 的 `{auth_key}` 源状态为 `needs_auth_key`，
  不会发请求也不计该源失败；Auth-Key 可在 <https://auth.abuse.ch/> 免费注册。
  5 个额外源中 `the-hunters-ledger/open`、`offseq/mirage` 需要 Suricata
  ≥8.0.0；`pawpatrules` 为 CC BY-NC-SA 4.0（含非商用限制，商用前需自行确认）；
  `julioliraup/antiphishing` 为 GPL-3.0，示例 URL 指向上游 main 分支；
  `ipfire/dbl` 为 CC-BY-SA-4.0，另外两个为 CC-BY-4.0）。旧 URLhaus/ThreatFox
  导出地址已返回 410，需使用示例中的 v2 模板；示例配置另含可选示例源 IPsum
  （`ipsum`，`format = "ip-list"`，The Unlicense，**默认不启用**，仅注释形式；
  启用需手工加入配置并重启，噪声偏高）；许可与署名要求见
  `deploy/rules/LICENSES.md` 与 `docs/THIRD_PARTY.md`。
- 告警载荷与流元数据采集已写入两个 Suricata 模板（`alert` 下
  `payload`/`payload-printable`/`payload-length`/`payload-buffer-size: 4kb`，`metadata`
  下 `rule.metadata` + `flow: true`）。安装新版本或升级模板后需要执行
  `sudo sentinel --config /etc/sentinel/sentinel.toml capture render` 并重启
  Suricata 才对新告警生效；旧告警不会补采 payload/flow 对象。详情见
  `deploy/suricata/README.md` 与 `ADMIN.md` §2.5/§2.14。
- 修改配置后先校验：`sudo sentinel --config /etc/sentinel/sentinel.toml config check`。
- NTP 配置在 `[ntp]`（`enabled` 默认 `true`，`servers` 默认
  `["ntp.aliyun.com","ntp.tencent.com","cn.pool.ntp.org","time.cloudflare.com"]`，
  最多 8 个；全部由数字和点组成的条目必须是合法 IPv4）。**安装不会写入 NTP
  drop-in，也不修改主机时间同步服务**；首次安装后如需让配置中的 NTP 生效，在
  设置页“时间同步”标签页把“下发配置到主机”确认加入队列并点击顶栏「保存」
  （执行 `POST /api/v1/system/ntp/apply`，接口在存在尚未保存生效的配置更改时会 409，
  队列会先应用配置），或在设置中修改/确认后点击顶栏「保存」（配置阶段自动 apply 并在需
  要时自动下发主机）。经典 NTP 无认证、可被伪造/欺骗，只使用可信 NTP 源，企业
  内网应改为可信内网 NTP 服务器，必要时限制 UDP 123 出向（详见 `ADMIN.md` §2.7）。

### WebUI 服务控制通道（root helper）

WebUI 管理员的「重启 Sentinel」「重载检测规则」以及 NTP 状态/下发/重新同步
通过 root 侧的窄权限控制通道执行，不使用 sudoers，也不修改 `sentinel.service` 的
`NoNewPrivileges=yes`、空 `CapabilityBoundingSet` 或 `ProtectSystem=strict`：

- `sentinel-control.socket` 监听 `/run/sentinel-control/control.sock`（目录
  `/run/sentinel-control` 由 systemd 自动创建，`DirectoryMode=0755`）；socket 为
  `sentinel:sentinel-capture` `0600`，只有 `sentinel` 服务用户可连接
  （`sentinel.service` 以 `User=sentinel` 运行）。`RemoveOnStop=yes`，停止 socket
  时清理监听文件。socket 单元限制并发与触发频率：`MaxConnections=8`、
  `MaxConnectionsPerSource=2`、`TriggerLimitIntervalSec=10`、`TriggerLimitBurst=20`。
- `sentinel-control@.service` 是 `Accept=yes` 的模板单元，每个连接启动一个独立
  的 oneshot helper 进程（root 运行，`StandardInput=socket`、
  `StandardOutput=socket`、`StandardError=journal`），不在 `sentinel.service` 的
  cgroup 内，因此重启 Sentinel 不会杀掉正在执行重启的 helper。
  `TimeoutStartSec=1800`。单元带最小加固（`NoNewPrivileges=yes`、
  `ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、
  `ProtectKernelTunables/Modules/ControlGroups=yes`、`RestrictSUIDSGID=yes`），
  `ReadWritePaths=-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d
  -/etc/chrony/sources.d`：`ProtectSystem=strict` 下只允许 helper 写
  `/var/lib/sentinel`（实际只写其中 `upgrade` 状态/锁文件）与两处 NTP drop-in
  目录（`-` 前缀表示目录不存在时忽略）；`systemctl` 通过 `/run/systemd` 与 D-Bus
  （AF_UNIX）工作，不依赖可写文件系统路径。
- 安装路径 `<prefix>/lib/sentinel/scripts/service-control-helper.py`（默认
  `/usr/lib/sentinel/scripts/service-control-helper.py`，`root:root` `0755`，
  Python 3 脚本；systemd 安装路径已依赖 `python3`）。安装脚本按 `--prefix`
  安全重写模板单元的 `ExecStart`（与 `sentinel.service` 的 `ExecStart` 一样保留
  唯一 `ExecStart` 严格断言）。仅测试用环境变量
  （`SENTINEL_CONTROL_UPGRADE_LOCK`、`SENTINEL_CONTROL_TEST_PATH`、
  `SENTINEL_CONTROL_NTP_ETC`、`SENTINEL_CONTROL_NTP_LOCK`）只在
  `SENTINEL_CONTROL_TESTING=1` 时生效；systemd 单元不设置这些变量，生产固定使用
  默认锁路径（`upgrade/.upgrade-rollback.lock` 与 `upgrade/.ntp-control.lock`）、
  `/etc` NTP 根与固定 `PATH`/真实 `systemctl`/`timedatectl`/`chronyc`。
- helper 从 stdin 读取**一行**请求（首行读取超时 5 秒）并逐字精确匹配，不拼接/
  求值输入、拒绝任何命令行参数、使用固定 `PATH` 与固定命令参数，只支持六个固定
  动作：
  - `guard-upgrade`：对 `/var/lib/sentinel/upgrade/.upgrade-rollback.lock` 做
    非阻塞排他 `flock`，成功后回 `ok` 并持有锁，等待下一行（上限 300 秒）：
    收到 `release` 时**先关闭锁 fd（释放 flock）再回 `ok`** 并退出 0；stdin EOF
    直接退出（进程退出关闭 fd 释放锁）；超时或其他输入非零退出。被占用回 `busy`；
    其它错误回 `error <单行说明>`。状态目录与锁文件用相对 `/` 的逐级
    `openat(O_DIRECTORY|O_NOFOLLOW)` 打开，拒绝 symlink 组件；缺少 `upgrade` 时用
    `mkdir(..., dir_fd, 0700)` 创建；最终目录和锁文件均对打开的 fd 做 `fstat`
    校验（目录：属主==当前 euid（live helper 即 root）、无 group/other 写；
    锁文件：普通文件、属主==euid、必要时 `fchmod(fd, 0600)`），不按路径 `chmod`。
  - `restart-sentinel`：尝试同锁（占用回 `busy`）；成功先回 `ok`，等待客户端
    `commit` 行：收到 `commit` 立即回第二个 `ok` 并 flush，再重定向 stdout 后固定
    等待 2 秒，然后执行固定命令 `systemctl restart sentinel.service`；EOF 或 5 秒
    超时兜底时没有第二个 `ok`，直接等待 2 秒后执行重启。结果写 stderr/journal
    （控制字符已替换为空格），按 systemctl 状态退出。
  - `reload-suricata`：尝试同锁，执行固定命令 `systemctl reload suricata.service`；
    成功回 `ok`，失败回单行 `error ...`（systemctl 输出去除控制字符并截断到约
    300 字符）。
  - `ntp-status`：检测受支持 NTP 服务（chrony active 优先，其次
    systemd-timesyncd active，其次已加载 chrony，其次已加载 systemd-timesyncd），
    用固定命令读取状态并回单行 `ok {json}`（10 字段：service/available/active/
    synchronized/server/server_address/offset_ms/last_sync/managed/message）；
    无受支持服务也回 `ok` 降级 JSON（`available=false`），只有协议/输入错误回
    `error <code>: <detail>`。不写任何文件，不加任何锁（只读）。
  - `apply-ntp`：再读一行严格 JSON
    `{"enabled":true|false,"servers":["..."]}`（仅两键、无重复键、最多 8 个、
    校验主机名/IPv4/IPv6，全部由数字和点组成的条目必须是合法 IPv4、启用时非空、
    ≤4096 字节、第二行超时 5 秒），校验后获取独立 NTP 控制锁
    `/var/lib/sentinel/upgrade/.ntp-control.lock`（同状态目录校验，非阻塞
    `flock`；被占用回 `busy` 并退出 0），再检测服务并写固定 drop-in：
    systemd-timesyncd 写 `/etc/systemd/timesyncd.conf.d/sentinel.conf`（`[Time]`
    + `NTP=...`，`0644`），`systemctl enable --now systemd-timesyncd.service` +
    `restart`；chrony 先校验 `/etc/chrony/chrony.conf` 含有效
    `sourcedir /etc/chrony/sources.d`，写 `/etc/chrony/sources.d/sentinel.sources`
    （每行 `server <host> iburst`），`systemctl enable --now chrony.service` +
    `reload-or-restart`；`enabled=false` 删除对应 Sentinel 文件并 `disable --now`
    （chrony 仍先校验 include）。写入用同目录 `O_EXCL|O_NOFOLLOW` 临时文件 +
    `fsync` + `rename`，目录逐级 openat/O_NOFOLLOW 并拒绝 symlink/非 root 属主/
    group-other 可写目录；目录缺失不创建并返回 `ntp_dir_missing`；systemctl 失败
    先恢复旧文件、再尽力恢复服务之前的 `UnitFileState`/`ActiveState`
    （`start`/`stop`/`enable`/`disable`，失败记 journal），仅原服务 active 时才
    尝试旧配置 reload/restart，返回 `ntp_service_failed`。不取升级锁。
  - `ntp-resync`：获取 NTP 控制锁后仅重启**活跃**服务（固定 `systemctl restart
    systemd-timesyncd.service` 或 `systemctl restart chrony.service`）；检测到
    已安装但 inactive 的服务时回 `error ntp_no_service: no active NTP service
    found` 且不启动它；成功回 `ok`，失败回 `error ntp_service_failed: ...`。不取
    升级锁。
  - 超时：`systemctl show` 与 `timedatectl`/`chronyc` 读取为 3 秒，NTP
    `systemctl` 变更（`enable/disable/restart/reload-or-restart/start/stop` 等）
    为 15 秒；helper `apply-ntp` 成功路径最坏约 36 秒、失败回滚最坏约 69 秒，
    `ntp-resync` 最坏约 21 秒。Rust 客户端 NTP 状态 30 秒、apply/resync 90 秒
    单 deadline；既有 `guard-upgrade`/`restart-sentinel`/`reload-suricata` 的
    subprocess 调用不设超时（行为不变）。文件系统 `OSError` 统一转
    `ntp_write_failed` 单行错误（`ntp-resync` 转 `ntp_service_failed`）或状态
    JSON 降级（`status unavailable: ...`），不冒泡 traceback。
  - NTP 错误码固定：`ntp_invalid_request`、`ntp_no_service`、`ntp_dir_missing`、
    `ntp_write_failed`、`ntp_service_failed`、`ntp_chrony_include_missing`，格式
    `error <code>: <detail>`（单行、去控制字符、约 300 字符内）。
  - 其他输入一律 `error unknown request` 并非零退出；带命令行参数回
    `error unexpected arguments` 并非零退出。

安装与启用检查：

```sh
# 发布包/仓库安装脚本在 live root 会安装并启用 socket，未传 --no-start 时还会启动它
sudo systemctl status sentinel-control.socket --no-pager
systemd-analyze verify /etc/systemd/system/sentinel-control.socket \
    /etc/systemd/system/sentinel-control@.service
stat -c '%a %U:%G %n' /run/sentinel-control /run/sentinel-control/control.sock
journalctl -u 'sentinel-control@*' -n 50 --no-pager
```

socket 正常时 `/run/sentinel-control/control.sock` 为 `sentinel:sentinel-capture`
`0600`；`/run/sentinel-control` 为 `0755`；NTP 目录检查可用
`ls -ld /etc/systemd/timesyncd.conf.d /etc/chrony/sources.d`（应为 `root:root`
`0755`，`/etc/chrony` 未安装时后者可不创建）。安装脚本只创建空目录，不写
NTP drop-in。若在目标机上升级前未安装这套单元与 helper，socket 不存在，WebUI
服务控制接口会明确返回 503（服务控制通道未安装），不会
静默假装成功；旧 helper 不支持 NTP 动作时状态接口降级为 `available=false`
（HTTP 200），下发/重新同步返回 503。补齐步骤见 `UPGRADE.md`。`--no-start`
只 enable 不启动任何服务，
之后需手动 `sudo systemctl start sentinel-control.socket`（以及
`sentinel.service`）。`--destdir` 只把两个 unit 暂存到
`<destdir>/etc/systemd/system/`，绝不会调用宿主 `systemctl`；`--no-systemd`
不安装这两个 unit（helper 脚本仍随运维脚本安装到 `<prefix>/lib/sentinel/scripts/`）。

### 首次启动与管理员初始化

在全新的 systemd 安装（root、未使用 `--destdir`/`--no-systemd`）上，安装脚本默认
创建一个名为 `admin` 的管理员：

1. 安装脚本用 `python3` 的 `secrets` 生成随机口令（`--init-admin` 可指定名字，
   `--no-admin` 可关闭；需要 python3）。
2. 通过 stdin 把口令传给 `sentinel --config /etc/sentinel/sentinel.toml user add
   <name> --role admin --password-stdin`，不进入命令行参数或临时文件；该命令会
   初始化 SQLite 并自动执行迁移。
3. 口令只在 stdout 打印一次，随后提示立即修改：

   ```sh
   sudo sentinel --config /etc/sentinel/sentinel.toml user passwd admin
   ```

注意：口令会随安装脚本 stdout 出现一次；如果自动化编排会采集或持久化 stdout，
可能被日志系统记录。请在交互终端运行安装并避免把输出重定向到持久日志；安装
完成后立即改密。

已知偏离：应用目前没有「首次登录强制改密」字段，因此没有程序级强制；安装脚本
负责生成一次性口令并要求运维立即执行 `user passwd`。如果安装脚本在创建管理员
步骤失败，会返回非零并保留已安装文件，可手工执行上述 `user add`（交互式输入
口令）修复。

`sentinel serve` 启动时会自动迁移 SQLite，ClickHouse schema 迁移在后台重试直到
成功或进程停止；也可以显式执行 `sentinel migrate`。新安装/升级后首次启动前或重启
Suricata 前请执行 `sentinel capture render` 生成含告警载荷/流元数据选项的
`/run/sentinel/suricata.yaml` 并重启 Suricata（旧告警不会补采 payload/flow）。
首次启动后可用
`systemctl status sentinel.service`、`journalctl -u sentinel.service -f` 和
`sentinel --config /etc/sentinel/sentinel.toml doctor` 检查状态。

当前自动化测试覆盖的是 `--destdir` staging 演练、打包/校验与负向路径测试；真实的
root live systemd 安装、`systemctl enable/start` 启动轮询与宿主用户创建尚未在
测试服务器实测，在目标主机首次安装时请按本节与第 2 节的人工检查项逐项确认
（包括 `/usr/share/doc/sentinel/` 下的文档与 `/etc/sentinel/sentinel.toml`）。

### systemd 操作

安装脚本在 live 根、systemd 模式下先确认 `systemctl` 与 systemd 正在运行
（`/run/systemd/system` 或 `systemctl is-system-running`），再执行
`systemctl daemon-reload`、`systemctl enable sentinel.service` 与
`systemctl enable sentinel-control.socket`；在未指定 `--no-start` 时先启动（已运行
则重启）`sentinel-control.socket` 并轮询确认 active，再启动（已运行则重启）
sentinel.service 并轮询最多 15 秒确认 `is-active`，失败返回非零。`--no-start`
只 enable 不启动，安装摘要会提示手动
`systemctl start sentinel-control.socket sentinel.service`。systemd 启动/重启/启用
失败会明确报错退出。

手写单元校验与排障：

```sh
systemd-analyze verify /etc/systemd/system/sentinel.service \
    /etc/systemd/system/sentinel-control.socket \
    /etc/systemd/system/sentinel-control@.service
systemctl status sentinel.service sentinel-control.socket
journalctl -u sentinel.service -f
journalctl -u 'sentinel-control@*' -n 50 --no-pager
```

Suricata/ClickHouse 的 drop-in 已放到各自的 `*.service.d`；改完单元或 drop-in 后
同样需要 `systemctl daemon-reload`。`--no-user` 在 live root 且启用 systemd 时
会被拒绝；只在 `--destdir` staging 或显式 `--no-systemd` 的 live 安装中使用，
后者会给出警告并跳过用户/组创建和 `chown`。

## 3. 演练安装（staging / 非 root）

`--destdir` 用于隔离演练、打包镜像或检查布局：脚本自动强制 `no_user`（即使
没有传 `--no-user` 也会禁用用户/组创建、`usermod` 与所有 `chown`），不会修改
宿主用户/组，不会调用 `systemctl`，并且拒绝 `--init-admin`（不接触宿主数据库）。
所有目标路径在解析到 canonical `DIR` 后检查，`DIR` 下任何已存在组件为 symlink
时拒绝写入；写入前用 `realpath -m` 确认目标仍在 canonical `DIR` 内。

不触碰真实系统路径和服务时：

```sh
dest="$(mktemp -d /tmp/sentinel-install-staging.XXXXXX)"
tar -xzf sentinel-1.0.0-linux-x86_64.tar.gz
bash sentinel-1.0.0-linux-x86_64/share/sentinel/scripts/install.sh \
    --from sentinel-1.0.0-linux-x86_64.tar.gz \
    --destdir "$dest" --no-systemd --no-admin
find "$dest" -maxdepth 5 -printf '%M %p\n' | sort
bash sentinel-1.0.0-linux-x86_64/share/sentinel/scripts/uninstall.sh \
    --destdir "$dest" --no-systemd --purge
rm -rf "$dest"
```

需要连 systemd 单元文件一起检查时，可把 `--no-systemd` 换成 `--systemd`：
脚本只会把单元/drop-in（含 `sentinel-control.socket` 与
`sentinel-control@.service`，后者 `ExecStart` 按 `--prefix` 重写）写到
`$dest/etc/systemd/system`，不会调用 `systemctl`。staging 下脚本不创建用户/组也不 `chown`，但会设置
`0640`/`0750`/`0770`/`0755` 等权限位；文件属主保持执行安装的当前用户。

staging 下如需初始化管理员，先在 staging 内放一份把
`storage.sqlite.path` 指向 staging 目录的配置，再手工调用：

```sh
"$dest/usr/bin/sentinel" --config "$dest/etc/sentinel/sentinel.toml" \
    user add admin --role admin
```

（直接传 `--config` 的配置必须让 SQLite 路径可写，否则默认 `/var/lib/sentinel`
逻辑路径会失败；该操作只初始化 staging 内的 SQLite。）

## 4. 卸载

```sh
sudo bash /usr/lib/sentinel/scripts/uninstall.sh
# 连同配置与数据一起删除：
sudo bash /usr/lib/sentinel/scripts/uninstall.sh --purge
```

- `--prefix` 与 `--destdir` 接受与安装脚本相同的路径校验；`--destdir` 为空、
  相对路径、含 `.`/`..`、解析为 `/` 或是 symlink 都会被拒绝。缺省 `--destdir`
  始终表示 live root，不会把 `/` 或空值隐式当作 live root。
- 默认删除：二进制、运维脚本（含 `service-control-helper.py`）、
  `/usr/share/sentinel`、`/usr/share/doc/sentinel`、systemd 单元与 drop-in（含
  `sentinel-control.socket`、`sentinel-control@.service`）。`--systemd` 时还会
  删除两个 Sentinel 管理的 NTP drop-in
  `/etc/systemd/timesyncd.conf.d/sentinel.conf`、
  `/etc/chrony/sources.d/sentinel.sources` 并回收空目录（即使目录在安装前已存在，
  卸载时为空也会被删除；非空目录与非 Sentinel 文件保留；`--no-systemd` 不清理这
  两个文件）。live root 上先确认
  systemd 可用，再根据 active/enabled 状态执行
  `systemctl disable --now sentinel-control.socket` 与
  `systemctl disable --now sentinel.service`；失败会报错并退出，不再继续删文件；
  停止后再次确认 inactive 才移除单元文件并 `daemon-reload`；随后对 active 的
  `systemd-timesyncd.service`/`chrony.service` 执行 `restart`/`reload-or-restart`
  使发行版默认配置重新生效（失败只 WARN，不中止卸载）。`--destdir` 只移除
  staging 目录内的对应文件，不调用宿主 `systemctl`。
- 默认保留：`/etc/sentinel`（配置与规则覆盖）、`/var/lib/sentinel`、
  `/var/log/sentinel`、`/run/sentinel`。
- `--purge` 仅删除固定的四个受控目录（经 `--destdir` 边界和危险路径护栏）；在
  live root 且 root 执行、未加 `--no-user` 时还会删除 `sentinel` 用户与
  `sentinel`、`sentinel-capture` 组。`--destdir` 下即使 root 也绝不删除宿主
  用户/组，也不会跟随目录 symlink 删除其目标（目标路径本身是 symlink 时只删链接）。
- `--destdir` staging 卸载目标路径下任意已存在中间组件为 symlink 时拒绝执行；
  目标本身的最终组件是 symlink 时只移除该链接。
- 可加 `--prefix`/`--destdir`/`--no-systemd`/`--no-user`；脚本幂等，缺失文件跳过。
- 卸载不会删除 Suricata/ClickHouse 包、其自身配置或 ClickHouse 数据。

## 5. 备份、升级与排障

- 备份/恢复：`/usr/lib/sentinel/scripts/backup.sh`、`restore.sh`；权限与 ClickHouse
  暂存目录要求见脚本头部注释与 `/usr/share/doc/sentinel/RUNBOOK.md`。
- 升级/回滚：见 `/usr/share/doc/sentinel/UPGRADE.md`（安装文档与打包说明分别在
  `/usr/share/doc/sentinel/INSTALL.md`、`/usr/share/doc/sentinel/PACKAGING.md`）与
  `/usr/lib/sentinel/scripts/upgrade.sh`、`rollback.sh`。
- 日常管理、用户指南、运行手册、已知问题与变更记录：
  `/usr/share/doc/sentinel/ADMIN.md`、`USER.md`、`RUNBOOK.md`、
  `KNOWN_ISSUES.md`、`CHANGELOG.md`。
- 规则覆盖：`/etc/sentinel/rules/overrides/`，用法见
  `/usr/share/sentinel/rules/README.md`。
- 容器（可选，不是主交付路径）：见 `/usr/share/doc/sentinel/PACKAGING.md`（仓库中为
  `docs/PACKAGING.md`）与 `packaging/`。
