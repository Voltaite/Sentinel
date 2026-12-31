# 升级与回滚（PLAN §11.2、§11.4）

本文面向运维和交付包使用者，说明 Sentinel 的原地升级、应用版本回滚、配置恢复和规则回滚。
所有脚本都在运行时显式接收路径（`--config`、`--state-dir`、`--binary-target` 等），不依赖固定主机名或安装前缀；交付包默认路径与仓库内 `deploy/systemd/README.md`（不随发布包分发）的目录约定一致（与 `INSTALL.md` 的安装布局相同）。

## 1. 范围与边界

- 升级脚本只停止/启动 Sentinel 服务，**不停止 Suricata、ClickHouse**，也不修改它们的配置。备份里的 ClickHouse 组件通过 `sentinel backup create` 使用原生 `BACKUP DATABASE`，备份期间 ClickHouse 继续运行（Sentinel 已停写，满足严格一致性）。
- 升级用新二进制的 `sentinel backup create` 做严格一致性备份；SQLite、配置/密钥、ClickHouse（`--include-pcap` 时含 `pcap.flows_dir` 下的 `*.pcap.zst`）打包为一个 bundle。备份失败或 `backup verify` 失败时升级中止，脚本重启旧服务，不会在没有可用备份的情况下替换二进制。
- 新二进制原地替换通过同目录临时文件 + `chmod`/`chown` 保留属主与权限 + `fsync` + `rename` 完成；旧的当前二进制复制到 `<state-dir>/previous/<timestamp>/sentinel`（权限沿用原文件，通常 0755），同目录 `metadata.json` 与 `<state-dir>/previous/latest.json` 为 0600，记录 sha256、版本、目标路径、配置、备份路径和服务控制参数。
- 升级后的验证项：健康检查、已安装二进制 sha256/`--version`、`sentinel doctor`、`sentinel config export` 内容/版本一致、`sentinel schema status` 的 SQLite/ClickHouse schema 版本与各表行数对比升级前备份 manifest（SQLite 控制面表只增不减，`sessions`/`api_tokens` 因过期清理允许减少并记录；ClickHouse 表因 TTL/merge 允许行数减少，记录为允许项，不触发自动回滚）、规则 `current` 版本、PCAP 文件哈希。任何一项失败（除非 `--allow-doctor-fail` / `--skip-doctor`）默认自动把旧二进制换回并重启旧服务。
- 升级/回滚报告写入 `<state-dir>/upgrade-<UTC timestamp>.json` 或 `<state-dir>/rollback-<UTC timestamp>.json`（0600），详细检查项同时输出到终端。

## 2. 前置条件

- `bash`、`coreutils`、`curl`、`python3`（用于解析 manifest/JSON 与写报告，不依赖第三方 Python 包）。
- 生产 `systemd` 模式需要 root（写 `/usr/bin/sentinel` 并调用 `systemctl`）；`pidfile` 模式需要目标二进制和父目录可写。
- ClickHouse 需要预先配置 `backups.allowed_path` 与共享暂存目录（见 `RUNBOOK.md` §3.1；仓库内 `deploy/systemd/README.md` 的备份/恢复权限一节同样说明，该文件不随发布包分发）；容器部署时给升级/回滚脚本传 `--clickhouse-server-dir` / `--clickhouse-local-dir`。
- 升级前旧实例应健康（`GET /api/v1/health` 返回 `status=ok`）；维护窗口内已停旧实例时用 `--skip-pre-health`。健康地址默认从配置 `[server].bind` 推导为 `http://<bind>/api/v1/health`，`bind` 为 `0.0.0.0`/`[::]` 时探测回环地址，可用 `--health-url` 覆盖。
- 建议从与 `sentinel` 服务相同的用户运行脚本；状态目录和备份目录放在受控本地盘/加密存储（备份含明文 active secret）。脚本会要求 `state-dir` 路径不含 symlink 组件、属主为 root 或当前有效用户、权限收紧为 `0700`；`metadata.json`/`latest.json` 为 `0600` 且拒绝 group/other 可写和非普通文件（symlink）；保存的旧二进制也不能是 symlink 或 group/other 可写。`rollback.sh` 从 metadata 读取的 `--start-command` 等字段依赖这套受控目录权限，不要把 `state-dir` 暴露给不可信用户。脚本不清理旧备份和旧 `previous/<timestamp>` 目录，由运维按保留策略清理。
- 升级/回滚使用 `flock` 对 `<state-dir>/.upgrade-rollback.lock` 加排他锁；已有升级或回滚在运行时第二个实例立即以非零退出，不修改现场。

## 3. 新增 CLI：`sentinel migrate` 与 `sentinel schema status`

### 3.1 `sentinel migrate [--config PATH] [--sqlite-only | --clickhouse-only] [--json]`

显式执行待应用的 schema 迁移，不启动 `serve`，可在停机窗口独立运行：

- 默认依次迁移 SQLite 和 ClickHouse：SQLite 复用 `SqliteStore::connect/migrate`，ClickHouse 复用 `ClickHouseStore::connect/migrate`（带迁移锁）；ClickHouse 连接参数与 `serve` 一致：从已迁移的 SQLite 只读解析 applied 配置快照，并应用 `SecretStore` 的 active secret（`storage.clickhouse.password`），无 applied 快照时回退文件配置。
- `--sqlite-only`：只迁移 SQLite，不联系 ClickHouse；ClickHouse 不可用或未配置时该模式仍成功。SQLite 迁移不受 ClickHouse 影响。
- `--clickhouse-only`：只迁移 ClickHouse，不执行 SQLite 迁移。
- 默认（两者都做）在 ClickHouse 不可用/迁移失败时退出 1；SQLite 可能已经完成迁移（迁移须保持幂等、向前兼容）。升级脚本使用默认模式。
- 输出已应用版本与本次新应用的版本列表（`--json` 输出结构化 `sqlite`/`clickhouse` 段）。错误信息会脱敏配置中的 ClickHouse 密码、规则源 `auth_key` 与 URL userinfo。
- 退出码：`0` 成功；`1` 迁移/连接失败；`2` 参数错误或显式 `--config` 不存在。

```sh
sentinel --config /etc/sentinel/sentinel.toml migrate
sentinel --config /etc/sentinel/sentinel.toml migrate --sqlite-only --json
```

### 3.2 `sentinel schema status [--json]`

只读检查，不迁移、不创建 SQLite 文件（使用只读 SQLite 打开逻辑）。输出：

- SQLite：`_sqlx_migrations` 列表、`config_versions` 中 `status='applied'` 的最新版本（`applied_config_version`；内部 CLI 字段，设置页不再暴露版本 API）、所有表（含 `_sqlx_migrations`）行数；
- ClickHouse：是否可达（`ping` + `list_tables`）、`schema_migrations` 版本、数据库内所有表行数；不可达时带脱敏后的 `error` 并退出 1。

升级/回滚脚本用它与升级前备份 `manifest.json` 的行数/版本做前后对比。

## 4. 升级流程（`scripts/upgrade.sh`）

### 4.1 生产 systemd 示例

```sh
sudo scripts/upgrade.sh \
  --service-mode systemd --unit sentinel \
  --new-binary /tmp/sentinel-0.2.0/sentinel \
  --config /etc/sentinel/sentinel.toml \
  --state-dir /var/lib/sentinel/upgrade \
  --backup-dir /var/lib/sentinel/upgrade/backups \
  --include-pcap \
  --clickhouse-server-dir /var/backups/clickhouse \
  --clickhouse-local-dir /var/backups/clickhouse
```

不传 `--current-binary` 时，systemd 模式从 `systemctl show -p ExecStart --value sentinel` 解析旧二进制路径（失败回退 `/usr/bin/sentinel`），`--binary-target` 默认与旧二进制相同；`--config` 默认 `/etc/sentinel/sentinel.toml`，`--state-dir` 默认 `/var/lib/sentinel/upgrade`，`--backup-dir` 默认 `<state-dir>/backups`。

### 4.2 演练 / pidfile 示例

```sh
scripts/upgrade.sh \
  --service-mode pidfile \
  --pid-file /tmp/sentinel/run/sentinel.pid \
  --log-file /tmp/sentinel/log/sentinel.log \
  --current-binary /tmp/sentinel/bin/sentinel \
  --binary-target /tmp/sentinel/bin/sentinel \
  --new-binary target/debug/sentinel \
  --config /tmp/sentinel/sentinel.toml \
  --state-dir /tmp/sentinel/state \
  --backup-dir /tmp/sentinel/backups \
  --health-url http://127.0.0.1:18080/api/v1/health \
  --include-pcap \
  --clickhouse-server-dir /var/backups/clickhouse \
  --clickhouse-local-dir /tmp/chbackups
```

pidfile 模式停止时读取 PID 并发 `SIGTERM`（超过 `--stop-timeout`，默认 30s 后 `SIGKILL`）；启动时若给了 `--start-command CMD`，脚本以 `nohup bash -c CMD` 后台启动并把 PID 写入 `--pid-file`，环境变量 `SENTINEL_BINARY` / `SENTINEL_CONFIG` / `SENTINEL_PID_FILE` 指向已安装二进制、配置和 pid 文件，`CMD` 必须 `exec` 服务进程（例如 `exec "$SENTINEL_BINARY" serve --config "$SENTINEL_CONFIG"`）；未给 `--start-command` 时脚本自行后台启动 `$BINARY serve --config $CONFIG`，stdout/stderr 追加到 `--log-file`（默认 `<pid-file>.log`）。

### 4.3 实际步骤与脚本行为

1. **预检**：先取得 state-dir 互斥锁；新二进制可执行且 `--version` 成功、新旧 sha256 不同；`sentinel --config ... config check` 通过；记录旧/新版本与 sha256；健康检查旧服务要求 PID 身份匹配当前目标二进制（可 `--skip-pre-health`）；用新二进制记录 `schema status --json`、`config export --format json`、`rules status --json` 到 `<state-dir>/runs/<timestamp>/`（`runs` 目录 0700）。预检失败会输出 ClickHouse 不可达/认证等具体错误（从 `schema status` JSON 的 `clickhouse.error`/stderr 提取）。
2. **停 Sentinel**：`systemctl stop` 或 pidfile `SIGTERM` 并等待退出。pidfile 模式在发信号前校验 `/proc/<pid>/exe` 指向目标二进制且 cmdline 含 `serve`；PID 被复用/指向无关进程时拒绝发信号并以失败退出（不会误杀）。Suricata 与 ClickHouse 不动。
3. **严格备份**：先对已停止服务的 SQLite 做 `PRAGMA wal_checkpoint(TRUNCATE)` 清理可能残留的 `-wal`/`-shm`（避免只读快照检查遇到有 `-wal` 无 `-shm`），再运行新二进制 `backup create --out <backup-dir>/pre-upgrade-<timestamp> [--include-pcap]` 并 `backup verify`。任何失败都会重启旧服务并退出 1，不替换二进制。
4. **保存旧二进制**：复制到 `<state-dir>/previous/<timestamp>/sentinel`（目录 0700，临时文件名用 `mktemp` 随机名），写 `metadata.json` 与 `previous/latest.json`（临时文件 0600 + 原子替换），记录 `schema_before`（SQLite/ClickHouse 迁移版本）；校验保存副本 sha256 等于旧 sha256。
5. **原子安装新二进制**：同目录 `mktemp` 临时文件 + 保留属主/权限（非 root 尽量 `chgrp` 保留属组）+ `fsync` + `rename`；安装后校验 sha256。失败时旧文件保持不动（或清理临时文件）并重启旧服务。
6. **迁移**：执行 `<binary-target> --config <config> migrate`（SQLite + ClickHouse）。成功后运行 `schema status --json` 并把 `schema_after`/`migrations_applied` 更新进 metadata；迁移或随后的 schema 检查失败时回滚旧二进制并重启旧服务（除非 `--no-auto-rollback`）。**0005 清表时序（本版本必需）**：必须在停服务、`sentinel migrate` 成功之后且**首次启动新版本 `sentinel serve` 之前**执行 `TRUNCATE TABLE <db>.compromised_alerts`（见 §7），此时 `alert_responses` 尚为空，启动补扫才能按新口径重判并写 hit。`upgrade.sh` 的步骤 6 与步骤 7 连续执行、没有暂停点，无法在中间手工插入命令；升级本版本需保证清表发生在首次启动前，或启动后按 §7 停服务并同时清空两张表再重启。
7. **启动并等待健康**：启动服务，轮询 `--health-url` 直到 `status=ok` 且 pidfile/systemd `MainPID` 的 `/proc/<pid>/exe` 仍指向目标二进制（pid 死亡或同端口其他实例响应不会被当作健康）或 `--health-timeout`（默认 60s）；pidfile 写入/mkdir/mv 任一步失败会杀掉本次启动的子进程并返回失败。失败默认自动恢复旧二进制 + 重启旧服务并检查旧服务健康。注意新版本首次启动会立即运行失陷判定启动补扫；若旧 `compromised_alerts` 未在启动前清空，补扫会为旧告警写 `alert_responses`，之后不能只清 `compromised_alerts`，需按 §7 停服务并同时清空 `compromised_alerts` 与 `alert_responses` 后重启。
8. **升级后验证**：见第 1 节检查项；`sentinel doctor` 失败默认视为失败并回滚，`--allow-doctor-fail` 只记录，`--skip-doctor` 跳过。`rules status`、`schema status`、`config export` 等命令执行失败属于验证失败（不会因输出为空或跳过而放行），失败时从 JSON/stderr 提取错误详情。验证失败默认回滚，除非 `--no-auto-rollback`（此时保留新二进制/现场并打印可执行的 `scripts/rollback.sh ...` 命令）。
9. **报告**：成功写 `upgrade-<timestamp>.json`（目录/临时文件 0600 原子替换；`ok: true`、checks、backup manifest 摘要、previous binary、sha256/版本），失败也写报告（`ok: false`、`failure`、`rollback.performed/ok/command/error`）并以非零退出。输出同时包含失败项和可执行回滚命令。脚本安装 EXIT/INT/TERM trap：停机后任何未预期失败（备份/save/metadata/替换/迁移/启动/验证/报告写入）都会走重启旧服务或自动回滚路径并尽量写失败报告；自动回滚二次失败（恢复旧二进制失败、重启旧服务失败/不健康）记录在 `rollback.error`。

退出码：`0` 成功；`1` 预检/备份/迁移/启动/验证失败（含自动回滚后仍失败）；`2` 参数或前置条件错误（未做任何修改）。

## 5. 回滚流程（`scripts/rollback.sh`）

### 5.1 应用版本回滚（默认保留升级后的数据）

```sh
sudo scripts/rollback.sh \
  --state-dir /var/lib/sentinel/upgrade \
  --config /etc/sentinel/sentinel.toml \
  --service-mode systemd --unit sentinel \
  --health-url http://127.0.0.1:8080/api/v1/health
```

- 默认读取 `<state-dir>/previous/latest.json`（可用 `--metadata PATH` 指定某次升级的 `metadata.json`），要求路径/state-dir 无 symlink 组件、metadata 是属主为 root/当前用户且非 group/other 可写的普通文件；校验保存的旧二进制存在、属主/权限可信且 sha256 等于元数据；若目标二进制已经是旧 sha256 则报错退出（无可回滚对象）。同时获取 state-dir 互斥锁，被其他升级/回滚占用时立即非零退出。
- **新迁移保护**：升级 metadata 记录 `schema_before`/`schema_after`/`migrations_applied`。若升级期间应用了新 SQLite/ClickHouse 迁移，默认二进制回滚会被拒绝并提示使用 `--restore-backup BUNDLE --force`（或明确知道旧二进制兼容时加 `--force-schema`），避免旧二进制遇到 sqlx `VersionMissing` 等不兼容 schema 风险。旧版本升级脚本生成、缺少 `schema_before/after` 字段的 metadata 无法做这项检测，会按旧行为允许纯二进制回滚，运维需自行确认兼容性。
- 服务参数（`service_mode`/`unit`/`pid-file`/`start-command`/`log-file`/`config`/`binary-target`/`health-url`）未显式给出时取元数据中的值，仍可用命令行覆盖。pidfile 停止前同样校验 `/proc/<pid>/exe` 与目标二进制匹配；健康等待同时校验进程身份。
- 默认**不回滚数据**：只停止服务、原子替换旧二进制、启动并等待健康。SQLite/ClickHouse schema、`config_versions`（保持最新 applied 版本）、规则 `current`、PCAP 文件和 ClickHouse 数据都保留。前提是迁移向前兼容（见第 6 节）。
- 回滚后验证：已安装二进制 sha256/版本等于旧版且不同于被替换的新版、服务进程与健康、`config export` 内容与回滚前一致（配置/applied 版本不丢）、SQLite/ClickHouse schema 版本与行数不低于回滚前（`sessions`/`api_tokens` 过期清理例外；ClickHouse 行数减少按 TTL/merge 允许并记录不触发回滚）、规则 `current` 版本不变、备份 manifest 中 PCAP 文件哈希仍存在（分块计算 sha256）。`rules status`/`schema status`/`config export` 执行失败属于验证失败而非跳过。旧二进制不再提供 `schema status`/`config export` 时，脚本在替换前把当前（新版）二进制临时复制到 run 目录作为检查工具（`mktemp` 随机名，权限 0755，退出时删除），也可用 `--inspect-binary PATH` 指定；确实没有 inspect 工具时才降级为直接读 SQLite，并跳过 ClickHouse 行数和配置内容比对（检查项中明确标注跳过）。
- 回滚报告写 `<state-dir>/rollback-<timestamp>.json`（0600），包含 checks、旧/新 sha256、`restore_backup` 状态与失败原因；失败时保留现场（失败点之后的二进制/数据状态不改回）并以退出码 1 报告。

### 5.2 破坏性迁移后的数据回滚

当新版本包含不向后兼容的 schema/数据变更、必须连同数据恢复时：

```sh
sudo scripts/rollback.sh \
  --state-dir /var/lib/sentinel/upgrade \
  --config /etc/sentinel/sentinel.toml \
  --restore-backup /var/lib/sentinel/upgrade/backups/pre-upgrade-<timestamp> \
  --force \
  --service-mode systemd --unit sentinel \
  --clickhouse-server-dir /var/backups/clickhouse \
  --clickhouse-local-dir /var/backups/clickhouse
```

- `--restore-backup` 必须同时给 `--force`（与 `sentinel backup restore --force` 语义一致：清空并恢复目标 SQLite、active secrets、受管 PCAP、目标 ClickHouse 库）。脚本先停服务，再用支持 `backup restore` 的二进制执行恢复（默认是当前被替换的二进制；旧版本可能尚无 backup CLI，可用 `--restore-binary PATH` 指定），恢复成功后原子换回旧二进制并启动。恢复失败时二进制不替换、服务保持停止并报告现场，避免启动半恢复的数据。
- **restore 模式的替换失败保护**：备份恢复成功但旧二进制原子替换失败时，脚本不会启动当前新二进制（避免新二进制对已恢复的旧数据再执行迁移），而是保持服务停止、保留新二进制/已恢复数据现场，并写失败报告说明；恢复后二进制校验和异常同样保持停止。
- 恢复模式验证以实际 `--restore-backup` bundle 的 `manifest.json` 为准（不是 metadata 里记录的升级前备份）：SQLite/ClickHouse 每表行数等于 manifest（瞬态协调表 `schema_migrations_lock` 除外，它可能因启动时迁移锁检查出现 1 行）、applied 配置版本等于 manifest 的 `applied_version`、备份中的 PCAP 文件哈希存在、`backup restore` 报告 OK。
- 恢复只还原升级前备份里的状态，升级后新增的数据会被覆盖，这是破坏性回滚的预期代价。

## 6. 配置恢复与规则回滚

- **配置恢复**：设置页的配置版本回滚入口与 API（`GET /api/v1/settings/versions*`、`POST /api/v1/settings/rollback`）已移除，保存配置即生效，不再有用户可见的版本历史/差异/回滚界面；后端仍保留 `config_versions` 内部 `applied`/`superseded`/`rejected` 快照与递增序号（供 `serve` 重启恢复、备份 manifest 的 `applied_version`、CLI `config export`/`schema status` 与 drift 校验使用，不对外暴露版本 API）。需要恢复到旧配置时：
  1. 用 `GET /api/v1/settings/export`（或 `sentinel config export`）取得当前生效配置的脱敏 TOML，修改/还原非 secret 配置后通过设置页导入或 `POST /api/v1/settings/import` 入队保存并应用；secret 值需在导入的 secrets 行或 secret store 中提供，当前 active secret 不会自动恢复。热更新字段立即生效，标记 `needs_restart` 的字段需重启 `serve`。
  2. 或在维护窗口用 `sentinel backup restore --force` / `rollback.sh --restore-backup <bundle> --force` 按升级前备份整体恢复（同时恢复 SQLite、active secrets 与该备份的 `applied_version`），见 §5.2 与 `RUNBOOK.md`。
  若恢复的 `[ntp]` 与当前生效配置不同，保存应用（导入路径）会经 `sentinel-control` helper 下发主机（缺失 `[ntp]` 的旧导出使用默认值）；helper 失败则本次 apply 失败（503 `host_control_failed`）并保留当前生效配置、内部记录 `rejected` 行；主机下发成功但随后本地提交失败时会补偿回滚主机 NTP 配置（见 `ADMIN.md` §2.7 与 `KNOWN_ISSUES.md`）；NTP 成功下发不需要重启 `sentinel serve`。若出现 NTP 下发失败/补偿失败/崩溃或重启中断，恢复对齐需先核对主机 drop-in/状态，再用“下发配置到主机”重下当前生效配置，重试失败目标需重新 PATCH/导入后保存应用（不要直接再次 settings/apply，见 `ADMIN.md` §2.7 与 `RUNBOOK.md` §2.1）。升级/回滚二进制不会修改 `config_versions`，升级后当前生效配置保持不变。
- **规则回滚**：`sentinel rules rollback` 把 `current` 符号链接切到最新的其它 `accepted` 版本并更新 `rule_sids` 与 `status.json`（`last_update.status=rolled-back`），Suricata command socket 可用时触发 reload 并检查 stats，不可用（`NotFound`）时记录警告、下次启动生效；失败会切回原版本并记录 error。回滚二进制不修改规则目录。
- 演练覆盖了配置保存/导入、规则回滚与备份恢复路径（见第 8 节）。

## 7. 数据库迁移策略

- **只做向前兼容迁移**：新增列/表、放宽约束、索引/后台重写可以接受；删除列/表、收紧约束、改变列语义属于破坏性变更，必须在该版本附带降级脚本（或明确要求 `rollback.sh --restore-backup <升级前备份> --force`），并在运行手册说明数据损失范围。
- 当前 SQLite 迁移为 `0001_init`–`0010_ai_analysis`（`0005_signature_labels` 创建 `signature_labels`/`signature_label_meta`，`0006_audit_details` 增加审计详情，`0007_suppressions_window` 增加抑制窗口，`0008_behavior_detection` 新增行为冷却/基线表，`0009_watchlist` 新增追踪清单两表，`0010_ai_analysis` 新增告警 AI 研判线程表 `alert_ai_messages`），共 21 张业务表；ClickHouse 为 `0001_schema`–`0005_alert_responses`（`0004_compromised_alerts` 新增主机失陷判定结果表 `compromised_alerts`，`0005_alert_responses` 给 `compromised_alerts` 增加 `evidence`/`evidence_snippet` 列并新建 `alert_responses` 表）。历史例外 `0003_rule_sources_snapshot.sql`（P2 直接重建 `rule_sources`）只对 P1 从未写过的表成立，后续不要照抄。旧二进制不能直接回滚过已应用的 0005–0010 新迁移，默认需按下方说明使用 `--restore-backup`（或确认兼容后显式 `--force-schema`）。
- **升级到 `0005_alert_responses` 的必需清表步骤与时序**：迁移只加列/建表，不回填也不删除旧行；旧口径写入的 `compromised_alerts` 行 `evidence=''`，滚动窗口与启动补扫都会把对应告警当作已有命中而跳过该告警的命中写入（`evidence` 无法修正、旧标记继续展示）。新表 `alert_responses` 默认为空，由失陷判定任务写入，无需手工初始化。
  - **正确顺序（首次升级）**：在停止服务、`sentinel migrate` 成功之后且**尚未首次启动新版本 `sentinel serve`** 之前，手工执行 `TRUNCATE TABLE <db>.compromised_alerts`（例如 `TRUNCATE TABLE sentinel.compromised_alerts`，`<db>` 为 `storage.clickhouse.database`）。此时 `alert_responses` 尚为空，首次启动的 `run_startup_catchup` 才能按新口径重判旧告警并写 hit。
  - **如果已经启动过新版本（启动补扫已运行）**：先停服务，**同时**执行 `TRUNCATE TABLE <db>.compromised_alerts` 与 `TRUNCATE TABLE <db>.alert_responses`，再启动重跑补扫。不能只清 `compromised_alerts`：补扫已为旧告警写入 `alert_responses` 行，之后任务会因 `alert_responses` 已有该告警而整条跳过，旧告警的新命中会永久丢失直到 14 天 response TTL 过期。
- SQLite 迁移后（`migrate` 或启动）会执行版本化签名中文种子导入：`signature_label_meta.seed_imported` 不等于当前 `SEED_VERSION` 时在一个事务内导入新种子并刷新 `source='seed'` 行（新键插入），**不覆盖也不删除** `source='manual'`/`source='import'` 行；标记已是当前版本则跳过。旧库（`seed_imported=1` 或缺失）首次升级会按内嵌种子回填缺失行并刷新已有 `source='seed'` 行，因此被手工删除的种子行会恢复，`manual`/`import` 行不动（详见 `ADMIN.md` §2.4 与 `deploy/labels/README.md`）。升级部署后新增种子自动生效，无需手工导入；`rules update`/`rules rollback` 不触碰映射表。
- 二进制回滚默认依赖 schema 向前兼容：旧二进制面对升级后的 schema 应能继续读写（新增列有默认值/可空、表结构不删除）；不满足时必须使用备份恢复模式。sqlx 0.9 对高于编译期迁移版本的 `_sqlx_migrations` 记录可能返回 `VersionMissing`，因此只要升级 metadata 显示应用了新迁移，`rollback.sh` 默认拒绝纯二进制回滚并要求 `--restore-backup`（或显式 `--force-schema` 确认兼容）。
- 升级/回滚的行数核对对 SQLite 控制面表保持严格（`sessions`/`api_tokens` 过期清理允许减少并记录），对 ClickHouse 事件表只要求表仍存在、schema 版本向前包含；TTL/merge 导致的行数减少（如 `alerts`/`flows`/`sensor_stats` 等在升级窗口内过期合并）记录为允许项，不触发自动回滚。
- `migrate` 默认顺序 SQLite → ClickHouse；ClickHouse 不可用时默认退出 1（升级脚本据此回滚），但 SQLite 可能已经迁移完成，因此 SQLite 迁移必须幂等且不破坏旧版本读取。

### 7.1 一次性数据回填：事件类型「远程访问」与 ET INFO 严重级别（手工执行）

新版写入按 category → tag → `ET REMOTE_ACCESS ` 签名前缀 → MITRE tactic 顺序
分类：`ET REMOTE_ACCESS ` 签名或带 `RemoteAccessTool`（大小写不敏感）tag 在未命中
category/tag 时归为 `remote_access`（界面「远程访问」），并把 `ET INFO ` 开头的
规则 severity 统一写为 `4`。**本次不新增自动 ClickHouse migration**，升级或
`sentinel migrate` 不会改动历史 `alerts` 行。

回填 SQL 在源码仓库中为 `deploy/clickhouse/backfill-et-classification.sql`；发布包
内为 `share/sentinel/clickhouse/backfill-et-classification.sql`，安装后位于
`/usr/share/sentinel/clickhouse/backfill-et-classification.sql`。脚本仅两条幂等
`ALTER TABLE alerts UPDATE ... SETTINGS mutations_sync = 1`：

1. 仅修复历史上 `event_type = 'other'` 且（`signature LIKE 'ET REMOTE_ACCESS %'` 或
   `tags` 中存在大小写不敏感的 `RemoteAccessTool`）的行 → `event_type = 'remote_access'`；
2. `signature LIKE 'ET INFO %'` 且 `severity != 4` 的行 → `severity = 4`。

回填范围说明：

- 第一条限定 `event_type = 'other'`，用于保护既有分类优先级与自定义
  `event_type_map` 覆盖：本次目标历史数据中的相关行均属 `event_type='other'`。
  历史上被 MITRE tactic 归为其他类型、或经自定义 `event_type_map` 归类的行
  **不会自动修改**；`ET REMOTE_ACCESS` 自身的 severity 3 与非 `ET INFO` 规则的
  severity 也不变。运维可先执行以下审计查询，再决定是否手工处理非 `other` 行：

```sql
SELECT event_type, count() AS rows FROM alerts
 WHERE (signature LIKE 'ET REMOTE_ACCESS %'
        OR arrayExists(t -> lower(t) = 'remoteaccesstool', tags))
   AND event_type != 'remote_access'
 GROUP BY event_type ORDER BY event_type;
```

- `mutations_sync = 1` 会同步等待 mutation 完成后再返回；建议在维护窗口或暂停写入
  时执行，并先记录 SQL 注释中的回填前计数、执行后核对回填后计数与审计查询结果。
- 执行方式：SQL 使用未限定表名 `alerts`，必须指向 Sentinel 配置的数据库；口令通过
  交互输入，不进入命令行参数、URL 或 shell 历史。按实际数据库名与用户调整
  `--database` / `--user`（无口令时去掉 `--ask-password`）：

```sh
# 从安装后的发布包（或解包目录/repo 时替换为对应 SQL 路径）执行
clickhouse-client --ask-password --database sentinel --user default --multiquery \
  < /usr/share/sentinel/clickhouse/backfill-et-classification.sql
```

- 预期前后计数（SQL 文件头部/末尾的校验 SELECT 注释可直接复制执行）：
  - 执行前：查询命中 `ET REMOTE_ACCESS %`/`RemoteAccessTool` 的行按
    `event_type` 分组（记其中 `event_type='other'` 的行数为 N1）；查询
    `ET INFO %` 行按 `severity` 分组（记 `severity != 4` 的行数为 N2，通常为
    severity 2/3）。
  - 执行后：`event_type='remote_access'` 行数增加 N1、`event_type='other'`
    行数相应减少 N1；`ET INFO %` 且 `severity=4` 行数增加 N2，`ET INFO %` 且
    `severity != 4` 行数变为 0；SQL 末尾两条校验 SELECT 的
    `remaining_remote_access`、`remaining_et_info` 都必须为 0；告警总行数及
    非目标行不变（`ET REMOTE_ACCESS` 自身 `severity=3` 不被第二条语句修改；
    非 `ET INFO` 的 severity 也不变；已是非 `other` 分类的行不会被覆盖）。
  - 示例（隔离测试库 seed 8 行：ET INFO severity 2、3、4 各 1 行；两条
    `ET REMOTE_ACCESS`/`RemoteAccessTool` 且 `event_type='other'` severity 3；
    一条仅 `ET REMOTE_ACCESS ` 签名（`tags=[]`）且 `event_type='other'`
    severity 3；普通 `ET SCAN` severity 2 1 行；已归为 `network_attack` 的
    `ET REMOTE_ACCESS` severity 3 1 行）：执行前 N1=3、N2=2；执行后
    `remote_access` 3 行（severity 均 3）、3 条 ET INFO 行均为 severity=4、
    `ET SCAN` 仍 `other`/2、已归类的 `network_attack` 行仍为 3；第二次执行
    结果完全相同（幂等）。
  - 回填 SQL 在隔离测试库由 gated 测试
    （`cargo test -p sentinel --test clickhouse_migrate -- --ignored`，需
    `SENTINEL_TEST_CLICKHOUSE=1`）真实执行并核对上述断言，测试结束删除临时库。
- 旧 spool 说明：spool v2 存的是已映射行，升级前写下的旧 v2 文件重放时不会重新
  分类/归一化 severity；若升级时仍可能残留旧 spool，先让 spool 重放完再执行回填
  （或在回填后再执行一次）。spool v1 只有原始 EVE 行，重放时走新分类与
  severity 归一逻辑。

### 7.2 采集模板升级：payload 与 flow 元数据（无 schema 迁移）

- 本版本两个 Suricata 模板与内嵌 `replay.yaml` 新增告警载荷选项（`payload: yes`、
  `payload-printable: yes`、`payload-length: yes`、`payload-buffer-size: 4kb`）与
  `metadata.flow: true`。升级不新增 SQLite/ClickHouse 迁移，但升级后需在每台采集机
  执行 `sudo sentinel --config /etc/sentinel/sentinel.toml capture render` 并重启
  Suricata 才生效（`scripts/upgrade.sh` 只重启 `sentinel.service`，不改 Suricata）；
  重启前新告警不会带 `payload*` 顶层字段，旧告警不会补采。
- 兼容性：旧告警无 payload/flow 字段时详情抽屉显示空态/「无流量统计」；`flows` 表
  仅保留 14 天，超过 14 天的告警无流摘要回退；结构化时间线保留最新 200 条语义
  （旧版本是保留最早 200 条），升级后同一流 >200 条时较早记录被截断。启用载荷后
  `alerts.raw` 随告警保留 180 天，需观察 ClickHouse 存储增长；Base64 `payload`
  不脱敏。回滚二进制不需要数据回滚（仅源码/模板与新字段只增不减）；旧模板渲染的
  配置在回滚后仍兼容。

## 8. 升级/回滚演练

演练脚本 `scripts/upgrade-drill.sh` 使用随机临时目录/端口、随机密码的临时 ClickHouse 容器和临时数据库；不触碰系统 `sentinel` 服务、Suricata 或主库 `sentinel`，退出（成功或失败）时清理自己创建的进程、容器、数据库和临时目录。

准备旧版（main `04f9f9f`）二进制（服务器上不做 git；本地导出源码后 rsync 到服务器独立目录编译）：

```sh
git archive 04f9f9f | tar -x -C <old-source-dir>
rsync -az --delete <old-source-dir>/ <test-host>:<old-source-dir>/
ssh <test-host> 'cd <old-source-dir> && source scripts/lib/env.sh && \
  CARGO_TARGET_DIR=<old-target-dir> cargo build -p sentinel --bin sentinel'
```

运行演练：

```sh
SENTINEL_BIN=target/debug/sentinel \
SENTINEL_OLD_BIN=<old-target-dir>/debug/sentinel \
bash scripts/upgrade-drill.sh
```

演练内容：

1. 用旧版二进制启动临时实例（临时 SQLite/secrets/rules/PCAP、临时 ClickHouse 库、admin 用户、告警/流/PCAP/配置/规则两版等数据），确认健康。
2. 运行 `scripts/upgrade.sh`（pidfile 模式）真实执行严格备份、保存旧二进制、原子替换、`migrate`、启动新版、健康/doctor/数据验证并写报告；核对新旧 sha256 不同、升级前备份 `backup verify` 通过、上一版二进制/metadata 权限与 sha256 正确。
3. 配置保存生效路径：admin 登录 + CSRF，PATCH `syslog_host`/`syslog_port` 后调用 `POST /api/v1/settings/apply`（等价于 WebUI 顶栏保存），验证当前生效配置更新；再通过 `GET /api/v1/settings/export` 导出、修改后导入并保存应用，验证导入配置生效（无版本历史/回滚 API）。
4. 规则回滚路径：`sentinel rules rollback` 从当前版本（2 条规则）切到上一 accepted 版本（1 条规则），验证 `current`/`status.json`/`rule_sids`。
5. 运行 `scripts/rollback.sh` 回滚二进制（默认不回滚数据），验证旧版 sha256/版本生效、健康、内部 applied 记录（`schema status` 的 `applied_config_version`）/数据/规则/PCAP 保留。
6. 再做一次升级，并用 `scripts/rollback.sh --restore-backup <升级前备份> --force` 验证数据恢复分支（恢复 manifest 行数/配置/内部 applied 版本/PCAP 哈希）；结束时清理全部临时资源。

演练实际命令、输出摘要与 sha256 记录见本节下方（由 S9 整理进运行手册/验收报告时保留原始输出）。以下 2026-12-16 演练记录属于历史证据：当时设置页仍提供配置版本回滚 API，相关步骤与输出原样保留，不代表当前行为。

演练记录（2026-12-16，测试服务器独立工作目录 `REMOTE_DIR`；旧版 main `04f9f9f` 导出到 `<old-source-dir>` 并用独立 target 目录 `<old-target-dir>` 编译 debug 二进制，新版为当前分支 debug 二进制）：

- 旧版二进制：sha256 `df1f26da169f4cacce5bb38abbf00094fedefcc93f059d6e313cdc439a4d785c`（`sentinel 0.1.0`）
- 新版二进制：sha256 `58a4a6211526f102fff5f936249a54dd8ebec6ea1463443696d977d5d1f064fe`（`sentinel 0.1.0`）
- 运行命令：
  `SENTINEL_BIN=target/debug/sentinel SENTINEL_OLD_BIN=<old-target-dir>/debug/sentinel bash scripts/upgrade-drill.sh`
- 升级：严格备份 `pre-upgrade-20261216T141241Z` 创建并 `backup verify: OK`；`migrate` 输出 SQLite `applied_before=[1,2,3,4] applied_after=[1,2,3,4] new=[]`、ClickHouse `0001_schema.sql,0002_alert_criticality.sql,0003_rule_sources_snapshot.sql` 无新迁移；metadata 含 `schema_before`/`schema_after`/`migrations_applied`，state-dir 0700、metadata/report 0600；升级报告 `ok=true`，检查项全部 `[ OK ]`（二进制 sha256/版本、服务进程、`config_export` version=1 内容一致、SQLite 15 表、ClickHouse 12 表、PCAP 1 文件哈希、规则 `current=20261216T010000Z`、`doctor` 0 fail）。
- 配置回滚：HTTP API v1 `host=10.10.10.10` → PATCH+apply 生成 v2（`host=10.20.30.40`）→ `POST /api/v1/settings/rollback {"version":1}` 生成 v3（`source_version=1`，状态 applied，`host` 恢复 `10.10.10.10`，v1/v2 为 superseded）。
- 规则回滚：`sentinel rules rollback` 输出 `rolled-back: version=20261216T000000Z rules=1 +0 -0 ~0`（Suricata 未运行警告，下次启动生效），`rules status` 为 `current=20261216T000000Z`、`last_update.status=rolled-back`，`rule_sids` 2→1 行。
- 二进制回滚（默认保留数据）：`rollback.sh` 报告 `ok=true`，已安装旧版 sha256、替换新版 sha256 `58a4...`、服务健康；`config_export` version=3 内容一致、SQLite 15 表/ClickHouse 12 表行数不丢、PCAP 哈希一致、规则 `current` 不变（rollback 报告 `rollback-20261216T141316Z.json`）。
- 元数据保护负向断言：伪造 `migrations_applied` 含 sqlite 新迁移的 metadata 被 rollback 拒绝（“new schema migrations”）；0666 metadata 被拒绝（group/other writable）；symlink metadata 与 symlink state-dir 组件被拒绝；服务与二进制均未被改动。
- `--restore-backup --force`（不同 bundle）：第二次升级生成 metadata 备份 `pre-upgrade-20261216T141323Z`，回滚时显式恢复另一份 bundle `pre-upgrade-20261216T141241Z`；报告 `restore_backup.performed/ok=true`、按实际 bundle manifest 核对 `config_applied_version manifest=1 post=1`（metadata 备份的 applied version 为 3）、SQLite 15 表/ClickHouse 12 表（瞬态 lock 表除外）行数等于 manifest、PCAP 哈希一致，恢复后独立 `config export` 为 version=1（报告 `rollback-20261216T141339Z.json`）。
- 迁移失败自动回滚：包装脚本让 migrate 返回 1 后跑 `upgrade.sh`，脚本非零退出，报告 `ok=false`、`failure` 含 `schema migration failed`、`rollback.performed=true/ok=true`、记录可执行回滚命令，旧二进制恢复且健康。
- 并发锁：另一个进程持有 `<state-dir>/.upgrade-rollback.lock` 时，`upgrade.sh` 与 `rollback.sh` 均被明确拒绝（“another upgrade/rollback…”）且服务/二进制不变。
- pidfile 身份与写失败：伪造 pidfile 指向 `sleep` 进程时升级拒绝发信号（“refusing to signal pid … /proc/<pid>/exe is not …”），`sleep` 未被杀、旧服务仍健康；同一场景不跳过预检时（同端口真实旧服务健康）仍因 PID 身份不匹配判预检失败，不把其他实例的健康响应当作通过；状态目录 `previous` 被占为普通文件时在保存阶段失败并自动重启旧服务（报告 `ok=false`）；pidfile 所在目录只读时启动阶段先拉起子进程再因无法创建临时 pidfile 失败，脚本终止该子进程、自动回滚恢复旧二进制但旧服务同样无法写 pidfile 而保持停止（报告 `rollback.performed=true/ok=false` 且 `rollback.error` 记录原因），无残留子进程。
- fail-open 负向断言：`--inspect-binary` 让 `schema status` 返回 1 时 rollback 报告 `ok=false`、`schema_status`/`clickhouse_rows` 为 `[FAIL]` 并退出非零（旧二进制已安装、旧服务保留）；升级后 watcher 破坏 `rules/status.json` 使 post `rules status` 返回 1 时 upgrade 报告 `ok=false`、`rules_current_version` 为 `[FAIL]`、自动回滚旧二进制并重启旧服务成功。
- restore 模式替换失败：`--restore-binary` 包装脚本在 `backup restore` 成功后把目标目录设为只读，使原子替换失败；rollback 报告 `ok=false`、`restore_backup.performed/ok=true`、`failure` 含 `binary replacement failed`，目标仍是新二进制、服务保持停止、没有启动新二进制处理已恢复旧数据。
- 清理确认：脚本退出后演练创建的临时目录不存在、无残留 sentinel 进程；演练容器已删除；主 ClickHouse `system.databases` 仅有 `INFORMATION_SCHEMA/default/information_schema/sentinel/system`，无 `sentinel_p4_*` 库。

## 9. 限制与已知事项

- 脚本依赖 `python3`（JSON 报告/比对）、`flock`、`mktemp`、`curl`、`sha256sum`、`readlink` 等基础工具；最小化生产镜像需预装这些工具。
- **systemd 模式未在真实 systemd 主机上实测**：本切片演练在测试机使用 pidfile 模式；systemd 路径（`systemctl start/stop/is-active`、`show -p MainPID/ExecStart`、`/proc/<MainPID>/exe` 校验）只做了实现与代码检查，交付前应在目标主机做一次真实 systemd 升级/回滚演练。
- 自动化验证覆盖健康、二进制 sha/版本、doctor、配置导出、SQLite/ClickHouse schema 与行数、规则 `current`、PCAP 文件哈希；**syslog 实际投递/升级后告警与规则流未在自动脚本中端到端验证**，升级后按 PLAN §11.2 人工核对告警/规则/PCAP/syslog。
- `--no-auto-rollback`、`--allow-doctor-fail`、`--skip-doctor`、`--skip-pre-health` 分支有实现但未全部纳入演练脚本的断言；信号中断（SIGINT/SIGTERM）通过 `on_exit` trap 尽量恢复并写报告，演练只覆盖了显式失败注入（迁移失败、保存阶段失败、pidfile 写失败、rollback post-check 失败、restore 后替换失败），未单独自动化“升级进行中向脚本发信号”的时序测试。
- `--restore-backup` 恢复失败/替换失败时保持服务停止并保留现场，需要人工确认后清理或重跑；脚本不会自动启动新二进制处理已恢复的旧数据。
- 无 `inspect` 工具（当前二进制过旧且未传 `--inspect-binary`）时，rollback 降级为直接读 SQLite 并**跳过配置内容比对与 ClickHouse 行数检查**，检查项会标记跳过；有 inspect 工具但其 `schema status`/`config export` 执行失败则视为失败，不会跳过。
- 新迁移保护依赖新版本升级脚本写入的 `schema_before`/`schema_after`/`migrations_applied`；旧 metadata 无此信息时无法检测迁移。`--force-schema` 是显式逃生口，需确认旧二进制能读新 schema。
- `state-dir` 必须受控且 0700（属主 root/当前用户）；`rollback.sh` 信任该目录内 metadata 的 `--start-command` 等字段，权限/属主/symlink 校验不过会拒绝。
- 升级/回滚行数核对：SQLite 控制面表严格不丢；ClickHouse 因 TTL/merge 可能减少行数，记录为允许项不误回滚。
- 备份/旧二进制历史不自动清理；`state-dir` 含升级前备份路径记录和旧二进制，需按保留策略管理权限与磁盘。
- 升级失败自动回滚只恢复二进制并重启旧服务，不自动回滚已完成的 schema 迁移（要求向前兼容）；破坏性迁移需用 `--restore-backup --force` 或 `--force-schema`（仅兼容时）。
- ClickHouse 迁移锁 TTL 为 300 秒且 `serve` 启动时会短暂获取（即使无待应用迁移）。若在服务刚启动、启动迁移尚未释放锁的极小时间窗内立即停服务并升级，新二进制 `migrate` 会等待 60 秒后失败并自动回滚；升级前确认旧服务已稳定运行（或失败后等锁释放重试）。`upgrade-drill.sh` 在连续重启/升级测试间等待迁移锁释放。
- 签名/完整性校验：脚本只比较 sha256 与本地元数据，不验证发布包签名；发布包完整性依赖 tarball `.sha256` sidecar 与包内 `SHA256SUMS`/`manifest.json`（校验流程见 `PACKAGING.md`），当前不提供代码签名/公证。
- 演练使用 debug 二进制（构建更快）；生产升级使用交付包 release 二进制，流程相同。

## 10. 含 WebUI 服务控制与 NTP 下发（sentinel-control）版本的部署

本版本新增 WebUI 管理员「重启 Sentinel」「重载检测规则」按钮与 NTP
状态/下发/重新同步接口，通过 root 侧 socket 激活 helper 执行固定动作（架构、权限
与排障见 `INSTALL.md` §2、`ADMIN.md` §2.7/§8.4 与 `RUNBOOK.md` §2.1）。需要一起
部署的交付物：

- `/etc/systemd/system/sentinel-control.socket`：监听 `/run/sentinel-control/control.sock`，
  `Accept=yes`、`SocketUser=sentinel`、`SocketGroup=sentinel-capture`、
  `SocketMode=0600`，只有 `sentinel` 可连接。
- `/etc/systemd/system/sentinel-control@.service`：socket 激活的 root helper 模板，
  `ExecStart` 指向 `<prefix>/lib/sentinel/scripts/service-control-helper.py`（默认
  `/usr/lib/sentinel/scripts/service-control-helper.py`，按安装前缀重写）；本版本
  的 `ReadWritePaths` 必须包含
  `-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d`
  （`-` 表示目录不存在时忽略），否则 `ProtectSystem=strict` 下 NTP 写入会失败。
- `/usr/lib/sentinel/scripts/service-control-helper.py`：Python 3 脚本，root
  `0755`，只接受六个固定请求：`guard-upgrade`、`restart-sentinel`、
  `reload-suricata`、`ntp-status`、`apply-ntp`、`ntp-resync`；用
  openat/O_NOFOLLOW 逐级打开状态目录并 fstat 校验目录与锁 fd，与
  `upgrade.sh`/`rollback.sh` 共用
  `/var/lib/sentinel/upgrade/.upgrade-rollback.lock` 的非阻塞 `flock`（NTP 动作
  不取升级锁）。`guard-upgrade` 回 `ok` 后等待客户端 `release`（先释放锁再回
  `ok`）或 EOF；`restart-sentinel` 回 `ok` 后等待客户端 `commit`，收到即回第二个
  `ok` 再延迟 2 秒重启（EOF/5 秒超时兜底时无第二个 `ok`）；后端需同步这两个确认
  协议（见 `RUNBOOK.md` §2.1 与后端实现）。NTP 动作为：`ntp-status` 只读返回
  状态 JSON（不加锁）；`apply-ntp`/`ntp-resync` 获取独立 NTP 控制锁
  `/var/lib/sentinel/upgrade/.ntp-control.lock`（被占用回 `busy` 并退出 0），
  `apply-ntp` 写固定的 `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或
  `/etc/chrony/sources.d/sentinel.sources` 并启停/重载服务（失败恢复旧文件与
  `UnitFileState`/`ActiveState`），`ntp-resync` 仅重启 active 同步服务（已安装
  但 inactive 时回 `ntp_no_service: no active NTP service found`，不启动服务）；
  错误码固定为 `ntp_invalid_request`/`ntp_no_service`/`ntp_dir_missing`/
  `ntp_write_failed`/`ntp_service_failed`/`ntp_chrony_include_missing`。helper
  对 `systemctl show`/`timedatectl`/`chronyc` 设 3 秒超时、NTP `systemctl` 变更
  设 15 秒超时（apply 成功最坏约 36 秒、失败回滚最坏约 69 秒，resync 最坏约
  21 秒），既有 restart/reload 的 subprocess 不设超时；Rust 客户端 NTP 状态
  30 秒、apply/resync 90 秒单 deadline。测试钩子
  `SENTINEL_CONTROL_NTP_LOCK` 与 `SENTINEL_CONTROL_NTP_ETC` 等一样仅在
  `SENTINEL_CONTROL_TESTING=1` 时生效。
- NTP 配置目录：`install.sh` 创建 `/etc/systemd/timesyncd.conf.d`（`0755
  root:root`），并在 `/etc/chrony` 已存在且非 symlink 时创建
  `/etc/chrony/sources.d`（`0755 root:root`）；两目录保持为空直到显式下发。
  `/etc/chrony/chrony.conf` 需含有效 `sourcedir /etc/chrony/sources.d` 才能写
  chrony drop-in（chrony 包通常自带）。

`scripts/upgrade.sh` 与 `scripts/rollback.sh` 仍只替换二进制并停/启
`sentinel.service`，**不会**自动安装这两个 unit、更新 helper 或创建 NTP 目录/
drop-in。从旧交付包升级前先备份配置（例如
`sudo cp -a /etc/sentinel/sentinel.toml /etc/sentinel/sentinel.toml.bak.<UTC>`），
旧配置缺少 `[ntp]` 时新版本按默认值加载（向后兼容）；补齐控制通道与 NTP 目录
（保留现有配置、不启动/重启服务、不初始化管理员）：

```sh
# 先按第 4/5 节正常升级或回滚二进制（upgrade.sh/rollback.sh 不改单元与 helper）
# 再用新交付包的 install.sh 补齐 unit/helper 与空 NTP 目录（--no-start 只 enable，不启动服务）
tar -xzf sentinel-<new>-linux-x86_64.tar.gz
sudo bash sentinel-<new>-linux-x86_64/share/sentinel/scripts/install.sh \
    --from sentinel-<new>-linux-x86_64.tar.gz --no-start --no-admin
sudo systemctl daemon-reload
sudo systemctl start sentinel-control.socket
systemctl status sentinel-control.socket --no-pager
stat -c '%a %U:%G %n' /run/sentinel-control /run/sentinel-control/control.sock
ls -ld /etc/systemd/timesyncd.conf.d /etc/chrony/sources.d 2>/dev/null || true
systemctl cat sentinel-control@.service | grep -F 'ReadWritePaths='
```

说明：

- 若刚执行过 `upgrade.sh`，`/usr/bin/sentinel` 已是新二进制；`install.sh --from`
  会安装同一版本二进制并升级配置模板/文档/units/helper（已有配置不覆盖），
  `--no-start` 不会重启正在运行的进程。不要先用 `install.sh` 覆盖 `/usr/bin/sentinel`
  再跑 `upgrade.sh`，否则升级脚本会因新旧二进制相同而拒绝执行。
- 自定义 `--prefix` 时同样用新交付包的 `install.sh --from ... --prefix ... --no-start`，
  不要手工复制模板 unit（其 `ExecStart` 需要按前缀重写并校验）。
- 最小手工等价步骤（默认 `/usr` 前缀）是把新交付包中的
  `share/sentinel/scripts/service-control-helper.py` 安装为
  `/usr/lib/sentinel/scripts/service-control-helper.py`（`root:root` `0755`），把
  `lib/systemd/system/sentinel-control.socket` 与
  `lib/systemd/system/sentinel-control@.service` 安装到
  `/etc/systemd/system/`（`0644`，确认新 `ReadWritePaths`），创建空目录
  `sudo install -d -m 0755 -o root -g root /etc/systemd/timesyncd.conf.d`
  （`/etc/chrony` 已存在时同理创建 `/etc/chrony/sources.d`），再
  `systemctl daemon-reload`、`systemctl enable --now sentinel-control.socket`。
- 更新 unit/helper 并 `daemon-reload` 后无需重启已运行的 `sentinel` 即可使用 NTP
  接口（新 helper 在下次 socket 激活时启动；如仍在使用旧单元/脚本可重启
  `sentinel-control.socket`）。安装不会自动写 NTP drop-in 或改动主机
  时间同步；首次需在设置页“时间同步”标签页点击“下发配置到主机”或在设置中修改/
  确认后 apply，否则主机继续使用发行版默认 NTP（status `managed=false`）。
- 兼容降级：未安装 socket/helper 时，WebUI 服务控制接口（`POST
  /api/v1/system/restart`、`POST /api/v1/system/suricata/reload` 及轮询接口）与 NTP
  下发/重新同步返回 503（`service control channel is not installed`/`unavailable`），
  不会假装成功；旧 helper 不支持 `ntp-status`/`apply-ntp` 时，NTP status 仍返回
  HTTP 200 但降级为 `available=false` 并带错误 message，apply/resync 返回 503
  `host_control_failed`，NTP 配置变更触发的 settings apply 返回 503
  `host_control_failed` 并保留当前生效配置、内部记录 rejected 行；Sentinel 其余功能
  （含不涉及 NTP 的 settings apply）不受影响。手动 `systemctl restart
  sentinel.service`、`systemctl reload suricata.service` 与按 `RUNBOOK.md` §2.1 的
  NTP 手动命令仍可照常使用。旧版二进制不调用新通道，保留已安装的 socket/helper
  无影响。
- 回滚说明：`rollback.sh` 只回滚二进制，不会移除新 unit、helper、NTP 目录或已写入
  的 Sentinel NTP drop-in。回滚到旧版本后旧版 Sentinel 不管理 NTP，drop-in 保留在
  主机上继续生效（由最后一次写入的值决定）；如需清理，由管理员删除两个
  `sentinel` drop-in 并 restart/reload 对应服务，或运行新版 `uninstall.sh`（按
  `INSTALL.md` §4 的受控流程）。设置页配置回滚入口与 API 已移除；若通过导出/导入
  恢复旧配置，导入的 `[ntp]` 与当前生效基线不同时会在保存应用时经 helper 下发
  （见第 6 节）。
- 升级/回滚期间：`upgrade.sh`/`rollback.sh` 持有 `.upgrade-rollback.lock` 时，
  WebUI 服务控制动作会因 helper 返回 `busy` 得到 409（升级/回滚进行中），不会并发
  重启 Sentinel 或 reload Suricata；反过来，WebUI 的 `guard-upgrade`/重载/重启
  持有该锁时，`upgrade.sh`/`rollback.sh` 也会因锁占用立即非零退出。NTP 动作不取
  升级锁，但 `apply-ntp`/`ntp-resync` 使用独立 NTP 控制锁
  `.ntp-control.lock`，API 层由共享 NTP gate 串行化（settings apply 等待，
  系统接口占用时 409 `conflict`/审计 reason `ntp_busy`），5 秒冷却仅对实际调用
  helper 的尝试限流（存在尚未保存生效的配置更改返回 409/读取配置失败 500 不占用
  冷却）；维护窗口内避免同时下发 NTP。维护窗口结束后重试即可。

## 11. 规则源迁移：abuse.ch v2 路径 Auth-Key 与默认源调整

本版本默认规则源列表改为四个（均 enabled）：`et/open`、`abuse.ch/sslbl-cert`、
`abuse.ch/threatfox`、`abuse.ch/urlhaus`。移除默认 `abuse.ch/feodotracker`
（数据集为空：官方 FAQ 说明已空，CSV 头 2026-03-04 仅 5 条）与
`abuse.ch/sslbl-ja3`（`ja3_fingerprints` 头停在 2021-08-03，97 条）；
`feodo-csv` 格式解析器保留供旧配置兼容。旧 URLhaus 导出
（`https://urlhaus.abuse.ch/downloads/rules/`、`/downloads/suricata/`）与旧
ThreatFox `/downloads/` 自 2026-10-21 起返回 HTTP 410，abuse.ch 所有 v2 文件
导出要求 Auth-Key 放在 URL 路径中（`/v2/files/exports/{auth_key}/{file}`）。

客户主界面规则源列表以功能化中文名展示（默认四源、`ipsum`、`local` 与历史兼容源均有对应显示名与说明），规则源行提供到 `/about`（「关于与许可」）的许可与署名入口，不展示上游 URL 与品牌许可长摘要；真实上游来源与许可条款以本文、`docs/THIRD_PARTY.md` 与 `deploy/rules/LICENSES.md` 为准。

### 11.1 哪些配置需要手工迁移

- 配置**未显式写 `[[rules.sources]]`**：直接使用新的四源默认列表（无需改 TOML
  即可获得新默认源；ThreatFox/URLhaus 需要配置 Auth-Key 才会更新）。
- 配置**已显式写 `[[rules.sources]]`**：默认列表不会自动变更，需手工编辑：
  1. 移除 `abuse.ch/feodotracker`、`abuse.ch/sslbl-ja3` 条目（若仍需要，可作为
     自定义源保留，但不再参与默认列表）。
  2. 加入 `abuse.ch/sslbl-cert`（`https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules`，
     `format = "rules"`，无 key，CC0-1.0；不要同时加载旧语法 `sslblacklist.rules`）。
  3. 将 URLhaus/ThreatFox 改为 v2 模板，例如：
     ```toml
     [[rules.sources]]
     name = "abuse.ch/threatfox"
     url = "https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/threatfox_suricata.rules"
     enabled = true
     format = "rules"

     [[rules.sources]]
     name = "abuse.ch/urlhaus"
     url = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules"
     enabled = true
     format = "rules"
     ```
     `{auth_key}` 占位符只能作为完整路径段出现一次；展示与持久化 URL 保留模板
     字面，请求时只在内存展开。旧用法（URL 无占位符、`auth_key` 作为 HTTP
     `Auth-Key` 请求头发送、仅同 origin 保留）仍兼容；旧配置若把 key 直接写进
     URL（无占位符），展示/清洗时会在 path/query 内把已配置 key 字面值替换为
     `***`，而带 `{auth_key}` 模板的 URL 原样保留（不做字面遮盖），应改为占位符。
     查询串含
     `auth/key/token/secret/password/sig` 等敏感参数仍会被拒绝。
  4. 若旧配置显式写了 `rules.check_timeout_ms = 120000`，请改为 `900000`
     （15 分钟，新默认）或删除该键以取默认；120000 在完整默认源集（慢链路下载
     加 `suricata -T`）下不够。
  5. 新增 `rules.reload_timeout_ms`（默认 180000 ms，上限 3600000 ms）：是一次
     reload 周期（reload 命令等待 + `reload_settle_ms` 内 `ruleset-stats` 轮询；
     stats 匹配后的 `ruleset-failed-rules` 读取共用 settle 剩余时间）的总预算，
     旧配置无需改动。旧行为是 180 秒单命令超时加之后 `reload_settle_ms`（默认
     5s）的 settle 窗口；普通快 reload 行为不变，贴近 180 秒的 reload 或显式
     调大 `reload_settle_ms` 的旧配置会稍严格（settle 受总预算剩余截断）。
     合并后数十万条的大规则集若 reload 超过 180 秒，可调高到
     1800000~2400000，并同步评估 `rules.reload_settle_ms` 与 Suricata 内存；
     `rules.check_timeout_ms` 管 `suricata -T`，两者独立。手动回滚
     `sentinel rules rollback` 预算 = `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`；
     规则更新（含更新失败时的自动回滚 `rollback_to`）预算 =
     `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`；下载无单请求
     总超时（连接 30 秒 + 读取空闲 180 秒 + 3 次瞬时网络错误重试）。
- 若部署使用 **settings applied 配置**（SQLite `config_versions` 当前生效快照覆盖
  启动时的 `sentinel.toml`）：只改磁盘 TOML 不会改变当前生效配置，需在 WebUI
  设置页导入 TOML 后点击顶栏「保存」（`POST /api/v1/settings/import` 并自动
  apply）或修改后保存应用，使新的当前生效配置与内部应用快照包含新的
  `rules.sources`。

### 11.2 申请与配置 Auth-Key

1. 在 <https://auth.abuse.ch/> 免费注册并获取 Auth-Key（不要写入仓库、文档或
   发布包；本文件不写值）。
2. 管理员登录 WebUI `/settings` → “规则调度”分组，在每个规则源的“规则源访问密钥”
   密码框中设置新值（write-only：不回显，保留/设置/清除三态），加入待保存队列后
   点击顶栏「保存」（`PATCH /api/v1/settings`，字段 `rule_source_auth_keys`，随后
   自动 apply；规则源变更需重启时会自动重启一次并等待恢复）。
   也可以把 key 写入 secret store 的 `rules.sources.<name>.auth_key`（secret 文件
   由键按 slug 规则转换，布局见 `RUNBOOK.md` §6）。key 不写入生成的 TOML、内部
   应用快照、导出、API、日志、状态文件、manifest 或 ClickHouse，也不回显。
3. `auth_key` 校验：占位符与旧 header 两种模式都拒绝 `{`/`}`（避免与
   `{auth_key}` 占位符混淆）；占位符模式还只允许路径安全字符（ASCII 字母数字与
   `-._~`）并额外拒绝 `.`/`..`（要求作为完整路径段出现）。旧无占位符用法仍按
   原 header 值规则兼容，但旧 header key 若含花括号需更换为不含花括号的值。
4. `rules.sources` 不是热更新字段：apply 响应会列出 `needs_restart`，需重启
   `sentinel serve`（`sudo systemctl restart sentinel.service`）后新 URL/模板与
   Auth-Key 才生效。

### 11.3 行为与验证

- 带 `{auth_key}` 的源未配置 Auth-Key 时配置仍合法，更新时跳过该源：不发网络
  请求、不计入该源连续失败、不触发该源失败告警、不使用 `last_good` 回退，状态为
  `needs_auth_key`（界面状态“需要访问密钥”，消息提示“需要配置访问密钥，请前往 设置 → 规则调度 配置并保存应用。”，API/`status.json`/CLI 同样反映）；
  ET Open 与 SSLBL 证书源仍正常更新。
- 若配置里**只有**带 `{auth_key}` 的源且都没配置 Auth-Key（其他无 key 源被移除
  或禁用），`sentinel rules update` 会失败并保留 last good，消息以
  `no source produced rules: enabled sources require an Auth-Key` 开头，不会静默
  成功；全局失败计数与第三次失败告警照常记录。默认配置仍含 ET Open 与 SSLBL
  证书源，因此默认不会触发这个边界。
- 迁移后核对：`sentinel --config /etc/sentinel/sentinel.toml config check`；
  重启后 `sentinel --config /etc/sentinel/sentinel.toml rules status` 与 `/rules`
  页确认无 `needs_auth_key` 与 410 错误，再按需执行 `sentinel rules update --check`
  和 `sentinel rules update`。
- 上游限制提示：`urlhaus-api`/`threatfox-api` 社区主机导出有每日下载字节限额，
  超限返回 HTTP 429（带 `Retry-After`，重置 00:00 UTC；同一文件每日上限约为
  文件大小 4 倍，含部分下载）；ThreatFox 规则约 29–38 MB、URLhaus 约 58–60 MB
  （第三方报告，未用有效 key 实测），单源响应上限 256 MiB（归档解压 512 MiB、
  单成员 64 MiB、归档数据文件总量 128 MiB）；下载无单请求总超时（连接 30 秒 +
  读取空闲 180 秒 + 3 次瞬时网络错误重试），更新预算
  `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`
  （默认 8 小时；含更新内自动回滚，多源共享预算）、
  手动回滚预算 `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`，
  `rules.check_timeout_ms` 默认 900000（15 分钟，上限 3600000）、`rules.reload_timeout_ms`
  默认 180000（覆盖 reload 命令等待与 settle 内 stats 轮询，
  `reload_settle_ms` 受其剩余预算约束）、`rules.min_rules_ratio`
  默认 0.5（以配置/代码为准）；实测依据与内存评估见 `deploy/rules/README.md`。真实
  下载受慢链路与 429 影响；`rules.max_failed_rules` 默认 0 时若真实
  ThreatFox/URLhaus 含被 `suricata -T` 拒绝的规则会令整轮失败（可按需调高）。
  下载源（`rules` 与 `tar.gz` 内 `.rules`）畸形行跳过并在日志 warning 计数
  （错误文本脱敏），有效规则保留，规则 header 含非 ASCII 跳过；本地
  `rules.overrides_dir` 仍严格解析；空 payload 或全部行畸形仍视为失败并回退
  last good。429 或失败时可能整轮保留 last good，不承诺自动部分更新。
  商业/营利使用可能需要 Spamhaus 付费订阅；
  SSLBL 证书 rules 文件头 `Last updated: 2026-10-21` 而 CSV 更新到 2026-12-02，
  rules 可能滞后约 6 周（原因未核实，已知疑点/风险）。许可与署名要求见
  `deploy/rules/LICENSES.md` 与 `docs/THIRD_PARTY.md`，未经许可不得用数据训练
  AI 模型。

## 12. 可选示例源：手动启用 IPsum（ip-list）

本版本默认规则源仍是四个（`et/open`、`abuse.ch/sslbl-cert`、
`abuse.ch/threatfox`、`abuse.ch/urlhaus`），**没有强制迁移**；IPsum 是可选示例源，
默认不启用。仅当需要额外扫描器/滥用主机 IP 黑名单时按下面步骤手动加入。

1. 在配置 TOML 的 `rules.sources` 中加入条目（源名须唯一，最多允许 1 个
   `ip-list` 源；SID 段 `908000000..=908999999`，上限 1,000,000 条）：
   ```toml
   [[rules.sources]]
   name = "ipsum"
   url = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"
   format = "ip-list"
   enabled = true
   ```
   `levels/3.txt` 为 score ≥ 3（约 2.1 万行/IP，约 300 KB）；`levels/4.txt`
   更严格（约 1 万条），`levels/2.txt` 约 4.4 万条。IPsum 含大量扫描器
   （Censys/Shodan 等），噪声与告警量偏高，建议先观察或选 `levels/4.txt`。
   许可为 The Unlicense（公共领域）；`ip-list` 解析 IPv4 单地址与 CIDR，容忍
   `IP<TAB>score`，IPv6/畸形行宽松跳过并汇总 warn，0 条有效条目按空 payload
   失败并回退 last good，缓存扩展名 `.list`。
2. 应用配置：WebUI 设置页不能直接增删规则源；通过设置页“导入”配置 TOML（确认
   入队后点击顶栏「保存」自动应用），或 CLI 导入 TOML（若使用 settings applied
   配置，只改磁盘 TOML 不生效）。
   `rules.sources` 非热更新，apply 响应/页面会列入 `needs_restart`。
3. 重启 `sentinel serve`（`sudo systemctl restart sentinel.service`）使新源生效。
4. 验证：执行 `sentinel --config /etc/sentinel/sentinel.toml rules update --check`
   与 `rules update` 拉取，再用 `rules status`、`/rules` 页面或
   `/api/v1/rules/sources` 确认出现 `ipsum` 且只读 `format` 为 `ip-list`（规则
   来源面板与设置页展示源类型）。
