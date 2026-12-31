# Sentinel 运维运行手册（RUNBOOK）

本文面向值守/运维人员，提供日常巡检、启停、备份恢复、升级回滚、故障处置、日志
指标排查与清理步骤。管理员配置与安全细节见 `ADMIN.md`，升级完整参数见
`UPGRADE.md`，安装见 `INSTALL.md`，已知限制见 `KNOWN_ISSUES.md`。发布包内文档
在 `/usr/share/doc/sentinel/`，运维脚本在 `/usr/lib/sentinel/scripts/`。

约定：`$CFG=/etc/sentinel/sentinel.toml`，`$STATE=/var/lib/sentinel/upgrade`，
`$BACKUPS=/var/lib/sentinel/upgrade/backups`，`$CH_STAGE=/var/backups/clickhouse`。
示例中的 `<...>` 为占位符，按现场替换；不要将密码写入命令行或持久日志。

## 1. 日常巡检

建议至少每日一次、以及变更/升级后立即执行：

```sh
# 服务与健康
systemctl status sentinel.service --no-pager
curl -fsS http://127.0.0.1:8080/api/v1/health
sudo sentinel --config "$CFG" doctor
sudo sentinel --config "$CFG" sensor status
sudo sentinel --config "$CFG" schema status

# 磁盘、spool、PCAP ring/flows、备份目录
df -h /var/lib/sentinel /var/log/sentinel /var/backups
du -sh /var/lib/sentinel/spool /var/lib/sentinel/pcap /var/lib/sentinel/backups 2>/dev/null
du -sh /var/lib/sentinel/pcap/ring /var/lib/sentinel/pcap/flows 2>/dev/null
curl -fsS -H "Authorization: Bearer <admin-token>" http://127.0.0.1:8080/api/v1/sensor | \
  jq '{pcap, pcap_policy}' 2>/dev/null || true

# 日志（最近错误/告警）
journalctl -u sentinel.service --since "24 hours ago" -p warning --no-pager
journalctl -u suricata.service --since "24 hours ago" -p warning --no-pager | tail -50
```

检查要点：

- `/api/v1/health` 应为 `200` 且 `status=ok`、`storage/schema` 正常；503 时看返回
  的 degraded 组件，并对照 `sensor status`。
- `doctor` 以 **0 fail** 为准；warn 项逐条确认（promiscuous、`rmem_max`、
  `netdev_max_backlog`、目录权限、AF_XDP 回退等）。磁盘低于
  `doctor.min_free_bytes`（默认 10 GiB）为 fail。
- `sensor status` 的告警列表：`disk_high`（`paths.data_dir` 或
  `pcap.flows_dir` 使用率 `>= pcap.disk_high_watermark`，默认 0.80）、
  `clickhouse_unavailable`、`no_events`（10 分钟无事件）、`kernel_drops`、
  `interface_down`、`rule_reload_failed`、`geoip_expired`；关注 spool
  文件/字节、`spool_dropped_non_alert`、`spool_write_failures`、
  `spool_corrupt_files`、`backpressure_count`、`eve_connected`、`eve_lag_ms`。
- 采集与 EVE：`events_total`/`alerts_total`/`flows_total` 随流量增长；Suricata
  侧自身丢事件（日志 `events were dropped due to slow or disconnected socket`）
  Sentinel 无法计数，需同时看 Suricata 日志与 stats。
- 抓包模式与占用：`GET /api/v1/sensor` 的 `pcap_policy`（或 `/sensor` 页面“抓包模式、预算与目录占用”）
  给出运行中 `mode`、`configured_mode`、`restart_required`、`ring_cleanup_enabled`、
  `retention_days`、`disk_high_watermark`、运行中 flows/ring 字节与文件数及预算
  （5 秒短缓存）；`mode=all` 时 60s 留存周期会按年龄、`ring_budget_bytes`、磁盘
  水位清理 `ring_dir` 中最旧 `*.pcap`（每 worker 最新文件与 120 秒内修改文件受
  保护；ring 文件不进 `pcap` 表）。`alerts` 模式不清理 ring 目录（由 Suricata
  `max-files` 轮转，默认 32；8 核推荐 `capture.threads=4` + `ring_max_files=16`，
  单独改 `max-files=16` 会变成 4 GiB），`off` 模式不启动 PCAP 提取/留存。`disks`
  同时采样 data_dir、flows_dir 与解析后的 ring 目录。
- 规则源：`sentinel rules status` 与 `/rules` 页看 `last_update`、
  `consecutive_failures`、`next_retry`、`last_error`。状态 `needs_auth_key`
  （界面状态“需要访问密钥”，消息提示“需要配置访问密钥，请前往 设置 → 规则调度 配置并保存应用。”）表示 `{auth_key}` 模板源未配置 Auth-Key：更新跳过该源，
  不发请求、不计该源失败也不触发该源告警；在“设置 → 规则调度”的“规则源
  访问密钥”配置并 apply 后需重启 Sentinel 服务生效。旧 URLhaus（`/downloads/rules/`、`/downloads/suricata/`）
  与旧 ThreatFox `/downloads/` 自 2026-10-21 起 410，需改用
  `https://.../v2/files/exports/{auth_key}/...` 模板（Auth-Key 在
  <https://auth.abuse.ch/> 免费注册）；出现 HTTP 429 表示超每日下载字节限额
  （带 `Retry-After`，重置 00:00 UTC，同一文件每日上限约为文件大小 4 倍），
  等次日重置或检查调度频率；ThreatFox/URLhaus 因 `min_rules_ratio` 或失败可能
  整轮保留 last good。下载源畸形行跳过并 warning 计数（本地覆盖严格解析），空
  或全畸形仍失败回退；`max_failed_rules` 默认 0 时真实大源若含被 `suricata -T`
  拒绝的规则会整轮失败（可调）；下载无单请求总超时（连接 30 秒 + 读取空闲
  180 秒 + 3 次瞬时网络错误重试，整份重下非断点续传；TLS 证书/非 2xx 不重试），
  更新预算 `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`
  （默认 8 小时）；`serve` 调度每 30 秒复查 `status.json`，手动更新失败写入的
  `next_retry` 早于 daily slot 时会提前重试，更晚的 retry 不推迟 daily slot，
  详见 `deploy/rules/README.md`。
- GeoIP：`sentinel geoip show` 看数据库是否过期（默认 45 天告警）。

## 2. 启动、停止与重启

```sh
sudo systemctl start sentinel.service       # 启动
sudo systemctl stop sentinel.service        # 停止（优雅退出：排空队列/落盘 spool/syslog 6s 预算）
sudo systemctl restart sentinel.service     # 重启
sudo systemctl enable sentinel.service      # 开机自启
sudo systemctl disable --now sentinel.service
```

- 升级/备份脚本只操作 Sentinel，不停止 Suricata 和 ClickHouse。需要停写做严格
  一致性备份时，先 `systemctl stop sentinel`，或安排低写入窗口。
- 重启会重新加载 applied 配置；bootstrap 键（`paths.*`、`bind`、`sqlite.path`、
  `suricata.*` 等）只能在配置文件中修改后重启生效。`rules.sources`（含规则源
  URL、启停与 Auth-Key）不是热更新字段：设置页 apply 后按 `needs_restart` 提示
  重启 `sentinel serve` 才生效；修改配置文件后同样需要重启。Suricata 单元与
  drop-in 修改后执行 `sudo systemctl daemon-reload`。
- `require_auth=false` 仅本地开发使用，生产保持 `true`；`sentinel serve` 启动日志
  会给出 warn 提示。
- 检查运行中配置：`curl -fsS http://127.0.0.1:8080/api/v1/settings`（admin）或
  WebUI“设置”；CLI `config check` 只校验文件，不启动服务。

### 2.1 WebUI 管理员服务控制

WebUI 中管理员（`effective_role=admin`）可见「重启 Sentinel」「重载检测规则」
按钮，调用 `POST /api/v1/system/restart`、
`POST /api/v1/system/suricata/reload` 并用 `GET /api/v1/system/operations/{id}`
轮询结果（`analyst`/`viewer` 不可见且 403）。后端不做 sudo/systemctl，通过
`/run/sentinel-control/control.sock` 请求 root helper：

- 重启：helper 取得升级锁后先回 `ok`，等待后端写入受理审计并发来 `commit`；收到
  `commit` 立即回第二个 `ok`（后端收到后才返回 HTTP 202 并启动 120 秒 watchdog；
  连接关闭或 5 秒超时兜底时没有第二个 `ok`），然后固定等待 2 秒执行
  `systemctl restart sentinel.service`。重启会中断当前 `serve` 进程、SSE 连接与
  正在进行的 HTTP 请求，内存中的登录限速/任务状态/操作记录会丢失；
  SQLite/ClickHouse/spool 落盘数据保留，进程退出前尽量排空队列与 spool。
- 重载检测规则：优先通过 Suricata 命令 socket 执行
  `ruleset-reload-rules`；命令 socket 不可达时回退 helper 的固定命令
  `systemctl reload suricata.service`。规则重载不中断抓包，也**不重新读取
  Suricata 主配置**；修改主配置仍需重启 Suricata。command socket 路径用
  `rules.reload_timeout_ms` 作整体超时（默认 180000 ms，上限 3600000 ms，覆盖
  reload 命令等待与 `reload_settle_ms` 内 stats 轮询）；socket 不可用时的 helper
  回退仍用 180 秒 `COMMAND_TIMEOUT`。大规则集 reload 超过默认 180 秒时会在超时
  后报错，可调高该键（如 1800000~2400000）并确认 Suricata 内存充足，修改后需
  重启 `sentinel serve` 才读取新配置（needs_restart）。
- 控制通道只接受六个固定动作（`guard-upgrade`、`restart-sentinel`、
  `reload-suricata`、`ntp-status`、`apply-ntp`、`ntp-resync`），不改
  `sentinel.service` 的 `NoNewPrivileges`/空 `CapabilityBoundingSet`/
  `ProtectSystem=strict`，也不安装 sudoers。
- NTP 控制接口：`GET /api/v1/system/ntp/status`（仅 admin，含 GET；不写审计、
  不取 NTP gate；helper 失败也返回 200、`available=false` 与净化后的 `message`）、
  `POST /api/v1/system/ntp/apply`（下发当前生效 NTP 配置；存在尚未保存生效的配置
  更改返回 409 `conflict`/reason `pending_changes`；
  helper 失败 503 `host_control_failed`，通道未装/不可达/超时 503
  `unavailable`，helper `busy` 409）、`POST /api/v1/system/ntp/resync`（仅在
  存在活跃同步服务时重启；已安装但 inactive 时 helper 回
  `ntp_no_service: no active NTP service found`，不会启动服务）。两个写接口
  cookie 需 CSRF；与 settings apply 共享进程内 NTP gate：系统接口用 `try_lock`，
  占用时立即 409 `conflict`（message `another NTP operation is in progress; retry
  after it finishes`，审计 `outcome=busy`/`reason=ntp_busy`），settings apply
  等待 gate 并持有到提交完成；helper 的 `apply-ntp`/`ntp-resync` 另有独立 NTP
  文件锁 `/var/lib/sentinel/upgrade/.ntp-control.lock`（被占用回 `busy`，系统 API
  409、settings apply 503 `host_control_failed`），`ntp-status` 不加锁。两个写接口
  另有共享 5 秒冷却（只做限流，429 `rate_limited` + `Retry-After`；仅实际调用
  helper 的尝试写入冷却，`/system/ntp/apply` 存在尚未保存生效的配置更改 409/读取配置失败 500 不写冷却，
  `resync` 无配置读取；gate 冲突 409/已有冷却 429 也不写新冷却），审计
  `system.ntp_apply`/`system.ntp_resync`。超时：Rust NTP 状态 30 秒、apply/resync
  90 秒单 deadline；helper `systemctl show`/`timedatectl`/`chronyc` 3 秒、NTP
  `systemctl` 变更 15 秒（apply 成功最坏约 36 秒、回滚最坏约 69 秒，resync 最坏
  约 21 秒；既有 restart/reload 的 subprocess 无超时）。`apply-ntp`
  只写固定 drop-in `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或
  `/etc/chrony/sources.d/sentinel.sources`；helper 不会在 `/etc` 下自建目录
  （缺失 `ntp_dir_missing`），chrony 还要求 `/etc/chrony/chrony.conf` 含有效
  `sourcedir /etc/chrony/sources.d`（否则 `ntp_chrony_include_missing`）。NTP
  动作不获取升级锁。状态字段与安全提示见 `ADMIN.md` §2.7。

与升级锁的关系：helper 的 `guard-upgrade`/`restart-sentinel`/`reload-suricata` 都
对 `/var/lib/sentinel/upgrade/.upgrade-rollback.lock` 做非阻塞排他 `flock`，与
`upgrade.sh`/`rollback.sh` 共用同一把锁。`guard-upgrade` 回 `ok` 后保持锁，直到
客户端发送 `release`（helper 先关闭锁 fd 再回 `ok`）或断开 EOF（上限 300 秒）；
后端在回退 `reload-suricata` 前应发送 `release` 并等待该 `ok`，确保锁已真正释放。
升级/回滚运行期间 WebUI 服务控制返回 409（helper 回 `busy`）；WebUI 重载/重启持有锁时
升级/回滚也会立即因锁被占用而退出。等待维护窗口结束后重试即可。

手动等效命令（不依赖 helper；以下命令会真实重启服务、重载规则或写入主机 NTP
配置，仅用于授权排障/手动操作）：

```sh
sudo systemctl restart sentinel.service
sudo systemctl reload suricata.service
# 或直接检查 Suricata 命令 socket 的规则重载路径（默认路径见 [suricata].command_socket）
sudo suricatasc -c ruleset-reload-rules

# NTP（systemd-timesyncd）：先备份/确认原配置，再写 Sentinel 风格 drop-in
sudo install -d -m 0755 -o root -g root /etc/systemd/timesyncd.conf.d
sudo tee /etc/systemd/timesyncd.conf.d/sentinel.conf >/dev/null <<'EOF'
[Time]
NTP=ntp.aliyun.com ntp.tencent.com cn.pool.ntp.org time.cloudflare.com
EOF
sudo chmod 0644 /etc/systemd/timesyncd.conf.d/sentinel.conf
sudo systemctl enable --now systemd-timesyncd.service
sudo systemctl restart systemd-timesyncd.service

# 回退 timesyncd：删除 Sentinel drop-in 并恢复发行版默认同步
sudo rm -f /etc/systemd/timesyncd.conf.d/sentinel.conf
sudo systemctl restart systemd-timesyncd.service   # 或 systemctl disable --now systemd-timesyncd.service

# NTP（chrony）：确认 chrony.conf 有 sourcedir /etc/chrony/sources.d 后再写
sudo install -d -m 0755 -o root -g root /etc/chrony/sources.d
sudo tee /etc/chrony/sources.d/sentinel.sources >/dev/null <<'EOF'
server ntp.aliyun.com iburst
server ntp.tencent.com iburst
server cn.pool.ntp.org iburst
server time.cloudflare.com iburst
EOF
sudo chmod 0644 /etc/chrony/sources.d/sentinel.sources
sudo systemctl enable --now chrony.service
sudo systemctl reload-or-restart chrony.service
# 回退 chrony：删除 sentinel.sources 后 reload-or-restart（或 disable --now）
```

排障（只读检查；不要随意向控制 socket 发送动作请求，
`reload-suricata`/`restart-sentinel`/`apply-ntp`/`ntp-resync` 会真实触发规则重载、
服务重启或 NTP 配置写入）：

```sh
# socket 单元与监听文件
systemctl status sentinel-control.socket --no-pager
journalctl -u 'sentinel-control@*' -n 100 --no-pager
stat -c '%a %U:%G %n' /run/sentinel-control /run/sentinel-control/control.sock
ss -xl | grep -F /run/sentinel-control/control.sock || true
# 应看到目录 755 root:root、control.sock 600 sentinel:sentinel-capture

# WebUI 服务控制返回 503：通常表示 helper/socket 未安装或 socket 未启动
systemctl cat sentinel-control.socket sentinel-control@.service
systemctl is-active sentinel-control.socket
ls -l /usr/lib/sentinel/scripts/service-control-helper.py

# NTP 只读检查（status 接口要求 admin 会话 cookie 或 admin write-scope Bearer
# token；只读 token 按 viewer 处理返回 403，无凭据返回 401；status 不写审计）
curl -fsS http://127.0.0.1:8080/api/v1/system/ntp/status \
    -H "Authorization: Bearer ${SENTINEL_ADMIN_TOKEN:?需管理员 write-scope token}"
# 或使用已登录管理员会话 cookie（示例按 curl cookie jar 读取）：
# curl -fsS http://127.0.0.1:8080/api/v1/system/ntp/status \
#     -H "Cookie: sentinel_session=${SENTINEL_SESSION_COOKIE}"
timedatectl timesync-status --no-pager 2>/dev/null || true
timedatectl show -p NTPSynchronized 2>/dev/null || true
timedatectl show-timesync --all 2>/dev/null || true
chronyc tracking 2>/dev/null || true
systemctl status systemd-timesyncd.service chrony.service --no-pager 2>/dev/null || true
ls -ld /etc/systemd/timesyncd.conf.d /etc/chrony/sources.d 2>/dev/null || true
cat /etc/systemd/timesyncd.conf.d/sentinel.conf 2>/dev/null || true
cat /etc/chrony/sources.d/sentinel.sources 2>/dev/null || true
grep -nE '^[[:space:]]*sourcedir[[:space:]]+/etc/chrony/sources\.d([[:space:]]|$)' \
    /etc/chrony/chrony.conf 2>/dev/null || true
systemctl cat systemd-timesyncd.service chrony.service --no-pager 2>/dev/null || true
journalctl -u sentinel.service --since "1 hour ago" --no-pager | grep -i ntp || true
```

常见返回：503 表示控制通道未安装/不可用（缺少 socket/helper 或被停止）或
helper 拒绝命令（看错误码 `host_control_failed`/`unavailable`）；409 表示
存在尚未保存生效的配置更改、另一 NTP 操作占用（`ntp_busy` 或 helper NTP 锁 `busy`）、升级锁/
规则任务/另一控制操作占用；429 表示冷却期未结束（重载完成后 5 秒、重启失败后
10 秒、NTP 写接口共用 5 秒且仅实际调用 helper 的尝试计入，仅限流）；202 表示服务控制动作已受理，NTP 写接口成功
直接返回 200。helper 的 `restart-sentinel` 先回 `ok`，收到
`commit` 后立即回第二个 `ok`，再延迟 2 秒重启服务（连接关闭/超时兜底无第二个
`ok`）；客户端不需要等待 systemctl 完成；systemctl 失败只写 helper 的 journald
（`journalctl -u 'sentinel-control@*'`），重启若在 120 秒监视窗口内未发生，操作
会被标记失败。

NTP 常见错误排查：

- **409 `conflict`**：`POST /api/v1/system/ntp/apply` 遇到尚未保存生效的配置更改
  （reason `pending_changes`，message 提示先应用配置；先保存应用或放弃更改）；另一 NTP 操作正在进行（settings
  apply 或系统 NTP API 持有共享 NTP gate 时，系统接口立即 409，message 含
  `another NTP operation`，审计 `outcome=busy`/`reason=ntp_busy`）；或 helper
  返回 `busy`（独立 NTP 锁 `/var/lib/sentinel/upgrade/.ntp-control.lock` 被占用，
  审计 reason `helper_busy`）。NTP 不取升级锁；cookie 写缺 CSRF 是 403
  `csrf_failed`，不是 409。settings apply 遇到 gate 占用会等待而非 409。
- **429 `rate_limited`**：`apply`/`resync` 共用 5 秒冷却，属于进程内限流，不与
  互斥等价；只有实际调用 helper 的尝试写入冷却（含 helper 失败/`busy`），
  `/system/ntp/apply` 因尚未保存生效的配置更改返回 409、读取配置失败 500 时不写冷却，`resync` 无
  配置读取；gate 占用 409 与已有冷却 429 也不写新冷却。按 `Retry-After` 等待后
  重试。
- **503 `host_control_failed`**：helper 可达但拒绝命令，看 `error.code` 的
  `message` 中的 helper 错误：`ntp_no_service`（未安装/未加载 chrony 与
  systemd-timesyncd，或 unit 不可识别，安装并确认 `systemctl status`，status 接口
  会显示 `available=false`；`ntp-resync` 在检测到已安装但 inactive 的服务时也返回
  该码，detail 为 `no active NTP service found`——它不会启动服务，需先
  `systemctl start`/`enable --now` 或通过 `apply-ntp` 启用）；`ntp_dir_missing`
  （`/etc/systemd/timesyncd.conf.d` 或 `/etc/chrony/sources.d` 不存在或路径组件
  缺失；由 `install.sh` 创建为空目录 `0755 root:root`，helper 不会自建）；
  `ntp_chrony_include_missing`（`/etc/chrony/chrony.conf` 缺少有效
  `sourcedir /etc/chrony/sources.d` 行，注释无效；补上后重试，停用 chrony 路径
  也要求该行）；`ntp_write_failed`（目录/文件是 symlink、非目录、属主非 root、
  目录 group/other 可写、写入/读取失败，或 NTP 控制锁获取/校验失败；按上面
  `ls -ld` / `ls -l` 检查）；`ntp_service_failed`（`systemctl enable/restart/
  reload-or-restart/disable/start/stop` 失败或超时；helper 已尝试恢复旧 drop-in、
  服务之前的 `UnitFileState`/`ActiveState`，且仅原服务 active 时尝试旧配置
  reload/restart；检查 `systemctl status`/journald 与磁盘/unit 状态）；
  `ntp_invalid_request`（协议 JSON/长度/第二行 5 秒超时异常，通常为后端/helper
  版本不匹配）。NTP 配置变更的 settings apply 返回 503 `host_control_failed` 时，
  保留当前生效配置、内部 `config_versions` 记录 rejected 行、desired 回退到上一
  基线；修复主机后按下方“恢复对齐”步骤处理（不要直接再次 settings apply）。
- **settings apply 返回 500 `apply_failed`**：若 NTP 配置已成功下发主机但随后
  SQLite 提交失败，后端会尝试用上一生效 NTP 配置回滚主机并在内部 rejected 行
  记录 `status_message`（无对外版本 API）；检查审计/日志与内部 `config_versions`
  rejected 行的 `status_message` 是否含 `(host NTP rolled back)` 或
  `(host NTP rollback failed)`（后者表示主机仍是被拒绝的新配置、与当前生效配置
  不一致；日志见 `journalctl -u sentinel.service`），并按下方“恢复对齐”步骤处理。
- **恢复对齐（NTP 下发失败/补偿失败/崩溃或重启中断后）**：
  1. 先核对主机：`GET /api/v1/system/ntp/status` 查看状态，并查看
     `/etc/systemd/timesyncd.conf.d/sentinel.conf` 或
     `/etc/chrony/sources.d/sentinel.sources` 的内容。
  2. 在设置页“时间同步”标签页把“下发配置到主机”确认加入队列并点击顶栏「保存」
     （执行 `POST /api/v1/system/ntp/apply`）强制把**当前生效配置**重新下发，使
     主机与当前生效配置对齐。失败后 `fail_apply` 已把 desired 恢复到上一基线，直接
     再次 `POST /api/v1/settings/apply` 因 NTP 无变化不会触碰主机，不能靠它恢复主机。
  3. 若要重试原先失败的目标配置：必须重新 PATCH 或导入该配置后再
     `POST /api/v1/settings/apply`。
  若进程在主机 NTP 下发成功之后、SQLite 提交之前崩溃或被 `POST
  /api/v1/system/restart` 重启，补偿不会执行（`system/restart` 不检查 NTP
  gate），重启后主机 NTP 可能与当前生效配置不一致且无自动对账，同样按上述步骤
  核对后用“下发配置到主机”对齐，或重新 PATCH/导入目标配置后 apply。
- **503 `unavailable`**：控制通道未安装/socket 不可达/读写超时（Rust NTP 状态
  30 秒、apply/resync 90 秒单 deadline；helper 单条 `systemctl show`/
  `timedatectl`/`chronyc` 3 秒、NTP `systemctl` 变更 15 秒；apply 成功最坏约
  36 秒、失败回滚最坏约 69 秒，resync 最坏约 21 秒）；检查
  `sentinel-control.socket`、`/usr/lib/sentinel/scripts/service-control-helper.py`
  与 `journalctl -u 'sentinel-control@*'`，或按 `UPGRADE.md` §10 补齐/更新 helper。
- **状态接口 HTTP 200 但 `available=false`**：可能无受支持 NTP 服务（message
  `no supported NTP service found`）、helper 未安装/超时/旧版不支持
  `ntp-status`（message 含 `service control channel is not installed` 或 helper
  错误）或检测命令失败；按 `message` 与上面只读命令定位。`managed=false` 表示
  没有 Sentinel drop-in（尚未显式下发或配置未变化），看到 `server` 仍可能是发行版
  默认 NTP 源。
- **安全提示**：NTP 无认证，可被伪造/欺骗；只使用可信源，必要时限制 UDP 123
  出向。

## 3. 备份与恢复

### 3.1 前置：ClickHouse 备份暂存目录

ClickHouse 26.8 要求暂存目录位于服务端配置 `backups.allowed_path` 内（另见
仓库内 `deploy/systemd/README.md` 的备份/恢复权限一节，不随发布包分发）。
默认暂存目录 `<data_dir>/backups/clickhouse`（可
用 `--clickhouse-server-dir`/`--clickhouse-local-dir` 分开指定容器内路径与宿主机
路径），需预先存在且：

- ClickHouse 服务用户可写；
- `sentinel` 运行用户可读、可删（备份归档读回、恢复临时 zip 写入 0644 后立即
  删除）。

```xml
<!-- /etc/clickhouse-server/config.d/backups.xml -->
<clickhouse>
  <backups>
    <allowed_path>/var/backups/clickhouse</allowed_path>
  </backups>
</clickhouse>
```

改完重启 ClickHouse 并确认目录权限/ACL。若放在 `/var/backups/clickhouse`，把该
路径传给脚本的 `--clickhouse-server-dir`/`--clickhouse-local-dir` 并确保
`/etc/clickhouse-server` 侧可访问同一路径。

### 3.2 创建与校验备份

推荐低写入窗口或停写 `serve` 时运行严格模式（默认 `consistency=strict`）：

```sh
sudo /usr/lib/sentinel/scripts/backup.sh \
    --config "$CFG" \
    --out /var/backups/sentinel/backup-$(date -u +%Y%m%dT%H%M%SZ) \
    --include-pcap \
    --clickhouse-server-dir "$CH_STAGE" \
    --clickhouse-local-dir "$CH_STAGE"

# 等价手工步骤：
sudo sentinel --config "$CFG" backup create --out <bundle> --include-pcap
sudo sentinel backup verify <bundle>       # 不需要 --config，可离线校验
```

- 包内含 SQLite 在线一致性快照（`VACUUM INTO`）、脱敏配置导出、active secrets
  （明文、`0700`/`0600`）、ClickHouse 原生 `BACKUP` zip、可选提取 PCAP 与
  `manifest.json`（全部文件哈希、SQLite/CH schema/行数/校验和、一致性模式）。
- 严格模式在采集前后校验 SQLite/配置/密钥/PCAP/ClickHouse 元数据无并发变化，
  检测到变化最多重试 3 次后失败；需要不停写在线备份时加
  `--allow-concurrent-writes`（manifest 标 `concurrent`，恢复时 ClickHouse
  逐表精确校验标 `[N/A]`）。
- 备份包目录 `0700`/文件 `0600`；`config export` 与日志不打印 secret。备份输出
  不要覆盖已有非空目录；输出目录应放受控本地盘/加密存储，并限制为 `sentinel`
  可读。备份不加密、不签名。
- 保留策略由运维管理：参考 `UPGRADE.md` 与业务 RPO，清理旧 bundle 时保留足够
  副本并同步更新权限；`upgrade.sh` 的 `previous/` 历史不自动清理。

### 3.3 恢复与恢复演练

```sh
# 先校验备份包（离线亦可）
sudo sentinel backup verify <bundle>

# 恢复到当前目标（目标 SQLite/secrets/PCAP/CH 库非空时需 --force）
sudo /usr/lib/sentinel/scripts/restore.sh \
    --bundle <bundle> \
    --config "$CFG" \
    --clickhouse-server-dir "$CH_STAGE" \
    --clickhouse-local-dir "$CH_STAGE" \
    --force

# 恢复后检查，再启动服务
sudo sentinel --config "$CFG" doctor
sudo sentinel --config "$CFG" schema status
sudo systemctl start sentinel.service
curl -fsS http://127.0.0.1:8080/api/v1/health
```

恢复语义与注意：

- `restore.sh` 先 `backup verify` 再调用 `backup restore`；`--force` 会清空目标
  SQLite 及 sidecar、active/pending secrets 平面文件、受管 `*.pcap.zst` 与
  `tmp/`，并在目标 ClickHouse 库存在表时 `DROP DATABASE` 后重建。危险路径
  （`/`、`..`、symlink、受保护配置根等）会被拒绝。
- applied 配置的**环境字段**（`paths.*`、SQLite 路径、ClickHouse
  url/database/user/spool、PCAP/rules/geoip/server/suricata 路径）会覆盖为目标
  config 的值；行为配置保留备份值；secret 值来自恢复的 active secret，当前
  pending 不恢复。
- 若目标 ClickHouse 实际密码与恢复 secret 不同，先通过设置导入/API 更新 secret
  再启动 `serve`；恢复后生成文件（`run_dir/suricata.yaml`、
  `data_dir/generated/*`）不随包恢复，需 `capture render` 或下次 settings apply
  重新生成。
- 恢复不是跨组件事务；中途失败可能留下部分已恢复数据，按报告失败项处理，必要时
  清理/`--force` 重跑。进程被强杀可能留下暂存目录临时 zip 或目标旁 `.restore-*`
  临时文件（见 §7 清理残留）。

**季度恢复演练（建议步骤）**：

1. 在隔离目录/临时环境准备一份最新备份（或复制现有 bundle），不指向生产配置。
2. 用干净的临时 SQLite/PCAP/secret 目录和临时 ClickHouse 库（或测试容器）按
   `backup verify` → `restore --force` 演练；核对恢复报告全部 `[ OK ]`、SQLite
   表行数、ClickHouse 表行数/校验和、active secret 权限、PCAP 哈希与 `pcap.path`
   重定基结果。
3. 启动临时 `sentinel serve` 冒烟 `/health`、`/alerts`、`/settings`，确认当前生效
   配置与规则 `current` 正确后清理临时资源。
4. 记录演练日期、备份版本/一致性模式、耗时、失败与修复项。仓库的
   `scripts/backup-drill.sh` 是自动化端到端演练脚本（临时 ClickHouse 容器、独立
   库、退出清理，不碰生产服务/主库），仅用于开发/验收环境；生产演练不要直接运行
   或自行隔离到等价环境。

## 4. 升级与回滚

完整参数、验证项与限制见 `UPGRADE.md`；这里给出值守最短路径：

```sh
# 1) 升级（systemd 模式；如需连同 PCAP 备份加 --include-pcap）
sudo /usr/lib/sentinel/scripts/upgrade.sh \
    --new-binary /path/to/sentinel-<new>/bin/sentinel \
    --config "$CFG" --state-dir "$STATE" --backup-dir "$BACKUPS" \
    --include-pcap \
    --clickhouse-server-dir "$CH_STAGE" --clickhouse-local-dir "$CH_STAGE"

# 2) 检查报告
sudo cat "$STATE"/upgrade-*.json | tail -n 40   # ok=true/checks/rollback

# 3) 回滚二进制（默认保留升级后的数据；若升级应用了新迁移会要求恢复备份）
sudo /usr/lib/sentinel/scripts/rollback.sh \
    --state-dir "$STATE" --config "$CFG"

# 4) 破坏性迁移后的数据回滚
sudo /usr/lib/sentinel/scripts/rollback.sh \
    --state-dir "$STATE" --config "$CFG" \
    --restore-backup "$BACKUPS/pre-upgrade-<ts>" --force \
    --clickhouse-server-dir "$CH_STAGE" --clickhouse-local-dir "$CH_STAGE"
```

- 升级脚本自动执行严格备份 + `backup verify`、保存旧二进制/metadata、原子替换、
  `migrate`、健康验证、`doctor` 与数据/配置/规则/PCAP 校验；任一步失败默认自动
  恢复旧二进制并重启旧服务，`--no-auto-rollback` 保留现场并打印可执行回滚命令。
- 升级/回滚互斥锁在 `<state-dir>/.upgrade-rollback.lock`；失败报告写
  `upgrade-<ts>.json`/`rollback-<ts>.json`（0600）。
- 配置恢复：设置页版本历史/回滚入口已移除，修改配置后顶栏保存即生效；需要回退时
  通过 `GET /api/v1/settings/export`（或 UI 导出）取得当前生效配置的脱敏 TOML，
  修改后导入并保存应用，或在维护窗口按备份恢复（§3.3、`UPGRADE.md` §6/§8）；
  规则回滚：`sudo sentinel --config "$CFG" rules rollback`。规则更新/回滚的 reload
  超时由 `rules.reload_timeout_ms` 控制（默认 180000 ms，覆盖 reload 命令等待与
  settle 内 stats 轮询）。手动回滚（`run_rollback`）预算 =
  `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`；规则更新（`run_update`，含更新
  失败时的自动回滚 `rollback_to`）预算 =
  `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`，大规则集
  调高 `reload_timeout_ms` 后两类预算都会自动放宽。若 `rules status` 显示
  reload/stats 超时且旧版本已回滚，先确认 `ruleset-stats` 达到候选条数与
  Suricata 内存，再调高 `rules.reload_timeout_ms` 后重试，不要手改 `current`。
- 迁移只做向前兼容；`migrate` 可单独执行（`--sqlite-only`/`--clickhouse-only`），
  `schema status` 只读核对。旧版 metadata 无 `schema_before/after` 时无法检测
  新迁移，运维需自行确认兼容性。
- 手动/`--no-auto-rollback` 后若已停止服务且需要回退，先确认 `<state-dir>/previous/
  latest.json` 与旧二进制 sha256，再运行 `rollback.sh`；需要连同数据回到升级前时
  用 `--restore-backup <升级前 bundle> --force`。

## 5. 故障场景处置

下表对应仓库内 `docs/FAULT_DRILLS.md`（不随发布包分发）的 7 个实测场景（2026-12-16 在测试服务器实测
全部 PASS；`disk-full` 另有强制降级路径验证）。生产处置以现场证据为准，不把演练
等同于真实 SPAN/Suricata 全链路。

| 场景（对应演练） | 现场迹象 | 处置步骤 | 恢复判据 | 演练证据要点 |
|---|---|---|---|---|
| ClickHouse 不可用（`clickhouse-down`） | `/health` 503 degraded、`/api/v1/sensor` 与 `sensor status` 报 `clickhouse_unavailable`、告警查询 503 `clickhouse is unavailable`、spool 文件增加 | 1) 查 ClickHouse 服务/容器与网络/凭据（不要改 `serve` 凭据，除非确认要改）；2) 保持 Sentinel 运行，writer 会把批次落 spool；3) 重启/修好 CH；4) 观察 `replayed_batches`、spool 清零与 `uniqExact(alert_id)` | CH ping/必需表就绪；`/health` 200；spool `files=0`/`bytes=0`；告警不丢不重 | 停 CH 后 spool 3 文件 14805 字节、恢复后 `replayed_batches=3`、告警 10 条唯一 10；flow/dns/http 逐表等于注入数 |
| 磁盘高水位/满（`disk-full`） | `sensor status`/API `disk_high`、`doctor` disk fail；满盘时 PCAP 提取失败、SQLite `database or disk is full`、`config export` ENOSPC、spool 写失败 | 1) `df -h /var/lib/sentinel /var/lib/sentinel/pcap`；2) 清理旧 PCAP/备份/日志或扩容；3) >=85% 时 PCAP retention 会按投影用量删除最旧 flows `*.pcap.zst`；`pcap.mode=all` 时同时删除最旧且非活跃的 ring `*.pcap`（`pcap_policy`/`/sensor` 可看占用，满盘时确认 `pcap.extraction_failures`/`spool.write_failures`/`retention_failures` 计数）；4) 空间恢复后重启/确认 spool 落盘与 CH 重放 | 使用率低于水位；`disk_high` 消失；`doctor` disk pass；SQLite `PRAGMA integrity_check=ok`；恢复后告警唯一计数一致 | 32 MiB tmpfs 真实填到 85.01%/100%：retention 删除最旧 1 个 2 MiB 文件后 78.89%；满盘时提取失败 1、spool 写失败 1、SQLite 完好；释放后 spool 2 条入库且唯一，重启 CH 后总数 3 唯一 3 |
| spool 积压/背压（`spool-backpressure`） | spool 文件数/字节接近上限；`spool.dropped_non_alert` 增长；`spool.backpressure_count>0`；损坏文件被隔离为 `*.bad` 并计入 `spool.corrupt_files` | 1) 先恢复 ClickHouse 写入（根因优先）；2) 不要手工删除当前 spool 文件（会丢未重放批次）；3) 如需清理 `.bad` 损坏文件先确认已隔离并保留排障记录；4) 观察 `replayed_batches` 与告警唯一性 | spool 排空；告警全部入库且唯一；非告警按策略丢弃有计数 | 满 spool 时旧 flow 文件被逐出、`dropped_non_alert=5`、第 4 条告警触发 `backpressure_count=1`；恢复后告警 6 条唯一 6、`corrupt_files=1` 不影响后续 |
| Suricata 重启/EVE 断开（`suricata-restart`） | `eve_connected` true→false；`last_event_at` 停滞；Suricata 日志断连/丢事件 | 1) 查看 Suricata 服务/日志与 EVE socket 是否存在；2) consumer 会自动重建监听 socket，无需重启 Sentinel（若异常再重启）；3) 重连后确认 `events_total`/`last_event_at` 前进；4) 注意 Suricata 自身慢 socket 丢事件不计数，需查 Suricata 日志 | `eve_connected=true`、`last_event_at` 推进、新告警入库 | 删除 socket+断开后 `eve_connected=false` 并重建；重连 `events_total=8`、`last_event_at` 前进，alerts=4 唯一 4 |
| 服务被 kill/崩溃（`service-kill`） | 进程退出；systemd 重启；`journalctl` 可见异常/启动日志 | 1) 确认退出原因（OOM/信号/崩溃日志）；2) 重启服务；3) 已落 spool 的批次在 CH 恢复后重放；4) 验证 SQLite `PRAGMA integrity_check`、告警唯一计数；5) SIGKILL 会丢尚未落 spool/未提交的内存数据，属于边界 | 服务 healthy、SQLite ok、已提交+已落 spool 不丢不重、新事件继续入库 | SIGKILL 两轮：spool 中 `alerts=4 flows=2` 完好，重启+恢复 CH 后 alerts=11 唯一 11；SIGTERM 优雅退出尾部落盘 3 条并重放至 14 唯一 14 |
| 坏规则候选（`bad-rules`） | 规则更新失败、`last_update.status=failed`、`consecutive_failures` 增长、`sensor status` 报 `rule_reload_failed`；`rules status` 的 `current` 仍指上一 accepted | 1) 看 `rules status --json` 与源 `last_error`，确认是 `suricata -T` 拒绝还是 reload/stats 失败（坏候选会自动回滚，不要手改 `current`）；2) 修上游/源配置或禁用问题源；3) 重新 `rules update`；4) 需要时 `rules rollback` 切回上一 accepted | `current` 可用且 `suricata -T` 通过；`consecutive_failures=0`；`rule_reload_failed` 消失；`rule_updates` 记录成功 | 未知关键字候选被真实 `suricata -T` 拒绝、`current` 保留 V1；reload 拒绝后候选版本被删、`current` 仍 V1；恢复后 rule_sids=3、失败计数清零 |
| SPAN 单方向/单向事件（`span-unidirectional`） | 只有单向 EVE（`pkts_toclient=0`/仅 request）；或 SPAN 镜像配置错误导致流量缺失 | 1) 用 `tcpdump`/Suricata stats 确认 SPAN 双向与 DMZ/内网端口镜像配置；2) 确认 `capture.interface`/promisc；3) Sentinel 对合成单向事件不会崩溃且能入库，但真实 SPAN 需在 P5 环境验证；4) 单向缺失导致检测盲区时修交换机/分光/TAP 配置 | 双向流量可见、事件/告警正常入库、`parse_errors=0` | 合成单向 EVE 10 条：`events_total=10`、alerts=2/flows=2/dns=2/http=2、`parse_errors=0`；真实 SPAN 未验证 |

补充：`disk-full` 演练在无 user namespace/tmpfs 能力时走 DEGRADED fallback
（降低水位触发 `disk_high` + 不可写 spool 权限模拟），只验证 `spool.write_failures`、
进程存活与恢复权限并重启 CH 后最终入库 2 条且唯一，不等价于真实 85%/100%；
完整实测以主路径为准。

## 6. 日志、指标与排障命令

### 6.1 日志

```sh
journalctl -u sentinel.service -f
journalctl -u sentinel.service --since "1 hour ago" | grep -iE "error|warn|panic|failed"
journalctl -u suricata.service --since "1 hour ago" -p warning
journalctl -u 'sentinel-control@*' --since "1 hour ago" --no-pager  # WebUI 重启/重载与 NTP helper 结果
# 临时提高日志级别（不改单元）：编辑 drop-in 或
sudo systemctl set-environment SENTINEL_LOG=debug   # 仅对新启动进程生效，排障后恢复
```

- Sentinel 日志写 stderr → journald；`SENTINEL_LOG`（优先）或 `RUST_LOG` 选择过滤
  级别（默认 `info`）。`/var/log/sentinel/suricata-log/` 是 Suricata 渲染配置/
  `suricata -T` 相关目录，不是 Sentinel 主日志。
- 日志中不会打印 secret/密码/明文 token；如发现请按安全事件处理并检查配置。

### 6.2 指标与查询

- HTTP 探针：`GET /api/v1/health`（公开，2s 预算）、`GET /api/v1/sensor`（需认证，
  窗口 pps、事件延迟、队列/spool、磁盘目标、规则/告警摘要、CH parts/disks 等）、
  `GET /api/v1/dashboard`。
- CLI：`sentinel sensor status --json` 给出口径与告警；`sentinel schema status`
  给 SQLite/ClickHouse schema 与行数；`sentinel config export --format toml` 核实
  applied 配置。
- 应用健康抖动：共享/高负载主机上 `/api/v1/health` 的 2s ClickHouse 探针可能瞬时
  503 degraded，而 `/api/v1/sensor` 与数据面健康；排障时结合
  `sensor status`/`/sensor` 与 ClickHouse 行数，不要仅凭单次 health 503 判死。
- 常用只读 ClickHouse 查询（按实际库名/用户；不要把密码写进命令行，可用
  `--ask-password` 或受保护的客户端配置）：

```sh
clickhouse-client --host 127.0.0.1 --query \
  "SELECT table, sum(rows) AS rows, sum(bytes_on_disk) AS bytes FROM system.parts WHERE active AND database='sentinel' GROUP BY table ORDER BY table"
clickhouse-client --query "SHOW TABLES FROM sentinel"
clickhouse-client --query "SELECT * FROM sentinel.schema_migrations ORDER BY version"
```

### 6.3 排障命令清单

```sh
# 进程/端口/socket
systemctl status sentinel.service suricata.service clickhouse-server.service sentinel-control.socket --no-pager
ss -ltnp | grep -E ':8080|:8123|:9000'
ls -l /run/sentinel/eve.sock /run/suricata/suricata-command.socket 2>/dev/null
ls -l /run/sentinel-control/control.sock 2>/dev/null
stat -c '%a %U:%G %n' /run/sentinel /run/sentinel-control /run/sentinel-control/control.sock /var/lib/sentinel /var/lib/sentinel/pcap /var/lib/sentinel/pcap/flows 2>/dev/null

# 配置/规则/GeoIP/模式
sudo sentinel --config "$CFG" config check
sudo sentinel --config "$CFG" rules status --json
sudo sentinel --config "$CFG" geoip show
sudo sentinel --config "$CFG" schema status --json

# 中文标签映射（SQLite；--json 便于核对原文）
sudo sentinel --config "$CFG" labels list --json
sudo -u sentinel sqlite3 -readonly /var/lib/sentinel/sentinel.db \
  "SELECT id, signature_id, source, signature, label_zh FROM signature_labels WHERE signature_id = 2010935;"
sudo -u sentinel sqlite3 -readonly /var/lib/sentinel/sentinel.db \
  "SELECT key, value FROM signature_label_meta;"

# SQLite 完整性（只读）
sudo -u sentinel sqlite3 -readonly /var/lib/sentinel/sentinel.db 'PRAGMA integrity_check;'
sudo -u sentinel sqlite3 -readonly /var/lib/sentinel/sentinel.db 'SELECT id, action, result, source_ip, details, created_at FROM audit_log ORDER BY created_at DESC, id DESC LIMIT 20;'

# Suricata 规则/捕获
sudo suricata -T -c /run/sentinel/suricata.yaml -S /var/lib/sentinel/rules/current/sentinel.rules

# NTP 只读检查（状态接口需 admin 会话 cookie 或 admin write-scope Bearer token，
# 否则 401/403；timedatectl/chronyc 按实际服务择一）
curl -fsS http://127.0.0.1:8080/api/v1/system/ntp/status \
    -H "Authorization: Bearer ${SENTINEL_ADMIN_TOKEN:?需管理员 write-scope token}"
timedatectl timesync-status --no-pager 2>/dev/null || chronyc tracking 2>/dev/null || true
systemctl status systemd-timesyncd.service chrony.service --no-pager 2>/dev/null || true
cat /etc/systemd/timesyncd.conf.d/sentinel.conf /etc/chrony/sources.d/sentinel.sources 2>/dev/null || true
```

管理员口令重置/用户管理：管理员登录 WebUI 后在“设置 → 用户”页签操作（禁止
禁用/降级自己与最后一个启用的 admin；并发/数据库繁忙冲突返回 409；禁用、改角色、
重新启用、重置口令都会撤销该用户会话与 API token，CLI `user disable` 保留的旧
token 在 HTTP 启用后也会被清除、不会复活；临时口令只显示一次）；服务不可用或需要
初始化首个管理员时使用本机 `sentinel --config "$CFG" user add/reset/passwd/disable`。
用户名要求 1–64 字节、不含空白/控制字符，仅大小写不同的重复名会被拒绝。
审计详情 `details` 为脱敏非敏感 JSON（最多 2048 字节，超限为
`{"truncated":true}`），不含口令/令牌/hash。

告警抑制排查：规则在 SQLite `suppressions`（迁移 0007 起支持 `src_ip`/`dst_ip`/
`cidr`/`port`/`domain` 与 `weekday_mask`/`start_minute`/`end_minute`）；syslog 仅在
live 插入路径外发，只读校验规则：
`sudo -u sentinel sqlite3 -readonly /var/lib/sentinel/sentinel.db 'SELECT match_type, match_value, weekday_mask, start_minute, end_minute, expires_at FROM suppressions ORDER BY created_at DESC;'`。
时间窗按 `rules.timezone`（默认 UTC）计算，跨午夜后半夜按窗口开始日归属；无效
规则行会记 warn 并被刷新循环跳过而不会停服；若启动时整次查询失败会 warn 并禁用
抑制过滤（继续外发，修复 SQLite 后重启）。抑制只过滤 syslog 外发，不改变 ClickHouse
入库、列表/驾驶舱/SSE，列表不标记 suppressed；确认/关闭处置状态仍不过滤外发。
修改规则后最迟 15 秒或重启 `sentinel serve` 生效；排查外发时同时检查
`syslog_sent`/`syslog_dropped` 与收集端日志。

PCAP 全量 ring 排查：确认 `pcap_policy.mode`（运行中）与渲染的
`/run/sentinel/suricata.yaml` 一致（`alerts` 应含 `conditional: alerts`，`all`
不含，`off` 完全没有 `pcap-log` 块；改 mode/ring 字段后需 `POST
/api/v1/settings/apply` 并重启 `sentinel serve`，Suricata 也需加载新渲染配置）。
若 `pcap_policy.restart_required=true` 或 `configured_mode != mode`，说明已 apply
新配置但运行中任务仍按启动时策略运行，需重启 `serve`；此时
`ring_cleanup_enabled` 与 `pcap_policy.mode` 都反映运行中实际值，不会出现
`mode=all` 但 `ring_cleanup_enabled=false` 的组合。切模式后不要手工删正在写入的
最新 ring 文件；如需紧急释放空间，先确认 `pcap_policy.ring_files` 与最新 mtime，
或临时降低 `ring_budget_bytes`/提高水位让 retention 清理较旧文件。
`suricata -T -c <临时渲染 YAML> -l <临时日志目录>` 可验证模板语法，不要在生产
服务运行时覆盖正式配置；若 `suricata -T` 报 `limit less than allowed minimum of
4194304 bytes`，说明 `ring_file_bytes` 低于 Suricata 下限（配置校验会提前拒绝）。
flows/ring 目录读取失败或 symlink/重叠危险路径会在统计与日志中分别记录，二者清理
互不阻塞；如遇 `ring_cleanup_enabled=false` 先核对运行中 mode 是否为 `all`、
`restart_required` 与启动日志/权限。active 保护窗口为 120 秒且每 worker 最新文件
永不删除，因此 ring 占用短时高于预算属于预期；若持续超预算检查 Suricata worker
数/文件大小/预算是否合理。

若 ClickHouse 鉴权失败：核对 `/etc/sentinel/sentinel.toml`（或 settings applied
配置）与 `secrets/active/storage-clickhouse-password`（secret 文件名由键
`storage.clickhouse.password` 按 slug 规则转换，规则源 `auth_key` 的
`rules.sources.<name>.auth_key` 同理）；`sentinel sensor status` 会给出脱敏错误
分类（authentication/connection/schema/timeout/query）。SQLite
`-wal` 缺失 `-shm` 或只有 `-shm` 时会降级回退，不创建 sidecar。

规则源访问密钥排查：在“设置 → 规则调度”的“规则源访问密钥”或 secret store 配置（write-only，
不回显，不写入 TOML/内部应用快照/导出/日志/状态/manifest/ClickHouse）；GET `/api/v1/settings`
只返回 `rule_sources[].auth_key_configured`，URL 保留 `{auth_key}` 模板字面。
配置后需 apply 并重启 `sentinel serve`（`rules.sources` 非热更新），再用
`sentinel rules status`/`/rules` 确认不再是 `needs_auth_key`。占位符模式下 key
须为路径安全字符（ASCII 字母数字与 `-._~`）；若旧配置把 key 直接写在 URL（无
占位符），展示/清洗会在 URL 的 path/query 内用 `***` 替换该已配置字面值（带
`{auth_key}` 模板的 URL 原样保留），应迁移为 `{auth_key}` 模板；URL query
含 `auth/key/token/secret/password/sig` 等敏感参数仍会被拒绝。

### 6.4 告警签名仍显示英文 / 分类未中文

界面对未命中映射的签名和分类按设计回退英文原值，不代表接口失败。排查顺序：

1. **确认原文与 SID**：在告警详情“原始数据”或 `GET /api/v1/alerts/...` 中核对
   `signature_id`、`signature`（大小写、空格、标点）与 `category`。`signature_zh`/
   `category_zh` 为 `null` 表示后端未命中。
2. **查映射表**：用 §6.3 的 `sentinel labels list --json` 或 `sqlite3` 按
   `(signature_id, signature)` 精确查询；核对 `signature_label_meta.seed_imported` 是否
   等于当前种子版本（旧库为 `1`，缺失或旧版本会在启动时自动导入新种子），以及是否是
   `serve` 配置的同一个 SQLite 文件（`storage.sqlite.path` 或 applied 配置）。
   固定句式规则源签名（恶意软件情报、SSL 证书、下载链接、C2、IP 列表）由后端模板
   翻译，无需建行；表里没有行时先确认签名原文是否匹配模板。
3. **补映射**：编辑/新增 TSV 行后在服务上导入（已存在的键必须加 `--overwrite`），或
   直接 `sqlite3` 插入/更新并设 `source='manual'`：

   ```sh
   sudo sentinel --config "$CFG" labels import --file /tmp/labels-add.tsv --overwrite
   ```

   导入前确认 SID 不超过 `u32::MAX`、签名与告警原文完全一致、无控制字符，文件不超过
   4 MiB/10000 行；不覆盖已有键时不加 `--overwrite`。
4. **等待热生效**：`serve` 每 15 秒重读全表，最多 15 秒后新映射生效，无需重启；查看
   日志确认 `sentinel::labels` 记录到变化或读取错误：

   ```sh
   journalctl -u sentinel.service --since "2 minutes ago" | grep -E 'sentinel::labels|signature_labels'
   ```

   若出现 `cannot reload signature_labels`，先排查 SQLite 权限/锁/路径；若 `serve` 未
   运行或 CLI 与 `serve` 使用的配置文件不同，映射不会生效。
5. **分类仍未中文**：`category_zh` 来自内置 `CATEGORY_ZH` 分类表（归一化后匹配），
   常见 ET/local 未收录分类或自定义 classtype 会回退英文，需更新代码字典，不能通过
   `labels` CLI 修改。

常见原因：规则更新后签名原文变化或 SID 被复用（双键任一不匹配即未命中）；规则更新
新增签名尚未收录；误执行 `labels clear` 且表已空（重启不会自动回灌，需显式
`labels import`）；只导入了种子但没有包含目标签名。`rules update`/`rollback` 本身不会
修改映射表。

## 7. 清理残留

正常退出会清理临时资源；异常中断（SIGKILL、断电、满盘）可能留下：

- ClickHouse 备份/恢复暂存目录中的 `sentinel-backup-*`、`sentinel-restore-*`
  临时 zip/目录（确认没有正在运行的备份/恢复后删除）；
- 恢复/升级目标旁的 `.restore-*` 临时文件（`sentinel backup restore` 使用同目录
  随机临时文件，正常失败会清理）；确认无运行进程后删除；
- PCAP 提取 `flows_dir/tmp/` 下残缺文件与半成品（retention 会管理受管文件，手工
  清理前确认归属）；
- 演练/验证脚本残留（仅在测试环境）：`/tmp/sentinel-*`、`sentinel-e2e-run-*`、
  `sentinel-p4-*` 临时目录、匹配 `sentinel_p4_*`/`sentinel_p3_e2e_*` 的测试
  ClickHouse 库、测试进程（`sentinel serve`、`soak_load.py`、`fault_eve.py` 等）。
  清理时先确认不是生产进程/库；测试库只允许匹配固定前缀且不要碰主库 `sentinel`；
  临时容器名如 `sentinel-p4-*` 用 `docker ps -a` 确认后删除；
- 升级留下的旧 `previous/<ts>` 与旧备份 bundle：按保留策略手动清理，保留最近
  可回滚版本；清理后确认 `<state-dir>/previous/latest.json` 仍指向存在的旧二进制。

清理后复跑 `doctor`/`sensor status`/`health` 与 `df -h` 确认恢复。

## 8. 紧急恢复与回滚

按影响面从大到小选择：

1. **服务起不来、升级验证失败**：`upgrade.sh` 默认自动回滚旧二进制并重启；若用
   `--no-auto-rollback` 或自动回滚失败，查看 `<state-dir>/upgrade-<ts>.json` 的
   `failure`/`rollback.error`，手动执行报告给出的
   `scripts/rollback.sh --state-dir ...` 命令（或按 `UPGRADE.md` §5 加
   `--restore-backup ... --force`）。
2. **需要回到升级前数据**：`rollback.sh --restore-backup <bundle> --force` 换回旧
   二进制并恢复数据；恢复失败脚本不启动服务、保留现场，先按报告排障再重试。
3. **配置/规则改坏**：
   - 配置：设置页修改后顶栏保存即生效，失败时保留当前生效配置（失败详情看审计与
     日志）；需要回退时通过导出当前生效配置、修改后导入并保存应用，或按
     `backup restore --force` 恢复备份；若服务无法启动，`sentinel config check`
     定位错误，必要时用 `--config` 指向已知良好文件后启动；
   - 规则：`sentinel rules rollback`；Suricata 未运行时切回后下次启动生效。
4. **数据目录损坏/误删**：停 `sentinel.service`（保持 Suricata/ClickHouse 按需），
   用最近通过 `backup verify` 的 bundle 执行 `restore.sh --force`，核对
   `doctor`/`schema status`/`/health` 后启动。
5. **磁盘满导致无法启动/迁移**：先释放空间（清理旧备份/PCAP/日志或扩容），确认
   spool 可写与 `PRAGMA integrity_check=ok`，再重启服务；必要时 `sentinel migrate`
   幂等补齐迁移。
6. **ClickHouse 损坏/目标库误删**：保持 Sentinel 运行（告警继续落 spool，注意 spool
   上限与磁盘），修复或用 `backup restore --force` 重建 CH 库后再让 spool 重放；
   恢复前确认 spool 未被清空。

任何人工操作前先保留现场证据（`journalctl` 日志、报告 JSON、`schema status`、
`config export` 脱敏输出、备份 bundle），变更后再用 `doctor`/`sensor status`/
`health` 与数据唯一计数确认。

## 9. 容量与稳定性验证

P4 稳定性脚本在开发/验收环境验证过 600s soak 与合成 EVE 容量 smoke（详见仓库内
`docs/STABILITY.md`，不随发布包分发）。源命令如下（在已同步仓库、具备 Rust 工具链、
ClickHouse 可达且能写测试库的环境执行；使用独立测试库前缀，不碰主库）：

```sh
# 600s 缩短版稳定性（实际 P4 验证参数）
SOAK_CH_PASSWORD='<test-ch-password>' \
  SOAK_DURATION_SECONDS=600 SOAK_RATE=50 \
  SOAK_SAMPLE_INTERVAL_SECONDS=10 SOAK_CH_COUNT_INTERVAL_SECONDS=60 \
  SOAK_DRAIN_TIMEOUT_SECONDS=120 \
  bash scripts/soak.sh

# 合成 EVE 容量 smoke（默认 100/500/1000/2500 ev/s × 15s）
SOAK_CH_PASSWORD='<test-ch-password>' bash scripts/perf-smoke.sh

# 离线自检
bash scripts/soak.sh --self-test && bash scripts/perf-smoke.sh --self-test
```

- 脚本需要 `scripts/lib/soak_load.py`、`fixtures/eve/*.jsonl` 等仓库内容；创建
  随机 0700 临时目录、临时配置/用户/token，使用 `sentinel_p4_soak_*` 独立库并在
  退出时 drop/校验删除、清理临时目录。密码来自环境变量并写入 0600 临时文件，
  不进 argv/进程环境；不要用生产库或主库名。
- 报告写 `target/soak/soak-report.json`、`soak-summary.txt`、
  `perf-smoke-report.json`、`perf-smoke-summary.txt`（含采样、内存斜率、逐表
  计数/唯一数、cleanup 结果）。内存判据与 PASS 条件见脚本 `--help` 与
  `docs/STABILITY.md` §6。
- **PLAN 24 小时稳定性尚未跑满**（P4 只跑了 600s 缩短版；P5 自动 smoke 不跑
  24h soak）。验收/目标环境必须在目标硬件 + release 发布二进制上运行完整 24h
  （仓库内 UAT 执行包 `docs/UAT.md` §8.2 的 M2 步骤，不随发布包分发）：

```sh
# 默认 SOAK_DURATION_SECONDS=86400、SOAK_RATE=50
SOAK_CH_PASSWORD='<test-ch-password>' SOAK_REPORT_DIR=target/soak-24h \
  bash scripts/soak.sh
# 同时建议监控/确认：磁盘 24h 用量与日志轮转、CH TTL/merge/磁盘水位、
# SQLite WAL/volume、内存斜率与 VmHWM、queue/spool 峰值、逐表 0 丢失 0 重复、
# 优雅停止与 cleanup。保留 soak-report.json 与摘要，失败项按报告排障后重跑。
```

- **300 Mbps 线速与真实 SPAN/Suricata 解码尚未验证**：`perf-smoke.sh` 的合成 EVE
  事件/s（默认最高 2500 target/2466.67 achieved，探针 10000 target/9600
  achieved）不是网络 Mbps，不能替代 PLAN §8.1。验收/目标环境按仓库内 UAT 执行包
  `docs/UAT.md` §8.1/§8.3（M1 真实 SPAN 5 天、M3 300 Mbps 1 小时，不随发布包
  分发）在带 SPAN/TAP 与真实 Suricata 8 的测试环境执行：

  1. 用 release 二进制与目标规格主机（或等价环境），配置真实 SPAN 双向镜像与
     Suricata 8，确认 `capture`/promisc/接口与规则集；
  2. 按 PLAN §8.1 注入/回放 300 Mbps 流量（真实链路或流量发生器），持续足够长
     时间（M3 判定为 1 小时），期间记录 `kernel_drops`、Suricata stats/丢事件
     日志、Sentinel `events_total`/`alerts_total`/queue/spool、`eve_lag_ms`、
     ClickHouse 写入延迟与磁盘/CPU/内存、PCAP 提取与 ring 压力；
  3. 验证 0 丢失/0 重复或量化丢弃并记录原因，保存测试参数与报告；
  4. 真实 SPAN 单向/双向对照、真实 Suricata 重启/坏规则/reload 行为一并覆盖
     （见仓库内 `docs/FAULT_DRILLS.md` 的未验证项，不随发布包分发）。

- **UAT 自动 smoke**：仓库/验收工具 `scripts/uat-smoke.sh`（不随发布包分发，
  不接入默认 `scripts/ci.sh`）覆盖临时配置/迁移/API/合成 EVE/合成 ring
  PCAP/本地 syslog/临时容器备份演练与清理（a–k），用于验收前的可重复自动检查；
  2026-12-17 对 v1.0.0 发布包的自动实跑结果为 11 步 PASS、0 FAIL、0 SKIP，记录
  见仓库内 `docs/UAT_EVIDENCE.md` 与 `docs/uat-evidence/`（仓库文档，不随发布包
  分发）。自动 smoke 只覆盖功能链路，不等价真实 SPAN、24h soak、300 Mbps、真实
  root systemd 或真实规则更新/回滚；执行方式与判定见 `docs/UAT.md` §5/§8。

- 验收前还应在目标硬件用 release 二进制重跑 `soak.sh`/`perf-smoke.sh`（合成回归
  仅作参考），并在真实 systemd 主机做一次安装/升级/回滚演练（见
  `KNOWN_ISSUES.md` 与 UAT M4）。
