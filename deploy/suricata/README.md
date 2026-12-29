# Suricata 采集配置

Sentinel 不启动 Suricata：生产由打包的 `suricata.service` 直接运行，主机上的
`suricata.yaml` 由 `sentinel capture render` 从这里的模板和 `sentinel.toml`
渲染（模板编译进二进制，安装后不依赖源码树）。开发/测试机用
`scripts/suricata-dev.sh` 调用同一个命令，起一个带 pidfile 的前台守护进程，
不碰 systemd，也不改 sysctl。

## 文件

| 路径 | 用途 |
|---|---|
| `suricata-af-packet.yaml.tmpl` | AF_PACKET 引擎模板（所有 Linux 都支持） |
| `suricata-af-xdp.yaml.tmpl` | AF_XDP 模板（驱动/构建支持时优先） |
| `rules/sentinel.rules` | 开发用规则占位，只含 9000101 冒烟规则；`sentinel rules update` 成功后被 `deploy/rules/current` 取代 |

占位符由 `sentinel capture render` 替换，值来自 `sentinel.toml`；命令行可以
临时覆盖（dev 脚本就是这么做的）：

| 占位符 | 对应配置 | 渲染默认 |
|---|---|---|
| `{{interface}}` | `capture.interface` 或 `sensor.interface` | `lo` |
| `{{threads}}` | `capture.threads` | `2`（代码默认；8 核部署推荐 `4`） |
| `{{disable_promisc}}` | `capture.promisc`（取反） | `no`（即开启 promisc） |
| `{{eve_socket}}` | `suricata.eve_socket` | `/run/sentinel/eve.sock` |
| `{{command_socket}}` | `suricata.command_socket` | `/var/run/suricata/suricata-command.socket` |
| `{{ring_dir}}` | `pcap.ring_dir`，未设置时 `capture.ring_dir` | `/var/lib/sentinel/pcap/ring` |
| `{{rule_dir}}` | `rules.rules_dir` 下的 `current` | `<rules.rules_dir>/current` |
| `{{log_dir}}` | `paths.log_dir` 下的 `suricata-log` | `<paths.log_dir>/suricata-log` |
| `{{stats_interval}}` | 渲染参数 `--stats-interval` | `10` |
| `{{home_net}}` | `sensor.home_net` | 逗号分隔的三个 RFC 1918 网段 |
| `{{pcap_log_block}}` | `pcap.mode`/`ring_dir`/`ring_file_bytes`/`ring_max_files` | 按有效模式生成 `pcap-log` 输出块或省略 |

`default-log-dir` 指向 `paths.log_dir` 下的 `suricata-log`，渲染时会创建该目录
（Suricata 在目录不存在时拒绝启动）；`suricata -T` 校验时会再用 `-l` 指到 staging
下临时目录，非 root 用户也能写。

`HOME_NET` 用 `sensor.home_net` 拼成逗号分隔字符串；渲染出的值带双引号，
含 `"`、`\` 的路径会被转义。模板里出现未知占位符时渲染直接失败，避免生成
半成品 YAML。

## 渲染命令

```sh
# 生产：写 paths.run_dir/suricata.yaml
sudo sentinel --config /etc/sentinel/sentinel.toml capture render

# 指定输出和引擎
sentinel capture render --out /tmp/suricata.yaml --engine af-packet

# 临时覆盖抓包参数（dev 脚本用它；--ring-dir 覆盖解析后的 pcap ring 目录）
sentinel capture render --out /tmp/s.yaml --threads 3 --promisc no \
    --ring-dir /tmp/ring --rule-dir /tmp/rules
```

`--engine auto` 跟随 `capture.mode`：`af-xdp` 渲染 AF_XDP 模板，其余（含
`auto`）渲染 AF_PACKET 模板，因为 `auto` 的降级终点就是 AF_PACKET。渲染先写
同目录临时文件再 `rename(2)`，Suricata 不会读到写了一半的配置。命令最后打印
`rendered <path>` 以及生效的 `eve_socket=`、`command_socket=`、`ring_dir=`
三行，脚本据此拿到实际路径。

## 引擎选择

- `--mode af-packet`：直接用 AF_PACKET 模板。
- `--mode af-xdp`：只用 AF_XDP；起不来就报错退出（不会静默降级）。
- `--mode auto`（默认）：先用 AF_XDP 模板启动；若进程没起来，或起来但没
  创建任何抓包 worker（例如 `lo` 没有可用队列，日志会说
  `using: 0 thread(s)`），自动换 AF_PACKET。`lo` 上落到 AF_PACKET 是预期
  结果。

这只是开发辅助：固定网卡队列、驱动绑定、网卡 offload 等生产调优仍由
`docs/PLAN.md` §5 的主机准备负责。

## AF_PACKET 环形缓冲与丢包

AF_PACKET 模板的 `af-packet` 段显式设置：

```yaml
    buffer-size: 33554432
    ring-size: 16384
    block-size: 1048576
```

- `buffer-size` 只是抓包 socket 的 `SO_RCVBUF`，**不**决定 mmap 环形缓冲大小。
- 包 ring 由 `ring-size`（每线程包数）与 `block-size`（每块字节数）决定。
  `ring-size` 未设置时 Suricata 按 `max-pending-packets * 2 / threads` 推导：
  默认 `max-pending-packets=1024`，8 线程只剩 256 包/线程，只够一个 1 MiB 块；
  持续流量下 ring 饱和会导致内核丢包（44.160 实测约 3.5%）。
- 模板固定 `ring-size: 16384`，按 ~1600 字节帧约 26 MiB/worker（8 worker 约
  208 MiB），给突发流量留足缓冲。
- AF_XDP 模板没有 `af-packet` 段，也没有 `ring-size` 项，无需同步。

部署或升级模板后重新 `sentinel capture render` 并重启 Suricata，再用
`suricata --dump-config` 核对生效值：

```sh
sudo suricata --dump-config -c /run/sentinel/suricata.yaml \
    | grep '^af-packet\.0\.ring-size'
# 期望：af-packet.0.ring-size = 16384
```

`-c` 指向实际加载的渲染配置（默认路径 `/run/sentinel/suricata.yaml`；部署路径
不同时按主机实际路径传）。

模板的 `vars` 除了 `HOME_NET`/`EXTERNAL_NET`，还定义 ET Open 规则会用到的
`HTTP_SERVERS`、`SMTP_SERVERS`、`SQL_SERVERS`、`DNS_SERVERS`、
`TELNET_SERVERS` 和 `ORACLE_PORTS`/`SSH_PORTS`。缺一个变量，Suricata 会在启动时
直接拒绝整份规则集（`Variable "..." is not defined`）。

## 开发机用法

```sh
# 起采集（抓包参数默认来自 config/sentinel.toml 或内置默认值：lo / 2 线程 / promisc；8 核部署推荐 threads = 4）
sudo scripts/suricata-dev.sh start

# 只覆盖本次运行的抓包参数
sudo scripts/suricata-dev.sh start --threads 3 --promisc no

# 生成一条命中 9000101 的本地流量
scripts/suricata-dev.sh smoke

# 看状态、停
scripts/suricata-dev.sh status
sudo scripts/suricata-dev.sh stop
```

脚本不再自己用 `sed` 拼模板：它调用 `sentinel capture render`，只把自己检查
的路径（EVE socket、命令 socket、日志、pid、规则目录）固定成 dev 默认值。
抓包参数（interface/threads/promisc/ring）不传就由 `[capture]`/`[sensor]`
决定；`SENTINEL_CONFIG` 指定要读的配置文件，`SENTINEL_BIN` 指定二进制。

进程的日志写在 `/var/log/sentinel/suricata.log`，脚本自己的启动输出在
`/var/log/sentinel/suricata-dev.out`。

EVE 走 `unix_stream`。**Suricata 8 在这里是客户端**：它连接
`suricata.eve_socket` 指向的、已经有人在监听的 UNIX socket，socket 不存在时
持续重试（日志里的 `logopenfile: Error connecting to socket ... (will keep
trying)`）。因此先起 `sentinel serve`（它负责创建并监听 socket），再起
Suricata 也可以反过来——Suricata 会等 Sentinel 出现。`sentinel` 退出时会
删除 socket，Suricata 继续重试，不会丢配置。

`{{pcap_log_block}}` 按 `[pcap]` 的有效模式渲染（显式 `mode` 优先；旧配置
`enabled=false` → `off`、`full_capture_ring=true` → `all`、否则 `alerts`）：

- `mode = "alerts"`：保留 `conditional: alerts`，只在告警时写 ring 目录；
- `mode = "all"`：去掉 `conditional: alerts`，全流量写入 ring 目录，Sentinel 的
  留存任务（仅 `all` 模式）按 `retention_days`/`ring_budget_bytes`/磁盘水位清理旧
  文件；当前每个 worker 最新的文件与 120 秒内修改过的文件受保护不删；
- `mode = "off"`：模板不渲染 `pcap-log` 输出块，Suricata 不写 ring，Sentinel 也
  不启动提取与留存任务。

`mode: multi` 下一个 worker 一个文件，文件名取 `sentinel-alert-%n-%t.pcap`：
`%n` 是 worker 编号、`%t` 是文件开始的 Unix 时间戳。ring buffer 模式下 `%n` 和
`%t` 都允许（只有 `%i`，即线程 id，会被拒绝）；把 worker 编号放进文件名，
多个 worker 在同一秒开始写时也不会互相覆盖/截断。`limit` 取
`pcap.ring_file_bytes`（按字节渲染，Suricata 8 最小 4 MiB / 4194304），
`max-files` 取 `pcap.ring_max_files`（代码默认 32）；代码默认 `capture.threads=2`
时 128 MiB × 32 × 2 worker = 8 GiB；8 核部署推荐 `capture.threads=4` +
`ring_max_files=16`，即 128 MiB × 16 × 4 worker = 8 GiB，两种配置都与
`pcap.ring_budget_bytes` 默认值 8 GiB 一致。配置校验要求
`ring_file_bytes * ring_max_files <= ring_budget_bytes`，`ring_file_bytes >= 4 MiB`。
`suricata -T` 校验三种模式渲染后的 YAML 均需可加载（`off` 模式不含 `pcap-log`）。

EVE 类型包含 `alert/flow/http/dns/tls/anomaly/stats`。Suricata 8 的 EVE
`anomaly` 默认 `anomaly.types` 只有 `applayer: yes`（源码 `ANOMALY_DEFAULTS`），
只写裸 `- anomaly` 不会输出 decode/stream 异常。两个模板都在 `anomaly` 下显式
开启三种类型：

```yaml
        - anomaly:
            enabled: yes
            types:
              decode: yes
              stream: yes
              applayer: yes
```

如果现场不想接收某一类异常，可在这里把对应类型改为 `no`（或去掉该类型）；这
决定 Suricata 是否写 EVE。Sentinel 侧的接收开关、忽略列表与去重/限流在
`[anomaly]` 配置里：默认仅接收 `applayer`（`decode`/`stream` 开关默认关闭，模板
仍显式输出三类，被过滤的事件计入 `anomaly_filtered_total`），默认忽略 8 项高噪声
应用层事件，每分钟上限默认 20 条；修改需重启 `serve`。

Suricata 8 裸 `- tls`
本来就会输出基础证书字段（`subject`/`issuerdn`/`subjectaltname`，无证书流为
`tls:{}`）；SNI/version/fingerprint/serial/notbefore/notafter 需要 `tls` 下的
`extended: yes`，JA3/JA3S/JA4 还需要顶层 `app-layer.protocols.tls` 打开
`ja3-fingerprints: yes` / `ja4-fingerprints: yes`（SAN 不依赖 `extended` 或指纹
开关）：

```yaml
app-layer:
  protocols:
    tls:
      enabled: yes
      ja3-fingerprints: yes
      ja4-fingerprints: yes

outputs:
  - eve-log:
      types:
        - tls:
            extended: yes
```

规则 metadata 必须嵌在 alert 类型里面（模板同时开启告警载荷与流元数据）：

```yaml
      types:
        - alert:
            metadata:
              rule:
                metadata: yes
              flow: true
            payload: yes
            payload-printable: yes
            payload-length: yes
            payload-buffer-size: 4kb
```

eve-log 顶层的 `metadata` 是“是否输出顶层 metadata”的布尔开关，把
`metadata: {rule: ...}` 放在顶层会被静默忽略；嵌套正确后 `attack_target`、
`tag`、`cve`、`mitre_*`、`confidence` 才会出现在 `alert.metadata` 里，否则
富化列会一直是空的。

### 告警载荷与流元数据

- `payload: yes` / `payload-printable: yes` / `payload-length: yes` 输出触发规则的
  **单报文**载荷：Suricata 8 实测 `payload`（Base64）、`payload_printable`（有损可读
  文本，非可打印字节为 `.`）与 `payload_length` 位于 alert 记录**顶层**（不在
  `alert` 子对象内）。`payload-buffer-size: 4kb` 限制单报文输出，实测最多 4095 字节，
  `payload_length` 为截断后实际长度。不是整条会话，也不开启 HTTP body。
- `metadata.flow: true` 与 `rule.metadata` 并存。Suricata 8.0.9 实测 alert 顶层
  `flow` 对象无论该选项与否都会输出，含 `pkts_toserver`/`pkts_toclient`/
  `bytes_toserver`/`bytes_toclient`/`start` 与流端点 `src_ip`/`dest_ip`/`src_port`/
  `dest_port`（无 `state`/`end`）；保留该开关对齐配置意图。
- 修改/升级模板后需重新 `sudo sentinel --config /etc/sentinel/sentinel.toml capture render`
  并重启 Suricata 才对新告警生效；旧渲染结果不会自动更新。可在临时目录用
  `suricata -T -c /tmp/.../rendered.yaml -l /tmp/.../log` 校验渲染后的 YAML（两个
  引擎模板均需可加载；不要覆盖运行中的 `/run/sentinel/suricata.yaml`）。
  `crates/sentinel/assets/replay.yaml` 同步开启相同 alert 选项用于回放。

`scripts/suricata-dev.sh` 用 `sudo` 以 root 起 Suricata。`sentinel-capture`
组权限模型只在 systemd 路径验证过（见 `deploy/systemd/README.md`）；dev 脚本
没有验证非 root Suricata 的组权限。

EVE socket 的属组由代码落地：`sentinel serve` 绑定后 `set_permissions 0660`
并尝试 `chown` 到 `suricata.socket_group`（默认 `sentinel-capture`）。组不
存在时只 warn，不改属主，dev 机上可以照常以当前用户跑通。
