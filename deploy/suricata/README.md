# Suricata 采集配置

Sentinel 不启动 Suricata：生产由打包的 `suricata.service` 直接运行，主机上的
`suricata.yaml` 由这里的模板渲染。开发/测试机用 `scripts/suricata-dev.sh`
渲染同一份模板并起一个带 pidfile 的前台守护进程，不碰 systemd，也不改 sysctl。

## 文件

| 路径 | 用途 |
|---|---|
| `suricata-af-packet.yaml.tmpl` | AF_PACKET 引擎模板（所有 Linux 都支持） |
| `suricata-af-xdp.yaml.tmpl` | AF_XDP 模板（驱动/构建支持时优先） |
| `rules/sentinel.rules` | 开发用规则占位，只含 9000101 冒烟规则；`sentinel rules update` 成功后被 `deploy/rules/current` 取代 |

模板里的占位符。**当前 dev 脚本用同名 CLI 参数渲染（默认值与 `[capture]`
对齐）；它不读 `sentinel.toml`，生产渲染属于后续切片。** 下表列出参数与
配置中对应字段：

| 占位符 | 对应配置 | 默认 |
|---|---|---|
| `{{interface}}` | `capture.interface` 或 `sensor.interface` | `lo` |
| `{{threads}}` | `capture.threads` | `2` |
| `{{disable_promisc}}` | `capture.promisc`（取反） | `no`（即开启 promisc） |
| `{{eve_socket}}` | `suricata.eve_socket` | `/run/sentinel/eve.sock` |
| `{{command_socket}}` | `suricata.command_socket` | `/var/run/suricata/suricata-command.socket`（dev 脚本默认 `/run/sentinel/suricata-command.sock`） |
| `{{ring_dir}}` | `capture.ring_dir` | `/var/lib/sentinel/pcap/ring` |
| `{{log_dir}}` | `paths.log_dir` | `/var/log/sentinel` |
| `{{rule_dir}}` | `rules.rules_dir` 下的 `current` | `deploy/rules/current`（首次更新前回退到 `deploy/suricata/rules` 占位） |
| `{{stats_interval}}` | EVE `stats` 间隔（秒） | `10` |
| `{{home_net}}` | `sensor.home_net` | `[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]` |

`HOME_NET` 不再是硬编码：dev 脚本用 `--home-net '10.0.0.0/8,...'` 渲染，
生产渲染时应把 `sensor.home_net` 的列表拼成同样的逗号分隔字符串。

## 引擎选择

- `--mode af-packet`：直接用 AF_PACKET 模板。
- `--mode af-xdp`：只用 AF_XDP；起不来就报错退出（不会静默降级）。
- `--mode auto`（默认）：先用 AF_XDP 模板启动；若进程没起来，或起来但没
  创建任何抓包 worker（例如 `lo` 没有可用队列，日志会说
  `using: 0 thread(s)`），自动换 AF_PACKET。`lo` 上落到 AF_PACKET 是预期
  结果。

这只是开发辅助：固定网卡队列、驱动绑定、网卡 offload 等生产调优仍由
`docs/PLAN.md` §5 的主机准备负责。

模板的 `vars` 除了 `HOME_NET`/`EXTERNAL_NET`，还定义 ET Open 规则会用到的
`HTTP_SERVERS`、`SMTP_SERVERS`、`SQL_SERVERS`、`DNS_SERVERS`、
`TELNET_SERVERS` 和 `ORACLE_PORTS`/`SSH_PORTS`。缺一个变量，Suricata 会在启动时
直接拒绝整份规则集（`Variable "..." is not defined`）。

## 开发机用法

```sh
# 起采集（默认 lo / auto / 2 线程 / promisc）
sudo scripts/suricata-dev.sh start

# 生成一条命中 9000101 的本地流量
scripts/suricata-dev.sh smoke

# 看状态、停
scripts/suricata-dev.sh status
sudo scripts/suricata-dev.sh stop
```

进程的日志写在 `{{log_dir}}/suricata.log`，脚本自己的启动输出在
`{{log_dir}}/suricata-dev.out`。

EVE 走 `unix_stream`。**Suricata 8 在这里是客户端**：它连接
`suricata.eve_socket` 指向的、已经有人在监听的 UNIX socket，socket 不存在时
持续重试（日志里的 `logopenfile: Error connecting to socket ... (will keep
trying)`）。因此先起 `sentinel serve`（它负责创建并监听 socket），再起
Suricata 也可以反过来——Suricata 会等 Sentinel 出现。`sentinel` 退出时会
删除 socket，Suricata 继续重试，不会丢配置。

`pcap-log` 用 `conditional: alerts` 只在告警时写 ring 目录，`mode: multi`
下一个 worker 一个文件，文件名取 `sentinel-alert-%n-%t.pcap`：`%n` 是
worker 编号、`%t` 是文件开始的 Unix 时间戳。ring buffer 模式下 `%n` 和
`%t` 都允许（只有 `%i`，即线程 id，会被拒绝）；把 worker 编号放进文件名，
多个 worker 在同一秒开始写时也不会互相覆盖/截断。容量按 PLAN §6.1 的预算：
`limit: 128 MiB`、`max-files: 32`，即 2 个 worker 约 8 GiB 上限，而不是旧
模板的 256 MiB × 2000。

EVE 类型包含 `alert/flow/http/dns/tls/anomaly/stats`。规则 metadata 必须嵌
在 alert 类型里面：

```yaml
      types:
        - alert:
            metadata:
              rule:
                metadata: yes
```

eve-log 顶层的 `metadata` 是“是否输出顶层 metadata”的布尔开关，把
`metadata: {rule: ...}` 放在顶层会被静默忽略；嵌套正确后 `attack_target`、
`tag`、`cve`、`mitre_*`、`confidence` 才会出现在 `alert.metadata` 里，否则
富化列会一直是空的。

`scripts/suricata-dev.sh` 用 `sudo` 以 root 起 Suricata。`sentinel-capture`
组权限模型只在 systemd 路径验证过（见 `deploy/systemd/README.md`）；dev 脚本
没有验证非 root Suricata 的组权限。
