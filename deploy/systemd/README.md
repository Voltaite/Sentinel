# Sentinel systemd 单元草案

P1/P2 只提供单元文件，不提供安装脚本（安装、打包属于 P4）。这里的路径与
`docs/PLAN.md` §11.1 的目录约定一致：

| 路径 | 用途 |
|---|---|
| `/usr/bin/sentinel` | 单二进制（API + 嵌入的 WebUI） |
| `/etc/sentinel/sentinel.toml` | 主配置（见 `config/sentinel.example.toml`） |
| `/var/lib/sentinel` | SQLite、spool、PCAP |
| `/var/log/sentinel` | 日志 |
| `/run/sentinel` | EVE socket、pid 文件 |

ClickHouse 密码写在 TOML 的 `storage.clickhouse.password`。代码当前**不读**
`SENTINEL_CLICKHOUSE_PASSWORD` 或 `/etc/sentinel/environment`；systemd
credential 化属于后续阶段（见 `docs/PLAN.md` §6.11）。

## 文件

- `sentinel.service`：Sentinel 主服务。
- `suricata.service.d/sentinel.conf`：Suricata 的 resource drop-in。
- `clickhouse-server.service.d/sentinel.conf`：ClickHouse 的 resource drop-in。

## 抓包权限方案

抓包在 Suricata，Sentinel 不再需要 `CAP_NET_RAW` / `CAP_NET_ADMIN`（单元里
已移除）。两边通过专用组 `sentinel-capture` 共享两处路径：

| 路径 | 属主/权限 | 说明 |
|---|---|---|
| `/run/sentinel` | `sentinel:sentinel-capture` `0750` | Suricata 需要穿过目录访问 socket |
| EVE socket | `sentinel:sentinel-capture` `0660` | `sentinel serve` 绑定后设 `0660` 并 `chown` 到 `suricata.socket_group`（默认 `sentinel-capture`） |
| `/var/lib/sentinel/pcap/ring` | `sentinel:sentinel-capture` `0770` | Suricata 写 PCAP（非 root 时需要组写） |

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

## 安装

```sh
sudo install -D -m 0644 deploy/systemd/sentinel.service /etc/systemd/system/sentinel.service
sudo install -D -m 0644 deploy/systemd/clickhouse-server.service.d/sentinel.conf \
    /etc/systemd/system/clickhouse-server.service.d/sentinel.conf
sudo install -D -m 0644 deploy/systemd/suricata.service.d/sentinel.conf \
    /etc/systemd/system/suricata.service.d/sentinel.conf
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel.service
```

`install -D` 会创建 `*.service.d` 目录。改完单元或 drop-in 后同样需要
`systemctl daemon-reload`。

## 首次启动前

```sh
sudo groupadd --system sentinel-capture
sudo useradd --system --no-create-home --shell /usr/sbin/nologin sentinel
sudo install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel /var/log/sentinel
sudo install -d -o sentinel -g sentinel-capture -m 0750 /run/sentinel
sudo install -d -o sentinel -g sentinel-capture -m 0770 /var/lib/sentinel/pcap/ring
sudo install -d -o root -g sentinel-capture -m 0750 /etc/sentinel
sudo install -o root -g sentinel-capture -m 0640 \
    config/sentinel.example.toml /etc/sentinel/sentinel.toml
# ClickHouse 密码写进 TOML（文件组读权限已足够）：
#   [storage.clickhouse]
#   password = "..."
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

## 未完成（后续阶段）

- 安装脚本与打包（P4）。
- secret 从 TOML 迁到 `LoadCredential=` / keyring（后续阶段，见
  `sentinel.service` 内注释和 `docs/PLAN.md` §6.11）。
- `sentinel` 用户、组和目录由安装脚本创建（P4）。
- `ProtectSystem=strict` 下如需写入 `/etc/sentinel`（配置 apply），P3 的写
  配置功能要单独列 `ReadWritePaths`。
- `[auth]`（会话/token/Argon2）与 `[syslog]` 只有配置和校验，中间件/发送器
  在下一片。
