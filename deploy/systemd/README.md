# Sentinel systemd 单元草案

P1 只提供单元文件，不提供安装脚本（安装、打包属于 P4）。这里的路径与
`docs/PLAN.md` §11.1 的目录约定一致：

| 路径 | 用途 |
|---|---|
| `/usr/bin/sentinel` | 单二进制（API + 嵌入的 WebUI） |
| `/etc/sentinel/sentinel.toml` | 主配置（见 `config/sentinel.example.toml`） |
| `/etc/sentinel/environment` | 可选环境变量文件（当前用于 ClickHouse 密码） |
| `/var/lib/sentinel` | SQLite、spool、PCAP |
| `/var/log/sentinel` | 日志 |
| `/run/sentinel` | EVE socket、pid 文件 |

## 文件

- `sentinel.service`：Sentinel 主服务。
- `suricata.service.d/sentinel.conf`：Suricata 的 resource drop-in。
- `clickhouse-server.service.d/sentinel.conf`：ClickHouse 的 resource drop-in。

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
sudo useradd --system --no-create-home --shell /usr/sbin/nologin sentinel
sudo install -d -o sentinel -g sentinel -m 0750 /var/lib/sentinel /var/log/sentinel /run/sentinel
sudo install -d -m 0750 /etc/sentinel
sudo install -m 0640 -o root -g sentinel config/sentinel.example.toml /etc/sentinel/sentinel.toml
# 可选：ClickHouse 密码走环境文件
printf 'SENTINEL_CLICKHOUSE_PASSWORD=%s\n' 'change-me' | sudo tee /etc/sentinel/environment >/dev/null
sudo chmod 0600 /etc/sentinel/environment
```

`sentinel.service` 里的 `EnvironmentFile=-/etc/sentinel/environment` 带 `-`，
文件不存在时启动不会失败；P1 的二进制尚未读取这个变量，接密码属于 P2。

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
- secret 从 `EnvironmentFile` 迁到 `LoadCredential=` / keyring（P2，见
  `sentinel.service` 内注释和 `docs/PLAN.md` §6.11）。
- `sentinel` 用户和目录由安装脚本创建（P4）。
- `ProtectSystem=strict` 下如需写入 `/etc/sentinel`（配置 apply），P3 的写
  配置功能要单独列 `ReadWritePaths`。
