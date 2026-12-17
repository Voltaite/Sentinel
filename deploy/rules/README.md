# 规则目录与本地覆盖

`sentinel rules` 按 `docs/PLAN.md` §6.3 管理四个固定源（ET Open、
Feodo Tracker、URLhaus、SSLBL JA3）。这个目录是模板和说明，不是运行时目录；
运行时路径由配置决定：

| 配置 | 默认 | 内容 |
|---|---|---|
| `rules.rules_dir` | `/var/lib/sentinel/rules` | `versions/`、`current` 符号链接、`status.json` |
| `rules.sources_dir` | `/var/lib/sentinel/rules/sources` | 每个源最后一次成功的原始下载 + `.json` 条件请求状态 |
| `rules.staging_dir` | `/var/lib/sentinel/rules/staging` | 单次更新的临时目录，结束即删 |
| `rules.overrides_dir` | `/etc/sentinel/rules/overrides` | 本目录的 `*.conf` 与本地 `*.rules` |

部署时：

```sh
sudo install -d /etc/sentinel/rules/overrides
sudo install -m 0644 deploy/rules/overrides/*.conf /etc/sentinel/rules/overrides/
```

## 覆盖文件

三个文件在每次更新（包括回滚后的下一次更新）都会重新读取：

- `disable.conf`：选择器命中即删除。选择器写法：
  - `2030000`：单个 SID
  - `2000000-2799999`：闭区间
  - `source:et/open`：整个源
  - `re:emerging-policy`：对完整规则文本做正则
- `enable.conf`：同样的选择器，在 disable 之后应用，命中即保留；
  不能恢复上游已经注释掉的规则。
- `modify.conf`：`<选择器> <key>=<value>`，支持 `action`、`rev`、`msg`、
  `classtype`。修改后的规则会重新渲染，其余选项保持不变。

## 本地自定义规则

把 `*.rules` 放进 `overrides_dir`（例如 `local.rules`），文件里是标准
Suricata 规则。来源名记为 `local`，进入同一个候选集，因此同样要过
`suricata -T`、reload 和失败回滚。本地规则 SID 必须 >= 1,000,000，建议用
9,000,000-9,999,999，避开 ET 的 2,000,000-2,799,999。

## 目录布局与回滚

```text
/var/lib/sentinel/rules/
├── current -> versions/20261214T031512Z
├── status.json                  # sentinel rules status 的数据源
├── sources/                     # 条件请求缓存
├── staging/                     # 临时目录
└── versions/
    ├── 20261214T031512Z/
    │   ├── sentinel.rules       # 合并后、覆盖已应用的规则
    │   ├── manifest.json        # 源哈希、条数、覆盖报告
    │   └── rules.jsonl          # rule_sids 快照，回滚时写回
    └── 20261213T031508Z/
```

`current` 是相对符号链接，用 `rename(2)` 原子替换。`suricata.yaml` 的
`default-rule-path` 指向 `<rules_dir>/current`，`rule-files` 只列
`sentinel.rules`。Suricata 收到 `ruleset-reload-rules` 后重新打开这个路径，
自然读到新版本。

保留最近 `rules.max_versions`（默认 5）个版本，按 manifest 的 `created_at`
排序取最新；缺少 `manifest.json` 或 `sentinel.rules` 的半成品目录会在
prune 时清掉。`sentinel rules rollback` 切到按 `created_at` 最新的非当前
accepted 版本并 reload；reload 失败或失败规则超阈值会切回原版本。

## 命令

```sh
sentinel rules update --check     # 只下载、解析、算 +N -N ~N，不动 current
sentinel rules update             # 下载 -> 校验 -> 切换 -> reload -> 读回 stats
sentinel rules status [--json]
sentinel rules rollback
sentinel rules list-sources [--json]
```

`rules update` 需要能访问 Suricata 命令 socket（`suricata.command_socket`）。
socket 不存在时视为 Suricata 未运行：新版本照常落盘并切换，下次启动生效；
命令失败则回滚。生产上 sentinel 进程与 Suricata 的用户/组要有 socket 访问权限。

## 源缓存与接受顺序

每个源在 `rules.sources_dir` 下有两份 payload：

- `*.last_download`（实现里是 `<slug>.download.<ext>`）：最近一次下载并解析
  成功的原始内容，供 diff 和诊断；
- `*.last_good`（`<slug>.good.<ext>`）：最后一次被接受、Suricata 正在使用的
  内容，条件请求和失败回退只认它。

版本 manifest 的 `accepted` 在旧文件里按 true 处理（历史版本当时都通过过
检查），新写入为 false；只有切换、reload 和 `ruleset-stats` 条数检查全部
通过后才置 true，并同时置 `verified=true`。reload 失败或失败规则超阈值时，
候选版本目录会被删除，`current` 指回上一 accepted 版本；如果切换回旧版本
本身失败，候选会保留并报错，避免 `current` 悬空。

Suricata 没运行时更新仍会安装新版本，但 manifest 保持
`accepted=false, verified=false`，状态提示等待验证；下一次 unchanged 更新
或 `serve` 启动会读 `ruleset-stats` 补验证并补标 accepted。

`rules.min_rules_ratio`（默认 0.5）拒绝比上一 accepted 版本小太多的候选；
上游合法大幅缩水时用 `sentinel rules update --force` 跳过该检查。

`rules update` 和 `rules rollback` 会用 `<rules_dir>/.lock` 互斥，CLI 与
`serve` 调度不会同时切换/删除版本；每次更新/回滚有总时间预算，超时记为
失败并释放锁。`rule_sids` 的 upsert 与删除旧 SID 在同一个 SQLite 事务内
完成。`--check` 不取锁、不改任何文件（包括损坏的源状态文件只 warn 不重命名）。

## Auth-Key

`[[rules.sources]]` 的 `auth_key` 作为 `Auth-Key` 请求头发送，不写进 URL。
状态文件、manifest、ClickHouse 和 `--json` 里的 URL 会去掉 query；URL 本身
带 `?auth-key=`/`?api_key=` 之类参数会在更新时直接报错，提示改用
`auth_key`。HTTP 重定向手动跟随：目标必须是 https（除非
`rules.allow_insecure_http = true`），拒绝回环/私有/链路本地地址（域名会
先解析再校验）；只有同 scheme+host+port 才保留 `Auth-Key`。配置的
`auth_key` 不会被 `Config` 序列化写回。

## 许可与分发

- `et/open`（ET Open）：**混合许可**，部分规则为 GPLv2、部分为 BSD，逐条
  以规则文件头部为准；UI 规则源页显示“BSD/GPLv2 混合”。上游规则包内的
  许可文件在解包时被忽略，分发含规则包的介质时必须从上游归档中附带
  `LICENSE`/许可说明原文（见 `deploy/rules/LICENSES.md`）。
- `abuse.ch/feodotracker`、`abuse.ch/sslbl-ja3`（Feodo Tracker、SSLBL JA3）：
  CC0-1.0（abuse.ch Terms of Use §3.4，商业与非商业均可使用）。
- `abuse.ch/urlhaus`（URLhaus）：按 abuse.ch Terms of Use
  （<https://abuse.ch/terms-of-use/>）使用，**不是 CC0-1.0**；§3 为公平使用
  原则，§4.1 规定商业/营利使用可能需要付费订阅，具体以 abuse.ch 条款为准。
- 本地 `local.rules`：由部署方自行负责其许可与来源。

## 上游可用性

abuse.ch 自 2026-10-21 起对文件导出要求 Auth-Key，旧的 URLhaus 导出返回
410。默认 URL 保留旧地址，源被标记失败并继续使用 last good；拿到 key 后
把 key 填在 `[[rules.sources]]` 的 `auth_key`（作为 `Auth-Key` 头发送），
不要拼进 URL。
`abuse.ch/feodotracker` 的 CSV 导出仍可用，Sentinel 将其转换为
`alert ip` 规则（SID 从 907000000 起，按 IP 排序稳定分配）。
