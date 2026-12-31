# 规则目录与本地覆盖

`sentinel rules` 按 `docs/PLAN.md` §6.3 管理规则源。默认四个源（仅在配置未显式
写 `[[rules.sources]]` 时生效，均为 enabled）：

| 源名 | URL | format | 说明 |
|---|---|---|---|
| `et/open` | `https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz` | `tar.gz` | 无 key；ET Open 每日更新 |
| `abuse.ch/sslbl-cert` | `https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules` | `rules` | 无 key；CC0-1.0；Suricata ≥4.1.0 `tls_cert_fingerprint` 语法 |
| `abuse.ch/threatfox` | `https://threatfox-api.abuse.ch/v2/files/exports/{auth_key}/threatfox_suricata.rules` | `rules` | URL 路径 Auth-Key；abuse.ch Terms |
| `abuse.ch/urlhaus` | `https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/urlhaus_ids_suricata.rules` | `rules` | URL 路径 Auth-Key；abuse.ch Terms |

`config/sentinel.example.toml` 在上述四源之后还显式列出 5 个持续更新的源
（`enabled = true`；`default_rule_sources()` 默认四源不变，仅未写
`[[rules.sources]]` 时生效）：

| 源名 | URL | format | 说明 |
|---|---|---|---|
| `pawpatrules` | `https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz` | `tar.gz` | CC BY-NC-SA 4.0（站点原文；含非商用限制）；扩展检测规则 |
| `the-hunters-ledger/open` | `https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules` | `rules` | CC-BY-4.0；需要 Suricata ≥8.0.0；威胁活动检测规则 |
| `offseq/mirage` | `https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz` | `tar.gz` | CC-BY-4.0；需要 Suricata ≥8.0.0；攻击者情报规则 |
| `ipfire/dbl` | `https://dbl.ipfire.org/lists/suricata.tar.gz` | `tar.gz` | CC-BY-SA-4.0；恶意域名拦截规则 |
| `julioliraup/antiphishing` | `https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz` | `tar.gz` | GPL-3.0；钓鱼站点拦截规则 |

`abuse.ch/feodotracker` 与 `abuse.ch/sslbl-ja3` 已从默认列表移除（原因见“上游
可用性”）；`feodo-csv` 格式解析器保留供旧配置兼容，自定义源仍可用。这个目录是
模板和说明，不是运行时目录；运行时路径由配置决定：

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

## 可选示例源：IPsum（ip-list）

默认四个源保持不变；IPsum 是可选示例源，**默认不启用**，需在配置中显式加入
`[[rules.sources]]` 并设 `enabled = true` 才会拉取。示例 URL 为
`https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt`
（score ≥ 3，约 2.1 万行/IP，约 300 KB）；`levels/4.txt` 更严格（约 1 万条），
`levels/2.txt` 约 4.4 万条。`config/sentinel.example.toml` 已附注释形式的示例。

```toml
[[rules.sources]]
name = "ipsum"
url = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt"
format = "ip-list"
enabled = true
```

- `format = "ip-list"`（serde kebab-case）解析 IPv4 列表，缓存扩展名为 `.list`。
  配置校验强制最多允许 **1 个** `ip-list` 源，避免多个 ip-list 源共用同一 SID
  段；SID 段为 `908000000..=908999999`，上限 1,000,000 条，
  `sid = 908000000 + index`。该段不保留给其他格式源或本地规则，若它们占用
  相同 SID，更新时先按候选顺序去重并保留先出现者（内容不同记 warning），
  `find_sid_conflicts` 仅作为兜底检查。
- 解析规则：逐行 trim，跳过空行与 `#` 开头注释；接受 IPv4 单地址与 IPv4 CIDR
  （前缀只接受纯 ASCII 十进制 `/1`..`/32`，无前导 `+` 或前导零，`/024`、`/+24`、
  `/032`、`/0`、`/33` 均视为畸形行；`/32` 归一化为裸 IP）；非 `/32` 的 CIDR
  主机位不归一，条目按解析后的 IP 文本 + 前缀去重；容忍 `IP<TAB>score`（如
  IPsum master `ipsum.txt`，多余 token 必须全为十进制数字）；IPv6 与畸形行
  宽松跳过并汇总一条 warn（不失败）；规范化后按 IP 数值+前缀排序去重。0 条
  有效条目按空 payload 处理（源失败，回退 `last_good`；首次无缓存则失败）；
  超上限报解析错误（唯一项一超过上限即停止解析）。
- 生成的规则模板为
  `alert ip any any -> {addr} any (msg:"IPsum listed scanner or abusive host"; classtype:attempted-recon; sid:<sid>; rev:1; metadata: source <name>;)`，
  方向为目标匹配（避免入站扫描器刷屏）；`classtype:attempted-recon` 已在
  Suricata 8.0.8 用 `-T` 验证。源许可为 **The Unlicense**（公共领域）。
- IPsum 汇总多个公共黑名单，含大量扫描器（Censys/Shodan 等）与噪声地址，误报
  与日志量偏高；建议先观察，或改用更严格的 `levels/4.txt`。
- 启用流程：`rules.sources` 非热配置，需通过 WebUI 设置页导入配置 TOML 后保存应用
  （WebUI 目前不能直接增删规则源）或 CLI apply/导入 TOML，在 `needs_restart`
  提示下重启 `sentinel` 后才生效，之后 `rules update` 即可拉取。源名须唯一。
  `/api/v1/rules/sources`、规则状态与 `/api/v1/settings` 的规则源返回只读
  `format` 字段，规则页与设置页展示源类型。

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

源码仓库提供一份**可选**的本地规则文件 `deploy/rules/local/sentinel-local.rules`
（SID `9001001-9001014`，统一 `SENTINEL LOCAL ` 前缀；**仅存在于源码仓库，不随
发布包分发，也不被安装/打包脚本默认安装**），覆盖常见 HTTP DoS 工具
（Slowloris、Slowhttptest、Hulk、GoldenEye、极简 HTTP/1.0 GET flood）、
FTP 530 登录失败突发、通用登录表单暴破、XSS/SQLi URI 签名、Paramiko SSH
客户端频繁连接和 Ares-2017 风格 botnet HTTP API 指纹。按需启用：

```sh
sudo install -d /etc/sentinel/rules/overrides
sudo install -m 0644 deploy/rules/local/sentinel-local.rules \
  /etc/sentinel/rules/overrides/sentinel-local.rules
sudo -u sentinel sentinel rules update   # 以实际运行用户执行
```

启用后该文件以 source=`local` 与下载源合并，走相同的严格解析、`suricata -T`、
reload 和回滚流程。停用或回滚时删除
`/etc/sentinel/rules/overrides/sentinel-local.rules` 后再次执行
`sentinel rules update`，或把对应 SID 写进 `disable.conf`。

规则性质与已知重叠/限制（启用前请评估）：

- 不写死 CIC 数据集的 IP、主机名或 `/dv/` 应用路径，但含工具/家族指纹与部分
  样本风格路径：`9001002` 使用 Slowhttptest 默认 Referer 标记；`9001009`-
  `9001011` 匹配 Ares-2017/CICIDS 样本风格的 `/api/pop`、`/api/upload`、
  `/api/report` + `python-requests` UA，**不是通用 botnet 检测**，普通 Python
  API 客户端可能误报。
- `9001007`/`9001008` 只覆盖 URL 规范化后的 `'`+`union select` 与
  `'`+`+and+`+`=` 形式；`9001006` 在收窄 HOME_NET 下与 ET 2009714 可能重叠；
  `9001013` 与 ET 2019348 载荷相同、作用域放宽；`9001014` 使用 ET 2002383 的
  `530` 响应模式并放宽作用域（响应方向 `track by_dst` 跟踪攻击客户端，与
  ET 2002383 一致），默认 HOME_NET 下可命中，收窄 HOME_NET 下与 ET 2002383
  重叠。
- 洪泛/高频规则使用 `threshold:type limit` 或 `threshold` 控制告警量；
  `threshold:type threshold,count N,seconds S` 的语义是约每 N 次匹配发 1 条
  告警（不是每窗口最多 1 条）；被抑制的匹配仍计入规则条件级覆盖率。阈值会
  压低告警级流召回，验证报告需区分告警级与条件级数字。
- 规则不含 `$EXTERNAL_NET`，作用域用 `any`/`$HOME_NET`/`$HTTP_SERVERS`，在
  默认 HOME_NET 与收窄 HOME_NET 两种评测口径下均可工作。

SID 规划注意：

- 必须 >= 1,000,000；团队约定可用独立的 `9001000-9001999` 段放这类本地规则；
  文件名和 SID 段在文件头注释中说明。
- 避开 Sentinel 内部保留段：行为检测 `9100001-9100011`、协议异常
  `9200001-9200099`；也避开 IPsum 源段 `908000000-908999999`、上游 ET 段
  `2,000,000-2,799,999` 以及上游情报/证书源区间：固定快照中 `sslbl-cert`
  当前位于 `903200000-903210956`，URLhaus/ThreatFox 等也有各自高位段。
  SID 在同一候选集中重复时，更新流程先按候选顺序去重：候选顺序即优先级
  （`rules.sources` 配置顺序，源内按文件顺序，先出现者保留）；同源或跨源同
  SID 保留先出现的规则，内容不同时记 warning，不再因跨源同 SID fatal；
  不同 SID 但检测内容完全相同（忽略 `sid` 与 `rev`）只保留第一条并计数。
  `find_sid_conflicts` 仍保留为兜底检查。
- 本地规则在 `overrides.apply` 中追加到远程源规则之后，并对全部规则统一执行
  `disable.conf`/`enable.conf`/`modify.conf`；随后第二次去重仍按先出现者优先，
  因此本地规则若与远程源同 SID 或同检测内容（忽略 `sid`/`rev`），保留的是先
  出现的远程源副本。`disable.conf` 的 `source:` 选择器只作用于应用覆盖时尚存在
  的规则：被第一次去重丢弃的副本不再参与选择，按来源禁用该副本不会顺带禁用
  另一来源保留下来的规则。
- 来源计数口径：`rule_sources.rules`、`rules status`/`list-sources` 与
  `manifest.sources[].rules` 记录各源去重前解析/下载到的规则数，各源之和可能
  大于最终合并规则数（`rules_total`）；`manifest.overrides.local` 是
  `overrides_dir` 中 `*.rules` 加载的本地规则条数（去重与 `disable.conf` 之前），
  不一定是最终保留的 `local` 规则数。
- 规则作用域建议用 `any`/`$HOME_NET`、`$HTTP_SERVERS` 组合，避免只依赖
  `$EXTERNAL_NET -> $HOME_NET`；`msg` 使用统一前缀（不要以 `ET INFO ` 开头），
  `classtype` 使用当前 `classification.config` 中存在的类别。
- 本地规则文件仍需自行控制阈值/告警量（例如 `threshold:type limit` 按源限速），
  并明确其工具/家族指纹适用范围，不要当作通用检测承诺。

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
    │   ├── rules.jsonl          # rule_sids 快照，回滚时写回
    │   └── datasets/…、*.lst    # 规则归档附带的数据文件（可选，保留相对路径）
    └── 20261213T031508Z/
```

`current` 是相对符号链接，用 `rename(2)` 原子替换。`suricata.yaml` 的
`default-rule-path` 指向 `<rules_dir>/current`，`rule-files` 只列
`sentinel.rules`。Suricata 收到 `ruleset-reload-rules` 后重新打开这个路径，
自然读到新版本。规则归档若附带 Suricata `dataset` 数据文件（如
`pawpatrules` 的 `*.lst`、`mirage` 的 `datasets/*.lst`、`ipfire/dbl` 的
`datasets/*.txt`），更新时会把 `.lst`/`.txt` 成员解出并写到
`versions/<version>/` 下与 `sentinel.rules` 同级的相对路径，`current` 链接后
即可在运行时按 `default-rule-path` 找到；`suricata -T` 也按候选规则文件所在
目录解析相对路径。归档内相对路径保留并剥离一层前置 `rules/` 目录（例如
`rules/datasets/uas.lst` → `datasets/uas.lst`，`rules/foo.lst` → `foo.lst`，
`rules/rules/x.lst` → `rules/x.lst` 只剥一层；`ipfire/dbl` 的归档成员在根且
无 `rules/` 前缀，`datasets/x.txt` 保持不变；`pawpatrules`/`mirage` 带 `rules/`）。
解压时对数据文件做与规则成员相同的路径安全校验（拒绝绝对路径、`..`、符号链接、
硬链接、FIFO 等非普通文件、非 UTF-8 路径组件和任何路径组件命中
`sentinel.rules`/`manifest.json`/`rules.jsonl`，并拒绝同归档父子路径冲突如
`a.lst` 与 `a.lst/x.lst`），单成员上限沿用 64 MiB，单归档数据文件总量上限
128 MiB；其他扩展名（如 `classification.config`）仍忽略。同归档同路径先出现
者保留，重复路径计入统计，内容不同额外记 warning（总大小仍保守计入）。多个源
出现同一相对路径或父子路径冲突时保留配置顺序中先出现的源/文件；相同内容去重
计数，不同内容记 warning 并计 conflict；日志对逐条 warning 限流并汇总统计。
跨源聚合总量上限 256 MiB（超限整轮失败并记录）；聚合峰值内存约为该总量的 2 倍
（各源解析结果加去重副本），比较当前版本 aux 时还会把旧数据文件读入内存
（当前约 27 MB 级可接受）。被拒候选（含聚合超限）仍保留最后下载缓存
`last_download`，`last_good`/`current` 不变。数据文件也会写入本次
`staging/run-*/` 与 `candidate.rules` 同目录。`--check` 只在内存里解析并报告，不写任何文件；规则
不变但数据文件有增删改时，message 附 `data files +A -R ~C` 计数。每个版本会额外
占用这些数据文件的磁盘空间（如 `ipfire/dbl` 约 27 MB/版本，5 个版本约 135 MB），
回滚/裁剪沿用整版本目录操作。本地 `overrides_dir` 的 `.lst` 不参与数据集加载，
数据文件仅来自规则归档。版本目录写入中途失败会删除本次新建的半成品目录。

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

下载的规则源（`rules` 与 `tar.gz` 内 `.rules`）逐行宽松解析：单条畸形行跳过并
在日志 warning 记录跳过条数与错误摘要（最多保留前 3 条行错误，日志展示首条并
脱敏），有效规则保留；规则 header 含非 ASCII 视为畸形行跳过（避免一个坏 host
让整源失败，也因 Suricata `-T` 会因此报错）；`|xx|` 十六进制转义原样保留，
CRLF、空行与注释行正常处理。本地 `overrides_dir` 的 `*.rules` 仍严格解析并报错。
空 payload 或全部行畸形得到无规则，仍按“空/无规则视为失败”回退 last good；
候选组装后在覆盖项前后各执行一次 `dedupe_rules`（同 SID 保留先出现者，内容
不同记 warning；不同 SID 相同检测内容去重并计数），`find_sid_conflicts` 保留为
兜底；`min_rules_ratio` 语义不变。

`rules.min_rules_ratio`（默认 0.5）拒绝比上一 accepted 版本小太多的候选；
上游合法大幅缩水时用 `sentinel rules update --force` 跳过该检查。从引入规则级
去重之前的版本升级时，旧 manifest 的 `rules_total` 含未去重的重复规则，首次
更新后的去重候选可能低于 0.5 而被比例检查拒绝，此时可用一次
`sentinel rules update --force` 完成迁移。

`rules update` 和 `rules rollback` 会用 `<rules_dir>/.lock` 互斥，CLI 与
`serve` 调度不会同时切换/删除版本；每次更新/回滚有总时间预算，超时记为
失败并释放锁。下载不再设置单个请求的总超时，改为连接超时 30 秒与读取/空闲
超时 180 秒（每次成功读取后重置），所以慢但持续有数据的下载可以完成；同一次
fetch 内仅对瞬时网络错误（超时、非 TLS 的 connect/DNS 错误、明确的 body 流中断）
重试 3 次（退避 2s/5s/10s）；TLS 证书/rustls 握手错误、Builder/非法 header、
HTTP 非 2xx 状态不重试；body 中途失败重试是整份重下，不是断点续传（206 MiB
慢链路场景会从头重传）。错误日志保留 `download failed:` 前缀并区分 timeout /
connection error / response body error。`serve` 调度循环等待期间每 30s 复查
`status.json`，手动 CLI/API 更新失败写入的 `next_retry` 若早于 daily slot 会
提前触发，更晚的 retry 不会推迟 daily slot；状态读取失败保留上次 retry 截止时间。
规则 reload 的总预算由 `rules.reload_timeout_ms`
控制（默认 180000 ms，上限 3600000 ms），覆盖 reload 命令等待与
`rules.reload_settle_ms`（默认 5000 ms）内 `ruleset-stats` 轮询；stats 匹配后的
`ruleset-failed-rules` 读取共用 settle 剩余时间并受总预算截断。
手动回滚（`run_rollback`）预算 =
`max(15 分钟, 2×reload_timeout_ms + 2 分钟)`；规则更新（`run_update`，含更新失败
时的自动回滚 `rollback_to`）预算 =
`max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`（206 MiB 的
URLhaus 导出在 44.160 实测约 15.5 KiB/s，约需 3.8 小时，8 小时下限覆盖该慢
链路；多源共享预算）。`rule_sids` 的 upsert 与删除旧 SID 在同一个
SQLite 事务内完成。`--check` 不取锁、不改任何文件（包括损坏的源状态文件只 warn
不重命名）。

## Auth-Key

abuse.ch v2 文件导出把 Auth-Key 放在 URL 路径中
（`/v2/files/exports/{auth_key}/{file}`）。在 `[[rules.sources]]` 的 `url` 里写
`{auth_key}` 占位符（只能作为完整路径段出现一次），例如上面的 ThreatFox/URLhaus
默认模板；值在“设置 → 规则调度”的“规则源 Auth-Key”密码框（或 secret store 的
`rules.sources.<name>.auth_key`）中 write-only 配置，不写入生成的 TOML、内部应用快照、
导出、API、日志、状态文件、manifest 或 ClickHouse，也不回显。请求时只在内存中
展开，展示和持久化的 URL 保留 `{auth_key}` 模板字面。

- 两种模式都拒绝 `{`/`}`；占位符模式下 `auth_key` 还必须为路径安全字符（ASCII
  字母数字与 `-._~`）且不能是 `.`/`..`。旧 header key 含花括号需更换。
- 旧用法完全兼容：URL 不含 `{auth_key}` 时，`auth_key` 仍作为 HTTP `Auth-Key`
  请求头发送，仅同 scheme+host+port 保留。
- 旧配置若把 key 直接写进 URL（无 `{auth_key}` 占位符），展示/清洗会在 URL 的
  path/query 内把已配置 key 字面值替换为 `***`（不改 host/scheme 等）；带
  `{auth_key}` 模板的 URL 原样保留、不做字面遮盖。新配置应使用 `{auth_key}`
  占位符，不要把 key 拼进 URL。
- URL 本身带 `?auth-key=`/`?api_key=`/`?token=`/`?secret=`/`?password=`/`?sig=`
  之类敏感参数会在更新时直接报错，提示改用 `auth_key`。状态文件、manifest、
  ClickHouse 和 `--json` 里的 URL 会去掉 query。
- HTTP 重定向手动跟随：目标必须是 https（除非
  `rules.allow_insecure_http = true`），拒绝回环/私有/链路本地地址（域名会
  先解析再校验）；只有同 scheme+host+port 才保留 `Auth-Key`。配置的
  `auth_key` 不会被 `Config` 序列化写回。
- 带 `{auth_key}` 占位符的源若未配置 Auth-Key，配置仍合法，更新时跳过该源：
  不发网络请求、不计失败次数、不触发失败告警、不使用 `last_good` 回退，状态为
  `needs_auth_key`（界面显示“需要 Auth-Key”，API/`status.json`/CLI 同样反映）。
  到“设置 → 规则调度”配置 Auth-Key 并 apply 后需重启 `sentinel serve` 生效（`rules.sources`
  非热更新，沿用 `needs_restart` 机制）；ET Open 与 SSLBL 证书源仍正常更新。
  若配置里**只有**占位符源且都没配 Auth-Key（其他无 key 源被移除或禁用），
  `rules update` 会失败并保留 last good，错误消息为
  `no source produced rules: enabled sources require an Auth-Key; configure auth_key or disable the source`；
  默认配置含 ET Open 与 SSLBL 证书源，因此默认不会触发该边界。

## 许可与分发

- `et/open`（ET Open）：**混合许可**，部分规则为 GPLv2、部分为 BSD，逐条
  以规则文件头部为准；UI 规则源页显示“BSD/GPLv2 混合”。上游规则包内的
  许可文件在解包时被忽略，分发含规则包的介质时必须从上游归档中附带
  `LICENSE`/许可说明原文（见 `deploy/rules/LICENSES.md`）。ET Open 每日更新，
  已含 `emerging-ja3.rules`、`threatview_CS_c2.rules` 等，不包含 URLhaus/
  ThreatFox 规则文件。
- `abuse.ch/sslbl-cert`（SSLBL 证书黑名单）：CC0-1.0；旧的
  `abuse.ch/feodotracker`（`feodo-csv`）与 `abuse.ch/sslbl-ja3` 作为自定义源
  使用时仍为 CC0-1.0。Feodo/SSLBL/YARAify 目前按 CC0 原则商用与非商用均免费
  无限制。
- `abuse.ch/threatfox`（ThreatFox）、`abuse.ch/urlhaus`（URLhaus）：按 abuse.ch
  Terms of Use（<https://abuse.ch/terms-of-use/>，2025-11-04 生效、2026-10-21
  更新）使用，**不是 CC0-1.0**。平台免费但受公平使用/用量限制；非营利/非商用
  可访问，超出限额可能限流（账号可被临时限制最长 72 小时）；公司/商业用途可能
  需要 Spamhaus 付费订阅（URLhaus/ThreatFox/MalwareBazaar 等，
  <https://www.spamhaus.com/data-access/abusech-api/>）。社区主机导出
  （urlhaus-api/threatfox-api）有每日下载字节限额，超限返回 HTTP 429（带
  `Retry-After`，重置 00:00 UTC；同一文件每日上限约为文件大小 4 倍，含部分
  下载）。需注明来源（abuse.ch/Spamhaus 署名）；未经许可不得用数据训练 AI 模型。
- 可选示例源 `ipsum`（IPsum，默认不启用）：**The Unlicense**（公共领域，
  <https://unlicense.org/>）；源文件来自
  <https://github.com/stamparm/ipsum>。
- 本地 `local.rules`：由部署方自行负责其许可与来源。
- 后端写入 ClickHouse `rule_sources.license` 的固定字符串：`et/open` →
  `mixed GPLv2/BSD`；`abuse.ch/sslbl-cert`（及旧 `abuse.ch/feodotracker`、
  `abuse.ch/sslbl-ja3`）→ `CC0-1.0`；`abuse.ch/urlhaus` 与 `abuse.ch/threatfox`
  → `abuse.ch Terms of Use (commercial use may require subscription)`；`ipsum`
  → `Unlicense`；完整映射见 `deploy/rules/LICENSES.md`。

## 上游可用性

- 旧 URLhaus 导出 `https://urlhaus.abuse.ch/downloads/rules/` 与
  `/downloads/suricata/` 自 2026-10-21 起 HTTP 410；旧 ThreatFox `/downloads/`
  也 410。abuse.ch 所有 v2 文件导出要求 Auth-Key 放在 URL 路径中
  （`/v2/files/exports/{auth_key}/{file}`），Auth-Key 在
  <https://auth.abuse.ch/> 免费注册；查询 API 才用 `Auth-Key` 请求头。
  默认 ThreatFox/URLhaus 源使用上面的 `{auth_key}` 模板，旧配置中的 410 地址
  必须替换。
- ThreatFox Suricata 规则仅导出过去 6 个月的 IOC，每 5 分钟生成；约 29–38 MB
  （第三方报告，未用有效 key 实测）。SID = 90000000 + IOC id（区间
  90000000–99999999），与 URLhaus（80863100 + URL id，80M 段）及 ET Open
  （1–3464、2M–2.8M、100M 段）不重叠，无跨源 SID 冲突。
- URLhaus Suricata 规则每 5 分钟生成，只含活跃或最近约 10 天新增 URL，仅匹配
  HTTP 精确 URL；约 58–60 MB（第三方报告）。官方建议不要比每 5 分钟更频繁
  抓取；Sentinel 默认每日更新，远低于限制。
- SSLBL 证书 rules（`sslblacklist_tls_cert.rules`，Suricata ≥4.1.0 语法
  `tls_cert_fingerprint`）：CC0，无 key，每 5 分钟生成；2026-12-19 实测
  3.53 MB。文件头 `Last updated: 2026-10-21`，而 `sslblacklist.csv` 头更新到
  2026-12-02（11,413 条），rules 可能滞后约 6 周、原因未核实，属于已知疑点/
  风险。旧语法版本 `sslblacklist.rules`（`tls.fingerprint`）与它二选一，不要
  同时加载。
- 已从默认列表移除的源：`abuse.ch/feodotracker` 数据集为空（官方 FAQ 说明已空，
  CSV 头 2026-03-04 仅 5 条），`abuse.ch/sslbl-ja3` 的 `ja3_fingerprints` 头停在
  2021-08-03（97 条）；`feodo-csv` 格式解析器仍保留供旧配置兼容，自定义源仍可
  使用（转换为 `alert ip` 规则，SID 从 907000000 起按 IP 排序稳定分配）。
- 大文件与限额：单源响应上限 256 MiB（归档解压 512 MiB、单成员 64 MiB、归档
  数据文件总量 128 MiB、最多 10000 成员）；2026-12-31 实测 URLhaus 导出
  206 MiB，距 256 MiB 上限余量约 50 MiB。下载改为连接超时 30 秒 + 读取空闲
  超时 180 秒，无单请求总超时，瞬时网络错误 fetch 内重试 3 次（2s/5s/10s，整份
  重下非断点续传），TLS 证书/非法 header/HTTP 非 2xx 不重试。更新预算
  `max(8 小时, check_timeout_ms + 2×reload_timeout_ms + 2 分钟)`
  （默认 8 小时；含更新内自动回滚，多源共享预算），
  手动回滚预算 `max(15 分钟, 2×reload_timeout_ms + 2 分钟)`，
  `rules.check_timeout_ms` 默认 900000（15 分钟，上限 3600000），`rules.reload_timeout_ms`
  默认 180000（上限 3600000；覆盖 reload 命令等待与 settle 内 stats 轮询，
  大规则集可调至 1800000~2400000，`reload_settle_ms` 受其剩余预算约束），
  `rules.min_rules_ratio` 默认 0.5；29–58 MB 远低于单源上限。
  2026-12-19 实测：到 abuse.ch/ET Open 约 15–36 KiB/s（Cloudflare 对照约
  359 KiB/s）；2026-12-31 实测 206 MiB URLhaus 约 15.5 KiB/s，约需 3.8 小时
  （8 小时预算）；合成 142.6 MB 候选
  `suricata -T` 实测 537s（15 分钟留余量）；60 MB 合成规则解析约 0.8s，整轮峰值
  内存约 1–2 GiB（含 `suricata -T` 最大约 2.5 GiB），29–60 MB 文件现有流程可行。
  合并后 ~53.7 万条的线上大规则集 `suricata -T` 实测 16m44s（需
  `check_timeout_ms = 1800000`）；运行期 reload 若超过默认 180 秒需调高
  `reload_timeout_ms` 并给 Suricata 足够内存。
  真实下载受慢链路与 abuse.ch 429 影响；`rules.max_failed_rules` 默认 0，若真实
  ThreatFox/URLhaus 含被 `suricata -T` 拒绝的规则会令整轮失败（可按需调高）；
  ThreatFox/URLhaus 真实 38 MB/58 MB 文件未用有效 key 实测。ThreatFox/URLhaus
  在 429 或失败时，因 `min_rules_ratio` 可能整轮保留 last good（不承诺自动部分
  更新）；空 payload 或全部行畸形仍视为失败并回退 last good。
- 迁移：已有显式 `[[rules.sources]]` 的配置不会自动变更（默认列表只在未写
  sources 时生效），需手动移除 feodotracker/sslbl-ja3 条目、加入
  `abuse.ch/sslbl-cert` 与两条带 `{auth_key}` 模板的源，并在“设置 → 规则调度”
  （或 secret store）配置 Auth-Key。若使用 settings 当前生效配置（SQLite `config_versions`
  快照覆盖启动时 TOML），要在设置页导入 TOML 后点击顶栏「保存」（自动 apply）或修改
  字段后保存应用更新，再重启
  `sentinel serve`（`rules.sources` 非热更新）。
