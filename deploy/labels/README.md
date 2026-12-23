# 告警签名中文映射种子与维护

`sentinel` 的告警中文标签由 SQLite 表 `signature_labels` 提供，按
`(signature_id, signature)` 双键匹配；本目录的 `signature_zh.tsv` 是编译进二进制
的内置种子（`include_str!`，当前 73 条：SENTINEL 3、E2E 5、ET 65），随代码版本号 `SEED_VERSION`（当前 `2`）
在启动或迁移 SQLite（migration 0005）时自动导入/升级。部署后的日常维护请用
`sentinel labels` CLI 或直接改 SQLite，不需要重新编译。

除了精确映射行，后端还对固定句式的规则源签名做模板翻译（无需 SQLite 行）：
ThreatFox（`botnet C2 traffic` / `payload delivery` / `credit card skimming`，
`ip:port` / `domain` / `url`，家族可缺省）、SSLBL 证书（`C&C` / `MITM` /
`malware distribution` 或纯家族名）、URLhaus（下载链接编号）、Feodo（online /
offline 状态）和 IPsum 固定消息。精确表行优先于模板，模板输出不含上游品牌名。

## TSV 格式

UTF-8，制表符分隔三列；`#` 开头行与空行忽略：

```text
# signature_id<TAB>signature<TAB>label_zh
2010935	ET WEB_SPECIFIC_APPS Apache Log4j RCE Attempt	ET Web 应用 Apache Log4j 远程代码执行尝试
```

字段约束：

- `signature_id`：非负整数，且不超过 `u32::MAX`（告警字段类型上限）。
- `signature`：与 Suricata 告警 `signature` 原文完全一致，大小写、空格和标点都要
  对上；解析会去掉字段首尾空白。同一 SID 对应多个原文时可写多行。
- `label_zh`：非空中文标签。
- 每行必须恰好三列；`signature`/`label_zh` 不得包含 NUL 或其他控制字符（含制表符、
  回车/换行）；不要把敏感信息写进标签。
- 单个导入文件上限 4 MiB、10000 行；任一解析错误会报出 1-based 行号且不写入任何行。

## 翻译原则

- 保留产品、协议与规则集专有名词（如 `ET`、`CVE-...`、`Log4j`、`SSH`、`DNS`、
  `TLS`、`PowerShell`），只翻译动作/类别描述；`ET` 前缀保留，便于与原始规则对照。
- 不要改变签名原文列来“适配”翻译；原文变了就不是同一规则版本，应新增一行。
- 未命中的签名前端回退英文原值，不需要为空标签或其他规则补占位行。

## 维护流程

1. 编辑/新增 TSV 行（开发种子改 `deploy/labels/signature_zh.tsv` 并随版本编译；
   线上临时补充用单独文件即可）。
2. 在服务主机导入（与 `serve` 使用同一 `--config` / SQLite 路径）：

   ```sh
   sudo sentinel --config /etc/sentinel/sentinel.toml labels import --file /tmp/labels.tsv
   # 已存在 (signature_id, signature) 需要更新译文/来源时：
   sudo sentinel --config /etc/sentinel/sentinel.toml labels import --file /tmp/labels.tsv --overwrite
   ```

   默认不加 `--overwrite` 是 `INSERT OR IGNORE`（不覆盖已有行，只补缺失键）；
   `--file` 省略时导入内嵌种子。也可以直接用 `sqlite3` 插入/更新行并设
   `source='manual'`。
3. 生效：`serve` 每 15 秒重读全表并热替换映射，改表/删行/`clear` 后 ≤15 秒生效，
   无需重启；读取失败保留旧映射并记录 `cannot reload signature_labels`。
4. 核对：`sentinel labels list [--json]`。清空务必谨慎：`labels clear` 不可恢复且不
   自动备份人工翻译，先备份 SQLite；清空后同一版本重启不会回灌种子（
   `seed_imported` 标记等于当前 `SEED_VERSION` 生效），需显式执行
   `sentinel labels import` 恢复默认种子。

## 自动升级与优先级

- `signature_label_meta.seed_imported` 保存当前已导入的种子版本（`SEED_VERSION`，
  当前 `2`）。标记缺失或等于旧版本（如 `1`）时，启动/迁移会在一个事务里导入新版
  种子：新键插入，已存在且 `source='seed'` 的行更新为新 `label_zh`，同时补写当前
  版本标记；标记已是当前版本则跳过，因此操作员 `clear` 后重启不会回灌。
- 种子升级只更新 `source='seed'` 的行，绝不覆盖 `source='manual'` 或
  `source='import'` 的行，也保留表里其它行。人工改库/导入的译文优先于种子和模板。
- 规则源模板翻译在查询时生效；`rules update`/`rules rollback` 仍不触碰
  `signature_labels` 表，规则更新新增的签名未收录时按模板命中或回退英文。
- 维护注意：只要本 TSV 有增删改，必须递增 `crates/sentinel/src/labels.rs` 的
  `SEED_VERSION`，否则已部署库不会重新导入。从 TSV 删除旧行**不会**删除库内已存在
  的旧 `seed` 行（版本化导入只插入/刷新，不做删除）；需要时用
  `sentinel labels clear --source seed` 后重新导入，或用 `sqlite3` 手工删除。

管理员命令与排障见 `docs/ADMIN.md` §2.4 与 `docs/RUNBOOK.md` §6.4（本 README 不在
发布包文档清单内）。
