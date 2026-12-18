# 告警签名中文映射种子与维护

`sentinel` 的告警中文标签由 SQLite 表 `signature_labels` 提供，按
`(signature_id, signature)` 双键匹配；本目录的 `signature_zh.tsv` 是编译进二进制
的内置种子（`include_str!`，当前 67 条），首次启动或迁移 SQLite（migration 0005）
后在表为空且未写过 `seed_imported` 标记时自动导入。部署后的日常维护请用
`sentinel labels` CLI 或直接改 SQLite，不需要重新编译。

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
   自动备份人工翻译，先备份 SQLite；清空后重启不会回灌种子（`seed_imported`
   标记生效），需显式执行 `sentinel labels import` 恢复默认种子。

`rules update`/`rules rollback` 不会修改 `signature_labels`；规则更新产生新签名时
需自行补行，未收录前回退英文。管理员命令与排障见 `docs/ADMIN.md` §2.4 与
`docs/RUNBOOK.md` §6.4（本 README 不在发布包文档清单内）。
