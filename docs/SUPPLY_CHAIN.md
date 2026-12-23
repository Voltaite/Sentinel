# 供应链安全、SBOM 与依赖漏洞处置

本文记录 Sentinel P4（PLAN.md §9、§12.6）及 P5 发布前复查（PLAN.md §12.9/G5）
的依赖扫描方法、当前结果、SBOM 生成与许可证清单。第三方许可见
`docs/THIRD_PARTY.md`，规则源分发说明见 `deploy/rules/LICENSES.md`。

## 1. 工具与一次性准备

扫描在测试/构建主机上执行（需要网络访问 RustSec advisory-db 与 npm
registry）。2026-12-16 验证时的版本：

| 工具 | 版本 | 安装/检查 |
|---|---|---|
| Rust | cargo 1.99.1 / rustc 1.99.1 | `rust-toolchain.toml` 固定 |
| cargo-audit | 0.23.0 | `cargo install cargo-audit`（本机已安装到 `~/.cargo/bin`） |
| cargo-deny | 0.22.3 | `cargo install cargo-deny`（同上） |
| pnpm / Node | pnpm 12.16.1 / node v24.24.0 | `web/package.json` 的 `packageManager` |
| Python | 3.13.5 | 仅标准库（SBOM 脚本不需要 PyYAML） |

WebUI 的 npm 许可来自已安装的 `web/node_modules`，首次生成 SBOM 前执行：

```sh
pnpm -C web install --frozen-lockfile
```

没有安装 `cargo-cyclonedx`/`syft`/`cyclonedx-npm`，因此使用仓库内的确定性
生成脚本 `scripts/sbom.py`（输入为 `Cargo.lock`、`cargo metadata`、
`web/pnpm-lock.yaml` 与 `pnpm -C web licenses list --json`）。

## 2. 一键检查脚本

`scripts/supply-chain.sh` 汇总以下步骤，报告写入
`target/supply-chain/`（可用 `SENTINEL_SUPPLY_REPORT_DIR` 覆盖）：

```sh
bash scripts/supply-chain.sh                 # all: audit deny pnpm-audit sbom(只读 check) licenses
bash scripts/supply-chain.sh audit deny      # 选定步骤
bash scripts/supply-chain.sh --strict        # 工具缺失、解析失败、dev high/critical 也算失败
bash scripts/supply-chain.sh --update-sbom   # 显式更新 docs/sbom/sentinel-sbom.cdx.json
bash scripts/ci.sh supply-chain              # 可选 CI stage（不在默认 stage 列表里，SBOM 只读 check）
```

| 步骤 | 实际命令 | 报告文件 | 缺失工具/输入语义 |
|---|---|---|---|
| `audit` | `cargo audit --json` | `cargo-audit.json` / `.err` | 未安装 `cargo-audit` 时打印 `SKIP`；`--strict` 时失败；JSON 解析失败打印 WARN，`--strict` 失败 |
| `deny` | `cargo deny check advisories bans licenses sources` | `cargo-deny.log` | 未安装 `cargo-deny` 或缺少 `deny.toml` 时 `SKIP` |
| `pnpm-audit` | `pnpm -C web audit --prod`（阻塞门禁，退出码为准）+ `pnpm -C web audit --json`（全 lockfile 可见性） | `pnpm-audit-prod.log`、`pnpm-audit-all.json` | 无 `pnpm` 时 `SKIP`；全 lockfile JSON 解析失败 WARN 且 `--strict` 失败 |
| `sbom` | `python3 scripts/sbom.py --check --output docs/sbom/sentinel-sbom.cdx.json`（默认只读）；`--update-sbom` 改用 `--update` 原子替换 | 不写仓库文件（`--update-sbom` 除外） | 无 `python3` 时 `SKIP`；无 `pnpm` 且无法校验 npm 许可时非 strict `SKIP`、不写文件不报 OK，`--strict` 失败；`node_modules` 与锁不一致或许可查询失败 fail-closed |
| `licenses` | `python3 scripts/sbom.py --update --output target/supply-chain/sbom-licenses-check.cdx.json --licenses-report target/supply-chain/licenses.tsv` | `licenses.tsv` | 无 `python3` 时 `SKIP`；pnpm 缺失同上（不写文件、不报 OK） |

默认退出语义（fail-closed）：

- 步骤真实失败（漏洞报告非零、配置错误、JSON 解析失败且 `--strict`、
  `node_modules` 与锁文件不一致、npm 许可查询失败、SBOM 校验/过期）返回
  非零；仅工具缺失为 `SKIP` 并继续，`--strict` /
  `SENTINEL_SUPPLY_STRICT=1` 把工具缺失、解析失败和全 lockfile 的 dev
  high/critical 公告都变成失败。
- `ensure_web_deps` 每次执行 `pnpm -C web install --frozen-lockfile` 校验
  `web/node_modules` 与 `web/pnpm-lock.yaml` 同步；锁文件不一致、安装失败
  或 `pnpm -C web licenses list --json` 失败直接失败，不会继续产出
  `NOASSERTION`。只有在完全缺少 pnpm 时允许非 strict 的 SBOM 步骤 `SKIP`，
  此时不写任何文件、不打印 OK；`scripts/sbom.py --check` 自身在 npm 许可
  不可用时也会返回非零（见 §4）。
- `sbom` 默认只读校验，不修改 `docs/sbom/*.json`；需要更新时显式执行
  `scripts/supply-chain.sh --update-sbom` 或 `python3 scripts/sbom.py --update`。
  `bash scripts/ci.sh supply-chain` 调用默认只读 check，CI 中工作区保持不变。
- 输出写入使用临时文件 + `os.replace` 原子替换；`--check` 不写文件。
  `step_deny` / `step_pnpm_audit` 不再用易丢退出码的 `tee` 管道，而是先落盘
  日志再读取退出码；`pnpm audit --prod` 仍以进程退出码作为主门禁。

`scripts/ci.sh` 新增了显式 stage `supply-chain`（`bash scripts/ci.sh
supply-chain`），未加入默认 stage 列表，避免未安装扫描工具的环境受影响。
GitHub Actions 目前未新增 job；需要时在 workflow 中加一步显式调用该
stage 并提供工具即可。

## 3. 2026-12-16 扫描结果（P5 复查见 §7）

### Rust

命令：`cargo audit`（advisory-db 1651 条，2026-12-16 抓取）

- 漏洞：**0**（`vulnerabilities.count = 0`，exit 0）。
- 未维护公告 3 条（cargo-audit 作为 warning，exit 0；cargo-deny 通过
  `deny.toml` 的 `ignore` 显式记录，无可用修复版本）：
  - `RUSTSEC-2026-0543` `chrono 0.4.46`（unmaintained，建议替代 jiff/time）
  - `RUSTSEC-2026-0555` `chrono-tz 0.10.4`（unmaintained）
  - `RUSTSEC-2025-0134` `rustls-pemfile 2.2.0`（unmaintained，上游已归档；
    代码可迁移到 `rustls-pki-types` 的 `PemObject`）
- 处置：本片不改核心逻辑，记录为已知风险；后续如升级需更新 `deny.toml`
  `ignore` 列表与本文。

命令：`cargo deny check advisories bans licenses sources`

- 结果：`advisories ok, bans ok, licenses ok, sources ok`，exit 0。
- 15 条 `duplicate` 警告（`multiple-versions = "warn"`，如 `base64`、
  `digest`、`rand`、`windows-sys` 等由上游依赖链引入的多个主版本），不阻塞。
- `deny.toml` 配置要点：
  - `[advisories]` `unmaintained = "workspace"`，`yanked = "deny"`，仅忽略
    上述 3 个无修复 ID；未忽略 `vulnerability`/`unsound`。
  - `[bans]` `wildcards = "deny"`；`crates/sentinel/Cargo.toml` 的
    `sentinel-eve` path 依赖带 `version = "1.0.0"`，不是通配依赖，因此未使用
    `allow-wildcard-paths`（该选项本来也不适用于 public crate）。
  - `[licenses]` `version = 2`，允许列表为实际出现并兼容 Apache-2.0 的
    窄集合（见 `deny.toml`）；`cargo deny check licenses` 通过。
  - `[sources]` 只允许 crates.io registry，`unknown-git = "deny"`。

### WebUI（pnpm）

- `pnpm -C web audit --prod`：**No known vulnerabilities found**，exit 0
  （生产依赖：`@tanstack/svelte-query`、`@tanstack/svelte-table`、
  `echarts`、`openapi-fetch`）。
- `pnpm -C web audit`（全 lockfile，含 devDependencies）：1 high、1
  moderate、3 low、0 critical。全部位于构建/开发工具链：
  - high `@sveltejs/kit >=2.42.0 <=3.1.0` → 修复 `>=3.1.1`
    （remote functions `form` 解析 DoS）
  - moderate `@sveltejs/kit >=2.60.1 <=3.1.0` → `>=3.1.1`
  - low `@sveltejs/kit <3.0.0`（2 条，`>=3.0.0`）
  - low `cookie <0.7.0`（`@sveltejs/kit` 传递依赖，`>=0.7.0`）
- 已尝试并完成的修复：`vitest` 从 3.2.7 升到 **5.1.2**（`web/package.json` +
  `web/pnpm-lock.yaml`），清掉了 `tinypool` 的 2 个 critical 和
  `vitest`/`@vitest/mocker` 的 2 个 moderate；`pnpm -C web test` 284 个测试
  全部通过。
- 不升级 SvelteKit 的决定与静态产物分析：当前公告显示修复线为
  `>=3.1.1`，后续 3.x moderate 公告要求更高版本，因此升级目标取
  **`@sveltejs/kit >=3.4.1`**（当前最新 3.5.3）；该大版本需要同时升级
  `vite` 8、`@sveltejs/vite-plugin-svelte` 7、
  `typescript` 6/7、`@sveltejs/adapter-static` 4，且 SvelteKit 3 不再使用
  `svelte.config.js`（改为 `vite.config.ts` 的 `sveltekit()` 插件配置），
  `openapi-typescript` 7.13.0 的 peer 仍限定 `typescript ^5.x`。已实测
  `pnpm install` 后 `svelte-kit sync` 以 `config_file_unsupported` 失败并
  回退。实际部署形态：`web/src/routes/+layout.ts:1` 设置
  `export const prerender = true`，`@sveltejs/adapter-static` 输出纯静态
  文件并由 Sentinel 二进制内嵌/提供；生产不运行 SvelteKit 服务端，未启用
  experimental remote functions、`query.batch` 或服务端 form action，该公告
  仅影响 SvelteKit 服务端 remote functions form/query/command 路径，静态
  产物不可达；`pnpm dev` 仅用于本地开发。生产依赖（5 个 `dependencies`，含 `cobe`）
  经 `pnpm -C web audit --prod` 为 0 漏洞。
- G4 门禁与豁免记录：`pnpm -C web audit --prod` 是阻塞门禁（退出码非零即
  失败）；全 lockfile 审计不是阻塞门禁，发现 dev 高危/严重或解析失败时
  打印 WARN，`--strict` 时失败以保持可见。正式豁免/已知问题条目见 §6。

## 4. SBOM 生成与校验

```sh
python3 scripts/sbom.py --check            # 只读校验仓库内 SBOM（不改文件）
python3 scripts/sbom.py --update           # 显式更新，临时文件 + os.replace 原子替换
python3 scripts/sbom.py --update --licenses-report target/supply-chain/licenses.tsv
python3 scripts/test_sbom.py               # SBOM 脚本 stdlib unittest
python3 -m json.tool docs/sbom/sentinel-sbom.cdx.json >/dev/null   # JSON 合法性
```

- 格式：CycloneDX 1.5 JSON；`metadata.component` 为
  `sentinel@1.0.0`（许可从 `cargo metadata` 的根包 `license` 读取，不硬编码；
  当前为 Apache-2.0）；`components` 为 372 个 cargo crate + 234 个 npm 包
  （Linux `x64`/`glibc` 目标相关），每项含 `name`、`version`、`purl`、
  `licenses`（SPDX 表达式或 license name）与唯一 `bom-ref`。
- 依赖关系：`dependencies` 目前只列根组件到工作区直接依赖（cargo 工作区
  成员 + WebUI `importers` 直接依赖）的边，未枚举传递依赖边；传递关系以锁
  文件与 `components` 为准，不声称完整依赖图。
- npm 平台过滤：`pnpm-lock.yaml` 中其他 OS/CPU 的可选平台二进制未安装、
  没有本地许可元数据，不纳入 SBOM；`metadata.properties` 记录
  `sentinel:web-target=linux-x64`。
- 可复现性：组件按 `(type, name, version, purl)` 排序，不含生成时间
  （设置了 `SOURCE_DATE_EPOCH` 才写入 `metadata.timestamp`），
  `serialNumber` 由组件/依赖内容的 SHA-256 派生为 UUIDv5；同一锁文件重复
  生成字节一致。`--check` 在 2026-12-16 通过，2026-12-17 P5 复查再次通过
  （exit 0，见 §7）。
- fail-closed 校验：`--check`/`--update` 默认要求每个组件（含根组件）都有
  非空许可，拒绝 `NOASSERTION`/`UNKNOWN`/空许可；`pnpm -C web licenses
  list --json` 失败、缺失或返回无效 JSON 时直接返回非零；只有调试用的
  `--allow-noassertion` 才放宽。`validate_sbom` 检查 CycloneDX 必填字段、
  唯一 purl 与 bom-ref、依赖引用完整性（含根组件必须在 `dependencies` 中）、
  licenses 结构与 SPDX 括号配对。生成结果当前 606 个 `components` 组件
  （372 cargo + 234 npm linux-x64；另加 `metadata.component` 根组件共 607）、
  0 个 `NOASSERTION`。`--check` 不写文件；`--update` 通过同目录临时文件 +
  `os.replace` 原子替换。`--check` 与 `--licenses-report`（写 TSV）互斥，
  同时传入时以参数错误退出、不写任何文件；需要许可清单时使用 `--update` 或
  `scripts/supply-chain.sh licenses`。
- 单元测试：`scripts/test_sbom.py` 覆盖 pnpm 双文档 lock 解析与平台过滤、
  `NOASSERTION`/空许可拒绝、SPDX 括号与运算符校验、`--check` 过期检测
  不修改文件、无显式 `--update` 拒绝写入、原子写无临时残留。
- 第三方许可汇总见 `docs/THIRD_PARTY.md`；`scripts/supply-chain.sh
  licenses` 生成的 TSV（ecosystem / package / license）在
  `target/supply-chain/licenses.tsv`，与 SBOM 同源一致。

## 5. 漏洞处置流程

1. 运行 `bash scripts/supply-chain.sh`（CI/发布前可用 `--strict`），确认
   `cargo audit` 无漏洞、`cargo deny` 四项通过、`pnpm -C web audit --prod`
   无漏洞、`scripts/sbom.py --check` 通过（默认只读，不改仓库 SBOM）。
2. Triage：按严重级别（critical/high 优先）与可达性（生产依赖 vs dev/构建
   工具、是否被实际调用）评估。真实高/中危不允许静默忽略：
   - 生产依赖有修复版本：升级并提交锁文件，重跑 `cargo test` / `pnpm -C
     web test` 与 `scripts/ci.sh web`，再显式更新 SBOM（`python3 scripts/sbom.py
     --update` 或 `scripts/supply-chain.sh --update-sbom`）并提交。
   - 暂无修复版本：在 `docs/SUPPLY_CHAIN.md` 与已知问题记录原因/缓解措施；
     Rust unmaintained 公告在 `deny.toml` 用精确 `RUSTSEC-*` ID 忽略并写明
     理由，不关闭整个 advisories 检查。
   - 仅 dev 依赖且不可利用：记录评估与缓解（如不暴露 dev server），并让
     `--strict` 保持可见；工具链升级作为独立变更消除。
3. 许可证变化：新增依赖若引入 `deny.toml` 允许列表之外的许可，先评估与
   Apache-2.0 兼容性再调整 `deny.toml`，同步 `docs/THIRD_PARTY.md` 和
   SBOM；禁止为了让检查通过直接放宽为通配或删除检查。
4. 发布前确认：SBOM `--check` 通过、`docs/THIRD_PARTY.md`/
   `deploy/rules/LICENSES.md` 已更新、分发清单（`docs/THIRD_PARTY.md` §6）
   随介质附带。

## 6. 已知缺口与正式豁免

- **规则源许可口径更新**：`docs/PLAN.md` §6.3/§9 把 abuse.ch 统一写成
  CC0-1.0，该表述已过时。按 abuse.ch Terms of Use（§3 公平使用、§4.1 商业
  使用可能需订阅，由 Spamhaus 管理），URLhaus 与 ThreatFox 现为 `abuse.ch
  Terms of Use` 而非 CC0-1.0；SSLBL 证书（`abuse.ch/sslbl-cert`）、Feodo
  Tracker 与 SSLBL JA3 仍为 CC0-1.0。代码 `rules::source::license_for` 写入
  `rule_sources.license` 的固定字符串为：`et/open` → `mixed GPLv2/BSD`，
  `abuse.ch/sslbl-cert`（及旧 `abuse.ch/feodotracker`/`abuse.ch/sslbl-ja3`）→
  `CC0-1.0`，`abuse.ch/urlhaus`/`abuse.ch/threatfox` → `abuse.ch Terms of Use
  (commercial use may require subscription)`；可选示例源 `ipsum`（`ip-list`，
  默认不启用）→ `Unlicense`（The Unlicense，公共领域）。规则页、
  `deploy/rules/LICENSES.md` 与 `docs/THIRD_PARTY.md` 已按现行条款展示；PLAN
  原文不改。

- `cargo-deny` 的 `ignore` 列表含 3 个未维护 crate；其中 `chrono` 被
  `clickhouse`/`sqlx` 等传递依赖使用，迁移成本高，暂无排期。
- 豁免项 `G4-DEV-SVELTEKIT-2.70.4`（评审日期 2026-12-16）：
  - 包/公告：`@sveltejs/kit 2.70.4`（devDependency）1 high + 1 moderate +
    2 low，以及传递依赖 `cookie 0.6.0` low。
  - 范围：仅构建/开发工具链，不进入 5 个生产 `dependencies`，静态产物中
    不包含 SvelteKit 服务端运行时。
  - 接受理由：`web/src/routes/+layout.ts:1` 为 `prerender = true`，
    `@sveltejs/adapter-static` 输出静态站点；未启用 experimental remote
    functions、`query.batch` 或服务端 form action；公告只影响 SvelteKit
    服务端 remote functions form/query/command 路径，交付静态产物不可达；
    `pnpm dev` 仅本地开发使用。
  - 补偿控制：`pnpm -C web audit --prod` 作为阻塞门禁保持 0 漏洞；
    `scripts/supply-chain.sh --strict` 会因 dev high 失败以保持可见；开发
    服务器不暴露到不可信网络。
  - 复评/消除条件：升级到 `@sveltejs/kit >=3.4.1`（同时升级 Vite 8、
    `@sveltejs/vite-plugin-svelte` 7、TypeScript 6/7、`adapter-static` 4，
    并处理 `svelte.config.js` 移除与 `openapi-typescript` TS peer 冲突）
    后消除；若未来启用 remote functions/`query.batch`/服务端 form action、
    取消 `prerender = true` 或暴露 dev server，必须立即重新评估。每个
    release 收口复查一次（P5 复查日期 2026-12-17，见 §7）。
- SBOM 的 npm 许可依赖已安装的 `web/node_modules`（`pnpm licenses list`）：
  `supply-chain.sh` 会用 `pnpm -C web install --frozen-lockfile` 校验同步，
  锁不一致或查询失败 fail-closed；无 pnpm 时非 strict 只可 SKIP（不写文件、
  不报 OK），`scripts/sbom.py --check` 直接失败。不再产出静默
  `NOASSERTION`（仅 `--allow-noassertion` 调试开关）。
- `scripts/ci.sh supply-chain` 为显式可选 stage，未接入 GitHub Actions
  默认 job；默认路径只读校验 SBOM。
- SBOM `dependencies` 只含根组件到直接依赖的边，未枚举传递边（见 §4）。
- S7 要点已由 S9 汇总写入 `CONTEXT.md` P4 S7 章节；S9 补入 `--check` 与
  `--licenses-report` 互斥修正及 `scripts/test_sbom.py` 用例。

## 7. P5 复查（2026-12-17）

在测试服务器（经 `scripts/remote.sh`，同 P4 工具链：rustc/cargo
1.99.1、cargo-audit 0.23.0、cargo-deny 0.22.3、pnpm 12.16.1、Node 24.24.0、
Python 3.13.5）对 v1.0.0 代码/锁文件复跑，不改变豁免口径：

- `python3 scripts/sbom.py --check`：通过（exit 0），
  `docs/sbom/sentinel-sbom.cdx.json is up to date`，`checked 605 components`
  （372 cargo + 233 npm linux-x64，0 `NOASSERTION`），与 P4 S7/S9 口径一致
  （2026-12-17 历史验收值为 605；2026-12-23 新增 `cobe@2.2.1` 后当前为 606）。
- `bash scripts/supply-chain.sh`：`SUPPLY_EXIT=0`。
  - `cargo audit`：`vulnerabilities=0 unmaintained=3`（仍为
    `RUSTSEC-2026-0543 chrono 0.4.46`、`RUSTSEC-2026-0555 chrono-tz 0.10.4`、
    `RUSTSEC-2025-0134 rustls-pemfile 2.2.0`，无新增漏洞/公告；`deny.toml` 精确
    ignore 不变）。
  - `cargo deny check advisories bans licenses sources`：四项 ok，15 条 duplicate
    warning 同前（`multiple-versions = "warn"`）。
  - `pnpm -C web audit --prod`：`No known vulnerabilities found`（生产 5 个依赖
    0 漏洞）；全 lockfile：1 条 dev high `@sveltejs/kit >=2.42.0 <=3.1.0`
    （`G4-DEV-SVELTEKIT-2.70.4` 正式豁免不变，复评日期 2026-12-17 仍无可用
    无痛升级：`>=3.4.1` 需同步大版本升级与 `openapi-typescript` TS peer 冲突）。
  - `scripts/sbom.py --check`、许可证清单生成（`licenses.tsv` 605 components）
    均 OK；`web/node_modules` 与 `pnpm-lock.yaml` 同步校验通过。
- `bash scripts/supply-chain.sh --strict`：按预期退出码 1，唯一失败为
  `FAIL pnpm audit (full lockfile) has high/critical advisories`（即已豁免的
  dev high `@sveltejs/kit`），无其他失败；`--strict` 保持可见、不作阻塞门禁，
  与 §6 豁免口径一致。
- **结论**：P5 无新增未豁免高危漏洞；SBOM 与许可证清单最新（605 components，当时值）；
  3 条 unmaintained 与 dev 工具链豁免维持原处置。最终定版双构建与全量门禁结果
  由发布前最终校验记录（检查项见 `docs/P5_ACCEPTANCE.md` §7）。
