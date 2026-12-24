# Sentinel 打包、校验与可复现构建

本文说明 `scripts/package.sh` 产出的发布包、可复现性验证、包校验、负向测试以及
可选的 Docker 打包。安装步骤见 `docs/INSTALL.md`。

## 1. 发布包布局

`scripts/package.sh` 默认输出到 `target/dist/`（不提交进仓库）：

```text
target/dist/
├── sentinel-<version>-linux-x86_64.tar.gz
└── sentinel-<version>-linux-x86_64.tar.gz.sha256
```

tarball 顶层只有一个目录，内容如下：

```text
sentinel-<version>-linux-x86_64/
├── bin/sentinel                                  # release 二进制，内嵌 WebUI
├── etc/sentinel/sentinel.toml                    # 来自 config/sentinel.example.toml（0640）
├── lib/systemd/system/
│   ├── sentinel.service
│   ├── sentinel-control.socket
│   ├── sentinel-control@.service
│   ├── suricata.service.d/sentinel.conf
│   └── clickhouse-server.service.d/sentinel.conf
├── share/sentinel/
│   ├── rules/{README.md,LICENSES.md,overrides/{disable,enable,modify}.conf}
│   ├── suricata/{README.md,*.yaml.tmpl,rules/sentinel.rules}
│   ├── clickhouse/backfill-et-classification.sql
│   └── scripts/
│       ├── backup.sh restore.sh upgrade.sh rollback.sh install.sh uninstall.sh service-control-helper.py
│       └── lib/{archive.sh,archive_check.py,paths.sh}
├── share/doc/sentinel/
│   ├── LICENSE
│   ├── THIRD_PARTY.md
│   ├── SUPPLY_CHAIN.md
│   ├── INSTALL.md
│   ├── PACKAGING.md
│   ├── UPGRADE.md
│   ├── ADMIN.md
│   ├── USER.md
│   ├── RUNBOOK.md
│   ├── KNOWN_ISSUES.md
│   ├── CHANGELOG.md
│   └── sbom/sentinel-sbom.cdx.json
├── manifest.json
└── SHA256SUMS
```

- 不包含 `docs/PLAN.md`、源码树、`Cargo.lock`、`node_modules`、构建目录、任何
  `*-drill.sh` 演练脚本或测试脚本。
- P5/发布必需项缺失时 `package.sh` 直接失败：运维脚本
  `backup.sh restore.sh upgrade.sh rollback.sh install.sh uninstall.sh
  service-control-helper.py`、共享库
  `scripts/lib/{archive.sh,archive_check.py,paths.sh}`、ClickHouse 回填 SQL
  `deploy/clickhouse/backfill-et-classification.sql`（包内
  `share/sentinel/clickhouse/backfill-et-classification.sql`）、文档
  `LICENSE docs/THIRD_PARTY.md docs/SUPPLY_CHAIN.md docs/INSTALL.md
  docs/PACKAGING.md docs/UPGRADE.md docs/ADMIN.md docs/USER.md docs/RUNBOOK.md
  docs/KNOWN_ISSUES.md docs/CHANGELOG.md` 与 SBOM。仓库内的 `docs/FAULT_DRILLS.md`、
  `docs/STABILITY.md`、UAT 执行包与自动证据（`docs/UAT.md`、`docs/UAT_EVIDENCE.md`、
  `docs/uat-evidence/`）、验收报告（`docs/P4_ACCEPTANCE.md`、`docs/P5_ACCEPTANCE.md`）
  与移交记录（`docs/HANDOVER.md`）是仓库验收/交接证据，和演练证据一样不随发布包
  分发。
- 包内文件权限：二进制与运维脚本 `0755`，配置 `0640`，文档/单元/清单/库/SQL
  `0644`，目录严格 `0755`（`archive_check.py` 与 `verify-package.sh` 都强制检查）；不允许
  setuid/setgid/sticky 或组/其他写。
- tar 条目 owner/group 归一为 `0/0`，按路径排序，mtime 固定为
  `SOURCE_DATE_EPOCH`，使用 GNU tar + `gzip -n -9`，不写主机路径或 gzip 原始
  文件名/时间戳。`package.sh` 入口设置 `umask 022`。
- 暂存完成后自动运行 `scripts/lib/leak_scan.py`（含二进制）扫描主机/构建路径
  泄漏，发现即失败；`verify-package.sh` 对解包内容再次运行同一扫描。扫描模式
  包含常见宿主 home 路径、构建临时目录、内部构建主机别名/前缀等；发布包文本、
  文档、脚本与二进制都不应命中。

`manifest.json` 记录：

- `package`：名称、版本、归档名、格式、目标平台；
- `sentinel`：版本（必须与 `[workspace.package].version` 和二进制 `--version`
  一致）、二进制路径/大小/sha256（路径固定为 `bin/sentinel`）、`build_commit`
  （`SENTINEL_BUILD_COMMIT` 或 git HEAD，无 git 时为 `unknown`）、`build_time`
  （由 `SOURCE_DATE_EPOCH` 生成的 UTC 时间）、`source_date_epoch`；
- `toolchain`：`rustc`、`cargo`、`node`、`pnpm` 版本；
- `web`：`version`（写入 SvelteKit `kit.version.name` 的确定性版本串，默认
  `<package version>+<SOURCE_DATE_EPOCH>`，可用 `SENTINEL_WEB_VERSION` 覆盖）、
  `asset_token`（来自 `web/build/index.html` 的哈希资源名）、整棵 `web/build`
  文件树的摘要 `tree_sha256` 与文件数；
- `files`：按路径排序的全部 payload 文件（不含 `manifest.json` 与
  `SHA256SUMS`）、大小和 sha256；
- `licenses`：项目许可文件、第三方许可、供应链文档与 SBOM 路径；
- `disclaimer`：许可与免责声明。

`SHA256SUMS` 覆盖除自身外的所有包内文件（包括 `manifest.json`），按路径排序，
可用 `sha256sum -c SHA256SUMS` 校验。

`.sha256` sidecar 必须是严格单行 `<64位小写hex>  <tarball 基名>`；安装脚本与
校验脚本都要求 sidecar 存在且文件名、hash 匹配（安装脚本可用 `--sha256`
显式替代；不会静默跳过）。

## 2. 构建与参数

```sh
# 工具链（在开发服务器上先 source scripts/lib/env.sh）
scripts/package.sh                           # 输出到 target/dist
scripts/package.sh --out /tmp/out
scripts/package.sh --reproducible-check     # 连续构建两次并比较
scripts/package.sh --verify <tarball>       # 等价于 verify-package.sh
```

`--version` 可省略（取 `[workspace.package].version`）；如果显式传入的值与
`Cargo.toml` 不一致，脚本在构建前直接失败，构建后还会校验二进制首行
`--version` 精确等于 `sentinel <version>`。

构建步骤：

1. `scripts/lib/env.sh` 把 pnpm/cargo/Node 24 放到 PATH；
2. `pnpm -C web install --frozen-lockfile`，删除旧 `web/build` 后使用与
   `web/vite.config.ts` 等价的插件配置执行 `pnpm -C web exec vite build`：
   仓库的 `web/svelte.config.js` 不设置 `kit.version`，SvelteKit 默认用
   `Date.now().toString()` 写入 `_app/version.json` 并影响多个资源内容哈希，
   导致两次构建不一致。`package.sh` 在仓库外的临时目录生成一个 Vite 配置
   （符号链接 `web/node_modules`，导入现有 `web/svelte.config.js` 的
   `adapter`/`paths` 等选项），只额外固定
   `kit.version.name = $SENTINEL_WEB_VERSION`（默认
   `<version>+<SOURCE_DATE_EPOCH>`，可显式覆盖）；不修改 `web/` 下的源码文件；
3. 设置 `SOURCE_DATE_EPOCH`、`CARGO_INCREMENTAL=0` 与
   `RUSTFLAGS="--remap-path-prefix=<repo>=/sentinel --remap-path-prefix=<HOME>=/build"`，
   执行 `cargo build --release -p sentinel`；`RUSTFLAGS` 基于调用前捕获的值
   构造，重复构建不会重复追加；
4. 校验二进制内嵌 WebUI：从 `web/build/index.html` 取
   `_app/immutable/*.js` 标记，用 `grep -a -F` 确认它出现在二进制中，并确认不含
   `NO_WEB_BUILD` 占位符，同时校验二进制 `--version`；
5. 按第 1 节布局暂存文件，生成 `manifest.json` 与 `SHA256SUMS` 并运行泄漏扫描；
   打包并写 `.sha256` sidecar。

`SOURCE_DATE_EPOCH` 策略：正式发布必须显式设置 `SOURCE_DATE_EPOCH`（通常取发布
commit 时间）并传入 `SENTINEL_BUILD_COMMIT`。脚本在未显式设置时不会失败，而是
依次回退到 `git log -1 --format=%ct`，在没有 `.git` 的同步工作树
（`scripts/remote.sh`）上回退到 `Cargo.toml` mtime 并打印 `[package] WARN`；该
回退仅用于开发/可复现演练，正式发布流程必须显式传入，不得依赖回退；manifest 会
记录实际使用的 epoch。

## 3. 可复现验证

```sh
scripts/package.sh --reproducible-check
```

该命令不会写入 `target/dist`，而是在临时目录内连续做两次构建与打包：

- 每轮删除 `web/build`、重新 `pnpm install --frozen-lockfile` + 临时 Vite 配置
  构建 WebUI；
- 每轮 `touch crates/sentinel/build.rs crates/sentinel/src/lib.rs` 后重新 release
  编译，强制 Sentinel crate、build.rs 与 WebUI 嵌入重新生成；Rust 依赖产物沿用
  target 缓存（这不是全量 clean）；
- 两轮分别计算二进制、WebUI 文件树、`manifest.json` 与 tarball 的 sha256 并逐项
  比较（每轮暂存时也会运行泄漏扫描），任一项不同即非零退出。

早期运行实测发现 SvelteKit 默认 `Date.now()` 版本串会让两轮 WebUI 资源哈希全部
变化；固定版本串后两轮 WebUI 文件树、二进制、`manifest.json` 与 tarball 均一致。
这项验证证明**同一主机、同一工具链、同一源码**下的重复构建一致；没有声称跨
编译器版本、跨 glibc/gzip 版本或跨机器的 bit-for-bit 可复现。如果未来上游依赖
再次引入时间戳或随机输出，`--reproducible-check` 会直接失败而不伪造比较结果。

CI 门禁仍使用 `bash scripts/ci.sh fmt clippy test web openapi embed`（或按需加
`supply-chain`）；打包与可复现检查是显式发布步骤，不加入默认阶段。

## 4. 包校验与负向测试

```sh
scripts/verify-package.sh target/dist/sentinel-<version>-linux-x86_64.tar.gz
# 保留解包临时目录用于排查：
scripts/verify-package.sh <tarball> --keep
```

校验内容：

1. tarball 与 sidecar 先以 no-follow/普通文件检查复制到本次运行的 0700 私有
   工作目录固定副本，之后所有校验与解包都只用副本；源 tarball/sidecar 必须是
   普通文件且非 symlink。sidecar 必须存在且严格单行、文件名匹配、hash 与 tarball
   一致；
2. 解包前用 `scripts/lib/archive_check.py` 列出全部成员：仅普通文件/目录，
   拒绝 symlink/hardlink/设备/FIFO/稀疏成员/控制字符/绝对路径/`.`/`..`/空组件/
   重复名/owner 非 0:0/setuid/setgid/sticky/组外写/超限条目与大小；目录必须
   严格 `0755`；只有一个 `sentinel-*` 顶层目录；
3. 使用 `--no-same-owner` 解包到 0700 临时目录，复查整棵树只含普通文件和目录，
   无链接/设备/FIFO；
4. 必需文件齐全，检查所有文件与目录权限（不允许组外写、setuid/setgid/sticky；
   目录需严格 `0755`，文件需 owner 可读），并核对关键文件精确 mode；
5. 先严格解析 `SHA256SUMS` 全部行（`64位小写hex + 两个空格 + safe 相对路径`，
   拒绝绝对路径/控制字符/`.`/`..`/重复、要求按路径排序），核对清单与包内文件
   集合一致后逐个计算 sha256 校验，不把原始行直接交给 `sha256sum -c` 读取路径；
6. `manifest.json`：`binary` 必须为 `bin/sentinel`；所有 `files`/`licenses` 路径
   规范化（拒绝控制字符、symlink 组件、逃逸）后必须位于解包根内且为普通文件非
   symlink；`asset_token` 限制字符集与长度；`web.version` 有效；`files` 大小/sha
   与磁盘一致；包名/版本/归档名一致；
7. 运行 `bin/sentinel --version`（首行必须精确等于 `sentinel <manifest version>`，
   防 `0.1.0-rc` 误配 `0.1.0`）与
   `bin/sentinel config check --config etc/sentinel/sentinel.toml`；
8. 在二进制中查找 manifest 的 WebUI 资源标记与 `_app/immutable/*.js`，确认不含
   `NO_WEB_BUILD`；
9. 运行主机/构建路径泄漏扫描（文本、文档、脚本与二进制）；
10. `systemd-analyze` 可用时，检查主单元只有一个 `ExecStart` 且等于
    `/usr/bin/sentinel serve --config /etc/sentinel/sentinel.toml`，检查
    `sentinel-control.socket` 的 `ListenStream=/run/sentinel-control/control.sock`/
    `Accept=yes`/`MaxConnections=8`/`MaxConnectionsPerSource=2`/
    `TriggerLimitIntervalSec=10`/`TriggerLimitBurst=20`/`SocketUser=sentinel`/
    `SocketGroup=sentinel-capture`/`SocketMode=0600` 等字段，以及
    `sentinel-control@.service` 只有一个
    `ExecStart=/usr/lib/sentinel/scripts/service-control-helper.py`、
    `ReadWritePaths=-/var/lib/sentinel -/etc/systemd/timesyncd.conf.d -/etc/chrony/sources.d`
    与 socket/oneshot/超时字段；再复制到临时目录把 `ExecStart` 指向解包后的
    `bin/sentinel` 与 `share/sentinel/scripts/service-control-helper.py`，分别运行
    `systemd-analyze verify --man=no`；同时检查两个 drop-in 结构。未安装
    `systemd-analyze` 时记录 SKIP，不失败。

负向测试脚本 `scripts/test-packaging.sh` 需要一个已构建的发布包（默认查找
`target/dist/sentinel-*-linux-x86_64.tar.gz`，也可传路径）：

```sh
scripts/test-packaging.sh target/dist/sentinel-1.0.0-linux-x86_64.tar.gz
```

它覆盖 sidecar 缺失/篡改/文件名不匹配、归档篡改、symlink/hardlink/`../`/
绝对路径/重复成员/控制字符/稀疏成员/setuid 或组外写/目录非 0755、SHA256SUMS
路径逃逸与控制字符、manifest 路径逃逸、版本精确匹配、条目/大小限制、主机路径
泄漏；以及 tarball 私有副本不受原路径替换影响、符号链接源文件拒绝、`install.sh`
的 tarball 校验、`--sha256` 替代、prefix/destdir 路径穿越与 symlink 逃逸、live
root helper 逐级 symlink 拒绝、`--destdir` 自动 no-user 且不调用宿主用户管理命令、
staging（tarball、解包目录、仓库根）安装后 `/usr/share/doc/sentinel` 含全部必需文档
与 SBOM 且权限 0644、拒绝 `--init-admin`、配置保护与 `--force` 备份（含 dangling
symlink 备份路径）、解包包内脚本无 `--from` 自动探测与安装副本清晰报错、`uninstall.sh --purge`
护栏与 symlink 安全删除、staging 安装/卸载的 `sentinel-control` 两个 unit 与
helper 脚本断言；staging 安装创建空的 `/etc/systemd/timesyncd.conf.d`（`0755`，
不写 NTP 配置文件），仅当 `/etc/chrony` 已存在时创建空的 `/etc/chrony/sources.d`；
staging 卸载只删除 `sentinel.conf`/`sentinel.sources` 与空目录，保留非 Sentinel
文件和调用宿主 `systemctl` 的断言同步覆盖。并调用
`scripts/test-service-control.sh` 在临时目录用假 `systemctl`（记录调用时间）、
假 `timedatectl`/`chronyc`、临时锁路径（`SENTINEL_CONTROL_NTP_LOCK` 等）与临时
NTP 配置根（`SENTINEL_CONTROL_NTP_ETC`）验证 helper 六个固定动作
（`guard-upgrade`/`restart-sentinel`/`reload-suricata`/`ntp-status`/`apply-ntp`/
`ntp-resync`）：guard `release`/EOF 释放锁与 `restart-sentinel` commit 前不重启、
commit 后立即第二个 `ok` 与 2 秒延迟、busy/unknown/参数拒绝、错误单行化
（无控制字符）与状态目录安全（symlink/非目录/权限过宽）；NTP 部分覆盖服务检测
优先级、状态字段解析与降级、timesyncd/chrony drop-in 内容与 0644、启用/禁用
systemctl 调用顺序、chrony.conf 缺少 `sourcedir` 拒绝、目录缺失/符号链接/权限
过宽拒绝、旧配置与 `UnitFileState`/`ActiveState` 恢复、`apply-ntp` 输入校验
（含数字单标签 `123`/`1.2.3` 拒绝与 `123abc`/`123.example.com` 接受）与第二行
超时、NTP 控制锁 `busy`（`apply-ntp`/`ntp-resync` 回 `busy`，`ntp-status` 只读
不受影响）、超时常量（`systemctl show`/`timedatectl`/`chronyc` 3 秒、NTP
systemctl 15 秒、既有动作 `run_program` 默认无超时）、`ntp-resync` 仅重启活跃服务
（已安装但 inactive 返回 `ntp_no_service: no active NTP service found`）、错误码
与单行 OSError 处理（不碰宿主 `/var/lib/sentinel`、`/etc` 或正式服务）。
`install.sh` 另有测试专用环境变量组合
`SENTINEL_TEST_LIVE_ROOT=<dir> SENTINEL_INSTALL_TEST_LIVE_ROOT=1`（要求
`--no-systemd --no-admin`，自动强制 `no_user=1` 并在未传 `--no-user` 时 WARN，
不能与 `--destdir` 同用），只用于让 live-root `dest_path` 逐级 symlink 检查走
真实安装调用路径，生产环境不要设置。测试全部在临时目录运行并清理。

## 5. Docker（可选）

Docker 只是可选交付路径，主交付仍是 systemd + `scripts/install.sh`。当前已验证
范围仅限镜像 build、镜像元数据/非 root 用户、`--version` 与 `config check`/
镜像健康检查命令；未验证完整服务链路（ClickHouse/Suricata 联调）。

`packaging/Dockerfile` 是两阶段构建，两阶段都使用固定 digest 的
`debian:trixie-slim` 基础镜像
（`debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0`）：

- 构建前运行 `scripts/package.sh` 生成 `target/dist/`；
- builder 阶段安装 `python3`，只 COPY 指定 `ARG SENTINEL_TARBALL` 的 tarball 与
  sidecar（以及 `scripts/lib/archive_check.py`）；先校验 sidecar 与
  `archive_check.py` 成员规则，再 `--no-same-owner` 解包；解包后校验包内
  `SHA256SUMS`、二进制 `--version` 与 `SENTINEL_VERSION` 一致、manifest 版本、
  WebUI 标记存在且无 `NO_WEB_BUILD`、`config check`；然后只把二进制、配置
  （`server.bind` 改为 `0.0.0.0:8080`）、运维脚本/共享库、规则/Suricata 模板与
  文档暂存到 `/outfs`；
- 最终阶段只通过 `COPY --from=builder` 复制上述二进制/配置/脚本/文档，不包含
  tarball、sidecar 或 builder 层中的临时文件；写入 OCI labels：`title`、
  `version`、`revision`、`source`、`licenses`；
- 最终镜像创建 `sentinel`/`sentinel-capture` 非 root 用户与目录，声明
  `/var/lib/sentinel`、`/var/log/sentinel` 卷；
- 健康检查通过 `curl` 请求真实 API `http://127.0.0.1:8080/api/v1/health`，要求
  返回 JSON 含 `version` 字段（200 或 ClickHouse 不可达时的 503 均可，验证进程与
  API 实际响应；不只看配置文件）。

构建命令（在仓库根目录）：

```sh
version="$(sed -n '/^\[workspace\.package\]/,/^\[/ s/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
scripts/package.sh
DOCKER_BUILDKIT=1 docker build -f packaging/Dockerfile \
    --build-arg SENTINEL_VERSION="${version}" \
    --build-arg SENTINEL_TARBALL="sentinel-${version}-linux-x86_64.tar.gz" \
    --build-arg SENTINEL_REVISION="${SENTINEL_BUILD_COMMIT:-unknown}" \
    -t "sentinel:${version}" .
```

`packaging/Dockerfile.dockerignore` 只允许
`target/dist/sentinel-*-linux-x86_64.tar.gz` / `.sha256`、
`scripts/lib/archive_check.py` 与 `packaging/Dockerfile` 进入构建上下文；
builder 的 COPY 只取 `ARG SENTINEL_TARBALL` 指定的那一个 tarball 与 sidecar，
不会把整个仓库送给 Docker daemon。

本地 compose 示例（在仓库根目录执行，先 `scripts/package.sh`）：

```sh
docker compose -f packaging/docker-compose.yml up --build -d
```

compose 的构建参数使用环境变量 `SENTINEL_VERSION`、`SENTINEL_TARBALL`
（默认 `1.0.0` 对应的 `sentinel-1.0.0-linux-x86_64.tar.gz`；其他版本请同时显式
传入 `SENTINEL_VERSION=<version>` 与
`SENTINEL_TARBALL=sentinel-<version>-linux-x86_64.tar.gz`）与
`SENTINEL_BUILD_COMMIT`。

- 只把 `127.0.0.1:8080:8080` 映射到本机回环；远程访问需自备 TLS 反代。
- ClickHouse 与 Suricata 不在 compose 内：默认配置指向 `127.0.0.1:8123`，容器
  里不存在该服务；可用自定义 `/etc/sentinel/sentinel.toml` 挂载覆盖。
- 镜像没有初始管理员；需要时在容器内显式运行
  `sentinel --config /etc/sentinel/sentinel.toml user add admin --role admin`。
- 容器内没有 systemd，`sentinel serve` 以前台进程运行并受 Docker 重启策略管理。

## 6. 限制与已知偏离

- 发布二进制是动态链接 glibc 的 Linux 构建，只面向当前构建架构（`x86_64`；
  脚本可识别 `aarch64` 但未在 CI 验证）。不提供静态 musl 构建。
- 发布包不包含也不安装 Suricata、ClickHouse、GeoIP 数据库或下载后的规则内容；
  示例配置中的在线规则源 URL 保持仓库现状（URLhaus 旧地址可能返回 410）。
- 安装脚本的 `--init-admin` 需要 `python3` 生成随机口令；从 tarball 安装需要
  `python3` 做归档校验；启用 systemd（含 `--destdir --systemd` 暂存单元）也需要
  `python3` 安全改写并校验单元文件，脚本会在写任何目标文件前检查并明确报错。
  `--no-user` 只设置权限位、不修改属主，且 `--destdir` 会自动强制该行为；首次
  登录强制改密未在应用中实现，只由安装流程提示立即 `sentinel user passwd`，口令
  会出现在 stdout 一次，避免重定向到持久日志。
- `leak_scan.py` 是有限的启发式字符串扫描（覆盖常见宿主 home 路径、构建临时目录、
  内部主机别名/前缀与 Windows 用户目录形式），不是通用 secret 扫描；命中即失败，
  未命中不代表不存在其他敏感信息。
- 自动化测试只验证 `--destdir` staging、打包/校验/负向用例、live-root 路径
  helper 与测试专用虚拟 live root 安装；真实 root live systemd 安装、服务启动与
  宿主用户/组创建需在目标机人工验证。
- live-root 路径安全目前是分步 check-then-use：`checked_system_path` 在写入/
  `chmod`/`chown` 前检查组件非 symlink，但后续操作没有使用 dirfd/openat 做 fd 级
  绑定校验。若 `/var/lib/sentinel` 等目录属于可被服务用户改写的属主，仍存在并发
  替换 symlink 的残余竞态窗口；安装/升级应在受控维护窗口执行，后续可评估用
  openat2/resolve 或 fd 级写入进一步硬化。
- 不提供代码签名/公证；完整性与来源校验依赖 tarball sidecar、包内
  `SHA256SUMS` 与 `manifest.json`。SBOM 与第三方许可见
  `share/doc/sentinel/SUPPLY_CHAIN.md`、`THIRD_PARTY.md` 和
  `sbom/sentinel-sbom.cdx.json`。
- `scripts/package.sh` 以仓库当前工作树为输入，必须带上 pnpm、Node 24 与
  `rust-toolchain.toml` 固定工具链；远程同步后没有 `.git`，此时 `build_commit`
  为 `unknown`，需要可追溯的 commit 请传 `SENTINEL_BUILD_COMMIT`。
- Docker 仅验证 build/inspect、最终镜像不含 tarball/sidecar/构建源码、非 root
  用户、版本/config check 与健康检查命令，未跑完整 ClickHouse/Suricata 服务链路。
