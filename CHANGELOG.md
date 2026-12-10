# 更新日志

## v0.2.0 (2026-12-10)

- **管理功能迁入 Kat 内核**：安装、修改、卸载、查看、迁移、内核更新全部由 Kat-Server ≥ 0.9.0 内置的 `kat manage` 完成；`kat.sh` 只负责找到或下载内核（核对官方 `.sha256`）并转交参数。**不再需要 python3**。
- **一进程 / 一配置**：整台机器一个 `kat.service`、一个 `/etc/kat/config.json`，所有协议都是其中的命名入站；增删改协议用热重载，不打断其它协议。
- **同一协议可以装多个入站**：重复安装自动命名 `<协议>-2`、`-3`，也可用 `--name` 指定。
- **旧布局迁移**：v0.1.x 的「一个协议一个服务」布局用 `kat manage migrate` 迁移，带备份和失败回滚。
- 删除 `kat_manager.py`、`kat_config.py`、`scripts/pin-helpers.sh` 及其 Python 测试；新增 `tests/test_kat_sh.sh`。

## v0.1.4 (2026-11-28)

- **配置契约与 `Kat-Server v0.8.4` 严格对齐**：
  - `kat_config.py`：移除手改配置已废弃的客户端顶层块白名单，避免放行服务端拒绝的旧字段；
  - `dns_server_entry`：禁止在同一条 DNS 上游项中同时填写 `server` 与 `servers`，并将 URL scheme 统一按小写规范化匹配（兼容 `UDP://`、`HTTPS://` 等写法，与 Go `url.Parse` 对齐）；
  - `padding_scheme`：拦截负包序号、负数或 `>65535` 范围、超界 `stop`、重复整数包序号（如 `"0"` 与 `"00"`/`"+0"`）及科学计数法 `c`。
- **私钥软链父目录权限防 TOCTOU 加固**：`check()` 在 `resolve()` 前先核验未解引用私钥路径自身的父目录链属主与写权限，封堵经 `0777`/`01777` 目录软链掉包，同时完整兼容 `/etc/letsencrypt/live/<domain>/privkey.pem` 标准软链。
- **测试与同步**：新增 `tests/test_kat_manager.py` 回归测试集，同步更新 `README.md` 与内置 helper SHA-256 钉扎。

## v0.1.3 (2026-11-23)

- **Python 3.8 兼容修复**：`check()` 内路径归属校验改用 `Path.relative_to()` 替代 Python 3.9+ 专属 `is_relative_to()`，修复 Ubuntu 20.04 等旧系统下的 `AttributeError`。
- **输入边界加固**：交互选择 Shadowsocks 加密方式补齐 `.isascii()` 校验防 Unicode 数字抛 `ValueError`；自备 `--cert` 快照读取改用 `O_NOFOLLOW` 与 `MAX_BYTES` 大小上限保护。
- **文档对齐**：同步 `README.md` 版本说明至 `v0.1.3`。

## v0.1.2 (2026-11-23)

- **内核下载源与发行版 wrapper 钉扎**：正式指向 `shui1iao/Kat-Server`；新增 `scripts/pin-helpers.sh --release-wrapper`，使 Release 附件 `kat.sh` 默认钉死在对应 tag 的 40 位提交 ID，彻底避免后续 `main` 更新导致历史 Release 附件 SHA-256 校验失败。
- **归属与权限加固**：
  - 状态页不再以 root 执行归属不明的二进制；
  - `--binary` 本地安装先复制到受控私有目录并核验摘要后再执行，消除 TOCTOU；
  - 私有目录与关键父路径同时核验属主与权限位；
  - 卸载复用完整 unit/`ExecStart`/systemd `FragmentPath`/`DropInPaths` 归属核验，purge 删共享二进制前重验 SHA-256，仅清理有归属证据的证书/状态文件。
- **运维安全与交互细节**：首装失败按记账回滚；非 TTY 日常安装/修改默认不输出明文密码、交互输入关闭回显、`--credential-file` 校验权限；`--host` 写前校验规范化；`--offline` 明确区分写入与启动状态。

## 0.1.1（2026-10-26）

保留基础管理，只补查看日志与手改有效 0.7 配置的最低兼容。

- 原安装/节点查看/基本字段修改/启停重启/卸载/update 及其失败恢复保持；modify 仍重启运行服务、停止服务只保存。首页 1/2/3、管理 1–7、配色/NO_COLOR、TTY、旧默认输出保留。
- 仅增加管理菜单 8“查看日志”和 `logs <协议> [--lines N] [--follow]`：默认最近100行、无分页、非实时；停止/failed/JSON 无效仍可查受管 journal。固定单位、marker/hash/foreign/drop-in/路径边界不变，不查其他服务日志。
- 用户自己改有效 0.7 JSON；脚本只核对单入站/单身份等原管理不变量，复杂 schema 交真实 kat check。基本修改保留未选高级区，check 临时副本正确隔离新引用路径。
- 不新增 TLS marker 或来源向导。复杂 TLS 无法从旧材料可靠生成客户端时如实提示，不生成错误 link、不假称 ACME 已签发、不降级 insecure；有效配置仍可基础启停/更新。
- 不带入高级管理菜单、统计/连接/select/bans 代理、设置/分区 JSON 编辑器、自动 reload 事务或日志脱密框架。日志可能含私密信息，需自行检查。

- 验证范围：基础格式/配置/生命周期兼容回归 42 项、日志及 0.7 保全定向回归 7 项通过；最终版本另做语法、版本/pin 与 curl/helper 篡改拒绝短验证。未做真实 journal、ACME/DNS 写入、第三方客户端全矩阵或长测；没有修改 Kat 内核。

## 0.1.0

首个版本。从 SS-Rust-Manager / AnyTLS-Manager 开发版 Kat 模式抽出，作为独立的统一管理脚本。

- 入口 `kat.sh`（bash）+ `kat_manager.py` / `kat_config.py`（Python helper）。curl|bash 时下载 helper，并按内置 SHA256 校验。
- 协议：SS（6 种加密方式，SS2022 默认）、AnyTLS、Trojan、SOCKS5，各自一个服务 `kat-<协议>.service`，共用 `/usr/local/bin/kat`。每个协议一个节点。
- 安装就是安装：唯一的冲突判定是端口（任何进程在监听的 TCP 端口；SS 另看 UDP；另一个 Kat 协议的配置）。不读、不碰 ss-rust、anytls 等其他服务，它们在不在都不影响安装。
- 交互首页，配色和布局与 SS-Rust-Manager 一致：
  - 青色边框和标题，绿色的仓库/作者和编号，蓝色分组（=== 协议 === / === 内核 ===）。
  - 显示内核版本和四个协议的状态：运行中（绿）/ 已停止（红）+ 端口、未安装（黄）、已存在（非本脚本安装）/ 异常（红，附原因）。
  - 菜单：1 安装协议、2 管理协议（查看 / 修改 / 启停 / 状态 / 卸载）、3 更新内核、0 退出；每次操作后「按回车继续...」再回到首页。
  - 只在标准输出是终端时输出颜色，`NO_COLOR` 或管道/重定向时不输出 ANSI。
  - 通过 /dev/tty 交互，curl|bash 下可用。
- 节点输出：每个协议都有 Surge / Mihomo / URI 三种格式。终端里分隔线青色、值和三行格式绿色，去掉颜色后文本逐字不变。
  - SS 新增 Mihomo 行。
  - AnyTLS URI 改为把 `/` 编码为 `%2F`。
  - AnyTLS 的 Mihomo 行末尾加上 `"udp":true`：旧 AnyTLS-Manager 格式没有它，mihomo 会让 UDP 走客户端直连而不经节点。
- Trojan：
  - 默认 EC 自签证书，客户端跳过校验。
  - 可用 `--cert/--key [--sni]` 自备证书，客户端校验并带 SNI。
  - 单元标记 `KatManagerTLS=self-signed|supplied`、`KatManagerSNI`，规则严格。
- SOCKS5：强制用户名和密码（缺省随机生成），输出明文警告，拒绝无认证。
- 内核：
  - latest 或 `--version`，`.sha256` 校验，只支持 linux-amd64。
  - `update`：对所有 Kat 配置执行 check → 原子替换 → 刷新标记 → 重启正在运行的服务；任何一步失败自动退回到更新前的内核。成功后不保留旧二进制（不再有回滚件），已是最新版本时不做任何改动。
  - 改动类操作共用 `/run/lock/kat-manager.lock`。
- 卸载：按协议单独卸载。交互询问时默认保留，`--purge` 直接删除。其他 Kat 服务还在时保留内核，最后一个删除时删内核和记录。只处理 Kat 自己的文件。
- 不提供迁移、迁移回滚、接管手工安装、内核回滚。手写的 `kat-<协议>` 显示为「已存在（非本脚本安装）」，安装和管理都拒绝，不覆盖。
- 兼容开发版 Kat 模式装的 `kat-ss` / `kat-anytls`（单元标记、`kernel.json`），当作普通已安装协议管理；它留下的 `migrations/`、`backups/`、`rollback` 字段不读也不报错，`kat.rollback` 在下次成功更新后删除。
- 失败安全：所有改动类命令先完成全部预检和准备（读取校验、端口、下载、`kat check`、目录权限、暂存目录），然后才停止或禁用服务。停服后如果失败，会恢复文件和服务原来的 enabled/active 状态，并如实报告。
- 严格读取器覆盖四个协议的管理格式和内核 0.6.x 的静态规则；Trojan 密码不超过 4096 字节，SOCKS5 用户名/密码 1–255 字节。
