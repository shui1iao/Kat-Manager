# Kat-Manager

[![Release](https://img.shields.io/github/v/release/shui1iao/Kat-Manager?style=flat-square&color=2563eb)](https://github.com/shui1iao/Kat-Manager/releases/latest)
[![Shell](https://img.shields.io/badge/Shell-Bash-4EAA25?style=flat-square&logo=gnu-bash&logoColor=white)](kat.sh)
[![Platform](https://img.shields.io/badge/Platform-Linux%20amd64%20(systemd)-1e293b?style=flat-square&logo=linux&logoColor=white)](https://github.com/shui1iao/Kat-Server)

**Kat 服务端一键管理入口 v0.2.0**——一个很小的 bash 脚本：找到或下载 [Kat-Server](https://github.com/shui1iao/Kat-Server) 内核，然后把参数原样交给内核内置的 `kat manage`。

从 v0.2.0 起，管理功能（安装、修改、卸载、查看节点、迁移、内核更新）全部内置在 Kat 内核里（Kat-Server ≥ 0.9.0），**不再需要 python3**。整台机器一个 `kat.service` 进程、一个 `/etc/kat/config.json`，可以同时管理 Shadowsocks、AnyTLS、Trojan、SOCKS5，同一种协议也可以装多个入站。

## 快速开始

支持 **Linux amd64 + systemd**，需要 `root`、`curl`、`sha256sum`。

```bash
curl -fsSLO https://github.com/shui1iao/Kat-Manager/releases/latest/download/kat.sh
bash kat.sh                # 交互首页
bash kat.sh install ss     # 一键安装 SS
bash kat.sh help           # 全部命令
```

机器上已经装了 Kat ≥ 0.9.0 时，也可以直接用 `kat manage …`，效果完全相同。

## 脚本做了什么

1. 本机 `/usr/local/bin/kat` 已支持 `kat manage`：直接执行 `kat manage "$@"`，不下载、不升级。
2. 否则（还没装 Kat，或者是不支持内置管理的旧内核）：从 GitHub Release 下载 latest（或 `KAT_VERSION` 指定的版本）`kat-<版本>-linux-amd64` 和同源 `.sha256` 到私有临时目录并核对，确认它支持 `kat manage` 后，用这份临时内核执行命令，结束后删除临时文件。
   - 首次安装时，`kat manage install` 会把这份已校验的内核安装到 `/usr/local/bin/kat`。
   - 已有旧内核时，用 `bash kat.sh update` 升级；`install` 不会悄悄覆盖不同的内核。
3. 下载或校验失败时不做任何改动。

命令、参数、布局和迁移说明见 [Kat-Server README](https://github.com/shui1iao/Kat-Server#readme) 的「内置管理：kat manage」一节。

## 从旧版本升级

旧布局（v0.1.x：每个协议一个 `kat-<协议>.service`）存在时，`update` 会被拒绝，必须**先迁移、再升级内核**：

- **已装内核是 0.8.4**：
  ```bash
  bash kat.sh migrate --dry-run   # 预览（脚本会临时下载 0.9.0 执行，不改动内核）
  bash kat.sh migrate             # 迁移：备份旧文件，失败自动回滚，端口和凭据不变
  bash kat.sh update              # 再把内核升到 0.9.0
  ```
- **已装内核低于 0.8.4**：新版无法直接迁移。请先用旧版 Kat-Manager v0.1.4（需要 python3）把内核升到 0.8.4：`curl -fsSL -o kat-v0.1.4.sh https://github.com/shui1iao/Kat-Manager/releases/download/v0.1.4/kat.sh && bash kat-v0.1.4.sh update --version 0.8.4`，然后按上面的步骤操作。
- 不要用 install 重新安装覆盖旧布局。手工改过、旧版工具无法识别的布局不保证能自动迁移。

旧版的 `kat_manager.py`、`kat_config.py` 已删除；只有上面「低于 0.8.4」的过渡步骤还需要旧版 v0.1.4。

## 测试 / 镜像用环境变量

| 变量 | 作用 |
| --- | --- |
| `KAT_VERSION` | 指定下载的 Kat-Server 版本（默认 latest） |
| `KAT_RELEASE_BASE_URL` | Release 下载根地址，资产路径为 `v<版本>/kat-<版本>-linux-amd64[.sha256]` |
| `KAT_RELEASE_LATEST_URL` | 返回 `{"tag_name":"vX.Y.Z"}` 的地址 |

`tests/test_kat_sh.sh` 用本地 HTTP 服务和假内核离线测试本脚本（需在一次性容器里以 root 运行，见文件开头说明）。

## Kat 生态组件

| 项目 | 角色 | 仓库 |
| --- | --- | --- |
| **Kat-Manager** | 一键管理入口脚本（本仓库） | [shui1iao/Kat-Manager](https://github.com/shui1iao/Kat-Manager) |
| **Kat-Server** | Linux 服务端代理内核，内置 `kat manage` | [shui1iao/Kat-Server](https://github.com/shui1iao/Kat-Server) |
| **Kat-Client** | Windows 桌面客户端 | [shui1iao/Kat-Client](https://github.com/shui1iao/Kat-Client) |

## 许可

见 [LICENSE](LICENSE)。
