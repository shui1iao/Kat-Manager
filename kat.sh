#!/usr/bin/env bash
# Kat-Manager —— Kat 服务端一键管理入口
#
#   bash kat.sh                  交互首页
#   bash kat.sh install ss       一键安装（其余用法：bash kat.sh help）
#
# 管理功能内置在 Kat 内核（Kat-Server ≥ 0.9.0 的 `kat manage`）里，本脚本只负责
# 找到或下载内核，然后把全部参数原样交给 `kat manage`。不需要 python3。
#
#   - 本机 /usr/local/bin/kat 已支持 `kat manage`：直接使用它，不下载、不升级。
#   - 否则：从 GitHub Release（shui1iao/Kat-Server）下载 latest（或 KAT_VERSION 指定的
#     版本）到私有临时目录，核对同源 .sha256，再用这份临时内核执行 `kat manage`。
#     首次安装时由 `kat manage` 自己把内核安装到 /usr/local/bin/kat；已有不支持
#     manage 的旧内核时，可用 `bash kat.sh update` 升级。
# 下载或校验失败时不做任何改动。
set -Eeuo pipefail

KAT_MANAGER_VERSION="0.2.0"
KAT_BIN=/usr/local/bin/kat
KAT_REPO=shui1iao/Kat-Server

kat_err() {
	if [[ -t 2 && -z "${NO_COLOR:-}" ]]; then printf '\033[0;31m✖\033[0m %s\n' "$*" >&2; else printf '✖ %s\n' "$*" >&2; fi
	exit 1
}
kat_manage_ok() { "$1" manage capabilities >/dev/null 2>&1; }

if [[ ${1:-} == --manager-version ]]; then
	echo "Kat-Manager $KAT_MANAGER_VERSION"
	exit 0
fi
[[ $(uname -s) == Linux ]] || kat_err 'Kat 服务端只支持 Linux；未做任何改动'
case $(uname -m) in x86_64 | amd64) ;; *) kat_err "Kat 服务端只提供 amd64 版本（当前 $(uname -m)）；未做任何改动" ;; esac
[[ $EUID == 0 ]] || kat_err '请用 root 运行；未做任何改动'

if [[ -x $KAT_BIN && ! -L $KAT_BIN ]] && kat_manage_ok "$KAT_BIN"; then
	# stdin may be the piped script itself (curl | bash): prompts read /dev/tty.
	exec "$KAT_BIN" manage "$@" </dev/null
fi

for kat_tool in curl sha256sum mktemp; do
	command -v "$kat_tool" >/dev/null 2>&1 || kat_err "需要 $kat_tool；未做任何改动"
done
kat_version=${KAT_VERSION:-}
if [[ -z $kat_version ]]; then
	kat_latest=$(curl -fsSL --retry 2 --connect-timeout 15 "${KAT_RELEASE_LATEST_URL:-https://api.github.com/repos/$KAT_REPO/releases/latest}") ||
		kat_err '查询 Kat-Server 最新版本失败；未做任何改动'
	kat_version=$(printf '%s' "$kat_latest" | grep -m1 -oE '"tag_name"[[:space:]]*:[[:space:]]*"v?[0-9]+\.[0-9]+\.[0-9]+"' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+') || true
fi
kat_version=${kat_version#v}
[[ $kat_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || kat_err "无效的 Kat 版本号：${kat_version:-空}；未做任何改动"

kat_tmp=$(mktemp -d)
trap 'rm -rf -- "$kat_tmp"' EXIT
chmod 700 "$kat_tmp"
kat_base=${KAT_RELEASE_BASE_URL:-https://github.com/$KAT_REPO/releases/download}
kat_base=${kat_base%/}
kat_asset="kat-$kat_version-linux-amd64"
curl -fsSL --retry 2 --connect-timeout 15 -o "$kat_tmp/kat" -- "$kat_base/v$kat_version/$kat_asset" ||
	kat_err "下载 $kat_asset 失败；未做任何改动"
curl -fsSL --retry 2 --connect-timeout 15 -o "$kat_tmp/kat.sha256" -- "$kat_base/v$kat_version/$kat_asset.sha256" ||
	kat_err "下载 $kat_asset.sha256 失败；未做任何改动"
kat_want=$(head -c 256 "$kat_tmp/kat.sha256" | awk '{print tolower($1); exit}')
[[ $kat_want =~ ^[0-9a-f]{64}$ ]] || kat_err '.sha256 文件格式无效；未做任何改动'
kat_got=$(sha256sum "$kat_tmp/kat" | cut -d' ' -f1)
[[ $kat_got == "$kat_want" ]] || kat_err "$kat_asset 的 SHA256 与官方 .sha256 不符；未做任何改动"
chmod 700 "$kat_tmp/kat"
kat_manage_ok "$kat_tmp/kat" || kat_err "Kat $kat_version 不包含内置管理功能（需要 Kat-Server ≥ 0.9.0）；未做任何改动"

# Not exec: the EXIT trap must remove the temporary kernel afterwards.
export KAT_MANAGE_SOURCE_SHA256=$kat_got
set +e
"$kat_tmp/kat" manage "$@" </dev/null
kat_rc=$?
set -e
exit "$kat_rc"
