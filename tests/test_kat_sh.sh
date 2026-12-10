#!/usr/bin/env bash
# Offline tests for kat.sh: a fake `kat` binary served by a local HTTP server.
# Runs as root inside a disposable container (kat.sh refuses non-root):
#   docker run --rm -v "$PWD:/src:ro" debian:bookworm bash -c \
#     'apt-get update -qq && apt-get install -y -qq curl python3 >/dev/null && bash /src/tests/test_kat_sh.sh'
# python3 is only used here for the throwaway HTTP server, never by kat.sh.
set -euo pipefail
src=$(cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill "${server:-0}" 2>/dev/null || true; rm -rf -- "$work"' EXIT
pass=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { pass=$((pass + 1)); echo "ok - $*"; }

make_kat() { # $1=path $2=manage-supported(1/0)
	cat >"$1" <<EOF
#!/usr/bin/env bash
if [[ \$1 == manage && \$2 == capabilities ]]; then [[ $2 == 1 ]] && { echo '{"manage_api":1}'; exit 0; }; exit 2; fi
if [[ \$1 == manage ]]; then shift; echo "MANAGE \$*|SHA=\${KAT_MANAGE_SOURCE_SHA256:-}|STDIN=\$(readlink /proc/self/fd/0)"; exit 7; fi
exit 2
EOF
	chmod 755 "$1"
}

mkdir -p "$work/www/v9.9.9"
make_kat "$work/www/v9.9.9/kat-9.9.9-linux-amd64" 1
(cd "$work/www/v9.9.9" && sha256sum kat-9.9.9-linux-amd64 >kat-9.9.9-linux-amd64.sha256)
mkdir -p "$work/www/v8.8.8"
make_kat "$work/www/v8.8.8/kat-8.8.8-linux-amd64" 0
(cd "$work/www/v8.8.8" && sha256sum kat-8.8.8-linux-amd64 >kat-8.8.8-linux-amd64.sha256)
echo '{"tag_name": "v9.9.9"}' >"$work/www/latest.json"
mkdir -p "$work/www/v7.7.7"
make_kat "$work/www/v7.7.7/kat-7.7.7-linux-amd64" 1
echo "0000000000000000000000000000000000000000000000000000000000000000  kat-7.7.7-linux-amd64" >"$work/www/v7.7.7/kat-7.7.7-linux-amd64.sha256"

port=18765
(cd "$work/www" && exec python3 -m http.server "$port" --bind 127.0.0.1 >/dev/null 2>&1) &
server=$!
for _ in $(seq 50); do curl -fs "http://127.0.0.1:$port/latest.json" >/dev/null && break; sleep 0.1; done
export KAT_RELEASE_BASE_URL="http://127.0.0.1:$port" KAT_RELEASE_LATEST_URL="http://127.0.0.1:$port/latest.json"
rm -f /usr/local/bin/kat

run() { set +e; out=$(bash "$src/kat.sh" "$@" 2>&1); rc=$?; set -e; }

run --manager-version
[[ $rc == 0 && $out == "Kat-Manager $(cat "$src/version.txt")" ]] || fail "version: $out"
ok "--manager-version"

run install ss --port 443
want=$(cut -d' ' -f1 "$work/www/v9.9.9/kat-9.9.9-linux-amd64.sha256")
[[ $rc == 7 && $out == *"MANAGE install ss --port 443|SHA=$want|STDIN=/dev/null"* ]] || fail "download path: rc=$rc $out"
ok "no local kat: downloads latest, verifies .sha256, passes args, exit code and source digest"

run --version-should-pass-through
[[ $out == *"MANAGE --version-should-pass-through"* ]] || fail "passthrough: $out"
ok "arguments are passed through verbatim"

KAT_VERSION=8.8.8 run status
[[ $rc == 1 && $out == *"不包含内置管理功能"* ]] || fail "old release: $out"
ok "release without kat manage is refused"

KAT_VERSION=7.7.7 run status
[[ $rc == 1 && $out == *"SHA256 与官方 .sha256 不符"* ]] || fail "bad digest: $out"
ok "digest mismatch is refused"

KAT_VERSION=1.2 run status
[[ $rc == 1 && $out == *"无效的 Kat 版本号"* ]] || fail "bad version: $out"
ok "invalid version is refused"

make_kat /usr/local/bin/kat 1
run view ss
[[ $rc == 7 && $out == *"MANAGE view ss|SHA=|STDIN=/dev/null"* ]] || fail "local path: $out"
ok "local kat with manage is used directly (no download)"

make_kat /usr/local/bin/kat 0
run update
[[ $rc == 7 && $out == *"MANAGE update|SHA=$want"* ]] || fail "old local kernel: $out"
ok "local kat without manage: falls back to the verified download (e.g. update)"
rm -f /usr/local/bin/kat

ls "$work" | grep -q . || true
[[ -z $(find /tmp -maxdepth 1 -name 'tmp.*' -newer "$work" -type d 2>/dev/null | grep -v "^$work$") ]] || fail "temporary directory left behind"
ok "temporary kernel directory removed"
echo "$pass passed"
