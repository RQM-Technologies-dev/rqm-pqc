#!/usr/bin/env bash
# Run using a disposable host profile only. Native trust decisions stay interactive.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
case ${1:-} in codex|claude|cursor) host=$1;; *) echo 'Use codex, claude or cursor';exit 2;;esac
base=$PWD
tool="$base/bin/rqm-pqc"
mkdir -p artifacts
tmp=$(mktemp -d "$base/artifacts/native.XXXXXXXX")
export HOME="$tmp/home" CODEX_HOME="$tmp/codex" XDG_CONFIG_HOME="$tmp/config" CLAUDE_CONFIG_DIR="$tmp/claude" CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$CODEX_HOME" "$CLAUDE_CONFIG_DIR"
cp -R demo "$tmp/service"
cd "$tmp/service"
"$tool" bind --project "$PWD"
"$tool" install-host --host "$host"
"$tool" install-host --host "$host" --apply
trap '"$tool" uninstall-host --host "$host" --apply' EXIT
"$tool" doctor --host "$host"
case "$host" in
 claude)
   if [[ -t 0 && -t 1 ]];then
    echo 'Review the disposable demo and the trust prompt yourself. Check /mcp, then exit without sending a prompt.'
    claude
   fi
   result=$(claude mcp list)
   grep -E '^post-quantum-cryptography: .*Connected' <<<"$result" >/dev/null || { echo 'Claude connection remains unverified. Check folder trust interactively.';exit 1; }
   echo 'Claude connected. Individual tool calls still need native evidence.';;
 cursor)
   result=$(cursor-agent mcp list-tools post-quantum-cryptography)
   for t in inventory plan_migration generate_integration configure_tls test_compatibility verify_migration generate_report;do
    grep -q "pqc_$t " <<<"$result"
   done
   echo 'Cursor discovered seven tools. Invocation remains separate.';;
 codex) node "$base/scripts/codex-native.mjs";;
esac
