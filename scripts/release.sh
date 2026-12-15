#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p artifacts
name=$(node scripts/release.mjs)
(cd dist && shasum -a 256 -c "$name.tar.gz.sha256")
smoke=$(mktemp -d "$PWD/artifacts/install.XXXXXXXX")
tar -xzf "dist/$name.tar.gz" -C "$smoke"
export HOME="$smoke/home" XDG_CONFIG_HOME="$smoke/home/config" RQM_PQC_INSTALL_DIR="$smoke/isolated installation"
"$smoke/$name/scripts/install.sh" --demo
tool="$RQM_PQC_INSTALL_DIR/bin/rqm-pqc"
"$tool" bind --project "$RQM_PQC_INSTALL_DIR/demo"
"$tool" inventory --binding default
"$tool" install-host --host cursor
test ! -e "$HOME/.cursor/mcp.json"
"$tool" install-host --host cursor --apply
"$tool" doctor --host cursor
"$tool" uninstall-host --host cursor --apply
if "$tool" doctor --host cursor;then exit 1;fi
"$tool" unbind
if "$tool" inventory --binding default;then exit 1;fi
