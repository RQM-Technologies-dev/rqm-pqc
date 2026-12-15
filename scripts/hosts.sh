#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p artifacts
base=$(mktemp -d "$PWD/artifacts/check.XXXXXXXX")
for host in codex claude cursor; do
 cp -R demo "$base/$host"
 dir=$(node scripts/package.mjs "$base/$host")
 node scripts/check-host.mjs "$host" "$dir" "$base/$host"
done
