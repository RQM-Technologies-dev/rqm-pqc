#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .tools/acvp
cd .tools/acvp
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files
while read -r sha file; do
 if [[ ! -f $file ]]; then
  dir=${file%-*}
  curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' "$base/$dir/${file##*-}" -o "$file.part"
  mv "$file.part" "$file"
 fi
 echo "$sha  $file" | shasum -a 256 -c -
done < ../../scripts/vectors.sha256
