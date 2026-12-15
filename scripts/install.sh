#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
mode=${1:---demo}
[[ $mode == --demo || $mode == --install ]] || { echo 'Use --demo or --install' >&2; exit 2; }
if [[ -f Makefile ]]; then
 make bootstrap build
 export PATH="$PWD/.tools/go/bin:$PATH"
else
 (shasum -a 256 -c MANIFEST.sha256 >/dev/null)
fi
version=$(node -p "require('./package.json').version")
dest=${RQM_PQC_INSTALL_DIR:-"$HOME/.local/share/rqm-pqc/$version"}
[[ $dest == /* && ! -e $dest && ! -L $dest ]] || { echo "Choose a new absolute RQM_PQC_INSTALL_DIR" >&2;exit 2; }
mkdir -p "$(dirname "$dest")"
mkdir -m 700 "$dest"
cp -R bin plugin demo examples package.json LICENSE NOTICE "$dest/"
mkdir "$dest/scripts"
cp scripts/package.mjs "$dest/scripts/"
if [[ -d licenses ]];then cp -R licenses "$dest/";fi
cd "$dest"
hosts=$(node scripts/package.mjs --binding default)
printf 'CLI %s/bin/rqm-pqc\nHost packages %s\n' "$dest" "$hosts"
if [[ $mode == --demo ]]; then
 tool="$dest/bin/rqm-pqc"
 "$tool" plan_migration --project demo
 "$tool" configure_tls --project demo --apply
 "$tool" test_compatibility --project demo
 "$tool" generate_report --project demo
 if command -v go >/dev/null && go version | grep -Eq 'go1\.(2[7-9]|[3-9][0-9])\.'; then
   "$tool" verify_application --project demo --html > application.html
   printf 'Application report %s/application.html\n' "$dest"
 else
   echo 'Application execution skipped. Install Go 1.27.5 or later to run verify_application.'
 fi
fi
echo 'Choose an authorized project with rqm-pqc bind --project DIR before starting a host.'
