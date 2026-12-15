#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p artifacts
work=$(mktemp -d "$PWD/artifacts/demo.XXXXXXXX")
tool=$PWD/bin/rqm-pqc
export RQM_PQC_OPENSSL=$PWD/bin/openssl
cp -R demo "$work/app"
cd "$work"
export RQM_PQC_ROOT=$PWD/app
expect_regression() {
 local code=0
 "$tool" verify_migration --json >"$1.json" || code=$?
 [[ $code == 1 ]] && grep -q '"outcome":"classical"' "$1.json" || { echo "failed to detect classical configuration"; exit 1; }
}
"$tool" inventory > inventory.md
"$tool" plan_migration > plan.md
"$tool" test_compatibility > matrix.md
expect_regression before
"$tool" configure_tls --apply
"$tool" generate_integration --apply
(cd app && go test -count=1 -v ./...) | tee application.log
"$tool" generate_report --json > report.json
"$tool" generate_report | tee report.md
cp -R app regressed
sed 's/tls.X25519MLKEM768, //g' app/tls_config.go > regressed/tls_config.go
RQM_PQC_ROOT=$PWD/regressed expect_regression regression
if (cd regressed && go test -count=1 -v .) >negative.log 2>&1; then
 echo "regression test unexpectedly passed";exit 1
fi
grep -q 'outcome=classical' negative.log
grep -q 'FAIL: TestRQMPostQuantum' negative.log
cp -R ../../demo strict
"$tool" configure_tls --project strict --profile strict --apply
(cd strict && go test -count=1 -v .) | tee strict.log
"$tool" generate_report --project strict --profile strict --json >strict.json
printf 'Evidence and migrated example in %s\n' "$work"
