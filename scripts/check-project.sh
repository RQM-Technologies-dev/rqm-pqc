#!/usr/bin/env bash
# Only run against reviewed application code. The application verifier runs Go tests.
set -euo pipefail
base=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "${1:?expected Go project directory}" && pwd)
profile=${2:-compatible}
export PATH="$base/.tools/go/bin:$PATH" GOTOOLCHAIN=local
export RQM_PQC_OPENSSL="$base/bin/openssl"
export CGO_CFLAGS="\"-I$base/.tools/ssl/include\"" CGO_LDFLAGS="\"-L$base/.tools/ssl/lib\""
export CGO_ENABLED=1 OPENSSL_CONF=/dev/null
"$base/bin/rqm-pqc" verify_application --project "$root" --profile "$profile" --json
if [[ -f "$root/rqm_pqc_test.go" ]];then
 cd "$root"
 result=$(go test -count=1 -v -run '^TestRQMPostQuantum$' .)
 grep -q '^--- PASS: TestRQMPostQuantum (' <<<"$result"
 printf '%s\n' 'Application factory passed its TLS regression test.' >&2
fi
