#!/usr/bin/env bash
# Run only the three checked-in services and disposable negative controls.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p artifacts
dir=$(mktemp -d "$PWD/artifacts/https.XXXXXXXX")
tool=$PWD/bin/rqm-pqc
export GOWORK=off
(cd examples/exporter && go mod download && go mod verify)
run() {
 local app=$1 profile=$2 name=$3 want=$4 code=0
 "$tool" verify_application --project "$app" --profile "$profile" --json > "$dir/$name.json" || code=$?
 node --input-type=module - "$dir/$name.json" "$want" "$code" "$profile" <<'JS'
import fs from 'node:fs';
import assert from 'node:assert/strict';
const [file,want,code,profile]=process.argv.slice(2);
const data=fs.readFileSync(file,'utf8');
const r=JSON.parse(data);
assert(!data.includes('PRIVATE KEY')&&!data.includes('secret-canary')&&!data.includes('127.0.0.1'));
assert.equal(r.profile,profile);
assert.equal(Number(code),want==='passed'?0:1);
assert.equal(r.status,want==='classical'?'failed':want);
if(want!=='unverified'){
 assert.equal(r.connections.length,4);
 const outcomes=r.connections.map(c=>c.observed.outcome);
 if(want==='classical')assert(outcomes.every(o=>o==='classical'));
 if(want==='passed'){
  const legacy=profile==='strict'?'rejected':'classical';
  assert.deepEqual(outcomes,['hybrid','hybrid',legacy,legacy]);
  for (const c of r.connections)if(c.observed.outcome!=='rejected')assert.equal(c.http_status,200);
 }
 console.log(file.split('/').at(-1),r.status,outcomes.join(','));
}
JS
}
for name in demo api exporter; do
 src="examples/$name"
 if [[ $name == demo ]];then src=demo;fi
 app="$dir/$name"
 cp -R "$src" "$app"
 run "$app" compatible "$name-before" classical
 if [[ $name == exporter ]];then
   # A test copy only. This version does not accept a hybrid group name in YAML.
   sed '/curve_preferences:/d' "$src/web.yml" > "$app/web.yml"
 else
   "$tool" configure_tls --project "$app" --apply >/dev/null
   (cd "$app" && go test -count=1 -run '^TestRQMPostQuantum$' .)
 fi
 run "$app" compatible "$name-after" passed
 run "$app" strict "$name-downgrade" failed
 "$tool" verify_application --project "$app" --before "$dir/$name-before.json" --html > "$dir/$name.html"
 grep -q '<th>Before</th>' "$dir/$name.html"
 grep -q 'X25519MLKEM768' "$dir/$name.html"
 if [[ $name != exporter ]];then
   cp -R "$src" "$dir/$name-strict"
   "$tool" configure_tls --project "$dir/$name-strict" --profile strict --apply >/dev/null
   run "$dir/$name-strict" strict "$name-strict" passed
   cp "$src/"*.go "$app/"
 else
   cp "$src/web.yml" "$app/web.yml"
 fi
 run "$app" compatible "$name-regressed" classical
done
# A correct factory is insufficient when startup code changes the actual server.
cp -R "$dir/demo-strict" "$dir/override"
sed -e '/^import (/a\
 "crypto/tls"
' -e 's/return \&http.Server{/cfg := ServerTLS(); cfg.CurvePreferences = []tls.CurveID{tls.X25519}; println("secret-canary"); return \&http.Server{/' -e 's/TLSConfig: ServerTLS()/TLSConfig: cfg/' demo/main.go > "$dir/override/main.go"
"$tool" verify_migration --project "$dir/override" --profile strict --json > "$dir/reconstructed.json"
run "$dir/override" strict override classical
# An environment variable on its own cannot authorize executing the module.
rc=0
RQM_PQC_ROOT="$dir/override" "$tool" verify_application --json > "$dir/implicit.log" 2>&1 || rc=$?
test "$rc" = 2
# Go defaults should be tested before considering any edit.
cp -R demo "$dir/defaults"
sed '/CurvePreferences:/d' demo/tls_config.go > "$dir/defaults/tls_config.go"
cp "$dir/defaults/tls_config.go" "$dir/original"
run "$dir/defaults" compatible defaults passed
rc=0
"$tool" configure_tls --project "$dir/defaults" --apply --json > "$dir/defaults-plan.json" || rc=$?
[[ $rc == 1 ]] && grep -q unverified "$dir/defaults-plan.json" || exit 1
cmp "$dir/original" "$dir/defaults/tls_config.go"
test ! -e "$dir/defaults/rqm_pqc_test.go"
GODEBUG=tlsmlkem=0 run "$dir/defaults" compatible defaults-disabled classical
# A valid TLS handshake with a failed HTTP response must fail.
cp -R "$dir/defaults" "$dir/broken"
sed 's/io.WriteString(w,/w.WriteHeader(503); io.WriteString(w,/' demo/main.go > "$dir/broken/main.go"
run "$dir/broken" compatible unavailable failed
cp -R "$dir/defaults" "$dir/wrong-cert"
# Deliberately serve a different test certificate. Both clients must reject it.
cat > "$dir/wrong-cert/wrong.go" <<'GO'
package main
import ("crypto/tls";"net";"net/http";"net/http/httptest")
func RQMServe(ln net.Listener,s *http.Server,_ tls.Certificate)error{
 bad:=httptest.NewTLSServer(http.NotFoundHandler())
 defer bad.Close()
 s.TLSConfig.Certificates=bad.TLS.Certificates
 return s.ServeTLS(ln,"","")
}
GO
run "$dir/wrong-cert" strict certificate failed
for negative in certificate unavailable; do
 test "$(grep -o '"outcome":"unverified"' "$dir/$negative.json" | wc -l | tr -d ' ')" = 4
done
printf 'package main\n// secret-canary\n' > "$dir/broken/main.go"
run "$dir/broken" compatible missing unverified
printf 'Application evidence in %s\n' "$dir"
