# Verify a Go HTTPS service

`make bootstrap applications` from the source checkout runs all three services on disposable copies and prints the evidence directory. Open demo.html, api.html or exporter.html locally. Each shows the original and migrated outcomes for four fresh HTTPS connections. The script restores the classical policy on a copy and requires verification to fail again.

| Service | Starting configuration | Compatible migration | Strict result |
|---|---|---|---|
| [Simple server](../demo) | X25519 in ServerTLS | Reviewed Go edit | Hybrid only |
| [JSON API](../examples/api) | X25519 in an inline http.Server | Reviewed Go edit | Hybrid only |
| [Prometheus exporter](../examples/exporter) | X25519 in web.yml | Remove the explicit list on the test copy and check the Go defaults through web.Serve | Unsupported by the [v0.21.0 YAML curve parser](https://github.com/prometheus/exporter-toolkit/blob/v0.21.0/web/tls_config.go). Defaults permit fallback, so strict verification fails. |

## Trust and application contract

Run only reviewed Go code in an isolated environment without credentials. This CLI operation runs go test with an ephemeral overlay. Package initializers, dependencies, TestMain, handlers and any custom startup code have the permissions of the invoking account. They can access files, use the network or falsify results. Environment filtering, suppressed output and disabled module downloads do not sandbox the application. MCP never invokes this operation.

The module root must define `func NewServer() *http.Server` returning a fresh server with the application's real handler and TLS policy. The verifier calls that factory for each connection, uses an ephemeral IPv4 loopback port and supplies a temporary ECDSA P-256 localhost certificate. It calls ServeTLS directly, so logic only in main, external proxies, production credentials and deployed endpoints remain outside the test.

For a custom listener or dynamically loaded configuration, define `func RQMServe(ln net.Listener, server *http.Server, cert tls.Certificate) error` in the same package. Serve the supplied listener and server using the same configuration loader as the application and only the supplied ephemeral identity. Preserve the handler and error logger. Return when the server closes. The default runner refuses existing certificate material, dynamic certificate or config callbacks and key loggers. The exporter demonstrates the hook with the toolkit's real file-based configuration path. It starts afresh per observation. A live in-place configuration transition is outside this check.

## Reproduce a migration

From a source checkout after `make bootstrap build`, run this example in Bash. The starting failure is intentional. For another trusted module, prefetch reviewed dependencies with Go 1.27.5 using `GOWORK=off go mod download` and `go mod verify` in that module first.

```bash
set -eu
export PATH="$PWD/.tools/go/bin:$PWD/bin:$PATH"
mkdir -p artifacts
work=$(mktemp -d "$PWD/artifacts/review.XXXXXXXX")
cp -R examples/api "$work/service"
app="$work/service"
rqm-pqc inventory --project "$app"
rc=0
rqm-pqc verify_application --project "$app" --json > "$work/before.json" || rc=$?
test "$rc" = 1
grep -q '"outcome":"classical"' "$work/before.json"
rqm-pqc configure_tls --project "$app" --profile compatible
# Review the proposal before continuing.
rqm-pqc configure_tls --project "$app" --profile compatible --apply
rqm-pqc verify_application --project "$app" --before "$work/before.json" --html > "$work/report.html"
rqm-pqc verify_application --project "$app" --json > "$work/after.json"
rqm-pqc verify_application --project "$app" > "$work/report.md"
./scripts/check-project.sh "$app" compatible
```

For strict mode, repeat from a clean copy and pass `--profile strict` to both verification and configuration, including baseline capture. Use strict as the final argument to check-project.sh. A verified default policy can be left in place. Explicit edits require --apply. The CLI accepts an explicit --project or --binding for application execution. Setting RQM_PQC_ROOT alone cannot authorize it.

## How to read the evidence

- Go and OpenSSL each offer X25519MLKEM768 with X25519 fallback, then X25519 alone. Compatible requires hybrid, hybrid, classical, classical. Strict requires hybrid, hybrid, rejected, rejected.
- Every accepted connection requires a fresh TLS 1.3 handshake, successful localhost certificate verification, a matching server-side observation and an HTTP 200 response to GET / with a nonempty body up to 1 MiB. Redirects are never followed. This verifies transport and availability. It makes no claim about application response semantics.
- Strict rejection requires the client's handshake failure and the server's no-common-group diagnostic. An unrelated error, certificate mismatch, changed diagnostic, timeout, skipped test, failed HTTP request or missing observation cannot pass. The script exercises negative controls for these policies including a runtime override of a correct factory, an alternate certificate, HTTP 503, a missing factory and disabled hybrid defaults.
- The application version hashes the selected root Go sources and module manifests. It excludes tests, generated code, subpackages and external files such as web.yml. Record the source revision and configuration version alongside reports. The exporter can change behavior without a changed source hash. The optional --before comparison imports only four outcome labels from a matching go.mod hash, profile and client order. It cannot authenticate a baseline or replace current evidence.
- A passing result concerns these local requests only. Authentication remains classical. Session resumption, post-quantum signatures, downstream hops and formal validation require separate evidence.

## Reuse in GitHub Actions

Use a trusted checkout on a disposable Ubuntu 24.04 runner with Node 22 and Go 1.27.5 available. Replace the placeholder with the reviewed full commit ID. Keep the required profile fixed in the workflow. Use a read-only token without persisted credentials, avoid production secrets and never run untrusted changes with elevated privileges.

```yaml
permissions:
  contents: read
jobs:
  https-policy:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - run: GOWORK=off go mod download && GOWORK=off go mod verify
      - uses: RQM-Technologies-dev/rqm-pqc@REVIEWED_FULL_COMMIT
        id: https
        with:
          project: .
          profile: strict
```

The composite action bootstraps pinned tools, builds the verifier and returns a local JSON path in `steps.https.outputs.evidence`. It fails on incomplete evidence or unexpected outcomes and uploads nothing. For a submodule adjust both the prefetch working directory and project input. For local CI use scripts/check-project.sh after the source build. A passing reference test or cached report cannot substitute for this job.
