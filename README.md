<img src="plugin/assets/icon.png" width="112" alt="RQM keyhole logo">


# Post-Quantum Cryptography by RQM Technologies

**Developer preview 0.3.1** · Go applications · local CLI, stdio MCP and CI

RQM Technologies LLC maintains this [Apache-2.0 core](LICENSE). The
[commercial policy](plugin/COMMERCIAL-POLICY.md) explains which capabilities
stay free and how future paid extensions and support would work. The preview
requires no subscription.

Migrate a Go HTTPS service, verify authenticated requests with Go and OpenSSL and catch a return to classical key exchange in CI. See the [application guide](docs/APPLICATIONS.md) for test coverage and the reusable GitHub Action. The optional integration provides OpenSSL EVP key establishment and signatures for all 18 ML-KEM, ML-DSA and SLH-DSA parameter sets.

This preview has a deliberately narrow automatic editor. Static inspection never proves deployed protection. The [standards and coverage matrix](docs/STANDARDS.md) lists test coverage, exclusions and limitations. There is no FIPS validation or certification claim.

## Early access

This release has not had an independent security assessment. Use a disposable checkout and a trusted Go module. Review edits before applying them. Application verification executes project code. Keep production secrets off the runner. See [security guidance](SECURITY.md) and [download verification](docs/RELEASE.md).

## Quick start

Run `./scripts/install.sh --demo` from the repository root to bootstrap, install and verify a disposable example. The installer prints the executable and host package paths. From a verified [release archive](docs/RELEASE.md) the same command uses the bundled binaries. No service account is needed.

## Run the demonstration

From this directory on macOS or Linux with Bash, a native C toolchain, Perl, Make, curl, tar, shasum, Node 22 and npm installed, run the following. The bootstrap builds local toolchains under .tools without replacing system programs. Allow several minutes and approximately 2 GB for tools, Go caches and test data.

```sh
make bootstrap
make applications
make demo
```

The applications suite runs the simple server, JSON API and Prometheus exporter and writes before/after HTML and JSON under artifacts. The separate primitive and factory demo creates a disposable application under artifacts and prints the evidence directory. Compare before.json, application.log, report.md, report.json, strict.json and negative.log. The baseline and deliberately regressed copies must fail. The demo leaves the original source unchanged. A fresh clone can reproduce the complete checks with the following commands.

```sh
npm ci --ignore-scripts
make check
```

The build requires the Go module checksum database or an existing verified module cache. Toolchain archives use pinned SHA-256 hashes. NIST sample files download only for make acvp or make check. Keep the build directory under your control.

## Bind the plugin to a Go module

```sh
make build
export PATH="$PWD/.tools/go/bin:$PWD/bin:$PATH"
export RQM_PQC_ROOT="$PWD/demo"
rqm-pqc bind --project "$RQM_PQC_ROOT"
packages=$(node scripts/package.mjs --binding default)
echo "$packages"
```

The packager creates a private directory with separate Codex, Claude Code and Cursor packages. Each server opens the selected private binding once at startup. To switch projects run `rqm-pqc bind --project DIR` and restart the MCP session. To remove access for new sessions run `rqm-pqc unbind` and stop existing sessions. Use --binding NAME for separate profiles. The CLI continues to support --project or RQM_PQC_ROOT and never applies changes via an implicit saved binding. A named binding pins the canonical directory, device and inode. A moved or replaced root needs a fresh grant. A legacy fixed-path package is still available with `node scripts/package.mjs DIR`. Only install one binding at a time under this plugin identifier. Do not publish a generated package with your local paths.

| Host | Local use |
|---|---|
| Codex | Run `codex plugin marketplace add "$packages/codex"` and `codex plugin add post-quantum-cryptography@rqm-pqc-local` in the intended profile. Restart the host if needed. |
| Claude Code | Run `claude --plugin-dir "$packages/claude/plugins/post-quantum-cryptography"` from the intended trusted project. Review the host trust prompt yourself. |
| Cursor | Open the local Cursor plugin directory under `$packages/cursor/plugins/post-quantum-cryptography`. If the client requires explicit MCP registration, merge its mcp.json server entry into the project's .cursor/mcp.json and review the enabled server. Preserve other entries. |
| Any stdio client | Launch the absolute path to bin/rqm-pqc with arguments mcp, --project and the absolute Go module root. |

Ask the host to inventory the bound Go application, show a compatible migration and explain what remains unverified. All seven tools accept only the optional profile string, compatible or strict. They never run project code or write project changes. The CLI performs reviewed changes.

## Register a local host

Use one registration route per host. If the package already exposes all seven MCP tools, skip this step. Otherwise use the CLI after binding your approved module. Replace codex with claude or cursor as needed.

```sh
rqm-pqc doctor
rqm-pqc install-host --host codex
rqm-pqc install-host --host codex --apply
rqm-pqc doctor --host codex
rqm-pqc uninstall-host --host codex
# After review, add --apply to uninstall-host to remove the entry.
```

Codex and Claude Code use their installed CLIs on PATH. Cursor uses the active user's .cursor/mcp.json because the tested CLI did not discover a project-only entry. These commands register the executable and a binding name in the user profile. They do not grant project access or approve trust. Use --binding NAME consistently for a named binding. Close concurrent configuration editors. Doctor reports registration and prerequisites. A live tool invocation is a separate check.

Installation and removal preview by default. Removal checks a private ownership digest and refuses changes to an edited entry. If the host removes the entry itself, run uninstall-host with --apply to clear the stale receipt. Uninstall before changing executable paths. Existing sessions must be restarted. In case a native operation is interrupted, inspect the profile before retrying. Preserve unrelated settings.

Run `scripts/host-acceptance.sh codex`, `scripts/host-acceptance.sh cursor` or `scripts/host-acceptance.sh claude` in a trusted checkout for disposable profile checks. The Claude check requires your own interactive trust decision. Codex checks seven calls on an intentionally classical example. Cursor checks discovery. Record evidence for actual native invocations separately.

## Migrate and check a project

Only run application verification on trusted code. It executes Go tests with your account permissions. Use a clean review branch and set RQM_PQC_ROOT to its module root. Use a copy of demo to experiment. Run from this plugin directory with bin on PATH.

```sh
rqm-pqc inventory
rqm-pqc plan_migration
rqm-pqc configure_tls --profile compatible
rqm-pqc configure_tls --profile compatible --apply
rqm-pqc test_compatibility
rqm-pqc verify_migration --profile compatible
rqm-pqc generate_report --json
rqm-pqc verify_application --project "$RQM_PQC_ROOT" --profile compatible --html > application.html
./scripts/check-project.sh "$RQM_PQC_ROOT" compatible
```

The seven shared actions accept their pqc_ prefixed MCP names. The CLI-only verify_application requires --project or --binding. Pass --project DIR to override the environment. The default Markdown and --json outputs can be redirected to local files. Exit 0 means the requested operation succeeded, 1 means failed, blocked or unverified, and 2 means invalid input or an operational error. Check the scope in every report.

- **Inventory** counts recognized direct imports and TLS literals in non-test Go files. It applies local build constraints and skips generated files, nested modules, hidden directories, testdata, artifacts, dist, vendor and node_modules. It omits source, arbitrary import strings, filenames, key bytes and paths. It cannot resolve transitive dependencies, dynamic configuration, custom build flags, upstream proxies or the behavior of an external service.
- **Supported edit** supports a single inline [NewServer configuration](examples/api/main.go) or one unambiguous ServerTLS declaration in a root-level Go file like [the example](demo/tls_config.go). Other declarations, imports, crypto/tls aliases, a TLS 1.3 maximum and literal ALPN lists are supported. The zero-argument factory must directly return the supported server or a TLS 1.3 config with explicit X25519 or X25519MLKEM768 groups. Unsupported fields and comments inside the literal prevent rewriting. Extract a dedicated factory manually for richer applications. Review whether the running server uses that factory.
- **Compatible** offers hybrid X25519MLKEM768 and classical X25519. **Strict** allows only hybrid. Newly generated configurations disable session tickets to restrict these checks to fresh handshakes. Evaluate the performance and client compatibility impacts before deployment. Matching group policies and implicit Go defaults are left untouched. Verify their actual behavior. The editor refuses to add fallback to hybrid-only settings. For a policy change, review and retire the previous generated test first. Existing files with differing contents are preserved.
- **verify_migration** reconstructs the supported group settings without executing the application. The generated rqm_pqc_test.go calls the application's actual factory in a separate Go test. Both use a temporary ECDSA certificate and loopback only. They verify group settings independently of production authentication. Keep the generated test in application CI and pin the expected profile. The check-project script runs verify_application against the actual handler and checks the generated factory test when present. It requires the local toolchain.
- **Rollback** restores the reviewed original factory file and removes only the generated files from that change. Re-run client tests. There are no database migrations, remote jobs or infrastructure changes.

## Optional Go cryptography package

Preview with `rqm-pqc generate_integration`. Run `rqm-pqc generate_integration --apply` to copy the [EVP adapter](integration/pqcrypto/evp.go) and [round-trip tests](integration/pqcrypto/evp_test.go) to internal/pqcrypto. This separate step requires cgo and the pinned libcrypto build in the application build environment. The TLS configuration alone uses native Go TLS.

```sh
export PATH="$PWD/.tools/go/bin:$PATH"
export CGO_ENABLED=1 GOTOOLCHAIN=local OPENSSL_CONF=/dev/null
export CGO_CFLAGS="\"-I$PWD/.tools/ssl/include\""
export CGO_LDFLAGS="\"-L$PWD/.tools/ssl/lib\""
(cd "$RQM_PQC_ROOT" && go test -count=1 ./internal/pqcrypto)
```

Use Generate with DefaultKEM, DefaultSigner or HashSigner. Always check errors and defer Close on the returned handle. Use Public to obtain the public key. The Sign and Verify methods operate on the original message and a matching context of at most 255 bytes. The adapter supplies ephemeral keys only. A deployment needs an authenticated trust model and a reviewed key lifecycle.

Encapsulate takes an authenticated public key. Decapsulate performs implicit rejection on malformed ciphertexts of the correct length. Do not interpret a successful return as peer authentication. Use an established protocol for derivation and key confirmation and clear caller-held secrets promptly. Go memory clearing cannot guarantee erasure of every transient copy. For network data, use TLS directly.

See [privacy](plugin/PRIVACY.md), [standards](docs/STANDARDS.md) and the [paired benchmark protocol](docs/BENCHMARK.md). Hosted access, payments, public listings and future language integrations are outside this build.
