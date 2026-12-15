# Post-Quantum Cryptography Plugin commercial policy

RQM Technologies LLC · December 13, 2026 · Developer preview

RQM Technologies LLC uses an open-core model for this product. Customers can
run the core locally. RQM plans to earn revenue from separately delivered
extensions, maintained updates for those extensions and contracted support.
No paid edition is available in this preview.

## What stays in the core

The [Apache License 2.0](LICENSE) governs the RQM core, including commercial
use and redistribution under its terms. This policy adds no license
conditions. Existing grants and third-party licenses remain in effect.
Keep applicable licenses and [notices](NOTICE) with distributed copies.

The core includes all seven MCP tools, the CLI, supported Go TLS edits,
adapter generation, application checks, reports and the reusable CI action.
Do not introduce account requirements, seat limits, payment checks or usage
metering into these paths. Projects migrated with the core must keep working
without an RQM subscription.

## What RQM may sell

| Separate offering | Value to the customer |
| --- | --- |
| Professional extension | Additional migration rules for supported application patterns, maintained compatibility tests and update access |
| Team and enterprise extensions | Cross-repository policy checks, exception tracking, historical comparisons and consolidated evidence |
| Services | Integration help, supported release maintenance, offline delivery and agreed response times |

Keep proprietary code and commercial terms in separately identified packages
outside this core distribution. Review ownership, contributor rights,
dependency obligations, attribution and customer terms before shipping them.
Do not relabel existing core features as paid features. State the covered
versions, renewal terms, price and support commitments before purchase.

## Local operation and renewal

Any future paid extension must work locally with a signed entitlement that
can be supplied offline. Separate purchase and renewal from scanning and
verification. Never send source, keys, credentials, project paths, findings
or reports to RQM for licensing. Keep the [local data boundary](PRIVACY.md)
and the seven read-only MCP contracts intact. Project edits still require
explicit CLI `--apply`.

Expiry may end access to paid features, updates and support under the agreed
terms. Preserve customer code, prior reports and core functions. If a paid
check cannot run, report that clearly and fail that check in CI. Never issue
a passing result for a skipped check.

## Distribution

RQM requires separate owner approval for its own publication and for any
commercial launch. A private build, local test or purchase does not establish
deployed protection, regulatory compliance or FIPS validation.
