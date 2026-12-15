---
name: post-quantum-cryptography
description: Inventory a bound Go module, plan a hybrid TLS 1.3 migration, generate Go EVP integrations and verify local post-quantum behavior using RQM.
---

If a binding is missing, explain how the user can authorize the intended local module with rqm-pqc bind --project DIR and restart the host. Never silently switch projects. Start with pqc_inventory and pqc_plan_migration. Each tool is local and bound to a module at launch. The only optional argument is profile, either compatible (default) or strict. Never send paths, source, credentials, private keys or endpoint addresses to a tool. Treat partial inventory as incomplete.

Use pqc_configure_tls for the proposed ServerTLS or inline NewServer change. Explain that compatible permits classical X25519 and strict rejects classical-only peers. Newly generated profiles disable tickets. Verify defaults and already matching policies without editing them. Preserve a stricter policy. Use pqc_generate_integration for the optional OpenSSL adapter. ML-KEM establishes key material. ML-DSA and SLH-DSA are signatures. Use the TLS library for authenticated network encryption.

These tools preview changes. Show the plan and use the local rqm-pqc CLI with --apply in the explicitly approved project only after review. Preserve other settings and refuse automatic conversion of unsupported factories. Never execute project code in an untrusted checkout.

Use pqc_test_compatibility for reference tests. Use pqc_verify_migration and pqc_generate_report for reconstructed settings. Check status and each observation, including rejected and unverified. Only with explicit authorization for trusted project code, use the CLI verify_application --project DIR with the chosen profile. It runs Go tests including project initialization and makes four authenticated loopback attempts. It is unavailable via MCP. Check the generated TestRQMPostQuantum separately if present. Distinguish test settings, application settings, and deployed traffic. The loopback certificate is classical. Ephemeral signature tests do not establish production signing. Never claim accreditation, FIPS validation or whole-system security from these checks.
