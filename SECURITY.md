# Private security reports

Contact RQM Technologies privately through the repository owner using the established RQM support channel with the affected version, platform and a minimal synthetic reproduction. Never include keys, tokens, customer data or proprietary source. Do not post security issues publicly. Maintainers should reproduce in an isolated fixture and coordinate a fixed build before disclosure.

This is an early-access developer preview. It has not had an independent security assessment. No FIPS module validation or production assurance is claimed. Application verification executes the selected Go module with the invoking account’s permissions. Use reviewed code on isolated runners without secrets. A hostile module could forge test results or access local files. Keep the CLI and its adjacent OpenSSL binary in a trusted directory. The server is local stdio and never accepts a remote connection target.
