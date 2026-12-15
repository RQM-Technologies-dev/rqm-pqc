# RQM PQC local core 0.3.1

This early-access build has not been independently assessed. Only test code you trust in an isolated environment without production credentials.

Select the archive for Linux or macOS and amd64 or arm64. Before unpacking, verify the downloaded archive against GitHub's signed build provenance with the GitHub CLI.

    gh attestation verify "$archive" --repo RQM-Technologies-dev/rqm-pqc --signer-workflow RQM-Technologies-dev/rqm-pqc/.github/workflows/release.yml --source-ref refs/tags/v0.3.1
    shasum -a 256 -c "$archive.sha256"

Stop if verification fails. Extract to a new directory. Inspect the SBOM, notices and internal hashes. Run scripts/install.sh --demo with Node 22 available. Project testing also requires Go. The detached provenance is separate from Apple code signing and notarization. No FIPS validation is claimed.

The seven local tools use a bound Go module. Preview changes first. Only use --apply after reviewing the proposed edit. Application tests run trusted project code. Keep private code, secrets and bindings local. No RQM account or usage billing is required.
