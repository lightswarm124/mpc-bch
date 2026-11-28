# Experimental release checklist

This checklist describes the release boundary for `mpc-bch` 0.1.0-alpha.1.

## Included

- BCH fork-id and UTXO-committing digest construction.
- BCH ECDSA signature verification and strict DER+sighash encoding.
- Caller-owned transport and envelope validation boundaries.
- Backend-neutral `M-of-N` arithmetic validation.
- Optional qss CGGMP24 threshold-ECDSA adapter.
- Local synthetic-key and in-memory/process integration tests.

## Explicitly excluded

- Schnorr signing.
- Quantum-secure transactions.
- Coordinator or participant server implementation.
- Network transport or authentication deployment.
- Key-share database, backup, or recovery service.
- Wallet implementation or transaction broadcaster.
- External cryptographic or security audit.
- Mainnet broadcast or confirmation guarantees.

## Required checks

- `cargo fmt --all -- --check`
- `cargo test --workspace --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- qss cryptographic KAT with `--ignored`.
- Internal transport, encrypted-share, edge-case, and multiprocess suites.
- `cargo package --allow-dirty` followed by inspection of package contents.

Do not publish until repository ownership, security contact, upstream
attribution, and the publication destination have been assigned.
