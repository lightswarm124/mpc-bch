# MPC-BCH local integration test matrix

This matrix covers the wallet-agnostic BCH MPC service without real server
deployment, production credentials, or real funds. Internal harnesses under
`internal-tests/` are intentionally ignored and are local verification tools.

## Coverage

| Area | Coverage | Evidence |
| --- | --- | --- |
| BCH transaction binding | BCH fork-id, UTXO metadata, token/value/script binding, malformed material, digest and signature failures | `cargo test -p mpc-bch --all-features` |
| Sync transport | Session, roster, recipient, authentication, replay, duplicate, gap, and retry behavior | core/client-server tests |
| Async transport adapter | Sender mismatch, wrong session, unknown sender, wrong recipient, replay, duplicate, closure, failed-send sequence preservation, P2P/broadcast mapping | `qss_backend` unit tests |
| Encrypted shares | Password failure, tamper detection, fresh nonce/salt, rotation, backup restore | `internal-tests/encrypted-key-shares` |
| Process interactions | Startup retry, coordinator disconnect/reconnect, malformed frames, oversize frames, impersonation rejection | `internal-tests/multiprocess-mpc` |
| x402-BCH | Synthetic BIP39-derived signer, request binding, pending settlement, CashToken requirements, tampered request hash | `internal-tests/x402-bch-integration` |
| Threshold cryptography | 2-of-3 signing, duplicate/drop/reorder fault cases, async 3-of-3 BCH signing and finalization | `internal-tests/qss-multiparty` |

## Important capability boundary

The asynchronous qss path is the supported 3-of-3 integration path and has
passed real DKG, auxiliary generation, signing, BCH HASH256 binding, and final
signature verification.

The synchronous `sign_sync` adapter path remains unsuitable for 3-of-3: its
KAT reproducibly returns `qss::Error::Transcript`. The async API delegates to
qss's supported asynchronous protocol and should be used for deployed
server/client integrations.

The expensive in-crate qss BCH KAT has passed with the qss feature enabled.
The internal transport, encrypted-share, BCH edge-case, and multiprocess
harnesses also pass locally. These results are local evidence only; they do
not establish an external audit or BCH mainnet broadcast/confirmation
evidence.

## Local validation commands

```text
cargo fmt --all -- --check
cargo clippy -p mpc-bch --all-features -- -D warnings
cargo test -p mpc-bch --all-features
cargo test --manifest-path internal-tests/multiprocess-mpc/Cargo.toml
cargo test --manifest-path internal-tests/qss-multiparty/Cargo.toml
cargo test -p mpc-bch --features qss-ecdsa-backend --lib -- --ignored --nocapture
```

Slow cryptographic tests are explicitly ignored and must be run by name with
`--ignored`. They use synthetic fixtures only.
