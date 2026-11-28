# mpc-bch

Wallet-agnostic BCH compatibility primitives for existing threshold-ECDSA
implementations.

This project does **not** implement DKG or threshold ECDSA. It provides the
BCH transaction/digest boundary and adapter traits needed to connect an
existing MPC implementation.

Current status: experimental compatibility adapter. The BCH sighash and
adapter tests are local-only; no network, wallet credentials, signing
service, or broadcast is used. This crate has not received an external audit.

The BCH serializer supports full fork-id signing fields, `SIGHASH_UTXOS`, and
caller-supplied canonical CashToken prefixes. The crate does not interpret or
invent token semantics; transaction builders must provide the exact prefix
bytes. A Libauth-derived fork-id fixture is checked into the BCH unit tests.

## Design boundary

```text
BCH transaction + spent output metadata
        |
        v
BCH fork-id digest (mpc-bch)
        |
        v
existing threshold ECDSA implementation
        |
        v
signature verification and BCH encoding (mpc-bch)
```

The concrete ECDSA backend is selected as an optional integration below. This
crate intentionally does not provide a coordinator, participant server,
network transport, key-share store, authorization policy, or BCH broadcaster.
Those responsibilities remain with the integrating server and client.

## Optional CGGMP24 backend

The `qss-ecdsa-backend` feature integrates `qss-ecdsa` 0.3.0, an open-source
CGGMP24 threshold-ECDSA implementation over secp256k1. It owns DKG and the
interactive MPC protocol; this project owns BCH digest construction and BCH
signature encoding. The upstream Bitcoin helper is intentionally not used
because it hardcodes legacy `SIGHASH_ALL` rather than BCH fork-id sighashes.

The backend does not own networking. Embedders must implement `MpcTransport`
with authenticated sender identity, encrypted point-to-point delivery,
session binding, and replay/sequence protection before forwarding messages to
the upstream protocol state machine.

For services that authenticate envelopes separately from their transport,
`EnvelopeAuthenticator` plus `SessionGuard::accept_authenticated` provides the
ordering boundary: authenticate first, then validate session, recipient, and
sequence state. `pump_signing` assumes the supplied transport has already
enforced equivalent authentication.

`qss_backend::encode_key_share` and `decode_key_share` expose the upstream
QSS1 share envelope for persistence. The bytes are secret material; callers
must encrypt and authenticate them at rest before storage or backup.

The qss CGGMP24 integration has verified local end-to-end KAT coverage using
an in-memory transport. The KAT is intentionally ignored in normal test runs
because it is computationally expensive. The adapter contract is intended to
support any `M-of-N` arrangement accepted by the selected backend, including
two-party arrangements; unsupported threshold or roster shapes must be
rejected by the backend rather than silently treated as supported.

Callers can use `ThresholdConfig` to validate the requested quorum before
starting a session. It validates only the arithmetic shape of `M-of-N`; the
selected backend remains responsible for confirming that it supports the
roster and threshold. The qss backend exposes `qss_threshold`, which rejects
the single-signer case because CGGMP24 requires `2 <= M <= N`.

## Internal client/server coverage

`tests/client_server.rs` provides a deterministic in-memory coordinator and
participant-client harness. It exercises the transport contract without
introducing a production network or storing any secret material:

| Setup | Covered behavior |
| --- | --- |
| 2-of-2 | Point-to-point round delivery between two participant clients |
| 2-of-3 | Coordinator broadcast fan-out to every other participant |
| Any threshold | Participant roster and session binding through `SessionGuard` |
| Authenticated service | Authentication runs before replay/sequence state changes |
| Retryable failure | Authentication failure can be corrected and retried at the same sequence |
| Adversarial delivery | Duplicate, gap, unknown-sender, and wrong-recipient messages fail closed |
| Disconnected client | Empty receive queue returns `TransportError::Closed` |

This covers the integration shapes at the component boundary:
embedded/local participants, a centralized coordinator with remote clients,
and multi-party broadcast rounds. A real integration must replace the
in-memory server with authenticated encrypted networking and provide
encrypted, access-controlled, recoverable key-share persistence. Those
components are deliberately outside this crate.

The wallet reference boundary is intentionally preserved: a wallet or other
key authority supplies an approved operation and participant share, but does
not export mnemonics, private keys, signing templates, or unrestricted signing
authority to the coordinator. The coordinator routes protocol messages; it
does not become the owner of wallet custody or BCH submission.

The intended integration sequence is:

1. Build BCH `BchSigningMaterial` from a fully specified transaction and
   spent-output metadata.
2. Convert that material to a `qss::SignRequest` with
   `qss_backend::request_from_material`.
   The adapter recomputes HASH256 and rejects stale material before creating
   the MPC request.
3. Run each participant's supported threshold-ECDSA state machine over the
   embedder's authenticated transport. For qss, the async `sign_async` path
   is the supported multi-party integration path; the runner validates
   session and sender sequencing before delivering messages to qss.
4. Verify the returned `(r,s)` against the aggregate public key and BCH
   digest, then encode strict DER plus the BCH sighash byte. The
   `qss_backend::finalize_bch_signature` helper performs this sequence as one
   fail-closed operation.
5. Let the caller assemble the unlocking script and perform BCH preflight,
   broadcast, and confirmation tracking.

This keeps wallet policy, custody, networking, and transaction submission out
of the generalized component.

```sh
cargo test --workspace --features qss-ecdsa-backend
```

## Checks

```sh
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

