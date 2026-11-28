# Integrating `mpc-bch`

`mpc-bch` is a library boundary, not a server. An integrating application
normally has one client or wallet and `N` participant processes. A coordinator
may route protocol envelopes, but it must not receive a complete private key,
mnemonic, or unrestricted wallet signing authority.

## Request lifecycle

1. The client builds the complete unsigned BCH transaction and records the
   exact spent-output metadata for each input.
2. The client validates `ThresholdConfig` and creates a unique session ID.
3. The client creates `BchSigningMaterial` and calls
   `qss_backend::request_from_material` or an equivalent backend adapter.
4. Each participant loads one authenticated-encrypted key share and joins the
   same session and roster.
5. Participant processes exchange authenticated, encrypted protocol messages
   through the caller-owned `MpcTransport` or async delivery adapter.
6. The client verifies the completed signature against the aggregate public
   key and BCH digest, then calls `finalize_bch_signature`.
7. The wallet assembles the unlocking script and owns BCH preflight,
   broadcast, retry, and confirmation tracking.

## Envelope requirements

Every routed message should bind at least:

```text
session_id
request_hash
sender identity
recipient or broadcast scope
per-sender sequence number
protocol message bytes
authentication context
```

The transport must authenticate the sender before advancing replay state,
reject unknown participants and wrong recipients, preserve ordering, and fail
closed on duplicate, skipped, stale, or cross-session messages.

## Idempotency

Persist a signing intent keyed by the session ID, request hash, transaction
digest, and input outpoints. Retransmit a message with the same sequence if
delivery failed before acceptance. If the outcome of a protocol round is
ambiguous, expire the session and create a new signing session rather than
blindly reusing partial state.

Signing completion and BCH broadcast are separate states. A locally computed
transaction ID is not confirmation evidence; the caller must reconcile the
broadcast result with its BCH node or provider.

## Backend capability

`ThresholdConfig` checks that `1 <= M <= N`. It does not guarantee that the
selected MPC backend supports the requested shape. The application must
reject unsupported backend configurations during roster setup. The qss
CGGMP24 backend specifically requires `2 <= M <= N` and exposes
`qss_threshold` for that validation.

This project currently exposes the qss threshold-ECDSA integration as an
optional backend. Schnorr, quantum-secure transactions, coordinators,
participant services, key-share storage, and broadcasting are outside the
crate.
