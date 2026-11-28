# Security policy

## Scope

`mpc-bch` is an experimental, wallet-agnostic BCH compatibility adapter. It
constructs BCH signing material, computes BCH signing digests, validates
threshold-ECDSA results, and encodes signatures for BCH scripts.

It does not provide a network transport, coordinator, participant server,
key-share database, authorization policy, wallet, transaction broadcaster, or
confirmation service. Integrators are responsible for securing those layers.

This project has not received an external security or cryptographic audit.
Do not use it as the sole control for production custody or valuable funds.

## Report a vulnerability

Do not disclose suspected vulnerabilities in public issues. Until a dedicated
security contact is configured, report them privately to the project owners
with reproduction steps, affected versions, and whether secret material or
funds could be exposed.

Never include mnemonics, private keys, key shares, credentials, or production
transaction data in a report.

## Integrator requirements

An integrating service must provide authenticated and encrypted participant
communication, session and replay protection, encrypted key-share storage,
access control, backup recovery, authorization checks, BCH preflight, and
independent broadcast/confirmation handling.

The selected MPC backend must be checked for the requested `M-of-N` shape.
The adapter does not imply that every backend supports every threshold.
