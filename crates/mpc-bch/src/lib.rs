//! Wallet-agnostic BCH compatibility primitives for threshold-signing systems.
//!
//! This crate deliberately does not implement DKG or threshold ECDSA. Those
//! protocols are integrated through the adapter boundary in [`mpc`].
//! BCH-specific transaction serialization and digest
//! construction remain locally verifiable and independent of any provider.

pub mod bch;
pub mod mpc;
#[cfg(feature = "qss-ecdsa-backend")]
pub mod qss_backend;
pub mod transport;

pub use bch::{
    BchSighashType, BchSigningMaterial, BchTransaction, OutPoint, TransactionInput,
    TransactionOutput,
};
pub use mpc::{EcdsaSigner, MpcError, SigningRequest, ThresholdConfig};
pub use transport::{
    Envelope, EnvelopeAuthenticator, MpcTransport, ParticipantId, SessionGuard, SessionId,
    TransportError,
};
