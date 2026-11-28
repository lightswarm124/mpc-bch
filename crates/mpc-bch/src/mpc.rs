use secp256k1::{ecdsa, Message, PublicKey, Secp256k1};
use thiserror::Error;

#[cfg(test)]
use secp256k1::SecretKey;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningRequest {
    pub digest: [u8; 32],
    pub key_id: String,
    pub session_id: String,
}

/// Backend-neutral threshold policy for an `M-of-N` signing group.
///
/// This type validates the shape of a requested quorum only. It does not
/// perform DKG, select participants, or claim that a particular backend can
/// execute every valid shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThresholdConfig {
    pub threshold: u16,
    pub participants: u16,
}

impl ThresholdConfig {
    /// Construct a valid threshold policy.
    pub fn new(threshold: u16, participants: u16) -> Result<Self, MpcError> {
        let config = Self {
            threshold,
            participants,
        };
        config.validate()?;
        Ok(config)
    }

    /// Reject zero-sized or impossible quorums.
    pub fn validate(self) -> Result<(), MpcError> {
        if self.threshold == 0 || self.participants == 0 {
            return Err(MpcError::InvalidThreshold(
                "threshold and participant count must be non-zero".into(),
            ));
        }
        if self.threshold > self.participants {
            return Err(MpcError::InvalidThreshold(
                "threshold cannot exceed participant count".into(),
            ));
        }
        Ok(())
    }

    /// Return whether the number of completed participant contributions
    /// satisfies this policy.
    pub fn is_satisfied(self, completed_participants: u16) -> bool {
        self.validate().is_ok() && completed_participants >= self.threshold
    }
}

#[derive(Debug, Error)]
pub enum MpcError {
    #[error("MPC adapter is not configured")]
    NotConfigured,
    #[error("MPC adapter rejected the signing request: {0}")]
    Rejected(String),
    #[error("invalid BCH signing request: {0}")]
    InvalidRequest(String),
    #[error("invalid MPC threshold: {0}")]
    InvalidThreshold(String),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("invalid signature encoding: {0}")]
    InvalidEncoding(String),
}

/// Adapter boundary for an existing threshold-ECDSA implementation.
pub trait EcdsaSigner {
    fn aggregate_public_key(&self, key_id: &str) -> Result<PublicKey, MpcError>;
    fn sign_digest(&self, request: &SigningRequest) -> Result<ecdsa::Signature, MpcError>;
}

pub fn verify_ecdsa(
    public_key: &PublicKey,
    digest: &[u8; 32],
    signature: &ecdsa::Signature,
) -> Result<(), MpcError> {
    let message = Message::from_digest(*digest);
    Secp256k1::verification_only()
        .verify_ecdsa(message, signature, public_key)
        .map_err(|_| MpcError::InvalidSignature)
}

/// Encode a verified ECDSA signature for a BCH unlocking script.
///
/// BCH uses strict DER encoding followed by the one-byte sighash type. The
/// signature is normalized to low-S before encoding, so an adapter cannot
/// accidentally emit a high-S transaction signature.
pub fn encode_bch_ecdsa_signature(
    signature: &ecdsa::Signature,
    sighash_type: crate::bch::BchSighashType,
) -> Vec<u8> {
    let mut normalized = *signature;
    normalized.normalize_s();
    let mut encoded = normalized.serialize_der().to_vec();
    encoded.push(sighash_type.raw());
    encoded
}

/// Test-only local signer used to prove the BCH adapter boundary without
/// pretending that a single key is an MPC implementation.
#[cfg(test)]
pub(crate) struct LocalEcdsaSigner(SecretKey);

#[cfg(test)]
impl EcdsaSigner for LocalEcdsaSigner {
    fn aggregate_public_key(&self, _key_id: &str) -> Result<PublicKey, MpcError> {
        Ok(PublicKey::from_secret_key(&Secp256k1::new(), &self.0))
    }

    fn sign_digest(&self, request: &SigningRequest) -> Result<ecdsa::Signature, MpcError> {
        Ok(Secp256k1::new().sign_ecdsa(Message::from_digest(request.digest), &self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bch::{
        BchSighashType, BchTransaction, OutPoint, TransactionInput, TransactionOutput,
    };

    #[test]
    fn local_adapter_proves_digest_to_signature_to_verification_flow() {
        let tx = BchTransaction {
            version: 2,
            inputs: vec![TransactionInput {
                outpoint: OutPoint {
                    txid: [1; 32],
                    vout: 0,
                },
                unlocking_script: vec![],
                sequence: 0xffff_fffe,
                spent_value: Some(50_000),
                spent_locking_script: Some(vec![0x51]),
                spent_token_prefix: vec![],
            }],
            outputs: vec![TransactionOutput {
                value: 49_000,
                token_prefix: vec![],
                locking_script: vec![0x51],
            }],
            lock_time: 0,
        };
        let digest = tx.sighash_digest(0, &[0x51], BchSighashType::ALL).unwrap();
        let signer = LocalEcdsaSigner(SecretKey::from_byte_array([3; 32]).unwrap());
        let request = SigningRequest {
            digest,
            key_id: "test".into(),
            session_id: "session-1".into(),
        };
        let public_key = signer.aggregate_public_key(&request.key_id).unwrap();
        let signature = signer.sign_digest(&request).unwrap();
        verify_ecdsa(&public_key, &digest, &signature).unwrap();
        let encoded = encode_bch_ecdsa_signature(&signature, BchSighashType::ALL);
        assert_eq!(encoded.last(), Some(&BchSighashType::ALL.raw()));
        assert!(encoded.len() >= 9);
    }

    #[test]
    fn threshold_config_supports_two_party_and_arbitrary_m_of_n_quorums() {
        let two_of_two = ThresholdConfig::new(2, 2).unwrap();
        assert!(!two_of_two.is_satisfied(1));
        assert!(two_of_two.is_satisfied(2));

        let two_of_five = ThresholdConfig::new(2, 5).unwrap();
        assert!(two_of_five.is_satisfied(3));
    }

    #[test]
    fn threshold_config_rejects_impossible_quorums() {
        assert!(matches!(
            ThresholdConfig::new(0, 2),
            Err(MpcError::InvalidThreshold(_))
        ));
        assert!(matches!(
            ThresholdConfig::new(3, 2),
            Err(MpcError::InvalidThreshold(_))
        ));
        assert!(!ThresholdConfig {
            threshold: 0,
            participants: 2,
        }
        .is_satisfied(2));
    }
}
