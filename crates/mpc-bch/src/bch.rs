use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BchError {
    #[error("transaction has no inputs")]
    NoInputs,
    #[error("input index {0} is out of range")]
    InputOutOfRange(usize),
    #[error("input amount is required for BCH signing")]
    MissingInputAmount,
    #[error("input locking bytecode is required for BCH signing")]
    MissingInputScript,
    #[error("script code is too large")]
    ScriptTooLarge,
    #[error("invalid sighash type: {0:#x}")]
    InvalidSighash(u8),
    #[error("BCH sighash must include the fork-id bit")]
    MissingForkId,
    #[error("signing material digest does not match its preimage")]
    DigestMismatch,
    #[error("invalid CashToken prefix")]
    InvalidTokenPrefix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionInput {
    pub outpoint: OutPoint,
    pub unlocking_script: Vec<u8>,
    pub sequence: u32,
    /// BCH signing requires the spent output value and locking script.
    pub spent_value: Option<u64>,
    pub spent_locking_script: Option<Vec<u8>>,
    /// Canonically encoded CashToken prefix of the spent output, if present.
    pub spent_token_prefix: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionOutput {
    pub value: u64,
    /// Canonically encoded CashToken prefix, or empty for a BCH-only output.
    pub token_prefix: Vec<u8>,
    pub locking_script: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BchTransaction {
    pub version: i32,
    pub inputs: Vec<TransactionInput>,
    pub outputs: Vec<TransactionOutput>,
    pub lock_time: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BchSigningMaterial {
    pub preimage: Vec<u8>,
    pub digest: [u8; 32],
    pub sighash: BchSighashType,
}

impl BchSigningMaterial {
    pub fn validate(&self) -> Result<(), BchError> {
        if self.sighash.raw() & BchSighashType::FORK_ID == 0 {
            return Err(BchError::MissingForkId);
        }
        if double_sha256(&self.preimage) != self.digest {
            return Err(BchError::DigestMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BchSighashType(u32);

impl BchSighashType {
    pub const ALL: Self = Self(0x41);
    pub const ALL_WITH_UTXOS: Self = Self(0x61);
    pub const NONE: Self = Self(0x42);
    pub const NONE_WITH_UTXOS: Self = Self(0x62);
    pub const SINGLE: Self = Self(0x43);
    pub const SINGLE_WITH_UTXOS: Self = Self(0x63);
    pub const ANYONE_CAN_PAY: u8 = 0x80;
    pub const UTXOS: u8 = 0x20;
    pub const FORK_ID: u8 = 0x40;

    pub const fn new(raw: u8) -> Self {
        Self(raw as u32)
    }
    pub const fn raw(self) -> u8 {
        self.0 as u8
    }
    /// Construct a signing type with an explicit three-byte BCH fork ID.
    pub const fn with_fork_id(hash_type: u8, fork_id: u32) -> Self {
        Self((hash_type as u32) | ((fork_id & 0x00ff_ffff) << 8))
    }
    pub const fn serialized(self) -> u32 {
        self.0
    }
    pub const fn fork_id(self) -> u32 {
        self.0 >> 8
    }
    pub const fn base(self) -> u8 {
        (self.0 as u8) & 0x1f
    }
    pub const fn anyone_can_pay(self) -> bool {
        self.0 & Self::ANYONE_CAN_PAY as u32 != 0
    }
    pub const fn commits_utxos(self) -> bool {
        self.0 & Self::UTXOS as u32 != 0
    }
}

impl BchTransaction {
    pub fn signing_material(
        &self,
        input_index: usize,
        script_code: &[u8],
        sighash: BchSighashType,
    ) -> Result<BchSigningMaterial, BchError> {
        let preimage = self.sighash_preimage(input_index, script_code, sighash)?;
        Ok(BchSigningMaterial {
            digest: double_sha256(&preimage),
            preimage,
            sighash,
        })
    }

    /// Compute the BCH fork-id digest used by CHECKSIG-style spends.
    ///
    /// This is the BCH variant of the BIP143 preimage. The implementation
    /// intentionally requires spent value/script metadata on the selected
    /// input and performs no provider or network I/O.
    pub fn sighash_digest(
        &self,
        input_index: usize,
        script_code: &[u8],
        sighash: BchSighashType,
    ) -> Result<[u8; 32], BchError> {
        Ok(double_sha256(&self.sighash_preimage(
            input_index,
            script_code,
            sighash,
        )?))
    }

    /// Serialize the BCH fork-id signing preimage without hashing it.
    ///
    /// This is useful for MPC implementations which accept a hash function
    /// callback rather than a precomputed digest. Callers must not alter the
    /// returned bytes before passing them to [`crate::qss_backend::bch_data_to_sign`].
    pub fn sighash_preimage(
        &self,
        input_index: usize,
        script_code: &[u8],
        sighash: BchSighashType,
    ) -> Result<Vec<u8>, BchError> {
        if self.inputs.is_empty() {
            return Err(BchError::NoInputs);
        }
        let input = self
            .inputs
            .get(input_index)
            .ok_or(BchError::InputOutOfRange(input_index))?;
        let value = input.spent_value.ok_or(BchError::MissingInputAmount)?;
        if input.spent_locking_script.is_none() {
            return Err(BchError::MissingInputScript);
        }
        validate_token_prefix(&input.spent_token_prefix)?;
        for output in &self.outputs {
            validate_token_prefix(&output.token_prefix)?;
        }
        if script_code.len() > u32::MAX as usize {
            return Err(BchError::ScriptTooLarge);
        }
        if sighash.raw() & BchSighashType::FORK_ID == 0 {
            return Err(BchError::MissingForkId);
        }
        let base = sighash.base();
        if !matches!(base, 1..=3) {
            return Err(BchError::InvalidSighash(sighash.raw()));
        }

        let hash_prevouts = if sighash.anyone_can_pay() {
            [0; 32]
        } else {
            hash_prevouts(&self.inputs)
        };
        let hash_sequence = if sighash.anyone_can_pay() || base == 2 || base == 3 {
            [0; 32]
        } else {
            hash_sequence(&self.inputs)
        };
        let hash_outputs = if base == 1 {
            hash_outputs(&self.outputs)
        } else if base == 3 && input_index < self.outputs.len() {
            hash_output(&self.outputs[input_index])
        } else {
            [0; 32]
        };

        let mut preimage = Vec::new();
        put_i32(&mut preimage, self.version);
        preimage.extend_from_slice(&hash_prevouts);
        if sighash.commits_utxos() {
            preimage.extend_from_slice(&hash_utxos(&self.inputs)?);
        }
        preimage.extend_from_slice(&hash_sequence);
        preimage.extend_from_slice(&input.outpoint.txid);
        put_u32(&mut preimage, input.outpoint.vout);
        preimage.extend_from_slice(&input.spent_token_prefix);
        put_varint(&mut preimage, script_code.len() as u64);
        preimage.extend_from_slice(script_code);
        put_u64(&mut preimage, value);
        put_u32(&mut preimage, input.sequence);
        preimage.extend_from_slice(&hash_outputs);
        put_u32(&mut preimage, self.lock_time);
        put_u32(&mut preimage, sighash.serialized());
        Ok(preimage)
    }
}

fn hash_prevouts(inputs: &[TransactionInput]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for input in inputs {
        bytes.extend_from_slice(&input.outpoint.txid);
        put_u32(&mut bytes, input.outpoint.vout);
    }
    double_sha256(&bytes)
}

fn hash_sequence(inputs: &[TransactionInput]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for input in inputs {
        put_u32(&mut bytes, input.sequence);
    }
    double_sha256(&bytes)
}

/// Hash the spent output value and locking bytecode for every input, as
/// required by BCH's `SIGHASH_UTXOS` signing serialization flag. Token
/// prefixes are supplied as canonical serialized bytes by the transaction
/// builder; this crate does not interpret or invent their token semantics.
fn hash_utxos(inputs: &[TransactionInput]) -> Result<[u8; 32], BchError> {
    let mut bytes = Vec::new();
    for input in inputs {
        put_u64(
            &mut bytes,
            input.spent_value.ok_or(BchError::MissingInputAmount)?,
        );
        validate_token_prefix(&input.spent_token_prefix)?;
        bytes.extend_from_slice(&input.spent_token_prefix);
        let script = input
            .spent_locking_script
            .as_deref()
            .ok_or(BchError::MissingInputScript)?;
        put_varint(&mut bytes, script.len() as u64);
        bytes.extend_from_slice(script);
    }
    Ok(double_sha256(&bytes))
}

fn hash_outputs(outputs: &[TransactionOutput]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for output in outputs {
        serialize_output(&mut bytes, output);
    }
    double_sha256(&bytes)
}

fn hash_output(output: &TransactionOutput) -> [u8; 32] {
    let mut bytes = Vec::new();
    serialize_output(&mut bytes, output);
    double_sha256(&bytes)
}

fn serialize_output(bytes: &mut Vec<u8>, output: &TransactionOutput) {
    bytes.extend_from_slice(&output.token_prefix);
    put_u64(bytes, output.value);
    put_varint(bytes, output.locking_script.len() as u64);
    bytes.extend_from_slice(&output.locking_script);
}

fn validate_token_prefix(prefix: &[u8]) -> Result<(), BchError> {
    if !prefix.is_empty() && prefix[0] != 0xef {
        return Err(BchError::InvalidTokenPrefix);
    }
    Ok(())
}

fn double_sha256(bytes: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(bytes);
    let second = Sha256::digest(first);
    second.into()
}

fn put_i32(bytes: &mut Vec<u8>, value: i32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}
fn put_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put_varint(bytes: &mut Vec<u8>, value: u64) {
    match value {
        0..=0xfc => bytes.push(value as u8),
        0xfd..=0xffff => {
            bytes.push(0xfd);
            bytes.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            bytes.push(0xfe);
            bytes.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            bytes.push(0xff);
            bytes.extend_from_slice(&value.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx() -> BchTransaction {
        BchTransaction {
            version: 2,
            inputs: vec![TransactionInput {
                outpoint: OutPoint {
                    txid: [7; 32],
                    vout: 1,
                },
                unlocking_script: vec![],
                sequence: 0xffff_fffe,
                spent_value: Some(100_000),
                spent_locking_script: Some(vec![0x51]),
                spent_token_prefix: vec![],
            }],
            outputs: vec![TransactionOutput {
                value: 99_000,
                token_prefix: vec![],
                locking_script: vec![0x51],
            }],
            lock_time: 0,
        }
    }

    #[test]
    fn digest_is_deterministic_and_binds_script() {
        let transaction = tx();
        let a = transaction
            .sighash_digest(0, &[0x51], BchSighashType::ALL)
            .unwrap();
        let b = transaction
            .sighash_digest(0, &[0x52], BchSighashType::ALL)
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(
            a,
            transaction
                .sighash_digest(0, &[0x51], BchSighashType::ALL)
                .unwrap()
        );
        assert_eq!(
            a,
            double_sha256(
                &transaction
                    .sighash_preimage(0, &[0x51], BchSighashType::ALL)
                    .unwrap()
            )
        );
        let material = transaction
            .signing_material(0, &[0x51], BchSighashType::ALL)
            .unwrap();
        assert_eq!(material.digest, a);
        assert_eq!(material.sighash, BchSighashType::ALL);
    }

    #[test]
    fn invalid_input_metadata_fails_closed() {
        let mut transaction = tx();
        transaction.inputs[0].spent_value = None;
        assert_eq!(
            transaction.sighash_digest(0, &[0x51], BchSighashType::ALL),
            Err(BchError::MissingInputAmount)
        );

        transaction.inputs[0].spent_value = Some(100_000);
        transaction.inputs[0].spent_locking_script = None;
        assert_eq!(
            transaction.sighash_digest(0, &[0x51], BchSighashType::ALL),
            Err(BchError::MissingInputScript)
        );
    }

    #[test]
    fn empty_transaction_fails_before_input_lookup() {
        let transaction = BchTransaction {
            version: 2,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
        };
        assert_eq!(
            transaction.sighash_digest(0, &[0x51], BchSighashType::ALL),
            Err(BchError::NoInputs)
        );
    }

    #[test]
    fn legacy_sighash_without_bch_fork_id_is_rejected() {
        assert_eq!(
            tx().sighash_digest(0, &[0x51], BchSighashType::new(0x01)),
            Err(BchError::MissingForkId)
        );
    }

    #[test]
    fn utxo_committing_sighash_includes_spent_output_metadata() {
        let transaction = tx();
        let legacy = transaction
            .sighash_digest(0, &[0x51], BchSighashType::ALL)
            .unwrap();
        let with_utxos = transaction
            .sighash_digest(0, &[0x51], BchSighashType::new(0x61))
            .unwrap();
        assert_ne!(legacy, with_utxos);

        let mut incomplete = transaction;
        incomplete.inputs[0].spent_locking_script = None;
        assert_eq!(
            incomplete.sighash_digest(0, &[0x51], BchSighashType::new(0x61)),
            Err(BchError::MissingInputScript)
        );

        let mut tokenized = tx();
        tokenized.inputs[0].spent_token_prefix = vec![0xef, 0x01];
        tokenized.outputs[0].token_prefix = vec![0xef, 0x02];
        assert_ne!(
            tx().sighash_digest(0, &[0x51], BchSighashType::ALL),
            tokenized.sighash_digest(0, &[0x51], BchSighashType::ALL)
        );

        tokenized.inputs[0].spent_token_prefix = vec![0x01];
        assert_eq!(
            tokenized.sighash_digest(0, &[0x51], BchSighashType::ALL),
            Err(BchError::InvalidTokenPrefix)
        );
    }

    #[test]
    fn matches_libauth_bch_fork_id_fixture() {
        // Derived from Libauth's satoshi-client sighash fixture #420.
        let tx = BchTransaction {
            version: 2_106_233_619,
            inputs: vec![TransactionInput {
                outpoint: OutPoint {
                    txid: hex::decode(
                        "1e4545c281cbd8c6c85c796194285adb908ab052755cf65b60c5f7fc7e0e125c",
                    )
                    .unwrap()
                    .try_into()
                    .unwrap(),
                    vout: 2,
                },
                unlocking_script: vec![],
                sequence: 0xce7467d3,
                spent_value: Some(0),
                spent_locking_script: Some(vec![]),
                spent_token_prefix: vec![],
            }],
            outputs: vec![
                TransactionOutput {
                    value: 45_632_473,
                    token_prefix: vec![],
                    locking_script: hex::decode("00516353ac63").unwrap(),
                },
                TransactionOutput {
                    value: 16_710_137,
                    token_prefix: vec![],
                    locking_script: vec![],
                },
                TransactionOutput {
                    value: 87_691_952,
                    token_prefix: vec![],
                    locking_script: hex::decode("51ac").unwrap(),
                },
                TransactionOutput {
                    value: 79_804_384,
                    token_prefix: vec![],
                    locking_script: hex::decode("5351abab63").unwrap(),
                },
            ],
            lock_time: 0,
        };
        let material = tx
            .signing_material(
                0,
                &hex::decode("5300655100").unwrap(),
                BchSighashType::with_fork_id(0x41, 0x1b_e5_0b),
            )
            .unwrap();
        assert_eq!(
            hex::encode(&material.preimage),
            "13938a7deb45ce15ee65cd6d770224562e6b64a33f26bcc47eacc96c6cfb099571206428559128da599215da216ad40a9b438b48f6f5d7d51255e1717f769af8ca4198bf1e4545c281cbd8c6c85c796194285adb908ab052755cf65b60c5f7fc7e0e125c020000000553006551000000000000000000d36774ced9100ebcbef27de97241be08921a85bb116c4a7d791f7ad553987304c27a9f5900000000410be51b"
        );
        assert_eq!(
            hex::encode(material.digest),
            // Libauth's fixture reports transaction hashes in display order;
            // the signing digest here is the raw HASH256 byte order.
            "23f95cf7dbbfb4702ae445bee6a1dfe90a65823122452cb180f4839f163efb6b"
        );
    }
}
