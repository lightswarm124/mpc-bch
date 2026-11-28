//! Optional adapter for the open-source `qss-ecdsa` CGGMP24 implementation.
//!
//! `qss-ecdsa` owns DKG, key shares, and the interactive signing protocol.
//! This module only adapts its completed `(r, s)` envelope to BCH wire
//! encoding. BCH's digest and sighash type remain owned by this crate.

use qss_ecdsa::EcdsaSignature;
use round_based::Incoming;
use secp256k1::{ecdsa, Message, PublicKey, Secp256k1};
use sha2::{Digest, Sha256};

use crate::{bch::BchSighashType, mpc::MpcError};

/// Convert the backend-neutral threshold policy into qss's threshold type.
///
/// CGGMP24 requires at least two signers. The generic adapter policy permits
/// `1-of-N` for other backends, but this backend rejects it explicitly.
pub fn qss_threshold(config: crate::mpc::ThresholdConfig) -> Result<qss::Threshold, MpcError> {
    config
        .validate()
        .map_err(|error| MpcError::InvalidThreshold(error.to_string()))?;
    if config.threshold < 2 {
        return Err(MpcError::InvalidThreshold(
            "qss CGGMP24 requires at least two signers".into(),
        ));
    }
    qss::Threshold::new(config.threshold, config.participants)
        .map_err(|error| MpcError::InvalidThreshold(error.to_string()))
}

/// Encode a low-S `qss-ecdsa` signature as strict DER plus the BCH sighash
/// byte. The upstream type exposes normalized scalar components, so no
/// private key or complete secret is reconstructed here.
pub fn encode_bch_signature(
    signature: EcdsaSignature,
    sighash_type: BchSighashType,
) -> Result<Vec<u8>, MpcError> {
    let r = der_integer(signature.r());
    let s = der_integer(signature.s());
    let sequence_len = 2usize
        .checked_add(r.len())
        .and_then(|n| n.checked_add(2))
        .and_then(|n| n.checked_add(s.len()))
        .ok_or_else(|| MpcError::InvalidEncoding("DER length overflow".into()))?;
    let sequence_len = u8::try_from(sequence_len)
        .map_err(|_| MpcError::InvalidEncoding("DER signature too large".into()))?;
    let mut encoded = Vec::with_capacity(2 + usize::from(sequence_len) + 1);
    encoded.extend_from_slice(&[0x30, sequence_len, 0x02, r.len() as u8]);
    encoded.extend_from_slice(&r);
    encoded.extend_from_slice(&[0x02, s.len() as u8]);
    encoded.extend_from_slice(&s);
    encoded.push(sighash_type.raw());
    Ok(encoded)
}

/// Verify a qss-ecdsa result against the aggregate secp256k1 public key and
/// the already-computed BCH digest before it is encoded for a script.
pub fn verify_signature(
    signature: &EcdsaSignature,
    public_key: &PublicKey,
    digest: &[u8; 32],
) -> Result<(), MpcError> {
    let compact = signature.to_bytes();
    let parsed = ecdsa::Signature::from_compact(&compact)
        .map_err(|error| MpcError::InvalidEncoding(error.to_string()))?;
    Secp256k1::verification_only()
        .verify_ecdsa(Message::from_digest(*digest), &parsed, public_key)
        .map_err(|_| MpcError::InvalidSignature)
}

/// Verify a completed qss signature against canonical BCH signing material
/// and encode it for a BCH unlocking script.
pub fn finalize_bch_signature(
    signature: &EcdsaSignature,
    public_key: &PublicKey,
    material: &crate::bch::BchSigningMaterial,
) -> Result<Vec<u8>, MpcError> {
    material
        .validate()
        .map_err(|error| MpcError::InvalidRequest(error.to_string()))?;
    verify_signature(signature, public_key, &material.digest)?;
    encode_bch_signature(*signature, material.sighash)
}

/// Convert a BCH signing preimage into qss-ecdsa's `DataToSign` without
/// applying a third hash. BCH uses HASH256 (double SHA-256); qss-ecdsa's
/// signing callback then consumes the resulting digest as its message.
#[must_use]
pub fn bch_data_to_sign(preimage: &[u8]) -> qss_ecdsa::DataToSign {
    let first = Sha256::digest(preimage);
    qss_ecdsa::DataToSign::from_digest(Sha256::new().chain_update(first))
}

/// Start a qss-ecdsa signing state machine for a BCH preimage.
///
/// The caller owns the request, key share, RNG, and transport pump. The
/// returned state machine emits qss protocol messages; it does not open
/// sockets or accept an already-hashed digest as a substitute for the
/// canonical BCH preimage.
#[must_use]
pub fn start_signing<'a, R>(
    rng: &'a mut R,
    roster: &'a qss_ecdsa::SigningRoster,
    share: &'a qss_ecdsa::EcdsaKeyShare,
    request: &'a qss::SignRequest,
) -> impl qss_ecdsa::StateMachine<
    Output = Result<qss_ecdsa::EcdsaSignature, qss_ecdsa::Error>,
    Msg = qss_ecdsa::SigningMsg,
> + 'a
where
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    qss_ecdsa::sign_sync(
        rng,
        qss_ecdsa::EcdsaSignParams {
            roster,
            share,
            req: request,
            policy: &qss::RefuseBlindDigest,
            digest: bch_data_to_sign,
        },
    )
}

/// Build the qss request from canonical BCH signing material.
///
/// `session` and `origin` bind the MPC transcript only; they are deliberately
/// not concatenated with the BCH preimage.
pub fn request_from_material(
    session: qss::SessionId,
    origin: impl Into<String>,
    material: &crate::bch::BchSigningMaterial,
) -> Result<qss::SignRequest, MpcError> {
    material
        .validate()
        .map_err(|error| MpcError::InvalidRequest(error.to_string()))?;
    Ok(qss::SignRequest {
        session,
        origin: origin.into(),
        unsigned: material.preimage.clone(),
    })
}

/// Encode a completed qss key share for host-owned encrypted persistence.
///
/// The returned bytes contain secret key-share material. They must be
/// authenticated-encrypted before leaving process memory; this adapter does
/// not choose a KDF, AEAD, filesystem, database, or backup policy.
pub fn encode_key_share(share: &qss_ecdsa::EcdsaKeyShare) -> Result<Vec<u8>, MpcError> {
    share
        .encode()
        .map_err(|error| MpcError::InvalidEncoding(error.to_string()))
}

/// Decode a qss key share previously authenticated and decrypted by the host.
pub fn decode_key_share(bytes: &[u8]) -> Result<qss_ecdsa::EcdsaKeyShare, MpcError> {
    qss_ecdsa::EcdsaKeyShare::decode(bytes)
        .map_err(|error| MpcError::InvalidEncoding(error.to_string()))
}

/// Run qss's asynchronous signing protocol over a caller-owned MPC party.
///
/// This is the integration path for deployed server/client services. The
/// caller supplies the `round_based` delivery implementation, which is where
/// authenticated identities, encrypted point-to-point messages, reliable
/// ordered broadcasts, timeouts, cancellation, and reconnect policy belong.
/// The request's `unsigned` field must be the canonical BCH preimage; qss is
/// given the BCH HASH256 digest through [`bch_data_to_sign`].
pub async fn sign_async<R, D, X>(
    rng: &mut R,
    roster: &qss_ecdsa::SigningRoster,
    share: &qss_ecdsa::EcdsaKeyShare,
    request: &qss::SignRequest,
    party: round_based::MpcParty<qss_ecdsa::SigningMsg, D, X>,
) -> Result<EcdsaSignature, qss::Error>
where
    R: rand_core::RngCore + rand_core::CryptoRng,
    D: round_based::Delivery<qss_ecdsa::SigningMsg>,
    X: round_based::runtime::AsyncRuntime,
{
    qss_ecdsa::sign(
        rng,
        party,
        qss_ecdsa::EcdsaSignParams {
            roster,
            share,
            req: request,
            policy: &qss::RefuseBlindDigest,
            digest: bch_data_to_sign,
        },
    )
    .await
}

/// Wrap a caller-owned envelope delivery for [`sign_async`].
///
/// The underlying delivery carries `Envelope<SigningMsg>` values and must
/// authenticate the outer `round_based` sender identity. This wrapper checks
/// that identity against the envelope, then enforces the BCH MPC session,
/// roster, recipient, and per-sender sequence rules before forwarding the
/// protocol message to qss.
pub struct AsyncEnvelopeDelivery<D, M = qss_ecdsa::SigningMsg> {
    delivery: D,
    session: crate::transport::SessionId,
    local: crate::transport::ParticipantId,
    participants: Vec<crate::transport::ParticipantId>,
    marker: std::marker::PhantomData<fn() -> M>,
}

impl<D, M> AsyncEnvelopeDelivery<D, M> {
    /// Construct an envelope delivery for one local participant.
    #[must_use]
    pub fn new(
        delivery: D,
        session: crate::transport::SessionId,
        local: crate::transport::ParticipantId,
        participants: impl IntoIterator<Item = crate::transport::ParticipantId>,
    ) -> Self {
        Self {
            delivery,
            session,
            local,
            participants: participants.into_iter().collect(),
            marker: std::marker::PhantomData,
        }
    }
}

pub struct AsyncEnvelopeSend<S, M = qss_ecdsa::SigningMsg> {
    inner: S,
    session: crate::transport::SessionId,
    local: crate::transport::ParticipantId,
    next_sequence: u64,
    marker: std::marker::PhantomData<fn() -> M>,
}

pub struct AsyncEnvelopeReceive<I, M = qss_ecdsa::SigningMsg> {
    inner: I,
    local: crate::transport::ParticipantId,
    guard: crate::transport::SessionGuard,
    marker: std::marker::PhantomData<fn() -> M>,
}

impl<D, M> round_based::Delivery<M> for AsyncEnvelopeDelivery<D, M>
where
    D: round_based::Delivery<crate::transport::Envelope<M>>,
    D::Send: round_based::Sink<
            round_based::Outgoing<crate::transport::Envelope<M>>,
            Error = crate::transport::TransportError,
        > + Unpin,
    D::Receive: round_based::Stream<
            Item = Result<
                round_based::Incoming<crate::transport::Envelope<M>>,
                crate::transport::TransportError,
            >,
        > + Unpin,
{
    type Send = AsyncEnvelopeSend<D::Send, M>;
    type Receive = AsyncEnvelopeReceive<D::Receive, M>;
    type SendError = crate::transport::TransportError;
    type ReceiveError = crate::transport::TransportError;

    fn split(self) -> (Self::Receive, Self::Send) {
        let (receive, send) = self.delivery.split();
        (
            AsyncEnvelopeReceive {
                inner: receive,
                local: self.local,
                guard: crate::transport::SessionGuard::new(self.session, self.participants.clone()),
                marker: std::marker::PhantomData,
            },
            AsyncEnvelopeSend {
                inner: send,
                session: self.session,
                local: self.local,
                next_sequence: 0,
                marker: std::marker::PhantomData,
            },
        )
    }
}

impl<S, M> round_based::Sink<round_based::Outgoing<M>> for AsyncEnvelopeSend<S, M>
where
    S: round_based::Sink<
            round_based::Outgoing<crate::transport::Envelope<M>>,
            Error = crate::transport::TransportError,
        > + Unpin,
{
    type Error = crate::transport::TransportError;

    fn poll_ready(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_ready(cx)
    }

    fn start_send(
        mut self: std::pin::Pin<&mut Self>,
        item: round_based::Outgoing<M>,
    ) -> Result<(), Self::Error> {
        let sequence = self.next_sequence;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(crate::transport::TransportError::InvalidSequence)?;
        let session = self.session;
        let local = self.local;
        let recipient = match item.recipient {
            round_based::MessageDestination::AllParties => None,
            round_based::MessageDestination::OneParty(id) => {
                Some(crate::transport::ParticipantId(id))
            }
        };
        let result = std::pin::Pin::new(&mut self.inner).start_send(round_based::Outgoing {
            recipient: item.recipient,
            msg: crate::transport::Envelope {
                session,
                sender: local,
                recipient,
                sequence,
                message: item.msg,
            },
        });
        if result.is_ok() {
            self.next_sequence = next_sequence;
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_close(cx)
    }
}

impl<I, M> round_based::Stream for AsyncEnvelopeReceive<I, M>
where
    I: round_based::Stream<
            Item = Result<
                round_based::Incoming<crate::transport::Envelope<M>>,
                crate::transport::TransportError,
            >,
        > + Unpin,
{
    type Item = Result<round_based::Incoming<M>, crate::transport::TransportError>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        loop {
            let item = match std::pin::Pin::new(&mut self.inner).poll_next(cx) {
                std::task::Poll::Ready(Some(item)) => item?,
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(None),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };
            if item.sender != item.msg.sender.0 {
                return std::task::Poll::Ready(Some(Err(
                    crate::transport::TransportError::AuthenticationFailed,
                )));
            }
            if item.msg.sender == self.local {
                continue;
            }
            let local = self.local;
            if let Err(error) = self.guard.accept_for(Some(local), &item.msg) {
                return std::task::Poll::Ready(Some(Err(error)));
            }
            return std::task::Poll::Ready(Some(Ok(round_based::Incoming {
                id: item.id,
                sender: item.msg.sender.0,
                msg_type: if item.msg.recipient.is_some() {
                    round_based::MessageType::P2P
                } else {
                    round_based::MessageType::Broadcast
                },
                msg: item.msg.message,
            })));
        }
    }
}

/// Drive one qss signing state machine over the caller-owned transport.
///
/// Timeout, cancellation, authentication, encryption, persistence, and
/// process supervision remain responsibilities of the embedding service.
/// Incoming messages are checked against the session roster before qss sees
/// them.
pub fn pump_signing<R, T>(
    rng: &mut R,
    roster: &qss_ecdsa::SigningRoster,
    share: &qss_ecdsa::EcdsaKeyShare,
    request: &qss::SignRequest,
    local: crate::transport::ParticipantId,
    participants: impl IntoIterator<Item = crate::transport::ParticipantId>,
    transport: &mut T,
) -> Result<EcdsaSignature, qss::Error>
where
    R: rand_core::RngCore + rand_core::CryptoRng,
    T: crate::transport::MpcTransport<qss_ecdsa::SigningMsg>,
{
    let session = crate::transport::SessionId(*request.session.as_bytes());
    let participants = participants.into_iter().collect::<Vec<_>>();
    let mut guard = crate::transport::SessionGuard::new(session, participants);
    if !guard.contains(local) {
        return Err(qss::Error::Session);
    }
    let mut next_sequence = 0u64;
    let mut next_delivery_id = 0u64;
    let mut state = start_signing(rng, roster, share, request);
    let transport = std::cell::RefCell::new(transport);
    qss_ecdsa::pump(
        &mut state,
        |outgoing| {
            let recipient = match outgoing.recipient {
                round_based::MessageDestination::AllParties => None,
                round_based::MessageDestination::OneParty(id) => {
                    Some(crate::transport::ParticipantId(id))
                }
            };
            let sequence = next_sequence;
            next_sequence = next_sequence.checked_add(1).ok_or(qss::Error::Transcript)?;
            transport
                .borrow_mut()
                .send(crate::transport::Envelope {
                    session,
                    sender: local,
                    recipient,
                    sequence,
                    message: outgoing.msg,
                })
                .map_err(|_| qss::Error::Transcript)
        },
        || loop {
            let envelope = transport
                .borrow_mut()
                .receive()
                .map_err(|_| qss::Error::Transcript)?;
            if envelope.sender == local {
                continue;
            }
            guard
                .accept_for(Some(local), &envelope)
                .map_err(|_| qss::Error::Transcript)?;
            let delivery_id = next_delivery_id;
            next_delivery_id = next_delivery_id
                .checked_add(1)
                .ok_or(qss::Error::Transcript)?;
            return Ok(Incoming {
                id: delivery_id,
                sender: envelope.sender.0,
                msg_type: if envelope.recipient.is_some() {
                    round_based::MessageType::P2P
                } else {
                    round_based::MessageType::Broadcast
                },
                msg: envelope.message,
            });
        },
    )
}

fn der_integer(bytes: &[u8; 32]) -> Vec<u8> {
    let mut significant = bytes.as_slice();
    while significant.len() > 1 && significant[0] == 0 {
        significant = &significant[1..];
    }
    let mut result = Vec::with_capacity(significant.len() + 1);
    if significant[0] & 0x80 != 0 {
        result.push(0);
    }
    result.extend_from_slice(significant);
    result
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::OnceLock;
    use std::thread;

    use qss::{ParticipantId, SessionId, SignRequest, SigningRoster, Threshold};
    use qss_ecdsa::{aux_gen, complete, dkg, EcdsaKeyShare, PregeneratedPrimes};
    use rand::rngs::OsRng;

    use super::*;

    #[test]
    fn qss_threshold_accepts_two_party_and_n_of_n_shapes() {
        assert_eq!(
            qss_threshold(crate::ThresholdConfig::new(2, 2).unwrap())
                .unwrap()
                .t(),
            2
        );
        assert_eq!(
            qss_threshold(crate::ThresholdConfig::new(2, 5).unwrap())
                .unwrap()
                .n(),
            5
        );
        assert_eq!(
            qss_threshold(crate::ThresholdConfig::new(5, 5).unwrap())
                .unwrap()
                .t(),
            5
        );
    }

    #[test]
    fn qss_threshold_rejects_single_signer_backend_configuration() {
        let config = crate::ThresholdConfig::new(1, 2).unwrap();
        assert!(matches!(
            qss_threshold(config),
            Err(MpcError::InvalidThreshold(_))
        ));
    }

    struct TestStream<T> {
        items: VecDeque<Result<round_based::Incoming<T>, crate::transport::TransportError>>,
    }

    struct TestSink<T> {
        items: Vec<T>,
        fail: bool,
    }

    impl<T: Unpin> round_based::Sink<T> for TestSink<T> {
        type Error = crate::transport::TransportError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(self: std::pin::Pin<&mut Self>, item: T) -> Result<(), Self::Error> {
            let this = self.get_mut();
            if this.fail {
                return Err(crate::transport::TransportError::Closed);
            }
            this.items.push(item);
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl<T: Unpin> round_based::Stream for TestStream<T> {
        type Item = Result<round_based::Incoming<T>, crate::transport::TransportError>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(self.get_mut().items.pop_front())
        }
    }

    fn poll_receive(
        receive: &mut AsyncEnvelopeReceive<TestStream<crate::transport::Envelope<()>>, ()>,
    ) -> std::task::Poll<Option<Result<round_based::Incoming<()>, crate::transport::TransportError>>>
    {
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        round_based::Stream::poll_next(std::pin::Pin::new(receive), &mut context)
    }

    fn receive_for(
        items: impl IntoIterator<Item = round_based::Incoming<crate::transport::Envelope<()>>>,
    ) -> AsyncEnvelopeReceive<TestStream<crate::transport::Envelope<()>>, ()> {
        AsyncEnvelopeReceive {
            inner: TestStream {
                items: items.into_iter().map(Ok).collect(),
            },
            local: crate::transport::ParticipantId(0),
            guard: crate::transport::SessionGuard::new(
                crate::transport::SessionId([1; 32]),
                [
                    crate::transport::ParticipantId(0),
                    crate::transport::ParticipantId(1),
                ],
            ),
            marker: std::marker::PhantomData,
        }
    }

    fn incoming(
        outer_sender: u16,
        envelope_sender: u16,
        recipient: Option<u16>,
        sequence: u64,
    ) -> round_based::Incoming<crate::transport::Envelope<()>> {
        round_based::Incoming {
            id: sequence,
            sender: outer_sender,
            msg_type: if recipient.is_some() {
                round_based::MessageType::P2P
            } else {
                round_based::MessageType::Broadcast
            },
            msg: crate::transport::Envelope {
                session: crate::transport::SessionId([1; 32]),
                sender: crate::transport::ParticipantId(envelope_sender),
                recipient: recipient.map(crate::transport::ParticipantId),
                sequence,
                message: (),
            },
        }
    }

    #[test]
    fn async_delivery_rejects_outer_sender_mismatch() {
        let mut receive = receive_for([incoming(1, 2, None, 0)]);
        assert_eq!(
            poll_receive(&mut receive),
            std::task::Poll::Ready(Some(Err(
                crate::transport::TransportError::AuthenticationFailed
            )))
        );
    }

    #[test]
    fn async_delivery_rejects_wrong_recipient_and_replay() {
        let mut wrong_recipient = receive_for([incoming(1, 1, Some(2), 0)]);
        assert_eq!(
            poll_receive(&mut wrong_recipient),
            std::task::Poll::Ready(Some(Err(crate::transport::TransportError::WrongRecipient)))
        );

        let mut replay = receive_for([incoming(1, 1, None, 0), incoming(1, 1, None, 0)]);
        assert!(matches!(
            poll_receive(&mut replay),
            std::task::Poll::Ready(Some(Ok(_)))
        ));
        assert_eq!(
            poll_receive(&mut replay),
            std::task::Poll::Ready(Some(Err(crate::transport::TransportError::InvalidSequence)))
        );
    }

    #[test]
    fn async_delivery_fails_closed_on_transport_error_and_unknown_sender() {
        let mut closed = AsyncEnvelopeReceive::<TestStream<crate::transport::Envelope<()>>, ()> {
            inner: TestStream {
                items: [Err(crate::transport::TransportError::Closed)]
                    .into_iter()
                    .collect(),
            },
            local: crate::transport::ParticipantId(0),
            guard: crate::transport::SessionGuard::new(
                crate::transport::SessionId([1; 32]),
                [
                    crate::transport::ParticipantId(0),
                    crate::transport::ParticipantId(1),
                ],
            ),
            marker: std::marker::PhantomData,
        };
        assert_eq!(
            poll_receive(&mut closed),
            std::task::Poll::Ready(Some(Err(crate::transport::TransportError::Closed)))
        );

        let mut unknown = receive_for([incoming(2, 2, None, 0)]);
        assert_eq!(
            poll_receive(&mut unknown),
            std::task::Poll::Ready(Some(Err(crate::transport::TransportError::UnknownSender)))
        );
    }

    #[test]
    fn async_delivery_rejects_wrong_session_before_protocol_processing() {
        let mut receive = receive_for([round_based::Incoming {
            id: 0,
            sender: 1,
            msg_type: round_based::MessageType::Broadcast,
            msg: crate::transport::Envelope {
                session: crate::transport::SessionId([9; 32]),
                sender: crate::transport::ParticipantId(1),
                recipient: None,
                sequence: 0,
                message: (),
            },
        }]);
        assert_eq!(
            poll_receive(&mut receive),
            std::task::Poll::Ready(Some(Err(crate::transport::TransportError::WrongSession)))
        );
    }

    #[test]
    fn async_delivery_maps_recipient_and_preserves_sequence_on_send_failure() {
        type Wire = crate::transport::Envelope<()>;
        type Outgoing = round_based::Outgoing<Wire>;
        let mut send = AsyncEnvelopeSend::<TestSink<Outgoing>, ()> {
            inner: TestSink {
                items: Vec::new(),
                fail: false,
            },
            session: crate::transport::SessionId([7; 32]),
            local: crate::transport::ParticipantId(0),
            next_sequence: 0,
            marker: std::marker::PhantomData,
        };
        let first = round_based::Outgoing {
            recipient: round_based::MessageDestination::OneParty(1),
            msg: (),
        };
        round_based::Sink::start_send(std::pin::Pin::new(&mut send), first).unwrap();
        assert_eq!(
            send.inner.items[0].recipient,
            round_based::MessageDestination::OneParty(1)
        );
        assert_eq!(send.inner.items[0].msg.sequence, 0);
        send.inner.fail = true;
        let second = round_based::Outgoing {
            recipient: round_based::MessageDestination::AllParties,
            msg: (),
        };
        assert_eq!(
            round_based::Sink::start_send(std::pin::Pin::new(&mut send), second),
            Err(crate::transport::TransportError::Closed)
        );
        send.inner.fail = false;
        let third = round_based::Outgoing {
            recipient: round_based::MessageDestination::AllParties,
            msg: (),
        };
        round_based::Sink::start_send(std::pin::Pin::new(&mut send), third).unwrap();
        assert_eq!(send.inner.items[1].msg.sequence, 1);
        assert_eq!(send.inner.items[1].msg.recipient, None);
    }

    struct ChannelTransport {
        session: crate::transport::SessionId,
        senders: Vec<Sender<crate::transport::Envelope<qss_ecdsa::SigningMsg>>>,
        receiver: Receiver<crate::transport::Envelope<qss_ecdsa::SigningMsg>>,
    }

    impl crate::transport::MpcTransport<qss_ecdsa::SigningMsg> for ChannelTransport {
        fn send(
            &mut self,
            message: crate::transport::Envelope<qss_ecdsa::SigningMsg>,
        ) -> Result<(), crate::transport::TransportError> {
            match message.recipient {
                None => {
                    for sender in &self.senders {
                        sender
                            .send(message.clone())
                            .map_err(|_| crate::transport::TransportError::Closed)?;
                    }
                }
                Some(recipient) => self
                    .senders
                    .get(usize::from(recipient.0))
                    .ok_or(crate::transport::TransportError::UnknownSender)?
                    .send(message)
                    .map_err(|_| crate::transport::TransportError::Closed)?,
            }
            Ok(())
        }

        fn receive(
            &mut self,
        ) -> Result<
            crate::transport::Envelope<qss_ecdsa::SigningMsg>,
            crate::transport::TransportError,
        > {
            let message = self
                .receiver
                .recv()
                .map_err(|_| crate::transport::TransportError::Closed)?;
            if message.session != self.session {
                return Err(crate::transport::TransportError::WrongSession);
            }
            Ok(message)
        }
    }

    fn session(tag: u8) -> SessionId {
        let mut bytes = [0u8; 32];
        bytes[0] = tag;
        SessionId::from_bytes(bytes)
    }

    fn dkg_complete() -> Vec<EcdsaKeyShare> {
        let threshold = Threshold::new(2, 2).expect("valid threshold");
        let incomplete = round_based::sim::run(2, |i, party| async move {
            dkg(
                &mut OsRng,
                party,
                session(1),
                ParticipantId::from_keygen_index(i),
                threshold,
            )
            .await
        })
        .expect("DKG simulation")
        .expect_ok()
        .into_vec();

        #[derive(serde::Deserialize)]
        struct PrimeFile {
            primes: Vec<cggmp24::backend::Integer>,
            bitsize: u32,
        }
        let file: PrimeFile =
            serde_json::from_str(include_str!("../tests/data/pregenerated_primes.json"))
                .expect("pregenerated prime fixture");
        assert_eq!(file.bitsize, 1536);
        let primes: Vec<PregeneratedPrimes<qss_ecdsa::SecurityLevel128>> = file
            .primes
            .as_slice()
            .as_chunks::<4>()
            .0
            .iter()
            .take(2)
            .map(|tuple| PregeneratedPrimes::try_from(tuple.clone()).expect("valid prime fixture"))
            .collect();
        let aux = round_based::sim::run(2, |i, party| {
            let prime = primes[usize::from(i)].clone();
            async move {
                aux_gen(
                    &mut OsRng,
                    party,
                    session(2),
                    ParticipantId::from_keygen_index(i),
                    2,
                    prime,
                )
                .await
            }
        })
        .expect("auxiliary-data simulation")
        .expect_ok()
        .into_vec();

        incomplete
            .into_iter()
            .zip(aux)
            .map(|(share, aux)| complete(share, aux).expect("completed share"))
            .collect()
    }

    #[test]
    #[ignore = "slow cryptographic KAT; run with --ignored --features qss-ecdsa-backend"]
    fn qss_threshold_signature_verifies_for_bch_digest() {
        static SHARES: OnceLock<Vec<EcdsaKeyShare>> = OnceLock::new();
        let shares = SHARES.get_or_init(dkg_complete);
        let preimage = b"BCH MPC compatibility test";
        let protocol_session = session(3);
        let transport_session = crate::transport::SessionId(*protocol_session.as_bytes());
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..2 {
            let (sender, receiver) = mpsc::channel();
            senders.push(sender);
            receivers.push(receiver);
        }
        let receiver1 = receivers.pop().expect("receiver 1");
        let receiver0 = receivers.pop().expect("receiver 0");
        let senders1 = senders.clone();
        let senders0 = senders;
        let parties = [
            crate::transport::ParticipantId(0),
            crate::transport::ParticipantId(1),
        ];
        let shares0 = &shares[0];
        let shares1 = &shares[1];
        let party0 = thread::spawn(move || {
            let roster = SigningRoster::new(0, vec![0u16, 1u16]).expect("roster 0");
            let request = SignRequest {
                session: protocol_session,
                origin: "mpc-bch-test".to_owned(),
                unsigned: preimage.to_vec(),
            };
            let mut transport = ChannelTransport {
                session: transport_session,
                senders: senders0,
                receiver: receiver0,
            };
            pump_signing(
                &mut OsRng,
                &roster,
                shares0,
                &request,
                parties[0],
                parties,
                &mut transport,
            )
            .expect("party 0 signing")
        });
        let party1 = thread::spawn(move || {
            let roster = SigningRoster::new(1, vec![0u16, 1u16]).expect("roster 1");
            let request = SignRequest {
                session: protocol_session,
                origin: "mpc-bch-test".to_owned(),
                unsigned: preimage.to_vec(),
            };
            let mut transport = ChannelTransport {
                session: transport_session,
                senders: senders1,
                receiver: receiver1,
            };
            pump_signing(
                &mut OsRng,
                &roster,
                shares1,
                &request,
                parties[1],
                parties,
                &mut transport,
            )
            .expect("party 1 signing")
        });
        let signature = party0.join().expect("party 0 thread");
        let other_signature = party1.join().expect("party 1 thread");
        assert_eq!(signature.to_bytes(), other_signature.to_bytes());
        let digest = {
            let first = Sha256::digest(preimage);
            Sha256::digest(first).into()
        };
        let material = crate::bch::BchSigningMaterial {
            preimage: preimage.to_vec(),
            digest,
            sighash: crate::bch::BchSighashType::ALL,
        };
        let public_key =
            secp256k1::PublicKey::from_slice(&shares[0].shared_public_key().to_bytes(true))
                .expect("aggregate public key");
        let encoded = finalize_bch_signature(&signature, &public_key, &material).unwrap();
        assert_eq!(encoded.last(), Some(&crate::bch::BchSighashType::ALL.raw()));
    }

    #[test]
    fn request_preserves_canonical_bch_preimage() {
        let material = crate::bch::BchSigningMaterial {
            preimage: vec![1, 2, 3],
            digest: hex::decode("19c6197e2140b9d034fb20b9ac7bb753a41233caf1e1dafda7316a99cef41416")
                .unwrap()
                .try_into()
                .unwrap(),
            sighash: BchSighashType::ALL,
        };
        let request = request_from_material(session(9), "bch-test", &material).unwrap();
        assert_eq!(request.session, session(9));
        assert_eq!(request.origin, "bch-test");
        assert_eq!(request.unsigned, material.preimage);
    }

    #[test]
    fn request_rejects_stale_digest() {
        let material = crate::bch::BchSigningMaterial {
            preimage: vec![1, 2, 3],
            digest: [0u8; 32],
            sighash: BchSighashType::ALL,
        };
        assert!(matches!(
            request_from_material(session(10), "bch-test", &material),
            Err(MpcError::InvalidRequest(_))
        ));
    }

    #[test]
    fn request_rejects_non_bch_sighash_material() {
        let material = crate::bch::BchSigningMaterial {
            preimage: vec![1, 2, 3],
            digest: hex::decode("19c6197e2140b9d034fb20b9ac7bb753a41233caf1e1dafda7316a99cef41416")
                .unwrap()
                .try_into()
                .unwrap(),
            sighash: BchSighashType::new(0x01),
        };
        assert!(matches!(
            request_from_material(session(11), "bch-test", &material),
            Err(MpcError::InvalidRequest(_))
        ));
    }

    #[test]
    fn key_share_decode_rejects_untrusted_bytes() {
        assert!(matches!(
            decode_key_share(b"not-a-qss-share"),
            Err(MpcError::InvalidEncoding(_))
        ));
    }
}
