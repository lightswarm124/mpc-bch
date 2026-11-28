//! Caller-owned transport boundary for interactive MPC sessions.

use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ParticipantId(pub u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope<M> {
    pub session: SessionId,
    pub sender: ParticipantId,
    pub recipient: Option<ParticipantId>,
    pub sequence: u64,
    pub message: M,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransportError {
    #[error("transport closed")]
    Closed,
    #[error("message belongs to a different session")]
    WrongSession,
    #[error("message sender is not in the session roster")]
    UnknownSender,
    #[error("message sequence is a replay or gap")]
    InvalidSequence,
    #[error("message authentication failed")]
    AuthenticationFailed,
    #[error("message is addressed to a different participant")]
    WrongRecipient,
    #[error("transport failure: {0}")]
    Other(String),
}

/// Minimal transport owned by the embedding service.
///
/// Implementations must authenticate senders, encrypt point-to-point
/// messages, preserve ordering per sender, and reject duplicate sequence
/// numbers. Broadcast messages use `recipient: None`; qss-compatible
/// implementations should deliver them to the other participants and may
/// omit the sender's own copy.
pub trait MpcTransport<M> {
    fn send(&mut self, message: Envelope<M>) -> Result<(), TransportError>;
    fn receive(&mut self) -> Result<Envelope<M>, TransportError>;
}

/// Host-provided authentication for an MPC envelope.
///
/// Implementations may use a mutually authenticated channel, detached
/// signatures, or another service-specific mechanism. This trait intentionally
/// does not prescribe key storage or a wire format.
pub trait EnvelopeAuthenticator<M> {
    fn authenticate(&self, envelope: &Envelope<M>) -> Result<(), TransportError>;
}

#[derive(Clone, Debug)]
pub struct SessionGuard {
    session: SessionId,
    participants: BTreeSet<ParticipantId>,
    next_sequence: BTreeMap<ParticipantId, u64>,
}

impl SessionGuard {
    pub fn new(session: SessionId, participants: impl IntoIterator<Item = ParticipantId>) -> Self {
        let participants = participants.into_iter().collect::<BTreeSet<_>>();
        let next_sequence = participants.iter().copied().map(|id| (id, 0)).collect();
        Self {
            session,
            participants,
            next_sequence,
        }
    }

    pub fn accept<M>(&mut self, envelope: &Envelope<M>) -> Result<(), TransportError> {
        self.accept_for(None, envelope)
    }

    #[must_use]
    pub fn contains(&self, participant: ParticipantId) -> bool {
        self.participants.contains(&participant)
    }

    /// Accept a message and, when a local identity is supplied, enforce its
    /// point-to-point destination. Broadcast envelopes remain deliverable.
    pub fn accept_for<M>(
        &mut self,
        local: Option<ParticipantId>,
        envelope: &Envelope<M>,
    ) -> Result<(), TransportError> {
        if envelope.session != self.session {
            return Err(TransportError::WrongSession);
        }
        if let (Some(local), Some(recipient)) = (local, envelope.recipient) {
            if recipient != local {
                return Err(TransportError::WrongRecipient);
            }
        }
        if !self.participants.contains(&envelope.sender) {
            return Err(TransportError::UnknownSender);
        }
        let expected = self
            .next_sequence
            .get(&envelope.sender)
            .copied()
            .unwrap_or(0);
        if envelope.sequence != expected {
            return Err(TransportError::InvalidSequence);
        }
        let next = expected
            .checked_add(1)
            .ok_or(TransportError::InvalidSequence)?;
        self.next_sequence.insert(envelope.sender, next);
        Ok(())
    }

    pub fn accept_authenticated<M, A: EnvelopeAuthenticator<M>>(
        &mut self,
        local: Option<ParticipantId>,
        envelope: &Envelope<M>,
        authenticator: &A,
    ) -> Result<(), TransportError> {
        authenticator.authenticate(envelope)?;
        self.accept_for(local, envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_binds_session_sender_and_sequence() {
        let envelope = Envelope {
            session: SessionId([1; 32]),
            sender: ParticipantId(2),
            recipient: Some(ParticipantId(3)),
            sequence: 7,
            message: vec![9, 8, 7],
        };
        assert_eq!(envelope.session, SessionId([1; 32]));
        assert_eq!(envelope.sender, ParticipantId(2));
        assert_eq!(envelope.sequence, 7);
    }

    #[test]
    fn session_guard_rejects_wrong_sender_and_replay() {
        let session = SessionId([1; 32]);
        let mut guard = SessionGuard::new(session, [ParticipantId(2)]);
        let mut envelope = Envelope {
            session,
            sender: ParticipantId(2),
            recipient: None,
            sequence: 0,
            message: (),
        };
        guard.accept(&envelope).unwrap();
        assert_eq!(
            guard.accept(&envelope),
            Err(TransportError::InvalidSequence)
        );
        envelope.sender = ParticipantId(9);
        envelope.sequence = 0;
        assert_eq!(guard.accept(&envelope), Err(TransportError::UnknownSender));
    }

    #[test]
    fn session_guard_rejects_wrong_point_to_point_recipient() {
        let session = SessionId([2; 32]);
        let mut guard = SessionGuard::new(session, [ParticipantId(1), ParticipantId(2)]);
        let envelope = Envelope {
            session,
            sender: ParticipantId(1),
            recipient: Some(ParticipantId(2)),
            sequence: 0,
            message: (),
        };
        assert_eq!(
            guard.accept_for(Some(ParticipantId(1)), &envelope),
            Err(TransportError::WrongRecipient)
        );
        guard.accept_for(Some(ParticipantId(2)), &envelope).unwrap();
    }

    #[test]
    fn session_guard_reports_roster_membership() {
        let guard = SessionGuard::new(SessionId([3; 32]), [ParticipantId(4)]);
        assert!(guard.contains(ParticipantId(4)));
        assert!(!guard.contains(ParticipantId(5)));
    }

    #[test]
    fn authenticated_acceptance_runs_before_sequence_mutation() {
        struct Reject;
        impl EnvelopeAuthenticator<()> for Reject {
            fn authenticate(&self, _: &Envelope<()>) -> Result<(), TransportError> {
                Err(TransportError::AuthenticationFailed)
            }
        }

        let session = SessionId([4; 32]);
        let mut guard = SessionGuard::new(session, [ParticipantId(1)]);
        let envelope = Envelope {
            session,
            sender: ParticipantId(1),
            recipient: None,
            sequence: 0,
            message: (),
        };
        assert_eq!(
            guard.accept_authenticated(Some(ParticipantId(1)), &envelope, &Reject),
            Err(TransportError::AuthenticationFailed)
        );
        guard.accept(&envelope).unwrap();
    }
}
