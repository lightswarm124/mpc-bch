//! Internal client/server transport tests.
//!
//! This is deliberately an in-memory harness: it verifies the integration
//! contract without pretending to be a production network, key store, or
//! wallet. Each participant owns its session guard and only the coordinator
//! routes envelopes.

use mpc_bch::{
    Envelope, EnvelopeAuthenticator, MpcTransport, ParticipantId, SessionGuard, SessionId,
    TransportError,
};
use std::collections::{BTreeMap, VecDeque};

const SESSION: SessionId = SessionId([0x42; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
struct WireMessage {
    operation: &'static str,
    body: Vec<u8>,
}

#[derive(Clone, Debug)]
struct TestAuthenticator {
    expected_tag: u8,
}

impl EnvelopeAuthenticator<WireMessage> for TestAuthenticator {
    fn authenticate(&self, envelope: &Envelope<WireMessage>) -> Result<(), TransportError> {
        (envelope.message.body.first() == Some(&self.expected_tag))
            .then_some(())
            .ok_or(TransportError::AuthenticationFailed)
    }
}

struct Server {
    roster: Vec<ParticipantId>,
    queues: BTreeMap<ParticipantId, VecDeque<Envelope<WireMessage>>>,
    next_sequence: BTreeMap<ParticipantId, u64>,
}

impl Server {
    fn new(roster: impl IntoIterator<Item = ParticipantId>) -> Self {
        let roster = roster.into_iter().collect::<Vec<_>>();
        let queues = roster
            .iter()
            .copied()
            .map(|id| (id, VecDeque::new()))
            .collect();
        let next_sequence = roster.iter().copied().map(|id| (id, 0)).collect();
        Self {
            roster,
            queues,
            next_sequence,
        }
    }

    fn broadcast(&mut self, sender: ParticipantId, message: WireMessage) {
        let sequence = self.next_sequence.entry(sender).or_default();
        let envelope = Envelope {
            session: SESSION,
            sender,
            recipient: None,
            sequence: *sequence,
            message,
        };
        *sequence += 1;
        for participant in self.roster.iter().copied().filter(|id| *id != sender) {
            self.queues
                .get_mut(&participant)
                .unwrap()
                .push_back(envelope.clone());
        }
    }

    fn send_to(
        &mut self,
        sender: ParticipantId,
        recipient: ParticipantId,
        message: WireMessage,
    ) -> Result<(), TransportError> {
        if !self.queues.contains_key(&recipient) {
            return Err(TransportError::UnknownSender);
        }
        let sequence = self.next_sequence.entry(sender).or_default();
        let envelope = Envelope {
            session: SESSION,
            sender,
            recipient: Some(recipient),
            sequence: *sequence,
            message,
        };
        *sequence += 1;
        self.queues.get_mut(&recipient).unwrap().push_back(envelope);
        Ok(())
    }

    fn receive(
        &mut self,
        recipient: ParticipantId,
    ) -> Result<Envelope<WireMessage>, TransportError> {
        self.queues
            .get_mut(&recipient)
            .ok_or(TransportError::UnknownSender)?
            .pop_front()
            .ok_or(TransportError::Closed)
    }
}

struct Client<'a> {
    id: ParticipantId,
    server: &'a mut Server,
    guard: SessionGuard,
    authenticator: TestAuthenticator,
}

impl<'a> Client<'a> {
    fn receive(&mut self) -> Result<WireMessage, TransportError> {
        let envelope = self.server.receive(self.id)?;
        self.guard
            .accept_authenticated(Some(self.id), &envelope, &self.authenticator)?;
        Ok(envelope.message)
    }
}

impl MpcTransport<WireMessage> for Client<'_> {
    fn send(&mut self, message: Envelope<WireMessage>) -> Result<(), TransportError> {
        if message.sender != self.id || message.session != SESSION {
            return Err(TransportError::WrongSession);
        }
        match message.recipient {
            Some(recipient) => self.server.send_to(self.id, recipient, message.message),
            None => {
                self.server.broadcast(self.id, message.message);
                Ok(())
            }
        }
    }

    fn receive(&mut self) -> Result<Envelope<WireMessage>, TransportError> {
        self.server.receive(self.id)
    }
}

fn client<'a>(server: &'a mut Server, id: ParticipantId, roster: &[ParticipantId]) -> Client<'a> {
    Client {
        id,
        server,
        guard: SessionGuard::new(SESSION, roster.iter().copied()),
        authenticator: TestAuthenticator { expected_tag: 0xa5 },
    }
}

fn message(body: &[u8]) -> WireMessage {
    WireMessage {
        operation: "signing-round",
        body: body.to_vec(),
    }
}

#[test]
fn two_of_two_client_server_round_routes_point_to_point_messages() {
    let roster = [ParticipantId(1), ParticipantId(2)];
    let mut server = Server::new(roster);
    {
        let mut first = client(&mut server, ParticipantId(1), &roster);
        MpcTransport::send(
            &mut first,
            Envelope {
                session: SESSION,
                sender: ParticipantId(1),
                recipient: Some(ParticipantId(2)),
                sequence: 0,
                message: message(&[0xa5, 1]),
            },
        )
        .unwrap();
    }
    let mut second = client(&mut server, ParticipantId(2), &roster);
    assert_eq!(second.receive().unwrap(), message(&[0xa5, 1]));
    assert_eq!(second.receive(), Err(TransportError::Closed));
}

#[test]
fn two_of_three_broadcast_round_reaches_every_other_party() {
    let roster = [ParticipantId(1), ParticipantId(2), ParticipantId(3)];
    let mut server = Server::new(roster);
    {
        let mut first = client(&mut server, ParticipantId(1), &roster);
        MpcTransport::send(
            &mut first,
            Envelope {
                session: SESSION,
                sender: ParticipantId(1),
                recipient: None,
                sequence: 0,
                message: message(&[0xa5, 2]),
            },
        )
        .unwrap();
    }
    {
        let mut second = client(&mut server, ParticipantId(2), &roster);
        assert_eq!(second.receive().unwrap().operation, "signing-round");
    }
    {
        let mut third = client(&mut server, ParticipantId(3), &roster);
        assert_eq!(third.receive().unwrap().body, vec![0xa5, 2]);
    }
}

#[test]
fn authentication_failure_does_not_consume_sequence_and_retry_succeeds() {
    let roster = [ParticipantId(1), ParticipantId(2)];
    let mut guard = SessionGuard::new(SESSION, roster);
    let invalid = Envelope {
        session: SESSION,
        sender: ParticipantId(1),
        recipient: Some(ParticipantId(2)),
        sequence: 0,
        message: message(&[0x00, 9]),
    };
    let authenticator = TestAuthenticator { expected_tag: 0xa5 };
    assert_eq!(
        guard.accept_authenticated(Some(ParticipantId(2)), &invalid, &authenticator),
        Err(TransportError::AuthenticationFailed)
    );
    // The authenticator runs before SessionGuard mutates replay state. A
    // corrected retry can therefore reuse the same sequence number.
    let valid = Envelope {
        message: message(&[0xa5, 9]),
        ..invalid
    };
    guard
        .accept_authenticated(Some(ParticipantId(2)), &valid, &authenticator)
        .unwrap();
}

#[test]
fn duplicate_and_gap_messages_are_rejected_at_the_client_boundary() {
    let roster = [ParticipantId(1), ParticipantId(2)];
    let mut guard = SessionGuard::new(SESSION, roster);
    let valid = Envelope {
        session: SESSION,
        sender: ParticipantId(1),
        recipient: Some(ParticipantId(2)),
        sequence: 0,
        message: message(&[0xa5]),
    };
    guard
        .accept_authenticated(
            Some(ParticipantId(2)),
            &valid,
            &TestAuthenticator { expected_tag: 0xa5 },
        )
        .unwrap();
    assert_eq!(guard.accept(&valid), Err(TransportError::InvalidSequence));
    let gap = Envelope {
        sequence: 2,
        ..valid
    };
    assert_eq!(guard.accept(&gap), Err(TransportError::InvalidSequence));
}

#[test]
fn wrong_recipient_is_rejected_without_advancing_sender_sequence() {
    let roster = [ParticipantId(1), ParticipantId(2)];
    let mut guard = SessionGuard::new(SESSION, roster);
    let wrong = Envelope {
        session: SESSION,
        sender: ParticipantId(1),
        recipient: Some(ParticipantId(1)),
        sequence: 0,
        message: message(&[0xa5]),
    };
    assert_eq!(
        guard.accept_for(Some(ParticipantId(2)), &wrong),
        Err(TransportError::WrongRecipient)
    );
    let corrected = Envelope {
        recipient: Some(ParticipantId(2)),
        ..wrong
    };
    guard.accept(&corrected).unwrap();
}
