//! One question asked of a recursive resolver: what a technology that finds
//! its far end by a record the operating system's lookup does not answer
//! asks with, a Peppol participant's NAPTR among them.
//!
//! Over TCP, which every resolver serves (RFC 7766): a lost segment is TCP's
//! to send again, and an answer of any size arrives whole.

use std::time::Duration;

use transport::error::{Result, TransportError, protocol_error};
use transport::socket;

use crate::message::{self, Message, Question};
use crate::record::CLASS_IN;
use crate::{read_framed, write_framed};

/// The header's RD bit: the resolver finds the answer itself.
const FLAG_RECURSE: u16 = 0x0100;

/// The records of type `kind` the resolver at `resolver`, `host:port`, finds
/// for `name`, as its whole answer; `None` where it says there is no such
/// name.
///
/// # Errors
/// Where the resolver could not be reached or did not answer within
/// `timeout`, answered another question, or refused this one: SERVFAIL is
/// retryable, any other code permanent.
pub fn ask(
    resolver: &str,
    name: &str,
    kind: u16,
    timeout: Option<Duration>,
) -> Result<Option<Message>> {
    let id = u16::from_be_bytes(codec::random::array());
    let query = Message {
        id,
        flags: FLAG_RECURSE,
        ..Message::query(name, kind)
    };
    let mut stream = socket::connect_tcp(resolver, timeout)?;
    write_framed(&mut stream, &message::encode(&query)?)?;
    let answer = read_framed(&mut stream)?;
    if answer.id != id || !answer.is_response() || !answers(&answer.questions, name, kind) {
        return Err(protocol_error("the resolver answered another question"));
    }
    match answer.rcode() {
        message::RCODE_NOERROR => Ok(Some(answer)),
        message::RCODE_NXDOMAIN => Ok(None),
        message::RCODE_SERVFAIL => Err(TransportError::retryable(format!(
            "the resolver answered SERVFAIL for {name}"
        ))),
        other => Err(protocol_error(format!(
            "the resolver answered rcode {other} for {name}"
        ))),
    }
}

/// Whether `questions` is the one asked: names compare without case.
fn answers(questions: &[Question], name: &str, kind: u16) -> bool {
    let bare = |name: &str| name.trim_end_matches('.').to_ascii_lowercase();
    matches!(questions, [asked]
        if asked.kind == kind && asked.class == CLASS_IN && bare(&asked.name) == bare(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Record, RecordData, TYPE_NAPTR};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    const NAME: &str = "abc.iso6523-actorid-upis.sml.example";

    /// A resolver that answers its one question as `answer` makes it.
    fn resolver(answer: fn(Message) -> Message) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("it should bind");
        let address = listener.local_addr().expect("an address").to_string();
        let far = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a client should come");
            let asked = read_framed(&mut stream).expect("a question should come");
            let bytes = message::encode(&answer(asked)).expect("it should encode");
            write_framed(&mut stream, &bytes).expect("it should be written");
        });
        (address, far)
    }

    fn asked(answer: fn(Message) -> Message) -> Result<Option<Message>> {
        let (address, _far) = resolver(answer);
        ask(&address, NAME, TYPE_NAPTR, Some(Duration::from_secs(5)))
    }

    #[test]
    fn a_naptr_is_asked_with_recursion_and_answered() {
        let answer = asked(|asked| {
            assert_eq!(asked.flags, FLAG_RECURSE);
            let mut told = Message::authoritative(
                asked.id,
                vec![Record {
                    name: NAME.to_string(),
                    kind: TYPE_NAPTR,
                    class: CLASS_IN,
                    ttl: 60,
                    data: RecordData::Naptr {
                        order: 100,
                        preference: 10,
                        flags: b"U".to_vec(),
                        services: b"Meta:SMP".to_vec(),
                        regexp: b"!.*!https://smp.example!".to_vec(),
                        replacement: String::new(),
                    },
                }],
            );
            told.questions = asked.questions;
            told
        })
        .expect("answered")
        .expect("the name exists");
        assert!(matches!(&answer.answers[0].data,
            RecordData::Naptr { regexp, .. } if regexp == b"!.*!https://smp.example!"));
    }

    #[test]
    fn a_name_that_is_not_there_is_none_and_a_failure_is_told_as_it_is() {
        assert!(
            asked(|asked| asked.response(message::RCODE_NXDOMAIN))
                .expect("answered")
                .is_none()
        );
        let failed = asked(|asked| asked.response(message::RCODE_SERVFAIL));
        assert!(failed.expect_err("failed").retryable);
        let refused = asked(|asked| asked.response(message::RCODE_REFUSED));
        assert!(!refused.expect_err("refused").retryable);
    }

    #[test]
    fn an_answer_to_another_question_is_refused() {
        for answer in [
            (|mut asked: Message| {
                asked.id = asked.id.wrapping_add(1);
                asked.response(0)
            }) as fn(Message) -> Message,
            |mut asked| {
                asked.questions[0].name = String::from("other.example");
                asked.response(0)
            },
            |asked| asked,
        ] {
            let error = asked(answer).expect_err("another question");
            assert!(error.message.contains("another question"), "{error}");
        }
    }
}
