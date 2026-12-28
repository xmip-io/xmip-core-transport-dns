//! A message over TCP: its two-byte length before it, RFC 1035 section 4.2.2.

use std::io::{self, IoSlice, Read, Write};

use transport::error::{Result, classify, protocol_error};

use crate::message::{self, Message};

/// One message with its two-byte length before it, RFC 1035 section 4.2.2.
pub(super) fn read_framed(stream: &mut impl Read) -> Result<Message> {
    let mut length = [0u8; 2];
    stream
        .read_exact(&mut length)
        .map_err(|e| classify("reading the length", &e))?;
    let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream
        .read_exact(&mut bytes)
        .map_err(|e| classify("reading the message", &e))?;
    message::decode(&bytes)
}

pub(super) fn write_framed(stream: &mut impl Write, bytes: &[u8]) -> Result<()> {
    let length = u16::try_from(bytes.len()).map_err(|over| {
        protocol_error(format!(
            "a message over what its length prefix holds: {over}"
        ))
    })?;
    let length = length.to_be_bytes();
    // The length and the message go out in one write, one segment where the
    // stream takes both; the flush stays, the peer answering each message.
    let mut parts = [IoSlice::new(&length), IoSlice::new(bytes)];
    let mut left: &mut [IoSlice<'_>] = &mut parts;
    while !left.is_empty() {
        match stream.write_vectored(left) {
            Ok(0) => {
                let ended = io::Error::from(io::ErrorKind::WriteZero);
                return Err(classify("writing the message", &ended));
            }
            Ok(written) => IoSlice::advance_slices(&mut left, written),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(classify("writing the message", &e)),
        }
    }
    stream
        .flush()
        .map_err(|e| classify("flushing the message", &e))
}
