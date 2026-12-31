//! The NAS message envelope (TS 24.502 9.4): a 2-octet length and the NAS message, one after the other in a TCP stream.

use crate::Error;

/// One NAS message framed for the TCP connection.
pub fn frame(nas: &[u8]) -> Result<Vec<u8>, Error> {
    let length = u16::try_from(nas.len()).map_err(|_| Error::TooLong)?;
    Ok([&length.to_be_bytes()[..], nas].concat())
}

/// Cuts a TCP byte stream into NAS messages, whatever the segment boundaries are. It holds at most one incomplete envelope
/// besides what was last pushed.
#[derive(Debug, Default, Clone)]
pub struct Stream {
    buffer: Vec<u8>,
}

impl Stream {
    /// Adds received octets and returns the messages that are now complete.
    pub fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        let mut messages = Vec::new();
        let mut at = 0;
        while let Some(&[hi, lo]) = self.buffer[at..].first_chunk::<2>() {
            let length = usize::from(u16::from_be_bytes([hi, lo]));
            let Some(nas) = self.buffer.get(at + 2..at + 2 + length) else {
                break;
            };
            messages.push(nas.to_vec());
            at += 2 + length;
        }
        self.buffer.drain(..at);
        messages
    }

    /// Octets of an envelope that is not complete yet.
    pub fn pending(&self) -> usize {
        self.buffer.len()
    }
}
