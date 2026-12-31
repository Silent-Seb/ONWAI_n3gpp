//! What shares UDP port 4500 (RFC 3948 §2): ESP packets, IKE messages behind a non-ESP marker of four zero octets, and NAT
//! keepalives of one octet `0xFF`.

/// The non-ESP marker.
pub const NON_ESP_MARKER: [u8; 4] = [0; 4];
/// The NAT-keepalive datagram.
pub const KEEPALIVE: [u8; 1] = [0xFF];

/// The content of one UDP datagram received on port 4500.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// An IKE message, without the marker.
    Ike(&'a [u8]),
    /// An ESP packet; its SPI is never zero.
    Esp(&'a [u8]),
    /// A NAT keepalive.
    Keepalive,
}

/// Tells the three apart; `None` if the datagram is too short to be any of them.
pub fn classify(payload: &[u8]) -> Option<Datagram<'_>> {
    if payload == KEEPALIVE {
        return Some(Datagram::Keepalive);
    }
    match payload.first_chunk::<4>()? {
        &NON_ESP_MARKER => Some(Datagram::Ike(&payload[4..])),
        _ => Some(Datagram::Esp(payload)),
    }
}

/// An IKE message as sent from port 4500. ESP packets are sent as they are.
pub fn ike(message: &[u8]) -> Vec<u8> {
    [&NON_ESP_MARKER[..], message].concat()
}
