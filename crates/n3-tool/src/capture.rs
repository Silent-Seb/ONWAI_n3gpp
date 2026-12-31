//! pcap and pcapng files, down to the IP packets.

/// Link types: null/loopback, Ethernet, raw IP, Linux cooked v1 and v2.
const NULL: u32 = 0;
const ETHERNET: u32 = 1;
const RAW: u32 = 101;
const SLL: u32 = 113;
const SLL2: u32 = 276;

/// The IP packet of one captured frame, if there is one.
fn ip_of(link: u32, frame: &[u8]) -> Option<&[u8]> {
    let is_ip = |t: u16| matches!(t, 0x0800 | 0x86DD);
    let be = |at: usize| Some(u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?]));
    match link {
        NULL => frame.get(4..),
        RAW | 228 | 229 => Some(frame),
        ETHERNET => {
            let mut at = 12;
            while matches!(be(at)?, 0x8100 | 0x88A8) {
                at += 4;
            }
            is_ip(be(at)?).then(|| frame.get(at + 2..))?
        }
        SLL => is_ip(be(14)?).then(|| frame.get(16..))?,
        SLL2 => is_ip(be(0)?).then(|| frame.get(20..))?,
        _ => None,
    }
}

fn u32_at(data: &[u8], at: usize, big: bool) -> Option<u32> {
    let b: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    })
}

/// The IP packets with their frame numbers. A truncated file gives what is whole.
pub fn ip_packets(file: &[u8]) -> Result<Vec<(usize, &[u8])>, String> {
    match u32_at(file, 0, false) {
        Some(0x0A0D_0D0A) => Ok(pcapng(file)),
        Some(0xA1B2_C3D4 | 0xA1B2_3C4D) => Ok(pcap(file, false)),
        Some(0xD4C3_B2A1 | 0x4D3C_B2A1) => Ok(pcap(file, true)),
        _ => Err("not a pcap or pcapng file".into()),
    }
}

fn pcap(file: &[u8], big: bool) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let Some(link) = u32_at(file, 20, big) else {
        return out;
    };
    let mut at = 24;
    let mut number = 0;
    while let Some(length) = u32_at(file, at + 8, big) {
        let Some(frame) = file
            .get(at + 16..)
            .and_then(|rest| rest.get(..length as usize))
        else {
            break;
        };
        number += 1;
        if let Some(packet) = ip_of(link & 0xFFFF, frame) {
            out.push((number, packet));
        }
        at += 16 + frame.len();
    }
    out
}

fn pcapng(file: &[u8]) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut links = Vec::new();
    let mut big = false;
    let mut at = 0;
    let mut number = 0;
    while let Some(kind) = u32_at(file, at, big) {
        // a section header sets the byte order of what follows
        if kind == 0x0A0D_0D0A {
            big = u32_at(file, at + 8, false) != Some(0x1A2B_3C4D);
            links.clear();
        }
        let Some(length) = u32_at(file, at + 4, big).map(|l| l as usize) else {
            break;
        };
        let Some(block) = file.get(at..).and_then(|rest| rest.get(..length)) else {
            break;
        };
        if length < 12 {
            break;
        }
        match kind {
            // Interface Description Block
            1 => links.push(
                u32_at(block, 8, big).map_or(u32::MAX, |v| if big { v >> 16 } else { v & 0xFFFF }),
            ),
            // Enhanced Packet Block
            6 => {
                number += 1;
                let link = u32_at(block, 8, big).and_then(|i| links.get(i as usize).copied());
                let frame = u32_at(block, 20, big).and_then(|l| block.get(28..)?.get(..l as usize));
                if let (Some(link), Some(frame)) = (link, frame)
                    && let Some(packet) = ip_of(link, frame)
                {
                    out.push((number, packet));
                }
            }
            _ => {}
        }
        at += length;
    }
    out
}
