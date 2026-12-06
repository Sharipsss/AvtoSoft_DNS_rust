#![forbid(unsafe_code)]
use std::net::Ipv4Addr;

#[derive(Debug)]
pub struct Question {
    pub name: String,
    pub kind: u16,
    pub end: usize,
}

pub fn parse_question(packet: &[u8]) -> Option<Question> {
    if packet.len() < 12 || packet[2] & 0xf8 != 0 || packet[4..6] != [0, 1] {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(*packet.get(pos)?);
        pos += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        let label = packet.get(pos..pos + length)?;
        if !label.is_ascii() {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        pos += length;
        if pos - 12 > 254 {
            return None;
        }
    }
    let tail = packet.get(pos..pos + 4)?;
    if tail[2..4] != [0, 1] {
        return None;
    }
    Some(Question {
        name: labels.join(".").to_ascii_lowercase(),
        kind: u16::from_be_bytes([tail[0], tail[1]]),
        end: pos + 4,
    })
}

pub fn response(request: &[u8], question: &Question, ip: Option<Ipv4Addr>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(question.end + 16);
    bytes.extend_from_slice(&request[..2]);
    bytes.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(ip.is_some()), 0, 0, 0, 0]);
    bytes.extend_from_slice(&request[12..question.end]);
    if let Some(ip) = ip {
        bytes.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        bytes.extend_from_slice(&ip.octets());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncations_and_compressed_questions_are_dropped() {
        let packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        for end in 0..packet.len() {
            assert!(parse_question(&packet[..end]).is_none());
        }
        let mut compressed = packet.to_vec();
        compressed[12] = 0xc0;
        assert!(parse_question(&compressed).is_none());
        let q = parse_question(packet).unwrap();
        let answer = response(packet, &q, Some(Ipv4Addr::new(203, 0, 113, 10)));
        assert_eq!(
            &answer[..12],
            b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        );
        assert_eq!(&answer[12..q.end], &packet[12..]);
        assert_eq!(
            &answer[q.end..q.end + 12],
            &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]
        );
    }
}
