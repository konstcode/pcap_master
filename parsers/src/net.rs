//! Finds the UDP payload in an Ethernet frame. IPv4 only; no VLAN tags, no reassembly.

use std::net::{Ipv4Addr, SocketAddrV4};

use thiserror::Error;

const ETHERNET_HEADER: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const IPPROTO_UDP: u8 = 17;
const UDP_HEADER: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NetError {
    #[error("frame is cut short")]
    Truncated,
    #[error("invalid IPv4 header")]
    BadIpHeader,
    #[error("invalid UDP length")]
    BadUdpLength,
    #[error("fragmented IPv4 packets are not supported")]
    Fragmented,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub payload: &'a [u8],
    /// Where the payload starts in the frame.
    pub payload_offset: usize,
}

/// Returns `None` for frames that are not UDP over IPv4. Checksums are not verified.
pub fn udp_datagram(frame: &[u8]) -> Result<Option<UdpDatagram<'_>>, NetError> {
    if be16(frame, 12)? != ETHERTYPE_IPV4 {
        return Ok(None);
    }
    let ip = &frame[ETHERNET_HEADER..];
    let first = *ip.first().ok_or(NetError::Truncated)?;
    let header_len = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || header_len < 20 {
        return Err(NetError::BadIpHeader);
    }
    // Before the length checks, so other traffic cut short by the capture is still skipped.
    if *ip.get(9).ok_or(NetError::Truncated)? != IPPROTO_UDP {
        return Ok(None);
    }
    let total_len = usize::from(be16(ip, 2)?);
    if total_len < header_len {
        return Err(NetError::BadIpHeader);
    }
    // Cutting at the IP length also drops Ethernet padding.
    let ip = ip.get(..total_len).ok_or(NetError::Truncated)?;
    // "More fragments" flag or a fragment offset.
    if be16(ip, 6)? & 0x3fff != 0 {
        return Err(NetError::Fragmented);
    }

    let udp = &ip[header_len..];
    let udp_len = usize::from(be16(udp, 4)?);
    if udp_len < UDP_HEADER || udp_len > udp.len() {
        return Err(NetError::BadUdpLength);
    }
    let address = |at: usize| Ipv4Addr::new(ip[at], ip[at + 1], ip[at + 2], ip[at + 3]);
    Ok(Some(UdpDatagram {
        source: SocketAddrV4::new(address(12), be16(udp, 0)?),
        destination: SocketAddrV4::new(address(16), be16(udp, 2)?),
        payload: &udp[UDP_HEADER..udp_len],
        payload_offset: ETHERNET_HEADER + header_len + UDP_HEADER,
    }))
}

fn be16(bytes: &[u8], at: usize) -> Result<u16, NetError> {
    match bytes.get(at..at + 2) {
        Some(b) => Ok(u16::from_be_bytes([b[0], b[1]])),
        None => Err(NetError::Truncated),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 10.0.0.1:1 → 10.0.0.2:2 with payload "hi" and 3 bytes of Ethernet padding.
    fn frame() -> Vec<u8> {
        let mut f = vec![0; 12];
        f.extend([0x08, 0x00]);
        f.extend([0x45, 0, 0, 30, 0, 0, 0x40, 0, 16, 17, 0, 0]);
        f.extend([10, 0, 0, 1, 10, 0, 0, 2]);
        f.extend([0, 1, 0, 2, 0, 10, 0, 0]);
        f.extend(b"hi\0\0\0");
        f
    }

    #[test]
    fn finds_payload() {
        let f = frame();
        let udp = udp_datagram(&f).unwrap().unwrap();
        assert_eq!(udp.source, "10.0.0.1:1".parse().unwrap());
        assert_eq!(udp.destination, "10.0.0.2:2".parse().unwrap());
        assert_eq!(udp.payload, b"hi");
        assert_eq!(&f[udp.payload_offset..][..2], b"hi");
    }

    #[test]
    fn other_traffic_is_skipped() {
        let mut arp = frame();
        arp[13] = 0x06;
        assert_eq!(udp_datagram(&arp), Ok(None));
        let mut tcp = frame();
        tcp[23] = 6;
        assert_eq!(udp_datagram(&tcp), Ok(None));
        // Cut short by the capture's snap length.
        assert_eq!(udp_datagram(&tcp[..36]), Ok(None));
    }

    #[test]
    fn bad_frames() {
        let good = frame();
        // Without the 3 padding bytes, any cut removes real data.
        for len in 0..good.len() - 3 {
            assert_eq!(
                udp_datagram(&good[..len]),
                Err(NetError::Truncated),
                "{len}"
            );
        }
        let with = |at: usize, value: u8| {
            let mut f = good.clone();
            f[at] = value;
            udp_datagram(&f).unwrap_err()
        };
        assert_eq!(with(14, 0x44), NetError::BadIpHeader);
        assert_eq!(with(20, 0x20), NetError::Fragmented);
        assert_eq!(with(39, 11), NetError::BadUdpLength);
        assert_eq!(with(39, 7), NetError::BadUdpLength);
    }
}
