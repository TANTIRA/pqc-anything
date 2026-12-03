//! Link, IP and TCP header decoding for packets read from a capture.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// One TCP segment. `cut` is true when the capture's snapshot length cut the packet.
pub struct Segment {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub payload: Vec<u8>,
    pub cut: bool,
}

pub enum Decoded {
    Tcp(Segment),
    NotTcp,
    Fragment,
    LinkNotRead(u16),
    Malformed(&'static str),
}

type Res<T> = Result<T, &'static str>;

pub fn decode(link: u16, data: &[u8], orig_len: u32) -> Decoded {
    let cut = usize::try_from(orig_len).map_or(true, |n| n > data.len());
    let ip = match link {
        0 => get(data, 4, usize::MAX).map(Some),
        1 => ethernet(data),
        101 => Ok(Some(data)),
        113 => sll(data, 16, 14),
        276 => sll(data, 20, 0),
        n => return Decoded::LinkNotRead(n),
    };
    match ip.and_then(|ip| ip.map_or(Ok(Decoded::NotTcp), |ip| ip_layer(ip, cut))) {
        Ok(d) => d,
        Err(m) => Decoded::Malformed(m),
    }
}

/// Bytes `from..to` of `b`, with `to` capped at the end; an error when `from` is past the end.
fn get(b: &[u8], from: usize, to: usize) -> Res<&[u8]> {
    b.get(from..to.min(b.len())).ok_or("packet too short")
}

fn be16(b: &[u8], at: usize) -> Res<u16> {
    let s = get(b, at, at + 2)?;
    <[u8; 2]>::try_from(s)
        .map(u16::from_be_bytes)
        .map_err(|_| "packet too short")
}

/// The IP packet inside, or `None` when the ethertype is not IP.
fn ethertype_ip(ethertype: u16, rest: &[u8]) -> Option<&[u8]> {
    matches!(ethertype, 0x0800 | 0x86DD).then_some(rest)
}

fn ethernet(data: &[u8]) -> Res<Option<&[u8]>> {
    let mut at = 12;
    let mut ty = be16(data, at)?;
    let mut tags = 0;
    while matches!(ty, 0x8100 | 0x88A8) && tags < 2 {
        at += 4;
        ty = be16(data, at)?;
        tags += 1;
    }
    Ok(ethertype_ip(ty, get(data, at + 2, usize::MAX)?))
}

fn sll(data: &[u8], header: usize, proto_at: usize) -> Res<Option<&[u8]>> {
    let ty = be16(data, proto_at)?;
    Ok(ethertype_ip(ty, get(data, header, usize::MAX)?))
}

fn ip_layer(ip: &[u8], cut: bool) -> Res<Decoded> {
    let first = *ip.first().ok_or("packet too short")?;
    let (src, dst, tcp) = match first >> 4 {
        4 => match ipv4(ip)? {
            Ok(x) => x,
            Err(d) => return Ok(d),
        },
        6 => match ipv6(ip)? {
            Ok(x) => x,
            Err(d) => return Ok(d),
        },
        _ => return Err("unknown IP version"),
    };
    tcp_layer(src, dst, tcp, cut)
}

type Found<'a> = (IpAddr, IpAddr, &'a [u8]);

/// `Ok(Err(decoded))` means the packet is a valid non-TCP packet or a fragment.
fn ipv4(ip: &[u8]) -> Res<Result<Found<'_>, Decoded>> {
    let hlen = usize::from(ip[0] & 0x0F) * 4;
    if hlen < 20 {
        return Err("IPv4 header length below 20");
    }
    let total = usize::from(be16(ip, 2)?);
    if total < hlen {
        return Err("IPv4 total length below header length");
    }
    if be16(ip, 6)? & 0x3FFF != 0 {
        return Ok(Err(Decoded::Fragment));
    }
    let proto = *get(ip, 9, 10)?.first().ok_or("packet too short")?;
    if proto != 6 {
        return Ok(Err(Decoded::NotTcp));
    }
    let a = |at| -> Res<IpAddr> {
        let s = <[u8; 4]>::try_from(get(ip, at, at + 4)?).map_err(|_| "packet too short")?;
        Ok(IpAddr::V4(Ipv4Addr::from(s)))
    };
    let (src, dst) = (a(12)?, a(16)?);
    // Bytes past the IP total length are link padding, not payload.
    Ok(Ok((src, dst, get(ip, hlen, total)?)))
}

fn ipv6(ip: &[u8]) -> Res<Result<Found<'_>, Decoded>> {
    let a = |at| -> Res<IpAddr> {
        let s = <[u8; 16]>::try_from(get(ip, at, at + 16)?).map_err(|_| "packet too short")?;
        Ok(IpAddr::V6(Ipv6Addr::from(s)))
    };
    let (src, dst) = (a(8)?, a(24)?);
    let end = 40 + usize::from(be16(ip, 4)?);
    let mut next = *get(ip, 6, 7)?.first().ok_or("packet too short")?;
    let mut at = 40;
    for _ in 0..=8 {
        match next {
            6 => return Ok(Ok((src, dst, get(ip, at, end)?))),
            44 => return Ok(Err(Decoded::Fragment)),
            0 | 43 | 60 => {
                let h = be16(ip, at)?;
                next = (h >> 8) as u8;
                at += (usize::from(h & 0xFF) + 1) * 8;
            }
            _ => return Ok(Err(Decoded::NotTcp)),
        }
    }
    Err("too many IPv6 extension headers")
}

fn tcp_layer(src: IpAddr, dst: IpAddr, tcp: &[u8], cut: bool) -> Res<Decoded> {
    let h = get(tcp, 0, 20)
        .ok()
        .filter(|h| h.len() == 20)
        .ok_or("TCP header cut short")?;
    let off = usize::from(h[12] >> 4) * 4;
    if off < 20 {
        return Err("TCP data offset below 20");
    }
    if off > tcp.len() {
        return Err("TCP data offset past the IP length");
    }
    let f = h[13];
    Ok(Decoded::Tcp(Segment {
        src: SocketAddr::new(src, be16(h, 0)?),
        dst: SocketAddr::new(dst, be16(h, 2)?),
        seq: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
        fin: f & 0x01 != 0,
        syn: f & 0x02 != 0,
        rst: f & 0x04 != 0,
        ack: f & 0x10 != 0,
        payload: tcp[off..].to_vec(),
        cut,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_hdr(payload: &[u8]) -> Vec<u8> {
        let mut t = vec![
            0x01, 0xBB, 0xC0, 0x01, 0, 0, 0, 7, 0, 0, 0, 0, 0x50, 0x12, 0, 0, 0, 0, 0, 0,
        ];
        t.extend_from_slice(payload);
        t
    }

    fn ipv4(proto: u8, flags_frag: u16, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&((20 + body.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&flags_frag.to_be_bytes());
        p.extend_from_slice(&[64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        p.extend_from_slice(body);
        p
    }

    fn ipv6(next: u8, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(body.len() as u16).to_be_bytes());
        p.extend_from_slice(&[next, 64]);
        p.extend_from_slice(&[0; 15]);
        p.push(1);
        p.extend_from_slice(&[0; 15]);
        p.push(2);
        p.extend_from_slice(body);
        p
    }

    fn eth(tags: usize, ty: u16, ip: &[u8]) -> Vec<u8> {
        let mut p = vec![0; 12];
        for i in 0..tags {
            let tag: u16 = if i == 0 && tags == 2 { 0x88A8 } else { 0x8100 };
            p.extend_from_slice(&tag.to_be_bytes());
            p.extend_from_slice(&[0, 5]);
        }
        p.extend_from_slice(&ty.to_be_bytes());
        p.extend_from_slice(ip);
        p
    }

    fn tcp(d: Decoded) -> Segment {
        match d {
            Decoded::Tcp(s) => s,
            _ => panic!("not a TCP segment"),
        }
    }

    fn check(s: &Segment, v6: bool) {
        let ip = |n: u8| {
            if v6 {
                format!("[::{n}]")
            } else {
                format!("10.0.0.{n}")
            }
        };
        assert_eq!(s.src.to_string(), format!("{}:443", ip(1)));
        assert_eq!(s.dst.to_string(), format!("{}:49153", ip(2)));
        assert_eq!(s.seq, 7);
        assert!(s.syn && s.ack && !s.fin && !s.rst);
        assert_eq!(s.payload, b"hello");
        assert!(!s.cut);
    }

    #[test]
    fn every_link_type_gives_the_same_segment() {
        let ip = ipv4(6, 0, &tcp_hdr(b"hello"));
        let mut null = vec![2, 0, 0, 0];
        null.extend_from_slice(&ip);
        let mut sll = vec![0; 14];
        sll.extend_from_slice(&[0x08, 0x00]);
        sll.extend_from_slice(&ip);
        let mut sll2 = vec![
            0x08, 0x00, 0, 0, 0, 0, 0, 1, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        sll2.extend_from_slice(&ip);
        for (link, data) in [
            (0, null),
            (1, eth(0, 0x0800, &ip)),
            (101, ip.clone()),
            (113, sll),
            (276, sll2),
        ] {
            let n = data.len() as u32;
            check(&tcp(decode(link, &data, n)), false);
        }
    }

    #[test]
    fn null_link_uses_the_version_nibble() {
        let ip = ipv6(6, &tcp_hdr(b"hello"));
        let mut data = vec![30, 0, 0, 0];
        data.extend_from_slice(&ip);
        check(&tcp(decode(0, &data, data.len() as u32)), true);
    }

    #[test]
    fn vlan_tags_are_skipped() {
        let ip = ipv4(6, 0, &tcp_hdr(b"hello"));
        for tags in [1, 2] {
            let d = eth(tags, 0x0800, &ip);
            check(&tcp(decode(1, &d, d.len() as u32)), false);
        }
    }

    #[test]
    fn ipv6_walks_extension_headers() {
        let mut body = vec![6, 0, 0, 0, 0, 0, 0, 0]; // hop-by-hop, next TCP, 8 bytes
        body.extend_from_slice(&tcp_hdr(b"hello"));
        let d = eth(0, 0x86DD, &ipv6(0, &body));
        check(&tcp(decode(1, &d, d.len() as u32)), true);
        let frag = [6, 0, 0, 0, 0, 0, 0, 0];
        let d = ipv6(44, &frag);
        assert!(matches!(decode(101, &d, d.len() as u32), Decoded::Fragment));
        let d = ipv6(0, &[6]); // extension header cut to one byte
        assert!(matches!(
            decode(101, &d, d.len() as u32),
            Decoded::Malformed(_)
        ));
        let chain: Vec<u8> = (0..9).flat_map(|_| [0, 0, 0, 0, 0, 0, 0, 0]).collect();
        let d = ipv6(0, &chain);
        assert!(matches!(
            decode(101, &d, d.len() as u32),
            Decoded::Malformed(_)
        ));
    }

    #[test]
    fn fragments_and_other_protocols_are_counted() {
        for ff in [0x2000, 0x0001] {
            let d = ipv4(6, ff, &tcp_hdr(b""));
            assert!(matches!(decode(101, &d, d.len() as u32), Decoded::Fragment));
        }
        let d = ipv4(17, 0, &[0; 8]);
        assert!(matches!(decode(101, &d, d.len() as u32), Decoded::NotTcp));
        let d = eth(0, 0x0806, &[0; 28]);
        assert!(matches!(decode(1, &d, d.len() as u32), Decoded::NotTcp));
    }

    #[test]
    fn unknown_link_type_is_not_read() {
        assert!(matches!(decode(9, &[1, 2, 3], 3), Decoded::LinkNotRead(9)));
    }

    #[test]
    fn bad_lengths_are_malformed() {
        let mut d = ipv4(6, 0, &tcp_hdr(b""));
        d[0] = 0x44;
        assert!(matches!(
            decode(101, &d, d.len() as u32),
            Decoded::Malformed(_)
        ));
        let mut t = tcp_hdr(b"");
        t[12] = 0xF0; // data offset 60 bytes, IP length holds 20
        let d = ipv4(6, 0, &t);
        assert!(matches!(
            decode(101, &d, d.len() as u32),
            Decoded::Malformed(_)
        ));
        let d = ipv4(6, 0, &tcp_hdr(b""))[..30].to_vec();
        assert!(matches!(decode(101, &d, 40), Decoded::Malformed(_)));
        assert!(matches!(decode(101, &[], 0), Decoded::Malformed(_)));
        assert!(matches!(decode(1, &[0; 5], 5), Decoded::Malformed(_)));
    }

    #[test]
    fn cut_packet_keeps_the_payload_present() {
        let d = ipv4(6, 0, &tcp_hdr(b"hello world"));
        let part = &d[..d.len() - 6];
        let s = tcp(decode(101, part, d.len() as u32));
        assert!(s.cut);
        assert_eq!(s.payload, b"hello");
    }

    #[test]
    fn padding_is_not_payload() {
        let mut d = eth(0, 0x0800, &ipv4(6, 0, &tcp_hdr(b"hello")));
        d.extend_from_slice(&[0; 6]);
        let s = tcp(decode(1, &d, d.len() as u32));
        assert_eq!(s.payload, b"hello");
        assert!(!s.cut);
    }
}
