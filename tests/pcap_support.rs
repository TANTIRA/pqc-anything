mod support;

use rustls::crypto::aws_lc_rs::kx_group;
use std::net::SocketAddrV4;
use support::pcap::*;

#[test]
fn handshake_bytes_look_right() {
    let (client, server) = tls13_config(&[kx_group::X25519MLKEM768], &[kx_group::X25519MLKEM768]);
    let (c, s) = handshake(client, server, "example.test");
    assert_eq!(&c[..3], [0x16, 0x03, 0x01]);
    assert_eq!(&s[..3], [0x16, 0x03, 0x03]);

    let (client, server) = tls12_ecdhe_p256_config();
    let (c, s) = handshake(client, server, "example.test");
    assert_eq!(&c[..3], [0x16, 0x03, 0x01]);
    assert_eq!(&s[..3], [0x16, 0x03, 0x03]);
}

#[test]
fn pcap_has_magic_and_one_record() {
    let frame = vec![0xab; 60];
    let file = write_pcap(std::slice::from_ref(&frame), 1);
    assert_eq!(&file[..4], [0xd4, 0xc3, 0xb2, 0xa1]);
    assert_eq!(file.len(), 24 + 16 + frame.len());
    assert_eq!(&file[32..36], 60u32.to_le_bytes());
    assert_eq!(&file[24 + 16..], &frame[..]);
}

#[test]
fn pcapng_blocks_are_padded() {
    let file = write_pcapng(&[vec![1, 2, 3]], 1);
    assert_eq!(&file[..4], [0x0a, 0x0d, 0x0d, 0x0a]);
    assert_eq!(file.len(), 28 + 20 + 36); // SHB + IDB + EPB with 3 bytes padded to 4
}

#[test]
fn packets_have_valid_ip_checksums() {
    let conn = Conn {
        client: "10.0.0.1:40000".parse::<SocketAddrV4>().unwrap(),
        server: "10.0.0.2:443".parse::<SocketAddrV4>().unwrap(),
        to_server: vec![7; 250],
        to_client: vec![8; 100],
        mss: 100,
    };
    let frames = packets(&[conn]);
    // SYN, SYN-ACK, ACK, 3 + 1 data segments, 2 FIN = 9
    assert_eq!(frames.len(), 9);
    for f in &frames {
        let sum: u32 = f[14..34]
            .chunks(2)
            .map(|w| u16::from_be_bytes([w[0], w[1]]) as u32)
            .sum();
        let sum = (sum & 0xffff) + (sum >> 16);
        assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
    }
}
