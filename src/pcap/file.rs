//! Reads packets from a classic pcap or a pcapng capture file.
//! Every length read from the file is checked before it is used to allocate.

use std::io::{self, BufReader, Read};

/// Largest captured length accepted for one packet.
const MAX_CAPTURED: u32 = 256 * 1024;
/// Most interfaces one pcapng section may declare; bounds the interface list.
const MAX_INTERFACES: usize = 65_536;

pub struct Packet {
    /// Position in the file, counted from 1.
    pub number: u64,
    pub link: u16,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FileError {
    /// "not a pcap or pcapng file"
    NotCapture,
    /// The file ends inside a block or record that starts at `at`.
    CutOff {
        at: u64,
    },
    /// A length or field that cannot be right, in the block or record that starts at `at`.
    Malformed {
        at: u64,
        what: &'static str,
    },
    Io(String),
}

enum Format {
    Classic { big: bool, link: u16 },
    Ng { big: bool, ifaces: Vec<u16> },
}

struct Reader<R: Read> {
    r: BufReader<R>,
    pos: u64,
    number: u64,
    format: Option<Format>,
    done: bool,
}

fn u32_at(b: &[u8], big: bool) -> u32 {
    let a = [b[0], b[1], b[2], b[3]];
    if big {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    }
}

fn u16_at(b: &[u8], big: bool) -> u16 {
    let a = [b[0], b[1]];
    if big {
        u16::from_be_bytes(a)
    } else {
        u16::from_le_bytes(a)
    }
}

impl<R: Read> Reader<R> {
    /// Reads until `buf` is full or the file ends; returns how many bytes it got.
    fn fill(&mut self, buf: &mut [u8]) -> Result<usize, FileError> {
        let mut n = 0;
        while n < buf.len() {
            match self.r.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(FileError::Io(e.to_string())),
            }
        }
        self.pos += n as u64;
        Ok(n)
    }

    /// Fills `buf` completely; a file that ends first is cut off inside the block at `at`.
    fn exact(&mut self, buf: &mut [u8], at: u64) -> Result<(), FileError> {
        if self.fill(buf)? < buf.len() {
            return Err(FileError::CutOff { at });
        }
        Ok(())
    }

    /// Discards `n` bytes without holding them in memory.
    fn skip(&mut self, n: u64, at: u64) -> Result<(), FileError> {
        let got = io::copy(&mut (&mut self.r).take(n), &mut io::sink())
            .map_err(|e| FileError::Io(e.to_string()))?;
        self.pos += got;
        if got < n {
            return Err(FileError::CutOff { at });
        }
        Ok(())
    }

    fn data(&mut self, len: u32, at: u64) -> Result<Vec<u8>, FileError> {
        if len > MAX_CAPTURED {
            return Err(FileError::Malformed {
                at,
                what: "captured length above 256 KiB",
            });
        }
        let mut d = vec![0; len as usize];
        self.exact(&mut d, at)?;
        Ok(d)
    }

    fn step(&mut self) -> Result<Option<Packet>, FileError> {
        let at = self.pos;
        if self.format.is_none() {
            let mut magic = [0u8; 4];
            if self.fill(&mut magic)? < 4 {
                return Err(FileError::NotCapture);
            }
            let big = match magic {
                [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => false,
                [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => true,
                [0x0a, 0x0d, 0x0d, 0x0a] => {
                    self.format = Some(Format::Ng {
                        big: false,
                        ifaces: Vec::new(),
                    });
                    return match self.ng_block(magic, at)? {
                        Some(p) => Ok(Some(p)),
                        None => self.ng_next(),
                    };
                }
                _ => return Err(FileError::NotCapture),
            };
            let mut h = [0u8; 20];
            self.exact(&mut h, at)?;
            let link = u32_at(&h[16..], big) as u16;
            self.format = Some(Format::Classic { big, link });
            return self.step();
        }
        match self.format {
            Some(Format::Classic { big, link }) => self.classic_record(big, link, at),
            _ => self.ng_next(),
        }
    }

    /// Reads pcapng blocks until one holds a packet or the file ends cleanly.
    fn ng_next(&mut self) -> Result<Option<Packet>, FileError> {
        loop {
            let at = self.pos;
            let mut kind = [0u8; 4];
            match self.fill(&mut kind)? {
                0 => return Ok(None),
                4 => {}
                _ => return Err(FileError::CutOff { at }),
            }
            if let Some(p) = self.ng_block(kind, at)? {
                return Ok(Some(p));
            }
        }
    }

    fn classic_record(
        &mut self,
        big: bool,
        link: u16,
        at: u64,
    ) -> Result<Option<Packet>, FileError> {
        let mut h = [0u8; 16];
        match self.fill(&mut h)? {
            0 => return Ok(None),
            16 => {}
            _ => return Err(FileError::CutOff { at }),
        }
        let data = self.data(u32_at(&h[8..], big), at)?;
        self.number += 1;
        Ok(Some(Packet {
            number: self.number,
            link,
            orig_len: u32_at(&h[12..], big),
            data,
        }))
    }

    /// Reads the rest of a pcapng block whose 4 type bytes are `kind` and which starts at `at`.
    fn ng_block(&mut self, kind: [u8; 4], at: u64) -> Result<Option<Packet>, FileError> {
        let Some(Format::Ng { big, .. }) = self.format else {
            unreachable!()
        };
        let mut big = big;
        let mut h = [0u8; 4];
        self.exact(&mut h, at)?;
        let is_shb = kind == [0x0a, 0x0d, 0x0d, 0x0a];
        if is_shb {
            // The byte order of the section sits in the first 4 body bytes.
            let mut m = [0u8; 4];
            self.exact(&mut m, at)?;
            big = match m {
                [0x1a, 0x2b, 0x3c, 0x4d] => true,
                [0x4d, 0x3c, 0x2b, 0x1a] => false,
                _ => {
                    return Err(FileError::Malformed {
                        at,
                        what: "bad byte-order magic",
                    });
                }
            };
            self.format = Some(Format::Ng {
                big,
                ifaces: Vec::new(),
            });
        }
        let total = u32_at(&h, big);
        if total < 12 || !total.is_multiple_of(4) {
            return Err(FileError::Malformed {
                at,
                what: "block length below 12 or not a multiple of 4",
            });
        }
        if is_shb && total < 28 {
            return Err(FileError::Malformed {
                at,
                what: "section header block too short",
            });
        }
        let mut left = u64::from(total) - 12 - if is_shb { 4 } else { 0 };
        let mut packet = None;
        match u32_at(&kind, big) {
            0x0a0d_0d0a => {}
            1 => {
                if left < 8 {
                    return Err(FileError::Malformed {
                        at,
                        what: "interface description too short",
                    });
                }
                let mut l = [0u8; 2];
                self.exact(&mut l, at)?;
                left -= 2;
                if let Some(Format::Ng { ifaces, .. }) = &mut self.format {
                    if ifaces.len() >= MAX_INTERFACES {
                        return Err(FileError::Malformed {
                            at,
                            what: "too many interfaces",
                        });
                    }
                    ifaces.push(u16_at(&l, big));
                }
            }
            6 => {
                if left < 20 {
                    return Err(FileError::Malformed {
                        at,
                        what: "enhanced packet block too short",
                    });
                }
                let mut f = [0u8; 20];
                self.exact(&mut f, at)?;
                left -= 20;
                let (id, cap, orig) = (
                    u32_at(&f, big),
                    u32_at(&f[12..], big),
                    u32_at(&f[16..], big),
                );
                let link = self.link_of(id as usize, at)?;
                if u64::from(cap).next_multiple_of(4) > left {
                    return Err(FileError::Malformed {
                        at,
                        what: "captured length beyond the block",
                    });
                }
                let data = self.data(cap, at)?;
                left -= u64::from(cap);
                packet = Some((link, orig, data));
            }
            3 => {
                if left < 4 {
                    return Err(FileError::Malformed {
                        at,
                        what: "simple packet block too short",
                    });
                }
                let mut f = [0u8; 4];
                self.exact(&mut f, at)?;
                left -= 4;
                let orig = u32_at(&f, big);
                let link = self.link_of(0, at)?;
                let cap = orig.min(u32::try_from(left).unwrap_or(u32::MAX));
                let data = self.data(cap, at)?;
                left -= u64::from(cap);
                packet = Some((link, orig, data));
            }
            _ => {}
        }
        self.skip(left, at)?;
        let mut t = [0u8; 4];
        self.exact(&mut t, at)?;
        if u32_at(&t, big) != total {
            return Err(FileError::Malformed {
                at,
                what: "block lengths at start and end differ",
            });
        }
        match packet {
            Some((link, orig_len, data)) => {
                self.number += 1;
                Ok(Some(Packet {
                    number: self.number,
                    link,
                    orig_len,
                    data,
                }))
            }
            None => Ok(None),
        }
    }

    fn link_of(&self, id: usize, at: u64) -> Result<u16, FileError> {
        match &self.format {
            Some(Format::Ng { ifaces, .. }) => {
                ifaces.get(id).copied().ok_or(FileError::Malformed {
                    at,
                    what: "packet names an interface that was not described",
                })
            }
            _ => unreachable!(),
        }
    }
}

impl<R: Read> Iterator for Reader<R> {
    type Item = Result<Packet, FileError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.step() {
            Ok(Some(p)) => Some(Ok(p)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

/// Streams packets; an error is the last item.
pub fn packets(r: impl Read) -> impl Iterator<Item = Result<Packet, FileError>> {
    Reader {
        r: BufReader::new(r),
        pos: 0,
        number: 0,
        format: None,
        done: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w32(v: &mut Vec<u8>, x: u32, be: bool) {
        v.extend(if be { x.to_be_bytes() } else { x.to_le_bytes() });
    }
    fn w16(v: &mut Vec<u8>, x: u16, be: bool) {
        v.extend(if be { x.to_be_bytes() } else { x.to_le_bytes() });
    }

    /// Classic pcap with records `(data, orig_len)`.
    fn classic(be: bool, nano: bool, link: u32, recs: &[(&[u8], u32)]) -> Vec<u8> {
        let mut v = Vec::new();
        w32(&mut v, if nano { 0xa1b2_3c4d } else { 0xa1b2_c3d4 }, be);
        w16(&mut v, 2, be);
        w16(&mut v, 4, be);
        v.extend([0u8; 8]);
        w32(&mut v, 65535, be);
        w32(&mut v, link, be);
        for (d, orig) in recs {
            w32(&mut v, 1, be);
            w32(&mut v, 2, be);
            w32(&mut v, d.len() as u32, be);
            w32(&mut v, *orig, be);
            v.extend(*d);
        }
        v
    }

    fn block(be: bool, kind: u32, body: &[u8]) -> Vec<u8> {
        let pad = body.len().next_multiple_of(4) - body.len();
        let len = (12 + body.len() + pad) as u32;
        let mut v = Vec::new();
        w32(&mut v, kind, be);
        w32(&mut v, len, be);
        v.extend(body);
        v.extend(vec![0; pad]);
        w32(&mut v, len, be);
        v
    }
    fn shb(be: bool) -> Vec<u8> {
        let mut b = Vec::new();
        w32(&mut b, 0x1a2b_3c4d, be);
        w16(&mut b, 1, be);
        w16(&mut b, 0, be);
        b.extend((-1i64).to_le_bytes());
        block(be, 0x0a0d_0d0a, &b)
    }
    fn idb(be: bool, link: u16) -> Vec<u8> {
        let mut b = Vec::new();
        w16(&mut b, link, be);
        w16(&mut b, 0, be);
        w32(&mut b, 65535, be);
        block(be, 1, &b)
    }
    fn epb(be: bool, iface: u32, data: &[u8], orig: u32) -> Vec<u8> {
        let mut b = Vec::new();
        for x in [iface, 0, 0, data.len() as u32, orig] {
            w32(&mut b, x, be);
        }
        b.extend(data);
        block(be, 6, &b)
    }
    fn spb(be: bool, data: &[u8], orig: u32) -> Vec<u8> {
        let mut b = Vec::new();
        w32(&mut b, orig, be);
        b.extend(data);
        block(be, 3, &b)
    }

    fn read(bytes: &[u8]) -> Vec<Result<Packet, FileError>> {
        packets(bytes).collect()
    }
    fn ok(bytes: &[u8]) -> Vec<Packet> {
        read(bytes).into_iter().map(Result::unwrap).collect()
    }
    fn last_err(bytes: &[u8]) -> FileError {
        read(bytes).pop().unwrap().err().unwrap()
    }

    #[test]
    fn classic_both_orders_and_magics() {
        for (be, nano) in [(false, false), (true, false), (false, true), (true, true)] {
            let f = classic(be, nano, 1, &[(&[1, 2, 3], 3), (&[4, 5], 9)]);
            let p = ok(&f);
            assert_eq!(p.len(), 2, "be={be} nano={nano}");
            assert_eq!((p[0].number, p[0].link, p[0].orig_len), (1, 1, 3));
            assert_eq!(p[0].data, [1, 2, 3]);
            assert_eq!((p[1].number, p[1].link, p[1].orig_len), (2, 1, 9));
            assert_eq!(p[1].data, [4, 5]);
        }
    }

    #[test]
    fn classic_link_type_is_masked() {
        let f = classic(false, false, 0x1000_0001, &[(&[7], 1)]);
        assert_eq!(ok(&f)[0].link, 1);
    }

    #[test]
    fn pcapng_each_packet_gets_its_interface_link() {
        for be in [false, true] {
            let mut f = shb(be);
            f.extend(idb(be, 1));
            f.extend(idb(be, 101));
            f.extend(epb(be, 1, &[1, 2, 3, 4, 5], 5));
            f.extend(epb(be, 0, &[9], 1));
            let p = ok(&f);
            assert_eq!(p.len(), 2);
            assert_eq!((p[0].number, p[0].link), (1, 101));
            assert_eq!(p[0].data, [1, 2, 3, 4, 5]);
            assert_eq!((p[1].number, p[1].link, p[1].orig_len), (2, 1, 1));
        }
    }

    #[test]
    fn second_section_header_resets_interfaces() {
        let mut f = shb(false);
        f.extend(idb(false, 1));
        f.extend(epb(false, 0, &[1], 1));
        f.extend(shb(true));
        f.extend(idb(true, 113));
        f.extend(epb(true, 0, &[2], 1));
        let p = ok(&f);
        assert_eq!((p[0].link, p[1].link), (1, 113));
        let mut g = shb(false);
        g.extend(idb(false, 1));
        g.extend(shb(false));
        g.extend(epb(false, 0, &[1], 1));
        assert!(matches!(last_err(&g), FileError::Malformed { .. }));
    }

    #[test]
    fn simple_packet_length_follows_block_length() {
        let mut f = shb(false);
        f.extend(idb(false, 1));
        f.extend(spb(false, &[1, 2, 3, 4, 5, 6, 7, 8], 6)); // padded body holds 8, orig is 6
        f.extend(spb(false, &[1, 2, 3, 4], 100)); // cut by snaplen
        let p = ok(&f);
        assert_eq!((p[0].data.len(), p[0].orig_len, p[0].link), (6, 6, 1));
        assert_eq!((p[1].data.len(), p[1].orig_len), (4, 100));
    }

    #[test]
    fn unknown_block_is_skipped() {
        let mut f = shb(false);
        f.extend(idb(false, 1));
        f.extend(block(false, 0x0000_0BAD, &[0; 13]));
        f.extend(epb(false, 0, &[1], 1));
        assert_eq!(ok(&f).len(), 1);
    }

    #[test]
    fn many_skipped_blocks_do_not_overflow_the_stack() {
        let mut f = shb(false);
        f.extend(idb(false, 1));
        let empty = block(false, 0xbad, &[]);
        for _ in 0..300_000 {
            f.extend(&empty);
        }
        f.extend(epb(false, 0, &[1], 1));
        assert_eq!(ok(&f).len(), 1);
    }

    #[test]
    fn short_section_header_is_malformed() {
        for be in [false, true] {
            for total in [12u32, 16, 24] {
                let mut f = vec![0x0a, 0x0d, 0x0d, 0x0a];
                w32(&mut f, total, be);
                w32(&mut f, 0x1a2b_3c4d, be);
                f.extend([0; 32]);
                assert!(
                    matches!(last_err(&f), FileError::Malformed { .. }),
                    "be={be} total={total}"
                );
                // A later section header, not only the first block.
                let mut g = shb(be);
                g.extend(&f[..12]);
                g.extend([0; 32]);
                assert!(matches!(last_err(&g), FileError::Malformed { .. }));
            }
        }
        // The 16-byte file from the review.
        let f = [
            0x0a, 0x0d, 0x0d, 0x0a, 0x0c, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 0, 0, 0, 0,
        ];
        assert!(matches!(last_err(&f), FileError::Malformed { .. }));
    }

    #[test]
    fn enhanced_packet_captured_length_near_u32_max_is_malformed() {
        for cap in [0xffff_fffdu32, 0xffff_fffe, 0xffff_ffff] {
            let mut g = shb(false);
            g.extend(idb(false, 1));
            w32(&mut g, 6, false);
            w32(&mut g, 32, false);
            for x in [0, 0, 0, cap, cap] {
                w32(&mut g, x, false);
            }
            w32(&mut g, 32, false);
            assert!(
                matches!(last_err(&g), FileError::Malformed { .. }),
                "cap {cap:#x}"
            );
        }
    }

    #[test]
    fn empty_and_text_are_not_captures() {
        assert_eq!(last_err(b""), FileError::NotCapture);
        assert_eq!(
            last_err(b"hello, this is not a capture"),
            FileError::NotCapture
        );
        assert_eq!(last_err(b"ab"), FileError::NotCapture);
    }

    #[test]
    fn cut_off_after_whole_packets() {
        let f = classic(false, false, 1, &[(&[1, 2, 3], 3), (&[4, 5, 6, 7], 4)]);
        let end_first = 24 + 16 + 3;
        for cut in [end_first + 5, f.len() - 1] {
            let r = read(&f[..cut]);
            assert_eq!(r.len(), 2);
            assert!(r[0].is_ok());
            assert_eq!(
                *r[1].as_ref().err().unwrap(),
                FileError::CutOff {
                    at: end_first as u64
                }
            );
        }
        let mut g = shb(false);
        g.extend(idb(false, 1));
        g.extend(epb(false, 0, &[1, 2], 2));
        let n = g.len();
        g.extend(epb(false, 0, &[1, 2], 2));
        g.truncate(g.len() - 3);
        let r = read(&g);
        assert!(r[0].is_ok());
        assert_eq!(
            *r[1].as_ref().err().unwrap(),
            FileError::CutOff { at: n as u64 }
        );
    }

    #[test]
    fn huge_captured_length_is_malformed() {
        // The file ends right after the length field: a read of that length would be CutOff.
        let mut f = classic(false, false, 1, &[]);
        for x in [0, 0, 0x4_0001, 0x4_0001] {
            w32(&mut f, x, false);
        }
        assert!(matches!(last_err(&f), FileError::Malformed { .. }));
        let mut g = shb(false);
        g.extend(idb(false, 1));
        w32(&mut g, 6, false);
        w32(&mut g, 32, false);
        for x in [0, 0, 0, 0x4_0001, 0x4_0001] {
            w32(&mut g, x, false);
        }
        assert!(matches!(last_err(&g), FileError::Malformed { .. }));
    }

    #[test]
    fn bad_pcapng_block_length_is_malformed() {
        for bad in [8u32, 13, 0, 0xffff_fff0] {
            let mut f = shb(false);
            w32(&mut f, 0xbad, false);
            w32(&mut f, bad, false);
            f.extend([0; 16]);
            let e = last_err(&f);
            // 0xffff_fff0 is a legal length for a skipped block, so the file ends first.
            if bad == 0xffff_fff0 {
                assert!(matches!(e, FileError::CutOff { .. }));
            } else {
                assert!(matches!(e, FileError::Malformed { .. }), "len {bad}");
            }
        }
    }
}
