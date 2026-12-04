//! Rebuilds the byte streams of TCP connections from segments, with bounded memory.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;

use super::net::Segment;

pub const STREAM_CAP: usize = 64 * 1024;
pub const MAX_OPEN: usize = 65_536;
pub const MAX_BUFFERED: usize = 256 * 1024 * 1024;
/// Times a direction without a SYN may move its start to earlier data.
const MAX_RESTARTS: usize = 16;

#[derive(Debug)]
pub struct Connection {
    pub first_packet: u64,
    pub a: SocketAddr,
    pub b: SocketAddr,
    /// Some(true): a sent the SYN; None: no SYN seen.
    pub syn_from_a: Option<bool>,
    /// Contiguous bytes from the start of each direction.
    pub a_to_b: Vec<u8>,
    pub b_to_a: Vec<u8>,
    pub gap: bool,
    /// A direction was longer than `STREAM_CAP`.
    pub capped: bool,
    /// The buffer budget refused a direction's buffer: the capture has more open
    /// connections than the budget holds.
    pub refused: bool,
    pub cut: bool,
}

pub enum Verdict {
    NeedMore,
    Done,
}

#[derive(Debug, Default)]
pub struct Overflow {
    pub connections_dropped: u64,
    pub bytes_dropped: u64,
}

type Key = (SocketAddr, SocketAddr);

/// The table key: the unordered pair of endpoints.
fn key(x: SocketAddr, y: SocketAddr) -> Key {
    if x <= y { (x, y) } else { (y, x) }
}

/// Memory of the store for bytes that arrive ahead of a hole: the buffer and its bitmap.
const AHEAD_COST: usize = STREAM_CAP + STREAM_CAP / 8;

struct Budget {
    used: usize,
    max: usize,
    bytes_dropped: u64,
    /// Positions of the out-of-order store that `rebase` looked at.
    #[cfg(test)]
    scanned: usize,
}

impl Budget {
    fn take(&mut self, n: usize) -> bool {
        match self.used.checked_add(n) {
            Some(u) if u <= self.max => {
                self.used = u;
                true
            }
            _ => false,
        }
    }

    fn give(&mut self, n: usize) {
        self.used = self.used.saturating_sub(n);
    }

    fn drop_bytes(&mut self, n: usize) {
        self.bytes_dropped = self
            .bytes_dropped
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
}

/// One direction. Its contiguous bytes live in the connection's `a_to_b` or `b_to_a`.
#[derive(Default)]
struct Dir {
    start: Option<u32>,
    syn: bool,
    fin: bool,
    /// The contiguous buffer is allocated and counted in the budget.
    main: bool,
    /// The budget refused the contiguous buffer; this direction keeps no bytes.
    no_buffer: bool,
    /// Bytes received past the first hole, at their stream offset, and which ones arrived.
    ahead: Option<(Vec<u8>, Vec<u64>)>,
    ahead_end: usize,
    /// The end of the furthest byte received inside the cap.
    seen_end: usize,
    /// A cut segment stops the stream here.
    cut_end: Option<usize>,
    capped: bool,
    /// The budget refused this direction's buffers.
    refused: bool,
    /// Times the start moved to earlier data without a SYN.
    restarts: usize,
    /// Earlier data came after the last allowed restart and was not read.
    lost_start: bool,
}

impl Dir {
    fn offset(&self, seq: u32) -> usize {
        let start = self.start.unwrap_or(seq);
        usize::try_from(seq.wrapping_sub(start)).unwrap_or(usize::MAX)
    }

    fn free(&mut self, data: &mut Vec<u8>, budget: &mut Budget) {
        if self.ahead.take().is_some() {
            budget.give(AHEAD_COST);
        }
        if self.main {
            budget.give(STREAM_CAP);
            self.main = false;
        }
        data.shrink_to_fit();
    }

    /// Stores `bytes` at `seq`; returns true when the contiguous stream grew.
    fn insert(
        &mut self,
        data: &mut Vec<u8>,
        budget: &mut Budget,
        seq: u32,
        bytes: &[u8],
        cut: bool,
    ) -> bool {
        let off = self.offset(seq);
        let end = off.saturating_add(bytes.len());
        if cut && end <= STREAM_CAP && end >= data.len() {
            self.cut_end = Some(self.cut_end.map_or(end, |c| c.min(end)));
        }
        if end > STREAM_CAP && !bytes.is_empty() {
            self.capped = true;
        }
        let end = end.min(self.cut_end.unwrap_or(STREAM_CAP));
        if off >= end {
            return false;
        }
        let part = bytes.get(..end - off).unwrap_or_default();
        if !self.main {
            if self.no_buffer || !budget.take(STREAM_CAP) {
                self.no_buffer = true;
                self.refused = true;
                budget.drop_bytes(part.len());
                return false;
            }
            self.main = true;
            data.reserve_exact(STREAM_CAP);
        }
        let before = data.len();
        if off <= before {
            data.extend_from_slice(part.get(before - off..).unwrap_or_default());
        } else if !self.store_ahead(budget, off, part) {
            return false;
        }
        // Only bytes kept count: bytes the budget refused are a limit, not a hole.
        self.seen_end = self.seen_end.max(end);
        self.drain(data, budget);
        data.len() > before
    }

    fn store_ahead(&mut self, budget: &mut Budget, off: usize, part: &[u8]) -> bool {
        if self.ahead.is_none() {
            if !budget.take(AHEAD_COST) {
                self.refused = true;
                budget.drop_bytes(part.len());
                return false;
            }
            self.ahead = Some((vec![0; STREAM_CAP], vec![0; STREAM_CAP / 64]));
        }
        if let Some((buf, bits)) = &mut self.ahead {
            for (o, &b) in (off..).zip(part) {
                if let (Some(slot), Some(word)) = (buf.get_mut(o), bits.get_mut(o / 64)) {
                    *slot = b;
                    *word |= 1 << (o % 64);
                }
            }
        }
        self.ahead_end = self.ahead_end.max(off.saturating_add(part.len()));
        true
    }

    /// Moves bytes that became contiguous out of the ahead store, and frees it when spent.
    fn drain(&mut self, data: &mut Vec<u8>, budget: &mut Budget) {
        let Some((buf, bits)) = &self.ahead else {
            return;
        };
        let limit = self.cut_end.unwrap_or(STREAM_CAP);
        while data.len() < limit {
            let o = data.len();
            let have = bits.get(o / 64).is_some_and(|w| w >> (o % 64) & 1 == 1);
            match buf.get(o) {
                Some(&b) if have => data.push(b),
                _ => break,
            }
        }
        if data.len() >= self.ahead_end {
            self.ahead = None;
            self.ahead_end = 0;
            budget.give(AHEAD_COST);
        }
    }

    /// Moves the stream start to `new` and stores the bytes already held again.
    fn rebase(&mut self, data: &mut Vec<u8>, budget: &mut Budget, new: u32) {
        let old = self.start.unwrap_or(new);
        let to_seq = |o: usize| old.wrapping_add(u32::try_from(o).unwrap_or(0));
        let mut runs = vec![(old, std::mem::take(data))];
        if let Some((buf, bits)) = self.ahead.take() {
            budget.give(AHEAD_COST);
            // Word by word up to the end of stored data: a restart costs what the store holds.
            let end = self.ahead_end.min(buf.len());
            let bytes = |s: usize, e: usize| buf.get(s..e).unwrap_or_default().to_vec();
            let mut from: Option<usize> = None;
            for (w, &word) in bits.iter().enumerate().take(end.div_ceil(64)) {
                if word == 0 && from.is_none() {
                    continue;
                }
                for bit in 0..64 {
                    #[cfg(test)]
                    {
                        budget.scanned += 1;
                    }
                    let o = w * 64 + bit;
                    match (from, o < end && word >> bit & 1 == 1) {
                        (None, true) => from = Some(o),
                        (Some(s), false) => {
                            runs.push((to_seq(s), bytes(s, o)));
                            from = None;
                        }
                        _ => {}
                    }
                }
            }
            runs.extend(from.map(|s| (to_seq(s), bytes(s, end))));
        }
        let cut_seq = self.cut_end.map(to_seq);
        if self.main {
            budget.give(STREAM_CAP);
            self.main = false;
        }
        self.start = Some(new);
        self.ahead_end = 0;
        self.seen_end = 0;
        self.cut_end = cut_seq.map(|c| self.offset(c)).filter(|&c| c <= STREAM_CAP);
        for (seq, bytes) in runs {
            self.insert(data, budget, seq, &bytes, false);
        }
    }
}

struct Live {
    conn: Connection,
    dirs: [Dir; 2],
    /// Not a handshake: the buffers are gone and only the first bytes stay.
    released: bool,
}

impl Live {
    fn refresh(&mut self) {
        let [x, y] = &self.dirs;
        let c = &mut self.conn;
        c.capped = x.capped || y.capped;
        c.refused = x.refused || y.refused;
        c.cut = x.cut_end.is_some() || y.cut_end.is_some();
        if !self.released {
            let gap = |d: &Dir, data: &[u8]| {
                d.lost_start
                    || (!d.no_buffer && d.seen_end > data.len() && d.cut_end != Some(data.len()))
            };
            c.gap = gap(x, &c.a_to_b) || gap(y, &c.b_to_a);
        }
    }

    fn free(&mut self, budget: &mut Budget) {
        let [x, y] = &mut self.dirs;
        x.free(&mut self.conn.a_to_b, budget);
        y.free(&mut self.conn.b_to_a, budget);
    }

    fn seal(mut self, budget: &mut Budget) -> Connection {
        self.refresh();
        self.free(budget);
        self.conn
    }

    /// Frees the buffers once both directions start with bytes no handshake starts with.
    fn release_if_not_handshake(&mut self, budget: &mut Budget) {
        let looks = |d: &[u8]| d.starts_with(&[0x16, 0x03]) || d.starts_with(b"SSH-");
        let (x, y) = (&self.conn.a_to_b, &self.conn.b_to_a);
        if x.len() < 5 || y.len() < 5 || looks(x) || looks(y) {
            return;
        }
        self.refresh();
        self.released = true;
        self.conn.a_to_b.truncate(5);
        self.conn.b_to_a.truncate(5);
        self.free(budget);
    }
}

enum Entry {
    Live(Box<Live>),
    /// The caller said Done: no buffers, kept until the connection ends so it does not reopen.
    Tomb {
        a: SocketAddr,
        fin: [bool; 2],
    },
}

/// Keys of connections that ended, so their late segments do not open a new connection.
#[derive(Default)]
struct Closed {
    keys: HashSet<Key>,
    order: VecDeque<Key>,
}

impl Closed {
    fn add(&mut self, k: Key, cap: usize) {
        if self.keys.insert(k) {
            self.order.push_back(k);
        }
        while self.order.len() > cap {
            // shortcut: a key reopened by a SYN stays in `order`, so popping it may forget a newer close of the same key early; keep a generation per key if that matters.
            if let Some(old) = self.order.pop_front() {
                self.keys.remove(&old);
            }
        }
    }
}

pub struct Flows {
    table: HashMap<Key, Entry>,
    closed: Closed,
    refused: HashSet<Key>,
    max_open: usize,
    budget: Budget,
    connections_dropped: u64,
}

impl Default for Flows {
    fn default() -> Flows {
        Flows::new()
    }
}

impl Flows {
    pub fn new() -> Flows {
        Flows {
            table: HashMap::new(),
            closed: Closed::default(),
            refused: HashSet::new(),
            max_open: MAX_OPEN,
            budget: Budget {
                used: 0,
                max: MAX_BUFFERED,
                bytes_dropped: 0,
                #[cfg(test)]
                scanned: 0,
            },
            connections_dropped: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(max_open: usize, max_buffered: usize) -> Flows {
        let mut f = Flows::new();
        f.max_open = max_open;
        f.budget.max = max_buffered;
        f
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.budget.used
    }

    #[cfg(test)]
    pub(crate) fn scanned(&self) -> usize {
        self.budget.scanned
    }

    /// Adds a segment; returns connections that ended (FIN/RST from both sides or the caller said Done).
    pub fn add(
        &mut self,
        number: u64,
        s: Segment,
        judge: &mut dyn FnMut(&Connection) -> Verdict,
    ) -> Vec<Connection> {
        let k = key(s.src, s.dst);
        if !self.table.contains_key(&k) {
            // Only a SYN or data opens a connection; a closed key reopens only with a SYN.
            if self.closed.keys.contains(&k) {
                if !s.syn {
                    return Vec::new();
                }
                self.closed.keys.remove(&k);
            }
            if s.rst || !(s.syn || !s.payload.is_empty()) {
                return Vec::new();
            }
            if self.table.len() >= self.max_open {
                self.budget.drop_bytes(s.payload.len());
                if self.refused.len() < self.max_open {
                    if self.refused.insert(k) {
                        self.connections_dropped += 1;
                    }
                } else {
                    // shortcut: past MAX_OPEN refused keys each refused segment counts as a connection; track more keys if the count matters.
                    self.connections_dropped += 1;
                }
                return Vec::new();
            }
        }
        let entry = self.table.entry(k).or_insert_with(|| {
            Entry::Live(Box::new(Live {
                conn: Connection {
                    first_packet: number,
                    a: s.src,
                    b: s.dst,
                    syn_from_a: None,
                    a_to_b: Vec::new(),
                    b_to_a: Vec::new(),
                    gap: false,
                    capped: false,
                    refused: false,
                    cut: false,
                },
                dirs: Default::default(),
                released: false,
            }))
        });
        let live = match entry {
            Entry::Tomb { a, fin } => {
                let i = usize::from(s.src != *a);
                fin[i] |= s.fin;
                if s.rst || fin == &[true, true] {
                    self.table.remove(&k);
                    self.closed.add(k, self.max_open);
                }
                return Vec::new();
            }
            Entry::Live(live) => live,
        };
        let i = usize::from(s.src != live.conn.a);
        let budget = &mut self.budget;
        let (dir, data) = match i {
            0 => (&mut live.dirs[0], &mut live.conn.a_to_b),
            _ => (&mut live.dirs[1], &mut live.conn.b_to_a),
        };
        let seq = if s.syn { s.seq.wrapping_add(1) } else { s.seq };
        if s.syn {
            live.conn.syn_from_a.get_or_insert((i == 0) != s.ack);
            if !dir.syn {
                dir.syn = true;
                // The SYN gives the true start: bytes still missing show as a hole.
                dir.lost_start = false;
                if !live.released && dir.start.is_some_and(|old| old != seq) {
                    dir.rebase(data, budget, seq);
                }
            }
        }
        let mut earlier = false;
        match dir.start {
            None => dir.start = Some(seq),
            // Without a SYN the stream starts at the earliest data seen within the cap. Each
            // restart copies the stream again, so a hostile capture gets MAX_RESTARTS of them.
            Some(old)
                if !live.released
                    && !dir.syn
                    && !s.payload.is_empty()
                    && usize::try_from(old.wrapping_sub(seq))
                        .is_ok_and(|d| d > 0 && d < STREAM_CAP) =>
            {
                if dir.restarts < MAX_RESTARTS {
                    dir.restarts += 1;
                    dir.rebase(data, budget, seq);
                } else {
                    // Not counted in bytes_dropped: the buffer limit did not drop it.
                    dir.lost_start = true;
                    earlier = true;
                }
            }
            Some(_) => {}
        }
        let grew = !live.released && !earlier && dir.insert(data, budget, seq, &s.payload, s.cut);
        dir.fin |= s.fin;
        if grew {
            live.release_if_not_handshake(budget);
        }
        if grew && !live.released {
            live.refresh();
            if let Verdict::Done = judge(&live.conn) {
                let fin = [live.dirs[0].fin, live.dirs[1].fin];
                let a = live.conn.a;
                let ended = s.rst || fin == [true, true];
                let Some(Entry::Live(live)) = (if ended {
                    self.closed.add(k, self.max_open);
                    self.table.remove(&k)
                } else {
                    self.table.insert(k, Entry::Tomb { a, fin })
                }) else {
                    return Vec::new();
                };
                return vec![live.seal(budget)];
            }
        }
        if (s.rst || (live.dirs[0].fin && live.dirs[1].fin))
            && let Some(Entry::Live(live)) = self.table.remove(&k)
        {
            self.closed.add(k, self.max_open);
            return vec![live.seal(budget)];
        }
        Vec::new()
    }

    /// The connections still open, in order of first packet, and what the limits dropped.
    pub fn finish(mut self) -> (Vec<Connection>, Overflow) {
        let mut open: Vec<Connection> = std::mem::take(&mut self.table)
            .into_values()
            .filter_map(|e| match e {
                Entry::Live(live) => Some(live.seal(&mut self.budget)),
                Entry::Tomb { .. } => None,
            })
            .collect();
        open.sort_by_key(|x| (x.first_packet, x.a, x.b));
        let overflow = Overflow {
            connections_dropped: self.connections_dropped,
            bytes_dropped: self.budget.bytes_dropped,
        };
        (open, overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn client(i: u32) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)), 40_000)
    }

    fn server() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443)
    }

    fn seg(src: SocketAddr, dst: SocketAddr, seq: u32, payload: &[u8]) -> Segment {
        Segment {
            src,
            dst,
            seq,
            syn: false,
            ack: true,
            fin: false,
            rst: false,
            payload: payload.to_vec(),
            cut: false,
        }
    }

    fn syn(src: SocketAddr, dst: SocketAddr, seq: u32, ack: bool) -> Segment {
        Segment {
            syn: true,
            ack,
            ..seg(src, dst, seq, &[])
        }
    }

    fn fin(src: SocketAddr, dst: SocketAddr, seq: u32) -> Segment {
        Segment {
            fin: true,
            ..seg(src, dst, seq, &[])
        }
    }

    fn more(_: &Connection) -> Verdict {
        Verdict::NeedMore
    }

    /// A stream that starts like a TLS handshake record, `n` bytes long.
    fn tls_bytes(n: usize, salt: u8) -> Vec<u8> {
        let mut v: Vec<u8> = (0..n).map(|i| (i % 251) as u8 ^ salt).collect::<Vec<_>>();
        // Every 100-byte chunk starts like a TLS record, so a direction whose start is not
        // known yet (no SYN seen) is not released as not-a-handshake in the shuffle test.
        for i in (0..n.saturating_sub(1)).step_by(100) {
            v[i] = 0x16;
            v[i + 1] = 0x03;
        }
        v
    }

    /// Feeds all segments and returns every connection, ended or still open.
    fn run(flows: &mut Flows, segs: Vec<Segment>) -> Vec<Connection> {
        let mut out = Vec::new();
        for (n, s) in segs.into_iter().enumerate() {
            out.extend(flows.add(n as u64 + 1, s, &mut more));
        }
        out
    }

    fn run_all(segs: Vec<Segment>) -> (Vec<Connection>, Overflow) {
        let mut flows = Flows::new();
        let mut out = run(&mut flows, segs);
        let (open, overflow) = flows.finish();
        out.extend(open);
        (out, overflow)
    }

    /// The (client to server, server to client) streams of a connection.
    fn streams(c: &Connection) -> (&[u8], &[u8]) {
        if c.a == client(0) {
            (&c.a_to_b, &c.b_to_a)
        } else {
            (&c.b_to_a, &c.a_to_b)
        }
    }

    /// Segments carrying `data` from `src` starting at `seq`, `size` bytes each.
    fn chunks(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        data: &[u8],
        size: usize,
    ) -> Vec<Segment> {
        data.chunks(size)
            .enumerate()
            .map(|(i, c)| seg(src, dst, seq.wrapping_add((i * size) as u32), c))
            .collect()
    }

    fn handshake(cseq: u32, sseq: u32, up: &[u8], down: &[u8]) -> Vec<Segment> {
        let (c, s) = (client(0), server());
        let mut v = vec![syn(c, s, cseq, false), syn(s, c, sseq, true)];
        v.extend(chunks(c, s, cseq.wrapping_add(1), up, 100));
        v.extend(chunks(s, c, sseq.wrapping_add(1), down, 100));
        v
    }

    #[test]
    fn in_order_segments_rebuild_both_streams() {
        let (up, down) = (tls_bytes(3000, 1), tls_bytes(2000, 2));
        let mut segs = handshake(100, 9000, &up, &down);
        segs.push(fin(client(0), server(), 3101));
        segs.push(fin(server(), client(0), 11_001));
        let mut flows = Flows::new();
        let out = run(&mut flows, segs);
        assert_eq!(out.len(), 1, "both FINs end the connection");
        let c = &out[0];
        assert_eq!(c.first_packet, 1);
        assert_eq!(c.a, client(0));
        assert_eq!(c.syn_from_a, Some(true));
        assert_eq!(streams(c), (&up[..], &down[..]));
        assert!(!c.gap && !c.capped && !c.cut);
        let (open, overflow) = flows.finish();
        assert!(open.is_empty());
        assert_eq!(overflow.connections_dropped, 0);
    }

    #[test]
    fn shuffled_segments_give_the_same_bytes() {
        // 15 segments a direction: fully reversed, the stream restarts 14 times, within the cap.
        let (up, down) = (tls_bytes(1500, 3), tls_bytes(1500, 4));
        let base = handshake(7, 70_000, &up, &down);
        let n = base.len();
        let orders: Vec<Vec<usize>> = vec![
            (0..n).rev().collect(),
            (0..n).map(|i| (i * 7) % n).collect(),
            (0..n).map(|i| (i * 11 + 5) % n).collect(),
        ];
        for order in orders {
            let mut segs: Vec<Option<Segment>> = handshake(7, 70_000, &up, &down)
                .into_iter()
                .map(Some)
                .collect();
            let shuffled = order.iter().filter_map(|&i| segs[i].take()).collect();
            let (out, _) = run_all(shuffled);
            assert_eq!(out.len(), 1);
            assert_eq!(streams(&out[0]), (&up[..], &down[..]), "order {order:?}");
            assert!(!out[0].gap);
            assert_eq!(out[0].syn_from_a, Some(out[0].a == client(0)));
        }
    }

    #[test]
    fn syn_after_data_sets_the_start() {
        let up = tls_bytes(300, 5);
        let mut segs = chunks(client(0), server(), 1101, &up[100..], 100);
        segs.push(syn(client(0), server(), 1000, false));
        segs.extend(chunks(client(0), server(), 1001, &up[..100], 100));
        let (out, _) = run_all(segs);
        assert_eq!(out[0].a_to_b, up);
        assert!(!out[0].gap);
    }

    #[test]
    fn overlapping_retransmission_changes_nothing() {
        let up = tls_bytes(300, 6);
        let (c, s) = (client(0), server());
        let segs = vec![
            seg(c, s, 50, &up[..100]),
            seg(c, s, 100, &up[50..150]),
            seg(c, s, 50, &up[..150]),
            seg(c, s, 150, &up[100..300]),
            seg(c, s, 60, &up[10..20]),
        ];
        let (out, _) = run_all(segs);
        assert_eq!(out[0].a_to_b, up);
        assert!(!out[0].gap && !out[0].capped);
    }

    #[test]
    fn sequence_numbers_wrap_past_u32_max() {
        let (up, down) = (tls_bytes(1000, 7), tls_bytes(500, 8));
        let (out, _) = run_all(handshake(u32::MAX - 250, u32::MAX, &up, &down));
        assert_eq!(streams(&out[0]), (&up[..], &down[..]));
        assert!(!out[0].gap);
    }

    #[test]
    fn a_missing_segment_sets_gap_and_stops_the_stream() {
        let up = tls_bytes(300, 9);
        let mut segs = chunks(client(0), server(), 0, &up, 100);
        segs.remove(1);
        let (out, _) = run_all(segs);
        assert_eq!(out[0].a_to_b, &up[..100]);
        assert!(out[0].gap);
    }

    #[test]
    fn a_cut_segment_sets_cut_and_stops_the_stream() {
        let up = tls_bytes(300, 10);
        let mut segs = chunks(client(0), server(), 0, &up, 100);
        segs[1].payload.truncate(60);
        segs[1].cut = true;
        let (out, _) = run_all(segs);
        assert_eq!(out[0].a_to_b, &up[..160]);
        assert!(out[0].cut);
        assert!(!out[0].gap);
    }

    #[test]
    fn a_long_stream_stops_at_the_cap() {
        let up = tls_bytes(STREAM_CAP + 5000, 11);
        let (out, _) = run_all(chunks(client(0), server(), 0, &up, 1000));
        assert_eq!(out[0].a_to_b, &up[..STREAM_CAP]);
        assert!(out[0].capped && !out[0].refused);
        assert!(!out[0].gap);
    }

    #[test]
    fn ten_thousand_overlapping_segments_keep_one_buffer() {
        let up = tls_bytes(50_095, 12);
        let mut flows = Flows::new();
        for i in 0..10_000usize {
            let s = seg(client(0), server(), (i * 5) as u32, &up[i * 5..i * 5 + 100]);
            flows.add(i as u64 + 1, s, &mut more);
            assert!(flows.buffered_bytes() <= STREAM_CAP, "segment {i}");
        }
        assert_eq!(flows.buffered_bytes(), STREAM_CAP);
        let (out, _) = flows.finish();
        assert_eq!(out[0].a_to_b, up);
    }

    #[test]
    fn ended_connections_free_their_slot() {
        let mut flows = Flows::new();
        let (s, mut ended, mut n) = (server(), 0, 0u64);
        for i in 0..70_000u32 {
            let c = client(i);
            for seg in [
                syn(c, s, 1, false),
                fin(c, s, 2),
                fin(s, c, 9),
                seg(c, s, 3, &[]),
            ] {
                n += 1;
                ended += flows.add(n, seg, &mut more).len();
            }
        }
        assert_eq!(ended, 70_000);
        let (open, overflow) = flows.finish();
        assert!(open.is_empty());
        assert_eq!(overflow.connections_dropped, 0);
    }

    #[test]
    fn one_connection_past_max_open_is_dropped() {
        let mut flows = Flows::new();
        for i in 0..=MAX_OPEN as u32 {
            flows.add(
                u64::from(i) + 1,
                syn(client(i), server(), 1, false),
                &mut more,
            );
        }
        // A later segment of the refused connection is not counted again.
        let late = seg(client(MAX_OPEN as u32), server(), 2, b"x");
        flows.add(70_000, late, &mut more);
        let (open, overflow) = flows.finish();
        assert_eq!(open.len(), MAX_OPEN);
        assert_eq!(overflow.connections_dropped, 1);
        assert!(
            open.windows(2)
                .all(|w| w[0].first_packet < w[1].first_packet)
        );
    }

    #[test]
    fn going_over_max_buffered_counts_dropped_bytes() {
        let mut flows = Flows::with_limits(MAX_OPEN, STREAM_CAP);
        let segs = vec![
            seg(client(0), server(), 0, &tls_bytes(10, 13)),
            seg(client(1), server(), 0, &tls_bytes(7, 14)),
        ];
        run(&mut flows, segs);
        assert_eq!(flows.buffered_bytes(), STREAM_CAP);
        let (open, overflow) = flows.finish();
        assert_eq!(overflow.bytes_dropped, 7);
        assert_eq!(open[0].a_to_b.len(), 10);
        assert!(!open[0].capped && !open[0].refused);
        assert!(open[1].a_to_b.is_empty() && open[1].refused && !open[1].capped);
    }

    #[test]
    fn a_store_the_budget_refuses_is_capped_not_a_gap() {
        // Room for the contiguous buffer only: the bytes past the hole cannot be stored.
        let mut flows = Flows::with_limits(MAX_OPEN, STREAM_CAP);
        let up = tls_bytes(300, 21);
        run(
            &mut flows,
            vec![
                seg(client(0), server(), 0, &up[..100]),
                seg(client(0), server(), 200, &up[200..]),
            ],
        );
        let (open, overflow) = flows.finish();
        assert_eq!(open[0].a_to_b, &up[..100]);
        assert!(open[0].refused && !open[0].capped && !open[0].gap);
        assert_eq!(overflow.bytes_dropped, 100);
    }

    #[test]
    fn falling_no_syn_segments_restart_the_stream_at_most_16_times() {
        let up = tls_bytes(60_000, 22);
        let n = up.len() / 6;
        let segs = (0..n)
            .rev()
            .map(|i| seg(client(0), server(), (i * 6) as u32, &up[i * 6..i * 6 + 6]))
            .collect();
        let t = std::time::Instant::now();
        let (out, overflow) = run_all(segs);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            t.elapsed()
        );
        // The first segment sets the start and 16 earlier ones move it; the rest are not read.
        let start = (n - 1 - MAX_RESTARTS) * 6;
        assert_eq!(out[0].a_to_b, &up[start..]);
        assert!(out[0].gap, "the earlier bytes were not read");
        assert!(!out[0].capped);
        assert_eq!(overflow.bytes_dropped, 0);
    }

    #[test]
    fn restarts_scan_only_the_stored_part_of_the_out_of_order_store() {
        // Each connection: a start byte, a byte past a hole (this makes the store), 16 earlier
        // bytes that each restart the stream, then a RST that frees the budget.
        let mut flows = Flows::new();
        let (conns, mut n) = (500u32, 0u64);
        for i in 0..conns {
            let (c, s) = (client(i), server());
            let mut segs = vec![seg(c, s, 1_000_000, &[0x16]), seg(c, s, 1_001_000, &[3])];
            segs.extend((1..=16).map(|k| seg(c, s, 1_000_000 - k, &[0x16])));
            segs.push(Segment {
                rst: true,
                ..seg(c, s, 1_002_000, &[])
            });
            for x in segs {
                n += 1;
                flows.add(n, x, &mut more);
            }
        }
        // The stored part ends near offset 1 016: at most 16 words of 64 a restart.
        let restarts = conns as usize * MAX_RESTARTS;
        assert!(flows.scanned() <= restarts * 16 * 64, "{}", flows.scanned());
        assert!(flows.scanned() > 0, "the test must reach the store");
    }

    #[test]
    fn a_syn_after_the_restart_cap_clears_the_lost_start() {
        let up = tls_bytes(200, 23);
        let (c, s) = (client(0), server());
        // 20 falling one-byte segments: 16 restart the stream, the last 3 are not read.
        let mut segs: Vec<Segment> = (0..20u32)
            .rev()
            .map(|i| {
                seg(
                    c,
                    s,
                    1001 + 100 + i,
                    &up[100 + i as usize..101 + i as usize],
                )
            })
            .collect();
        segs.push(syn(c, s, 1000, false));
        segs.extend(chunks(c, s, 1001, &up, 100));
        let (out, _) = run_all(segs);
        assert_eq!(out[0].a_to_b, up);
        assert!(!out[0].gap);
    }

    #[test]
    fn no_syn_leaves_syn_from_a_unknown() {
        let (out, _) = run_all(vec![seg(client(0), server(), 5, &tls_bytes(10, 15))]);
        assert_eq!(out[0].syn_from_a, None);
        assert_eq!(out[0].a_to_b.len(), 10);
    }

    #[test]
    fn done_returns_at_once_and_swallows_the_rest() {
        let up = tls_bytes(300, 16);
        let mut flows = Flows::new();
        let mut done = |c: &Connection| {
            if c.a_to_b.len() >= 200 {
                Verdict::Done
            } else {
                Verdict::NeedMore
            }
        };
        let mut out = Vec::new();
        for (n, s) in chunks(client(0), server(), 0, &up, 100)
            .into_iter()
            .enumerate()
        {
            out.push(flows.add(n as u64 + 1, s, &mut done).len());
        }
        assert_eq!(out, vec![0, 1, 0]);
        assert_eq!(flows.buffered_bytes(), 0);
        let (open, overflow) = flows.finish();
        assert!(
            open.is_empty(),
            "the rest of a judged connection opens nothing"
        );
        assert_eq!(overflow.connections_dropped, 0);
    }

    #[test]
    fn not_a_handshake_frees_the_buffers() {
        let (c, s) = (client(0), server());
        let segs = vec![
            seg(c, s, 0, b"GET / HTTP/1.1\r\n"),
            seg(s, c, 0, b"HTTP/1.1 200 OK\r\n"),
            seg(c, s, 16, b"Host: x\r\n"),
            // A late SYN and earlier data do not bring the buffers back.
            syn(c, s, 77, false),
            seg(s, c, 4_294_967_000, b"earlier"),
        ];
        let mut flows = Flows::new();
        run(&mut flows, segs);
        assert_eq!(flows.buffered_bytes(), 0);
        let (open, _) = flows.finish();
        assert_eq!(open[0].a_to_b, b"GET /");
        assert_eq!(open[0].b_to_a, b"HTTP/");
    }

    #[test]
    fn late_data_after_close_opens_nothing() {
        let (c, s) = (client(0), server());
        let segs = vec![
            seg(c, s, 0, &tls_bytes(10, 18)),
            fin(c, s, 10),
            fin(s, c, 0),
            seg(c, s, 0, &tls_bytes(10, 18)),
            fin(c, s, 10),
        ];
        let mut flows = Flows::new();
        assert_eq!(run(&mut flows, segs).len(), 1);
        let (open, overflow) = flows.finish();
        assert!(open.is_empty());
        assert_eq!(overflow.connections_dropped, 0);
    }

    #[test]
    fn a_syn_reopens_a_closed_key() {
        let (c, s) = (client(0), server());
        let segs = vec![
            seg(c, s, 0, &tls_bytes(10, 19)),
            fin(c, s, 10),
            fin(s, c, 0),
            syn(c, s, 500, false),
        ];
        let mut flows = Flows::new();
        assert_eq!(run(&mut flows, segs).len(), 1);
        let (open, _) = flows.finish();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].first_packet, 4);
    }

    #[test]
    fn a_final_ack_after_done_opens_nothing() {
        let (c, s) = (client(0), server());
        let mut flows = Flows::new();
        let mut done = |_: &Connection| Verdict::Done;
        let segs = vec![
            seg(c, s, 0, &tls_bytes(10, 20)),
            fin(c, s, 10),
            fin(s, c, 0),
            seg(c, s, 11, &[]),
        ];
        let ended: usize = segs
            .into_iter()
            .enumerate()
            .map(|(n, x)| flows.add(n as u64 + 1, x, &mut done).len())
            .sum();
        assert_eq!(ended, 1);
        let (open, overflow) = flows.finish();
        assert!(open.is_empty());
        assert_eq!(overflow.connections_dropped, 0);
    }

    #[test]
    fn a_bare_ack_or_fin_for_an_unknown_key_opens_nothing() {
        let (c, s) = (client(0), server());
        let segs = vec![seg(c, s, 0, &[]), fin(s, c, 0)];
        let mut flows = Flows::new();
        run(&mut flows, segs);
        let (open, overflow) = flows.finish();
        assert!(open.is_empty());
        assert_eq!(overflow.connections_dropped, 0);
    }

    #[test]
    fn rst_ends_the_connection() {
        let mut segs = vec![seg(client(0), server(), 0, &tls_bytes(10, 17))];
        segs.push(Segment {
            rst: true,
            ..seg(server(), client(0), 0, &[])
        });
        let mut flows = Flows::new();
        assert_eq!(run(&mut flows, segs).len(), 1);
        assert_eq!(flows.buffered_bytes(), 0);
    }
}
