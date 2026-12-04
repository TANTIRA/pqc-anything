//! Seeded, deterministic mutations of a seed input (plan decision 10), and a driver that names
//! the input of the first panic in hex. No wall clock, no outside randomness.

use std::panic::{AssertUnwindSafe, catch_unwind};

/// xorshift64*, seeded.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        // A zero state stays zero; any fixed non-zero value replaces it.
        if self.0 == 0 {
            self.0 = 0x9e37_79b9_7f4a_7c15;
        }
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `n` (`n` > 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Every prefix of `seed`, the empty one and `seed` itself included.
pub fn prefixes(seed: &[u8]) -> impl Iterator<Item = &[u8]> {
    (0..=seed.len()).map(move |i| &seed[..i])
}

/// `n` copies of `seed`, each with one to three bytes changed.
pub fn flips(seed: &[u8], rng: &mut Rng, n: usize) -> impl Iterator<Item = Vec<u8>> {
    (0..n).map(move |_| {
        let mut b = seed.to_vec();
        if !b.is_empty() {
            for _ in 0..1 + rng.below(3) {
                let i = rng.below(b.len());
                b[i] ^= (rng.below(255) + 1) as u8;
            }
        }
        b
    })
}

/// The bytes one insertion adds: each that breaks a parser's framing, and a 70 000-byte line.
fn token(k: usize) -> Vec<u8> {
    match k {
        0 => vec![0x00],
        1 => vec![0xff],
        2 => b"\n".to_vec(),
        3 => b"\r".to_vec(),
        4 => b"\"".to_vec(),
        5 => b"{".to_vec(),
        6 => b"[".to_vec(),
        7 => b":".to_vec(),
        _ => vec![b'A'; 70_000],
    }
}

/// `n` copies of `seed`, each with one token inserted at a seeded place.
pub fn insertions(seed: &[u8], rng: &mut Rng, n: usize) -> impl Iterator<Item = Vec<u8>> {
    (0..n).map(move |_| {
        let mut b = seed.to_vec();
        let at = rng.below(b.len() + 1);
        let t = token(rng.below(9));
        b.splice(at..at, t);
        b
    })
}

/// `open` `depth` times, then `close` `depth` times.
pub fn nested(open: &str, close: &str, depth: usize) -> String {
    [open.repeat(depth), close.repeat(depth)].concat()
}

/// The input as hex. An input over 16 KiB (a 70 000-byte insertion) shows its length and first
/// 256 bytes; the seed and mutation index in the panic message reproduce it.
pub fn hex(b: &[u8]) -> String {
    let h = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    if b.len() <= 16 * 1024 {
        h(b)
    } else {
        format!("({} bytes) {}...", b.len(), h(&b[..256]))
    }
}

/// Calls `f` on one input; a panic fails the test with the input in hex.
pub fn call(name: &str, what: &str, input: &[u8], f: &dyn Fn(&[u8])) {
    if catch_unwind(AssertUnwindSafe(|| f(input))).is_err() {
        panic!("{name}: panic on {what}, input hex: {}", hex(input));
    }
}

/// Every prefix, 500 flips and 100 insertions of one seed of any size (decision 10).
pub fn mutate(name: &str, rng: &mut Rng, seed: &[u8], f: &dyn Fn(&[u8])) {
    for (i, p) in prefixes(seed).enumerate() {
        call(name, &format!("prefix {i}"), p, f);
    }
    for (i, m) in flips(seed, rng, 500).enumerate() {
        call(name, &format!("flip {i}"), &m, f);
    }
    for (i, m) in insertions(seed, rng, 100).enumerate() {
        call(name, &format!("insertion {i}"), &m, f);
    }
}

/// `mutate` on each seed; a seed is at most 4 KiB, so the prefixes stay cheap.
pub fn run(name: &str, rng_seed: u64, seeds: &[Vec<u8>], f: &dyn Fn(&[u8])) {
    let mut rng = Rng(rng_seed);
    for (s, seed) in seeds.iter().enumerate() {
        assert!(seed.len() <= 4096, "{name}: seed {s} is over 4 KiB");
        mutate(&format!("{name} seed {s}"), &mut rng, seed, f);
    }
}

/// `f` on `doc` in a thread with a normal 2 MiB stack: a stack overflow aborts the test process,
/// so it shows as a failure on every platform.
pub fn deep(name: &str, doc: &str, f: &(dyn Fn(&[u8]) + Sync)) {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn_scoped(s, || call(name, "deep nesting", doc.as_bytes(), f))
            .unwrap()
            .join()
            .unwrap();
    });
}
