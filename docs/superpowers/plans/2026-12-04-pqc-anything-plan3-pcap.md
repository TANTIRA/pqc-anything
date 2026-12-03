# PQC Anything Plan 3: PCAP analysis Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `pqc-anything pcap <file>` reads a packet capture and reports, for each TLS and SSH session in it, the key exchange and signature that were negotiated, and whether they are post-quantum, hybrid or classical.

**Architecture:** A streaming reader turns a pcap or pcapng file into link-layer packets. A decoder takes each packet down to a TCP segment. A connection table rebuilds the first 64 KiB of each TCP connection in both directions, in fixed-size buffers, and hands a connection to the parsers as soon as it ends or the parsers have what they need. Two parsers read the cleartext handshake: TLS (ClientHello, ServerHello, and for TLS 1.2 Certificate and ServerKeyExchange) and SSH (identification lines and both KEXINITs). A session is recognised by its bytes, not its port. The command prints text or JSON.

**Tech Stack:** Rust 2024, std only for the parsing. `rustls` (already a dependency) makes real handshake bytes in memory for tests and fixtures; its `NamedGroup` and `SignatureScheme` enums confirm code points.

**Spec:** [GA capabilities roadmap](../specs/2026-12-04-ga-capabilities-roadmap.md), capability 4, on top of the [MVP design](../specs/2026-12-03-pqc-anything-mvp-design.md). Plan 2 (`probe`) is on the branch below this one.

## Global Constraints

- Exit test (roadmap, capability 4): "A committed capture with a hybrid TLS session, a classical TLS session and an SSH session gives the right group for each. A cut-off or malformed capture is an error or a not-assessed entry, never a crash."
- No test needs the public network. No private key is written inside the repository; test keys live in memory.
- `pcap` never connects to anything and never writes a file. It reads one file the user names. It uses the embedded ontology only (no `--config`).
- Exit codes: 0 when the file was read to its end; 3 when the file cannot be opened, is not pcap or pcapng, is malformed, or ends inside a block or record. Sessions that could not be assessed are listed and do not change the exit code. A usage error is 3.
- Every error message says what was wrong and what the user can do.
- Text from the capture (file path, server name, SSH identification, algorithm names) is untrusted. Text output passes every line through `report::text::escape()`. JSON keeps it as a JSON string.
- Output is the same bytes on every run of the same file. Sessions are ordered by the number of their first packet; packets are numbered from 1, as Wireshark and tcpdump number them.
- No panic on any input. Every length read from the file is checked before use.
- Memory is bounded whatever the input: each direction of a connection has one fixed 64 KiB buffer and a bitmap of received bytes, plus at most one more 64 KiB store for bytes that arrive before the start of the buffer (out of order); with no SYN, the start of a direction may move down, by at most 64 KiB each time; at most 65 536 connections are open at once; at most 256 MiB is buffered in total. A connection is freed when it ends (FIN or RST), when its first bytes show it is not a handshake, or when its parser has what it needs. What goes over a limit is counted and reported.
- Names follow the ontology. A code point or name the ontology does not know is reported with its number or text and kind `unknown`, never dropped.
- Commit trailer: `Co-Authored-By: Claude <model> <noreply@anthropic.com>` with the model that did the work. `git add` names files; never add `.claude/` or `site/`.

## Review Focus

1. **A capture taken mid-connection** (no SYN, first bytes are application data): not a session, counted as "not a handshake", never reported as classical. Test in Task 7.
2. **TCP segments out of order, duplicated, overlapping or wrapping past `u32::MAX`:** the stream is rebuilt correctly; a hole stops the stream there and the session is not-assessed with "gap in the capture". Test in Task 4.
3. **HelloRetryRequest with the dummy ChangeCipherSpec that follows it:** the group is the one in the second ServerHello. Test in Task 5.
4. **TLS 1.2 resumption and DHE:** a resumed session is not-assessed ("resumed session"), not RSA; a DHE ServerKeyExchange gives `DH`. Test in Task 5.
5. **A truncated or bit-flipped file:** no panic; exit 3 with the sessions read before the fault. Test in Task 9.

---

## Decisions

1. **Recognise by bytes, not ports.** A stream that starts with a TLS handshake record (`0x16`, version major `0x03`) holding a ClientHello is TLS. A stream that starts with `SSH-` is SSH. Any port. STARTTLS sessions (SMTP, IMAP, PostgreSQL) do not start that way and are counted as "not a handshake"; the README says so.
2. **Who is the client.** The side that sent the SYN without ACK. With no SYN: for TLS, the side whose stream holds the ClientHello (try both directions); for SSH, the side whose KEXINIT lists `ext-info-c` or `kex-strict-c-v00@openssh.com` (the server lists the `-s` names); if neither list has a marker, the first sender, with the note "client side guessed". The negotiated SSH method is the first client name that the server also lists (RFC 4253 section 7.1).
3. **TLS version** comes from the `supported_versions` extension (0x002b) of the ServerHello when present ("1.3"), else from the ServerHello's legacy version: 0x0303 "1.2", 0x0302 "1.1", 0x0301 "1.0".
4. **TLS 1.3:** the group is the ServerHello `key_share` (0x0033) group. A HelloRetryRequest is a ServerHello whose random is SHA-256 of "HelloRetryRequest" (`CF21AD74 E59A6111 BE1D8C02 1E65B891 C2A211 167ABB8C 5E079E09 E2C8A833 9C`); its `key_share` holds only the 2-byte selected group, and the group that counts is in the next ServerHello. The signature is not assessed: "TLS 1.3 encrypts the certificate".
5. **TLS 1.2 and lower:** the cipher suite in the ServerHello gives the key-exchange class through a small table: `TLS_ECDHE_*` → read the ServerKeyExchange (curve type 3, named curve, point, then for 1.2 the 2-byte signature scheme and the signature); `TLS_DHE_*` → `DH` (p, g, Ys, then the signature scheme for 1.2); `TLS_RSA_*` → `RSA`, only when a Certificate message was seen; any other suite → its number as `0x<hex>`, kind `unknown`. A ServerHello followed by ChangeCipherSpec with no Certificate is a resumed session: `complete` is true, key exchange and signature are None, and `not_assessed` holds "resumed session". TLS 1.0 and 1.1 have no signature-scheme field; their signature is not assessed.
6. **Reading stops** at the first application-data record (type 0x17) from the server; the client stream is read only for its ClientHello, or when the parser has what it needs (the ServerHello after any HelloRetryRequest for TLS 1.3; ServerHelloDone for 1.2). ChangeCipherSpec records are skipped, never a stop, in both directions.
7. **Kind** of a negotiated algorithm, from the ontology: `pre-standard` (`pre_standard: true`, wins over hybrid), `hybrid` (`hybrid: true`), `pqc` (not quantum-vulnerable), `classical` (quantum-vulnerable), `unknown` (not in the ontology). SSH names are matched exactly, as `probe::ssh::ssh_posture` does; TLS names come from the table and match exactly too. A session is not a posture: `pcap` reports what one handshake did.
8. **TLS group code points** (IANA TLS Supported Groups) map to ontology names in one table in `src/pcap/tls.rs`: 23 P-256, 24 P-384, 25 P-521, 29 X25519, 30 X448, 256-260 DH, 512 ML-KEM-512, 513 ML-KEM-768, 514 ML-KEM-1024, 4587 SecP256r1MLKEM768, 4588 X25519MLKEM768, 4589 SecP384r1MLKEM1024, 25497 X25519Kyber768Draft00. All but 4589 and 25497 are in `rustls` 0.23.48 `src/msgs/enums.rs:242-258`. `X25519Kyber768Draft00` is added to `data/ontology.yaml` as `hybrid: true, pre_standard: true` with a source comment; the others already exist.
9. **TLS signature schemes** map with `probe::offer::scheme_of(SignatureScheme::from(u16))` where it knows the scheme. Otherwise, when the high byte (the hash) is 0 to 6, the low byte gives the algorithm (1 RSA, 2 DSA, 3 ECDSA); `0x0807` is Ed25519, `0x0808` Ed448, `0x0809`-`0x080b` RSA; anything else is `0x<hex>`, kind `unknown`.
10. **SSH names** the ontology lacks are added as aliases in Task 6, with a source comment pointing at the `sshd_config` manual: `ecdh-sha2-nistp256/384/521` (aliases of the generic `ECDH` entry, so `scan` keeps reporting ECDH), `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group-exchange-sha256` (DH), `curve25519-sha256@libssh.org` (X25519), `ecdsa-sha2-nistp256/384/521` (ECDSA), `ssh-ed25519` and `rsa-sha2-512` are checked and added only if missing.
11. **pcap:** both byte orders, microsecond and nanosecond magic; the 32-bit link-type field is masked to 16 bits. **pcapng:** Section Header, Interface Description, Enhanced Packet and Simple Packet blocks are read; other blocks (including the obsolete Packet block) are skipped by their length. Both byte orders. The interface list starts again at each Section Header. A Simple Packet block's captured length is the block length minus 16, and at most its original length.
12. **Link types:** 0 NULL (IPv4 or IPv6 decided by the IP version nibble, not the family value), 1 Ethernet (with 802.1Q and 802.1ad tags), 101 raw IP, 113 Linux SLL, 276 Linux SLL2. Packets of any other link type are counted as "link type N not read".
13. **A packet whose captured length is below its original length** (cut by the capture's snapshot length) leaves a hole in its stream. When the handshake was not read whole because of it, `not_assessed` holds "packet cut by the capture's snapshot length"; a cut after the handshake adds nothing.
14. **IP fragments and non-TCP packets** are counted, not read. QUIC is out of scope.
15. **No MCP tool and no CBOM in this plan.** The roadmap puts `pcap --cbom` in Plan 4.
17. **Not assessed and counts.** A session is shown as not assessed only when its `key_exchange` is None; the other `not_assessed` reasons are shown with it, and on an assessed session they are notes. A finished connection that gives no session is counted as `unreadable` when it has a gap, a cut or a capped stream, or when its bytes start like TLS or SSH (its first bytes are missing or over the buffer limit); otherwise it is `not_a_handshake`. Each count line says what it means, and the header says "1 session" in the singular.
16. **Fixtures:** the two committed capture files are made once by the ignored test `regenerate_pcap_fixtures` and checked with `tcpdump -r` (libpcap 1.10). Their bytes cannot be made again (fresh keys, randoms and ECDSA nonces each run), so no test compares bytes with them. A normal test builds a fresh capture in memory and checks that it gives the expected sessions; the exit test reads the committed files.

---

### Task 1: Test support for captures and handshakes

**Files:**
- Create: `tests/support/pcap.rs`, `tests/pcap_support.rs`
- Modify: `tests/support/mod.rs` (`pub mod pcap;`)

**Interfaces:**
- Produces (test support only):

```rust
/// Runs a real rustls handshake in memory (no sockets) and returns the two byte streams.
pub fn handshake(client: rustls::ClientConfig, server: rustls::ServerConfig, sni: &str) -> (Vec<u8>, Vec<u8>);
/// rustls configs for the fixtures: certificates from rcgen in memory.
pub fn tls13_config(client_groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
                    server_groups: &[&'static dyn rustls::crypto::SupportedKxGroup]) -> (ClientConfig, ServerConfig);
pub fn tls12_ecdhe_p256_config() -> (ClientConfig, ServerConfig);
/// One TCP connection as Ethernet/IPv4 packets: SYN, SYN-ACK, ACK, data in segments of at most `mss`, FIN.
pub struct Conn { pub client: SocketAddrV4, pub server: SocketAddrV4, pub to_server: Vec<u8>, pub to_client: Vec<u8>, pub mss: usize }
pub fn packets(conns: &[Conn]) -> Vec<Vec<u8>>;          // interleaved by turn, fixed sequence numbers and times
pub fn write_pcap(frames: &[Vec<u8>], link: u32) -> Vec<u8>;
pub fn write_pcapng(frames: &[Vec<u8>], link: u16) -> Vec<u8>;
```

The SSH KEXINIT builder already in `tests/support/mod.rs` gives SSH streams.

- [ ] **Step 1: Write the test** `tests/pcap_support.rs::handshake_bytes_look_right`: the hybrid handshake's client stream starts with `16 03 01`, the server stream starts with `16 03 03`; a TLS 1.2 P-256 handshake completes; `write_pcap` of one frame starts with the pcap magic and has one record of that length.
- [ ] **Step 2: Run** `cargo test --test pcap_support` — Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the helpers. Drive `ClientConnection` and `ServerConnection` with `write_tls` and `read_tls` over `Vec<u8>` until both are not handshaking; keep only the bytes before the first application data.
- [ ] **Step 4: Run** `cargo test --test pcap_support` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `test: capture writer and in-memory handshakes`

### Task 2: Capture file reader

**Files:**
- Create: `src/pcap/mod.rs` (module list only), `src/pcap/file.rs`
- Modify: `src/lib.rs`

**Interfaces:**
- Produces:

```rust
pub struct Packet { pub number: u64, pub link: u16, pub orig_len: u32, pub data: Vec<u8> }   // number from 1
pub enum FileError {
    NotCapture,                                    // "not a pcap or pcapng file"
    CutOff { at: u64 },                            // the file ends inside a block or record
    Malformed { at: u64, what: &'static str },     // a length or field that cannot be right
    Io(String),
}
/// Streams packets; an error is the last item.
pub fn packets(r: impl std::io::Read) -> impl Iterator<Item = Result<Packet, FileError>>;
```

- [ ] **Step 1: Write the failing tests** in `src/pcap/file.rs` with byte arrays built in the test: a classic pcap (both byte orders, microsecond and nanosecond magic) with two packets gives packets 1 and 2 with the header's link type and original lengths; a link-type field with FCS bits set is masked; a pcapng with two interfaces of different link types gives each packet its interface's link type; a second Section Header resets the interface list; a Simple Packet block's length follows decision 11; an unknown block between packets is skipped; an empty file and a text file are `NotCapture`; a file cut inside a record header and inside packet data is `CutOff` after the whole packets; a captured length above 256 KiB is `Malformed` and not allocated; a pcapng block length below 12 or not a multiple of 4 is `Malformed`.
- [ ] **Step 2: Run** `cargo test pcap::file` — Expected: FAIL.
- [ ] **Step 3: Implement.** Read through a `BufReader`; never allocate a length before checking it.
- [ ] **Step 4: Run** `cargo test pcap::file` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: pcap and pcapng reader`

### Task 3: Link, IP and TCP decoding

**Files:**
- Create: `src/pcap/net.rs`

**Interfaces:**
- Produces:

```rust
pub struct Segment { pub src: SocketAddr, pub dst: SocketAddr, pub seq: u32,
                     pub syn: bool, pub ack: bool, pub fin: bool, pub rst: bool,
                     pub payload: Vec<u8>, pub cut: bool }   // cut: the payload is shorter than the IP length says (decision 13)
pub enum Decoded { Tcp(Segment), NotTcp, Fragment, LinkNotRead(u16), Malformed(&'static str) }
pub fn decode(link: u16, data: &[u8], orig_len: u32) -> Decoded;
```

- [ ] **Step 1: Write the failing tests:** one TCP segment wrapped in each link type of decision 12 decodes to the same `Segment`; NULL with an IPv6 packet and family value 30 decodes by the version nibble; Ethernet with one and two VLAN tags; IPv6 with a hop-by-hop header before TCP; an IPv4 fragment is `Fragment`; UDP is `NotTcp`; link type 9 is `LinkNotRead(9)`; an IPv4 header length below 20 and a TCP data offset past the IP length are `Malformed`; a packet with `orig_len` above its data gives `cut: true` and the payload that is present; the payload stops at the IP total length (Ethernet padding is not payload).
- [ ] **Step 2: Run** `cargo test pcap::net` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test pcap::net` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: link, IP and TCP decoding for pcap`

### Task 4: Connection streams with bounded memory

**Files:**
- Create: `src/pcap/flow.rs`

**Interfaces:**
- Consumes: `Segment`.
- Produces:

```rust
pub const STREAM_CAP: usize = 64 * 1024;
pub const MAX_OPEN: usize = 65_536;
pub const MAX_BUFFERED: usize = 256 * 1024 * 1024;
pub struct Connection { pub first_packet: u64, pub a: SocketAddr, pub b: SocketAddr,
                        pub syn_from_a: Option<bool>,       // Some(true): a sent the SYN; None: no SYN seen
                        pub a_to_b: Vec<u8>, pub b_to_a: Vec<u8>,   // contiguous bytes from the start
                        pub gap: bool, pub capped: bool, pub cut: bool }
pub enum Verdict { NeedMore, Done }                         // from the caller's parser
pub struct Flows { /* … */ }
pub struct Overflow { pub connections_dropped: u64, pub bytes_dropped: u64 }
impl Flows {
    pub fn new() -> Flows;
    /// Adds a segment; returns connections that ended (FIN/RST from both sides or the caller said Done).
    pub fn add(&mut self, number: u64, s: Segment, judge: &mut dyn FnMut(&Connection) -> Verdict) -> Vec<Connection>;
    /// The connections still open, in order of first packet, and what the limits dropped.
    pub fn finish(self) -> (Vec<Connection>, Overflow);
}
```

Each direction holds one 64 KiB buffer and a bitmap of received bytes, allocated on the first payload byte. A connection whose first 5 bytes in both directions are neither a TLS handshake record nor `SSH-` keeps no buffer after that (it still ends normally and is counted as not a handshake by the caller).

- [ ] **Step 1: Write the failing tests:** segments in order rebuild both streams; the same segments shuffled give the same bytes; an overlapping retransmission changes nothing; sequence numbers that wrap past `u32::MAX` rebuild correctly; a missing segment sets `gap` and the stream stops before it; a `cut` segment sets `cut` and stops the stream there; a stream longer than `STREAM_CAP` stops at the cap with `capped`; **10 000 overlapping segments into one direction keep its memory at one buffer** (assert through a `buffered_bytes()` accessor used only by tests); a connection that ends with FIN from both sides is returned by `add` and its slot is free, so 70 000 connections that each end before the next starts are all returned and none dropped; 65 537 connections open at once drop one; going over `MAX_BUFFERED` (tested with a constructor that takes a smaller limit) counts `bytes_dropped`; with no SYN, `syn_from_a` is `None`.
- [ ] **Step 2: Run** `cargo test pcap::flow` — Expected: FAIL.
- [ ] **Step 3: Implement.** Offsets are `seq.wrapping_sub(start)`; bytes past `STREAM_CAP` are ignored.
- [ ] **Step 4: Run** `cargo test pcap::flow` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: TCP stream rebuilding with bounded memory`

### Task 5: TLS handshake reading

**Files:**
- Create: `src/pcap/tls.rs`, `tests/pcap_tls.rs`
- Modify: `data/ontology.yaml` (`X25519Kyber768Draft00`)

**Interfaces:**
- Produces:

```rust
pub struct TlsHandshake { pub version: Option<String>, pub server_name: Option<String>,
                          pub offered_groups: Vec<String>,   // ontology names or "0x<hex>"
                          pub group: Option<String>,          // negotiated key exchange (decisions 4, 5)
                          pub signature: Option<String>,      // TLS 1.2 ServerKeyExchange only
                          pub not_assessed: Vec<String>,      // why group or signature is None; never empty when one is None
                          pub complete: bool }                // the parser has what it needs (decision 6)
pub fn group_name(code: u16) -> String;
pub fn scheme_name(code: u16) -> String;
/// `None` when `client` does not start with a ClientHello.
pub fn read_tls(client: &[u8], server: &[u8]) -> Option<TlsHandshake>;
```

- [ ] **Step 1: Write the failing tests** in `tests/pcap_tls.rs` with `support::pcap::handshake`:
  - hybrid TLS 1.3 (both offer X25519MLKEM768 and x25519) → version "1.3", group "X25519MLKEM768", signature None, `not_assessed` names "TLS 1.3 encrypts the certificate", `complete`;
  - classical TLS 1.3 with x25519 only → group "X25519";
  - HelloRetryRequest: client `supported_groups` lists X25519MLKEM768 and x25519 but sends a key share for x25519 only; server allows only X25519MLKEM768 → group "X25519MLKEM768" (the CCS after the HRR is skipped);
  - TLS 1.2 ECDHE P-256 with an ECDSA certificate → version "1.2", group "P-256", signature "ECDSA";
  - a hand-built TLS 1.2 ServerHello with a `TLS_DHE_RSA_*` suite and a DHE ServerKeyExchange → group "DH", signature "RSA";
  - a hand-built TLS 1.2 resumed flow (ServerHello then ChangeCipherSpec, no Certificate) → group and signature None, `not_assessed` "resumed session";
  - `server_name` is the SNI sent;
  - a ClientHello split over two records, and two records in one buffer, read the same;
  - the client stream cut inside the ClientHello, and the server stream cut inside the ServerHello, give group None with a reason;
  - every prefix of the hybrid streams, and 1000 seeded byte flips (a small xorshift in the test, no new dependency), never panic;
  - `group_name(0x11ec)` is "X25519MLKEM768", `group_name(0xabcd)` is "0xabcd"; `scheme_name(0x0403)` is "ECDSA", `scheme_name(0x0201)` is "RSA";
  - a stream that starts with `GET /` gives `None`.
- [ ] **Step 2: Run** `cargo test --test pcap_tls` — Expected: FAIL.
- [ ] **Step 3: Implement** decisions 3-9: records, then handshake messages, each length checked.
- [ ] **Step 4: Run** `cargo test --test pcap_tls` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: TLS handshake reading for pcap`

### Task 6: SSH handshake reading

**Files:**
- Create: `src/pcap/ssh.rs`
- Modify: `src/probe/ssh.rs` (make its `tests` module and the helpers `payload` and `packet` `pub(crate)`, still under `#[cfg(test)]`), `data/ontology.yaml` (decision 10)

**Interfaces:**
- Consumes: `probe::ssh::{read_identification, read_kexinit, MARKERS}`.
- Produces:

```rust
pub struct SshHandshake { pub client_identification: Option<String>, pub server_identification: Option<String>,
                          pub client_kex: Vec<String>,                              // the client's kex list, markers removed
                          pub kex: Option<String>, pub host_key: Option<String>,   // negotiated
                          pub not_assessed: Vec<String>, pub notes: Vec<String>,
                          pub complete: bool,                                       // both KEXINITs read
                          pub a_is_client: bool }                                   // read_ssh took `a` as the client
/// `None` when neither stream starts with "SSH-". `a_is_client`: Some from the SYN, None to decide by markers (decision 2).
pub fn read_ssh(a: &[u8], b: &[u8], a_is_client: Option<bool>) -> Option<SshHandshake>;
```

- [ ] **Step 1: Write the failing tests** with `probe::ssh::tests::{payload, packet}`: client offers `mlkem768x25519-sha256,curve25519-sha256,ext-info-c`, server offers `curve25519-sha256,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com` → kex "mlkem768x25519-sha256" (client order wins); the same with `a_is_client` None and the streams swapped gives the same result by markers; with no markers and `None`, the note "client side guessed"; markers never win; no common method → kex None and reason "no common key-exchange method"; host key negotiated the same way; a KEXINIT cut off → reason naming the side ("client: the connection closed early"); every prefix of both streams never panics; after Step 3, `ecdh-sha2-nistp256` and `ecdsa-sha2-nistp256` have kind `classical`.
- [ ] **Step 2: Run** `cargo test pcap::ssh` — Expected: FAIL.
- [ ] **Step 3: Implement** with `std::io::Cursor` over each stream and the probe readers; add the decision 10 aliases.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS (the new aliases do not change `scan` or `probe` results; if a `scan` expectation changes, report it rather than editing the expectation); clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: SSH handshake reading for pcap`

### Task 7: Sessions from a capture

**Files:**
- Modify: `src/pcap/mod.rs`
- Create: `tests/pcap_analyze.rs`

**Interfaces:**
- Produces:

```rust
#[derive(Serialize)] pub struct Negotiated { pub name: String, pub kind: String }    // decision 7
#[derive(Serialize)] pub struct Session {
    pub first_packet: u64, pub client: String, pub server: String, pub protocol: Protocol,
    pub server_name: Option<String>, pub version: Option<String>,
    pub key_exchange: Option<Negotiated>,        // TLS group, or SSH kex
    pub signature: Option<Negotiated>,           // TLS 1.2 scheme, or SSH host key algorithm
    pub offered: Vec<String>,                    // TLS client groups; SSH client kex list
    pub not_assessed: Vec<String>, pub notes: Vec<String> }
#[derive(Serialize)] pub struct Counts { pub packets: u64, pub not_tcp: u64, pub fragments: u64,
    pub malformed: u64, pub link_not_read: u64, pub not_a_handshake: u64, pub unreadable: u64,   // decision 17
    pub connections_dropped: u64, pub bytes_dropped: u64, pub streams_capped: u64 }
#[derive(Serialize)] pub struct Analysis { pub sessions: Vec<Session>, pub counts: Counts,
    #[serde(skip_serializing_if = "Option::is_none")] pub error: Option<String> }
pub fn analyze(r: impl std::io::Read, ont: &Ontology) -> Analysis;
pub fn kind(ont: &Ontology, name: &str) -> &'static str;
```

`error` text for each `FileError`: "not a pcap or pcapng file: save the capture as .pcap or .pcapng", "capture cut off at byte N: the file is incomplete; take the capture again or use the part read", "malformed capture at byte N: <what>; the file is damaged, take the capture again", "cannot read the capture: <io error>". The CLI names the file itself when it cannot open it: "cannot read <file>: <io error>; check the path and that you can read the file".

- [ ] **Step 1: Write the failing tests** in `tests/pcap_analyze.rs` with `support::pcap`: `kind` for one name of each kind in decision 7 (`X25519MLKEM768` hybrid, `ML-KEM-768` pqc, `X25519` classical, `sntrup761x25519-sha512` pre-standard, `0x1234` unknown); a capture holding a hybrid TLS session, an HTTP connection and a connection captured mid-stream gives one session and `not_a_handshake` 2; a TLS connection with no SYN whose first sender is the server is read with the right client; a connection with a hole before the ServerHello gives `key_exchange` None and "gap in the capture" in `not_assessed`; a file cut off gives the sessions before the cut and the cut-off `error`; the same capture as pcap and pcapng gives the same `Analysis`.
- [ ] **Step 2: Run** `cargo test --test pcap_analyze` — Expected: FAIL.
- [ ] **Step 3: Implement** `analyze`: packets → decode → flows, with a `judge` that runs `read_tls` or `read_ssh` and says `Done` when `complete` (it parses a connection again only when its bytes have at least doubled since the last parse, so the cost stays linear); `Session.offered` is the TLS client groups or `SshHandshake.client_kex`; each finished connection becomes a session or a `not_a_handshake` count; sessions sorted by `first_packet`.
- [ ] **Step 4: Run** `cargo test` — Expected: PASS; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: sessions from a packet capture`

### Task 8: Committed fixtures

**Files:**
- Create: `tests/pcap_fixtures.rs`, `tests/fixtures/pcap/three-sessions.pcap`, `tests/fixtures/pcap/three-sessions.pcapng`

- [ ] **Step 1: Write the tests:** `#[ignore] fn regenerate_pcap_fixtures()` writes both files from three connections: TLS 1.3 hybrid X25519MLKEM768; TLS 1.2 ECDHE P-256 with an ECDSA certificate; SSH where both sides offer `mlkem768x25519-sha256` first. `fn a_fresh_capture_gives_three_sessions()` builds the same capture in memory and checks the three sessions below. `fn three_sessions_give_the_right_groups()` reads both committed files and checks exactly three sessions in order: TLS `X25519MLKEM768` hybrid; TLS `P-256` classical with signature `ECDSA` classical; SSH `mlkem768x25519-sha256` hybrid.
- [ ] **Step 2: Run** `cargo test --test pcap_fixtures -- --ignored regenerate_pcap_fixtures`, then check both files with an independent reader: `tcpdump -nn -r tests/fixtures/pcap/three-sessions.pcap | head -40` and the same for the pcapng file. Expected: tcpdump reads every packet with no error and shows three TCP connections with SYN and FIN. Put the output in the task report.
- [ ] **Step 3: Run** `cargo test --test pcap_fixtures` — Expected: PASS.
- [ ] **Step 4: Commit** — `test: committed pcap fixtures checked by tcpdump`. `git add` the two capture files by name; they hold handshakes only, with public keys and certificates, no private key.

### Task 9: The `pcap` command

**Files:**
- Create: `tests/cli_pcap.rs`
- Modify: `src/main.rs`, `src/report/text.rs`, `src/report/json.rs`, `README.md`

**Interfaces:**
- Consumes: `analyze`, `report::text::escape`.
- Produces: `pqc-anything pcap <FILE> [--json]`. Text: a header line `pcap <file>: <n> sessions`; one block per session: `#<first_packet> <client> -> <server>  tls 1.3  server_name <name>`, then `  key_exchange <name> (<kind>)` or `  key_exchange not-assessed: <reason>`, the same for `signature`, then notes; then one line per non-zero count, each saying what it means (for example `12 connections were not TLS or SSH handshakes (captured mid-stream, STARTTLS or other protocols)`); then the error line. JSON: `{"file", "sessions", "counts", "error"?}`.

- [ ] **Step 1: Write the failing tests:** the committed fixture in text and JSON (exit 0; JSON sessions as in Task 8); `--json` is the same bytes on two runs; a missing file exits 3 with a message naming the file; a text file exits 3 with the not-a-capture message; a file cut in the middle exits 3, prints the sessions before the cut and the cut-off line; **in-process** (`analyze`, not the binary): every prefix of both committed files and 1000 seeded byte flips of each never panic; a server name holding `\x1b[31m` is escaped in text and kept in JSON; a file path holding a control character is escaped in the header.
- [ ] **Step 2: Run** `cargo test --test cli_pcap` — Expected: FAIL.
- [ ] **Step 3: Implement** the command and the renderers. Add a README section: what `pcap` reads (pcap, pcapng; TLS and SSH on any port), what it cannot read (TLS 1.3 signatures, resumed TLS 1.2 sessions, QUIC/HTTP-3, STARTTLS), that it never connects or writes, and one example command with its output.
- [ ] **Step 4: Run** `cargo test` — Expected: every test passes; clippy and fmt clean.
- [ ] **Step 5: Commit** — `feat: pcap command with text and JSON output`

---

## What Plan 3 leaves for later plans

- `pcap --cbom` (Plan 4).
- QUIC and HTTP/3 (would need Initial packet decryption), STARTTLS.
- TLS 1.2 certificate key algorithms beyond the ServerKeyExchange signature.
- A capture taken by a real tool from a real server: the fixtures are made by this repository's writer and checked by tcpdump; an outside capture is a Plan 8 item if the owner supplies one.
- tcpdump is not assumed on CI; the fixture check is done once, by hand, and recorded.

## Not confirmed

1. The values 4589 (SecP384r1MLKEM1024) and 25497 (X25519Kyber768Draft00), which rustls 0.23.48 does not define. They are taken from the IANA registry and the draft.
2. The Linux SLL and SLL2 header offsets and the pcapng minimum block sizes were not checked against their specifications by the plan reviewer; Tasks 2 and 3 test them with hand-built bytes from the formats' documentation.
3. That macOS tcpdump 4.99 / libpcap 1.10 reads the pcapng written here; libpcap has read pcapng since 1.1.
4. What rustls does on a TLS 1.2 resumed handshake; Task 5 builds that flow by hand.
