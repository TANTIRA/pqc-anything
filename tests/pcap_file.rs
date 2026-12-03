//! Cross-check: the reader gives back what the Task 1 writers put in.

mod support;

use pqc_anything::pcap::file::{FileError, packets};
use support::pcap::{write_pcap, write_pcapng};

fn frames() -> Vec<Vec<u8>> {
    (1..=5u8).map(|n| vec![n; 10 * n as usize + 1]).collect()
}

#[test]
fn reads_what_write_pcap_and_write_pcapng_wrote() {
    let frames = frames();
    for (file, link) in [
        (write_pcap(&frames, 1), 1u16),
        (write_pcapng(&frames, 101), 101),
    ] {
        let got: Vec<_> = packets(&file[..]).map(Result::unwrap).collect();
        assert_eq!(got.len(), frames.len());
        for (i, (p, f)) in got.iter().zip(&frames).enumerate() {
            assert_eq!(
                (p.number, p.link, p.orig_len),
                (i as u64 + 1, link, f.len() as u32)
            );
            assert_eq!(&p.data, f);
        }
    }
}

#[test]
fn every_truncation_ends_in_an_error_or_whole_packets_never_a_panic() {
    for file in [write_pcap(&frames(), 1), write_pcapng(&frames(), 1)] {
        for cut in 0..file.len() {
            let got: Vec<_> = packets(&file[..cut]).collect();
            if let Some(Err(e)) = got.last() {
                assert!(
                    matches!(e, FileError::NotCapture | FileError::CutOff { .. }),
                    "{e:?}"
                );
            }
        }
    }
}
