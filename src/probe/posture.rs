//! Turns the results of three handshakes (PQC kind only, classical kind only, both kinds)
//! into one posture for one dimension.

use crate::model::Posture;

/// What one handshake showed, for one dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Pqc,
    Classical,
    Refused,
    NoReply,
    Failed,
}

/// From the PQC-only, classical-only and both-kinds handshakes: a posture and notes,
/// or an error text when no handshake succeeded.
pub fn read_posture(
    pqc: Seen,
    classical: Seen,
    both: Seen,
) -> Result<(Posture, Vec<String>), String> {
    let pqc_ok = pqc == Seen::Pqc;
    let classical_ok = classical == Seen::Classical;
    if !pqc_ok && !classical_ok {
        return Err("no handshake succeeded".to_string());
    }
    let mut notes = Vec::new();
    let posture = match (pqc_ok, classical_ok) {
        (true, true) => {
            if both == Seen::Pqc {
                Posture::PqPreferred
            } else {
                if matches!(both, Seen::Refused | Seen::NoReply | Seen::Failed) {
                    notes.push("the handshake offering both kinds failed".to_string());
                }
                Posture::PqOffered
            }
        }
        // A failure below TLS is unknown, not a refusal: never read the higher posture.
        (true, false) if classical == Seen::Failed => {
            notes.push("the classical offer failed below TLS".to_string());
            if both == Seen::Pqc {
                Posture::PqPreferred
            } else {
                Posture::PqOffered
            }
        }
        (true, false) => {
            if classical == Seen::NoReply {
                notes.push("no reply to the classical hello".to_string());
            }
            Posture::PqRequired
        }
        _ => {
            match pqc {
                Seen::Failed => notes.push("the PQC offer failed below TLS".to_string()),
                // A silent both-kinds hello is the same larger hello: one note only.
                Seen::NoReply => notes.push("no reply to the larger hello".to_string()),
                _ => {}
            }
            Posture::Classical
        }
    };
    Ok((posture, notes))
}

#[cfg(test)]
mod tests {
    use super::Seen::*;
    use super::*;

    fn read(p: Seen, c: Seen, b: Seen) -> (Posture, Vec<String>) {
        read_posture(p, c, b).unwrap()
    }

    #[test]
    fn the_four_postures() {
        assert_eq!(read(Pqc, Refused, Pqc), (Posture::PqRequired, vec![]));
        assert_eq!(read(Pqc, Classical, Pqc), (Posture::PqPreferred, vec![]));
        assert_eq!(
            read(Pqc, Classical, Classical),
            (Posture::PqOffered, vec![])
        );
        assert_eq!(
            read(Refused, Classical, Classical),
            (Posture::Classical, vec![])
        );
    }

    #[test]
    fn silence_to_the_pqc_offer_is_a_refusal_with_a_note() {
        let note = "no reply to the larger hello".to_string();
        assert_eq!(
            read(NoReply, Classical, Classical),
            (Posture::Classical, vec![note.clone()])
        );
        let (posture, notes) = read(NoReply, Classical, NoReply);
        assert_eq!(posture, Posture::Classical);
        assert!(notes.contains(&note));
    }

    #[test]
    fn a_failed_both_kinds_handshake_reads_the_lower_posture() {
        assert_eq!(
            read(Pqc, Classical, Refused),
            (
                Posture::PqOffered,
                vec!["the handshake offering both kinds failed".to_string()]
            )
        );
    }

    #[test]
    fn silence_to_the_classical_offer_counts_as_refused() {
        assert_eq!(
            read(Pqc, NoReply, Pqc),
            (
                Posture::PqRequired,
                vec!["no reply to the classical hello".to_string()]
            )
        );
    }

    #[test]
    fn a_classical_offer_failing_below_tls_is_unknown_not_refused() {
        let note = vec!["the classical offer failed below TLS".to_string()];
        assert_eq!(
            read(Pqc, Failed, Classical),
            (Posture::PqOffered, note.clone())
        );
        assert_eq!(read(Pqc, Failed, Failed), (Posture::PqOffered, note));
    }

    #[test]
    fn a_classical_offer_failing_below_tls_reads_pq_preferred_when_both_chose_pqc() {
        assert_eq!(
            read(Pqc, Failed, Pqc),
            (
                Posture::PqPreferred,
                vec!["the classical offer failed below TLS".to_string()]
            )
        );
    }

    #[test]
    fn nothing_succeeded_is_an_error() {
        for (p, c, b) in [
            (Refused, Refused, Refused),
            (NoReply, Failed, NoReply),
            (Failed, Failed, Failed),
        ] {
            assert_eq!(
                read_posture(p, c, b),
                Err("no handshake succeeded".to_string())
            );
        }
    }

    #[test]
    fn the_pqc_offer_failing_below_tls_reads_classical_with_a_note() {
        assert_eq!(
            read(Failed, Classical, Classical),
            (
                Posture::Classical,
                vec!["the PQC offer failed below TLS".to_string()]
            )
        );
    }
}
