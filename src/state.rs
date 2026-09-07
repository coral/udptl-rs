use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Mutex;

use crate::error::{Result, UdptlError};
use crate::packet::{ErrorRecovery, UdptlPacket};

/// Error correction scheme for outgoing packets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ErrorCorrectionScheme {
    /// No error correction — sends CHOICE=0x00 with count=0.
    None,
    /// Redundancy mode — include copies of recent IFP packets.
    #[default]
    Redundancy,
    /// FEC mode — include XOR parity of recent IFP packets.
    Fec,
}

/// Configuration for a UDPTL session.
#[derive(Debug, Clone)]
pub struct UdptlConfig {
    /// Error correction scheme for outgoing packets.
    pub error_correction: ErrorCorrectionScheme,
    /// Maximum number of redundant packets to include (used in Redundancy mode).
    pub max_redundancy: usize,
    /// Number of packets per FEC entry (used in FEC mode).
    pub fec_span: usize,
    /// Number of FEC entries to include (used in FEC mode).
    pub fec_entries: usize,
    /// Maximum outgoing datagram size in bytes, including UDPTL headers.
    /// Recovery data is reduced to fit; a primary that cannot fit is rejected.
    pub max_packet_size: usize,
}

impl Default for UdptlConfig {
    fn default() -> Self {
        Self {
            error_correction: ErrorCorrectionScheme::default(),
            max_redundancy: 3,
            fec_span: 3,
            fec_entries: 3,
            max_packet_size: crate::packet::MAX_UDPTL_PACKET_SIZE,
        }
    }
}

/// Mutable session state protected by a mutex.
pub(crate) struct UdptlState {
    tx_seq: u16,
    pub remote_addr: Option<SocketAddr>,
    pub sent_history: VecDeque<Vec<u8>>,
    pub config: UdptlConfig,
}

impl UdptlState {
    pub fn new(config: UdptlConfig) -> Self {
        Self {
            tx_seq: 0,
            remote_addr: None,
            sent_history: VecDeque::with_capacity(config.max_redundancy + config.fec_span + 1),
            config,
        }
    }

    /// Commit a successful send, advancing the sequence and retaining its payload.
    pub fn record_sent(&mut self, ifp: Vec<u8>) {
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let capacity = self
            .config
            .max_redundancy
            .max(self.config.fec_span * self.config.fec_entries)
            + 1;
        self.sent_history.push_back(ifp);
        while self.sent_history.len() > capacity {
            self.sent_history.pop_front();
        }
    }

    /// Get recent packets for redundancy mode (most recent first).
    pub fn redundant_packets(&self) -> Vec<Vec<u8>> {
        self.sent_history
            .iter()
            .rev()
            .take(self.config.max_redundancy)
            .cloned()
            .collect()
    }

    /// Compute XOR parity entries for FEC mode.
    ///
    /// Entries cover interleaved prior packets per T.38 Annex C.2.2.
    /// Only emit entries when enough history exists for the advertised span.
    fn fec_entries(&self, count: usize) -> Vec<Vec<u8>> {
        let span = self.config.fec_span;
        if span == 0 {
            return Vec::new();
        }
        let count = count.min(self.sent_history.len() / span);
        let mut entries = Vec::with_capacity(count);

        for i in 0..count {
            let mut parity = Vec::new();
            for pkt in self
                .sent_history
                .iter()
                .rev()
                .skip(i)
                .step_by(count)
                .take(span)
            {
                if parity.len() < pkt.len() {
                    parity.resize(pkt.len(), 0);
                }
                for (j, &b) in pkt.iter().enumerate() {
                    parity[j] ^= b;
                }
            }
            entries.push(parity);
        }

        entries
    }

    /// Encode the next datagram, reducing recovery data to the configured limit.
    pub fn prepare_packet(&self, ifp: &[u8]) -> Result<Vec<u8>> {
        let mut packet = UdptlPacket {
            seq_number: self.tx_seq,
            primary_ifp: ifp.to_vec(),
            error_recovery: self.prepare_error_recovery(),
        };
        loop {
            let encoded = packet.encode();
            if encoded.len() <= self.config.max_packet_size {
                return Ok(encoded);
            }
            let trimmed = match &mut packet.error_recovery {
                ErrorRecovery::Redundancy(packets) => packets.pop().is_some(),
                ErrorRecovery::Fec { entries, .. } if entries.len() > 1 => {
                    // The entry count determines the interleaving stride.
                    *entries = self.fec_entries(entries.len() - 1);
                    true
                }
                ErrorRecovery::Fec { .. } => {
                    // Empty redundancy is the smallest no-recovery header.
                    packet.error_recovery = ErrorRecovery::default();
                    true
                }
            };
            if !trimmed {
                return Err(UdptlError::DatagramTooLarge {
                    size: encoded.len(),
                    limit: self.config.max_packet_size,
                });
            }
        }
    }

    /// Build the appropriate ErrorRecovery based on the current config and history.
    pub fn prepare_error_recovery(&self) -> ErrorRecovery {
        match self.config.error_correction {
            ErrorCorrectionScheme::None => ErrorRecovery::Redundancy(Vec::new()),
            ErrorCorrectionScheme::Redundancy => {
                ErrorRecovery::Redundancy(self.redundant_packets())
            }
            ErrorCorrectionScheme::Fec => ErrorRecovery::Fec {
                span: self.config.fec_span as u16,
                entries: self.fec_entries(self.config.fec_entries),
            },
        }
    }
}

/// Shared state for sync and async sockets.
pub(crate) struct UdptlShared {
    pub state: Mutex<UdptlState>,
}

impl UdptlShared {
    pub fn new(config: UdptlConfig) -> Self {
        Self {
            state: Mutex::new(UdptlState::new(config)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_wraps_only_when_a_send_is_committed() {
        let mut state = UdptlState::new(UdptlConfig::default());
        state.tx_seq = u16::MAX;
        for _ in 0..2 {
            let encoded = state.prepare_packet(&[1]).unwrap();
            assert_eq!(UdptlPacket::decode(&encoded).unwrap().seq_number, u16::MAX);
        }
        state.record_sent(vec![1]);
        let encoded = state.prepare_packet(&[2]).unwrap();
        assert_eq!(
            UdptlPacket::decode(&encoded).unwrap(),
            UdptlPacket::with_redundancy(0, vec![2], vec![vec![1]])
        );
    }

    #[test]
    fn fec_waits_for_a_complete_span() {
        let mut state = UdptlState::new(UdptlConfig {
            error_correction: ErrorCorrectionScheme::Fec,
            fec_span: 2,
            fec_entries: 2,
            ..UdptlConfig::default()
        });
        state.record_sent(vec![1, 2]);
        let encoded = state.prepare_packet(&[4]).unwrap();
        assert_eq!(
            UdptlPacket::decode(&encoded).unwrap().error_recovery,
            ErrorRecovery::Fec {
                span: 2,
                entries: vec![]
            }
        );
        state.record_sent(vec![4]);
        let encoded = state.prepare_packet(&[8]).unwrap();
        assert_eq!(
            UdptlPacket::decode(&encoded).unwrap().error_recovery,
            ErrorRecovery::Fec {
                span: 2,
                entries: vec![vec![5, 2]]
            }
        );
    }

    #[test]
    fn trims_oldest_redundancy_to_exact_datagram_limit() {
        let mut state = UdptlState::new(UdptlConfig {
            max_packet_size: 10,
            ..UdptlConfig::default()
        });
        for value in 1..=3 {
            state.record_sent(vec![value]);
        }
        let encoded = state.prepare_packet(&[4]).unwrap();
        assert_eq!(encoded.len(), 10);
        assert_eq!(
            UdptlPacket::decode(&encoded).unwrap(),
            UdptlPacket::with_redundancy(3, vec![4], vec![vec![3], vec![2]])
        );
        assert_eq!(state.sent_history.len(), 3);
    }

    #[test]
    fn accounts_for_long_form_lengths_and_primary_only_overhead() {
        for scheme in [
            ErrorCorrectionScheme::None,
            ErrorCorrectionScheme::Redundancy,
            ErrorCorrectionScheme::Fec,
        ] {
            let mut state = UdptlState::new(UdptlConfig {
                error_correction: scheme,
                max_packet_size: 134,
                ..UdptlConfig::default()
            });
            state.record_sent(vec![1; 128]);
            // A 128-byte primary needs a two-byte PER length and four other header bytes.
            assert_eq!(state.prepare_packet(&[2; 128]).unwrap().len(), 134);
            assert!(matches!(
                state.prepare_packet(&[2; 129]),
                Err(UdptlError::DatagramTooLarge {
                    size: 135,
                    limit: 134
                })
            ));
        }
    }

    #[test]
    fn fec_uses_interleaved_history_and_recomputes_when_trimmed() {
        let mut state = UdptlState::new(UdptlConfig {
            error_correction: ErrorCorrectionScheme::Fec,
            fec_span: 2,
            fec_entries: 2,
            ..UdptlConfig::default()
        });
        for value in [1, 2, 4, 8] {
            state.record_sent(vec![value]);
        }
        let encoded = state.prepare_packet(&[16]).unwrap();
        assert_eq!(
            UdptlPacket::decode(&encoded).unwrap(),
            UdptlPacket::with_fec(4, vec![16], 2, vec![vec![8 ^ 2], vec![4 ^ 1]])
        );

        state.config.max_packet_size = 10;
        let encoded = state.prepare_packet(&[16]).unwrap();
        assert_eq!(encoded.len(), 10);
        assert_eq!(
            UdptlPacket::decode(&encoded).unwrap(),
            UdptlPacket::with_fec(4, vec![16], 2, vec![vec![8 ^ 4]])
        );
    }
}
