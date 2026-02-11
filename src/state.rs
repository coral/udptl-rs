use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};

use crate::packet::ErrorRecovery;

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
    /// Maximum outgoing packet size.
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
    pub remote_addr: Option<SocketAddr>,
    pub sent_history: VecDeque<Vec<u8>>,
    pub config: UdptlConfig,
}

impl UdptlState {
    pub fn new(config: UdptlConfig) -> Self {
        Self {
            remote_addr: None,
            sent_history: VecDeque::with_capacity(config.max_redundancy + config.fec_span + 1),
            config,
        }
    }

    /// Record a sent IFP packet in the history buffer and trim to capacity.
    pub fn record_sent(&mut self, ifp: Vec<u8>) {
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
    /// Each FEC entry is the XOR of `fec_span` consecutive prior packets.
    /// If fewer packets are available, XOR whatever exists.
    pub fn fec_entries(&self) -> Vec<Vec<u8>> {
        let span = self.config.fec_span;
        let count = self.config.fec_entries;
        let history: Vec<&Vec<u8>> = self.sent_history.iter().collect();
        let mut entries = Vec::with_capacity(count);

        for i in 0..count {
            let end = if history.len() > i * span {
                history.len() - i * span
            } else {
                break;
            };
            let start = end.saturating_sub(span);
            if start == end {
                break;
            }

            // XOR all packets in this span
            let mut parity = Vec::new();
            for pkt in &history[start..end] {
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

    /// Build the appropriate ErrorRecovery based on the current config and history.
    pub fn prepare_error_recovery(&self) -> ErrorRecovery {
        match self.config.error_correction {
            ErrorCorrectionScheme::None => ErrorRecovery::Redundancy(Vec::new()),
            ErrorCorrectionScheme::Redundancy => {
                ErrorRecovery::Redundancy(self.redundant_packets())
            }
            ErrorCorrectionScheme::Fec => ErrorRecovery::Fec {
                span: self.config.fec_span as u16,
                entries: self.fec_entries(),
            },
        }
    }
}

/// Shared state for sync and async sockets.
pub(crate) struct UdptlShared {
    pub tx_seq: AtomicU16,
    pub state: Mutex<UdptlState>,
}

impl UdptlShared {
    pub fn new(config: UdptlConfig) -> Self {
        Self {
            tx_seq: AtomicU16::new(0),
            state: Mutex::new(UdptlState::new(config)),
        }
    }

    /// Atomically get and increment the transmit sequence number.
    pub fn next_seq(&self) -> u16 {
        self.tx_seq.fetch_add(1, Ordering::Relaxed)
    }
}
