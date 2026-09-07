//! Ordered delivery and duplicate suppression for redundant IFP packets.

use crate::UdptlPacket;

const HALF_SEQUENCE_RANGE: u16 = 1 << 15;

/// A primary or recovered IFP with its original wrapping sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedIfp {
    /// Original UDPTL sequence number, wrapping at 65535.
    pub sequence: u16,
    /// Primary or recovered IFP bytes.
    pub payload: Vec<u8>,
}

/// Delivers redundant IFPs before the primary, suppressing already delivered data.
///
/// Gaps are skipped immediately; late packets cannot fill gaps already passed.
/// Sequence ordering assumes fewer than 32768 packets between deliveries.
/// Create a new receiver for each session. FEC packets deliver only their primary.
#[derive(Debug, Default)]
pub struct RedundancyReceiver {
    last_delivered: Option<u16>,
}

impl RedundancyReceiver {
    /// Create a receiver with no previously delivered sequence number.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return unseen IFPs in sequence order, oldest first.
    /// On the first packet, include its available redundancy as well as its primary.
    pub fn receive(&mut self, packet: &UdptlPacket) -> Vec<ReceivedIfp> {
        // Reject the entire old/ambiguous packet before its redundancy can move
        // the delivery cursor across the half-range boundary.
        if self
            .last_delivered
            .is_some_and(|last| !is_newer(packet.seq_number, last))
        {
            return Vec::new();
        }
        let mut output = Vec::new();
        for (index, payload) in packet
            .redundant_ifps()
            .iter()
            .take(usize::from(HALF_SEQUENCE_RANGE - 1))
            .enumerate()
            .rev()
        {
            // The iterator bound guarantees this conversion fits.
            let distance = (index + 1) as u16;
            self.deliver(
                packet.seq_number.wrapping_sub(distance),
                payload,
                &mut output,
            );
        }
        self.deliver(packet.seq_number, &packet.primary_ifp, &mut output);
        output
    }

    fn deliver(&mut self, sequence: u16, payload: &[u8], output: &mut Vec<ReceivedIfp>) {
        match self.last_delivered {
            Some(last) if !is_newer(sequence, last) => {}
            _ => {
                output.push(ReceivedIfp {
                    sequence,
                    payload: payload.to_vec(),
                });
                self.last_delivered = Some(sequence);
            }
        }
    }
}

fn is_newer(sequence: u16, previous: u16) -> bool {
    (1..HALF_SEQUENCE_RANGE).contains(&sequence.wrapping_sub(previous))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_packet_delivers_redundancy_oldest_first() {
        let received = RedundancyReceiver::new().receive(&UdptlPacket::with_redundancy(
            0,
            vec![3],
            vec![vec![2], vec![1]],
        ));
        assert_eq!(
            received,
            vec![
                ReceivedIfp {
                    sequence: 65534,
                    payload: vec![1]
                },
                ReceivedIfp {
                    sequence: 65535,
                    payload: vec![2]
                },
                ReceivedIfp {
                    sequence: 0,
                    payload: vec![3]
                },
            ]
        );
    }

    #[test]
    fn skips_unrecoverable_gaps_and_delivers_only_the_primary_for_fec() {
        let mut receiver = RedundancyReceiver::new();
        receiver.receive(&UdptlPacket::new(0, vec![0]));
        let received = receiver.receive(&UdptlPacket::with_fec(3, vec![3], 2, vec![vec![1]]));
        assert_eq!(
            received,
            vec![ReceivedIfp {
                sequence: 3,
                payload: vec![3]
            }]
        );
        assert!(receiver.receive(&UdptlPacket::new(2, vec![2])).is_empty());
    }

    #[test]
    fn rejects_stale_and_ambiguous_packets_before_examining_redundancy() {
        for sequence in [32768, 32769] {
            let mut receiver = RedundancyReceiver::new();
            receiver.receive(&UdptlPacket::new(0, vec![0]));
            let packet = UdptlPacket::with_redundancy(sequence, vec![3], vec![vec![2], vec![1]]);
            assert!(receiver.receive(&packet).is_empty());
            assert_eq!(
                receiver.receive(&UdptlPacket::new(1, vec![4]))[0].sequence,
                1
            );
        }
    }

    #[test]
    fn restores_lost_packets_across_wrap_and_ignores_duplicates() {
        let mut receiver = RedundancyReceiver::new();
        receiver.receive(&UdptlPacket::new(65534, vec![1]));
        let packet = UdptlPacket::with_redundancy(1, vec![4], vec![vec![3], vec![2], vec![1]]);
        let received = receiver.receive(&packet);
        assert_eq!(
            received.iter().map(|p| p.sequence).collect::<Vec<_>>(),
            [65535, 0, 1]
        );
        assert_eq!(
            received.iter().map(|p| p.payload[0]).collect::<Vec<_>>(),
            [2, 3, 4]
        );
        assert!(receiver.receive(&packet).is_empty());
        assert!(
            receiver
                .receive(&UdptlPacket::new(65535, vec![2]))
                .is_empty()
        );
    }
}
