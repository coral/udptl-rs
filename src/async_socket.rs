use std::net::SocketAddr;

use tokio::net::UdpSocket;
use tracing::{debug, trace};

use crate::error::{Result, UdptlError};
use crate::packet::{MAX_UDPTL_PACKET_SIZE, UdptlPacket};
use crate::state::{UdptlConfig, UdptlShared};

/// Async UDPTL socket for sending and receiving T.38 IFP packets.
///
/// Requires the `tokio` feature (enabled by default).
pub struct AsyncUdptlSocket {
    socket: UdpSocket,
    shared: UdptlShared,
}

impl AsyncUdptlSocket {
    /// Create an async UDPTL socket from an already-bound tokio UDP socket with default config.
    pub fn new(socket: UdpSocket) -> Self {
        Self {
            socket,
            shared: UdptlShared::new(UdptlConfig::default()),
        }
    }

    /// Create an async UDPTL socket with a specific configuration.
    pub fn with_config(socket: UdpSocket, config: UdptlConfig) -> Self {
        Self {
            socket,
            shared: UdptlShared::new(config),
        }
    }

    /// Set the remote endpoint to send packets to.
    pub fn connect(&self, addr: SocketAddr) {
        debug!("UDPTL connected to remote {}", addr);
        let mut state = self.shared.state.lock().unwrap();
        state.remote_addr = Some(addr);
    }

    /// Receive and decode a UDPTL packet. Awaits until a packet arrives.
    pub async fn recv_packet(&self) -> Result<UdptlPacket> {
        let mut buf = vec![0u8; MAX_UDPTL_PACKET_SIZE];
        let (len, src) = self.socket.recv_from(&mut buf).await?;

        debug!(
            "UDPTL RX raw_len={} from={} hex={:02x?}",
            len,
            src,
            &buf[..len.min(64)]
        );

        // Auto-connect to first sender if not already connected
        {
            let mut state = self.shared.state.lock().unwrap();
            if state.remote_addr.is_none() {
                debug!("UDPTL auto-connecting to {}", src);
                state.remote_addr = Some(src);
            }
        }

        UdptlPacket::decode(&buf[..len])
    }

    /// Encode an IFP packet as UDPTL with error recovery and send it.
    pub async fn send_ifp(&self, ifp_data: &[u8]) -> Result<()> {
        // Lock, copy values, drop lock before await
        let (remote_addr, error_recovery) = {
            let state = self.shared.state.lock().unwrap();
            let addr = state.remote_addr.ok_or(UdptlError::NotConnected)?;
            let recovery = state.prepare_error_recovery();
            (addr, recovery)
        };

        let seq = self.shared.next_seq();

        let pkt = UdptlPacket {
            seq_number: seq,
            primary_ifp: ifp_data.to_vec(),
            error_recovery,
        };
        let encoded = pkt.encode();

        if seq < 5 {
            debug!(
                "UDPTL TX seq={} raw_len={} hex={:02x?}",
                seq,
                encoded.len(),
                &encoded[..encoded.len().min(64)]
            );
        }

        self.socket.send_to(&encoded, remote_addr).await?;

        // Record in history after successful send
        {
            let mut state = self.shared.state.lock().unwrap();
            state.record_sent(ifp_data.to_vec());
        }

        trace!(
            "UDPTL sent seq={} ifp_len={} recovery={}",
            seq,
            ifp_data.len(),
            pkt.error_recovery
        );

        Ok(())
    }

    /// Returns the local address this socket is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

impl From<UdpSocket> for AsyncUdptlSocket {
    fn from(socket: UdpSocket) -> Self {
        Self::new(socket)
    }
}

impl AsRef<UdpSocket> for AsyncUdptlSocket {
    fn as_ref(&self) -> &UdpSocket {
        &self.socket
    }
}
