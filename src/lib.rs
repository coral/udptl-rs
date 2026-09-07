//! UDPTL (UDP Transport Layer) codec and socket for T.38 fax.
//!
//! UDPTL carries T.38 IFP packets over UDP with built-in error recovery
//! via packet redundancy or forward error correction (FEC). Each UDPTL
//! packet contains:
//!
//! - Sequence number (2 bytes, big-endian, 0–65535)
//! - Primary IFP payload (ASN.1 open type)
//! - Error recovery: redundant copies of recent IFP packets, or FEC parity data
//!
//! See ITU-T T.38 (Section 9.1, Annexes A and C) for the canonical specification.
//!
//! # Features
//!
//! - **Sync socket** ([`UdptlSocket`]) — always available, wraps `std::net::UdpSocket`
//! - **Async socket** (`AsyncUdptlSocket`) — requires the `tokio` feature (default)
//! - **Pure codec** ([`UdptlPacket`]) — encode/decode without any socket, always available
//!
//! # Feature flags
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `tokio` | yes | Enables `AsyncUdptlSocket` |
//!
//! For sync-only usage: `udptl = { version = "0.1", default-features = false }`

pub mod error;
pub mod packet;
pub mod recovery;
pub(crate) mod state;
pub mod sync;

#[cfg(feature = "tokio")]
pub mod async_socket;

pub use error::{Result, UdptlError};
pub use packet::{ErrorRecovery, MAX_UDPTL_PACKET_SIZE, UdptlPacket};
pub use recovery::{ReceivedIfp, RedundancyReceiver};
pub use state::{ErrorCorrectionScheme, UdptlConfig};
pub use sync::UdptlSocket;

#[cfg(feature = "tokio")]
pub use async_socket::AsyncUdptlSocket;
