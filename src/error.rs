/// Errors that can occur during UDPTL packet parsing and socket operations.
#[derive(Debug, thiserror::Error)]
pub enum UdptlError {
    #[error("packet too short: {len} bytes (minimum 3)")]
    PacketTooShort { len: usize },

    #[error("truncated length determinant at offset {offset}")]
    TruncatedLength { offset: usize },

    #[error("truncated primary IFP: need {needed} bytes, have {available}")]
    TruncatedPrimaryIfp { needed: usize, available: usize },

    #[error("truncated redundant packet at index {index}")]
    TruncatedRedundantPacket { index: usize },

    #[error("truncated FEC data at index {index}")]
    TruncatedFecData { index: usize },

    #[error("trailing {count} bytes after packet end")]
    TrailingBytes { count: usize },

    #[error("UDPTL datagram requires {size} bytes, exceeding the configured limit of {limit}")]
    DatagramTooLarge { size: usize, limit: usize },

    #[error("remote address not set")]
    NotConnected,

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, UdptlError>;
