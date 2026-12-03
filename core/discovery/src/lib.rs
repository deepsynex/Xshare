//! Hybrid wireless device discovery (BLE compact payload codec, UDP multicast/LAN beacon, PeerRegistry).

pub mod ble;
pub mod registry;
pub mod udp_beacon;

pub use ble::{BleServiceBeacon, BLE_SERVICE_DATA_LEN};
pub use registry::{DiscoveredPeer, PeerRegistry, TransportEndpoint, TransportKind};
pub use udp_beacon::{UdpDiscoveryService, XSP_DISCOVERY_MULTICAST_V4, XSP_DISCOVERY_PORT};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("Invalid BLE service data frame")]
    InvalidBleBeacon,
    #[error("Protocol error: {0}")]
    Protocol(#[from] xsp_protocol::ProtocolError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
