use crate::DiscoveryError;
use std::net::Ipv4Addr;
use xsp_protocol::OsType;

pub const BLE_SERVICE_DATA_LEN: usize = 20;
pub const BLE_MAGIC: [u8; 2] = *b"XS";
pub const BLE_VERSION: u8 = 0x10;

pub const BLE_FLAG_DISCOVERABLE: u8 = 1 << 0;
pub const BLE_FLAG_WIFI_DIRECT_READY: u8 = 1 << 1;
pub const BLE_FLAG_LAN_IP_PRESENT: u8 = 1 << 2;
pub const BLE_FLAG_REQUIRES_PAIRING: u8 = 1 << 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleServiceBeacon {
    pub version: u8,
    pub os_type: OsType,
    pub device_id_prefix: [u8; 8],
    pub flags: u8,
    pub port: u16,
    pub ipv4: Ipv4Addr,
    pub name_crc8: u8,
}

impl BleServiceBeacon {
    pub fn encode(&self) -> [u8; BLE_SERVICE_DATA_LEN] {
        let mut out = [0u8; BLE_SERVICE_DATA_LEN];
        out[0..2].copy_from_slice(&BLE_MAGIC);
        out[2] = self.version;
        out[3] = self.os_type as u8;
        out[4..12].copy_from_slice(&self.device_id_prefix);
        out[12] = self.flags;
        out[13..15].copy_from_slice(&self.port.to_be_bytes());
        out[15..19].copy_from_slice(&self.ipv4.octets());
        out[19] = self.name_crc8;
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, DiscoveryError> {
        if raw.len() != BLE_SERVICE_DATA_LEN || raw[0..2] != BLE_MAGIC || raw[2] != BLE_VERSION {
            return Err(DiscoveryError::InvalidBleBeacon);
        }
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&raw[4..12]);
        Ok(Self {
            version: raw[2],
            os_type: OsType::from(raw[3]),
            device_id_prefix: prefix,
            flags: raw[12],
            port: u16::from_be_bytes([raw[13], raw[14]]),
            ipv4: Ipv4Addr::new(raw[15], raw[16], raw[17], raw[18]),
            name_crc8: raw[19],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ble_vector_bytes() {
        let expected: [u8; 20] = [
            0x58, 0x53, 0x10, 0x01, 0x89, 0xc7, 0x46, 0x04, 0x52, 0xed, 0xdf, 0xf1, 0x07, 0xbd,
            0xab, 0xc0, 0xa8, 0x01, 0x2a, 0xa5,
        ];
        let decoded = BleServiceBeacon::decode(&expected).unwrap();
        assert_eq!(decoded.os_type, OsType::Android);
        assert_eq!(decoded.port, 48555);
        assert_eq!(decoded.ipv4, Ipv4Addr::new(192, 168, 1, 42));
        assert_eq!(decoded.encode(), expected);
    }
}
