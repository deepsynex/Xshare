use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use xsp_protocol::OsType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TransportKind {
    WifiDirect = 1,
    LanQuic = 2,
    LanTcpTls = 3,
    WifiAware = 4,
    BluetoothGatt = 5,
    OptionalRelay = 6,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportEndpoint {
    pub kind: TransportKind,
    pub addr: Option<SocketAddr>,
    pub ble_identifier: Option<String>,
    pub signal_quality: u8, // 0..100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub device_id: [u8; 16],
    pub ed25519_pubkey: Option<[u8; 32]>,
    pub device_name: String,
    pub device_model: String,
    pub os_type: OsType,
    pub transport_mask: u32,
    pub max_streams: u16,
    pub max_chunk_size: u32,
    pub trusted: bool,
    pub last_seen_ms: u64,
    pub endpoints: Vec<TransportEndpoint>,
}

impl DiscoveredPeer {
    pub fn best_endpoint(&self) -> Option<&TransportEndpoint> {
        self.endpoints.iter().min_by_key(|e| (e.kind, std::cmp::Reverse(e.signal_quality)))
    }
}

#[derive(Debug, Default)]
pub struct PeerRegistry {
    peers: HashMap<[u8; 16], DiscoveredPeer>,
}

impl PeerRegistry {
    pub fn upsert_endpoint(&mut self, incoming: DiscoveredPeer) {
        if let Some(existing) = self.peers.get_mut(&incoming.device_id) {
            existing.last_seen_ms = existing.last_seen_ms.max(incoming.last_seen_ms);
            if !incoming.device_name.is_empty() {
                existing.device_name = incoming.device_name;
            }
            if !incoming.device_model.is_empty() {
                existing.device_model = incoming.device_model;
            }
            if incoming.ed25519_pubkey.is_some() {
                existing.ed25519_pubkey = incoming.ed25519_pubkey;
            }
            existing.transport_mask |= incoming.transport_mask;
            for ep in incoming.endpoints {
                if let Some(slot) = existing.endpoints.iter_mut().find(|e| {
                    e.kind == ep.kind && e.addr == ep.addr && e.ble_identifier == ep.ble_identifier
                }) {
                    slot.signal_quality = ep.signal_quality;
                } else {
                    existing.endpoints.push(ep);
                }
            }
        } else {
            self.peers.insert(incoming.device_id, incoming);
        }
    }

    pub fn prune_stale(&mut self, now_ms: u64, ttl_ms: u64) {
        self.peers.retain(|_, peer| now_ms.saturating_sub(peer.last_seen_ms) <= ttl_ms);
    }

    pub fn list(&self) -> Vec<DiscoveredPeer> {
        let mut all: Vec<DiscoveredPeer> = self.peers.values().cloned().collect();
        all.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms));
        all
    }

    pub fn get(&self, device_id: &[u8; 16]) -> Option<&DiscoveredPeer> {
        self.peers.get(device_id)
    }

    pub fn remove(&mut self, device_id: &[u8; 16]) -> Option<DiscoveredPeer> {
        self.peers.remove(device_id)
    }

    pub fn find_verified_by_endpoint(&self, addr: SocketAddr) -> Option<&DiscoveredPeer> {
        self.peers.values().find(|p| {
            p.ed25519_pubkey.is_some() && p.endpoints.iter().any(|ep| ep.addr == Some(addr))
        })
    }

    pub fn remove_synthetic_matching_addr(&mut self, addr: SocketAddr, keep_device_id: &[u8; 16]) -> Vec<[u8; 16]> {
        let to_remove: Vec<[u8; 16]> = self
            .peers
            .iter()
            .filter(|(id, p)| {
                *id != keep_device_id
                    && p.ed25519_pubkey.is_none()
                    && p.endpoints.iter().any(|ep| ep.addr == Some(addr))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &to_remove {
            self.peers.remove(id);
        }
        to_remove
    }

    pub fn remove_synthetic_matching_ip(&mut self, ip: IpAddr, keep_device_id: &[u8; 16]) -> Vec<[u8; 16]> {
        let to_remove: Vec<[u8; 16]> = self
            .peers
            .iter()
            .filter(|(id, p)| {
                *id != keep_device_id
                    && p.ed25519_pubkey.is_none()
                    && p.endpoints.iter().any(|ep| ep.addr.map(|a| a.ip()) == Some(ip))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &to_remove {
            self.peers.remove(id);
        }
        to_remove
    }

    pub fn find_by_ble_identifier(&self, ble_id: &str) -> Option<&DiscoveredPeer> {
        self.peers
            .values()
            .find(|p| p.endpoints.iter().any(|ep| ep.ble_identifier.as_deref() == Some(ble_id)))
    }
}
