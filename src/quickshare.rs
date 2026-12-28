use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use mdns_sd::{ServiceDaemon, ServiceEvent};

use crate::error::{Result, SmartShareError};

/// Official Google Nearby Connections / Quick Share LAN mDNS service type.
pub const QUICKSHARE_MDNS_SERVICE_TYPE: &str = "_FC9F5ED42C8A._tcp.local.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuickShareDeviceType {
    Unknown = 0,
    Phone = 1,
    Tablet = 2,
    Laptop = 3,
}

impl From<u8> for QuickShareDeviceType {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Phone,
            2 => Self::Tablet,
            3 => Self::Laptop,
            _ => Self::Unknown,
        }
    }
}

/// Decoded Nearby Connections EndpointInfo used in Quick Share mDNS TXT (`n`) & instance names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickShareEndpointInfo {
    pub version: u8,
    pub visible: bool,
    pub device_type: QuickShareDeviceType,
    pub device_name: String,
    pub endpoint_id: [u8; 4],
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct QuickSharePeer {
    pub fullname: String,
    pub device_name: String,
    pub device_type: String,
    pub visible: bool,
    pub addrs: Vec<SocketAddr>,
}

/// Passive mDNS scanner for nearby Android Quick Share devices (`_FC9F5ED42C8A._tcp.local.`).
pub struct QuickShareDiscovery {
    daemon: ServiceDaemon,
    peers: Arc<Mutex<HashMap<String, QuickSharePeer>>>,
}

impl QuickShareDiscovery {
    pub fn start() -> Result<Self> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| SmartShareError::Discovery(format!("Quick Share mDNS init: {e}")))?;
        let rx = daemon
            .browse(QUICKSHARE_MDNS_SERVICE_TYPE)
            .map_err(|e| SmartShareError::Discovery(format!("Quick Share browse: {e}")))?;

        let peers = Arc::new(Mutex::new(HashMap::new()));
        let peers_bg = Arc::clone(&peers);
        tokio::spawn(async move {
            while let Ok(ev) = rx.recv_async().await {
                match ev {
                    ServiceEvent::ServiceResolved(info) => {
                        let Some(encoded_n) = info.get_property_val_str("n") else {
                            continue;
                        };
                        let Ok(ep) = QuickShareEndpointInfo::decode_base64(encoded_n) else {
                            continue;
                        };
                        let port = info.get_port();
                        let addrs: Vec<SocketAddr> = info
                            .get_addresses()
                            .iter()
                            .map(|ip| SocketAddr::new(*ip, port))
                            .collect();
                        if addrs.is_empty() {
                            continue;
                        }
                        let fullname = info.get_fullname().to_string();
                        let peer = QuickSharePeer {
                            fullname: fullname.clone(),
                            device_name: ep.device_name,
                            device_type: format!("{:?}", ep.device_type),
                            visible: ep.visible,
                            addrs,
                        };
                        peers_bg.lock().unwrap().insert(fullname, peer);
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        peers_bg.lock().unwrap().remove(&fullname);
                    }
                    _ => {}
                }
            }
        });

        Ok(Self { daemon, peers })
    }

    pub fn current_peers(&self) -> Vec<QuickSharePeer> {
        self.peers.lock().unwrap().values().cloned().collect()
    }

    pub fn shutdown(&self) {
        let _ = self.daemon.shutdown();
    }
}

impl QuickShareEndpointInfo {
    /// Encodes the Quick Share EndpointInfo binary payload (flags + 16-byte reserved/account + len + name).
    pub fn encode_bytes(&self) -> Result<Vec<u8>> {
        let name_bytes = self.device_name.as_bytes();
        if name_bytes.len() > u8::MAX as usize {
            return Err(SmartShareError::Protocol(
                "Quick Share device name exceeds 255 UTF-8 bytes".into(),
            ));
        }

        // Byte 0: [version:3 bits][visibility:1 bit][device_type:3 bits][reserved:1 bit]
        let ver_bits = (self.version & 0x07) << 5;
        let vis_bit = if self.visible { 0u8 } else { 1u8 << 4 };
        let type_bits = ((self.device_type as u8) & 0x07) << 1;
        let header = ver_bits | vis_bit | type_bits;

        let mut out = Vec::with_capacity(18 + name_bytes.len());
        out.push(header);
        // 16 zero bytes (salt/account hash fields when unauthenticated / everyone mode).
        out.extend_from_slice(&[0u8; 16]);
        out.push(name_bytes.len() as u8);
        out.extend_from_slice(name_bytes);
        Ok(out)
    }

    pub fn encode_base64(&self) -> Result<String> {
        Ok(URL_SAFE_NO_PAD.encode(self.encode_bytes()?))
    }

    pub fn decode_base64(encoded: &str) -> Result<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| SmartShareError::Protocol(format!("Bad Quick Share base64: {e}")))?;
        Self::decode_bytes(&raw)
    }

    pub fn decode_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() < 18 {
            return Err(SmartShareError::Protocol(format!(
                "Quick Share EndpointInfo too short ({} bytes)",
                raw.len()
            )));
        }
        let header = raw[0];
        let version = (header >> 5) & 0x07;
        let visible = ((header >> 4) & 0x01) == 0;
        let device_type = QuickShareDeviceType::from((header >> 1) & 0x07);
        let name_len = raw[17] as usize;
        if raw.len() < 18 + name_len {
            return Err(SmartShareError::Protocol(
                "Quick Share EndpointInfo truncated device name".into(),
            ));
        }
        let device_name = String::from_utf8_lossy(&raw[18..18 + name_len]).into_owned();
        Ok(Self {
            version,
            visible,
            device_type,
            device_name,
            endpoint_id: [0u8; 4],
        })
    }

    /// Encodes the mDNS instance name: [PCP=0x23][4-byte endpoint_id][3-byte service_id_hash][0][0] base64url.
    pub fn encode_mdns_instance_name(endpoint_id: [u8; 4]) -> String {
        let mut buf = Vec::with_capacity(10);
        buf.push(0x23); // PCP::P2P_POINT_TO_POINT
        buf.extend_from_slice(&endpoint_id);
        // SHA-256 prefix for Nearby Share service ID "NearbySharing" = [0xFC, 0x9F, 0x5E]
        buf.extend_from_slice(&[0xFC, 0x9F, 0x5E]);
        buf.extend_from_slice(&[0x00, 0x00]);
        URL_SAFE_NO_PAD.encode(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quickshare_endpoint_info_roundtrip() {
        let info = QuickShareEndpointInfo {
            version: 0,
            visible: true,
            device_type: QuickShareDeviceType::Laptop,
            device_name: "Adox Pond".into(),
            endpoint_id: *b"SMRT",
        };
        let encoded = info.encode_base64().unwrap();
        let decoded = QuickShareEndpointInfo::decode_base64(&encoded).unwrap();
        assert_eq!(decoded.device_name, "Adox Pond");
        assert_eq!(decoded.device_type, QuickShareDeviceType::Laptop);
        assert!(decoded.visible);

        let instance = QuickShareEndpointInfo::encode_mdns_instance_name(info.endpoint_id);
        assert!(!instance.is_empty());
        assert!(!instance.contains('='));
    }
}
