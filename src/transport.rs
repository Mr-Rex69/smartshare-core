use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use std::time::Duration;

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use quinn::{crypto::rustls::QuicClientConfig, crypto::rustls::QuicServerConfig, Endpoint, TransportConfig};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::{debug, warn};

use crate::error::{Result, SmartShareError};
use crate::identity::DeviceIdentity;

pub const MDNS_SERVICE_TYPE: &str = "_smartshare._udp.local.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub fingerprint: String,
    pub addrs: Vec<SocketAddr>,
    pub transport: String,
}

/// Pluggable discovery backend (mDNS now; BLE / Wi-Fi Direct / WAN relay later).
pub trait DiscoveryBackend: Send + Sync {
    fn subscribe(&self) -> broadcast::Receiver<DiscoveredPeer>;
    fn current_peers(&self) -> Vec<DiscoveredPeer>;
    fn shutdown(&self);
}

pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
    fullname: String,
    peers: Arc<Mutex<HashMap<String, DiscoveredPeer>>>,
    tx: broadcast::Sender<DiscoveredPeer>,
}

impl MdnsDiscovery {
    pub fn start(
        device_id: &str,
        device_name: &str,
        os: &str,
        fingerprint: &str,
        port: u16,
    ) -> Result<Self> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| SmartShareError::Discovery(format!("mDNS init failed: {e}")))?;

        let instance = format!("smartshare-{device_id}");
        let host = format!("{device_id}.local.");
        let mut props = HashMap::new();
        props.insert("id".to_string(), device_id.to_string());
        props.insert("name".to_string(), device_name.to_string());
        props.insert("os".to_string(), os.to_string());
        props.insert("fp".to_string(), fingerprint.to_string());
        props.insert("ver".to_string(), "1".to_string());

        let service = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance,
            &host,
            "",
            port,
            props,
        )
        .map_err(|e| SmartShareError::Discovery(format!("ServiceInfo error: {e}")))?
        .enable_addr_auto();

        let fullname = service.get_fullname().to_string();
        daemon
            .register(service)
            .map_err(|e| SmartShareError::Discovery(format!("mDNS register failed: {e}")))?;

        let receiver = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| SmartShareError::Discovery(format!("mDNS browse failed: {e}")))?;

        let (tx, _) = broadcast::channel(64);
        let peers = Arc::new(Mutex::new(HashMap::new()));
        let self_id = device_id.to_string();
        let peers_bg = Arc::clone(&peers);
        let tx_bg = tx.clone();

        tokio::spawn(async move {
            while let Ok(event) = receiver.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        let Some(peer_id) = info.get_property_val_str("id").map(str::to_string)
                        else {
                            continue;
                        };
                        if peer_id == self_id {
                            continue;
                        }
                        let name = info
                            .get_property_val_str("name")
                            .unwrap_or("Unknown")
                            .to_string();
                        let os = info
                            .get_property_val_str("os")
                            .unwrap_or("unknown")
                            .to_string();
                        let fp = info
                            .get_property_val_str("fp")
                            .unwrap_or("")
                            .to_string();
                        let port = info.get_port();
                        let addrs: Vec<SocketAddr> = info
                            .get_addresses()
                            .iter()
                            .filter(|ip| match ip {
                                IpAddr::V4(v4) => !v4.is_loopback(),
                                IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unicast_link_local(),
                            })
                            .map(|ip| SocketAddr::new(*ip, port))
                            .collect();
                        if addrs.is_empty() || fp.is_empty() {
                            continue;
                        }
                        let peer = DiscoveredPeer {
                            device_id: peer_id.clone(),
                            name,
                            os,
                            fingerprint: fp,
                            addrs,
                            transport: "mdns-lan".into(),
                        };
                        debug!(peer = %peer.name, id = %peer.device_id, "mDNS peer resolved");
                        peers_bg.lock().unwrap().insert(peer_id, peer.clone());
                        let _ = tx_bg.send(peer);
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        let mut guard = peers_bg.lock().unwrap();
                        guard.retain(|id, _| !fullname.contains(id));
                    }
                    _ => {}
                }
            }
        });

        Ok(Self {
            daemon,
            fullname,
            peers,
            tx,
        })
    }
}

impl DiscoveryBackend for MdnsDiscovery {
    fn subscribe(&self) -> broadcast::Receiver<DiscoveredPeer> {
        self.tx.subscribe()
    }

    fn current_peers(&self) -> Vec<DiscoveredPeer> {
        self.peers.lock().unwrap().values().cloned().collect()
    }

    fn shutdown(&self) {
        if let Err(e) = self.daemon.unregister(&self.fullname) {
            warn!("mDNS unregister failed: {e}");
        }
        let _ = self.daemon.shutdown();
    }
}

fn build_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    // BBR resists isolated 2.4 GHz Wi-Fi packet loss without halving congestion window.
    cfg.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    cfg.initial_rtt(Duration::from_millis(12));
    cfg.stream_receive_window((4 * 1024 * 1024u32).into());
    cfg.receive_window((16 * 1024 * 1024u32).into());
    cfg.send_window(16 * 1024 * 1024);
    cfg.enable_segmentation_offload(true);
    // Keep NAT/Wi-Fi router ARP & forwarding state warm and evict dead peers quickly.
    cfg.keep_alive_interval(Some(Duration::from_secs(5)));
    if let Ok(idle) = Duration::from_secs(20).try_into() {
        cfg.max_idle_timeout(Some(idle));
    }
    Arc::new(cfg)
}

pub fn create_quic_endpoint(identity: &DeviceIdentity, bind_addr: SocketAddr) -> Result<Endpoint> {
    let server_tls = identity.build_server_config()?;
    let quic_server = QuicServerConfig::try_from(server_tls)
        .map_err(|e| SmartShareError::Quic(e.to_string()))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
    server_cfg.transport_config(build_transport_config());

    let endpoint = Endpoint::server(server_cfg, bind_addr)
        .map_err(|e| SmartShareError::Quic(format!("bind {bind_addr} failed: {e}")))?;
    Ok(endpoint)
}

pub async fn connect_quic(
    endpoint: &Endpoint,
    identity: &DeviceIdentity,
    addr: SocketAddr,
    expected_fingerprint: Option<String>,
) -> Result<quinn::Connection> {
    let client_tls = identity.build_client_config(expected_fingerprint)?;
    let quic_client = QuicClientConfig::try_from(client_tls)
        .map_err(|e| SmartShareError::Quic(e.to_string()))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(build_transport_config());

    let connecting = endpoint
        .connect_with(client_cfg, addr, "smartshare.local")
        .map_err(|e| SmartShareError::Quic(e.to_string()))?;
    let conn = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .map_err(|_| SmartShareError::Quic(format!("QUIC connect to {addr} timed out")))?
        .map_err(|e| SmartShareError::Quic(e.to_string()))?;
    Ok(conn)
}
