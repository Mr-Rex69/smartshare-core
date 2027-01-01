use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
                        let local_v4 = local_primary_ipv4();
                        let mut addrs: Vec<SocketAddr> = info
                            .get_addresses()
                            .iter()
                            .filter(|ip| is_routable_lan_ip(ip))
                            .map(|ip| SocketAddr::new(*ip, port))
                            .collect();
                        addrs.sort_by_key(|a| addr_priority(&a.ip(), local_v4));
                        addrs.dedup();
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

/// Returns true if an IP is usable for LAN peer-to-peer communication.
pub fn is_routable_lan_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local(),
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
                && !v6.is_multicast()
        }
    }
}

/// Queries the OS routing table for the primary outbound LAN IPv4 (no packets sent).
pub fn local_primary_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("10.255.255.254:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_loopback() => Some(v4),
        _ => None,
    }
}

/// Scores candidate IPs so real LAN subnets beat Docker/virtual bridge interfaces (`172.16.0.0/12`).
pub fn addr_priority(ip: &IpAddr, local_v4: Option<Ipv4Addr>) -> u8 {
    match ip {
        IpAddr::V4(v4) => {
            if let Some(lv4) = local_v4 {
                let lo = lv4.octets();
                let o = v4.octets();
                if o[0] == lo[0] && o[1] == lo[1] && o[2] == lo[2] {
                    return 0;
                }
                if o[0] == lo[0] && o[1] == lo[1] {
                    return 1;
                }
            }
            let o = v4.octets();
            if o[0] == 192 && o[1] == 168 {
                2
            } else if o[0] == 10 {
                3
            } else if o[0] == 172 && (16..=31).contains(&o[1]) {
                // Deprioritize common Docker/VM bridge ranges unless they match local_v4 above.
                5
            } else {
                4
            }
        }
        IpAddr::V6(_) => 6,
    }
}

pub async fn connect_quic(
    endpoint: &Endpoint,
    identity: &DeviceIdentity,
    addr: SocketAddr,
    expected_fingerprint: Option<String>,
) -> Result<quinn::Connection> {
    connect_quic_with_timeout(endpoint, identity, addr, expected_fingerprint, Duration::from_secs(5)).await
}

pub async fn connect_quic_with_timeout(
    endpoint: &Endpoint,
    identity: &DeviceIdentity,
    addr: SocketAddr,
    expected_fingerprint: Option<String>,
    timeout: Duration,
) -> Result<quinn::Connection> {
    let client_tls = identity.build_client_config(expected_fingerprint)?;
    let quic_client = QuicClientConfig::try_from(client_tls)
        .map_err(|e| SmartShareError::Quic(e.to_string()))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(build_transport_config());

    let connecting = endpoint
        .connect_with(client_cfg, addr, "smartshare.local")
        .map_err(|e| SmartShareError::Quic(e.to_string()))?;
    let conn = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| SmartShareError::Quic(format!("QUIC connect to {addr} timed out")))?
        .map_err(|e| SmartShareError::Quic(e.to_string()))?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_priority_prefers_lan_over_docker_bridges() {
        let local = Some(Ipv4Addr::new(192, 168, 10, 50));
        let mut ips: Vec<IpAddr> = vec![
            "fe80::1".parse().unwrap(),
            "172.17.0.1".parse().unwrap(),
            "172.18.0.1".parse().unwrap(),
            "192.168.10.20".parse().unwrap(),
        ];
        ips.retain(is_routable_lan_ip);
        ips.sort_by_key(|ip| addr_priority(ip, local));
        assert_eq!(ips[0], "192.168.10.20".parse::<IpAddr>().unwrap());
        assert!(!ips.contains(&"fe80::1".parse::<IpAddr>().unwrap()));
    }
}
