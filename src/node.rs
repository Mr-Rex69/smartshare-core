use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use quinn::{Endpoint, RecvStream, SendStream};
use tokio::sync::{broadcast, oneshot, Notify, RwLock};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::clipboard::{ClipboardPayload, EchoGuard};
use crate::error::{Result, SmartShareError};
use crate::identity::{
    device_id_from_fingerprint, peer_cert_fingerprint, sas_code, DeviceIdentity, PairingUri,
};
use crate::otp::extract_otp;
use crate::protocol::{
    read_json_frame, write_json_frame, AppEntry, AppIconEntry, AppStreamRole, CallActionKind,
    CallState, ControlMessage, DeviceInfo, MediaAction, NotificationActionKind, RecentAppEntry,
    StreamPrelude, TransferStreamAck, TransferStreamHeader, PROTOCOL_VERSION,
};
use crate::store::{DeviceStore, PairedDevice};
use crate::transfer::{
    collect_local_items, existing_staged_offset, receive_stream_to_disk, stream_file_to_writer,
    TransferProgress,
};
use crate::transport::{
    addr_priority, connect_quic, connect_quic_with_timeout, create_quic_endpoint,
    local_primary_ipv4, DiscoveredPeer, DiscoveryBackend, MdnsDiscovery,
};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const CONTROL_RPC_TIMEOUT: Duration = Duration::from_secs(3);

fn tunnel_priority_for_seq(seq: u64) -> i32 {
    match seq {
        0 => 0,
        1 => 5,
        _ => 10,
    }
}

#[derive(Debug, Clone)]
pub enum NodeEvent {
    PeerDiscovered(DiscoveredPeer),
    Paired {
        device: PairedDevice,
        sas_code: String,
    },
    PairingRequested {
        device: DeviceInfo,
        fingerprint: String,
        sas_code: String,
    },
    ClipboardReceived {
        from_device_id: String,
        from_name: String,
        payload: ClipboardPayload,
    },
    TransferOffered {
        transfer_id: String,
        from_device_id: String,
        from_name: String,
        file_count: usize,
        total_bytes: u64,
        auto_accepted: bool,
    },
    TransferProgress(TransferProgress),
    FileReceived {
        transfer_id: String,
        from_device_id: String,
        relative_path: String,
        saved_path: PathBuf,
        size: u64,
    },
    TransferCompleted {
        transfer_id: String,
        file_count: usize,
        total_bytes: u64,
    },
    HandoffUrlReceived {
        from_device_id: String,
        from_name: String,
        url: String,
        title: Option<String>,
    },
    NotificationReceived {
        from_device_id: String,
        from_name: String,
        id: String,
        package_name: Option<String>,
        app_name: String,
        title: String,
        body: String,
        otp_code: Option<String>,
        can_reply: bool,
        timestamp_ms: i64,
    },
    NotificationActionReceived {
        from_device_id: String,
        id: String,
        action: NotificationActionKind,
    },
    MediaControlReceived {
        from_device_id: String,
        action: MediaAction,
    },
    RingRequested {
        from_device_id: String,
        from_name: String,
        active: bool,
    },
    BatteryStatusReceived {
        from_device_id: String,
        from_name: String,
        level: u8,
        charging: bool,
        timestamp_ms: i64,
    },
    AppListRequested {
        from_device_id: String,
    },
    AppIconsRequested {
        request_id: String,
        from_device_id: String,
        packages: Vec<String>,
        size_px: u32,
    },
    RecentAppsRequested {
        from_device_id: String,
    },
    LaunchAppOnDisplayRequested {
        from_device_id: String,
        package_name: String,
        display_id: u32,
    },
    CallEventReceived {
        from_device_id: String,
        from_name: String,
        state: CallState,
        caller_name: String,
        caller_number: String,
        timestamp_ms: i64,
    },
    CallActionReceived {
        from_device_id: String,
        action: CallActionKind,
    },
    AppStreamRequested {
        session_id: String,
        from_device_id: String,
        package_name: Option<String>,
        width: u32,
        height: u32,
        dpi: u32,
        audio: bool,
    },
    AppStreamStopped {
        session_id: String,
        from_device_id: String,
    },
    LaunchScrcpyRequested {
        session_id: String,
        from_device_id: String,
        args: String,
    },
    StopScrcpyRequested {
        session_id: String,
        from_device_id: String,
    },
    SocketTunnelRequested {
        tunnel_id: String,
        from_device_id: String,
        socket_name: String,
    },
    Error(String),
}

pub struct NodeConfig {
    pub config_dir: PathBuf,
    pub device_name: Option<String>,
    pub os: String,
    pub bind_addr: SocketAddr,
    pub receive_dir: Option<PathBuf>,
    pub enable_mdns: bool,
    /// If true, incoming PairRequest from unknown devices is auto-accepted when SAS matches.
    pub accept_incoming_pairs: bool,
}

impl NodeConfig {
    pub fn desktop_default() -> Self {
        Self {
            config_dir: DeviceStore::default_config_dir(),
            device_name: None,
            os: std::env::consts::OS.to_string(),
            bind_addr: "0.0.0.0:49200".parse().unwrap(),
            receive_dir: None,
            enable_mdns: true,
            accept_incoming_pairs: false,
        }
    }
}

struct PendingTransfer {
    files: HashMap<usize, (String, u64, String)>, // index -> (rel_path, size, sha256)
    from_device_id: String,
    from_peer_fp: String,
}

#[derive(Clone)]
pub struct SmartShareNode {
    identity: Arc<DeviceIdentity>,
    store: Arc<RwLock<DeviceStore>>,
    endpoint: Endpoint,
    events: broadcast::Sender<NodeEvent>,
    echo_guard: Arc<Mutex<EchoGuard>>,
    mdns: Arc<Mutex<Option<MdnsDiscovery>>>,
    pending_transfers: Arc<RwLock<HashMap<String, PendingTransfer>>>,
    pending_pair_approvals: Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>,
    pending_transfer_approvals: Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>,
    local_apps: Arc<RwLock<Vec<AppEntry>>>,
    local_recent_apps: Arc<RwLock<Vec<RecentAppEntry>>>,
    recent_apps_waiters: Arc<Mutex<Vec<oneshot::Sender<Vec<RecentAppEntry>>>>>,
    app_icons_waiters: Arc<Mutex<HashMap<String, oneshot::Sender<Vec<AppIconEntry>>>>>,
    incoming_app_streams: Arc<Mutex<HashMap<(String, String), (SendStream, RecvStream)>>>,
    app_stream_waiters: Arc<Mutex<HashMap<(String, String), oneshot::Sender<(SendStream, RecvStream)>>>>,
    incoming_tunnels: Arc<Mutex<HashMap<String, (SendStream, RecvStream)>>>,
    tunnel_waiters: Arc<Mutex<HashMap<String, oneshot::Sender<(SendStream, RecvStream)>>>>,
    tunnel_seq_next: Arc<Mutex<HashMap<(String, String), u64>>>,
    tunnel_seq_notify: Arc<Notify>,
    conn_pool: Arc<RwLock<HashMap<String, quinn::Connection>>>,
    accept_incoming_pairs: Arc<Mutex<bool>>,
    local_addr: SocketAddr,
}

impl SmartShareNode {
    pub async fn start(config: NodeConfig) -> Result<Self> {
        let (store, identity) = DeviceStore::load_or_create(
            &config.config_dir,
            config.device_name,
            config.os,
            config.bind_addr.port(),
            config.receive_dir,
        )?;
        let endpoint = create_quic_endpoint(&identity, config.bind_addr)?;
        let local_addr = endpoint.local_addr()?;

        let (events, _) = broadcast::channel(256);

        let mdns = if config.enable_mdns {
            let st = &store.state;
            match MdnsDiscovery::start(
                &identity.device_id,
                &st.device_name,
                &st.os,
                &identity.fingerprint,
                local_addr.port(),
            ) {
                Ok(m) => {
                    let mut rx = m.subscribe();
                    let ev = events.clone();
                    tokio::spawn(async move {
                        while let Ok(peer) = rx.recv().await {
                            let _ = ev.send(NodeEvent::PeerDiscovered(peer));
                        }
                    });
                    Some(m)
                }
                Err(e) => {
                    warn!("mDNS unavailable (continuing without LAN broadcast): {e}");
                    None
                }
            }
        } else {
            None
        };

        let node = Self {
            identity: Arc::new(identity),
            store: Arc::new(RwLock::new(store)),
            endpoint,
            events,
            echo_guard: Arc::new(Mutex::new(EchoGuard::default())),
            mdns: Arc::new(Mutex::new(mdns)),
            pending_transfers: Arc::new(RwLock::new(HashMap::new())),
            pending_pair_approvals: Arc::new(Mutex::new(HashMap::new())),
            pending_transfer_approvals: Arc::new(Mutex::new(HashMap::new())),
            local_apps: Arc::new(RwLock::new(Vec::new())),
            local_recent_apps: Arc::new(RwLock::new(Vec::new())),
            recent_apps_waiters: Arc::new(Mutex::new(Vec::new())),
            app_icons_waiters: Arc::new(Mutex::new(HashMap::new())),
            incoming_app_streams: Arc::new(Mutex::new(HashMap::new())),
            app_stream_waiters: Arc::new(Mutex::new(HashMap::new())),
            incoming_tunnels: Arc::new(Mutex::new(HashMap::new())),
            tunnel_waiters: Arc::new(Mutex::new(HashMap::new())),
            tunnel_seq_next: Arc::new(Mutex::new(HashMap::new())),
            tunnel_seq_notify: Arc::new(Notify::new()),
            conn_pool: Arc::new(RwLock::new(HashMap::new())),
            accept_incoming_pairs: Arc::new(Mutex::new(config.accept_incoming_pairs)),
            local_addr,
        };

        node.spawn_accept_loop();
        info!(
            device_id = %node.identity.device_id,
            addr = %node.local_addr,
            "SmartShare node started"
        );
        Ok(node)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.events.subscribe()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    pub fn set_accept_incoming_pairs(&self, enabled: bool) {
        *self.accept_incoming_pairs.lock().unwrap() = enabled;
    }

    pub fn approve_pair(&self, device_id: &str, accept: bool) -> bool {
        if let Some(tx) = self.pending_pair_approvals.lock().unwrap().remove(device_id) {
            tx.send(accept).is_ok()
        } else {
            false
        }
    }

    pub fn approve_transfer(&self, transfer_id: &str, accept: bool) -> bool {
        if let Some(tx) = self
            .pending_transfer_approvals
            .lock()
            .unwrap()
            .remove(transfer_id)
        {
            tx.send(accept).is_ok()
        } else {
            false
        }
    }

    pub async fn set_local_apps(&self, apps: Vec<AppEntry>) {
        *self.local_apps.write().await = apps;
    }

    pub async fn set_local_recent_apps(&self, apps: Vec<RecentAppEntry>) {
        *self.local_recent_apps.write().await = apps.clone();
        let waiters: Vec<_> = self.recent_apps_waiters.lock().unwrap().drain(..).collect();
        for tx in waiters {
            let _ = tx.send(apps.clone());
        }
    }

    pub async fn device_info(&self) -> DeviceInfo {
        let store = self.store.read().await;
        DeviceInfo {
            device_id: self.identity.device_id.clone(),
            name: store.state.device_name.clone(),
            os: store.state.os.clone(),
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub async fn receive_dir(&self) -> PathBuf {
        self.store.read().await.state.receive_dir.clone()
    }

    pub async fn set_receive_dir(&self, dir: PathBuf) -> Result<()> {
        self.store.write().await.set_receive_dir(dir)
    }

    pub async fn pairing_uri(&self, advertise_addr: Option<SocketAddr>) -> PairingUri {
        let info = self.device_info().await;
        let addr = advertise_addr.unwrap_or_else(|| resolve_advertise_addr(self.local_addr));
        PairingUri {
            device_id: info.device_id,
            name: info.name,
            os: info.os,
            fingerprint: self.identity.fingerprint.clone(),
            addr,
        }
    }

    pub async fn paired_devices(&self) -> Vec<PairedDevice> {
        self.store
            .read()
            .await
            .state
            .paired_devices
            .values()
            .cloned()
            .collect()
    }

    pub async fn unpair(&self, device_id: &str) -> Result<bool> {
        self.conn_pool.write().await.remove(device_id);
        Ok(self.store.write().await.remove_paired(device_id)?.is_some())
    }

    pub fn discovered_peers(&self) -> Vec<DiscoveredPeer> {
        self.mdns
            .lock()
            .unwrap()
            .as_ref()
            .map(|m| m.current_peers())
            .unwrap_or_default()
    }

    pub fn mark_local_clipboard_seen(&self, sha256: &str) -> bool {
        self.echo_guard.lock().unwrap().should_broadcast(sha256)
    }

    /// Initiates pairing with a peer address (from QR URI or mDNS discovery).
    pub async fn pair_with(
        &self,
        addr: SocketAddr,
        expected_fingerprint: Option<String>,
    ) -> Result<(PairedDevice, String)> {
        let conn = connect_quic(&self.endpoint, &self.identity, addr, expected_fingerprint).await?;
        let peer_fp = peer_cert_fingerprint(&conn)?;
        let sas = sas_code(&self.identity.fingerprint, &peer_fp);

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| SmartShareError::Quic(e.to_string()))?;
        write_json_frame(&mut send, &StreamPrelude::Control).await?;
        write_json_frame(
            &mut send,
            &ControlMessage::PairRequest {
                device: self.device_info().await,
                sas_code: sas.clone(),
            },
        )
        .await?;

        let resp: ControlMessage = read_json_frame(&mut recv).await?;
        match resp {
            ControlMessage::PairResponse {
                accepted: true,
                device,
                ..
            } => {
                let now = Utc::now();
                let paired = PairedDevice {
                    device_id: device_id_from_fingerprint(&peer_fp),
                    name: device.name,
                    os: device.os,
                    fingerprint: peer_fp,
                    last_addr: Some(addr.to_string()),
                    paired_at: now,
                    last_seen_at: now,
                    auto_accept_files: true,
                    sync_clipboard: true,
                };
                self.store.write().await.upsert_paired(paired.clone())?;
                self.conn_pool
                    .write()
                    .await
                    .insert(paired.device_id.clone(), conn.clone());
                let _ = self.events.send(NodeEvent::Paired {
                    device: paired.clone(),
                    sas_code: sas.clone(),
                });
                Ok((paired, sas))
            }
            ControlMessage::PairResponse {
                accepted: false,
                reason,
                ..
            } => Err(SmartShareError::Rejected(
                reason.unwrap_or_else(|| "Pair request rejected".into()),
            )),
            other => Err(SmartShareError::Protocol(format!(
                "Unexpected pairing response: {other:?}"
            ))),
        }
    }

    async fn get_or_connect_paired(&self, device_id: &str) -> Result<quinn::Connection> {
        // Bind outside `if let` so the read guard is dropped before any `write().await` in Edition 2021.
        let cached = self.conn_pool.read().await.get(device_id).cloned();
        if let Some(conn) = cached {
            if conn.close_reason().is_none() {
                return Ok(conn);
            }
            self.conn_pool.write().await.remove(device_id);
        }
        let (addrs, fp) = self.resolve_paired_addrs(device_id).await?;
        let per_attempt = if addrs.len() > 1 {
            Duration::from_millis(2500)
        } else {
            Duration::from_secs(5)
        };
        let mut last_err = SmartShareError::NotFound(format!("No reachable address for {device_id}"));
        for addr in addrs {
            match connect_quic_with_timeout(&self.endpoint, &self.identity, addr, Some(fp.clone()), per_attempt).await {
                Ok(conn) => {
                    self.conn_pool
                        .write()
                        .await
                        .insert(device_id.to_string(), conn.clone());
                    return Ok(conn);
                }
                Err(e) => {
                    debug!(%addr, "Candidate connect failed: {e}");
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    async fn ping_conn(&self, conn: &quinn::Connection, timeout: Duration) -> Result<()> {
        tokio::time::timeout(timeout, async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| SmartShareError::Quic(e.to_string()))?;
            write_json_frame(&mut send, &StreamPrelude::Control).await?;
            write_json_frame(&mut send, &ControlMessage::Ping { nonce: 7 }).await?;
            let _ = send.finish();
            let _: ControlMessage = read_json_frame(&mut recv).await?;
            Ok::<_, SmartShareError>(())
        })
        .await
        .map_err(|_| SmartShareError::Quic("Connection health check timed out".into()))?
    }

    /// Probes whether a paired device is currently reachable over QUIC within `timeout`.
    /// Checks a pooled connection first, then falls back to candidate addresses without retries.
    pub async fn ping_paired(&self, device_id: &str, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        let cached = self.conn_pool.read().await.get(device_id).cloned();
        if let Some(conn) = cached {
            if conn.close_reason().is_none() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !remaining.is_zero() && self.ping_conn(&conn, remaining).await.is_ok() {
                    return Ok(());
                }
            }
            self.conn_pool.write().await.remove(device_id);
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SmartShareError::Quic("Reachability probe timed out".into()));
        }

        let (addrs, fp) = self.resolve_paired_addrs(device_id).await?;
        let per_addr_cap = if addrs.len() > 1 {
            Duration::from_millis((timeout.as_millis() as u64 / addrs.len() as u64).max(350))
        } else {
            remaining
        };

        let mut last_err =
            SmartShareError::NotFound(format!("No reachable address for {device_id}"));
        for addr in addrs {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let budget = left.min(per_addr_cap);
            match connect_quic_with_timeout(
                &self.endpoint,
                &self.identity,
                addr,
                Some(fp.clone()),
                budget,
            )
            .await
            {
                Ok(conn) => {
                    let ping_left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if !ping_left.is_zero() && self.ping_conn(&conn, ping_left).await.is_ok() {
                        self.conn_pool
                            .write()
                            .await
                            .insert(device_id.to_string(), conn);
                        return Ok(());
                    }
                    last_err = SmartShareError::Quic(format!("Ping to {addr} timed out"));
                }
                Err(e) => {
                    debug!(%addr, "Reachability probe connect failed: {e}");
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    pub fn fulfill_app_icons(&self, request_id: &str, icons: Vec<AppIconEntry>) {
        if let Some(tx) = self.app_icons_waiters.lock().unwrap().remove(request_id) {
            let _ = tx.send(icons);
        }
    }

    async fn send_control_and_ack(
        &self,
        device_id: &str,
        msg: ControlMessage,
    ) -> Result<ControlMessage> {
        self.send_control_and_ack_timeout(device_id, msg, CONTROL_RPC_TIMEOUT)
            .await
    }

    async fn send_control_and_ack_timeout(
        &self,
        device_id: &str,
        msg: ControlMessage,
        timeout: Duration,
    ) -> Result<ControlMessage> {
        let mut last_err = SmartShareError::Quic("Control RPC failed".into());
        for _attempt in 0..2 {
            let conn = self.get_or_connect_paired(device_id).await?;
            let rpc = async {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| SmartShareError::Quic(e.to_string()))?;
                write_json_frame(&mut send, &StreamPrelude::Control).await?;
                write_json_frame(&mut send, &msg).await?;
                let _ = send.finish();
                read_json_frame(&mut recv).await
            };
            match tokio::time::timeout(timeout, rpc).await {
                Ok(Ok(ack)) => return Ok(ack),
                Ok(Err(e)) => {
                    last_err = e;
                }
                Err(_) => {
                    last_err = SmartShareError::Quic("Control RPC timed out; reconnecting".into());
                }
            }
            self.conn_pool.write().await.remove(device_id);
        }
        Err(last_err)
    }

    /// Sends a clipboard update to a paired device (text or image) and waits for delivery ack.
    pub async fn send_clipboard(
        &self,
        device_id: &str,
        payload: ClipboardPayload,
    ) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::ClipboardUpdate { payload })
            .await?;
        Ok(())
    }

    pub async fn send_handoff_url(
        &self,
        device_id: &str,
        url: String,
        title: Option<String>,
    ) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::HandoffUrl { url, title })
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_notification(
        &self,
        device_id: &str,
        id: String,
        package_name: Option<String>,
        app_name: String,
        title: String,
        body: String,
        can_reply: bool,
    ) -> Result<()> {
        let otp_code = extract_otp(&title, &body);
        let msg = ControlMessage::NotificationPush {
            id,
            package_name,
            app_name,
            title,
            body,
            otp_code,
            can_reply,
            timestamp_ms: Utc::now().timestamp_millis(),
        };
        let _ = self.send_control_and_ack(device_id, msg).await?;
        Ok(())
    }

    pub async fn send_notification_action(
        &self,
        device_id: &str,
        id: String,
        action: NotificationActionKind,
    ) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::NotificationAction { id, action })
            .await?;
        Ok(())
    }

    pub async fn send_media_control(&self, device_id: &str, action: MediaAction) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::MediaControl { action })
            .await?;
        Ok(())
    }

    pub async fn send_ring(&self, device_id: &str, active: bool) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::RingDevice { active })
            .await?;
        Ok(())
    }

    pub async fn send_battery_status(
        &self,
        device_id: &str,
        level: u8,
        charging: bool,
    ) -> Result<()> {
        let _ = self
            .send_control_and_ack(
                device_id,
                ControlMessage::BatteryStatus {
                    level: level.min(100),
                    charging,
                    timestamp_ms: Utc::now().timestamp_millis(),
                },
            )
            .await?;
        Ok(())
    }

    pub async fn request_app_list(&self, device_id: &str) -> Result<Vec<AppEntry>> {
        match self
            .send_control_and_ack(device_id, ControlMessage::AppListRequest)
            .await?
        {
            ControlMessage::AppListResponse { apps } => Ok(apps),
            other => Err(SmartShareError::Protocol(format!(
                "Expected AppListResponse, got {other:?}"
            ))),
        }
    }

    pub async fn request_app_icons(
        &self,
        device_id: &str,
        packages: Vec<String>,
        size_px: u32,
    ) -> Result<Vec<AppIconEntry>> {
        if packages.is_empty() {
            return Ok(Vec::new());
        }
        let request_id = Uuid::new_v4().to_string();
        match self
            .send_control_and_ack_timeout(
                device_id,
                ControlMessage::AppIconsRequest {
                    request_id,
                    packages,
                    size_px: size_px.clamp(48, 192),
                },
                Duration::from_secs(8),
            )
            .await?
        {
            ControlMessage::AppIconsResponse { icons } => Ok(icons),
            other => Err(SmartShareError::Protocol(format!(
                "Expected AppIconsResponse, got {other:?}"
            ))),
        }
    }

    pub async fn request_recent_apps(&self, device_id: &str) -> Result<Vec<RecentAppEntry>> {
        match self
            .send_control_and_ack(device_id, ControlMessage::RecentAppsRequest)
            .await?
        {
            ControlMessage::RecentAppsResponse { apps } => Ok(apps),
            other => Err(SmartShareError::Protocol(format!(
                "Expected RecentAppsResponse, got {other:?}"
            ))),
        }
    }

    pub async fn send_launch_on_display(
        &self,
        device_id: &str,
        package_name: String,
        display_id: u32,
    ) -> Result<()> {
        let _ = self
            .send_control_and_ack(
                device_id,
                ControlMessage::LaunchAppOnDisplay {
                    package_name,
                    display_id,
                },
            )
            .await?;
        Ok(())
    }

    pub async fn send_call_event(
        &self,
        device_id: &str,
        state: CallState,
        caller_name: String,
        caller_number: String,
        timestamp_ms: i64,
    ) -> Result<()> {
        let _ = self
            .send_control_and_ack(
                device_id,
                ControlMessage::CallEvent {
                    state,
                    caller_name,
                    caller_number,
                    timestamp_ms,
                },
            )
            .await?;
        Ok(())
    }

    pub async fn send_call_action(&self, device_id: &str, action: CallActionKind) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::CallAction { action })
            .await?;
        Ok(())
    }

    /// Requests a Chromebook-style App Stream (or full-screen mirror if `package_name` is `None`)
    /// and returns a dedicated raw bidirectional QUIC stream for low-latency video/audio bytes.
    pub async fn open_app_stream(
        &self,
        device_id: &str,
        package_name: Option<String>,
        width: u32,
        height: u32,
        dpi: u32,
        audio: bool,
        role: AppStreamRole,
    ) -> Result<(String, SendStream, RecvStream)> {
        let session_id = Uuid::new_v4().to_string();
        let conn = self.get_or_connect_paired(device_id).await?;

        let (mut ctrl_send, mut ctrl_recv) = conn
            .open_bi()
            .await
            .map_err(|e| SmartShareError::Quic(e.to_string()))?;
        write_json_frame(&mut ctrl_send, &StreamPrelude::Control).await?;
        write_json_frame(
            &mut ctrl_send,
            &ControlMessage::AppStreamRequest {
                session_id: session_id.clone(),
                package_name,
                width,
                height,
                dpi,
                audio,
            },
        )
        .await?;

        let ready: ControlMessage = read_json_frame(&mut ctrl_recv).await?;
        match ready {
            ControlMessage::AppStreamReady {
                accepted: true, ..
            } => {}
            ControlMessage::AppStreamReady {
                accepted: false,
                error,
                ..
            } => {
                return Err(SmartShareError::Rejected(
                    error.unwrap_or_else(|| "App stream rejected".into()),
                ))
            }
            other => {
                return Err(SmartShareError::Protocol(format!(
                    "Expected AppStreamReady, got {other:?}"
                )))
            }
        }

        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| SmartShareError::Quic(e.to_string()))?;
        write_json_frame(
            &mut send,
            &StreamPrelude::AppStream {
                session_id: session_id.clone(),
                role,
            },
        )
        .await?;
        Ok((session_id, send, recv))
    }

    pub async fn stop_app_stream(&self, device_id: &str, session_id: String) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::AppStreamStop { session_id })
            .await?;
        Ok(())
    }

    /// Waits for an incoming raw `AppStream` QUIC tunnel initiated by a peer for `session_id` + `role`.
    pub async fn take_app_stream(
        &self,
        session_id: &str,
        role: AppStreamRole,
        timeout: Duration,
    ) -> Result<(SendStream, RecvStream)> {
        let key = (session_id.to_string(), format!("{role:?}"));
        if let Some(pair) = self.incoming_app_streams.lock().unwrap().remove(&key) {
            return Ok(pair);
        }
        let (tx, rx) = oneshot::channel();
        self.app_stream_waiters.lock().unwrap().insert(key.clone(), tx);
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(pair)) => Ok(pair),
            Ok(Err(_)) => Err(SmartShareError::Protocol("App stream waiter cancelled".into())),
            Err(_) => {
                self.app_stream_waiters.lock().unwrap().remove(&key);
                Err(SmartShareError::Protocol("Timed out waiting for app stream".into()))
            }
        }
    }

    pub async fn launch_scrcpy(&self, device_id: &str, args: String) -> Result<String> {
        let session_id = Uuid::new_v4().to_string();
        let _ = self
            .send_control_and_ack(
                device_id,
                ControlMessage::LaunchScrcpy {
                    session_id: session_id.clone(),
                    args,
                },
            )
            .await?;
        Ok(session_id)
    }

    pub async fn stop_scrcpy(&self, device_id: &str, session_id: String) -> Result<()> {
        let _ = self
            .send_control_and_ack(device_id, ControlMessage::StopScrcpy { session_id })
            .await?;
        Ok(())
    }

    /// Opens a generic bidirectional QUIC stream bound to an Android `localabstract:<socket_name>` socket.
    pub async fn open_socket_tunnel(
        &self,
        device_id: &str,
        socket_name: &str,
    ) -> Result<(String, SendStream, RecvStream)> {
        self.open_socket_tunnel_seq(device_id, socket_name, 0).await
    }

    /// Opens an ordered generic bidirectional QUIC stream bound to `localabstract:<socket_name>`.
    /// Stream sequence `seq` hints QUIC priority (0=video, 1=audio, >=2=control) and preserves accept order.
    pub async fn open_socket_tunnel_seq(
        &self,
        device_id: &str,
        socket_name: &str,
        seq: u64,
    ) -> Result<(String, SendStream, RecvStream)> {
        let tunnel_id = Uuid::new_v4().to_string();
        for attempt in 0..2 {
            let conn = self.get_or_connect_paired(device_id).await?;
            let open_res = tokio::time::timeout(CONTROL_RPC_TIMEOUT, async {
                let (mut send, recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| SmartShareError::Quic(e.to_string()))?;
                let _ = send.set_priority(tunnel_priority_for_seq(seq));
                write_json_frame(
                    &mut send,
                    &StreamPrelude::SocketTunnel {
                        tunnel_id: tunnel_id.clone(),
                        socket_name: socket_name.to_string(),
                        seq,
                    },
                )
                .await?;
                Ok::<_, SmartShareError>((send, recv))
            })
            .await;
            match open_res {
                Ok(Ok((send, recv))) => return Ok((tunnel_id, send, recv)),
                Ok(Err(e)) if attempt == 0 => {
                    warn!("SocketTunnel open retry after error: {e}");
                }
                Err(_) if attempt == 0 => {
                    warn!("SocketTunnel open timed out; reconnecting");
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(SmartShareError::Quic("SocketTunnel open timed out".into())),
            }
            self.conn_pool.write().await.remove(device_id);
        }
        Err(SmartShareError::Quic("SocketTunnel open failed".into()))
    }

    /// Waits for an incoming generic `SocketTunnel` QUIC stream identified by `tunnel_id`.
    pub async fn take_socket_tunnel(
        &self,
        tunnel_id: &str,
        timeout: Duration,
    ) -> Result<(SendStream, RecvStream)> {
        if let Some(pair) = self.incoming_tunnels.lock().unwrap().remove(tunnel_id) {
            return Ok(pair);
        }
        let (tx, rx) = oneshot::channel();
        self.tunnel_waiters
            .lock()
            .unwrap()
            .insert(tunnel_id.to_string(), tx);
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(pair)) => Ok(pair),
            Ok(Err(_)) => Err(SmartShareError::Protocol("Socket tunnel waiter cancelled".into())),
            Err(_) => {
                self.tunnel_waiters.lock().unwrap().remove(tunnel_id);
                Err(SmartShareError::Protocol("Timed out waiting for socket tunnel".into()))
            }
        }
    }

    /// Sends files and/or folders directly over QUIC with automatic resume negotiation.
    pub async fn send_paths(&self, device_id: &str, paths: &[PathBuf]) -> Result<String> {
        let mut last_err = None;
        for attempt in 0..2 {
            let cached_alive = self
                .conn_pool
                .read()
                .await
                .get(device_id)
                .is_some_and(|c| c.close_reason().is_none());
            let mut conn = self.get_or_connect_paired(device_id).await?;
            if cached_alive {
                if let Err(e) = self.ping_conn(&conn, Duration::from_millis(1500)).await {
                    warn!("Evicting unresponsive pooled connection before transfer ({e})");
                    self.conn_pool.write().await.remove(device_id);
                    conn = self.get_or_connect_paired(device_id).await?;
                }
            }
            match self.send_paths_over_conn(&conn, paths).await {
                Ok(tid) => return Ok(tid),
                Err(e) if attempt == 0 => {
                    warn!("Transfer attempt 1 failed ({e}); reconnecting");
                    last_err = Some(e);
                    self.conn_pool.write().await.remove(device_id);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| SmartShareError::Quic("Transfer failed".into())))
    }

    /// Sends files and/or folders directly to an arbitrary address (e.g. interactive prompt transfer).
    pub async fn send_paths_to_addr(
        &self,
        addr: SocketAddr,
        expected_fingerprint: Option<String>,
        paths: &[PathBuf],
    ) -> Result<String> {
        let conn = connect_quic(&self.endpoint, &self.identity, addr, expected_fingerprint).await?;
        self.send_paths_over_conn(&conn, paths).await
    }

    async fn send_paths_over_conn(
        &self,
        conn: &quinn::Connection,
        paths: &[PathBuf],
    ) -> Result<String> {
        let (items, total_bytes) = collect_local_items(paths).await?;
        let transfer_id = Uuid::new_v4().to_string();

        let (mut ctrl_send, mut ctrl_recv) = tokio::time::timeout(CONTROL_RPC_TIMEOUT, async {
            let (mut s, r) = conn
                .open_bi()
                .await
                .map_err(|e| SmartShareError::Quic(e.to_string()))?;
            write_json_frame(&mut s, &StreamPrelude::Control).await?;
            write_json_frame(
                &mut s,
                &ControlMessage::TransferOffer {
                    transfer_id: transfer_id.clone(),
                    files: items.iter().map(|i| i.meta.clone()).collect(),
                    total_bytes,
                },
            )
            .await?;
            Ok::<_, SmartShareError>((s, r))
        })
        .await
        .map_err(|_| SmartShareError::Quic("TransferOffer send timed out".into()))??;
        let _ = ctrl_send.finish();

        let decision: ControlMessage =
            tokio::time::timeout(APPROVAL_TIMEOUT + Duration::from_secs(5), read_json_frame(&mut ctrl_recv))
                .await
                .map_err(|_| SmartShareError::Quic("Timed out waiting for TransferDecision".into()))??;
        let resume_offsets = match decision {
            ControlMessage::TransferDecision {
                accepted: true,
                resume_offsets,
                ..
            } => resume_offsets,
            ControlMessage::TransferDecision {
                accepted: false,
                reason,
                ..
            } => {
                return Err(SmartShareError::Rejected(
                    reason.unwrap_or_else(|| "Transfer rejected".into()),
                ))
            }
            other => {
                return Err(SmartShareError::Protocol(format!(
                    "Unexpected transfer decision: {other:?}"
                )))
            }
        };

        for (i, item) in items.iter().enumerate() {
            let resume_offset = resume_offsets.get(i).copied().unwrap_or(0);
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| SmartShareError::Quic(e.to_string()))?;

            let header = TransferStreamHeader {
                transfer_id: transfer_id.clone(),
                file_index: item.meta.index,
                relative_path: item.meta.relative_path.clone(),
                total_size: item.meta.size,
                resume_offset,
                sha256: item.meta.sha256.clone(),
            };
            write_json_frame(&mut send, &StreamPrelude::FileTransfer { header }).await?;

            let events = self.events.clone();
            stream_file_to_writer(
                &item.source_path,
                &transfer_id,
                item.meta.index,
                &item.meta.relative_path,
                item.meta.size,
                resume_offset,
                &mut send,
                |progress| {
                    let _ = events.send(NodeEvent::TransferProgress(progress));
                },
            )
            .await?;
            let _ = send.finish();

            let ack: TransferStreamAck =
                tokio::time::timeout(Duration::from_secs(15), read_json_frame(&mut recv))
                    .await
                    .map_err(|_| SmartShareError::Quic("Timed out waiting for transfer ack".into()))??;
            if !ack.ok {
                return Err(SmartShareError::Transfer(
                    ack.error.unwrap_or_else(|| "Receiver reported failure".into()),
                ));
            }
        }

        let _ = self.events.send(NodeEvent::TransferCompleted {
            transfer_id: transfer_id.clone(),
            file_count: items.len(),
            total_bytes,
        });
        Ok(transfer_id)
    }

    pub async fn resolve_paired_addr(&self, device_id: &str) -> Result<(SocketAddr, String)> {
        let (addrs, fp) = self.resolve_paired_addrs(device_id).await?;
        let first = addrs
            .into_iter()
            .next()
            .ok_or_else(|| SmartShareError::NotFound(format!("No address for {device_id}")))?;
        Ok((first, fp))
    }

    /// Resolves ordered candidate socket addresses for a paired device (mDNS + cached `last_addr`).
    pub async fn resolve_paired_addrs(&self, device_id: &str) -> Result<(Vec<SocketAddr>, String)> {
        let (fp, last_addr) = {
            let store = self.store.read().await;
            let device = store
                .state
                .paired_devices
                .get(device_id)
                .ok_or_else(|| SmartShareError::NotPaired(device_id.to_string()))?;
            (
                device.fingerprint.clone(),
                device
                    .last_addr
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok()),
            )
        };

        let mut addrs = Vec::new();
        if let Some(peer) = self
            .discovered_peers()
            .into_iter()
            .find(|p| p.fingerprint == fp || p.device_id == device_id)
        {
            addrs.extend(peer.addrs);
        }
        if let Some(last) = last_addr {
            if !addrs.contains(&last) {
                addrs.push(last);
            }
        }
        let local_v4 = local_primary_ipv4();
        addrs.sort_by_key(|a| addr_priority(&a.ip(), local_v4));
        addrs.dedup();
        if addrs.is_empty() {
            return Err(SmartShareError::NotFound(format!("No address for {device_id}")));
        }
        Ok((addrs, fp))
    }

    pub fn shutdown(&self) {
        if let Some(mdns) = self.mdns.lock().unwrap().take() {
            mdns.shutdown();
        }
        self.endpoint.close(0u32.into(), b"shutdown");
    }

    fn spawn_accept_loop(&self) {
        let node = self.clone();
        tokio::spawn(async move {
            while let Some(incoming) = node.endpoint.accept().await {
                let conn_node = node.clone();
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(conn) => {
                            if let Err(e) = conn_node.handle_connection(conn).await {
                                debug!("connection closed: {e}");
                            }
                        }
                        Err(e) => {
                            debug!("incoming QUIC handshake failed: {e}");
                        }
                    }
                });
            }
        });
    }

    async fn handle_connection(&self, conn: quinn::Connection) -> Result<()> {
        let peer_fp = peer_cert_fingerprint(&conn)?;
        let remote_addr = conn.remote_address();

        let mut connected_paired_id = None;
        {
            let mut store = self.store.write().await;
            let id_opt = store.find_by_fingerprint(&peer_fp).map(|d| d.device_id.clone());
            if let Some(id) = id_opt {
                if let Some(d) = store.state.paired_devices.get_mut(&id) {
                    d.last_seen_at = Utc::now();
                    d.last_addr = Some(remote_addr.to_string());
                }
                let _ = store.save();
                connected_paired_id = Some(id);
            }
        }
        if let Some(id) = connected_paired_id {
            self.conn_pool.write().await.insert(id, conn.clone());
        }

        loop {
            let (send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let prelude: StreamPrelude = match read_json_frame(&mut recv).await {
                Ok(p) => p,
                Err(_) => continue,
            };
            let node = self.clone();
            let fp = peer_fp.clone();
            tokio::spawn(async move {
                let res = match prelude {
                    StreamPrelude::Control => {
                        node.handle_control_stream(fp, remote_addr, send, recv).await
                    }
                    StreamPrelude::FileTransfer { header } => {
                        node.handle_file_stream(fp, header, send, recv).await
                    }
                    StreamPrelude::AppStream { session_id, role } => {
                        node.handle_app_stream(fp, session_id, role, send, recv).await
                    }
                    StreamPrelude::SocketTunnel {
                        tunnel_id,
                        socket_name,
                        seq,
                    } => {
                        node.handle_socket_tunnel(fp, tunnel_id, socket_name, seq, send, recv)
                            .await
                    }
                };
                if let Err(e) = res {
                    error!("stream error: {e}");
                    let _ = node.events.send(NodeEvent::Error(e.to_string()));
                }
            });
        }
        Ok(())
    }

    async fn require_paired(&self, peer_fp: &str) -> Result<(String, String)> {
        let store = self.store.read().await;
        match store.find_by_fingerprint(peer_fp) {
            Some(d) => Ok((d.device_id.clone(), d.name.clone())),
            None => Err(SmartShareError::NotPaired(device_id_from_fingerprint(peer_fp))),
        }
    }

    async fn handle_app_stream(
        &self,
        peer_fp: String,
        session_id: String,
        role: AppStreamRole,
        send: SendStream,
        recv: RecvStream,
    ) -> Result<()> {
        let _ = self.require_paired(&peer_fp).await?;
        let key = (session_id, format!("{role:?}"));
        if let Some(waiter) = self.app_stream_waiters.lock().unwrap().remove(&key) {
            let _ = waiter.send((send, recv));
        } else {
            self.incoming_app_streams
                .lock()
                .unwrap()
                .insert(key, (send, recv));
        }
        Ok(())
    }

    async fn handle_socket_tunnel(
        &self,
        peer_fp: String,
        tunnel_id: String,
        socket_name: String,
        seq: u64,
        send: SendStream,
        recv: RecvStream,
    ) -> Result<()> {
        let (from_device_id, _) = self.require_paired(&peer_fp).await?;
        let _ = send.set_priority(tunnel_priority_for_seq(seq));
        if let Some(waiter) = self.tunnel_waiters.lock().unwrap().remove(&tunnel_id) {
            let _ = waiter.send((send, recv));
        } else {
            self.incoming_tunnels
                .lock()
                .unwrap()
                .insert(tunnel_id.clone(), (send, recv));
        }

        // Preserve exact Linux TCP accept order (video -> audio -> control) even if QUIC tasks race.
        let key = (peer_fp, socket_name.clone());
        let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
        loop {
            let notified = self.tunnel_seq_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let ready = {
                let mut guard = self.tunnel_seq_next.lock().unwrap();
                let next = guard.entry(key.clone()).or_insert(0);
                if seq == 0 || seq <= *next || tokio::time::Instant::now() >= deadline {
                    *next = seq.saturating_add(1);
                    true
                } else {
                    false
                }
            };
            if ready {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(20), notified).await;
        }
        self.tunnel_seq_notify.notify_waiters();

        let _ = self.events.send(NodeEvent::SocketTunnelRequested {
            tunnel_id,
            from_device_id,
            socket_name,
        });
        Ok(())
    }

    async fn handle_control_stream(
        &self,
        peer_fp: String,
        remote_addr: SocketAddr,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<()> {
        let msg: ControlMessage = read_json_frame(&mut recv).await?;
        match msg {
            ControlMessage::Hello { device } => {
                debug!(peer = %device.name, "Hello received");
            }
            ControlMessage::PairRequest {
                device,
                sas_code: incoming_sas,
            } => {
                let expected_sas = sas_code(&self.identity.fingerprint, &peer_fp);
                let peer_id = device_id_from_fingerprint(&peer_fp);
                let _ = self.events.send(NodeEvent::PairingRequested {
                    device: device.clone(),
                    fingerprint: peer_fp.clone(),
                    sas_code: expected_sas.clone(),
                });

                let accept = if incoming_sas != expected_sas {
                    false
                } else if *self.accept_incoming_pairs.lock().unwrap() {
                    true
                } else {
                    let (tx, rx) = oneshot::channel();
                    self.pending_pair_approvals
                        .lock()
                        .unwrap()
                        .insert(peer_id.clone(), tx);
                    let res = tokio::time::timeout(APPROVAL_TIMEOUT, rx).await;
                    self.pending_pair_approvals.lock().unwrap().remove(&peer_id);
                    matches!(res, Ok(Ok(true)))
                };

                let my_info = self.device_info().await;
                if accept {
                    let now = Utc::now();
                    let paired = PairedDevice {
                        device_id: peer_id,
                        name: device.name,
                        os: device.os,
                        fingerprint: peer_fp,
                        last_addr: Some(remote_addr.to_string()),
                        paired_at: now,
                        last_seen_at: now,
                        auto_accept_files: true,
                        sync_clipboard: true,
                    };
                    self.store.write().await.upsert_paired(paired.clone())?;
                    write_json_frame(
                        &mut send,
                        &ControlMessage::PairResponse {
                            accepted: true,
                            device: my_info,
                            reason: None,
                        },
                    )
                    .await?;
                    let _ = self.events.send(NodeEvent::Paired {
                        device: paired,
                        sas_code: expected_sas,
                    });
                } else {
                    write_json_frame(
                        &mut send,
                        &ControlMessage::PairResponse {
                            accepted: false,
                            device: my_info,
                            reason: Some(
                                "Pairing rejected or timed out waiting for approval".into(),
                            ),
                        },
                    )
                    .await?;
                }
            }
            ControlMessage::ClipboardUpdate { payload } => {
                let (allowed, dev_id, dev_name) = {
                    let store = self.store.read().await;
                    match store.find_by_fingerprint(&peer_fp) {
                        Some(d) => (d.sync_clipboard, d.device_id.clone(), d.name.clone()),
                        None => (false, device_id_from_fingerprint(&peer_fp), "Unknown".into()),
                    }
                };
                if !allowed {
                    warn!("Ignoring clipboard update from unpaired/disabled peer {dev_id}");
                    write_json_frame(&mut send, &ControlMessage::Pong { nonce: 0 }).await?;
                    return Ok(());
                }
                if payload.computed_sha256() != payload.sha256 {
                    return Err(SmartShareError::Protocol("Clipboard SHA-256 mismatch".into()));
                }
                self.echo_guard.lock().unwrap().mark_seen(payload.sha256.clone());
                let _ = self.events.send(NodeEvent::ClipboardReceived {
                    from_device_id: dev_id,
                    from_name: dev_name,
                    payload,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::TransferOffer {
                transfer_id,
                files,
                total_bytes,
            } => {
                let (auto_accept, receive_dir, from_id, from_name) = {
                    let store = self.store.read().await;
                    let dev = store.find_by_fingerprint(&peer_fp);
                    (
                        store.should_auto_accept_files(&peer_fp),
                        store.state.receive_dir.clone(),
                        dev.map(|d| d.device_id.clone())
                            .unwrap_or_else(|| device_id_from_fingerprint(&peer_fp)),
                        dev.map(|d| d.name.clone()).unwrap_or_else(|| "Unknown".into()),
                    )
                };

                let _ = self.events.send(NodeEvent::TransferOffered {
                    transfer_id: transfer_id.clone(),
                    from_device_id: from_id.clone(),
                    from_name,
                    file_count: files.len(),
                    total_bytes,
                    auto_accepted: auto_accept,
                });

                let accepted = if auto_accept {
                    true
                } else {
                    let (tx, rx) = oneshot::channel();
                    self.pending_transfer_approvals
                        .lock()
                        .unwrap()
                        .insert(transfer_id.clone(), tx);
                    let res = tokio::time::timeout(APPROVAL_TIMEOUT, rx).await;
                    self.pending_transfer_approvals
                        .lock()
                        .unwrap()
                        .remove(&transfer_id);
                    matches!(res, Ok(Ok(true)))
                };

                if !accepted {
                    write_json_frame(
                        &mut send,
                        &ControlMessage::TransferDecision {
                            transfer_id,
                            accepted: false,
                            resume_offsets: vec![],
                            reason: Some("Transfer rejected or approval timed out".into()),
                        },
                    )
                    .await?;
                    return Ok(());
                }

                let mut offsets = Vec::with_capacity(files.len());
                let mut file_map = HashMap::new();
                for f in &files {
                    let off = existing_staged_offset(
                        &receive_dir,
                        &f.sha256,
                        &f.relative_path,
                        f.size,
                    )
                    .await;
                    offsets.push(off);
                    file_map.insert(f.index, (f.relative_path.clone(), f.size, f.sha256.clone()));
                }

                self.pending_transfers.write().await.insert(
                    transfer_id.clone(),
                    PendingTransfer {
                        files: file_map,
                        from_device_id: from_id,
                        from_peer_fp: peer_fp,
                    },
                );

                write_json_frame(
                    &mut send,
                    &ControlMessage::TransferDecision {
                        transfer_id,
                        accepted: true,
                        resume_offsets: offsets,
                        reason: None,
                    },
                )
                .await?;
            }
            ControlMessage::HandoffUrl { url, title } => {
                let (from_device_id, from_name) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::HandoffUrlReceived {
                    from_device_id,
                    from_name,
                    url,
                    title,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::NotificationPush {
                id,
                package_name,
                app_name,
                title,
                body,
                otp_code,
                can_reply,
                timestamp_ms,
            } => {
                let (from_device_id, from_name) = self.require_paired(&peer_fp).await?;
                let otp_code = otp_code.or_else(|| extract_otp(&title, &body));
                let _ = self.events.send(NodeEvent::NotificationReceived {
                    from_device_id,
                    from_name,
                    id,
                    package_name,
                    app_name,
                    title,
                    body,
                    otp_code,
                    can_reply,
                    timestamp_ms,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::NotificationAction { id, action } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::NotificationActionReceived {
                    from_device_id,
                    id,
                    action,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::MediaControl { action } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::MediaControlReceived {
                    from_device_id,
                    action,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::RingDevice { active } => {
                let (from_device_id, from_name) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::RingRequested {
                    from_device_id,
                    from_name,
                    active,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::BatteryStatus {
                level,
                charging,
                timestamp_ms,
            } => {
                let (from_device_id, from_name) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::BatteryStatusReceived {
                    from_device_id,
                    from_name,
                    level: level.min(100),
                    charging,
                    timestamp_ms,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::AppListRequest => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::AppListRequested { from_device_id });
                let apps = self.local_apps.read().await.clone();
                write_json_frame(&mut send, &ControlMessage::AppListResponse { apps }).await?;
            }
            ControlMessage::AppIconsRequest {
                request_id,
                packages,
                size_px,
            } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let (tx, rx) = oneshot::channel();
                self.app_icons_waiters
                    .lock()
                    .unwrap()
                    .insert(request_id.clone(), tx);
                let _ = self.events.send(NodeEvent::AppIconsRequested {
                    request_id: request_id.clone(),
                    from_device_id,
                    packages: packages.into_iter().take(64).collect(),
                    size_px: size_px.clamp(48, 192),
                });
                let icons = match tokio::time::timeout(Duration::from_secs(7), rx).await {
                    Ok(Ok(list)) => list,
                    _ => {
                        self.app_icons_waiters.lock().unwrap().remove(&request_id);
                        Vec::new()
                    }
                };
                write_json_frame(&mut send, &ControlMessage::AppIconsResponse { icons }).await?;
            }
            ControlMessage::RecentAppsRequest => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let (tx, rx) = oneshot::channel();
                self.recent_apps_waiters.lock().unwrap().push(tx);
                let _ = self
                    .events
                    .send(NodeEvent::RecentAppsRequested { from_device_id });
                let apps = match tokio::time::timeout(Duration::from_millis(2200), rx).await {
                    Ok(Ok(fresh)) => fresh,
                    _ => self.local_recent_apps.read().await.clone(),
                };
                write_json_frame(&mut send, &ControlMessage::RecentAppsResponse { apps }).await?;
            }
            ControlMessage::LaunchAppOnDisplay {
                package_name,
                display_id,
            } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::LaunchAppOnDisplayRequested {
                    from_device_id,
                    package_name,
                    display_id,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::CallEvent {
                state,
                caller_name,
                caller_number,
                timestamp_ms,
            } => {
                let (from_device_id, from_name) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::CallEventReceived {
                    from_device_id,
                    from_name,
                    state,
                    caller_name,
                    caller_number,
                    timestamp_ms,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::CallAction { action } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::CallActionReceived {
                    from_device_id,
                    action,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::AppStreamRequest {
                session_id,
                package_name,
                width,
                height,
                dpi,
                audio,
            } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::AppStreamRequested {
                    session_id: session_id.clone(),
                    from_device_id,
                    package_name,
                    width,
                    height,
                    dpi,
                    audio,
                });
                write_json_frame(
                    &mut send,
                    &ControlMessage::AppStreamReady {
                        session_id,
                        accepted: true,
                        error: None,
                    },
                )
                .await?;
            }
            ControlMessage::AppStreamStop { session_id } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::AppStreamStopped {
                    session_id,
                    from_device_id,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::LaunchScrcpy { session_id, args } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::LaunchScrcpyRequested {
                    session_id,
                    from_device_id,
                    args,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::StopScrcpy { session_id } => {
                let (from_device_id, _) = self.require_paired(&peer_fp).await?;
                let _ = self.events.send(NodeEvent::StopScrcpyRequested {
                    session_id,
                    from_device_id,
                });
                write_json_frame(&mut send, &ControlMessage::Pong { nonce: 1 }).await?;
            }
            ControlMessage::Ping { nonce } => {
                write_json_frame(&mut send, &ControlMessage::Pong { nonce }).await?;
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_file_stream(
        &self,
        peer_fp: String,
        header: TransferStreamHeader,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<()> {
        let receive_dir = self.store.read().await.state.receive_dir.clone();

        let from_id = {
            let pending = self.pending_transfers.read().await;
            let entry = pending.get(&header.transfer_id).ok_or_else(|| {
                SmartShareError::Transfer(format!("Unknown or unapproved transfer_id {}", header.transfer_id))
            })?;
            if entry.from_peer_fp != peer_fp {
                return Err(SmartShareError::Transfer("Sender fingerprint mismatch".into()));
            }
            let (rel, size, sha) = entry
                .files
                .get(&header.file_index)
                .ok_or_else(|| SmartShareError::Transfer("Unknown file index".into()))?;
            if rel != &header.relative_path || *size != header.total_size || sha != &header.sha256 {
                return Err(SmartShareError::Transfer("Stream header mismatch".into()));
            }
            entry.from_device_id.clone()
        };

        let events = self.events.clone();
        match receive_stream_to_disk(
            &receive_dir,
            &header.transfer_id,
            header.file_index,
            &header.relative_path,
            header.total_size,
            header.resume_offset,
            &header.sha256,
            &mut recv,
            |progress| {
                let _ = events.send(NodeEvent::TransferProgress(progress));
            },
        )
        .await
        {
            Ok(saved_path) => {
                let _ = self.events.send(NodeEvent::FileReceived {
                    transfer_id: header.transfer_id.clone(),
                    from_device_id: from_id,
                    relative_path: header.relative_path,
                    saved_path,
                    size: header.total_size,
                });
                write_json_frame(
                    &mut send,
                    &TransferStreamAck {
                        transfer_id: header.transfer_id,
                        file_index: header.file_index,
                        received_bytes: header.total_size,
                        ok: true,
                        error: None,
                    },
                )
                .await?;
            }
            Err(e) => {
                let _ = write_json_frame(
                    &mut send,
                    &TransferStreamAck {
                        transfer_id: header.transfer_id,
                        file_index: header.file_index,
                        received_bytes: 0,
                        ok: false,
                        error: Some(e.to_string()),
                    },
                )
                .await;
                return Err(e);
            }
        }
        Ok(())
    }
}

/// Replaces `0.0.0.0` / `::` with a routable LAN IP queried from the OS routing table (no packets sent).
fn resolve_advertise_addr(bound: SocketAddr) -> SocketAddr {
    if !bound.ip().is_unspecified() {
        return bound;
    }
    if let Some(ip) = local_primary_ipv4() {
        return SocketAddr::new(std::net::IpAddr::V4(ip), bound.port());
    }
    SocketAddr::from(([127, 0, 0, 1], bound.port()))
}
