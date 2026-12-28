use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use quinn::Endpoint;
use tokio::sync::{broadcast, RwLock};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::clipboard::{ClipboardPayload, EchoGuard};
use crate::error::{Result, SmartShareError};
use crate::identity::{
    device_id_from_fingerprint, peer_cert_fingerprint, sas_code, DeviceIdentity, PairingUri,
};
use crate::protocol::{
    read_json_frame, write_json_frame, ControlMessage, DeviceInfo, StreamPrelude,
    TransferStreamAck, TransferStreamHeader, PROTOCOL_VERSION,
};
use crate::store::{DeviceStore, PairedDevice};
use crate::transfer::{
    collect_local_items, existing_staged_offset, receive_stream_to_disk, stream_file_to_writer,
    TransferProgress,
};
use crate::transport::{
    connect_quic, create_quic_endpoint, DiscoveredPeer, DiscoveryBackend, MdnsDiscovery,
};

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
    Error(String),
}

pub struct NodeConfig {
    pub config_dir: PathBuf,
    pub device_name: Option<String>,
    pub os: String,
    pub bind_addr: SocketAddr,
    pub receive_dir: Option<PathBuf>,
    pub enable_mdns: bool,
    /// If true, incoming PairRequest from unknown devices is auto-accepted (useful in pairing mode / tests).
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
        PairingUri {
            device_id: info.device_id,
            name: info.name,
            os: info.os,
            fingerprint: self.identity.fingerprint.clone(),
            addr: advertise_addr.unwrap_or(self.local_addr),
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

    /// Sends a clipboard update to a paired device (text or image) and waits for delivery ack.
    pub async fn send_clipboard(
        &self,
        device_id: &str,
        payload: ClipboardPayload,
    ) -> Result<()> {
        let (addr, fp) = self.resolve_paired_addr(device_id).await?;
        let conn = connect_quic(&self.endpoint, &self.identity, addr, Some(fp)).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| SmartShareError::Quic(e.to_string()))?;
        write_json_frame(&mut send, &StreamPrelude::Control).await?;
        write_json_frame(&mut send, &ControlMessage::ClipboardUpdate { payload }).await?;
        let _ = send.finish();
        let _ack: ControlMessage = read_json_frame(&mut recv).await?;
        Ok(())
    }

    /// Sends files and/or folders directly over QUIC with automatic resume negotiation.
    pub async fn send_paths(
        &self,
        device_id: &str,
        paths: &[PathBuf],
    ) -> Result<String> {
        let (addr, fp) = self.resolve_paired_addr(device_id).await?;
        let (items, total_bytes) = collect_local_items(paths).await?;
        let transfer_id = Uuid::new_v4().to_string();

        let conn = connect_quic(&self.endpoint, &self.identity, addr, Some(fp)).await?;
        let (mut ctrl_send, mut ctrl_recv) = conn
            .open_bi()
            .await
            .map_err(|e| SmartShareError::Quic(e.to_string()))?;

        write_json_frame(&mut ctrl_send, &StreamPrelude::Control).await?;
        write_json_frame(
            &mut ctrl_send,
            &ControlMessage::TransferOffer {
                transfer_id: transfer_id.clone(),
                files: items.iter().map(|i| i.meta.clone()).collect(),
                total_bytes,
            },
        )
        .await?;

        let decision: ControlMessage = read_json_frame(&mut ctrl_recv).await?;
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

            let ack: TransferStreamAck = read_json_frame(&mut recv).await?;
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
        let store = self.store.read().await;
        let device = store
            .state
            .paired_devices
            .get(device_id)
            .ok_or_else(|| SmartShareError::NotPaired(device_id.to_string()))?;
        let fp = device.fingerprint.clone();

        // Prefer live mDNS address over cached last_addr.
        if let Some(peer) = self
            .discovered_peers()
            .into_iter()
            .find(|p| p.fingerprint == fp || p.device_id == device_id)
        {
            if let Some(addr) = peer.addrs.first().copied() {
                return Ok((addr, fp));
            }
        }
        let addr_str = device
            .last_addr
            .as_deref()
            .ok_or_else(|| SmartShareError::NotFound(format!("No address for {device_id}")))?;
        let addr = addr_str
            .parse::<SocketAddr>()
            .map_err(|e| SmartShareError::NotFound(format!("Invalid cached addr: {e}")))?;
        Ok((addr, fp))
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

        // Keep cached address fresh for paired devices.
        {
            let mut store = self.store.write().await;
            let id_opt = store.find_by_fingerprint(&peer_fp).map(|d| d.device_id.clone());
            if let Some(id) = id_opt {
                if let Some(d) = store.state.paired_devices.get_mut(&id) {
                    d.last_seen_at = Utc::now();
                    d.last_addr = Some(remote_addr.to_string());
                }
                let _ = store.save();
            }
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
                    StreamPrelude::Control => node.handle_control_stream(fp, remote_addr, send, recv).await,
                    StreamPrelude::FileTransfer { header } => {
                        node.handle_file_stream(fp, header, send, recv).await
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

    async fn handle_control_stream(
        &self,
        peer_fp: String,
        remote_addr: SocketAddr,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) -> Result<()> {
        let msg: ControlMessage = read_json_frame(&mut recv).await?;
        match msg {
            ControlMessage::Hello { device } => {
                debug!(peer = %device.name, "Hello received");
            }
            ControlMessage::PairRequest { device, sas_code: incoming_sas } => {
                let expected_sas = sas_code(&self.identity.fingerprint, &peer_fp);
                let accept = *self.accept_incoming_pairs.lock().unwrap() && incoming_sas == expected_sas;
                let _ = self.events.send(NodeEvent::PairingRequested {
                    device: device.clone(),
                    fingerprint: peer_fp.clone(),
                    sas_code: expected_sas.clone(),
                });
                let my_info = self.device_info().await;
                if accept {
                    let now = Utc::now();
                    let paired = PairedDevice {
                        device_id: device_id_from_fingerprint(&peer_fp),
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
                            reason: Some("Pairing not enabled on receiver (run `smartshare-cli pair` or open app)".into()),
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

                if !auto_accept {
                    write_json_frame(
                        &mut send,
                        &ControlMessage::TransferDecision {
                            transfer_id,
                            accepted: false,
                            resume_offsets: vec![],
                            reason: Some("Sender is not paired or auto-accept is disabled".into()),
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
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) -> Result<()> {
        let store = self.store.read().await;
        if !store.should_auto_accept_files(&peer_fp) {
            let _ = write_json_frame(
                &mut send,
                &TransferStreamAck {
                    transfer_id: header.transfer_id,
                    file_index: header.file_index,
                    received_bytes: 0,
                    ok: false,
                    error: Some("Unauthorized sender".into()),
                },
            )
            .await;
            return Ok(());
        }
        let receive_dir = store.state.receive_dir.clone();
        drop(store);

        let from_id = {
            let pending = self.pending_transfers.read().await;
            let entry = pending.get(&header.transfer_id).ok_or_else(|| {
                SmartShareError::Transfer(format!("Unknown transfer_id {}", header.transfer_id))
            })?;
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
