use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::{RecvStream, SendStream};
use tokio::runtime::Runtime;
use tokio::sync::broadcast;

use crate::clipboard::{ClipboardContent, ClipboardPayload};
use crate::identity::PairingUri;
use crate::node::{NodeConfig, NodeEvent, SmartShareNode};
use crate::protocol::{
    AppEntry, AppIconEntry, AppStreamRole, CallActionKind, CallState, MediaAction,
    NotificationActionKind, RecentAppEntry,
};
use crate::transfer::TransferDirection;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("{msg}")]
    Message { msg: String },
}

impl From<crate::SmartShareError> for FfiError {
    fn from(value: crate::SmartShareError) -> Self {
        Self::Message {
            msg: value.to_string(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPairedDevice {
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub last_addr: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDiscoveredPeer {
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub fingerprint: String,
    pub addr: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAppEntry {
    pub package_name: String,
    pub label: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAppIconEntry {
    pub package_name: String,
    pub png_base64: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRecentAppEntry {
    pub package_name: String,
    pub label: String,
    pub task_id: u32,
    pub display_id: u32,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiCallState {
    Ringing,
    Active,
    Ended,
}

impl From<FfiCallState> for CallState {
    fn from(v: FfiCallState) -> Self {
        match v {
            FfiCallState::Ringing => Self::Ringing,
            FfiCallState::Active => Self::Active,
            FfiCallState::Ended => Self::Ended,
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiTransferDirection {
    Send,
    Receive,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiCallActionKind {
    Answer,
    Decline,
    End,
    Mute,
    Dial,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiMediaAction {
    PlayPause,
    Next,
    Previous,
    Stop,
    VolumeUp,
    VolumeDown,
    Mute,
}

impl From<FfiMediaAction> for MediaAction {
    fn from(v: FfiMediaAction) -> Self {
        match v {
            FfiMediaAction::PlayPause => Self::PlayPause,
            FfiMediaAction::Next => Self::Next,
            FfiMediaAction::Previous => Self::Previous,
            FfiMediaAction::Stop => Self::Stop,
            FfiMediaAction::VolumeUp => Self::VolumeUp,
            FfiMediaAction::VolumeDown => Self::VolumeDown,
            FfiMediaAction::Mute => Self::Mute,
        }
    }
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiNodeEvent {
    PeerDiscovered {
        peer: FfiDiscoveredPeer,
    },
    Paired {
        device: FfiPairedDevice,
        sas_code: String,
    },
    PairingRequested {
        device_id: String,
        name: String,
        os: String,
        sas_code: String,
    },
    ClipboardTextReceived {
        from_device_id: String,
        from_name: String,
        text: String,
    },
    ClipboardImageReceived {
        from_device_id: String,
        from_name: String,
        mime: String,
        bytes: Vec<u8>,
    },
    TransferOffered {
        transfer_id: String,
        from_device_id: String,
        from_name: String,
        file_count: u64,
        total_bytes: u64,
        auto_accepted: bool,
    },
    TransferProgress {
        transfer_id: String,
        file_index: u64,
        relative_path: String,
        bytes_done: u64,
        total_bytes: u64,
        direction: FfiTransferDirection,
    },
    FileReceived {
        transfer_id: String,
        from_device_id: String,
        relative_path: String,
        saved_path: String,
        size: u64,
    },
    TransferCompleted {
        transfer_id: String,
        file_count: u64,
        total_bytes: u64,
    },
    HandoffUrlReceived {
        from_device_id: String,
        from_name: String,
        url: String,
        title: Option<String>,
    },
    NotificationActionReceived {
        from_device_id: String,
        id: String,
        dismiss: bool,
        reply_text: Option<String>,
    },
    MediaControlReceived {
        from_device_id: String,
        action: FfiMediaAction,
    },
    RingRequested {
        from_device_id: String,
        from_name: String,
        active: bool,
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
    RecentAppsRequested {
        from_device_id: String,
    },
    AppIconsRequested {
        request_id: String,
        from_device_id: String,
        packages: Vec<String>,
        size_px: u32,
    },
    LaunchAppOnDisplayRequested {
        from_device_id: String,
        package_name: String,
        display_id: u32,
    },
    CallActionReceived {
        from_device_id: String,
        action: FfiCallActionKind,
        number: Option<String>,
    },
    AppListRequested {
        from_device_id: String,
    },
    Error {
        message: String,
    },
}

fn convert_event(ev: NodeEvent) -> Option<FfiNodeEvent> {
    match ev {
        NodeEvent::PeerDiscovered(p) => Some(FfiNodeEvent::PeerDiscovered {
            peer: FfiDiscoveredPeer {
                device_id: p.device_id,
                name: p.name,
                os: p.os,
                fingerprint: p.fingerprint,
                addr: p.addrs.first().map(|a| a.to_string()).unwrap_or_default(),
            },
        }),
        NodeEvent::Paired { device, sas_code } => Some(FfiNodeEvent::Paired {
            device: FfiPairedDevice {
                device_id: device.device_id,
                name: device.name,
                os: device.os,
                last_addr: device.last_addr,
            },
            sas_code,
        }),
        NodeEvent::PairingRequested {
            device, sas_code, ..
        } => Some(FfiNodeEvent::PairingRequested {
            device_id: device.device_id,
            name: device.name,
            os: device.os,
            sas_code,
        }),
        NodeEvent::ClipboardReceived {
            from_device_id,
            from_name,
            payload,
        } => match &payload.content {
            ClipboardContent::Text { text } => Some(FfiNodeEvent::ClipboardTextReceived {
                from_device_id,
                from_name,
                text: text.clone(),
            }),
            ClipboardContent::Image { mime, .. } => {
                payload
                    .decoded_image_bytes()
                    .map(|bytes| FfiNodeEvent::ClipboardImageReceived {
                        from_device_id,
                        from_name,
                        mime: mime.clone(),
                        bytes,
                    })
            }
        },
        NodeEvent::TransferOffered {
            transfer_id,
            from_device_id,
            from_name,
            file_count,
            total_bytes,
            auto_accepted,
        } => Some(FfiNodeEvent::TransferOffered {
            transfer_id,
            from_device_id,
            from_name,
            file_count: file_count as u64,
            total_bytes,
            auto_accepted,
        }),
        NodeEvent::FileReceived {
            transfer_id,
            from_device_id,
            relative_path,
            saved_path,
            size,
        } => Some(FfiNodeEvent::FileReceived {
            transfer_id,
            from_device_id,
            relative_path,
            saved_path: saved_path.to_string_lossy().to_string(),
            size,
        }),
        NodeEvent::HandoffUrlReceived {
            from_device_id,
            from_name,
            url,
            title,
        } => Some(FfiNodeEvent::HandoffUrlReceived {
            from_device_id,
            from_name,
            url,
            title,
        }),
        NodeEvent::NotificationActionReceived {
            from_device_id,
            id,
            action,
        } => Some(match action {
            NotificationActionKind::Dismiss => FfiNodeEvent::NotificationActionReceived {
                from_device_id,
                id,
                dismiss: true,
                reply_text: None,
            },
            NotificationActionKind::Reply { text } => FfiNodeEvent::NotificationActionReceived {
                from_device_id,
                id,
                dismiss: false,
                reply_text: Some(text),
            },
        }),
        NodeEvent::MediaControlReceived {
            from_device_id,
            action,
        } => Some(FfiNodeEvent::MediaControlReceived {
            from_device_id,
            action: match action {
                MediaAction::PlayPause => FfiMediaAction::PlayPause,
                MediaAction::Next => FfiMediaAction::Next,
                MediaAction::Previous => FfiMediaAction::Previous,
                MediaAction::Stop => FfiMediaAction::Stop,
                MediaAction::VolumeUp => FfiMediaAction::VolumeUp,
                MediaAction::VolumeDown => FfiMediaAction::VolumeDown,
                MediaAction::Mute => FfiMediaAction::Mute,
            },
        }),
        NodeEvent::RingRequested {
            from_device_id,
            from_name,
            active,
        } => Some(FfiNodeEvent::RingRequested {
            from_device_id,
            from_name,
            active,
        }),
        NodeEvent::AppStreamRequested {
            session_id,
            from_device_id,
            package_name,
            width,
            height,
            dpi,
            audio,
        } => Some(FfiNodeEvent::AppStreamRequested {
            session_id,
            from_device_id,
            package_name,
            width,
            height,
            dpi,
            audio,
        }),
        NodeEvent::AppStreamStopped {
            session_id,
            from_device_id,
        } => Some(FfiNodeEvent::AppStreamStopped {
            session_id,
            from_device_id,
        }),
        NodeEvent::LaunchScrcpyRequested {
            session_id,
            from_device_id,
            args,
        } => Some(FfiNodeEvent::LaunchScrcpyRequested {
            session_id,
            from_device_id,
            args,
        }),
        NodeEvent::StopScrcpyRequested {
            session_id,
            from_device_id,
        } => Some(FfiNodeEvent::StopScrcpyRequested {
            session_id,
            from_device_id,
        }),
        NodeEvent::SocketTunnelRequested {
            tunnel_id,
            from_device_id,
            socket_name,
        } => Some(FfiNodeEvent::SocketTunnelRequested {
            tunnel_id,
            from_device_id,
            socket_name,
        }),
        NodeEvent::RecentAppsRequested { from_device_id } => {
            Some(FfiNodeEvent::RecentAppsRequested { from_device_id })
        }
        NodeEvent::AppIconsRequested {
            request_id,
            from_device_id,
            packages,
            size_px,
        } => Some(FfiNodeEvent::AppIconsRequested {
            request_id,
            from_device_id,
            packages,
            size_px,
        }),
        NodeEvent::LaunchAppOnDisplayRequested {
            from_device_id,
            package_name,
            display_id,
        } => Some(FfiNodeEvent::LaunchAppOnDisplayRequested {
            from_device_id,
            package_name,
            display_id,
        }),
        NodeEvent::CallActionReceived {
            from_device_id,
            action,
        } => {
            let (kind, number) = match action {
                CallActionKind::Answer => (FfiCallActionKind::Answer, None),
                CallActionKind::Decline => (FfiCallActionKind::Decline, None),
                CallActionKind::End => (FfiCallActionKind::End, None),
                CallActionKind::Mute => (FfiCallActionKind::Mute, None),
                CallActionKind::Dial { number } => (FfiCallActionKind::Dial, Some(number)),
            };
            Some(FfiNodeEvent::CallActionReceived {
                from_device_id,
                action: kind,
                number,
            })
        }
        NodeEvent::TransferProgress(p) => Some(FfiNodeEvent::TransferProgress {
            transfer_id: p.transfer_id,
            file_index: p.file_index as u64,
            relative_path: p.relative_path,
            bytes_done: p.bytes_done,
            total_bytes: p.total_bytes,
            direction: match p.direction {
                TransferDirection::Send => FfiTransferDirection::Send,
                TransferDirection::Receive => FfiTransferDirection::Receive,
            },
        }),
        NodeEvent::TransferCompleted {
            transfer_id,
            file_count,
            total_bytes,
        } => Some(FfiNodeEvent::TransferCompleted {
            transfer_id,
            file_count: file_count as u64,
            total_bytes,
        }),
        NodeEvent::AppListRequested { from_device_id } => {
            Some(FfiNodeEvent::AppListRequested { from_device_id })
        }
        NodeEvent::Error(message) => Some(FfiNodeEvent::Error { message }),
        NodeEvent::NotificationReceived { .. }
        | NodeEvent::CallEventReceived { .. }
        | NodeEvent::BatteryStatusReceived { .. } => None,
    }
}

/// Thread-safe handle exposed to Kotlin/Android via UniFFI.
#[derive(uniffi::Object)]
pub struct SmartShareHandle {
    runtime: Arc<Runtime>,
    node: Mutex<Option<SmartShareNode>>,
    event_queue: Arc<Mutex<VecDeque<FfiNodeEvent>>>,
}

/// Bidirectional raw QUIC stream handle exposed to Kotlin for Android App Streaming.
#[derive(uniffi::Object)]
pub struct FfiAppStream {
    runtime: Arc<Runtime>,
    send: tokio::sync::Mutex<SendStream>,
    recv: tokio::sync::Mutex<RecvStream>,
}

#[uniffi::export]
impl FfiAppStream {
    #[uniffi::constructor]
    pub fn accept_tunnel(
        handle: Arc<SmartShareHandle>,
        tunnel_id: String,
        timeout_ms: u32,
    ) -> Result<Arc<Self>, FfiError> {
        let node = handle.get_node()?;
        let (send, recv) = handle.runtime.block_on(node.take_socket_tunnel(
            &tunnel_id,
            Duration::from_millis(timeout_ms as u64),
        ))?;
        Ok(Arc::new(Self {
            runtime: Arc::clone(&handle.runtime),
            send: tokio::sync::Mutex::new(send),
            recv: tokio::sync::Mutex::new(recv),
        }))
    }

    #[uniffi::constructor]
    pub fn accept_video(
        handle: Arc<SmartShareHandle>,
        session_id: String,
        timeout_ms: u32,
    ) -> Result<Arc<Self>, FfiError> {
        let node = handle.get_node()?;
        let (send, recv) = handle.runtime.block_on(node.take_app_stream(
            &session_id,
            AppStreamRole::Video,
            Duration::from_millis(timeout_ms as u64),
        ))?;
        Ok(Arc::new(Self {
            runtime: Arc::clone(&handle.runtime),
            send: tokio::sync::Mutex::new(send),
            recv: tokio::sync::Mutex::new(recv),
        }))
    }

    pub fn write_chunk(&self, bytes: Vec<u8>) -> Result<(), FfiError> {
        self.runtime.block_on(async {
            let mut send = self.send.lock().await;
            send.write_all(&bytes)
                .await
                .map_err(|e| FfiError::Message { msg: e.to_string() })
        })
    }

    pub fn read_chunk(&self, max_bytes: u32) -> Result<Vec<u8>, FfiError> {
        self.runtime.block_on(async {
            let mut recv = self.recv.lock().await;
            let mut buf = vec![0u8; max_bytes.max(1) as usize];
            match recv.read(&mut buf).await {
                Ok(Some(n)) => {
                    buf.truncate(n);
                    Ok(buf)
                }
                Ok(None) => Ok(Vec::new()),
                Err(e) => Err(FfiError::Message { msg: e.to_string() }),
            }
        })
    }

    pub fn finish(&self) {
        self.runtime.block_on(async {
            let mut send = self.send.lock().await;
            let _ = send.finish();
        });
    }
}

impl SmartShareHandle {
    fn get_node(&self) -> Result<SmartShareNode, FfiError> {
        self.node
            .lock()
            .unwrap()
            .as_ref()
            .cloned()
            .ok_or_else(|| FfiError::Message {
                msg: "Stopped".into(),
            })
    }
}

#[uniffi::export]
impl SmartShareHandle {
    #[uniffi::constructor]
    pub fn start(
        config_dir: String,
        receive_dir: String,
        device_name: Option<String>,
        bind_port: u16,
    ) -> Result<Arc<Self>, FfiError> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| FfiError::Message { msg: e.to_string() })?,
        );

        let cfg = NodeConfig {
            config_dir: PathBuf::from(config_dir),
            device_name,
            os: "android".to_string(),
            bind_addr: SocketAddr::from(([0, 0, 0, 0], bind_port)),
            receive_dir: Some(PathBuf::from(receive_dir)),
            enable_mdns: true,
            accept_incoming_pairs: false,
        };

        let node = runtime.block_on(SmartShareNode::start(cfg))?;
        let mut rx = node.subscribe();
        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(64)));
        let queue_bg = Arc::clone(&queue);
        runtime.spawn(async move {
            let mut last_progress: HashMap<(String, usize), Instant> = HashMap::new();
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        // Throttle intermediate TransferProgress updates to ~10 Hz per file.
                        if let NodeEvent::TransferProgress(ref p) = ev {
                            let finished = p.bytes_done >= p.total_bytes;
                            let key = (p.transfer_id.clone(), p.file_index);
                            let now = Instant::now();
                            if !finished {
                                if let Some(prev) = last_progress.get(&key) {
                                    if now.duration_since(*prev) < Duration::from_millis(100) {
                                        continue;
                                    }
                                }
                                last_progress.insert(key, now);
                            } else {
                                last_progress.remove(&key);
                            }
                        }
                        if let NodeEvent::TransferCompleted { ref transfer_id, .. } = ev {
                            last_progress.retain(|(tid, _), _| tid != transfer_id);
                        }
                        if let Some(ffi_ev) = convert_event(ev) {
                            let mut q = queue_bg.lock().unwrap();
                            if q.len() >= 256 {
                                q.pop_front();
                            }
                            q.push_back(ffi_ev);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        });

        Ok(Arc::new(Self {
            runtime,
            node: Mutex::new(Some(node)),
            event_queue: queue,
        }))
    }

    pub fn device_id(&self) -> Result<String, FfiError> {
        Ok(self.get_node()?.identity().device_id.clone())
    }

    pub fn local_addr(&self) -> Result<String, FfiError> {
        Ok(self.get_node()?.local_addr().to_string())
    }

    pub fn pairing_uri(&self, advertise_addr: Option<String>) -> Result<String, FfiError> {
        let node = self.get_node()?;
        let parsed = advertise_addr
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.parse::<SocketAddr>())
            .transpose()
            .map_err(|e| FfiError::Message { msg: e.to_string() })?;
        Ok(self.runtime.block_on(node.pairing_uri(parsed)).encode())
    }

    pub fn set_pairing_mode(&self, enabled: bool) -> Result<(), FfiError> {
        self.get_node()?.set_accept_incoming_pairs(enabled);
        Ok(())
    }

    pub fn approve_pair(&self, device_id: String, accept: bool) -> Result<bool, FfiError> {
        Ok(self.get_node()?.approve_pair(&device_id, accept))
    }

    pub fn approve_transfer(&self, transfer_id: String, accept: bool) -> Result<bool, FfiError> {
        Ok(self.get_node()?.approve_transfer(&transfer_id, accept))
    }

    pub fn pair_with_uri(&self, uri: String) -> Result<FfiPairedDevice, FfiError> {
        let parsed = PairingUri::parse(&uri)?;
        let node = self.get_node()?;
        let (dev, _sas) = self
            .runtime
            .block_on(node.pair_with(parsed.addr, Some(parsed.fingerprint)))?;
        Ok(FfiPairedDevice {
            device_id: dev.device_id,
            name: dev.name,
            os: dev.os,
            last_addr: dev.last_addr,
        })
    }

    pub fn pair_with_addr(&self, addr: String) -> Result<FfiPairedDevice, FfiError> {
        let parsed: SocketAddr = addr
            .parse()
            .map_err(|e| FfiError::Message { msg: format!("{e}") })?;
        let node = self.get_node()?;
        let (dev, _sas) = self.runtime.block_on(node.pair_with(parsed, None))?;
        Ok(FfiPairedDevice {
            device_id: dev.device_id,
            name: dev.name,
            os: dev.os,
            last_addr: dev.last_addr,
        })
    }

    pub fn unpair(&self, device_id: String) -> Result<bool, FfiError> {
        let node = self.get_node()?;
        Ok(self.runtime.block_on(node.unpair(&device_id))?)
    }

    pub fn paired_devices(&self) -> Result<Vec<FfiPairedDevice>, FfiError> {
        let node = self.get_node()?;
        let list = self.runtime.block_on(node.paired_devices());
        Ok(list
            .into_iter()
            .map(|d| FfiPairedDevice {
                device_id: d.device_id,
                name: d.name,
                os: d.os,
                last_addr: d.last_addr,
            })
            .collect())
    }

    pub fn discovered_peers(&self) -> Result<Vec<FfiDiscoveredPeer>, FfiError> {
        let peers = self.get_node()?.discovered_peers();
        Ok(peers
            .into_iter()
            .map(|p| FfiDiscoveredPeer {
                device_id: p.device_id,
                name: p.name,
                os: p.os,
                fingerprint: p.fingerprint,
                addr: p.addrs.first().map(|a| a.to_string()).unwrap_or_default(),
            })
            .collect())
    }

    pub fn drain_events(&self, wait_ms: u32) -> Vec<FfiNodeEvent> {
        if wait_ms > 0 {
            let start = std::time::Instant::now();
            let timeout = Duration::from_millis(wait_ms as u64);
            while self.event_queue.lock().unwrap().is_empty() && start.elapsed() < timeout {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        let mut q = self.event_queue.lock().unwrap();
        q.drain(..).collect()
    }

    pub fn send_clipboard_text(&self, device_id: String, text: String) -> Result<(), FfiError> {
        let node = self.get_node()?;
        let payload = ClipboardPayload::text(text, node.identity().device_id.clone());
        node.mark_local_clipboard_seen(&payload.sha256);
        self.runtime
            .block_on(node.send_clipboard(&device_id, payload))?;
        Ok(())
    }

    pub fn send_clipboard_image(
        &self,
        device_id: String,
        mime: String,
        bytes: Vec<u8>,
    ) -> Result<(), FfiError> {
        let node = self.get_node()?;
        let payload = ClipboardPayload::image(mime, &bytes, node.identity().device_id.clone());
        node.mark_local_clipboard_seen(&payload.sha256);
        self.runtime
            .block_on(node.send_clipboard(&device_id, payload))?;
        Ok(())
    }

    pub fn send_paths(&self, device_id: String, paths: Vec<String>) -> Result<String, FfiError> {
        let node = self.get_node()?;
        let pb: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        Ok(self.runtime.block_on(node.send_paths(&device_id, &pb))?)
    }

    pub fn send_handoff_url(
        &self,
        device_id: String,
        url: String,
        title: Option<String>,
    ) -> Result<(), FfiError> {
        let node = self.get_node()?;
        self.runtime
            .block_on(node.send_handoff_url(&device_id, url, title))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_notification(
        &self,
        device_id: String,
        id: String,
        package_name: Option<String>,
        app_name: String,
        title: String,
        body: String,
        can_reply: bool,
    ) -> Result<(), FfiError> {
        let node = self.get_node()?;
        self.runtime.block_on(node.send_notification(
            &device_id,
            id,
            package_name,
            app_name,
            title,
            body,
            can_reply,
        ))?;
        Ok(())
    }

    pub fn send_notification_action(
        &self,
        device_id: String,
        id: String,
        dismiss: bool,
        reply_text: Option<String>,
    ) -> Result<(), FfiError> {
        let node = self.get_node()?;
        let action = if dismiss {
            NotificationActionKind::Dismiss
        } else {
            NotificationActionKind::Reply {
                text: reply_text.unwrap_or_default(),
            }
        };
        self.runtime
            .block_on(node.send_notification_action(&device_id, id, action))?;
        Ok(())
    }

    pub fn send_media_control(&self, device_id: String, action: FfiMediaAction) -> Result<(), FfiError> {
        let node = self.get_node()?;
        self.runtime
            .block_on(node.send_media_control(&device_id, action.into()))?;
        Ok(())
    }

    pub fn ring_device(&self, device_id: String, active: bool) -> Result<(), FfiError> {
        let node = self.get_node()?;
        self.runtime.block_on(node.send_ring(&device_id, active))?;
        Ok(())
    }

    pub fn send_battery_status(
        &self,
        device_id: String,
        level: u8,
        charging: bool,
    ) -> Result<(), FfiError> {
        let node = self.get_node()?;
        self.runtime
            .block_on(node.send_battery_status(&device_id, level, charging))?;
        Ok(())
    }

    /// Takes ownership of a detached Unix socket FD and pumps it bidirectionally
    /// against an incoming QUIC `SocketTunnel` completely inside Tokio (zero JNA allocations).
    pub fn pump_tunnel_fd(
        &self,
        tunnel_id: String,
        raw_fd: i32,
        timeout_ms: u32,
    ) -> Result<(), FfiError> {
        #[cfg(unix)]
        {
            use std::os::unix::io::FromRawFd;
            let node = self.get_node()?;
            let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(raw_fd) };
            std_stream
                .set_nonblocking(true)
                .map_err(|e| FfiError::Message { msg: e.to_string() })?;

            let _guard = self.runtime.enter();
            let mut unix = tokio::net::UnixStream::from_std(std_stream)
                .map_err(|e| FfiError::Message { msg: e.to_string() })?;

            self.runtime.spawn(async move {
                if let Ok((mut q_send, mut q_recv)) = node
                    .take_socket_tunnel(&tunnel_id, Duration::from_millis(timeout_ms as u64))
                    .await
                {
                    let mut joined = tokio::io::join(&mut q_recv, &mut q_send);
                    let _ = tokio::io::copy_bidirectional_with_sizes(&mut unix, &mut joined, 65536, 65536).await;
                    let _ = q_send.finish();
                }
            });
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = (tunnel_id, raw_fd, timeout_ms);
            Err(FfiError::Message {
                msg: "pump_tunnel_fd is only supported on Unix platforms".into(),
            })
        }
    }

    pub fn set_local_apps(&self, apps: Vec<FfiAppEntry>) -> Result<(), FfiError> {
        let node = self.get_node()?;
        let mapped = apps
            .into_iter()
            .map(|a| AppEntry {
                package_name: a.package_name,
                label: a.label,
            })
            .collect();
        self.runtime.block_on(node.set_local_apps(mapped));
        Ok(())
    }

    pub fn fulfill_app_icons(
        &self,
        request_id: String,
        icons: Vec<FfiAppIconEntry>,
    ) -> Result<(), FfiError> {
        let node = self.get_node()?;
        let mapped = icons
            .into_iter()
            .map(|i| AppIconEntry {
                package_name: i.package_name,
                png_base64: i.png_base64,
            })
            .collect();
        node.fulfill_app_icons(&request_id, mapped);
        Ok(())
    }

    pub fn set_local_recent_apps(&self, apps: Vec<FfiRecentAppEntry>) -> Result<(), FfiError> {
        let node = self.get_node()?;
        let mapped = apps
            .into_iter()
            .map(|a| RecentAppEntry {
                package_name: a.package_name,
                label: a.label,
                task_id: a.task_id,
                display_id: a.display_id,
            })
            .collect();
        self.runtime.block_on(node.set_local_recent_apps(mapped));
        Ok(())
    }

    pub fn send_call_event(
        &self,
        device_id: String,
        state: FfiCallState,
        caller_name: String,
        caller_number: String,
        timestamp_ms: i64,
    ) -> Result<(), FfiError> {
        let node = self.get_node()?;
        self.runtime.block_on(node.send_call_event(
            &device_id,
            state.into(),
            caller_name,
            caller_number,
            timestamp_ms,
        ))?;
        Ok(())
    }

    pub fn stop(&self) {
        if let Some(node) = self.node.lock().unwrap().take() {
            node.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_handle_lifecycle_and_apps() {
        let tmp = tempfile::tempdir().unwrap();
        let handle = SmartShareHandle::start(
            tmp.path().join("cfg").to_string_lossy().into_owned(),
            tmp.path().join("rx").to_string_lossy().into_owned(),
            Some("TestPhone".into()),
            0,
        )
        .unwrap();

        assert_eq!(handle.device_id().unwrap().len(), 16);
        assert!(handle.pairing_uri(None).unwrap().starts_with("smartshare://pair?"));
        handle
            .set_local_apps(vec![FfiAppEntry {
                package_name: "org.example.app".into(),
                label: "Example".into(),
            }])
            .unwrap();
        let _ = handle.drain_events(10);
        handle.stop();
    }

    #[test]
    fn ffi_app_stream_tunnel_roundtrip() {
        let tmp_pc = tempfile::tempdir().unwrap();
        let tmp_ph = tempfile::tempdir().unwrap();

        let pc = SmartShareHandle::start(
            tmp_pc.path().join("cfg").to_string_lossy().into_owned(),
            tmp_pc.path().join("rx").to_string_lossy().into_owned(),
            Some("TestPC".into()),
            0,
        )
        .unwrap();
        let ph = SmartShareHandle::start(
            tmp_ph.path().join("cfg").to_string_lossy().into_owned(),
            tmp_ph.path().join("rx").to_string_lossy().into_owned(),
            Some("TestPhone".into()),
            0,
        )
        .unwrap();

        ph.set_pairing_mode(true).unwrap();
        let loopback = format!("127.0.0.1:{}", ph.get_node().unwrap().local_addr().port());
        let uri = ph.pairing_uri(Some(loopback)).unwrap();
        let paired_ph = pc.pair_with_uri(uri).unwrap();

        let pc_node = pc.get_node().unwrap();
        let (sid, mut pc_send, mut pc_recv) = pc
            .runtime
            .block_on(pc_node.open_app_stream(
                &paired_ph.device_id,
                Some("org.videolan.vlc".into()),
                1280,
                720,
                240,
                false,
                AppStreamRole::Video,
            ))
            .unwrap();

        let stream = FfiAppStream::accept_video(Arc::clone(&ph), sid, 3000).unwrap();
        stream.write_chunk(b"nalu-bytes".to_vec()).unwrap();

        let mut buf = [0u8; 10];
        pc.runtime.block_on(pc_recv.read_exact(&mut buf)).unwrap();
        assert_eq!(&buf, b"nalu-bytes");

        pc.runtime.block_on(pc_send.write_all(b"ack")).unwrap();
        assert_eq!(stream.read_chunk(16).unwrap(), b"ack");

        stream.finish();
        pc.stop();
        ph.stop();
    }

    #[cfg(unix)]
    #[test]
    fn ffi_pump_tunnel_fd_roundtrip() {
        use std::io::{Read, Write};
        use std::os::unix::io::IntoRawFd;

        let tmp_pc = tempfile::tempdir().unwrap();
        let tmp_ph = tempfile::tempdir().unwrap();

        let pc = SmartShareHandle::start(
            tmp_pc.path().join("cfg").to_string_lossy().into_owned(),
            tmp_pc.path().join("rx").to_string_lossy().into_owned(),
            Some("TestPC".into()),
            0,
        )
        .unwrap();
        let ph = SmartShareHandle::start(
            tmp_ph.path().join("cfg").to_string_lossy().into_owned(),
            tmp_ph.path().join("rx").to_string_lossy().into_owned(),
            Some("TestPhone".into()),
            0,
        )
        .unwrap();

        ph.set_pairing_mode(true).unwrap();
        let loopback = format!("127.0.0.1:{}", ph.get_node().unwrap().local_addr().port());
        let uri = ph.pairing_uri(Some(loopback)).unwrap();
        let paired_ph = pc.pair_with_uri(uri).unwrap();

        let (mut app_side, rust_side) = std::os::unix::net::UnixStream::pair().unwrap();
        let pc_node = pc.get_node().unwrap();
        let (tid, mut pc_send, mut pc_recv) = pc
            .runtime
            .block_on(pc_node.open_socket_tunnel(&paired_ph.device_id, "scrcpy_fd"))
            .unwrap();

        ph.pump_tunnel_fd(tid, rust_side.into_raw_fd(), 3000)
            .unwrap();

        app_side.write_all(b"fast-video").unwrap();
        let mut rbuf = [0u8; 10];
        pc.runtime.block_on(pc_recv.read_exact(&mut rbuf)).unwrap();
        assert_eq!(&rbuf, b"fast-video");

        pc.runtime.block_on(pc_send.write_all(b"fast-touch")).unwrap();
        app_side.read_exact(&mut rbuf).unwrap();
        assert_eq!(&rbuf, b"fast-touch");

        pc.stop();
        ph.stop();
    }

    #[test]
    fn ffi_app_icons_roundtrip_and_png_validation() {
        let valid_png: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let valid_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, valid_png);
        assert_eq!(
            AppIconEntry {
                package_name: "org.example.app".into(),
                png_base64: valid_b64.clone(),
            }
            .decoded_png_bytes()
            .as_deref(),
            Some(valid_png)
        );
        assert!(AppIconEntry {
            package_name: "org.example.bad".into(),
            png_base64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"not-a-png"),
        }
        .decoded_png_bytes()
        .is_none());

        let tmp_pc = tempfile::tempdir().unwrap();
        let tmp_ph = tempfile::tempdir().unwrap();
        let pc = SmartShareHandle::start(
            tmp_pc.path().join("cfg").to_string_lossy().into_owned(),
            tmp_pc.path().join("rx").to_string_lossy().into_owned(),
            Some("TestPC".into()),
            0,
        )
        .unwrap();
        let ph = SmartShareHandle::start(
            tmp_ph.path().join("cfg").to_string_lossy().into_owned(),
            tmp_ph.path().join("rx").to_string_lossy().into_owned(),
            Some("TestPhone".into()),
            0,
        )
        .unwrap();

        ph.set_pairing_mode(true).unwrap();
        let loopback = format!("127.0.0.1:{}", ph.get_node().unwrap().local_addr().port());
        let paired_ph = pc.pair_with_uri(ph.pairing_uri(Some(loopback)).unwrap()).unwrap();

        let pc_node = pc.get_node().unwrap();
        let ph_id = paired_ph.device_id.clone();
        let req_task = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(pc_node.request_app_icons(&ph_id, vec!["org.example.app".into()], 96))
        });

        let mut fulfilled = false;
        for _ in 0..40 {
            for ev in ph.drain_events(100) {
                if let FfiNodeEvent::AppIconsRequested {
                    request_id,
                    packages,
                    size_px,
                    ..
                } = ev
                {
                    assert_eq!(packages, vec!["org.example.app"]);
                    assert_eq!(size_px, 96);
                    ph.fulfill_app_icons(
                        request_id,
                        vec![FfiAppIconEntry {
                            package_name: "org.example.app".into(),
                            png_base64: valid_b64.clone(),
                        }],
                    )
                    .unwrap();
                    fulfilled = true;
                }
            }
            if fulfilled {
                break;
            }
        }
        assert!(fulfilled, "Phone should receive AppIconsRequested");
        let icons = req_task.join().unwrap().unwrap();
        assert_eq!(icons.len(), 1);
        assert_eq!(icons[0].package_name, "org.example.app");
        assert_eq!(icons[0].decoded_png_bytes().as_deref(), Some(valid_png));

        pc.stop();
        ph.stop();
    }
}
