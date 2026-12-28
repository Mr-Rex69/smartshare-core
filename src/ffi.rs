use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::runtime::Runtime;

use crate::clipboard::ClipboardPayload;
use crate::identity::PairingUri;
use crate::node::{NodeConfig, SmartShareNode};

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

/// Thread-safe handle exposed to Kotlin/Android via UniFFI.
#[derive(uniffi::Object)]
pub struct SmartShareHandle {
    runtime: Runtime,
    node: Mutex<Option<SmartShareNode>>,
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
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| FfiError::Message { msg: e.to_string() })?;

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
        Ok(Arc::new(Self {
            runtime,
            node: Mutex::new(Some(node)),
        }))
    }

    pub fn device_id(&self) -> Result<String, FfiError> {
        let guard = self.node.lock().unwrap();
        let node = guard
            .as_ref()
            .ok_or_else(|| FfiError::Message { msg: "Stopped".into() })?;
        Ok(node.identity().device_id.clone())
    }

    pub fn pair_with_uri(&self, uri: String) -> Result<FfiPairedDevice, FfiError> {
        let parsed = PairingUri::parse(&uri)?;
        let node = {
            let guard = self.node.lock().unwrap();
            guard
                .as_ref()
                .cloned()
                .ok_or_else(|| FfiError::Message { msg: "Stopped".into() })?
        };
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

    pub fn paired_devices(&self) -> Result<Vec<FfiPairedDevice>, FfiError> {
        let node = {
            let guard = self.node.lock().unwrap();
            guard
                .as_ref()
                .cloned()
                .ok_or_else(|| FfiError::Message { msg: "Stopped".into() })?
        };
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

    pub fn send_clipboard_text(&self, device_id: String, text: String) -> Result<(), FfiError> {
        let node = {
            let guard = self.node.lock().unwrap();
            guard
                .as_ref()
                .cloned()
                .ok_or_else(|| FfiError::Message { msg: "Stopped".into() })?
        };
        let payload = ClipboardPayload::text(text, node.identity().device_id.clone());
        node.mark_local_clipboard_seen(&payload.sha256);
        self.runtime
            .block_on(node.send_clipboard(&device_id, payload))?;
        Ok(())
    }

    pub fn send_paths(&self, device_id: String, paths: Vec<String>) -> Result<String, FfiError> {
        let node = {
            let guard = self.node.lock().unwrap();
            guard
                .as_ref()
                .cloned()
                .ok_or_else(|| FfiError::Message { msg: "Stopped".into() })?
        };
        let pb: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        Ok(self.runtime.block_on(node.send_paths(&device_id, &pb))?)
    }

    pub fn stop(&self) {
        if let Some(node) = self.node.lock().unwrap().take() {
            node.shutdown();
        }
    }
}
