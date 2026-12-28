use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::identity::{DeviceIdentity, IdentityMaterial};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustPolicy {
    /// Auto-accept files & clipboard from paired devices; always prompt for unpaired.
    AutoAcceptPaired,
    /// Prompt before accepting incoming files even from paired devices.
    AlwaysPromptFiles,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self::AutoAcceptPaired
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub fingerprint: String,
    pub last_addr: Option<String>,
    pub paired_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub auto_accept_files: bool,
    pub sync_clipboard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedState {
    pub device_name: String,
    pub os: String,
    pub listen_port: u16,
    pub receive_dir: PathBuf,
    pub trust_policy: TrustPolicy,
    pub identity: IdentityMaterial,
    pub paired_devices: HashMap<String, PairedDevice>,
}

pub struct DeviceStore {
    path: PathBuf,
    pub state: PersistedState,
}

impl DeviceStore {
    pub fn default_config_dir() -> PathBuf {
        directories::ProjectDirs::from("org", "smartshare", "SmartShare")
            .map(|p| p.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".smartshare"))
    }

    pub fn default_receive_dir() -> PathBuf {
        directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(|d| d.join("SmartShare")))
            .unwrap_or_else(|| PathBuf::from("./SmartShareDownloads"))
    }

    pub fn default_device_name() -> String {
        std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "SmartShare Device".to_string())
    }

    pub fn load_or_create(
        config_dir: impl AsRef<Path>,
        device_name: Option<String>,
        os: impl Into<String>,
        listen_port: u16,
        receive_dir: Option<PathBuf>,
    ) -> Result<(Self, DeviceIdentity)> {
        let dir = config_dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let path = dir.join("state.json");

        if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            let state: PersistedState = serde_json::from_str(&raw)?;
            let identity = DeviceIdentity::from_material(&state.identity)?;
            return Ok((Self { path, state }, identity));
        }

        let name = device_name.unwrap_or_else(Self::default_device_name);
        let identity = DeviceIdentity::generate(&name)?;
        let rx_dir = receive_dir.unwrap_or_else(Self::default_receive_dir);
        std::fs::create_dir_all(&rx_dir)?;

        let state = PersistedState {
            device_name: name,
            os: os.into(),
            listen_port,
            receive_dir: rx_dir,
            trust_policy: TrustPolicy::default(),
            identity: identity.to_material(),
            paired_devices: HashMap::new(),
        };
        let store = Self { path, state };
        store.save()?;
        Ok((store, identity))
    }

    pub fn save(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let serialized = serde_json::to_string_pretty(&self.state)?;
        std::fs::write(&tmp, serialized)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn upsert_paired(&mut self, device: PairedDevice) -> Result<()> {
        self.state
            .paired_devices
            .insert(device.device_id.clone(), device);
        self.save()
    }

    pub fn remove_paired(&mut self, device_id: &str) -> Result<Option<PairedDevice>> {
        let removed = self.state.paired_devices.remove(device_id);
        if removed.is_some() {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn find_by_fingerprint(&self, fingerprint: &str) -> Option<&PairedDevice> {
        self.state
            .paired_devices
            .values()
            .find(|d| d.fingerprint == fingerprint)
    }

    pub fn is_paired_fingerprint(&self, fingerprint: &str) -> bool {
        self.find_by_fingerprint(fingerprint).is_some()
    }

    pub fn should_auto_accept_files(&self, fingerprint: &str) -> bool {
        match self.state.trust_policy {
            TrustPolicy::AutoAcceptPaired => self
                .find_by_fingerprint(fingerprint)
                .map(|d| d.auto_accept_files)
                .unwrap_or(false),
            TrustPolicy::AlwaysPromptFiles => false,
        }
    }

    pub fn should_sync_clipboard(&self, fingerprint: &str) -> bool {
        self.find_by_fingerprint(fingerprint)
            .map(|d| d.sync_clipboard)
            .unwrap_or(false)
    }

    pub fn set_receive_dir(&mut self, dir: PathBuf) -> Result<()> {
        std::fs::create_dir_all(&dir)?;
        self.state.receive_dir = dir;
        self.save()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
