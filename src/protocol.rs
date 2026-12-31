use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::clipboard::ClipboardPayload;
use crate::error::{Result, SmartShareError};

pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_CONTROL_FRAME_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (fits clipboard images)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub name: String,
    pub os: String,
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntryMeta {
    pub index: usize,
    /// Safe POSIX-style relative path (e.g. "Photos/trip.jpg").
    pub relative_path: String,
    pub size: u64,
    pub sha256: String,
    pub mime: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppEntry {
    pub package_name: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppIconEntry {
    pub package_name: String,
    pub png_base64: String,
}

impl AppIconEntry {
    /// Decodes the base64 payload and checks the PNG signature + 512 KiB size cap.
    pub fn decoded_png_bytes(&self) -> Option<Vec<u8>> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(self.png_base64.trim())
            .ok()?;
        const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
        if bytes.len() < 8 || bytes.len() > 512 * 1024 || &bytes[..8] != PNG_MAGIC {
            return None;
        }
        Some(bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecentAppEntry {
    pub package_name: String,
    pub label: String,
    pub task_id: u32,
    pub display_id: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CallState {
    Ringing,
    Active,
    Ended,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CallActionKind {
    Answer,
    Decline,
    End,
    Mute,
    Dial { number: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NotificationActionKind {
    Dismiss,
    Reply { text: String },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MediaAction {
    PlayPause,
    Next,
    Previous,
    Stop,
    VolumeUp,
    VolumeDown,
    Mute,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppStreamRole {
    Video,
    Audio,
    Control,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Hello {
        device: DeviceInfo,
    },
    PairRequest {
        device: DeviceInfo,
        sas_code: String,
    },
    PairResponse {
        accepted: bool,
        device: DeviceInfo,
        reason: Option<String>,
    },
    ClipboardUpdate {
        payload: ClipboardPayload,
    },
    TransferOffer {
        transfer_id: String,
        files: Vec<FileEntryMeta>,
        total_bytes: u64,
    },
    TransferDecision {
        transfer_id: String,
        accepted: bool,
        /// Per-file byte offsets the receiver already has staged (enables seamless resume).
        resume_offsets: Vec<u64>,
        reason: Option<String>,
    },
    HandoffUrl {
        url: String,
        title: Option<String>,
    },
    NotificationPush {
        id: String,
        #[serde(default)]
        package_name: Option<String>,
        app_name: String,
        title: String,
        body: String,
        otp_code: Option<String>,
        can_reply: bool,
        timestamp_ms: i64,
    },
    NotificationAction {
        id: String,
        action: NotificationActionKind,
    },
    MediaControl {
        action: MediaAction,
    },
    RingDevice {
        active: bool,
    },
    BatteryStatus {
        level: u8,
        charging: bool,
        timestamp_ms: i64,
    },
    AppListRequest,
    AppListResponse {
        apps: Vec<AppEntry>,
    },
    AppIconsRequest {
        request_id: String,
        packages: Vec<String>,
        size_px: u32,
    },
    AppIconsResponse {
        icons: Vec<AppIconEntry>,
    },
    RecentAppsRequest,
    RecentAppsResponse {
        apps: Vec<RecentAppEntry>,
    },
    LaunchAppOnDisplay {
        package_name: String,
        display_id: u32,
    },
    CallEvent {
        state: CallState,
        caller_name: String,
        caller_number: String,
        timestamp_ms: i64,
    },
    CallAction {
        action: CallActionKind,
    },
    AppStreamRequest {
        session_id: String,
        /// Package name for per-app VirtualDisplay; `None` mirrors the whole phone screen.
        package_name: Option<String>,
        width: u32,
        height: u32,
        dpi: u32,
        audio: bool,
    },
    AppStreamReady {
        session_id: String,
        accepted: bool,
        error: Option<String>,
    },
    AppStreamStop {
        session_id: String,
    },
    LaunchScrcpy {
        session_id: String,
        args: String,
    },
    StopScrcpy {
        session_id: String,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
}

/// First frame on each dedicated binary file-transfer QUIC stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStreamHeader {
    pub transfer_id: String,
    pub file_index: usize,
    pub relative_path: String,
    pub total_size: u64,
    pub resume_offset: u64,
    pub sha256: String,
}

/// Final response sent back by the receiver on the file-transfer stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferStreamAck {
    pub transfer_id: String,
    pub file_index: usize,
    pub received_bytes: u64,
    pub ok: bool,
    pub error: Option<String>,
}

pub async fn write_json_frame<W, T>(writer: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(SmartShareError::Protocol(format!(
            "Frame exceeds max size ({} > {})",
            payload.len(),
            MAX_CONTROL_FRAME_BYTES
        )));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_json_frame<R, T>(reader: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_BYTES {
        return Err(SmartShareError::Protocol(format!(
            "Incoming frame exceeds max size ({len} > {MAX_CONTROL_FRAME_BYTES})"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "stream_kind", rename_all = "snake_case")]
pub enum StreamPrelude {
    Control,
    FileTransfer { header: TransferStreamHeader },
    AppStream { session_id: String, role: AppStreamRole },
    SocketTunnel {
        tunnel_id: String,
        socket_name: String,
        #[serde(default)]
        seq: u64,
    },
}
