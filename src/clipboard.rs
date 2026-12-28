use std::collections::VecDeque;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClipboardContent {
    Text { text: String },
    Image { mime: String, data_b64: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClipboardPayload {
    pub content: ClipboardContent,
    pub sha256: String,
    pub timestamp_ms: i64,
    pub source_device_id: String,
}

impl ClipboardPayload {
    pub fn text(text: String, source_device_id: impl Into<String>) -> Self {
        let sha256 = hash_bytes(text.as_bytes());
        Self {
            content: ClipboardContent::Text { text },
            sha256,
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            source_device_id: source_device_id.into(),
        }
    }

    pub fn image(
        mime: impl Into<String>,
        bytes: &[u8],
        source_device_id: impl Into<String>,
    ) -> Self {
        let mime = mime.into();
        let mut hasher = Sha256::new();
        hasher.update(mime.as_bytes());
        hasher.update([0u8]);
        hasher.update(bytes);
        let sha256 = hex::encode(hasher.finalize());
        Self {
            content: ClipboardContent::Image {
                mime,
                data_b64: B64.encode(bytes),
            },
            sha256,
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            source_device_id: source_device_id.into(),
        }
    }

    pub fn decoded_image_bytes(&self) -> Option<Vec<u8>> {
        match &self.content {
            ClipboardContent::Image { data_b64, .. } => B64.decode(data_b64).ok(),
            ClipboardContent::Text { .. } => None,
        }
    }

    pub fn computed_sha256(&self) -> String {
        match &self.content {
            ClipboardContent::Text { text } => hash_bytes(text.as_bytes()),
            ClipboardContent::Image { mime, data_b64 } => {
                let bytes = B64.decode(data_b64).unwrap_or_default();
                let mut hasher = Sha256::new();
                hasher.update(mime.as_bytes());
                hasher.update([0u8]);
                hasher.update(&bytes);
                hex::encode(hasher.finalize())
            }
        }
    }
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Prevents clipboard echo loops when writing a remote update to the local OS clipboard.
pub struct EchoGuard {
    window: Duration,
    max_entries: usize,
    recent: VecDeque<(String, Instant)>,
}

impl Default for EchoGuard {
    fn default() -> Self {
        Self::new(Duration::from_secs(10), 64)
    }
}

impl EchoGuard {
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries,
            recent: VecDeque::new(),
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some((_, seen_at)) = self.recent.front() {
            if now.duration_since(*seen_at) > self.window {
                self.recent.pop_front();
            } else {
                break;
            }
        }
    }

    /// Record a hash that was received from a peer or just applied locally.
    pub fn mark_seen(&mut self, sha256: impl Into<String>) {
        let now = Instant::now();
        self.prune(now);
        let hash = sha256.into();
        if self.recent.iter().any(|(h, _)| h == &hash) {
            return;
        }
        if self.recent.len() >= self.max_entries {
            self.recent.pop_front();
        }
        self.recent.push_back((hash, now));
    }

    /// Returns true if the hash should be broadcast (not seen within the guard window).
    /// Also records the hash so rapid duplicate events are suppressed.
    pub fn should_broadcast(&mut self, sha256: &str) -> bool {
        let now = Instant::now();
        self.prune(now);
        if self.recent.iter().any(|(h, _)| h == sha256) {
            return false;
        }
        self.mark_seen(sha256.to_owned());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_guard_suppresses_duplicates_and_allows_after_window() {
        let mut guard = EchoGuard::new(Duration::from_millis(50), 8);
        let payload = ClipboardPayload::text("hello world".into(), "dev-a");

        assert!(guard.should_broadcast(&payload.sha256));
        assert!(!guard.should_broadcast(&payload.sha256));

        std::thread::sleep(Duration::from_millis(65));
        assert!(guard.should_broadcast(&payload.sha256));
    }

    #[test]
    fn echo_guard_blocks_echo_of_remote_apply() {
        let mut guard = EchoGuard::default();
        let incoming = ClipboardPayload::image("image/png", b"fakepng", "phone-1");
        guard.mark_seen(incoming.sha256.clone());

        assert!(!guard.should_broadcast(&incoming.sha256));
        assert_eq!(incoming.decoded_image_bytes().unwrap(), b"fakepng");
    }
}
