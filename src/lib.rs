pub mod clipboard;
pub mod error;
#[cfg(feature = "uniffi")]
pub mod ffi;
pub mod identity;
pub mod node;
pub mod protocol;
pub mod store;
pub mod transfer;
pub mod transport;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

pub use clipboard::{ClipboardContent, ClipboardPayload, EchoGuard};
pub use error::{Result, SmartShareError};
pub use identity::{sas_code, DeviceIdentity, PairingUri};
pub use node::{NodeConfig, NodeEvent, SmartShareNode};
pub use protocol::{ControlMessage, DeviceInfo, FileEntryMeta, PROTOCOL_VERSION};
pub use store::{DeviceStore, PairedDevice, TrustPolicy};
pub use transfer::{TransferDirection, TransferProgress};
pub use transport::{DiscoveredPeer, DiscoveryBackend, MdnsDiscovery};
