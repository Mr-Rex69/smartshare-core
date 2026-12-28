use std::time::Duration;

use smartshare_core::{
    ClipboardContent, ClipboardPayload, NodeConfig, NodeEvent, SmartShareNode,
};

async fn spawn_node(name: &str, os: &str, accept_pairs: bool) -> (tempfile::TempDir, SmartShareNode) {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = NodeConfig {
        config_dir: tmp.path().join("cfg"),
        device_name: Some(name.into()),
        os: os.into(),
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        receive_dir: Some(tmp.path().join("rx")),
        enable_mdns: false,
        accept_incoming_pairs: accept_pairs,
    };
    let node = SmartShareNode::start(cfg).await.unwrap();
    (tmp, node)
}

#[tokio::test]
async fn end_to_end_pair_folder_transfer_and_clipboard() {
    let (_tmp_pc, pc) = spawn_node("PondPC", "linux", true).await;
    let (_tmp_phone, phone) = spawn_node("Pixel", "android", false).await;

    let mut pc_events = pc.subscribe();

    // 1. Pair using QR-style pairing URI.
    let uri = pc.pairing_uri(Some(pc.local_addr())).await;
    let (paired_pc, sas_a) = phone
        .pair_with(uri.addr, Some(uri.fingerprint.clone()))
        .await
        .unwrap();
    assert_eq!(paired_pc.name, "PondPC");
    assert_eq!(sas_a.len(), 6);

    // 2. Send a folder with nested file from Phone -> PC (auto-accepted because paired).
    let src_dir = tempfile::tempdir().unwrap();
    let album = src_dir.path().join("TripPhotos");
    std::fs::create_dir_all(&album).unwrap();
    let photo_path = album.join("sunset.bin");
    let content: Vec<u8> = (0..(400 * 1024)).map(|i| (i % 253) as u8).collect();
    std::fs::write(&photo_path, &content).unwrap();

    phone
        .send_paths(&paired_pc.device_id, std::slice::from_ref(&album))
        .await
        .unwrap();

    let mut got_file = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(200), pc_events.recv()).await {
            if let NodeEvent::FileReceived {
                relative_path,
                saved_path,
                ..
            } = ev
            {
                got_file = Some((relative_path, saved_path));
                break;
            }
        }
    }
    let (rel, saved) = got_file.expect("PC should have received file");
    assert_eq!(rel, "TripPhotos/sunset.bin");
    assert_eq!(std::fs::read(saved).unwrap(), content);

    // 3. Universal clipboard text sync Phone -> PC.
    let clip = ClipboardPayload::text("OTP: 482910".into(), phone.identity().device_id.clone());
    phone
        .send_clipboard(&paired_pc.device_id, clip.clone())
        .await
        .unwrap();

    let mut got_clip = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(200), pc_events.recv()).await {
            if let NodeEvent::ClipboardReceived { payload, .. } = ev {
                got_clip = Some(payload);
                break;
            }
        }
    }
    let received_clip = got_clip.expect("PC should have received clipboard");
    assert_eq!(
        received_clip.content,
        ClipboardContent::Text {
            text: "OTP: 482910".into()
        }
    );
    // Echo guard should now reject re-broadcasting the same payload back.
    assert!(!pc.mark_local_clipboard_seen(&received_clip.sha256));

    pc.shutdown();
    phone.shutdown();
}

#[tokio::test]
async fn unpaired_transfer_is_rejected() {
    let (_tmp_pc, pc) = spawn_node("PondPC", "linux", false).await;
    let (_tmp_phone, phone) = spawn_node("Stranger", "android", false).await;

    let res = phone
        .pair_with(pc.local_addr(), Some(pc.identity().fingerprint.clone()))
        .await;
    assert!(res.is_err());

    pc.shutdown();
    phone.shutdown();
}
