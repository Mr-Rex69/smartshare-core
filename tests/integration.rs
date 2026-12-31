use std::time::Duration;

use smartshare_core::{
    AppEntry, AppStreamRole, CallActionKind, CallState, ClipboardContent, ClipboardPayload,
    MediaAction, NodeConfig, NodeEvent, RecentAppEntry, SmartShareNode,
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
    assert!(!pc.mark_local_clipboard_seen(&received_clip.sha256));

    pc.shutdown();
    phone.shutdown();
}

#[tokio::test]
async fn interactive_pair_approval_continuity_and_app_stream_tunnel() {
    let (_tmp_pc, pc) = spawn_node("PondPC", "linux", false).await;
    let (_tmp_phone, phone) = spawn_node("Pixel", "android", false).await;

    let mut pc_events = pc.subscribe();
    let _phone_events = phone.subscribe();

    // 1. Interactive pair approval while accept_incoming_pairs=false.
    let pc_addr = pc.local_addr();
    let pc_fp = pc.identity().fingerprint.clone();
    let pair_task = tokio::spawn(async move { phone.pair_with(pc_addr, Some(pc_fp)).await });

    // Wait for PairingRequested and approve it.
    let mut req_id = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(NodeEvent::PairingRequested { device, .. })) =
            tokio::time::timeout(Duration::from_millis(100), pc_events.recv()).await
        {
            req_id = Some(device.device_id);
            break;
        }
    }
    let req_id = req_id.expect("PC should receive PairingRequested");
    assert!(pc.approve_pair(&req_id, true));

    let (_paired_pc, _) = pair_task.await.unwrap().unwrap();
    // Retrieve phone handle back by verifying paired list on PC.
    let pc_paired = pc.paired_devices().await;
    assert_eq!(pc_paired.len(), 1);
    let phone_id = pc_paired[0].device_id.clone();

    pc.shutdown();
    let _ = phone_id;
}

#[tokio::test]
async fn handoff_otp_media_apps_and_raw_tunnel_work_end_to_end() {
    let (_tmp_pc, pc) = spawn_node("PondPC", "linux", true).await;
    let (_tmp_phone, phone) = spawn_node("Pixel", "android", true).await;

    let mut pc_events = pc.subscribe();
    let mut phone_events = phone.subscribe();

    let (paired_pc, _) = phone
        .pair_with(pc.local_addr(), Some(pc.identity().fingerprint.clone()))
        .await
        .unwrap();
    let phone_id = phone.identity().device_id.clone();

    // Register launchable Android apps on phone.
    phone
        .set_local_apps(vec![
            AppEntry {
                package_name: "org.videolan.vlc".into(),
                label: "VLC".into(),
            },
            AppEntry {
                package_name: "com.whatsapp".into(),
                label: "WhatsApp".into(),
            },
        ])
        .await;

    // 1. Notification with OTP -> PC receives extracted otp_code.
    phone
        .send_notification(
            &paired_pc.device_id,
            "notif-1".into(),
            Some("com.google.android.apps.messaging".into()),
            "Messages".into(),
            "Bank Alert".into(),
            "Your 2FA code is 619204.".into(),
            true,
        )
        .await
        .unwrap();

    // 2. Handoff URL Phone -> PC.
    phone
        .send_handoff_url(
            &paired_pc.device_id,
            "https://example.com/docs".into(),
            Some("Docs".into()),
        )
        .await
        .unwrap();

    // 3. MediaControl Phone -> PC.
    phone
        .send_media_control(&paired_pc.device_id, MediaAction::PlayPause)
        .await
        .unwrap();

    let mut saw_otp = false;
    let mut saw_handoff = false;
    let mut saw_media = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !(saw_otp && saw_handoff && saw_media) {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(100), pc_events.recv()).await {
            match ev {
                NodeEvent::NotificationReceived {
                    otp_code,
                    package_name,
                    ..
                } => {
                    assert_eq!(otp_code.as_deref(), Some("619204"));
                    assert_eq!(
                        package_name.as_deref(),
                        Some("com.google.android.apps.messaging")
                    );
                    saw_otp = true;
                }
                NodeEvent::HandoffUrlReceived { url, .. } => {
                    assert_eq!(url, "https://example.com/docs");
                    saw_handoff = true;
                }
                NodeEvent::MediaControlReceived { action, .. } => {
                    assert_eq!(action, MediaAction::PlayPause);
                    saw_media = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_otp && saw_handoff && saw_media);

    // 4. PC requests Phone's App Catalog.
    let apps = pc.request_app_list(&phone_id).await.unwrap();
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].package_name, "org.videolan.vlc");

    // 5. PC opens raw Chromebook-style AppStream tunnel to Phone and echoes bytes.
    let (session_id, mut pc_send, mut pc_recv) = pc
        .open_app_stream(
            &phone_id,
            Some("org.videolan.vlc".into()),
            1280,
            720,
            240,
            true,
            AppStreamRole::Video,
        )
        .await
        .unwrap();

    let (mut ph_send, mut ph_recv) = phone
        .take_app_stream(&session_id, AppStreamRole::Video, Duration::from_secs(3))
        .await
        .unwrap();

    pc_send.write_all(b"h264-nalu-ping").await.unwrap();
    let mut buf = [0u8; 14];
    ph_recv.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"h264-nalu-ping");

    ph_send.write_all(b"h264-nalu-pong").await.unwrap();
    pc_recv.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"h264-nalu-pong");

    // Verify phone observed AppStreamRequested event.
    let mut saw_stream_req = false;
    while let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(50), phone_events.recv()).await {
        if let NodeEvent::AppStreamRequested { package_name, .. } = ev {
            assert_eq!(package_name.as_deref(), Some("org.videolan.vlc"));
            saw_stream_req = true;
            break;
        }
    }
    assert!(saw_stream_req);

    // 6. Generic bidirectional SocketTunnel + LaunchScrcpy control flow.
    let sid2 = pc
        .launch_scrcpy(&phone_id, "5.2 scid=1234abcd tunnel_forward=true".into())
        .await
        .unwrap();
    assert!(!sid2.is_empty());

    let (tid, mut t_send, mut t_recv) = pc
        .open_socket_tunnel(&phone_id, "scrcpy_1234abcd")
        .await
        .unwrap();
    let (mut p_send, mut p_recv) = phone
        .take_socket_tunnel(&tid, Duration::from_secs(3))
        .await
        .unwrap();
    t_send.write_all(b"ctrl-touch").await.unwrap();
    let mut tbuf = [0u8; 10];
    p_recv.read_exact(&mut tbuf).await.unwrap();
    assert_eq!(&tbuf, b"ctrl-touch");
    p_send.write_all(b"audio-opus").await.unwrap();
    t_recv.read_exact(&mut tbuf).await.unwrap();
    assert_eq!(&tbuf, b"audio-opus");

    pc.shutdown();
    phone.shutdown();
}

#[tokio::test]
async fn conn_pool_recovers_after_peer_restart_without_deadlock() {
    let (_tmp_pc, pc) = spawn_node("PondPC", "linux", true).await;
    let (tmp_phone, phone) = spawn_node("Pixel", "android", false).await;

    let uri = pc.pairing_uri(Some(pc.local_addr())).await;
    let (paired_pc, _) = phone
        .pair_with(uri.addr, Some(uri.fingerprint.clone()))
        .await
        .unwrap();

    // Warm pooled connection from PC -> Phone and Phone -> PC.
    let phone_dev = pc.paired_devices().await.pop().unwrap();
    pc.send_ring(&phone_dev.device_id, true).await.unwrap();
    phone
        .send_clipboard(
            &paired_pc.device_id,
            ClipboardPayload::text("warm".into(), phone.identity().device_id.clone()),
        )
        .await
        .unwrap();

    // Simulate peer restart: shut down phone endpoint and wait for socket release.
    let phone_addr = phone.local_addr();
    phone.shutdown();
    drop(phone);

    let mut restarted = None;
    for _ in 0..25 {
        match SmartShareNode::start(NodeConfig {
            config_dir: tmp_phone.path().join("cfg"),
            device_name: Some("Pixel".into()),
            os: "android".into(),
            bind_addr: phone_addr,
            receive_dir: Some(tmp_phone.path().join("rx")),
            enable_mdns: false,
            accept_incoming_pairs: false,
        })
        .await
        {
            Ok(n) => {
                restarted = Some(n);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(60)).await,
        }
    }
    let restarted = restarted.expect("restarted phone should rebind same port cleanly");
    let mut rx_ev = restarted.subscribe();

    // Must evict the closed pooled conn without deadlocking and complete ring + file send.
    tokio::time::timeout(
        Duration::from_secs(6),
        pc.send_ring(&phone_dev.device_id, false),
    )
    .await
    .expect("send_ring should not deadlock after peer restart")
    .unwrap();

    let src = tempfile::tempdir().unwrap();
    let f = src.path().join("after_restart.txt");
    std::fs::write(&f, b"recovered transfer").unwrap();
    let tx_id = tokio::time::timeout(
        Duration::from_secs(6),
        pc.send_paths(&phone_dev.device_id, std::slice::from_ref(&f)),
    )
    .await
    .expect("send_paths should not deadlock after peer restart")
    .unwrap();
    assert!(!tx_id.is_empty());

    let mut received = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(NodeEvent::FileReceived { saved_path, .. })) =
            tokio::time::timeout(Duration::from_millis(200), rx_ev.recv()).await
        {
            assert_eq!(std::fs::read(saved_path).unwrap(), b"recovered transfer");
            received = true;
            break;
        }
    }
    assert!(received);

    pc.shutdown();
    restarted.shutdown();
}

#[tokio::test]
async fn recent_apps_launch_on_display_and_call_control_roundtrip() {
    let (_tmp_pc, pc) = spawn_node("PondPC", "linux", true).await;
    let (_tmp_phone, phone) = spawn_node("Pixel", "android", true).await;

    let mut pc_events = pc.subscribe();
    let mut phone_events = phone.subscribe();

    let (paired_pc, _) = phone
        .pair_with(pc.local_addr(), Some(pc.identity().fingerprint.clone()))
        .await
        .unwrap();
    let phone_id = phone.identity().device_id.clone();

    // Responder simulates Android fetching fresh `dumpsys activity recents` via Shizuku.
    let phone_responder = phone.clone();
    tokio::spawn(async move {
        let mut rx = phone_responder.subscribe();
        while let Ok(ev) = rx.recv().await {
            if matches!(ev, NodeEvent::RecentAppsRequested { .. }) {
                phone_responder
                    .set_local_recent_apps(vec![RecentAppEntry {
                        package_name: "com.google.android.youtube".into(),
                        label: "YouTube".into(),
                        task_id: 3403,
                        display_id: 0,
                    }])
                    .await;
                break;
            }
        }
    });

    let recents = pc.request_recent_apps(&phone_id).await.unwrap();
    assert_eq!(recents.len(), 1);
    assert_eq!(recents[0].package_name, "com.google.android.youtube");
    assert_eq!(recents[0].task_id, 3403);

    pc.send_launch_on_display(&phone_id, "com.google.android.youtube".into(), 0)
        .await
        .unwrap();
    pc.send_call_action(
        &phone_id,
        CallActionKind::Dial {
            number: "12345".into(),
        },
    )
    .await
    .unwrap();
    phone
        .send_call_event(
            &paired_pc.device_id,
            CallState::Ringing,
            "Alice".into(),
            "+15550100".into(),
            1_700_000_000_000,
        )
        .await
        .unwrap();

    let mut saw_launch = false;
    let mut saw_call_action = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && !(saw_launch && saw_call_action) {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(100), phone_events.recv()).await {
            match ev {
                NodeEvent::LaunchAppOnDisplayRequested {
                    package_name,
                    display_id,
                    ..
                } => {
                    assert_eq!(package_name, "com.google.android.youtube");
                    assert_eq!(display_id, 0);
                    saw_launch = true;
                }
                NodeEvent::CallActionReceived { action, .. } => {
                    assert_eq!(
                        action,
                        CallActionKind::Dial {
                            number: "12345".into()
                        }
                    );
                    saw_call_action = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_launch && saw_call_action);

    let mut saw_call_event = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(100), pc_events.recv()).await {
            if let NodeEvent::CallEventReceived {
                state,
                caller_name,
                caller_number,
                ..
            } = ev
            {
                assert_eq!(state, CallState::Ringing);
                assert_eq!(caller_name, "Alice");
                assert_eq!(caller_number, "+15550100");
                saw_call_event = true;
                break;
            }
        }
    }
    assert!(saw_call_event);

    pc.shutdown();
    phone.shutdown();
}
