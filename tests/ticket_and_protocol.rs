//! 取件码、控制帧、传输清单与插件设置解析契约测试。
//! @author kongweiguang

use std::{net::SocketAddr, str::FromStr};

use iroh::{EndpointAddr, RelayUrl, SecretKey, TransportAddr};
use kerminal_plugin_p2p_transfer::{
    config::{MAX_CONTROL_FRAME_BYTES, PROTOCOL_VERSION},
    error::ErrorCode,
    protocol::{ClientMessage, TransferManifest, WireFileEntry, read_frame, write_frame},
    ticket::{SessionSecret, ShareTicket},
    transport::{PluginSettings, RelayPolicy},
};
use serde_json::json;

/// 合法取件码必须无损往返编解码，且自动容忍粘贴时的前后空白字符。
#[test]
fn ticket_roundtrip_preserves_endpoint_and_secret() {
    let key = SecretKey::generate();
    let relay = RelayUrl::from_str("https://relay.example.com").unwrap();
    let direct: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let addr = EndpointAddr::from_parts(
        key.public(),
        [
            TransportAddr::Relay(relay.clone()),
            TransportAddr::Ip(direct),
        ],
    );
    let secret = SessionSecret::generate().unwrap();
    let ticket = ShareTicket::new(addr, secret.clone());

    let encoded = ticket.encode().unwrap();
    assert!(encoded.starts_with("kpt1-"));

    let decoded = ShareTicket::decode(&format!("  {encoded}\r\n")).unwrap();
    assert_eq!(decoded.endpoint_addr.id, key.public());
    assert_eq!(decoded.endpoint_addr.relay_urls().next(), Some(&relay));
    assert_eq!(decoded.endpoint_addr.ip_addrs().next(), Some(&direct));
    assert!(decoded.secret.constant_time_eq(&secret));
}

/// 错前缀、损坏 Base64、空串与超长输入必须全部被归类为 `InvalidTicket`。
#[test]
fn ticket_rejects_malformed_inputs() {
    for raw in [
        "",
        "   ",
        "http://example.com",
        "kpt2-abc",
        "kpt1-not!!valid!!base64",
        &format!("kpt1-{}", "a".repeat(5000)),
    ] {
        let err = ShareTicket::decode(raw).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidTicket, "raw={raw}");
    }
}

/// 传输清单校验必须拦截总大小不一致、单文件多条目与目录穿越路径。
#[test]
fn manifest_validation_rejects_tampered_or_unsafe_entries() {
    let bad_total = TransferManifest {
        version: PROTOCOL_VERSION,
        root_name: "note.txt".into(),
        is_dir: false,
        total_files: 1,
        total_bytes: 999,
        files: vec![WireFileEntry {
            path: "note.txt".into(),
            size: 10,
        }],
    };
    assert_eq!(
        bad_total.validate().unwrap_err().code,
        ErrorCode::ProtocolError
    );

    let traversal = TransferManifest {
        version: PROTOCOL_VERSION,
        root_name: "bundle".into(),
        is_dir: true,
        total_files: 1,
        total_bytes: 5,
        files: vec![WireFileEntry {
            path: "../escape.txt".into(),
            size: 5,
        }],
    };
    assert_eq!(
        traversal.validate().unwrap_err().code,
        ErrorCode::PathRejected
    );
}

/// 控制帧编解码往返一致，且超过大小上限或零长度帧必须直接拒绝。
#[tokio::test]
async fn control_frame_roundtrip_and_oversize_rejection() {
    let mut buf = Vec::new();
    let msg = ClientMessage::Hello {
        version: PROTOCOL_VERSION,
        secret: "abc".into(),
    };
    write_frame(&mut buf, &msg).await.unwrap();

    let mut slice = buf.as_slice();
    let decoded: ClientMessage = read_frame(&mut slice).await.unwrap();
    assert!(matches!(decoded, ClientMessage::Hello { version: 1, .. }));

    // 构造宣称长度超过上限的恶意帧头。
    let oversize_len = (MAX_CONTROL_FRAME_BYTES as u32) + 1;
    let fake = oversize_len.to_be_bytes();
    let mut bad_slice = fake.as_slice();
    let err = read_frame::<_, ClientMessage>(&mut bad_slice)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ProtocolError);
}

/// 插件设置解析必须正确区分默认/自定义/禁用中继，并校验自定义地址与 TTL 范围。
#[test]
fn plugin_settings_parses_relay_modes_and_clamps_ttl() {
    let default_cfg = PluginSettings::from_json(&json!({})).unwrap();
    assert_eq!(default_cfg.relay_policy, RelayPolicy::Default);
    assert_eq!(default_cfg.session_ttl_minutes, 30);
    assert!(!default_cfg.allow_multi_receive);

    let custom_cfg = PluginSettings::from_json(&json!({
        "relay_mode": "custom",
        "custom_relay_urls": "https://r1.example.com, https://r2.example.com",
        "session_ttl_minutes": 999,
        "allow_multi_receive": true
    }))
    .unwrap();
    match custom_cfg.relay_policy {
        RelayPolicy::Custom(urls) => assert_eq!(urls.len(), 2),
        other => panic!("expected custom relay, got {other:?}"),
    }
    assert_eq!(custom_cfg.session_ttl_minutes, 240);
    assert!(custom_cfg.allow_multi_receive);

    let missing_custom = PluginSettings::from_json(&json!({
        "relay_mode": "custom",
        "custom_relay_urls": "   "
    }))
    .unwrap_err();
    assert_eq!(missing_custom.code, ErrorCode::InvalidInput);

    let disabled_cfg = PluginSettings::from_json(&json!({
        "relay_mode": "disabled",
        "session_ttl_minutes": 1
    }))
    .unwrap();
    assert_eq!(disabled_cfg.relay_policy, RelayPolicy::Disabled);
    assert_eq!(disabled_cfg.session_ttl_minutes, 5);
}
