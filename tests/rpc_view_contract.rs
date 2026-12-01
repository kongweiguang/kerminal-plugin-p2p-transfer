//! Sidecar JSON-RPC 协议握手、视图动作状态机、设置读取与优雅关闭契约测试。
//! @author kongweiguang

use kerminal_plugin_p2p_transfer::{
    build_router,
    config::{PLUGIN_ID, PLUGIN_VERSION, VIEW_ID},
    l10n::Locale,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// 读取一行 JSON-RPC 帧；若插件发出宿主请求（如 `settings.get`），自动回复指定结果并继续读响应。
async fn read_rpc_response<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    settings_reply: &Value,
    expected_id: &str,
) -> Value
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap();
        assert!(
            n > 0,
            "unexpected EOF while waiting for rpc id={expected_id}"
        );
        let msg: Value = serde_json::from_str(&line).unwrap();
        // 插件主动请求宿主 API 时，在测试桩里模拟宿主回执。
        if let Some(method) = msg.get("method").and_then(Value::as_str)
            && let Some(req_id) = msg.get("id").and_then(Value::as_str)
        {
            let result = match method {
                "settings.get" => settings_reply.clone(),
                "clipboard.write" => json!({}),
                "clipboard.read" => json!({ "text": "kpt1-dummy" }),
                _ => json!({}),
            };
            let reply = format!("{}\n", json!({"jsonrpc":"2.0","id":req_id,"result":result}));
            writer.write_all(reply.as_bytes()).await.unwrap();
            writer.flush().await.unwrap();
            continue;
        }
        if msg.get("id").and_then(Value::as_str) == Some(expected_id) {
            return msg;
        }
    }
}

/// 验证完整的 initialize -> view.open -> 启动分享 -> 复制取件码 -> view.state 不泄露口令 -> 停止 -> shutdown 闭环。
#[tokio::test]
async fn rpc_lifecycle_start_copy_state_stop_and_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let sample = dir.path().join("hello.txt");
    std::fs::write(&sample, b"hello-kerminal").unwrap();

    let (client_to_plugin, plugin_in) = tokio::io::duplex(64 * 1024);
    let (plugin_out, plugin_to_client) = tokio::io::duplex(64 * 1024);

    let (router, controller) = build_router(Locale::ZhCn);
    let server = tokio::spawn(async move {
        let res = router.run_with_io(plugin_in, plugin_out).await;
        controller.shutdown().await;
        res
    });

    let mut writer = client_to_plugin;
    let mut reader = BufReader::new(plugin_to_client);
    // 使用 disabled 中继模式让离线测试无需外网即可秒级绑定与生成取件码。
    let settings = json!({ "relay_mode": "disabled", "session_ttl_minutes": 15 });

    // 1. initialize
    writer
        .write_all(
            format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": "h:1",
                    "method": "initialize",
                    "params": {
                        "protocol": 1,
                        "host_api": "1.1.0",
                        "plugin": { "id": PLUGIN_ID, "version": PLUGIN_VERSION },
                        "locale": "zh-CN",
                        "theme": "dark",
                        "data_dir": dir.path().to_string_lossy(),
                        "generation": 1
                    }
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let init = read_rpc_response(&mut reader, &mut writer, &settings, "h:1").await;
    assert_eq!(init["result"]["plugin"]["id"], PLUGIN_ID);

    // 2. view.open
    writer
        .write_all(
            format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": "h:2",
                    "method": "view.open",
                    "params": { "instance": "win-1", "view": VIEW_ID }
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let opened = read_rpc_response(&mut reader, &mut writer, &settings, "h:2").await;
    assert_eq!(opened["result"]["data"]["send_editable"], true);
    assert_eq!(opened["result"]["data"]["recv_editable"], true);

    // 3. send-start
    writer
        .write_all(
            format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": "h:3",
                    "method": "view.action",
                    "params": {
                        "instance": "win-1",
                        "action": "send-start",
                        "data": {
                            "send_kind": "file",
                            "send_file_path": sample.to_string_lossy()
                        }
                    }
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let started = read_rpc_response(&mut reader, &mut writer, &settings, "h:3").await;
    let ticket = started["result"]["patch"]["send_ticket"]
        .as_str()
        .expect("ticket string");
    assert!(ticket.starts_with("kpt1-"));
    assert_eq!(started["result"]["patch"]["send_active"], true);

    // 4. view.state 不得持久化取件码等敏感内容。
    writer
        .write_all(
            format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": "h:4",
                    "method": "view.state",
                    "params": {}
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let state_reply = read_rpc_response(&mut reader, &mut writer, &settings, "h:4").await;
    assert!(state_reply["result"]["state"].get("send_ticket").is_none());

    // 5. send-copy-ticket
    writer
        .write_all(
            format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": "h:5",
                    "method": "view.action",
                    "params": { "instance": "win-1", "action": "send-copy-ticket", "data": {} }
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let copied = read_rpc_response(&mut reader, &mut writer, &settings, "h:5").await;
    assert_eq!(copied["result"]["patch"]["send_copy_label"], "已复制取件码");

    // 6. send-stop
    writer
        .write_all(
            format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": "h:6",
                    "method": "view.action",
                    "params": { "instance": "win-1", "action": "send-stop", "data": {} }
                })
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let stopped = read_rpc_response(&mut reader, &mut writer, &settings, "h:6").await;
    assert_eq!(stopped["result"]["patch"]["send_editable"], true);
    assert_eq!(stopped["result"]["patch"]["send_ticket"], "");

    // 7. shutdown
    writer
        .write_all(
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":"h:7","method":"shutdown","params":{}})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let shutdown = read_rpc_response(&mut reader, &mut writer, &settings, "h:7").await;
    assert!(shutdown.get("result").is_some());

    server.await.unwrap().unwrap();
}
