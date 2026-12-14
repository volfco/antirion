//! `POST /admin/v1/config:apply` under `governance.change_control`: a governed change needs a
//! change request no matter which apply `source` the caller claims. The source labels who
//! manages the result; it must never act as an exemption from change control.

use std::net::SocketAddr;

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const TOKEN: &str = "change-control-apply-bootstrap-token-0123ab";

async fn call(admin: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(admin).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: test\r\nconnection: close\r\nauthorization: Bearer {TOKEN}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_governed_apply_needs_a_change_request_under_any_source_name() {
    let dir = ScratchDir::new("change-control-apply");
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {"bootstrap_token": TOKEN}},
        "providers": {"p": {"type": "openai", "base_url": "http://127.0.0.1:9/v1", "auth": {"api_key": "sk-up"}}},
        "deployments": {"d": {"provider": "p", "model": "up-model"}},
        "models": {"m": {"target": {"deployment": "d"}}},
        "governance": {"change_control": {"resources": ["models"]}}
    });
    let file = dir.path().join("gw.json");
    std::fs::write(&file, config.to_string()).unwrap();
    let node = start(ServeOptions {
        config: Some(file),
        test_mode: true,
        no_config: None,
    })
    .await
    .unwrap();
    let admin = node.admin_addr().unwrap();
    let shutdown = node.rt.shutdown.clone();
    let mut tasks = JoinSet::new();
    tasks.spawn(node.run());

    let (status, current) = call(admin, "GET", "/admin/v1/config", "").await;
    assert_eq!(status, 200, "{current}");
    let mut doc = current.clone();
    doc["models"]["m2"] = json!({"target": {"deployment": "d"}});
    let doc = doc.to_string();

    for source in ["api", "gitops", "console", "default"] {
        let (status, answer) = call(
            admin,
            "POST",
            &format!("/admin/v1/config:apply?source={source}"),
            &doc,
        )
        .await;
        assert_eq!(status, 409, "source={source}: {answer}");
        assert_eq!(
            answer["error"]["code"], "change_request_required",
            "source={source}: {answer}"
        );
    }

    // A dry run never commits, so it is not held back.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/config:apply?source=gitops&dry_run=true",
        &doc,
    )
    .await;
    assert_eq!(status, 200, "{answer}");

    // And the governed model was not created by any of the refused applies.
    let (status, answer) = call(admin, "GET", "/admin/v1/models/m2", "").await;
    assert_eq!(status, 404, "{answer}");

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
}
