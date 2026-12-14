//! A guardrail `divert` must not launder a request into a model the key may not use: the divert
//! target is re-checked against the key's model allow-list and lifecycle gates. Routing decisions
//! are read with `routing.dry_run_all`, so nothing is sent upstream.

use std::net::SocketAddr;

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const TOKEN: &str = "guardrail-divert-bootstrap-token-0123456789ab";

async fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nhost: test\r\nconnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_divert_into_a_disallowed_model_is_refused() {
    let dir = ScratchDir::new("guardrail-divert");
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {"bootstrap_token": TOKEN}},
        "providers": {"p": {"type": "openai", "base_url": "http://127.0.0.1:9/v1", "auth": {"api_key": "sk-up"}}},
        "deployments": {
            "safe-d": {"provider": "p", "model": "up-safe"},
            "other-d": {"provider": "p", "model": "up-other"}
        },
        "models": {
            "safe": {"target": {"deployment": "safe-d"}},
            "other": {"target": {"deployment": "other-d"}}
        },
        "guardrails": {"definitions": {
            "to_other": {"type": "regex", "action": "divert", "divert_to": "other",
                         "regex": {"deny": ["divertme"]}},
            "to_safe": {"type": "regex", "action": "divert", "divert_to": "safe",
                        "regex": {"deny": ["divertme"]}}
        }},
        "policies": {"guardrails": {"input": ["to_other"]}},
        "routing": {"dry_run_all": true}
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
    let (data, admin) = (node.data_addr().unwrap(), node.admin_addr().unwrap());
    let shutdown = node.rt.shutdown.clone();
    let mut tasks = JoinSet::new();
    tasks.spawn(node.run());

    let bearer = format!("Bearer {TOKEN}");
    // A key allowed only the `safe` model.
    let (status, created) = call(
        admin,
        "POST",
        "/admin/v1/keys",
        &[
            ("authorization", bearer.as_str()),
            ("content-type", "application/json"),
        ],
        r#"{"name":"k","spec":{"models":["safe"]}}"#,
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let key = format!("Bearer {}", created["secret"].as_str().unwrap());
    let auth = [
        ("authorization", key.as_str()),
        ("content-type", "application/json"),
    ];

    let chat = |model: &str, text: &str| {
        json!({"model": model, "messages": [{"role": "user", "content": text}]}).to_string()
    };

    // Direct use of the disallowed model is refused (baseline).
    let (status, answer) = call(
        data,
        "POST",
        "/v1/chat/completions",
        &auth,
        &chat("other", "hello"),
    )
    .await;
    assert_eq!(status, 403, "{answer}");
    assert_eq!(answer["antirion"]["reason"], "model_not_allowed", "{answer}");

    // The guardrail diverts `safe` -> `other`: refused the same way, not served via `other`.
    let (status, answer) = call(
        data,
        "POST",
        "/v1/chat/completions",
        &auth,
        &chat("safe", "please divertme"),
    )
    .await;
    assert_eq!(status, 403, "{answer}");
    assert_eq!(answer["antirion"]["reason"], "model_not_allowed", "{answer}");

    // No trigger text: the allowed model serves normally (dry-run decision).
    let (status, answer) = call(
        data,
        "POST",
        "/v1/chat/completions",
        &auth,
        &chat("safe", "hello"),
    )
    .await;
    assert_eq!(status, 200, "{answer}");

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
}
