//! The generic users collection writes must apply the role-binding grant rules of the dedicated
//! role-bindings handlers: a `users:create`/`users:update` holder who may not grant a role cannot
//! embed that binding in a user spec — above all not `gateway_admin`, and never onto themselves.

use std::net::SocketAddr;

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const TOKEN: &str = "users-bindings-guard-bootstrap-token-012345ab";

async fn call(addr: SocketAddr, method: &str, path: &str, bearer: &str, body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: test\r\nconnection: close\r\nauthorization: Bearer {bearer}\r\n\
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
async fn embedded_bindings_need_grant_ability_on_generic_user_writes() {
    let dir = ScratchDir::new("users-bindings-guard");
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {"bootstrap_token": TOKEN, "roles": {"ops": {
            "permissions": ["users:read", "users:create", "users:update"],
            "bindable_at": ["gateway"]
        }}}},
        "users": {"operator": {
            "email": "operator@example.test",
            "role_bindings": [{"role": "ops", "scope": "gateway"}]
        }}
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

    // The operator's token: users CRUD at gateway scope, but no ability to grant any role.
    let (status, minted) = call(admin, "POST", "/admin/v1/users/operator/tokens", TOKEN, "{}").await;
    assert_eq!(status, 201, "{minted}");
    let ops = minted["token"].as_str().unwrap().to_owned();

    // Creating a user carrying a gateway_admin binding: refused.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/users",
        &ops,
        r#"{"name":"esc","spec":{"email":"esc@example.test","role_bindings":[{"role":"gateway_admin","scope":"gateway"}]}}"#,
    )
    .await;
    assert_eq!(status, 403, "{answer}");

    // Creating a plain user still works.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/users",
        &ops,
        r#"{"name":"plain","spec":{"email":"plain@example.test"}}"#,
    )
    .await;
    assert_eq!(status, 201, "{answer}");

    // Binding a role to oneself through PATCH: refused.
    let (status, answer) = call(
        admin,
        "PATCH",
        "/admin/v1/users/operator",
        &ops,
        r#"{"spec":{"role_bindings":[{"role":"ops","scope":"gateway"},{"role":"gateway_admin","scope":"gateway"}]}}"#,
    )
    .await;
    assert_eq!(status, 403, "{answer}");

    // Rewriting the user's own unchanged bindings is untouched by the guard.
    let (status, answer) = call(
        admin,
        "PATCH",
        "/admin/v1/users/operator",
        &ops,
        r#"{"spec":{"display_name":"Operator"}}"#,
    )
    .await;
    assert_eq!(status, 200, "{answer}");

    // The bootstrap (gateway admin) can still create a user carrying the binding.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/users",
        TOKEN,
        r#"{"name":"root2","spec":{"email":"root2@example.test","role_bindings":[{"role":"gateway_admin","scope":"gateway"}]}}"#,
    )
    .await;
    assert_eq!(status, 201, "{answer}");

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
}
