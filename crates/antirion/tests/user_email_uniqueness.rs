//! One email address belongs to one human user: the generic users writes refuse a second human
//! user with an address another already holds (login and reset resolve an address to one user),
//! under any casing, while keeping one's own address and service accounts untouched.

use std::net::SocketAddr;

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const TOKEN: &str = "user-email-uniqueness-bootstrap-token-0123ab";

async fn call(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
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
async fn a_second_human_user_with_the_same_email_is_refused() {
    let dir = ScratchDir::new("user-email-uniqueness");
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {"bootstrap_token": TOKEN}},
        "users": {"ada": {"email": "ada@example.test"}}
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

    // Creating a second human user with the same address, in another casing: refused.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/users",
        r#"{"name":"bob","spec":{"email":"ADA@example.test"}}"#,
    )
    .await;
    assert_eq!(status, 409, "{answer}");
    assert_eq!(answer["error"]["code"], "already_exists", "{answer}");

    // A distinct address works, and keeping one's own address through a patch works.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/users",
        r#"{"name":"bob","spec":{"email":"bob@example.test"}}"#,
    )
    .await;
    assert_eq!(status, 201, "{answer}");
    let (status, answer) = call(
        admin,
        "PATCH",
        "/admin/v1/users/ada",
        r#"{"spec":{"display_name":"Ada"}}"#,
    )
    .await;
    assert_eq!(status, 200, "{answer}");

    // Moving bob onto ada's address: refused.
    let (status, answer) = call(
        admin,
        "PATCH",
        "/admin/v1/users/bob",
        r#"{"spec":{"email":"ada@EXAMPLE.test"}}"#,
    )
    .await;
    assert_eq!(status, 409, "{answer}");

    // A service account does not resolve by email, so the rule does not hold it.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/users",
        r#"{"name":"robot","spec":{"kind":"service","email":"ada@example.test"}}"#,
    )
    .await;
    assert_eq!(status, 201, "{answer}");

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
}
