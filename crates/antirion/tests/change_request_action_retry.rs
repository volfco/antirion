//! An approved dual-control action runs before its change request is marked `applied`: a failed
//! run leaves the request `approved` (audited, retryable) instead of applied-but-never-run.

use std::net::SocketAddr;

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const TOKEN: &str = "change-request-action-retry-token-0123456789";

async fn call(admin: SocketAddr, method: &str, path: &str, bearer: &str, body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(admin).await.unwrap();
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
async fn a_failed_action_stays_approved_until_a_retry_runs_it() {
    let dir = ScratchDir::new("change-request-action-retry");
    let budget = json!({"monthly": {"unit": "usd", "amount": "1000000000", "period": "monthly"}});
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {
            "bootstrap_token": TOKEN,
        }},
        "users": {"second": {
            "email": "second@example.test",
            "role_bindings": [{"role": "gateway_admin", "scope": "gateway"}]
        }},
        "organizations": {"o": {}},
        "teams": {"t": {"organization": "o"}},
        "projects": {"p": {"team": "t", "policies": {"budgets": budget}}},
        "governance": {"dual_control": {"actions": ["budget_reset"]}}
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

    let with_budget = json!({"spec": {"team": "t", "policies": {"budgets": budget}}}).to_string();
    let without_budget = json!({"spec": {"team": "t"}}).to_string();

    // The bootstrap opens the action request; the reset is held back for a second person.
    let (status, opened) = call(
        admin,
        "POST",
        "/admin/v1/runtime/budgets/project/p/monthly:reset",
        TOKEN,
        "{}",
    )
    .await;
    assert_eq!(status, 202, "{opened}");
    let id = opened["id"].as_str().unwrap_or_default().to_owned();
    assert!(!id.is_empty(), "{opened}");

    // A second person approves it.
    let (status, minted) = call(admin, "POST", "/admin/v1/users/second/tokens", TOKEN, "{}").await;
    assert_eq!(status, 201, "{minted}");
    let second = minted["token"].as_str().unwrap().to_owned();
    let (status, approved) = call(
        admin,
        "POST",
        &format!("/admin/v1/change_requests/{id}:approve"),
        &second,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{approved}");
    assert_eq!(approved["state"], "approved", "{approved}");

    // The budget goes away, so the run the apply replays has nothing to reset.
    let (status, put) = call(admin, "PUT", "/admin/v1/projects/p", TOKEN, &without_budget).await;
    assert_eq!(status, 200, "{put}");

    let (status, answer) = call(
        admin,
        "POST",
        &format!("/admin/v1/change_requests/{id}:apply"),
        TOKEN,
        "{}",
    )
    .await;
    assert_eq!(
        status, 404,
        "the replayed reset names a budget that is gone: {answer}"
    );

    // The request is not applied: it stays approved, ready for a retry.
    let (status, shown) = call(
        admin,
        "GET",
        &format!("/admin/v1/change_requests/{id}"),
        TOKEN,
        "",
    )
    .await;
    assert_eq!(status, 200, "{shown}");
    assert_eq!(shown["state"], "approved", "{shown}");

    // With the budget back, the retry runs the reset and only then marks the request applied.
    let (status, put) = call(admin, "PUT", "/admin/v1/projects/p", TOKEN, &with_budget).await;
    assert_eq!(status, 200, "{put}");
    let (status, answer) = call(
        admin,
        "POST",
        &format!("/admin/v1/change_requests/{id}:apply"),
        TOKEN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let (status, shown) = call(
        admin,
        "GET",
        &format!("/admin/v1/change_requests/{id}"),
        TOKEN,
        "",
    )
    .await;
    assert_eq!(status, 200, "{shown}");
    assert_eq!(shown["state"], "applied", "{shown}");

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
}
