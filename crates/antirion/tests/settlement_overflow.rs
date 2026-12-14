//! Settlement must never turn an upstream call into a free one: when the reported usage is so
//! large that cost arithmetic overflows, the request's reserved USD is charged instead of $0,
//! and the line is marked estimated rather than exact.

use std::net::SocketAddr;
use std::time::Duration;

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

const TOKEN: &str = "settlement-overflow-bootstrap-token-0123456";

async fn exchange(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nhost: test\r\nconnection: close\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n",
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
    let (head, rest) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    (status, headers, rest.to_owned())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// An upstream that answers normally but reports astronomically large usage.
async fn lying_upstream(listener: TcpListener) {
    let mut connections = JoinSet::new();
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        connections.spawn(async move {
            let mut seen = Vec::new();
            let mut buf = [0u8; 8192];
            let head = loop {
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                seen.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&seen).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break head.to_owned();
                    }
                }
            };
            let _ = head;
            let text = json!({"id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "up-gpt",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": u64::MAX, "completion_tokens": 1, "total_tokens": u64::MAX}})
                .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                text.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overflowed_settlement_charges_the_reservation_not_zero() {
    let dir = ScratchDir::new("settlement-overflow");
    let mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock.local_addr().unwrap();
    let mut mock_task = JoinSet::new();
    mock_task.spawn(lying_upstream(mock));
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {"bootstrap_token": TOKEN}},
        "providers": {"oa": {"type": "openai", "base_url": format!("http://{mock_addr}/v1"), "auth": {"api_key": "sk-up"}}},
        "deployments": {"chat": {"provider": "oa", "model": "up-gpt", "price": {"input": "1000000000000", "output": "1000"}}},
        "models": {"gpt": {"target": {"deployment": "chat"}}}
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
    let (status, _, created) = exchange(
        admin,
        "POST",
        "/admin/v1/keys",
        &[("authorization", bearer.as_str())],
        &json!({"name": "k", "spec": {"policies": {"budgets": {"daily": {"unit": "usd", "amount": "100000000000000000000", "period": "daily"}}}}})
            .to_string(),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let created: Value = serde_json::from_str(&created).unwrap();
    let key = created["secret"].as_str().unwrap().to_owned();
    let key_auth = format!("Bearer {key}");

    let body = json!({"model": "gpt", "max_tokens": 10,
                      "messages": [{"role": "user", "content": "Say hello"}]})
    .to_string();
    let (status, headers, sent) = exchange(
        data,
        "POST",
        "/v1/chat/completions",
        &[("authorization", key_auth.as_str())],
        &body,
    )
    .await;
    assert_eq!(status, 200, "{sent}");
    let request_id = header(&headers, "x-request-id").unwrap_or("").to_owned();
    assert!(!request_id.is_empty(), "{headers:?}");

    // The request log record: billed at the reservation (> 0), status estimated.
    let mut record = Value::Null;
    for _ in 0..100 {
        let (status, _, list) = exchange(
            admin,
            "GET",
            &format!("/admin/v1/logs?request_id={request_id}"),
            &[("authorization", bearer.as_str())],
            "",
        )
        .await;
        let list: Value = serde_json::from_str(&list).unwrap_or(Value::Null);
        if status == 200
            && let Some(id) = list["items"][0]["id"].as_str()
        {
            let (status, _, one) = exchange(
                admin,
                "GET",
                &format!("/admin/v1/logs/{id}"),
                &[("authorization", bearer.as_str())],
                "",
            )
            .await;
            assert_eq!(status, 200, "{one}");
            record = serde_json::from_str(&one).unwrap_or(Value::Null);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(record["cost"]["status"], "estimated", "{record}");
    let total = record["cost"]["total"].as_str().unwrap_or("");
    assert!(
        !total.is_empty() && total != "0" && total != "0.000000000",
        "billed total: {record}"
    );

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
    mock_task.abort_all();
}
