//! Wrong second factors lock the account like wrong passwords do, across challenges: five
//! guesses per challenge, but the account budget (here 3) is shared, so minting fresh
//! challenges with a known password does not multiply the guesses. Once locked, even the
//! correct password is refused until the lockout expires.

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const TOKEN: &str = "mfa-lockout-bootstrap-token-0123456789ab";
const PASSWORD: &str = "correct-horse-battery-staple-42";

async fn raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[String],
    body: &str,
) -> (u16, Vec<String>, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    for h in headers {
        request.push_str(h);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let head_lines: Vec<String> = head.lines().map(str::to_owned).collect();
    (
        status,
        head_lines,
        serde_json::from_str(rest).unwrap_or(Value::Null),
    )
}

async fn call(addr: SocketAddr, method: &str, path: &str, headers: &[String], body: &str) -> (u16, Value) {
    let (status, _, body) = raw(addr, method, path, headers, body).await;
    (status, body)
}

fn bearer(token: &str) -> Vec<String> {
    vec![
        format!("authorization: Bearer {token}"),
        "content-type: application/json".to_owned(),
    ]
}

fn totp_now(secret_b32: &str) -> String {
    let secret = antirion_identity::otp::base32_decode(secret_b32).unwrap();
    let step = antirion_identity::otp::step_at(
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64,
    );
    antirion_identity::otp::code(&secret, step)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_second_factors_lock_the_account_across_challenges() {
    let dir = ScratchDir::new("mfa-lockout");
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {"bootstrap_token": TOKEN,
            "local": {"lockout": {"max_failures": 3, "window": "15m", "duration": "15m"}}}}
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

    let (status, invited) = call(
        admin,
        "POST",
        "/admin/v1/invitations",
        &bearer(TOKEN),
        r#"{"email":"victim@example.test","bindings":[{"role":"viewer","scope":"gateway"}]}"#,
    )
    .await;
    assert_eq!(status, 201, "{invited}");
    let link = invited["link"].as_str().unwrap_or_default();
    let invite_token = link
        .split("token=")
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .next()
        .unwrap_or_default()
        .to_owned();

    let (status, accepted) = call(
        admin,
        "POST",
        "/admin/v1/auth/invitations:accept",
        &bearer(""),
        &json!({"token": invite_token, "password": PASSWORD}).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{accepted}");
    let challenge = accepted["challenge"].as_str().unwrap().to_owned();

    let (status, enrol) = call(
        admin,
        "POST",
        "/admin/v1/auth/me/mfa/totp",
        &bearer(""),
        &json!({"challenge": challenge}).to_string(),
    )
    .await;
    assert_eq!(status, 201, "{enrol}");
    let factor_id = enrol["factor_id"].as_str().unwrap().to_owned();
    let secret = enrol["secret"].as_str().unwrap().to_owned();
    let (status, confirmed) = call(
        admin,
        "POST",
        "/admin/v1/auth/me/mfa/totp:confirm",
        &bearer(""),
        &json!({"challenge": challenge, "factor_id": factor_id, "totp": totp_now(&secret)}).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{confirmed}");

    let login = |admin: SocketAddr| async move {
        call(
            admin,
            "POST",
            "/admin/v1/auth/local/login",
            &bearer(""),
            &json!({"email": "victim@example.test", "password": PASSWORD}).to_string(),
        )
        .await
    };

    // Wrong second factor on each of three fresh challenges (password known throughout).
    // A code that definitely is not the current one:
    let wrong = {
        let right = totp_now(&secret);
        if right == "000000" { "111111" } else { "000000" }.to_owned()
    };
    for attempt in 1..=3 {
        let (status, step) = login(admin).await;
        assert_eq!(status, 200, "login {attempt}: {step}");
        let fresh = step["challenge"].as_str().unwrap().to_owned();
        let (status, answer) = call(
            admin,
            "POST",
            "/admin/v1/auth/local/mfa",
            &bearer(""),
            &json!({"challenge": fresh, "totp": wrong}).to_string(),
        )
        .await;
        assert_eq!(status, 401, "wrong mfa {attempt}: {answer}");
    }

    // Three wrong second factors reached the account lockout threshold (3): even the correct
    // password is now refused with 429 until the lockout expires.
    let (status, answer) = login(admin).await;
    assert_eq!(status, 429, "{answer}");

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
}
