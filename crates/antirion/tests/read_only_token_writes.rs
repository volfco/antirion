//! A read-only personal token reads; it never writes — including to its owner's own account:
//! no second full token, no password change, no MFA enrolment or factor deletion, no profile or
//! preference writes. Reads (token list, factor list) keep working.

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use antirion::startup::{ServeOptions, start};
use antirion_testkit::ScratchDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const TOKEN: &str = "read-only-writes-bootstrap-token-0123456789";
const PASSWORD: &str = "correct-horse-battery-staple-42";

/// One raw HTTP call; returns (status, headers, body).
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

fn cookie_session(addr: SocketAddr, cookie: &str) -> Vec<String> {
    vec![
        format!("cookie: antirion_session={cookie}"),
        format!("origin: http://{addr}"),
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

/// RFC 3339 timestamp `days` from now (UTC), via the civil-from-days algorithm.
fn rfc3339_in(days: i64) -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 + days * 86_400;
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_only_personal_token_cannot_write_its_own_account() {
    let dir = ScratchDir::new("read-only-token-writes");
    let far_future = rfc3339_in(300);
    let config = json!({
        "version": 1,
        "server": {"listen": "127.0.0.1:0"},
        "admin": {"listen": "127.0.0.1:0"},
        "store": {"embedded": {"path": dir.path().join("data").to_string_lossy()}},
        "auth": {"admin": {"bootstrap_token": TOKEN, "personal_tokens": {"max_lifetime": "365d"}}}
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

    // Invite a user and accept with a password (mail is off, so the link comes back).
    let (status, invited) = call(
        admin,
        "POST",
        "/admin/v1/invitations",
        &bearer(TOKEN),
        r#"{"email":"ro@example.test","bindings":[{"role":"viewer","scope":"gateway"}]}"#,
    )
    .await;
    assert_eq!(status, 201, "{invited}");
    let link = invited["link"].as_str().unwrap_or_default().to_owned();
    let invite_token = link
        .split("token=")
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .next()
        .unwrap_or_default()
        .to_owned();
    assert!(!invite_token.is_empty(), "invitation link: {invited}");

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

    // Enrol a TOTP factor through the enrolment challenge; confirming starts the session.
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
    let (status, confirmed_headers, confirmed) = raw(
        admin,
        "POST",
        "/admin/v1/auth/me/mfa/totp:confirm",
        &bearer(""),
        &json!({"challenge": challenge, "factor_id": factor_id, "totp": totp_now(&secret)}).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{confirmed}");
    let cookie_line = confirmed_headers
        .iter()
        .find(|h| h.to_ascii_lowercase().starts_with("set-cookie:"))
        .expect("session cookie")
        .clone();
    let session_cookie = cookie_line
        .split("antirion_session=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Mint a read-only personal token with the session.
    let (status, minted) = call(
        admin,
        "POST",
        "/admin/v1/auth/me/tokens",
        &cookie_session(admin, &session_cookie),
        // 30 days out: within the default personal max lifetime.
        &json!({"expires_at": far_future, "access": "read_only", "description": "ro"}).to_string(),
    )
    .await;
    assert_eq!(status, 201, "{minted}");
    let ro = minted["token"].as_str().unwrap().to_owned();
    let ro_kid = minted["kid"].as_str().unwrap().to_owned();

    // The read-only token can read its list but cannot mint a full token.
    let (status, answer) = call(admin, "GET", "/admin/v1/auth/me/tokens", &bearer(&ro), "").await;
    assert_eq!(status, 200, "{answer}");
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/auth/me/tokens",
        &bearer(&ro),
        &json!({"expires_at": far_future, "access": "full"}).to_string(),
    )
    .await;
    assert_eq!(status, 403, "{answer}");

    // It cannot change the password, edit the profile, write preferences, enrol or delete
    // factors, or delete tokens.
    let (status, answer) = call(
        admin,
        "POST",
        "/admin/v1/auth/me:change_password",
        &bearer(&ro),
        &json!({"current_password": PASSWORD, "new_password": "new-horse-staple-battery-43"}).to_string(),
    )
    .await;
    assert_eq!(status, 403, "change_password: {answer}");

    let (status, answer) = call(
        admin,
        "PATCH",
        "/admin/v1/auth/me",
        &bearer(&ro),
        r#"{"display_name":"Nope"}"#,
    )
    .await;
    assert_eq!(status, 403, "patch me: {answer}");

    let (status, answer) = call(
        admin,
        "PUT",
        "/admin/v1/auth/me/preferences",
        &bearer(&ro),
        r#"{"theme":"dark"}"#,
    )
    .await;
    assert_eq!(status, 403, "prefs: {answer}");

    let (status, answer) = call(admin, "POST", "/admin/v1/auth/me/mfa/totp", &bearer(&ro), "{}").await;
    assert_eq!(status, 403, "enrol: {answer}");

    let (status, answer) = call(
        admin,
        "DELETE",
        &format!("/admin/v1/auth/me/mfa/{factor_id}"),
        &bearer(&ro),
        "",
    )
    .await;
    assert_eq!(status, 403, "delete factor: {answer}");

    let (status, answer) = call(
        admin,
        "DELETE",
        &format!("/admin/v1/auth/me/tokens/{ro_kid}"),
        &bearer(&ro),
        "",
    )
    .await;
    assert_eq!(status, 403, "delete token: {answer}");

    // Factor list (a read) still works.
    let (status, answer) = call(admin, "GET", "/admin/v1/auth/me/mfa", &bearer(&ro), "").await;
    assert_eq!(status, 200, "{answer}");

    // And the full session can still write (control): preferences update succeeds.
    let (status, answer) = call(
        admin,
        "PUT",
        "/admin/v1/auth/me/preferences",
        &cookie_session(admin, &session_cookie),
        r#"{"theme":"dark"}"#,
    )
    .await;
    assert_eq!(status, 200, "{answer}");

    shutdown.cancel();
    while tasks.join_next().await.is_some() {}
}
