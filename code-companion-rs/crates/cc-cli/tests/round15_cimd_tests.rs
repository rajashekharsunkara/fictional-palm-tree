use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cc_core::{append_query_params, OAuthClientManager, CONFIG_DIR_ENV};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BIN: &str = env!("CARGO_BIN_EXE_code-companion");

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

struct ServerGuard {
    child: Child,
    base_url: String,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn spawn_http_server(ws_root: &Path, cfg_dir: &Path, extra_args: &[&str]) -> ServerGuard {
    let port = free_port();
    let mut cmd = Command::new(BIN);
    cmd.args([
        "serve",
        "--transport",
        "http",
        "--host",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--root",
        ws_root.to_str().unwrap(),
    ]);
    if !extra_args.is_empty() {
        cmd.args(extra_args);
    }
    cmd.env(CONFIG_DIR_ENV, cfg_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let child = cmd.spawn().expect("failed to spawn HTTP server");
    let base_url = format!("http://127.0.0.1:{port}");
    let guard = ServerGuard { child, base_url };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(resp) = client.get(format!("{}/health", guard.base_url)).send().await {
            if resp.status().is_success() {
                return guard;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("HTTP server failed to start at {}", guard.base_url);
}

#[tokio::test]
async fn cimd_metadata_advertised_and_ssrf_and_invalid_urls_blocked() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let oauth_mgr = OAuthClientManager::with_config_dir(cfg.path()).unwrap();

    // Local decoy listener must never be contacted by CIMD fetches.
    let decoy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    let decoy_hits = Arc::new(AtomicUsize::new(0));
    let hits = decoy_hits.clone();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let decoy_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = decoy.accept() => {
                    let Ok((mut sock, _)) = accepted else { break };
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let body = format!(
                        r#"{{"client_id":"http://127.0.0.1:{decoy_port}/client.json","redirect_uris":["https://client.example/cb"]}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        }
    });

    // Verify CIMD support is advertised both with DCR enabled and with --no-dcr.
    for extra in [&[][..], &["--no-dcr"][..]] {
        let srv = spawn_http_server(ws.path(), cfg.path(), extra).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        for path in [
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ] {
            let asm: Value = client
                .get(format!("{}{path}", srv.base_url))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(asm["client_id_metadata_document_supported"], true);
        }

        // SSRF targets must be rejected cleanly with 400 and no Location redirect.
        let loopback_decoy = format!("https://127.0.0.1:{decoy_port}/client.json");
        for ssrf_id in [
            "https://127.0.0.1/client.json",
            loopback_decoy.as_str(),
            "https://[::1]/client.json",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/client.json",
        ] {
            let auth_url = append_query_params(
                &format!("{}/oauth/authorize", srv.base_url),
                &[
                    ("response_type", "code"),
                    ("client_id", ssrf_id),
                    ("redirect_uri", "https://attacker.example/cb"),
                    ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
                    ("code_challenge_method", "S256"),
                ],
            )
            .unwrap();
            let resp = client.get(auth_url).send().await.unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "expected 400 for SSRF client_id {ssrf_id}"
            );
            assert!(resp.headers().get(reqwest::header::LOCATION).is_none());
            let body = resp.text().await.unwrap();
            assert!(
                body.contains("blocked by outbound security policy"),
                "expected security block message for {ssrf_id}, got: {body}"
            );

            // Token endpoint must also reject SSRF client_ids with 401 invalid_client.
            let encoded = append_query_params(
                "http://x/",
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", "ccr_fake0000000000000000"),
                    ("client_id", ssrf_id),
                ],
            )
            .unwrap();
            let form_body = encoded.split_once('?').map(|(_, q)| q).unwrap_or("").to_string();
            let tok_resp = client
                .post(format!("{}/oauth/token", srv.base_url))
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(form_body)
                .send()
                .await
                .unwrap();
            assert_eq!(tok_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        }

        // Syntactically invalid CIMD URLs must be rejected immediately with 400 and no fetch.
        let http_decoy = format!("http://127.0.0.1:{decoy_port}/client.json");
        for invalid_id in [
            http_decoy.as_str(),
            "http://example.com/client.json",
            "https://example.com/",
            "https://example.com",
            "https://example.com/client.json?foo=bar",
            "https://example.com/client.json#frag",
            "https://user:pass@example.com/client.json",
            "https://example.com/a/../client.json",
        ] {
            let auth_url = append_query_params(
                &format!("{}/oauth/authorize", srv.base_url),
                &[
                    ("response_type", "code"),
                    ("client_id", invalid_id),
                    ("redirect_uri", "https://attacker.example/cb"),
                    ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
                    ("code_challenge_method", "S256"),
                ],
            )
            .unwrap();
            let resp = client.get(auth_url).send().await.unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "expected 400 for invalid client_id {invalid_id}"
            );
            assert!(resp.headers().get(reqwest::header::LOCATION).is_none());
            let body = resp.text().await.unwrap();
            assert!(
                body.contains("Unknown OAuth Client"),
                "expected unknown client rejection for {invalid_id}, got: {body}"
            );
        }

        // Passing client_secret for a CIMD URL must be rejected cleanly with 401.
        let encoded = append_query_params(
            "http://x/",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", "ccr_fake0000000000000000"),
                ("client_id", "https://127.0.0.1/client.json"),
                ("client_secret", "ccs_should_fail"),
            ],
        )
        .unwrap();
        let form_body = encoded.split_once('?').map(|(_, q)| q).unwrap_or("").to_string();
        let secret_resp = client
            .post(format!("{}/oauth/token", srv.base_url))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form_body)
            .send()
            .await
            .unwrap();
        assert_eq!(secret_resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    assert_eq!(decoy_hits.load(Ordering::SeqCst), 0, "local decoy listener must never be hit");
    assert!(
        !oauth_mgr.store_path().exists(),
        "rejected CIMD requests must not create oauth_clients.json"
    );

    let _ = shutdown_tx.send(());
    let _ = decoy_task.await;
}
