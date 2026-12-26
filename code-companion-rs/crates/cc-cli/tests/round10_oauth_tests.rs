use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use cc_core::{
    append_query_params, parse_form_urlencoded, sha256_bytes, OAuthClientManager, TokenManager,
    CONFIG_DIR_ENV,
};
use serde_json::{json, Value};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_code-companion");
const GEMINI_REDIRECT: &str = "https://vertexaisearch.cloud.google.com/oauth-redirect";

fn json_escaped_canon_path(path: &Path) -> String {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let encoded = serde_json::to_string(&canon.display().to_string()).unwrap();
    encoded[1..encoded.len() - 1].to_string()
}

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

async fn spawn_http_server(
    ws_root: &Path,
    extra_root: Option<&Path>,
    cfg_dir: &Path,
    public_url: Option<&str>,
) -> ServerGuard {
    spawn_http_server_with_args(ws_root, extra_root, cfg_dir, public_url, &[]).await
}

async fn spawn_http_server_with_args(
    ws_root: &Path,
    extra_root: Option<&Path>,
    cfg_dir: &Path,
    public_url: Option<&str>,
    extra_args: &[&str],
) -> ServerGuard {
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
    if let Some(extra) = extra_root {
        cmd.args(["--allow-root", extra.to_str().unwrap()]);
    }
    if let Some(pub_url) = public_url {
        cmd.args(["--public-url", pub_url]);
    }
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

async fn post_form(
    client: &reqwest::Client,
    url: &str,
    cookie: Option<&str>,
    auth_header: Option<&str>,
    pairs: &[(&str, &str)],
) -> reqwest::Response {
    let encoded = append_query_params("http://x/", pairs).unwrap();
    let body = encoded.split_once('?').map(|(_, q)| q).unwrap_or("").to_string();
    let mut req = client
        .post(url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body);
    if let Some(c) = cookie {
        req = req.header(reqwest::header::COOKIE, c);
    }
    if let Some(a) = auth_header {
        req = req.header(reqwest::header::AUTHORIZATION, a);
    }
    req.send().await.unwrap()
}

fn pkce_pair(verifier: &str) -> (String, String) {
    let challenge = URL_SAFE_NO_PAD.encode(sha256_bytes(verifier));
    (verifier.to_string(), challenge)
}

fn extract_hidden_csrf(html: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = html.find(marker).expect("missing csrf hidden input") + marker.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("unterminated csrf value");
    rest[..end].to_string()
}

fn extract_cookie_pair(resp: &reqwest::Response) -> String {
    let raw = resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("missing Set-Cookie header")
        .to_str()
        .unwrap();
    raw.split(';').next().unwrap().trim().to_string()
}

fn parse_location_query_param(location: &str, key: &str) -> Option<String> {
    let q = location.split_once('?')?.1;
    parse_form_urlencoded(q.as_bytes())
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn basic_auth_header(client_id: &str, client_secret: &str) -> String {
    let raw = format!("{client_id}:{client_secret}");
    format!("Basic {}", BASE64_STANDARD.encode(raw))
}

async fn init_mcp_session(client: &reqwest::Client, base_url: &str, token: &str) -> String {
    let resp = client
        .post(format!("{base_url}/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "gemini-oauth-test", "version": "0.1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .expect("missing mcp-session-id")
        .to_str()
        .unwrap()
        .to_string();
    let _ = client
        .post(format!("{base_url}/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {token}"))
        .header("mcp-session-id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }))
        .send()
        .await
        .unwrap();
    sid
}

async fn call_mcp_tool(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    sid: &str,
    id: u64,
    name: &str,
    args: Value,
) -> (reqwest::StatusCode, String) {
    let resp = client
        .post(format!("{base_url}/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .header("Authorization", format!("Bearer {token}"))
        .header("mcp-session-id", sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    (status, text)
}

#[test]
fn oauth_cli_create_list_revoke_and_token_expiry() {
    let cfg = TempDir::new().unwrap();
    let out = Command::new(BIN)
        .args([
            "oauth",
            "create",
            "gemini",
            "--redirect-uri",
            GEMINI_REDIRECT,
        ])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "oauth create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let client_id = stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Client ID:").map(str::trim))
        .expect("missing Client ID line")
        .to_string();
    assert!(client_id.starts_with("cco_"));
    assert!(stdout.contains("Client Secret: ccs_"));

    let list_out = Command::new(BIN)
        .args(["oauth", "list"])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_text = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_text.contains(&client_id));
    assert!(list_text.contains("active"));
    assert!(!list_text.contains("ccs_"));

    // Token manager rejects expired tokens and oauth tokens in verify_static_token.
    let tok_mgr = TokenManager::with_config_dir(cfg.path()).unwrap();
    let static_tok = tok_mgr.create_token("owner").unwrap();
    let oauth_tok = tok_mgr
        .create_oauth_access_token(&client_id, "gemini", 3600)
        .unwrap();
    assert!(tok_mgr.verify_static_token(&static_tok.raw_token).unwrap().is_some());
    assert!(tok_mgr.verify_static_token(&oauth_tok.raw_token).unwrap().is_none());
    assert!(tok_mgr.verify_token(&oauth_tok.raw_token).unwrap().is_some());

    let rev_out = Command::new(BIN)
        .args(["oauth", "revoke", &client_id])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(rev_out.status.success());
    let rev_text = String::from_utf8_lossy(&rev_out.stdout);
    assert!(rev_text.contains("access_tokens_revoked=1"), "{rev_text}");
    assert!(tok_mgr.verify_token(&oauth_tok.raw_token).unwrap().is_none());
    assert!(tok_mgr.verify_token(&static_tok.raw_token).unwrap().is_some());
}

#[tokio::test]
async fn oauth_discovery_pkce_flow_refresh_persistence_and_revocation() {
    let ws_a = TempDir::new().unwrap();
    let ws_b = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();

    let tok_mgr = TokenManager::with_config_dir(cfg.path()).unwrap();
    let owner = tok_mgr.create_token("owner").unwrap();

    let oauth_mgr = OAuthClientManager::with_config_dir(cfg.path()).unwrap();
    let gemini = oauth_mgr
        .create_client("gemini", &[GEMINI_REDIRECT.to_string()], true)
        .unwrap();
    let no_pkce_client = oauth_mgr
        .create_client("legacy-client", &[GEMINI_REDIRECT.to_string()], false)
        .unwrap();

    // Auto-detect forwarded host/proto when --trust-forwarded-headers is enabled
    // (mirrors cloudflared / ngrok --host-header=rewrite).
    let srv = spawn_http_server_with_args(
        ws_a.path(),
        Some(ws_b.path()),
        cfg.path(),
        None,
        &["--trust-forwarded-headers"],
    )
    .await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Discovery metadata & WWW-Authenticate header reflect X-Forwarded-* headers.
    let unauth = client
        .post(format!("{}/mcp", srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "demo.ngrok-free.dev")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);
    let www = unauth
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        www.contains("resource_metadata=\"https://demo.ngrok-free.dev/.well-known/oauth-protected-resource\""),
        "unexpected WWW-Authenticate: {www}"
    );
    assert!(www.contains("scope=\"mcp\""), "missing scope in WWW-Authenticate: {www}");
    assert!(
        !www.contains("error=\"invalid_token\""),
        "missing token should not emit error=invalid_token: {www}"
    );

    // Invalid supplied token emits error="invalid_token" + scope="mcp".
    let bad_tok = client
        .post(format!("{}/mcp", srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "demo.ngrok-free.dev")
        .header("Authorization", "Bearer cc_invalidtoken000000000")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), reqwest::StatusCode::UNAUTHORIZED);
    let www_bad = bad_tok
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_bad.contains("scope=\"mcp\""), "unexpected WWW-Authenticate: {www_bad}");
    assert!(
        www_bad.contains("error=\"invalid_token\""),
        "invalid token should emit error=invalid_token: {www_bad}"
    );

    let prm: Value = client
        .get(format!("{}/.well-known/oauth-protected-resource", srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "demo.ngrok-free.dev")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prm["resource"], "https://demo.ngrok-free.dev/mcp");
    assert_eq!(prm["authorization_servers"][0], "https://demo.ngrok-free.dev");

    let prm_mcp = client
        .get(format!("{}/.well-known/oauth-protected-resource/mcp", srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "demo.ngrok-free.dev")
        .send()
        .await
        .unwrap();
    assert_eq!(prm_mcp.status(), reqwest::StatusCode::OK);

    let asm: Value = client
        .get(format!("{}/.well-known/oauth-authorization-server", srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "demo.ngrok-free.dev")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(asm["issuer"], "https://demo.ngrok-free.dev");
    assert_eq!(
        asm["authorization_endpoint"],
        "https://demo.ngrok-free.dev/oauth/authorize"
    );
    assert_eq!(asm["token_endpoint"], "https://demo.ngrok-free.dev/oauth/token");
    assert_eq!(
        asm["registration_endpoint"],
        "https://demo.ngrok-free.dev/oauth/register"
    );
    assert_eq!(asm["code_challenge_methods_supported"][0], "S256");
    assert_eq!(asm["authorization_response_iss_parameter_supported"], true);
    let auth_methods = asm["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap();
    assert!(auth_methods.iter().any(|v| v == "client_secret_post"));
    assert!(auth_methods.iter().any(|v| v == "client_secret_basic"));
    assert!(auth_methods.iter().any(|v| v == "none"));

    // OIDC discovery fallback routes return the same AS metadata.
    for oidc_path in [
        "/.well-known/openid-configuration",
        "/.well-known/openid-configuration/mcp",
    ] {
        let oidc: Value = client
            .get(format!("{}{oidc_path}", srv.base_url))
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", "demo.ngrok-free.dev")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(oidc["issuer"], "https://demo.ngrok-free.dev");
        assert_eq!(oidc["authorization_response_iss_parameter_supported"], true);
    }

    // 2. Reject unknown client_id and unregistered redirect_uri with 400 (NO redirect!).
    let bad_client = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id=cco_nope&redirect_uri={}",
            srv.base_url, GEMINI_REDIRECT
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_client.status(), reqwest::StatusCode::BAD_REQUEST);

    let bad_redir = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri=https://evil.example/cb",
            srv.base_url, gemini.info.client_id
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_redir.status(), reqwest::StatusCode::BAD_REQUEST);

    // 3. Reject missing PKCE & plain PKCE for default client.
    let no_pkce_resp = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=s1",
            srv.base_url, gemini.info.client_id, GEMINI_REDIRECT
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(no_pkce_resp.status(), reqwest::StatusCode::SEE_OTHER);
    let loc = no_pkce_resp.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap();
    assert_eq!(parse_location_query_param(loc, "error").as_deref(), Some("invalid_request"));
    assert_eq!(
        parse_location_query_param(loc, "iss").as_deref(),
        Some(srv.base_url.as_str())
    );

    let plain_resp = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=plain",
            srv.base_url, gemini.info.client_id, GEMINI_REDIRECT
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_resp.status(), reqwest::StatusCode::SEE_OTHER);
    let plain_loc = plain_resp.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        parse_location_query_param(plain_loc, "iss").as_deref(),
        Some(srv.base_url.as_str())
    );

    // 4. Full PKCE S256 consent + wrong token rejected + burned code on bad verifier.
    let (verifier, challenge) = pkce_pair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    let get_consent = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=xyz123&scope=mcp&code_challenge={}&code_challenge_method=S256",
            srv.base_url, gemini.info.client_id, GEMINI_REDIRECT, challenge
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(get_consent.status(), reqwest::StatusCode::OK);
    let cookie1 = extract_cookie_pair(&get_consent);
    let html1 = get_consent.text().await.unwrap();
    let csrf1 = extract_hidden_csrf(&html1);
    assert!(html1.contains("Connect gemini"));

    // Missing CSRF cookie rejected
    let no_cookie = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        None,
        None,
        &[
            ("csrf", csrf1.as_str()),
            ("owner_token", owner.raw_token.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    assert_eq!(no_cookie.status(), reqwest::StatusCode::FORBIDDEN);

    // Invalid owner token rejected and returns fresh CSRF cookie for retry
    let wrong_tok = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&cookie1),
        None,
        &[
            ("csrf", csrf1.as_str()),
            ("owner_token", "cc_wrongtoken00000000000"),
            ("decision", "approve"),
        ],
    )
    .await;
    assert_eq!(wrong_tok.status(), reqwest::StatusCode::FORBIDDEN);
    let cookie2 = extract_cookie_pair(&wrong_tok);
    let csrf2 = extract_hidden_csrf(&wrong_tok.text().await.unwrap());

    // Valid owner token approves and issues code
    let approve = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&cookie2),
        None,
        &[
            ("csrf", csrf2.as_str()),
            ("owner_token", owner.raw_token.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    assert_eq!(approve.status(), reqwest::StatusCode::SEE_OTHER);
    let loc_ok = approve
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(loc_ok.starts_with(GEMINI_REDIRECT));
    assert_eq!(parse_location_query_param(loc_ok, "state").as_deref(), Some("xyz123"));
    assert_eq!(
        parse_location_query_param(loc_ok, "iss").as_deref(),
        Some(srv.base_url.as_str())
    );
    let code_burn = parse_location_query_param(loc_ok, "code").unwrap();

    // Wrong client_secret rejected with 401
    let bad_secret = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code_burn.as_str()),
            ("redirect_uri", GEMINI_REDIRECT),
            ("client_id", gemini.info.client_id.as_str()),
            ("client_secret", "ccs_wrong"),
            ("code_verifier", verifier.as_str()),
        ],
    )
    .await;
    assert_eq!(bad_secret.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Wrong PKCE verifier rejected and burns code
    let bad_verifier = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code_burn.as_str()),
            ("redirect_uri", GEMINI_REDIRECT),
            ("client_id", gemini.info.client_id.as_str()),
            ("client_secret", gemini.client_secret.as_str()),
            ("code_verifier", "bad_verifier_with_valid_length_0123456789012345"),
        ],
    )
    .await;
    assert_eq!(bad_verifier.status(), reqwest::StatusCode::BAD_REQUEST);

    // Replay with the RIGHT verifier fails because the code was burned
    let replay_after_burn = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code_burn.as_str()),
            ("redirect_uri", GEMINI_REDIRECT),
            ("client_id", gemini.info.client_id.as_str()),
            ("client_secret", gemini.client_secret.as_str()),
            ("code_verifier", verifier.as_str()),
        ],
    )
    .await;
    assert_eq!(replay_after_burn.status(), reqwest::StatusCode::BAD_REQUEST);

    // 5. Re-authorize & exchange via client_secret_post -> access_token + refresh_token.
    let get_c2 = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=ok2&scope=mcp&code_challenge={}&code_challenge_method=S256",
            srv.base_url, gemini.info.client_id, GEMINI_REDIRECT, challenge
        ))
        .send()
        .await
        .unwrap();
    let ck2 = extract_cookie_pair(&get_c2);
    let cs2 = extract_hidden_csrf(&get_c2.text().await.unwrap());
    let app2 = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&ck2),
        None,
        &[
            ("csrf", cs2.as_str()),
            ("owner_token", owner.raw_token.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    let code_ok = parse_location_query_param(
        app2.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap(),
        "code",
    )
    .unwrap();

    let tok_resp = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code_ok.as_str()),
            ("redirect_uri", GEMINI_REDIRECT),
            ("client_id", gemini.info.client_id.as_str()),
            ("client_secret", gemini.client_secret.as_str()),
            ("code_verifier", verifier.as_str()),
        ],
    )
    .await;
    assert_eq!(tok_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        tok_resp.headers().get(reqwest::header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let tok_json: Value = tok_resp.json().await.unwrap();
    let access_1 = tok_json["access_token"].as_str().unwrap().to_string();
    let refresh_1 = tok_json["refresh_token"].as_str().unwrap().to_string();
    assert!(access_1.starts_with("cc_"));
    assert!(refresh_1.starts_with("ccr_"));
    assert_eq!(tok_json["token_type"], "Bearer");
    assert_eq!(tok_json["expires_in"], 3600);

    // 6. OAuth access token works on /mcp and CANNOT approve a new OAuth client.
    let sid_g1 = init_mcp_session(&client, &srv.base_url, &access_1).await;
    let sid_owner = init_mcp_session(&client, &srv.base_url, &owner.raw_token).await;
    let (st_sw, sw_body) = call_mcp_tool(
        &client,
        &srv.base_url,
        &access_1,
        &sid_g1,
        2,
        "switch_workspace",
        json!({ "folder_path": ws_b.path().to_str().unwrap() }),
    )
    .await;
    assert_eq!(st_sw, reqwest::StatusCode::OK);
    let ws_a_esc = json_escaped_canon_path(ws_a.path());
    let ws_b_esc = json_escaped_canon_path(ws_b.path());
    assert!(sw_body.contains(&ws_b_esc), "expected '{ws_b_esc}' in {sw_body}");

    let get_chain = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256",
            srv.base_url, gemini.info.client_id, GEMINI_REDIRECT, challenge
        ))
        .send()
        .await
        .unwrap();
    let ck_chain = extract_cookie_pair(&get_chain);
    let cs_chain = extract_hidden_csrf(&get_chain.text().await.unwrap());
    let chain_resp = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&ck_chain),
        None,
        &[
            ("csrf", cs_chain.as_str()),
            ("owner_token", access_1.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    assert_eq!(chain_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // 7. Refresh token via client_secret_basic rotates token & preserves switched workspace!
    let basic_gemini = basic_auth_header(&gemini.info.client_id, &gemini.client_secret);
    let ref_resp = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        Some(&basic_gemini),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_1.as_str()),
        ],
    )
    .await;
    assert_eq!(ref_resp.status(), reqwest::StatusCode::OK);
    let ref_json: Value = ref_resp.json().await.unwrap();
    let access_2 = ref_json["access_token"].as_str().unwrap().to_string();
    let refresh_2 = ref_json["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(refresh_1, refresh_2);

    // Old refresh token replay rejected
    let old_ref = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        Some(&basic_gemini),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_1.as_str()),
        ],
    )
    .await;
    assert_eq!(old_ref.status(), reqwest::StatusCode::BAD_REQUEST);

    // Gemini's refreshed token STILL sees ws_b; owner STILL sees ws_a!
    let sid_g2 = init_mcp_session(&client, &srv.base_url, &access_2).await;
    let (_, g2_cur) =
        call_mcp_tool(&client, &srv.base_url, &access_2, &sid_g2, 3, "get_current_workspace", json!({}))
            .await;
    let (_, owner_cur) =
        call_mcp_tool(&client, &srv.base_url, &owner.raw_token, &sid_owner, 3, "get_current_workspace", json!({}))
            .await;
    assert!(g2_cur.contains(&ws_b_esc), "lost ws_b on refresh (expected '{ws_b_esc}'): {g2_cur}");
    assert!(owner_cur.contains(&ws_a_esc), "owner leaked ws_b (expected '{ws_a_esc}'): {owner_cur}");

    // 8. /oauth/revoke revokes refresh_2.
    let rvk = post_form(
        &client,
        &format!("{}/oauth/revoke", srv.base_url),
        None,
        Some(&basic_gemini),
        &[("token", refresh_2.as_str())],
    )
    .await;
    assert_eq!(rvk.status(), reqwest::StatusCode::OK);
    let after_rvk = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        Some(&basic_gemini),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_2.as_str()),
        ],
    )
    .await;
    assert_eq!(after_rvk.status(), reqwest::StatusCode::BAD_REQUEST);

    // 9. --allow-no-pkce client succeeds without code_challenge using client_secret_basic.
    let get_np = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=np",
            srv.base_url, no_pkce_client.info.client_id, GEMINI_REDIRECT
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(get_np.status(), reqwest::StatusCode::OK);
    let ck_np = extract_cookie_pair(&get_np);
    let cs_np = extract_hidden_csrf(&get_np.text().await.unwrap());
    let app_np = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&ck_np),
        None,
        &[
            ("csrf", cs_np.as_str()),
            ("owner_token", owner.raw_token.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    let code_np = parse_location_query_param(
        app_np.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap(),
        "code",
    )
    .unwrap();
    let basic_np = basic_auth_header(&no_pkce_client.info.client_id, &no_pkce_client.client_secret);
    let np_tok = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        Some(&basic_np),
        &[
            ("grant_type", "authorization_code"),
            ("code", code_np.as_str()),
            ("redirect_uri", GEMINI_REDIRECT),
        ],
    )
    .await;
    assert_eq!(np_tok.status(), reqwest::StatusCode::OK);

    // 10. Revoking Gemini client kills its active access token immediately.
    let cli_rev = Command::new(BIN)
        .args(["oauth", "revoke", &gemini.info.client_id])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(cli_rev.status.success());
    let (st_after, _) =
        call_mcp_tool(&client, &srv.base_url, &access_2, &sid_g2, 4, "get_current_workspace", json!({}))
            .await;
    assert_eq!(st_after, reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oauth_explicit_public_url_overrides_forwarded_headers() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let tok_mgr = TokenManager::with_config_dir(cfg.path()).unwrap();
    let owner = tok_mgr.create_token("owner").unwrap();
    let srv = spawn_http_server(
        ws.path(),
        None,
        cfg.path(),
        Some("https://pinned.example.dev/"),
    )
    .await;
    let client = reqwest::Client::new();

    let asm: Value = client
        .get(format!("{}/.well-known/oauth-authorization-server", srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "ignored.ngrok-free.dev")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(asm["issuer"], "https://pinned.example.dev");
    assert_eq!(asm["token_endpoint"], "https://pinned.example.dev/oauth/token");
    assert_eq!(asm["authorization_response_iss_parameter_supported"], true);

    // --public-url host is accepted in Host header (and Origin matching --public-url is allowed).
    let resp = client
        .post(format!("{}/mcp", srv.base_url))
        .header("Host", "pinned.example.dev")
        .header("Origin", "https://pinned.example.dev")
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {}", owner.raw_token))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "host-test", "version": "0.1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(reqwest::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://pinned.example.dev")
    );
}

#[tokio::test]
async fn dcr_loopback_rfc8707_cors_origin_accept_and_no_dcr() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let tok_mgr = TokenManager::with_config_dir(cfg.path()).unwrap();
    let owner = tok_mgr.create_token("owner").unwrap();

    let srv = spawn_http_server_with_args(
        ws.path(),
        None,
        cfg.path(),
        None,
        &[
            "--allow-origin",
            "https://allowed.example",
            "--trust-forwarded-headers",
        ],
    )
    .await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. DCR rejects invalid redirect_uri.
    let bad_dcr = client
        .post(format!("{}/oauth/register", srv.base_url))
        .json(&json!({
            "client_name": "bad",
            "redirect_uris": ["http://evil.example/cb"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_dcr.status(), reqwest::StatusCode::BAD_REQUEST);
    let bad_dcr_json: Value = bad_dcr.json().await.unwrap();
    assert_eq!(bad_dcr_json["error"], "invalid_redirect_uri");

    // 2. DCR public client ("none") + RFC 8252 loopback dynamic port + RFC 8707 resource + consent enforced.
    let reg_pub = client
        .post(format!("{}/oauth/register", srv.base_url))
        .json(&json!({
            "client_name": "inspector-public",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_pub.status(), reqwest::StatusCode::CREATED);
    let pub_json: Value = reg_pub.json().await.unwrap();
    let pub_id = pub_json["client_id"].as_str().unwrap().to_string();
    assert!(pub_id.starts_with("cco_"));
    assert!(pub_json.get("client_secret").is_none());
    assert_eq!(pub_json["token_endpoint_auth_method"], "none");

    let dynamic_cb = "http://127.0.0.1:54321/callback";
    let (verifier, challenge) = pkce_pair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

    // Missing PKCE rejected for public DCR client (with RFC 9207 iss).
    let no_pkce = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=p1",
            srv.base_url, pub_id, dynamic_cb
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(no_pkce.status(), reqwest::StatusCode::SEE_OTHER);
    let no_pkce_loc = no_pkce.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap();
    assert_eq!(parse_location_query_param(no_pkce_loc, "error").as_deref(), Some("invalid_request"));
    assert_eq!(
        parse_location_query_param(no_pkce_loc, "iss").as_deref(),
        Some(srv.base_url.as_str())
    );

    // Different loopback path rejected.
    let bad_path = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri=http://127.0.0.1:54321/other&code_challenge={}&code_challenge_method=S256",
            srv.base_url, pub_id, challenge
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_path.status(), reqwest::StatusCode::BAD_REQUEST);

    // Invalid RFC 8707 resource redirects with error=invalid_target and iss.
    let bad_res = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&resource=https://evil.example/mcp&state=r1",
            srv.base_url, pub_id, dynamic_cb, challenge
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_res.status(), reqwest::StatusCode::SEE_OTHER);
    let bad_res_loc = bad_res.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap();
    assert_eq!(parse_location_query_param(bad_res_loc, "error").as_deref(), Some("invalid_target"));
    assert_eq!(
        parse_location_query_param(bad_res_loc, "iss").as_deref(),
        Some(srv.base_url.as_str())
    );

    // Valid authorize with trailing slash on resource (<base>/mcp/).
    let valid_resource_slash = format!("{}/mcp/", srv.base_url);
    let valid_resource = format!("{}/mcp", srv.base_url);
    let get_pub = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=pubok&code_challenge={}&code_challenge_method=S256&resource={}",
            srv.base_url, pub_id, dynamic_cb, challenge, valid_resource_slash
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(get_pub.status(), reqwest::StatusCode::OK);
    let ck_pub = extract_cookie_pair(&get_pub);
    let cs_pub = extract_hidden_csrf(&get_pub.text().await.unwrap());

    // Owner consent is still mandatory for DCR clients.
    let bad_owner = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&ck_pub),
        None,
        &[
            ("csrf", cs_pub.as_str()),
            ("owner_token", "cc_wrongowner0000000000"),
            ("decision", "approve"),
        ],
    )
    .await;
    assert_eq!(bad_owner.status(), reqwest::StatusCode::FORBIDDEN);
    let ck_pub2 = extract_cookie_pair(&bad_owner);
    let cs_pub2 = extract_hidden_csrf(&bad_owner.text().await.unwrap());

    let app_pub = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&ck_pub2),
        None,
        &[
            ("csrf", cs_pub2.as_str()),
            ("owner_token", owner.raw_token.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    assert_eq!(app_pub.status(), reqwest::StatusCode::SEE_OTHER);
    let app_pub_loc = app_pub.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap();
    assert_eq!(
        parse_location_query_param(app_pub_loc, "iss").as_deref(),
        Some(srv.base_url.as_str())
    );
    let code_pub = parse_location_query_param(app_pub_loc, "code").unwrap();

    // Token exchange with mismatched loopback port fails (exact match required on /oauth/token).
    let wrong_port_tok = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code_pub.as_str()),
            ("redirect_uri", "http://127.0.0.1:11111/callback"),
            ("client_id", pub_id.as_str()),
            ("code_verifier", verifier.as_str()),
        ],
    )
    .await;
    assert_eq!(wrong_port_tok.status(), reqwest::StatusCode::BAD_REQUEST);

    // Re-authorize for mismatched resource check on /oauth/token.
    let get_rm = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&resource={}",
            srv.base_url, pub_id, dynamic_cb, challenge, valid_resource
        ))
        .send()
        .await
        .unwrap();
    let ck_rm = extract_cookie_pair(&get_rm);
    let cs_rm = extract_hidden_csrf(&get_rm.text().await.unwrap());
    let app_rm = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&ck_rm),
        None,
        &[
            ("csrf", cs_rm.as_str()),
            ("owner_token", owner.raw_token.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    let code_rm = parse_location_query_param(
        app_rm.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap(),
        "code",
    )
    .unwrap();
    let mismatch_res_tok = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code_rm.as_str()),
            ("redirect_uri", dynamic_cb),
            ("client_id", pub_id.as_str()),
            ("code_verifier", verifier.as_str()),
            ("resource", srv.base_url.as_str()),
        ],
    )
    .await;
    assert_eq!(mismatch_res_tok.status(), reqwest::StatusCode::BAD_REQUEST);
    let mismatch_json: Value = mismatch_res_tok.json().await.unwrap();
    assert_eq!(mismatch_json["error"], "invalid_target");

    // Re-authorize and succeed without secret, verifying access_token works on /mcp with normalized Accept.
    let get_ok = client
        .get(format!(
            "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&resource={}",
            srv.base_url, pub_id, dynamic_cb, challenge, valid_resource
        ))
        .send()
        .await
        .unwrap();
    let ck_ok = extract_cookie_pair(&get_ok);
    let cs_ok = extract_hidden_csrf(&get_ok.text().await.unwrap());
    let app_ok = post_form(
        &client,
        &format!("{}/oauth/authorize", srv.base_url),
        Some(&ck_ok),
        None,
        &[
            ("csrf", cs_ok.as_str()),
            ("owner_token", owner.raw_token.as_str()),
            ("decision", "approve"),
        ],
    )
    .await;
    let code_ok = parse_location_query_param(
        app_ok.headers().get(reqwest::header::LOCATION).unwrap().to_str().unwrap(),
        "code",
    )
    .unwrap();
    let pub_tok_resp = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code_ok.as_str()),
            ("redirect_uri", dynamic_cb),
            ("client_id", pub_id.as_str()),
            ("code_verifier", verifier.as_str()),
            ("resource", valid_resource.as_str()),
        ],
    )
    .await;
    assert_eq!(pub_tok_resp.status(), reqwest::StatusCode::OK);
    let pub_tok_json: Value = pub_tok_resp.json().await.unwrap();
    let pub_access = pub_tok_json["access_token"].as_str().unwrap().to_string();
    let pub_refresh = pub_tok_json["refresh_token"].as_str().unwrap().to_string();

    // Refresh works for public DCR client without secret.
    let pub_ref = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", pub_id.as_str()),
            ("refresh_token", pub_refresh.as_str()),
        ],
    )
    .await;
    assert_eq!(pub_ref.status(), reqwest::StatusCode::OK);

    // Public client sending a fake secret is rejected with 401.
    let fake_secret_ref = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", pub_id.as_str()),
            ("client_secret", "ccs_fake0000000000000000"),
            ("refresh_token", pub_refresh.as_str()),
        ],
    )
    .await;
    assert_eq!(fake_secret_ref.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Bound token rejected when forwarded host doesn't match bound resource.
    let wrong_host_res = client
        .post(format!("{}/mcp", srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "other.example.dev")
        .header("Authorization", format!("Bearer {pub_access}"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_host_res.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. DCR confidential client ("client_secret_post") requires secret.
    let reg_conf = client
        .post(format!("{}/oauth/register", srv.base_url))
        .json(&json!({
            "client_name": "conf-dcr",
            "redirect_uris": [GEMINI_REDIRECT],
            "token_endpoint_auth_method": "client_secret_post"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_conf.status(), reqwest::StatusCode::CREATED);
    let conf_json: Value = reg_conf.json().await.unwrap();
    let conf_id = conf_json["client_id"].as_str().unwrap().to_string();
    assert!(conf_json["client_secret"].as_str().unwrap().starts_with("ccs_"));

    // Confidential DCR client omitting secret on /oauth/token is rejected with 401.
    let conf_no_secret = post_form(
        &client,
        &format!("{}/oauth/token", srv.base_url),
        None,
        None,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", conf_id.as_str()),
            ("refresh_token", "ccr_doesnotmatter"),
        ],
    )
    .await;
    assert_eq!(conf_no_secret.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 4. OPTIONS preflight + CORS headers.
    let preflight_mcp = client
        .request(reqwest::Method::OPTIONS, format!("{}/mcp", srv.base_url))
        .header("Origin", "http://localhost:6274")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_mcp.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        preflight_mcp
            .headers()
            .get(reqwest::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:6274")
    );
    let expose = preflight_mcp
        .headers()
        .get(reqwest::header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(expose.contains("Mcp-Session-Id"));
    assert!(expose.contains("WWW-Authenticate"));
    assert!(expose.contains("MCP-Protocol-Version"));
    assert_eq!(
        preflight_mcp
            .headers()
            .get(reqwest::header::VARY)
            .and_then(|v| v.to_str().ok()),
        Some("Origin")
    );

    let preflight_wk = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/.well-known/oauth-authorization-server", srv.base_url),
        )
        .header("Origin", "https://any.example")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_wk.status(), reqwest::StatusCode::NO_CONTENT);
    assert_eq!(
        preflight_wk
            .headers()
            .get(reqwest::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    let preflight_oauth = client
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/oauth/token", srv.base_url),
        )
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(preflight_oauth.status(), reqwest::StatusCode::NO_CONTENT);
    assert!(
        preflight_oauth
            .headers()
            .get(reqwest::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );

    // 5. Origin DNS-rebinding protection (403 on unrecognized Origin) + --allow-origin works.
    let evil_origin = client
        .post(format!("{}/mcp", srv.base_url))
        .header("Origin", "https://evil.example")
        .header("Authorization", format!("Bearer {pub_access}"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_origin.status(), reqwest::StatusCode::FORBIDDEN);

    let allowed_origin = client
        .post(format!("{}/mcp", srv.base_url))
        .header("Origin", "https://allowed.example")
        .header("Accept", "application/json")
        .header("Authorization", format!("Bearer {pub_access}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "accept-norm", "version": "0.1.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(allowed_origin.status(), reqwest::StatusCode::OK);
    assert_eq!(
        allowed_origin
            .headers()
            .get(reqwest::header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("https://allowed.example")
    );

    // 6. Accept: */* and missing Accept normalize cleanly on POST /mcp.
    for accept_val in [Some("*/*"), None] {
        let mut req = client
            .post(format!("{}/mcp", srv.base_url))
            .header("Authorization", format!("Bearer {pub_access}"))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "accept-norm", "version": "0.1.0" }
                }
            }));
        if let Some(a) = accept_val {
            req = req.header("Accept", a);
        } else {
            req = req.header("Accept", "");
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "failed for Accept={accept_val:?}");
    }

    // 7. --unsafe-no-auth STILL rejects unrecognized Origin with 403.
    let srv_noauth =
        spawn_http_server_with_args(ws.path(), None, cfg.path(), None, &["--unsafe-no-auth"]).await;
    let evil_noauth = client
        .post(format!("{}/mcp", srv_noauth.base_url))
        .header("Origin", "https://evil.example")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(evil_noauth.status(), reqwest::StatusCode::FORBIDDEN);

    // 8. --no-dcr omits registration_endpoint and returns 404 on POST /oauth/register.
    let srv_nodcr =
        spawn_http_server_with_args(ws.path(), None, cfg.path(), None, &["--no-dcr"]).await;
    let asm_nodcr: Value = client
        .get(format!("{}/.well-known/oauth-authorization-server", srv_nodcr.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(asm_nodcr.get("registration_endpoint").is_none());
    let reg_nodcr = client
        .post(format!("{}/oauth/register", srv_nodcr.base_url))
        .json(&json!({
            "client_name": "blocked",
            "redirect_uris": [GEMINI_REDIRECT],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_nodcr.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn forwarded_headers_require_opt_in_loopback_bind_and_never_authorize_origin() {
    let ws = TempDir::new().unwrap();
    let cfg = TempDir::new().unwrap();
    let tok_mgr = TokenManager::with_config_dir(cfg.path()).unwrap();
    let owner = tok_mgr.create_token("owner").unwrap();
    let client = reqwest::Client::new();

    // 1. Default server (no --public-url, no --trust-forwarded-headers) ignores X-Forwarded-Host
    //    and rejects spoofed Origin even when matching X-Forwarded-Host.
    let default_srv = spawn_http_server(ws.path(), None, cfg.path(), None).await;
    let asm_default: Value = client
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            default_srv.base_url
        ))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "evil.example")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(asm_default["issuer"], default_srv.base_url);

    let unauth_default = client
        .post(format!("{}/mcp", default_srv.base_url))
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "evil.example")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_default.status(), reqwest::StatusCode::UNAUTHORIZED);
    let www_default = unauth_default
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        www_default.contains(&format!(
            "resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            default_srv.base_url
        )),
        "default server must ignore X-Forwarded-Host in WWW-Authenticate: {www_default}"
    );

    let forged_origin_default = client
        .post(format!("{}/mcp", default_srv.base_url))
        .header("Origin", "https://evil.example")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-host", "evil.example")
        .header("Authorization", format!("Bearer {}", owner.raw_token))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .send()
        .await
        .unwrap();
    assert_eq!(forged_origin_default.status(), reqwest::StatusCode::FORBIDDEN);

    // 2. --trust-forwarded-headers on loopback reflects rotating tunnel hosts in metadata,
    //    while STILL rejecting unrecognized browser Origin headers with 403.
    let trusted_srv = spawn_http_server_with_args(
        ws.path(),
        None,
        cfg.path(),
        None,
        &["--trust-forwarded-headers"],
    )
    .await;
    for rotating_host in ["rot-one.trycloudflare.com", "rot-two.trycloudflare.com"] {
        let asm_rot: Value = client
            .get(format!(
                "{}/.well-known/oauth-authorization-server",
                trusted_srv.base_url
            ))
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", rotating_host)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(asm_rot["issuer"], format!("https://{rotating_host}"));

        let forged_origin_trusted = client
            .post(format!("{}/mcp", trusted_srv.base_url))
            .header("Origin", format!("https://{rotating_host}"))
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", rotating_host)
            .header("Authorization", format!("Bearer {}", owner.raw_token))
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(forged_origin_trusted.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // 3. --trust-forwarded-headers MUST be refused on non-loopback bind addresses.
    let refused = Command::new(BIN)
        .args([
            "serve",
            "--transport",
            "http",
            "--host",
            "0.0.0.0",
            "--port",
            &free_port().to_string(),
            "--root",
            ws.path().to_str().unwrap(),
            "--trust-forwarded-headers",
        ])
        .env(CONFIG_DIR_ENV, cfg.path())
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "expected non-zero exit for --trust-forwarded-headers on 0.0.0.0"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("--trust-forwarded-headers") && stderr.contains("--public-url"),
        "unexpected stderr: {stderr}"
    );
}
