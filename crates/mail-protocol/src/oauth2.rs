//! RFC 8252 Native App OAuth 2.0 PKCE authorization on random loopback port (`127.0.0.1:0`)
//! + minimal strict-TLS HTTP/1.1 token exchange/refresh client (zero `reqwest`/Tokio bloat).

use crate::tls::StrictTlsConnector;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_HTTP_TOKEN_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct OAuthProviderConfig {
    pub provider_id: String,
    pub auth_endpoint: String,
    pub token_endpoint: String,
    pub scope: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub testing_mode_7d_warning: bool,
}

impl OAuthProviderConfig {
    pub fn gmail(client_id: impl Into<String>, testing_mode: bool) -> Self {
        Self {
            provider_id: "gmail".to_owned(),
            auth_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".to_owned(),
            token_endpoint: "https://oauth2.googleapis.com/token".to_owned(),
            scope: "https://mail.google.com/".to_owned(),
            client_id: client_id.into(),
            client_secret: None,
            testing_mode_7d_warning: testing_mode,
        }
    }

    pub fn outlook(client_id: impl Into<String>) -> Self {
        Self {
            provider_id: "outlook".to_owned(),
            auth_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
                .to_owned(),
            token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token".to_owned(),
            scope: "offline_access https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send".to_owned(),
            client_id: client_id.into(),
            client_secret: None,
            testing_mode_7d_warning: false,
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OAuthTokenBundle {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in_secs: i64,
}

impl std::fmt::Debug for OAuthTokenBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTokenBundle")
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct TokenHttpReceipt {
    pub bundle: OAuthTokenBundle,
    pub target_host: String,
    pub bytes_sent: u64,
}

#[derive(Debug, Clone)]
pub struct TokenHttpError {
    pub target_host: String,
    pub bytes_sent: u64,
    pub message: String,
}

impl std::fmt::Display for TokenHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Active RFC 8252 loopback listener waiting for a single OAuth2 redirect callback.
pub struct LoopbackPkceSession {
    listener: TcpListener,
    pub redirect_uri: String,
    state: Zeroizing<String>,
    code_verifier: Zeroizing<String>,
    pub authorize_url: String,
    config: OAuthProviderConfig,
}

impl LoopbackPkceSession {
    /// Binds `127.0.0.1:0` (ephemeral loopback port) and computes S256 PKCE + `state`.
    pub fn start(config: OAuthProviderConfig) -> Result<Self, String> {
        if config.client_id.trim().is_empty() {
            return Err("OAuth2 client_id must not be empty".to_owned());
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("bind RFC 8252 loopback 127.0.0.1:0 failed: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("read loopback addr failed: {e}"))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");

        let mut verifier_raw = [0u8; 32];
        getrandom::fill(&mut verifier_raw).map_err(|e| format!("CSPRNG PKCE failed: {e}"))?;
        let code_verifier =
            Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(verifier_raw));

        let mut state_raw = [0u8; 24];
        getrandom::fill(&mut state_raw).map_err(|e| format!("CSPRNG state failed: {e}"))?;
        let state =
            Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(state_raw));

        let challenge_digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge_digest);

        let mut url = Url::parse(&config.auth_endpoint)
            .map_err(|e| format!("invalid auth_endpoint URL: {e}"))?;
        url.query_pairs_mut()
            .append_pair("client_id", config.client_id.trim())
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", &config.scope)
            .append_pair("state", state.as_str())
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent");

        Ok(Self {
            listener,
            redirect_uri,
            state,
            code_verifier,
            authorize_url: url.to_string(),
            config,
        })
    }

    /// Waits up to `timeout` for the browser callback, checks `state`, and returns `code`.
    pub fn wait_for_code(&self, timeout: Duration) -> Result<Zeroizing<String>, String> {
        let never_cancel = AtomicBool::new(false);
        self.wait_for_code_cancellable(timeout, &never_cancel)
    }

    /// Waits up to `timeout` for the browser callback while polling `cancel` every 25 ms.
    pub fn wait_for_code_cancellable(
        &self,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<Zeroizing<String>, String> {
        const MAX_LOOPBACK_REQUEST_LINE: usize = 8192;
        const MAX_LOOPBACK_ATTEMPTS: usize = 16;

        let started = std::time::Instant::now();
        for _ in 0..MAX_LOOPBACK_ATTEMPTS {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err("OAuth2 browser login timed out".to_owned());
            }
            let (mut stream, _) = accept_with_timeout(&self.listener, remaining, cancel)?;
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
            let mut req_line = String::new();
            let n = reader
                .by_ref()
                .take((MAX_LOOPBACK_REQUEST_LINE + 1) as u64)
                .read_line(&mut req_line)
                .map_err(|e| format!("read OAuth loopback request failed: {e}"))?;
            if n == 0 || req_line.trim().is_empty() {
                continue;
            }
            if n > MAX_LOOPBACK_REQUEST_LINE {
                let _ = write_http_page(&mut stream, 414, "Request line too long.");
                return Err("OAuth2 loopback request line exceeded 8 KiB limit".to_owned());
            }

            let Some(path) = req_line.split_whitespace().nth(1) else {
                let _ = write_http_page(&mut stream, 400, "Malformed HTTP callback line.");
                continue;
            };
            let full = Url::parse(&format!("http://127.0.0.1{path}"))
                .map_err(|e| format!("parse callback URL failed: {e}"))?;
            if full.path().eq_ignore_ascii_case("/favicon.ico") {
                let _ = write_http_page(&mut stream, 404, "Not found.");
                continue;
            }

            let mut code: Option<String> = None;
            let mut got_state: Option<String> = None;
            let mut err_msg: Option<String> = None;
            for (k, v) in full.query_pairs() {
                match k.as_ref() {
                    "code" => code = Some(v.into_owned()),
                    "state" => got_state = Some(v.into_owned()),
                    "error" => err_msg = Some(v.into_owned()),
                    _ => {}
                }
            }

            if code.is_none() && got_state.is_none() && err_msg.is_none() {
                let _ = write_http_page(&mut stream, 404, "Not an OAuth2 callback.");
                continue;
            }
            if let Some(err) = err_msg {
                let _ = write_http_page(&mut stream, 400, "Authorization failed. Return to Tmail.");
                return Err(format!("OAuth2 provider returned error `{err}`"));
            }
            if got_state.as_deref() != Some(self.state.as_str()) {
                let _ = write_http_page(&mut stream, 400, "State mismatch. Request rejected.");
                return Err("OAuth2 state parameter mismatch (CSRF guard)".to_owned());
            }
            let auth_code = code.ok_or_else(|| {
                let _ = write_http_page(&mut stream, 400, "Missing authorization code.");
                "OAuth2 callback missing `code` parameter".to_owned()
            })?;
            let _ = write_http_page(
                &mut stream,
                200,
                "Tmail OAuth2 authorization complete. You may close this tab.",
            );
            return Ok(Zeroizing::new(auth_code));
        }
        Err("OAuth2 loopback exceeded maximum pre-callback connection attempts".to_owned())
    }

    pub fn exchange_code(
        &self,
        connector: &StrictTlsConnector,
        code: &str,
        timeout: Duration,
    ) -> Result<TokenHttpReceipt, String> {
        self.exchange_code_detailed(connector, code, timeout)
            .map_err(|e| e.message)
    }

    pub fn exchange_code_detailed(
        &self,
        connector: &StrictTlsConnector,
        code: &str,
        timeout: Duration,
    ) -> Result<TokenHttpReceipt, TokenHttpError> {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "authorization_code")
            .append_pair("client_id", self.config.client_id.trim())
            .append_pair("code", code)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("code_verifier", self.code_verifier.as_str());
        if let Some(sec) = &self.config.client_secret {
            form.append_pair("client_secret", sec);
        }
        let body = Zeroizing::new(form.finish());
        post_token_form_detailed(connector, &self.config.token_endpoint, body.as_str(), timeout)
    }
}

/// Refreshes an OAuth2 access token using a stored refresh token over strict TLS.
pub fn refresh_oauth_token(
    connector: &StrictTlsConnector,
    config: &OAuthProviderConfig,
    refresh_token: &str,
    timeout: Duration,
) -> Result<TokenHttpReceipt, String> {
    refresh_oauth_token_detailed(connector, config, refresh_token, timeout).map_err(|e| e.message)
}

/// Refreshes an OAuth2 access token, returning structured host/bytes metadata on failure for auditing.
pub fn refresh_oauth_token_detailed(
    connector: &StrictTlsConnector,
    config: &OAuthProviderConfig,
    refresh_token: &str,
    timeout: Duration,
) -> Result<TokenHttpReceipt, TokenHttpError> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "refresh_token")
        .append_pair("client_id", config.client_id.trim())
        .append_pair("refresh_token", refresh_token);
    if let Some(sec) = &config.client_secret {
        form.append_pair("client_secret", sec);
    }
    let body = Zeroizing::new(form.finish());
    post_token_form_detailed(connector, &config.token_endpoint, body.as_str(), timeout)
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
    error: Option<String>,
    error_description: Option<String>,
}

fn post_token_form_detailed(
    connector: &StrictTlsConnector,
    token_endpoint: &str,
    form_body: &str,
    timeout: Duration,
) -> Result<TokenHttpReceipt, TokenHttpError> {
    let url = Url::parse(token_endpoint).map_err(|e| TokenHttpError {
        target_host: "invalid-oauth-url".to_owned(),
        bytes_sent: 0,
        message: format!("invalid token URL: {e}"),
    })?;
    let host = url
        .host_str()
        .ok_or_else(|| TokenHttpError {
            target_host: "invalid-oauth-url".to_owned(),
            bytes_sent: 0,
            message: "OAuth2 token endpoint missing host".to_owned(),
        })?
        .to_owned();
    if url.scheme() != "https" {
        return Err(TokenHttpError {
            target_host: host,
            bytes_sent: 0,
            message: "OAuth2 token endpoint must use HTTPS".to_owned(),
        });
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let mut path = url.path().to_owned();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }

    let mut tls = connector
        .connect_implicit_tls(&host, port, timeout)
        .map_err(|message| TokenHttpError {
            target_host: host.clone(),
            bytes_sent: 0,
            message,
        })?;
    let host_hdr = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = Zeroizing::new(format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_body}",
        form_body.len()
    ));
    let mut bytes_sent = 0u64;
    if let Err(e) = tls.write_all(req.as_bytes()).and_then(|_| tls.flush()) {
        return Err(TokenHttpError {
            target_host: host,
            bytes_sent,
            message: format!("write OAuth2 token request failed: {e}"),
        });
    }
    bytes_sent = req.len() as u64;

    let limits = crate::http_wire::HttpReadLimits::new(MAX_HTTP_TOKEN_BYTES, timeout);
    let resp = crate::http_wire::read_http_response(&mut tls, &limits).map_err(|e| {
        TokenHttpError {
            target_host: host.clone(),
            bytes_sent,
            message: format!("read OAuth2 token response failed: {e}"),
        }
    })?;
    let body_bytes = Zeroizing::new(resp.body);

    let parsed: RawTokenResponse =
        serde_json::from_slice(&body_bytes).map_err(|e| TokenHttpError {
            target_host: host.clone(),
            bytes_sent,
            message: format!("decode OAuth2 JSON failed: {e}"),
        })?;
    if let Some(err) = parsed.error {
        return Err(TokenHttpError {
            target_host: host,
            bytes_sent,
            message: format!(
                "OAuth2 token error `{err}`: {}",
                parsed.error_description.unwrap_or_default()
            ),
        });
    }
    let access_token = parsed.access_token.ok_or_else(|| TokenHttpError {
        target_host: host.clone(),
        bytes_sent,
        message: "OAuth2 response missing access_token".to_owned(),
    })?;
    Ok(TokenHttpReceipt {
        bundle: OAuthTokenBundle {
            access_token,
            refresh_token: parsed.refresh_token,
            expires_in_secs: parsed.expires_in.unwrap_or(3600),
        },
        target_host: host,
        bytes_sent,
    })
}

fn accept_with_timeout(
    listener: &TcpListener,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<(std::net::TcpStream, std::net::SocketAddr), String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set nonblocking failed: {e}"))?;
    let start = std::time::Instant::now();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("OAuth2 browser login cancelled".to_owned());
        }
        match listener.accept() {
            Ok(pair) => {
                let _ = pair.0.set_nonblocking(false);
                return Ok(pair);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed() >= timeout {
                    return Err("timed out waiting for RFC 8252 browser redirect".to_owned());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("loopback accept failed: {e}")),
        }
    }
}

fn write_http_page(stream: &mut std::net::TcpStream, status: u16, msg: &str) -> std::io::Result<()> {
    let reason = if status == 200 { "OK" } else { "Bad Request" };
    let body = format!("<!doctype html><html><body><h3>{msg}</h3></body></html>");
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

    #[test]
    fn rfc8252_loopback_pkce_checks_state_and_exchanges_tokens_over_strict_tls() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        #[allow(deprecated)]
        let prov = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = std::sync::Arc::new(
            ServerConfig::builder_with_provider(prov)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der.into())
                .unwrap(),
        );
        let token_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let token_port = token_listener.local_addr().unwrap().port();
        let cfg_clone = std::sync::Arc::clone(&srv_cfg);
        let srv_handle = std::thread::spawn(move || {
            if let Ok((sock, _)) = token_listener.accept() {
                let conn = ServerConnection::new(cfg_clone).unwrap();
                let mut tls = StreamOwned::new(conn, sock);
                let mut req_buf = [0u8; 2048];
                let _ = tls.read(&mut req_buf);
                let json = r#"{"access_token":"at-123","refresh_token":"rt-456","expires_in":3600}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        });

        let mut cfg = OAuthProviderConfig::gmail("test-client-id", true);
        cfg.token_endpoint = format!("https://localhost:{token_port}/token");
        let session = LoopbackPkceSession::start(cfg).expect("start loopback");
        assert!(session.redirect_uri.starts_with("http://127.0.0.1:"));
        let parsed = Url::parse(&session.authorize_url).unwrap();
        let state_param = parsed
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        let callback_port = Url::parse(&session.redirect_uri).unwrap().port().unwrap();

        // Simulate browser redirect with valid state
        let browser = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", callback_port)).unwrap();
            let req = format!(
                "GET /callback?code=auth-code-99&state={state_param} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
        });

        let code = session.wait_for_code(Duration::from_secs(3)).expect("wait code");
        assert_eq!(code.as_str(), "auth-code-99");
        let _ = browser.join();

        let connector = StrictTlsConnector::with_custom_root_store(std::sync::Arc::new(roots)).unwrap();
        let receipt = session
            .exchange_code(&connector, code.as_str(), Duration::from_secs(3))
            .expect("exchange code");
        assert_eq!(receipt.bundle.access_token, "at-123");
        assert_eq!(receipt.bundle.refresh_token.as_deref(), Some("rt-456"));
        let _ = srv_handle.join();
    }

    #[test]
    fn rfc8252_loopback_pkce_can_be_cancelled() {
        let cfg = OAuthProviderConfig::gmail("test-client-id", true);
        let session = LoopbackPkceSession::start(cfg).expect("start loopback");
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let cancel_trigger = std::sync::Arc::clone(&cancel);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            cancel_trigger.store(true, Ordering::Relaxed);
        });
        let err = session
            .wait_for_code_cancellable(Duration::from_secs(5), &cancel)
            .expect_err("must cancel promptly");
        assert!(err.contains("cancelled"));
    }
}
