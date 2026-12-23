//! Strict TLS 1.2/1.3 client configuration backed exclusively by `rustls` (`ring`)
//! and the OS platform certificate verifier (`rustls-platform-verifier`), with zero
//! insecure bypasses in production builds.

use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use rustls_platform_verifier::BuilderVerifierExt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// Encrypted TCP socket wrapped by `rustls` (`ring`).
pub struct StrictTlsStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
}

impl StrictTlsStream {
    pub fn peer_host_verified(&self) -> bool {
        true
    }

    pub fn set_timeouts(&mut self, timeout: Duration) -> Result<(), String> {
        let sock = self.inner.get_ref();
        sock.set_read_timeout(Some(timeout))
            .map_err(|e| format!("set TLS read timeout failed: {e}"))?;
        sock.set_write_timeout(Some(timeout))
            .map_err(|e| format!("set TLS write timeout failed: {e}"))?;
        Ok(())
    }
}

impl Read for StrictTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for StrictTlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Strictly validated TLS connector (no plaintext fallback, no certificate bypass).
#[derive(Clone)]
pub struct StrictTlsConnector {
    config: Arc<ClientConfig>,
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl StrictTlsConnector {
    /// Builds a strict TLS connector backed by `ring` + OS platform root store.
    pub fn new() -> Result<Self, String> {
        let builder = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("configure TLS versions failed: {e}"))?;
        let config = builder
            .with_platform_verifier()
            .map_err(|e| format!("init OS TLS verifier failed: {e}"))?
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Builds a strict TLS connector with TLS session resumption disabled (anti-tracking proxy).
    pub fn new_without_session_resumption() -> Result<Self, String> {
        let builder = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("configure TLS versions failed: {e}"))?;
        let mut config = builder
            .with_platform_verifier()
            .map_err(|e| format!("init OS TLS verifier failed: {e}"))?
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Test-only constructor with explicit trusted root store for offline mock TLS servers.
    #[cfg(test)]
    pub fn with_custom_root_store(roots: Arc<rustls::RootCertStore>) -> Result<Self, String> {
        let builder = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("configure TLS versions failed: {e}"))?;
        let mut config = builder
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// Connects TCP directly to a pre-validated `SocketAddr` (anti-TOCTOU DNS pinning)
    /// and completes a strict TLS handshake with SNI set to `sni_host`.
    pub fn connect_pinned_tls(
        &self,
        pinned_addr: SocketAddr,
        sni_host: &str,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<StrictTlsStream, String> {
        let tcp = TcpStream::connect_timeout(&pinned_addr, connect_timeout)
            .map_err(|e| format!("connect pinned `{pinned_addr}` for `{sni_host}` failed: {e}"))?;
        self.upgrade_starttls(tcp, sni_host, io_timeout)
    }

    /// Opens a TCP connection within `timeout` and completes a strict TLS handshake.
    pub fn connect_implicit_tls(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<StrictTlsStream, String> {
        let tcp = connect_tcp_with_timeout(host, port, timeout)?;
        self.upgrade_starttls(tcp, host, timeout)
    }

    /// Upgrades an existing TCP connection (after STARTTLS `OK`/`220`) to strict TLS.
    pub fn upgrade_starttls(
        &self,
        tcp: TcpStream,
        host: &str,
        timeout: Duration,
    ) -> Result<StrictTlsStream, String> {
        tcp.set_read_timeout(Some(timeout))
            .map_err(|e| format!("set read timeout failed: {e}"))?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(|e| format!("set write timeout failed: {e}"))?;

        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| format!("invalid TLS server hostname `{host}`"))?;
        let conn = ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(|e| format!("init rustls client connection failed: {e}"))?;
        let mut stream = StreamOwned::new(conn, tcp);
        // Drive the handshake immediately so invalid certificates/hostnames fail fast.
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("strict TLS handshake failed for {host}: {e}"))?;
        Ok(StrictTlsStream { inner: stream })
    }
}

/// Opens a plain TCP socket honoring global proxy settings, bypass whitelist, and custom/encrypted DNS.
pub fn connect_tcp_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let cfg = crate::network::global_network_transport();
    crate::network::connect_tcp_with_transport(host, port, timeout, &cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::{RootCertStore, ServerConfig, ServerConnection};
    use std::net::TcpListener;

    fn make_server_config(san: &str) -> (Arc<ServerConfig>, Arc<RootCertStore>) {
        let cert = rcgen::generate_simple_self_signed(vec![san.to_owned()]).expect("rcgen cert");
        let cert_der = cert.cert.der().clone();
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).expect("add root");

        let server_cfg = ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .expect("server config");
        (Arc::new(server_cfg), Arc::new(roots))
    }

    #[test]
    fn strict_tls_accepts_trusted_root_and_rejects_untrusted_or_wrong_hostname() {
        let (server_cfg, trusted_roots) = make_server_config("localhost");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();

        let cfg_clone = Arc::clone(&server_cfg);
        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut sock, _)) = listener.accept() {
                    let mut conn = ServerConnection::new(Arc::clone(&cfg_clone)).unwrap();
                    let _ = conn.complete_io(&mut sock);
                    let mut tls = StreamOwned::new(conn, sock);
                    let _ = tls.write_all(b"OK\r\n");
                    let _ = tls.flush();
                }
            }
        });

        let timeout = Duration::from_secs(3);

        // 1) Trusted root + matching SAN passes.
        let trusted = StrictTlsConnector::with_custom_root_store(trusted_roots).unwrap();
        let mut ok_stream = trusted
            .connect_implicit_tls("localhost", addr.port(), timeout)
            .expect("trusted handshake");
        let mut buf = [0u8; 4];
        ok_stream.read_exact(&mut buf).expect("read from tls");
        assert_eq!(&buf, b"OK\r\n");

        // 2) Untrusted root store fails closed.
        let empty_roots = Arc::new(RootCertStore::empty());
        let untrusted = StrictTlsConnector::with_custom_root_store(empty_roots).unwrap();
        assert!(untrusted
            .connect_implicit_tls("localhost", addr.port(), timeout)
            .is_err());

        // 3) Hostname mismatch fails closed even with trusted root.
        assert!(trusted
            .connect_implicit_tls("127.0.0.1", addr.port(), timeout)
            .is_err());

        let _ = handle.join();
    }
}
