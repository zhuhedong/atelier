//! Pure-Rust TLS connector (`rustls` + `ring`) for `tokio-postgres`.
//!
//! Supports all five libpq `sslmode` values without OpenSSL or `aws-lc-rs`:
//! - `disable`: plain TCP (`NoTls`, never calls this connector).
//! - `prefer`: tries TLS without CA verification; caller falls back to `NoTls` if unsupported.
//! - `require`: requires TLS; skips CA verification unless `sslrootcert` is given, in which case
//!   the certificate chain is verified against that custom CA.
//! - `verify-ca`: requires TLS and verifies the certificate chain against system roots,
//!   `webpki-roots`, and optional `sslrootcert`, skipping hostname verification.
//! - `verify-full`: requires TLS and strictly verifies both the certificate chain and hostname/SNI.

use drv_common::{DriverError, DriverResult, codes};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::SslMode;
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_rustls::TlsConnector;

/// Supported libpq `sslmode` levels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PgSslMode {
    #[default]
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl PgSslMode {
    /// Parses a libpq `sslmode` string (ASCII case-insensitive), never echoing invalid values.
    pub fn parse(raw: &str) -> DriverResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            _ => Err(DriverError::new(
                codes::INVALID_REQUEST,
                "sslmode must be disable, prefer, require, verify-ca, or verify-full",
            )),
        }
    }

    /// Maps to `tokio-postgres`'s wire-level SSL negotiation mode.
    pub fn to_tokio_ssl_mode(self) -> SslMode {
        match self {
            Self::Disable => SslMode::Disable,
            Self::Prefer => SslMode::Prefer,
            Self::Require | Self::VerifyCa | Self::VerifyFull => SslMode::Require,
        }
    }

    /// Whether server hostname / SNI matching is enforced during TLS verification.
    pub fn verifies_hostname(self) -> bool {
        matches!(self, Self::VerifyFull)
    }
}

/// Builds a pure-Rust `rustls::ClientConfig` using the `ring` crypto provider.
pub fn build_client_config(
    mode: PgSslMode,
    sslrootcert: Option<&str>,
) -> DriverResult<ClientConfig> {
    if mode == PgSslMode::Disable {
        return Err(DriverError::new(
            codes::INVALID_REQUEST,
            "TLS ClientConfig is not used when sslmode=disable",
        ));
    }

    // Atelier intentionally uses `ring` (zero aws-lc-rs / zero openssl-sys for cross-platform builds).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| {
            DriverError::new(
                codes::CONNECTION_FAILED,
                "failed to initialize TLS protocol versions",
            )
        })?;

    match mode {
        PgSslMode::Disable => unreachable!("handled above"),
        PgSslMode::Prefer => Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier {
                supported: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth()),
        PgSslMode::Require => match sslrootcert {
            None => Ok(builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerifier {
                    supported: provider.signature_verification_algorithms,
                }))
                .with_no_client_auth()),
            Some(path) => {
                let mut roots = RootCertStore::empty();
                append_pem_roots(&mut roots, path)?;
                let verifier = build_ca_only_verifier(roots, provider)?;
                Ok(builder
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth())
            }
        },
        PgSslMode::VerifyCa => {
            let mut roots = load_default_roots();
            if let Some(path) = sslrootcert {
                append_pem_roots(&mut roots, path)?;
            }
            let verifier = build_ca_only_verifier(roots, provider)?;
            Ok(builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth())
        }
        PgSslMode::VerifyFull => {
            let mut roots = load_default_roots();
            if let Some(path) = sslrootcert {
                append_pem_roots(&mut roots, path)?;
            }
            Ok(builder.with_root_certificates(roots).with_no_client_auth())
        }
    }
}

fn load_default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        tracing::debug!(
            count = native.errors.len(),
            "some native root certificates could not be loaded"
        );
    }
    let (_added, _ignored) = roots.add_parsable_certificates(native.certs);
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn append_pem_roots(roots: &mut RootCertStore, path: &str) -> DriverResult<()> {
    let file = std::fs::File::open(path).map_err(|e| {
        DriverError::new(
            codes::CONNECTION_FAILED,
            format!("failed to open sslrootcert file ({})", e.kind()),
        )
    })?;
    let mut reader = io::BufReader::new(file);
    let mut added = 0usize;
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|_| {
            DriverError::new(
                codes::CONNECTION_FAILED,
                "failed to parse PEM certificates from sslrootcert",
            )
        })?;
        roots.add(cert).map_err(|_| {
            DriverError::new(
                codes::CONNECTION_FAILED,
                "sslrootcert contains an invalid X.509 certificate",
            )
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(DriverError::new(
            codes::CONNECTION_FAILED,
            "sslrootcert file contains no valid PEM certificates",
        ));
    }
    Ok(())
}

fn build_ca_only_verifier(
    roots: RootCertStore,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> DriverResult<Arc<dyn ServerCertVerifier>> {
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|_| {
            DriverError::new(
                codes::CONNECTION_FAILED,
                "failed to build TLS certificate verifier",
            )
        })?;
    Ok(Arc::new(VerifyCaOnlyVerifier { inner }))
}

/// Skips certificate chain and hostname verification (used for `prefer` and `require` without
/// `sslrootcert`).
struct NoCertVerifier {
    supported: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for NoCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoCertVerifier").finish()
    }
}

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Verifies the certificate chain and signatures via `WebPkiServerVerifier`, ignoring only
/// hostname-mismatch errors (`verify-ca` and `require` with `sslrootcert`).
#[derive(Debug)]
struct VerifyCaOnlyVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

fn is_hostname_mismatch(err: &TlsError) -> bool {
    matches!(
        err,
        TlsError::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        )
    )
}

impl ServerCertVerifier for VerifyCaOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(ok) => Ok(ok),
            Err(err) if is_hostname_mismatch(&err) => Ok(ServerCertVerified::assertion()),
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// `tokio_postgres::tls::MakeTlsConnect` implementation backed by `tokio-rustls`.
#[derive(Clone)]
pub struct MakeRustlsConnect {
    config: Arc<ClientConfig>,
    verify_hostname: bool,
}

impl MakeRustlsConnect {
    pub fn new(mode: PgSslMode, sslrootcert: Option<&str>) -> DriverResult<Self> {
        let config = build_client_config(mode, sslrootcert)?;
        Ok(Self {
            config: Arc::new(config),
            verify_hostname: mode.verifies_hostname(),
        })
    }
}

impl<S> MakeTlsConnect<S> for MakeRustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type TlsConnect = RustlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        let stripped = domain
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(domain);
        let server_name = match ServerName::try_from(stripped.to_owned()) {
            Ok(name) => name,
            Err(_) if !self.verify_hostname => {
                // Non-RFC1123 internal hostnames (e.g. Docker service names with underscores)
                // do not need SNI or hostname matching when hostname verification is disabled.
                ServerName::IpAddress(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into())
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid TLS server hostname for verify-full",
                ));
            }
        };
        Ok(RustlsConnect {
            connector: TlsConnector::from(Arc::clone(&self.config)),
            server_name,
        })
    }
}

/// Per-connection `tokio_postgres::tls::TlsConnect` wrapper around `tokio_rustls::TlsConnector`.
pub struct RustlsConnect {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl<S> TlsConnect<S> for RustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type Error = io::Error;
    type Future = RustlsConnectFuture<S>;

    fn connect(self, stream: S) -> Self::Future {
        RustlsConnectFuture {
            inner: self.connector.connect(self.server_name, stream),
        }
    }
}

/// Future returned by [`RustlsConnect::connect`].
pub struct RustlsConnectFuture<S> {
    inner: tokio_rustls::Connect<S>,
}

impl<S> Future for RustlsConnectFuture<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = io::Result<RustlsStream<S>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner)
            .poll(cx)
            .map(|res| res.map(RustlsStream))
    }
}

/// `tokio_postgres::tls::TlsStream` wrapper around `tokio_rustls::client::TlsStream`.
pub struct RustlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S> AsyncRead for RustlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for RustlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S> TlsStream for RustlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Public ISRG Root X2 root certificate (non-secret standard test trust anchor).
    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw
CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg
R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00
MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT
ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW
+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9
ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T
AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI
zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW
tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1
/q4AaOeMSQ+2b1tbFfLn
-----END CERTIFICATE-----
";

    fn write_temp_file(name: &str, body: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "atelier-pg-tls-{}-{}.pem",
            name,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn sslmode_parse_and_tokio_mapping() {
        for (raw, expected, tokio_mode, verify_host) in [
            ("disable", PgSslMode::Disable, SslMode::Disable, false),
            ("DISABLE", PgSslMode::Disable, SslMode::Disable, false),
            ("prefer", PgSslMode::Prefer, SslMode::Prefer, false),
            (" Prefer ", PgSslMode::Prefer, SslMode::Prefer, false),
            ("require", PgSslMode::Require, SslMode::Require, false),
            ("verify-ca", PgSslMode::VerifyCa, SslMode::Require, false),
            ("VERIFY-CA", PgSslMode::VerifyCa, SslMode::Require, false),
            ("verify-full", PgSslMode::VerifyFull, SslMode::Require, true),
        ] {
            let parsed = PgSslMode::parse(raw).unwrap();
            assert_eq!(parsed, expected, "{raw}");
            assert_eq!(parsed.to_tokio_ssl_mode(), tokio_mode, "{raw}");
            assert_eq!(parsed.verifies_hostname(), verify_host, "{raw}");
        }

        for bad in ["allow", "verify", "secret-mode-xyz", ""] {
            let err = PgSslMode::parse(bad).unwrap_err();
            assert_eq!(err.code, codes::INVALID_REQUEST, "{bad}");
            assert!(!err.message.contains("secret-mode-xyz"), "{}", err.message);
        }
    }

    #[test]
    fn build_client_config_succeeds_for_all_tls_modes() {
        assert_eq!(
            build_client_config(PgSslMode::Disable, None)
                .unwrap_err()
                .code,
            codes::INVALID_REQUEST
        );

        let ca_path = write_temp_file("valid-ca", TEST_CA_PEM);
        let ca_str = ca_path.to_str().unwrap();

        for (mode, cert) in [
            (PgSslMode::Prefer, None),
            (PgSslMode::Require, None),
            (PgSslMode::Require, Some(ca_str)),
            (PgSslMode::VerifyCa, None),
            (PgSslMode::VerifyCa, Some(ca_str)),
            (PgSslMode::VerifyFull, None),
            (PgSslMode::VerifyFull, Some(ca_str)),
        ] {
            let cfg = build_client_config(mode, cert).unwrap();
            assert!(cfg.enable_sni);
            let mut make = MakeRustlsConnect::new(mode, cert).unwrap();
            // Valid DNS and IP addresses work in all modes.
            assert!(
                MakeTlsConnect::<tokio::io::DuplexStream>::make_tls_connect(&mut make, "db.example.com")
                    .is_ok()
            );
            assert!(
                MakeTlsConnect::<tokio::io::DuplexStream>::make_tls_connect(&mut make, "127.0.0.1")
                    .is_ok()
            );
            assert!(
                MakeTlsConnect::<tokio::io::DuplexStream>::make_tls_connect(&mut make, "[::1]")
                    .is_ok()
            );
        }

        std::fs::remove_file(ca_path).ok();
    }

    #[test]
    fn make_tls_connect_hostname_validation_depends_on_mode() {
        let mut verify_full = MakeRustlsConnect::new(PgSslMode::VerifyFull, None).unwrap();
        assert!(
            MakeTlsConnect::<tokio::io::DuplexStream>::make_tls_connect(
                &mut verify_full,
                "invalid host"
            )
            .is_err(),
            "verify-full must reject invalid TLS server names"
        );

        for mode in [PgSslMode::Prefer, PgSslMode::Require, PgSslMode::VerifyCa] {
            let mut make = MakeRustlsConnect::new(mode, None).unwrap();
            assert!(
                MakeTlsConnect::<tokio::io::DuplexStream>::make_tls_connect(
                    &mut make,
                    "invalid host"
                )
                .is_ok(),
                "{mode:?} should fall back cleanly when hostname verification is disabled"
            );
        }
    }

    #[test]
    fn bad_pem_files_fail_without_leaking_contents() {
        let cases = [
            ("empty", ""),
            ("plain-text", "SECRET_PEM_BODY_MARKER_1 not a certificate"),
            (
                "bad-base64",
                "-----BEGIN CERTIFICATE-----\nSECRET_PEM_BODY_MARKER_2!!!@@@\n-----END CERTIFICATE-----\n",
            ),
            (
                "bad-der",
                "-----BEGIN CERTIFICATE-----\nU0VDUkVUX1BFTV9CT0RZX01BUktFUl8z\n-----END CERTIFICATE-----\n",
            ),
        ];

        for (name, body) in cases {
            let path = write_temp_file(name, body);
            let path_str = path.to_str().unwrap();
            for mode in [PgSslMode::Require, PgSslMode::VerifyCa, PgSslMode::VerifyFull] {
                let err = build_client_config(mode, Some(path_str)).unwrap_err();
                assert_eq!(err.code, codes::CONNECTION_FAILED, "{name} {mode:?}");
                assert!(
                    !err.message.contains("SECRET_PEM_BODY_MARKER"),
                    "leaked PEM content for {name}: {}",
                    err.message
                );
                assert!(
                    !err.message.contains("U0VDUkVU"),
                    "leaked base64 for {name}: {}",
                    err.message
                );
            }
            std::fs::remove_file(path).ok();
        }

        let missing = std::env::temp_dir().join(format!(
            "atelier-missing-secret-path-{}.pem",
            uuid::Uuid::new_v4().simple()
        ));
        let err = build_client_config(PgSslMode::VerifyFull, Some(missing.to_str().unwrap()))
            .unwrap_err();
        assert_eq!(err.code, codes::CONNECTION_FAILED);
        assert!(!err.message.contains("missing-secret-path"));
    }
}
