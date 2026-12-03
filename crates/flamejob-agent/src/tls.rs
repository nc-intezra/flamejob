//! TLS trust for the agent's control-plane connections.
//!
//! The agent talks to flamejobd over two transports: the task-stream WebSocket
//! (`tokio-tungstenite`) and the enroll/file-download HTTP calls (`reqwest`).
//! Both must trust the same set of anchors, so this module builds the trust
//! configuration once from the operator's options and hands it to each client.
//!
//! Trust = the host's native root store, plus any certificates in an optional
//! operator-supplied `--ca-bundle` PEM (for a private / Enterprise CA). A
//! `--insecure-tls` escape hatch disables verification entirely for lab use.
//!
//! The crypto provider is pinned to `ring`, matching the server crate
//! (`axum-server`/`ldap3` `tls-rustls-ring`) so the agent build stays
//! OpenSSL-free, and the rustls `ClientConfig` is built with an explicit
//! provider so construction never depends on a process-wide default. A plain
//! `ws://`/`http://` deployment ignores all of this (no TLS is negotiated), so
//! the defaults are inert until the control-plane URL is `https://`/`wss://`.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};

/// Operator-supplied TLS trust options, derived from the agent CLI/env.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Extra CA certificates (PEM) to trust on top of the native root store.
    pub ca_bundle: Option<PathBuf>,
    /// Disable certificate verification entirely (DANGEROUS — lab only).
    pub insecure: bool,
}

struct Shared {
    rustls: Arc<ClientConfig>,
    http: reqwest::Client,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

/// Build the shared rustls config + reqwest client once from `opts`. Must be
/// called before [`http`] or [`ws_connector`]. Idempotent: a second call keeps
/// the first configuration (and is a no-op), so the first caller wins.
pub fn init(opts: TlsOptions) -> Result<()> {
    if SHARED.get().is_some() {
        return Ok(());
    }
    // Install ring as the process-default provider too, so any rustls path that
    // reaches for a default (rather than our explicit config) still resolves.
    let _ = ring::default_provider().install_default();

    if opts.insecure {
        tracing::warn!(
            "TLS certificate verification DISABLED (--insecure-tls / FJ_AGENT_INSECURE_TLS): \
             the control-plane connection is not authenticated — use only in a lab"
        );
    }

    let rustls = Arc::new(build_client_config(&opts)?);
    let http = build_http_client(&opts)?;
    // If another thread raced us, keep whichever landed first.
    let _ = SHARED.set(Shared { rustls, http });
    Ok(())
}

/// A clone of the shared reqwest client (cheap — the client is internally
/// reference-counted). Panics if [`init`] was not called first (a programming
/// error: the agent always initialises TLS during startup).
pub fn http() -> reqwest::Client {
    SHARED
        .get()
        .expect("tls::init must be called before tls::http")
        .http
        .clone()
}

/// A tungstenite connector carrying the shared rustls config, for
/// `connect_async_tls_with_config`. Ignored for a `ws://` URL (plain TCP), used
/// for `wss://`. Panics if [`init`] was not called first.
pub fn ws_connector() -> tokio_tungstenite::Connector {
    let cfg = SHARED
        .get()
        .expect("tls::init must be called before tls::ws_connector")
        .rustls
        .clone();
    tokio_tungstenite::Connector::Rustls(cfg)
}

/// The crypto provider for the agent's TLS, pinned to `ring`. Passed explicitly
/// so config construction never depends on a process-wide default.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// Parse CERTIFICATE blocks out of a PEM bundle into DER.
fn certs_from_pem(text: &str) -> Result<Vec<CertificateDer<'static>>> {
    let items = pem::parse_many(text).context("parse --ca-bundle PEM")?;
    Ok(items
        .into_iter()
        .filter(|i| i.tag() == "CERTIFICATE")
        .map(|i| CertificateDer::from(i.into_contents()))
        .collect())
}

/// Native roots plus any certificates from the operator's `--ca-bundle`.
fn build_root_store(opts: &TlsOptions) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    // Native roots: load_native_certs never hard-fails; it returns whatever it
    // could read plus any soft errors, which we ignore (an empty native set is
    // fine when a --ca-bundle supplies the trust).
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = store.add(cert);
    }
    if let Some(path) = opts.ca_bundle.as_deref() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read --ca-bundle {}", path.display()))?;
        let mut added = 0usize;
        for cert in certs_from_pem(&text)? {
            if store.add(cert).is_ok() {
                added += 1;
            }
        }
        if added == 0 {
            anyhow::bail!(
                "--ca-bundle {} contained no usable CERTIFICATE blocks",
                path.display()
            );
        }
    }
    Ok(store)
}

/// The rustls `ClientConfig` for the WebSocket task stream.
fn build_client_config(opts: &TlsOptions) -> Result<ClientConfig> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?;
    let config = if opts.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerification))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(build_root_store(opts)?)
            .with_no_client_auth()
    };
    Ok(config)
}

/// The reqwest client for enroll + file download, trusting the same anchors.
fn build_http_client(opts: &TlsOptions) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder();
    if opts.insecure {
        b = b.danger_accept_invalid_certs(true);
    } else if let Some(path) = opts.ca_bundle.as_deref() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read --ca-bundle {}", path.display()))?;
        for der in certs_from_pem(&text)? {
            let cert = reqwest::Certificate::from_der(&der)
                .context("load --ca-bundle certificate into reqwest")?;
            b = b.add_root_certificate(cert);
        }
    }
    b.build().context("build HTTP client")
}

/// Trust-everything verifier for `--insecure-tls` (lab only). Mirrors the
/// server-side LDAP client's escape hatch.
#[derive(Debug)]
struct NoCertVerification;

impl ServerCertVerifier for NoCertVerification {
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
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_builds_from_native_roots() {
        // Default trust (native roots, verification on) must construct.
        build_client_config(&TlsOptions::default()).expect("default client config");
        build_http_client(&TlsOptions::default()).expect("default http client");
    }

    #[test]
    fn insecure_config_builds() {
        let opts = TlsOptions {
            ca_bundle: None,
            insecure: true,
        };
        build_client_config(&opts).expect("insecure client config");
        build_http_client(&opts).expect("insecure http client");
    }

    #[test]
    fn missing_ca_bundle_is_an_error() {
        let opts = TlsOptions {
            ca_bundle: Some(PathBuf::from("/nonexistent/flamejob-ca.pem")),
            insecure: false,
        };
        assert!(build_client_config(&opts).is_err());
    }

    #[test]
    fn empty_ca_bundle_is_rejected() {
        let dir = std::env::temp_dir();
        let path = dir.join("fj-agent-empty-ca-test.pem");
        std::fs::write(&path, b"no certificates here\n").unwrap();
        let opts = TlsOptions {
            ca_bundle: Some(path.clone()),
            insecure: false,
        };
        let r = build_client_config(&opts);
        let _ = std::fs::remove_file(&path);
        assert!(r.is_err(), "a bundle with no CERTIFICATE blocks must error");
    }
}
