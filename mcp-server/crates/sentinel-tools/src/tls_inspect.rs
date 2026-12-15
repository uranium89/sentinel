//! `tls_inspect`: certificate chain and negotiated-parameter inspection.
//!
//! The TCP connection is only opened after [`ScopeGuard`] validation, and the
//! certificate verifier deliberately *captures* rather than trusts: the
//! handshake is used for metadata only, never for application data.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use schemars::JsonSchema;
use sentinel_core::{SentinelError, UntrustedContent};
use sentinel_scope::{Method, ScopedHttpClient};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Metadata parsed from one X.509 certificate.
#[derive(Debug, Clone, Serialize)]
pub struct CertificateInfo {
    /// Subject distinguished name (sanitized).
    pub subject: String,
    /// Issuer distinguished name (sanitized).
    pub issuer: String,
    /// Subject alternative names (sanitized).
    pub sans: Vec<String>,
    /// Validity start.
    pub not_before: String,
    /// Validity end.
    pub not_after: String,
    /// Signature algorithm OID.
    pub signature_algorithm: String,
}

/// Result of a TLS inspection.
#[derive(Debug, Clone, Serialize)]
pub struct TlsInspection {
    /// Inspected URL.
    pub url: String,
    /// Negotiated TLS version.
    pub tls_version: String,
    /// Negotiated cipher suite.
    pub cipher_suite: String,
    /// Whether a TLS 1.0/1.1 (or unknown) protocol was negotiated.
    pub weak_protocol: bool,
    /// Days until the leaf certificate expires (negative when expired).
    pub days_to_expiry: i64,
    /// Leaf certificate.
    pub certificate: CertificateInfo,
    /// Remaining chain.
    pub chain: Vec<CertificateInfo>,
}

/// Input for the `tls_inspect` tool.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct TlsInspectParams {
    /// Target URL (only the host and port are used).
    pub url: String,
}

/// Inspect the TLS endpoint of `url` after scope validation.
///
/// # Errors
///
/// Returns [`SentinelError`] for invalid URLs, scope/SSRF violations, and TCP
/// or TLS handshake failures.
pub async fn tls_inspect(
    client: &ScopedHttpClient,
    url: &str,
) -> Result<TlsInspection, SentinelError> {
    let parsed = Url::parse(url)
        .map_err(|error| SentinelError::invalid_input(format!("invalid URL: {error}")))?;
    let target = client.guard().check_url(&parsed, &Method::GET).await?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SentinelError::invalid_input("URL has no host"))?
        .to_owned();
    let address = *target
        .resolved_addrs
        .first()
        .ok_or_else(|| SentinelError::NetworkError {
            message: format!("no resolved address for {host}"),
        })?;

    let tcp = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| SentinelError::NetworkError {
            message: format!("TCP connect to {address} timed out"),
        })?
        .map_err(|error| SentinelError::NetworkError {
            message: format!("TCP connect to {address} failed: {error}"),
        })?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let schemes: Vec<SignatureScheme> = provider
        .signature_verification_algorithms
        .supported_schemes();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| SentinelError::Internal {
            message: format!("rustls config failed: {error}"),
        })?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureOnlyVerifier { schemes }))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.clone()).map_err(|error| {
        SentinelError::invalid_input(format!("invalid TLS server name {host:?}: {error}"))
    })?;
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| SentinelError::NetworkError {
            message: "TLS handshake timed out".to_owned(),
        })?
        .map_err(|error| SentinelError::NetworkError {
            message: format!("TLS handshake failed: {error}"),
        })?;

    let (_, connection) = stream.get_ref();
    let tls_version = connection
        .protocol_version()
        .map_or_else(|| "unknown".to_owned(), |version| format!("{version:?}"));
    let weak_protocol = !matches!(tls_version.as_str(), "TLSv1_3" | "TLSv1_2");
    let cipher_suite = connection.negotiated_cipher_suite().map_or_else(
        || "unknown".to_owned(),
        |suite| format!("{:?}", suite.suite()),
    );

    let certificates: Vec<ParsedCertificate> = connection
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|der| parse_certificate(der.as_ref()))
        .collect::<Result<_, _>>()?;
    let mut certificates = certificates.into_iter();
    let leaf = certificates
        .next()
        .ok_or_else(|| SentinelError::NetworkError {
            message: "server presented no certificate".to_owned(),
        })?;
    let days_to_expiry = (leaf.not_after_ts - Utc::now().timestamp()) / 86_400;

    Ok(TlsInspection {
        url: parsed.to_string(),
        tls_version,
        cipher_suite,
        weak_protocol,
        days_to_expiry,
        certificate: leaf.info,
        chain: certificates.map(|parsed| parsed.info).collect(),
    })
}

struct ParsedCertificate {
    info: CertificateInfo,
    not_after_ts: i64,
}

fn sanitize(value: &str) -> String {
    let mut content = UntrustedContent::new("tls", "certificate-field", value);
    content.sanitize_control_chars();
    content.body
}

fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate, SentinelError> {
    let (_, certificate) =
        X509Certificate::from_der(der).map_err(|error| SentinelError::Internal {
            message: format!("failed to parse X.509 certificate: {error}"),
        })?;
    let mut sans = Vec::new();
    if let Ok(Some(extension)) = certificate.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push(sanitize(dns)),
                GeneralName::URI(uri) => sans.push(sanitize(uri)),
                GeneralName::IPAddress(bytes) => sans.push(format!("ip:{bytes:?}")),
                _ => {}
            }
        }
    }
    Ok(ParsedCertificate {
        info: CertificateInfo {
            subject: sanitize(&certificate.subject().to_string()),
            issuer: sanitize(&certificate.issuer().to_string()),
            sans,
            not_before: sanitize(&certificate.validity().not_before.to_string()),
            not_after: sanitize(&certificate.validity().not_after.to_string()),
            signature_algorithm: certificate.signature_algorithm.algorithm.to_string(),
        },
        not_after_ts: certificate.validity().not_after.timestamp(),
    })
}

/// An inspection-only verifier: accepts the chain so expired/self-signed
/// certificates can still be reported, and never lets application data flow.
#[derive(Debug)]
struct CaptureOnlyVerifier {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for CaptureOnlyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}
