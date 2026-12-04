//! A server's certificate checked for one name while the connection
//! indicates another.
//!
//! rustls takes one name for a connection and both indicates it (SNI, RFC
//! 6066 section 3) and checks the server's certificate for it. A protocol
//! that tells its server which certificate to present by a name of its own
//! — IBM MQ indicates the channel, `TO.QMGR1` as `to2e-qmgr1.chl.mq.ibm.com`
//! — still has a certificate issued for the host it reached, or the name a
//! Location gives. [`Checked`] checks every certificate in full, its chain
//! to the anchors, its validity and its signatures, by rustls's own check,
//! and for the name it holds, never the one indicated.

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};

/// rustls's check of a server's certificate, for `name`.
#[derive(Debug)]
pub(crate) struct Checked {
    checked: Arc<WebPkiServerVerifier>,
    name: ServerName<'static>,
}

impl Checked {
    /// `checked`, for `name` whatever the connection indicates.
    pub(crate) const fn new(checked: Arc<WebPkiServerVerifier>, name: ServerName<'static>) -> Self {
        Self { checked, name }
    }
}

impl ServerCertVerifier for Checked {
    /// The certificate checked as rustls checks it, for this name.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _indicated: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.checked
            .verify_server_cert(end_entity, intermediates, &self.name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.checked
            .verify_tls12_signature(message, certificate, signed)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.checked
            .verify_tls13_signature(message, certificate, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.checked.supported_verify_schemes()
    }
}
