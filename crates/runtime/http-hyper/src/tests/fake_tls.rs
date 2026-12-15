//! A TLS provider with no cryptography. It only lets a test build a
//! `rustls::ClientConfig`, because the approved tree has no TLS provider.
//! No handshake can use it.

use std::sync::Arc;

use rustls::crypto::cipher::{AeadKey, Iv, MessageDecrypter, MessageEncrypter, Tls13AeadAlgorithm};
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock};
use rustls::crypto::{
    ActiveKeyExchange, CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom,
    SupportedKxGroup, WebPkiSupportedAlgorithms, hmac,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, ConnectionTrafficSecrets, Error, NamedGroup,
    RootCertStore, SupportedCipherSuite, Tls13CipherSuite,
};

#[derive(Debug)]
struct NoCrypto;

const NO_HANDSHAKE: &str = "the fake TLS provider does no handshake";

impl Hash for NoCrypto {
    fn start(&self) -> Box<dyn Context> {
        unreachable!("{NO_HANDSHAKE}")
    }
    fn hash(&self, _data: &[u8]) -> Output {
        unreachable!("{NO_HANDSHAKE}")
    }
    fn output_len(&self) -> usize {
        32
    }
    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

impl Hkdf for NoCrypto {
    fn extract_from_zero_ikm(&self, _salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        unreachable!("{NO_HANDSHAKE}")
    }
    fn extract_from_secret(&self, _salt: Option<&[u8]>, _secret: &[u8]) -> Box<dyn HkdfExpander> {
        unreachable!("{NO_HANDSHAKE}")
    }
    fn expander_for_okm(&self, _okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        unreachable!("{NO_HANDSHAKE}")
    }
    fn hmac_sign(&self, _key: &OkmBlock, _message: &[u8]) -> hmac::Tag {
        unreachable!("{NO_HANDSHAKE}")
    }
}

impl Tls13AeadAlgorithm for NoCrypto {
    fn encrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageEncrypter> {
        unreachable!("{NO_HANDSHAKE}")
    }
    fn decrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageDecrypter> {
        unreachable!("{NO_HANDSHAKE}")
    }
    fn key_len(&self) -> usize {
        16
    }
    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, rustls::crypto::cipher::UnsupportedOperationError> {
        Err(rustls::crypto::cipher::UnsupportedOperationError)
    }
}

impl SupportedKxGroup for NoCrypto {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Err(Error::General(NO_HANDSHAKE.to_owned()))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl SecureRandom for NoCrypto {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        Err(GetRandomFailed)
    }
}

impl KeyProvider for NoCrypto {
    fn load_private_key(
        &self,
        _key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        Err(Error::General(NO_HANDSHAKE.to_owned()))
    }
}

static NO_CRYPTO: NoCrypto = NoCrypto;

static SUITE: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &NO_CRYPTO,
        confidentiality_limit: 1,
    },
    hkdf_provider: &NO_CRYPTO,
    aead_alg: &NO_CRYPTO,
    quic: None,
};

/// Makes a client configuration with the fake provider and no root certificate.
pub(crate) fn client_config(alpn: &[&[u8]]) -> ClientConfig {
    let provider = CryptoProvider {
        cipher_suites: vec![SupportedCipherSuite::Tls13(&SUITE)],
        kx_groups: vec![&NO_CRYPTO],
        signature_verification_algorithms: WebPkiSupportedAlgorithms {
            all: &[],
            mapping: &[],
        },
        secure_random: &NO_CRYPTO,
        key_provider: &NO_CRYPTO,
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config
}
