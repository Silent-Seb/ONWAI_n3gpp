//! The certificates and signatures in `data/` were made with the OpenSSL command line over the octets below; the private keys
//! were thrown away.

use n3_crypto::auth_payload::*;
use n3_crypto::{Error, Prf};
use n3_ike::Authentication;
use n3_ike::notify::DigitalSignature;

const OCTETS: &[u8] = b"signed octets of the test";

fn digital(algorithm: &[u8], signature: &[u8]) -> Authentication {
    Authentication {
        method: METHOD_DIGITAL_SIGNATURE,
        data: DigitalSignature {
            algorithm: algorithm.to_vec(),
            signature: signature.to_vec(),
        }
        .encode()
        .unwrap(),
    }
}

fn accepts_only(key: &PublicKey, auth: &Authentication) {
    key.verify(auth, OCTETS).unwrap();
    assert_eq!(
        key.verify(auth, b"other octets"),
        Err(Error::Authentication)
    );
    let mut bad = auth.clone();
    *bad.data.last_mut().unwrap() ^= 1;
    assert!(key.verify(&bad, OCTETS).is_err());
}

#[test]
fn rsa_signatures_of_openssl() {
    let key = PublicKey::from_certificate(include_bytes!("data/rsa.cert.der")).unwrap();
    for (signature, id) in [
        (include_bytes!("data/rsa-sha1.sig"), algorithm::RSA_SHA1),
        (include_bytes!("data/rsa-sha256.sig"), algorithm::RSA_SHA256),
        (include_bytes!("data/rsa-sha384.sig"), algorithm::RSA_SHA384),
    ] {
        accepts_only(
            &key,
            &Authentication {
                method: METHOD_RSA,
                data: signature.to_vec(),
            },
        );
        accepts_only(&key, &digital(id, signature));
    }
    accepts_only(
        &key,
        &digital(
            algorithm::RSA_PSS_SHA256,
            include_bytes!("data/rsa-pss.sig"),
        ),
    );
}

#[test]
fn ecdsa_signatures_of_openssl() {
    let p256 = PublicKey::from_certificate(include_bytes!("data/p256.cert.der")).unwrap();
    let p384 = PublicKey::from_certificate(include_bytes!("data/p384.cert.der")).unwrap();
    accepts_only(
        &p256,
        &digital(algorithm::ECDSA_SHA256, include_bytes!("data/p256.sig")),
    );
    accepts_only(
        &p384,
        &digital(algorithm::ECDSA_SHA384, include_bytes!("data/p384.sig")),
    );
    // the key of the other kind
    let wrong = digital(algorithm::ECDSA_SHA256, include_bytes!("data/p256.sig"));
    assert_eq!(p384.verify(&wrong, OCTETS), Err(Error::Authentication));
    assert_eq!(
        p256.verify(&digital(&[0x30, 0x00], &[]), OCTETS),
        Err(Error::Unsupported)
    );
}

#[test]
fn own_signatures_verify() {
    for (scalar, method) in [
        (vec![7u8; 32], METHOD_ECDSA_256),
        (vec![7u8; 48], METHOD_ECDSA_384),
    ] {
        let private = PrivateKey::from_scalar(&scalar).unwrap();
        let public = match &private {
            PrivateKey::P256(k) => PublicKey::P256(*k.verifying_key()),
            PrivateKey::P384(k) => PublicKey::P384(*k.verifying_key()),
        };
        for method in [method, METHOD_DIGITAL_SIGNATURE] {
            accepts_only(&public, &private.sign(method, OCTETS).unwrap());
        }
        assert_eq!(private.sign(METHOD_RSA, OCTETS), Err(Error::Unsupported));
    }
}

#[test]
fn shared_key_method() {
    let auth = shared_key(Prf::HmacSha256, b"msk", OCTETS);
    verify_shared_key(&auth, Prf::HmacSha256, b"msk", OCTETS).unwrap();
    assert_eq!(
        verify_shared_key(&auth, Prf::HmacSha256, b"other", OCTETS),
        Err(Error::Authentication)
    );
    assert_eq!(
        verify_shared_key(&auth, Prf::HmacSha1, b"msk", OCTETS),
        Err(Error::Authentication)
    );
}
