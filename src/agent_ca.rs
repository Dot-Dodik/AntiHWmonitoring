//! Independent Agent Certificate Authority (Stage B).
//!
//! Issues, verifies, rotates, and backs up mTLS certificates for `cmkagent-rust`
//! agents and the `AntiHWmonitoring` pull poller/receiver without sharing trust
//! roots with Caddy HTTPS or external Checkmk CAs.

use crate::auth_local::{hex_encode, pbkdf2_sha256, sha256};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    self, EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1_SIGNING,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::OffsetDateTime;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::FromDer;

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

pub const DEFAULT_CA_VALIDITY_SECS: i64 = 10 * 365 * 86_400;
pub const DEFAULT_LEAF_VALIDITY_SECS: i64 = 825 * 86_400;
pub const DEFAULT_ROTATION_OVERLAP_SECS: i64 = 30 * 86_400;
pub const POLLER_CLIENT_CN: &str = "anti-hwmon-poller";
pub const RECEIVER_SERVER_CN: &str = "anti-hwmon-receiver";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaRecord {
    pub ca_id: String,
    pub generation: u32,
    pub subject_cn: String,
    pub cert_pem: String,
    pub key_pkcs8_pem: String,
    pub sha256_hex: String,
    pub not_before: i64,
    pub not_after: i64,
    pub trusted_until: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeafIdentity {
    pub common_name: String,
    pub cert_pem: String,
    pub key_pkcs8_pem: String,
    pub ca_id: String,
    pub serial_hex: String,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentCaState {
    pub active_ca: CaRecord,
    pub previous_cas: Vec<CaRecord>,
    pub poller_identity: LeafIdentity,
    pub receiver_identity: LeafIdentity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCaBackup {
    pub format: String,
    pub kdf: String,
    pub rounds: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedCsr {
    pub common_name: String,
    pub spki_der: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SignedLeafCert {
    pub cert_pem: String,
    pub serial_hex: String,
    pub sha256_hex: String,
    pub ca_id: String,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Debug, Clone, Copy)]
pub enum LeafRole {
    AgentServer,
    PollerClient,
    ReceiverServer,
}

/// Returns current UNIX epoch timestamp in seconds.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Validates canonical RFC 4122 lowercase/uppercase UUID `8-4-4-4-12` format.
pub fn is_valid_uuid(raw: &str) -> bool {
    let b = raw.trim().as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Encodes DER bytes into PEM format with standard 64-char line wrapping.
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let encoded = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Extracts all DER blocks matching `label` (or any block if empty) from PEM text.
pub fn decode_pem_blocks(pem: &str, label: &str) -> Result<Vec<Vec<u8>>, String> {
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == begin_marker {
            if cur.is_some() {
                return Err(format!("nested PEM block for {label}"));
            }
            cur = Some(String::new());
        } else if line == end_marker {
            let b64 = cur
                .take()
                .ok_or_else(|| format!("unexpected END marker for {label}"))?;
            let der = B64
                .decode(b64.as_bytes())
                .map_err(|e| format!("invalid base64 in PEM {label}: {e}"))?;
            out.push(der);
        } else if let Some(buf) = cur.as_mut() {
            buf.push_str(line);
        }
    }
    if cur.is_some() {
        return Err(format!("unterminated PEM block for {label}"));
    }
    if out.is_empty() {
        return Err(format!("missing PEM block {label}"));
    }
    Ok(out)
}

pub fn decode_single_pem(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let mut blocks = decode_pem_blocks(pem, label)?;
    if blocks.len() != 1 {
        return Err(format!(
            "expected 1 {label} PEM block, got {}",
            blocks.len()
        ));
    }
    Ok(blocks.remove(0))
}

pub fn ensure_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    Arc::new(provider)
}

pub fn rustls_certificates(cert_pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let blocks = decode_pem_blocks(cert_pem, "CERTIFICATE")?;
    Ok(blocks.into_iter().map(CertificateDer::from).collect())
}

pub fn rustls_private_key(key_pem: &str) -> Result<PrivateKeyDer<'static>, String> {
    let der = decode_single_pem(key_pem, "PRIVATE KEY")?;
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let l = der_len(val.len());
    let mut out = Vec::with_capacity(1 + l.len() + val.len());
    out.push(tag);
    out.extend_from_slice(&l);
    out.extend_from_slice(val);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for part in parts {
        body.extend_from_slice(part);
    }
    der_tlv(0x31, &body)
}

fn der_oid(oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid)
}

fn der_octet(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

fn der_utf8(text: &str) -> Vec<u8> {
    der_tlv(0x0c, text.as_bytes())
}

fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

fn der_bit_string(unused_bits: u8, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + data.len());
    body.push(unused_bits);
    body.extend_from_slice(data);
    der_tlv(0x03, &body)
}

fn der_integer_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    der_integer_positive(&bytes)
}

fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let first_nonzero = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let slice = if bytes.is_empty() {
        &[0u8][..]
    } else {
        &bytes[first_nonzero..]
    };
    let mut out = Vec::with_capacity(slice.len() + 1);
    if slice.first().is_some_and(|&b| b & 0x80 != 0) {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
    der_tlv(0x02, &out)
}

fn der_time(unix_secs: i64) -> Result<Vec<u8>, String> {
    let dt = OffsetDateTime::from_unix_timestamp(unix_secs)
        .map_err(|e| format!("invalid timestamp {unix_secs}: {e}"))?;
    let year = dt.year();
    let month: u8 = dt.month().into();
    let day = dt.day();
    let hour = dt.hour();
    let minute = dt.minute();
    let second = dt.second();
    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(der_tlv(0x17, s.as_bytes()))
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, month, day, hour, minute, second
        );
        Ok(der_tlv(0x18, s.as_bytes()))
    }
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let cn_oid = der_oid(OID_COMMON_NAME);
    let cn_val = der_utf8(cn);
    let attr = der_seq(&[&cn_oid, &cn_val]);
    let rdn = der_set(&[&attr]);
    der_seq(&[&rdn])
}

fn der_ecdsa_sha256_alg() -> Vec<u8> {
    let oid = der_oid(OID_ECDSA_WITH_SHA256);
    der_seq(&[&oid])
}

fn der_p256_spki(pub_bytes: &[u8]) -> Vec<u8> {
    let ec_oid = der_oid(OID_EC_PUBLIC_KEY);
    let curve_oid = der_oid(OID_PRIME256V1);
    let alg = der_seq(&[&ec_oid, &curve_oid]);
    let bits = der_bit_string(0, pub_bytes);
    der_seq(&[&alg, &bits])
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let oct = der_octet(value_der);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid_der, &crit, &oct])
    } else {
        der_seq(&[&oid_der, &oct])
    }
}

fn random_serial(rng: &SystemRandom) -> Result<[u8; 16], String> {
    let mut serial = [0u8; 16];
    rng.fill(&mut serial)
        .map_err(|_| "CSPRNG failure generating serial".to_string())?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    Ok(serial)
}

fn key_id_20(pub_key_bytes: &[u8]) -> [u8; 20] {
    let digest = sha256(pub_key_bytes);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

fn spki_pubkey_bitstring_bytes(spki_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki_der)
        .map_err(|e| format!("invalid SPKI DER: {e}"))?;
    Ok(spki.subject_public_key.data.to_vec())
}

struct X509SignSpec<'a> {
    issuer_cn: &'a str,
    issuer_key: &'a EcdsaKeyPair,
    issuer_ski: &'a [u8; 20],
    subject_cn: &'a str,
    subject_spki_der: &'a [u8],
    is_ca: bool,
    role: Option<LeafRole>,
    san_dns_names: &'a [&'a str],
    not_before: i64,
    not_after: i64,
}

fn build_and_sign_x509(
    spec: X509SignSpec<'_>,
    rng: &SystemRandom,
) -> Result<(Vec<u8>, String, String), String> {
    let serial = random_serial(rng)?;
    let serial_hex = hex_encode(&serial);
    let subject_pub = spki_pubkey_bitstring_bytes(spec.subject_spki_der)?;
    let subject_ski = key_id_20(&subject_pub);

    let v3_int = der_integer_u64(2);
    let version = der_tlv(0xa0, &v3_int);
    let serial_der = der_integer_positive(&serial);
    let sig_alg = der_ecdsa_sha256_alg();
    let issuer = der_cn_name(spec.issuer_cn);
    let nb = der_time(spec.not_before)?;
    let na = der_time(spec.not_after)?;
    let validity = der_seq(&[&nb, &na]);
    let subject = der_cn_name(spec.subject_cn);

    let mut exts = Vec::new();
    if spec.is_ca {
        let true_der = der_bool(true);
        let bc = der_seq(&[&true_der]);
        exts.push(der_extension(OID_BASIC_CONSTRAINTS, true, &bc));
        // keyCertSign(5) | cRLSign(6) -> byte 0x06, 1 unused bit
        let ku = der_bit_string(1, &[0x06]);
        exts.push(der_extension(OID_KEY_USAGE, true, &ku));
    } else {
        let bc = der_seq(&[]);
        exts.push(der_extension(OID_BASIC_CONSTRAINTS, true, &bc));
        // digitalSignature(0) | keyEncipherment(2) -> byte 0xA0, 5 unused bits
        let ku = der_bit_string(5, &[0xa0]);
        exts.push(der_extension(OID_KEY_USAGE, true, &ku));
        let eku = match spec.role.unwrap_or(LeafRole::AgentServer) {
            LeafRole::AgentServer => {
                let s = der_oid(OID_SERVER_AUTH);
                let c = der_oid(OID_CLIENT_AUTH);
                der_seq(&[&s, &c])
            }
            LeafRole::ReceiverServer => {
                let s = der_oid(OID_SERVER_AUTH);
                der_seq(&[&s])
            }
            LeafRole::PollerClient => {
                let c = der_oid(OID_CLIENT_AUTH);
                der_seq(&[&c])
            }
        };
        exts.push(der_extension(OID_EXT_KEY_USAGE, false, &eku));
        if !spec.san_dns_names.is_empty() {
            let mut san_entries = Vec::new();
            for name in spec.san_dns_names {
                san_entries.push(der_tlv(0x82, name.as_bytes()));
            }
            let refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
            let san_seq = der_seq(&refs);
            exts.push(der_extension(OID_SUBJECT_ALT_NAME, false, &san_seq));
        }
    }

    let ski_oct = der_octet(&subject_ski);
    exts.push(der_extension(OID_SUBJECT_KEY_ID, false, &ski_oct));

    let aki_key_id = der_tlv(0x80, spec.issuer_ski);
    let aki_seq = der_seq(&[&aki_key_id]);
    exts.push(der_extension(OID_AUTHORITY_KEY_ID, false, &aki_seq));

    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let exts_seq = der_seq(&ext_refs);
    let exts_tagged = der_tlv(0xa3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &sig_alg,
        &issuer,
        &validity,
        &subject,
        spec.subject_spki_der,
        &exts_tagged,
    ]);

    let sig = spec
        .issuer_key
        .sign(rng, &tbs)
        .map_err(|_| "failed signing X.509 certificate".to_string())?;
    let sig_bits = der_bit_string(0, sig.as_ref());
    let cert_der = der_seq(&[&tbs, &sig_alg, &sig_bits]);
    let sha256_hex = hex_encode(&sha256(&cert_der));
    Ok((cert_der, serial_hex, sha256_hex))
}

/// Generates a valid ECDSA P-256 PKCS#10 CSR and PKCS#8 private key in PEM format.
#[cfg(test)]
pub fn generate_csr_and_key(common_name: &str) -> Result<(String, String), String> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "failed generating ECDSA P-256 CSR keypair".to_string())?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|e| format!("failed loading generated CSR keypair: {e}"))?;
    let spki = der_p256_spki(kp.public_key().as_ref());
    let ver = der_integer_u64(0);
    let subject = der_cn_name(common_name);
    let attrs = der_tlv(0xa0, &[]);
    let cri = der_seq(&[&ver, &subject, &spki, &attrs]);
    let sig = kp
        .sign(&rng, &cri)
        .map_err(|_| "failed signing CSR".to_string())?;
    let sig_alg = der_ecdsa_sha256_alg();
    let sig_bits = der_bit_string(0, sig.as_ref());
    let csr_der = der_seq(&[&cri, &sig_alg, &sig_bits]);
    Ok((
        encode_pem("CERTIFICATE REQUEST", &csr_der),
        encode_pem("PRIVATE KEY", pkcs8.as_ref()),
    ))
}

/// Parses a PKCS#10 v1 PEM CSR, verifies its signature and extracts the single Common Name + SPKI.
pub fn verify_csr_pem(csr_pem: &str) -> Result<VerifiedCsr, String> {
    let der = decode_single_pem(csr_pem, "CERTIFICATE REQUEST")?;
    let (rem, csr) = X509CertificationRequest::from_der(&der)
        .map_err(|e| format!("invalid PKCS#10 CSR DER: {e}"))?;
    if !rem.is_empty() {
        return Err("trailing bytes in CSR DER".to_string());
    }
    if csr.certification_request_info.version.0 != 0 {
        return Err(format!(
            "unsupported CSR version {}, expected PKCS#10 v1 (0)",
            csr.certification_request_info.version.0
        ));
    }
    let mut cns = Vec::new();
    for attr in csr.certification_request_info.subject.iter_common_name() {
        let s = attr
            .as_str()
            .map_err(|_| "CSR CommonName is not valid UTF-8/ASCII".to_string())?;
        if !s.trim().is_empty() {
            cns.push(s.to_string());
        }
    }
    if cns.len() != 1 {
        return Err(format!(
            "CSR must contain exactly one CommonName, got {}",
            cns.len()
        ));
    }

    let sig_oid = csr.signature_algorithm.algorithm.to_id_string();
    let spki = &csr.certification_request_info.subject_pki;
    let verify_alg: &'static dyn signature::VerificationAlgorithm = match sig_oid.as_str() {
        "1.2.840.10045.4.3.2" => &signature::ECDSA_P256_SHA256_ASN1,
        "1.2.840.10045.4.3.3" => &signature::ECDSA_P384_SHA384_ASN1,
        "1.2.840.113549.1.1.11" => &signature::RSA_PKCS1_2048_8192_SHA256,
        "1.2.840.113549.1.1.12" => &signature::RSA_PKCS1_2048_8192_SHA384,
        "1.2.840.113549.1.1.13" => &signature::RSA_PKCS1_2048_8192_SHA512,
        "1.3.101.112" => &signature::ED25519,
        other => return Err(format!("unsupported CSR signature algorithm OID: {other}")),
    };

    let verifier = UnparsedPublicKey::new(verify_alg, &spki.subject_public_key.data);
    verifier
        .verify(
            csr.certification_request_info.raw,
            &csr.signature_value.data,
        )
        .map_err(|_| "CSR cryptographic signature verification failed".to_string())?;

    Ok(VerifiedCsr {
        common_name: cns.remove(0),
        spki_der: spki.raw.to_vec(),
    })
}

/// Extracts single Common Name from a DER X.509 certificate.
pub fn extract_single_cn(cert_der: &[u8]) -> Result<String, String> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| format!("invalid X.509 certificate DER: {e}"))?;
    let mut cns = Vec::new();
    for cn in cert.subject().iter_common_name() {
        let s = cn
            .as_str()
            .map_err(|_| "certificate CommonName is not UTF-8/ASCII".to_string())?;
        if !s.trim().is_empty() {
            cns.push(s.to_string());
        }
    }
    if cns.len() != 1 {
        return Err(format!(
            "certificate must have exactly 1 CN, found {}",
            cns.len()
        ));
    }
    Ok(cns.remove(0))
}

/// Returns true if certificate contains an Authority Key Identifier extension.
#[cfg(test)]
pub fn cert_has_aki(cert_pem: &str) -> Result<bool, String> {
    use x509_parser::prelude::ParsedExtension;
    let der = decode_single_pem(cert_pem, "CERTIFICATE")?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der)
        .map_err(|e| format!("invalid X.509 cert: {e}"))?;
    Ok(cert.extensions().iter().any(|ext| {
        matches!(
            ext.parsed_extension(),
            ParsedExtension::AuthorityKeyIdentifier(_)
        )
    }))
}

#[cfg(test)]
pub fn cert_san_dns_names(cert_pem: &str) -> Result<Vec<String>, String> {
    use x509_parser::prelude::{GeneralName, ParsedExtension};
    let der = decode_single_pem(cert_pem, "CERTIFICATE")?;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der)
        .map_err(|e| format!("invalid X.509 cert: {e}"))?;
    let mut out = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for gn in &san.general_names {
                if let GeneralName::DNSName(name) = gn {
                    out.push((*name).to_string());
                }
            }
        }
    }
    Ok(out)
}

fn generate_ca_record(
    generation: u32,
    cn_prefix: &str,
    not_before: i64,
    not_after: i64,
    rng: &SystemRandom,
) -> Result<CaRecord, String> {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .map_err(|_| "failed generating Agent CA keypair".to_string())?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), rng)
        .map_err(|e| format!("failed parsing generated Agent CA keypair: {e}"))?;
    let pub_bytes = kp.public_key().as_ref();
    let ski = key_id_20(pub_bytes);
    let spki = der_p256_spki(pub_bytes);
    let subject_cn = format!("{cn_prefix} v{generation}");
    let (cert_der, serial_hex, sha256_hex) = build_and_sign_x509(
        X509SignSpec {
            issuer_cn: &subject_cn,
            issuer_key: &kp,
            issuer_ski: &ski,
            subject_cn: &subject_cn,
            subject_spki_der: &spki,
            is_ca: true,
            role: None,
            san_dns_names: &[],
            not_before,
            not_after,
        },
        rng,
    )?;
    let short_id = &serial_hex[..16.min(serial_hex.len())];
    Ok(CaRecord {
        ca_id: format!("ca-gen{generation}-{short_id}"),
        generation,
        subject_cn,
        cert_pem: encode_pem("CERTIFICATE", &cert_der),
        key_pkcs8_pem: encode_pem("PRIVATE KEY", pkcs8.as_ref()),
        sha256_hex,
        not_before,
        not_after,
        trusted_until: None,
    })
}

fn load_ca_signing_pair(
    ca: &CaRecord,
    rng: &SystemRandom,
) -> Result<(EcdsaKeyPair, [u8; 20]), String> {
    let pkcs8 = decode_single_pem(&ca.key_pkcs8_pem, "PRIVATE KEY")?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, rng)
        .map_err(|e| format!("failed loading Agent CA key {}: {e}", ca.ca_id))?;
    let ski = key_id_20(kp.public_key().as_ref());
    Ok((kp, ski))
}

fn sign_generated_identity(
    ca: &CaRecord,
    cn: &str,
    san_names: &[&str],
    role: LeafRole,
    not_before: i64,
    not_after: i64,
    rng: &SystemRandom,
) -> Result<LeafIdentity, String> {
    let (ca_kp, ca_ski) = load_ca_signing_pair(ca, rng)?;
    let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .map_err(|_| "failed generating leaf keypair".to_string())?;
    let leaf_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), rng)
            .map_err(|e| format!("failed parsing generated leaf keypair: {e}"))?;
    let spki = der_p256_spki(leaf_kp.public_key().as_ref());
    let (cert_der, serial_hex, _sha256) = build_and_sign_x509(
        X509SignSpec {
            issuer_cn: &ca.subject_cn,
            issuer_key: &ca_kp,
            issuer_ski: &ca_ski,
            subject_cn: cn,
            subject_spki_der: &spki,
            is_ca: false,
            role: Some(role),
            san_dns_names: san_names,
            not_before,
            not_after,
        },
        rng,
    )?;
    Ok(LeafIdentity {
        common_name: cn.to_string(),
        cert_pem: encode_pem("CERTIFICATE", &cert_der),
        key_pkcs8_pem: encode_pem("PRIVATE KEY", leaf_pkcs8.as_ref()),
        ca_id: ca.ca_id.clone(),
        serial_hex,
        not_before,
        not_after,
    })
}

impl AgentCaState {
    /// Initializes an independent Agent CA generation 1 plus poller and receiver identities.
    pub fn init_new(cn_prefix: &str, at_unix: i64) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let active_ca = generate_ca_record(
            1,
            cn_prefix,
            at_unix.saturating_sub(60),
            at_unix.saturating_add(DEFAULT_CA_VALIDITY_SECS),
            &rng,
        )?;
        let nb = at_unix.saturating_sub(60);
        let na = at_unix.saturating_add(DEFAULT_LEAF_VALIDITY_SECS);
        let poller_identity = sign_generated_identity(
            &active_ca,
            POLLER_CLIENT_CN,
            &[POLLER_CLIENT_CN],
            LeafRole::PollerClient,
            nb,
            na,
            &rng,
        )?;
        let receiver_identity = sign_generated_identity(
            &active_ca,
            RECEIVER_SERVER_CN,
            &[RECEIVER_SERVER_CN, "localhost"],
            LeafRole::ReceiverServer,
            nb,
            na,
            &rng,
        )?;
        Ok(Self {
            active_ca,
            previous_cas: Vec::new(),
            poller_identity,
            receiver_identity,
        })
    }

    /// Rotates the active CA to `generation + 1` while keeping previous CAs trusted for `overlap_secs`.
    pub fn rotate(
        &mut self,
        cn_prefix: &str,
        at_unix: i64,
        overlap_secs: i64,
    ) -> Result<(), String> {
        let rng = SystemRandom::new();
        let next_gen = self.active_ca.generation.saturating_add(1);
        let new_ca = generate_ca_record(
            next_gen,
            cn_prefix,
            at_unix.saturating_sub(60),
            at_unix.saturating_add(DEFAULT_CA_VALIDITY_SECS),
            &rng,
        )?;
        let nb = at_unix.saturating_sub(60);
        let na = at_unix.saturating_add(DEFAULT_LEAF_VALIDITY_SECS);
        let new_poller = sign_generated_identity(
            &new_ca,
            POLLER_CLIENT_CN,
            &[POLLER_CLIENT_CN],
            LeafRole::PollerClient,
            nb,
            na,
            &rng,
        )?;
        let new_receiver = sign_generated_identity(
            &new_ca,
            RECEIVER_SERVER_CN,
            &[RECEIVER_SERVER_CN, "localhost"],
            LeafRole::ReceiverServer,
            nb,
            na,
            &rng,
        )?;

        let mut retired = std::mem::replace(&mut self.active_ca, new_ca);
        retired.trusted_until = Some(at_unix.saturating_add(overlap_secs.max(0)));
        self.previous_cas
            .retain(|c| c.trusted_until.is_none_or(|until| until > at_unix));
        if overlap_secs > 0 {
            self.previous_cas.push(retired);
        }
        self.poller_identity = new_poller;
        self.receiver_identity = new_receiver;
        Ok(())
    }

    /// Signs a verified CSR for an agent host certificate (`serverAuth`, CN=uuid, SAN=DNSName(uuid)).
    pub fn sign_agent_csr(
        &self,
        csr: &VerifiedCsr,
        at_unix: i64,
        validity_secs: i64,
    ) -> Result<SignedLeafCert, String> {
        let rng = SystemRandom::new();
        let (ca_kp, ca_ski) = load_ca_signing_pair(&self.active_ca, &rng)?;
        let nb = at_unix.saturating_sub(60);
        let na = at_unix.saturating_add(validity_secs.max(60));
        let san_str = csr.common_name.as_str();
        let (cert_der, serial_hex, sha256_hex) = build_and_sign_x509(
            X509SignSpec {
                issuer_cn: &self.active_ca.subject_cn,
                issuer_key: &ca_kp,
                issuer_ski: &ca_ski,
                subject_cn: &csr.common_name,
                subject_spki_der: &csr.spki_der,
                is_ca: false,
                role: Some(LeafRole::AgentServer),
                san_dns_names: &[san_str],
                not_before: nb,
                not_after: na,
            },
            &rng,
        )?;
        Ok(SignedLeafCert {
            cert_pem: encode_pem("CERTIFICATE", &cert_der),
            serial_hex,
            sha256_hex,
            ca_id: self.active_ca.ca_id.clone(),
            not_before: nb,
            not_after: na,
        })
    }

    /// Returns concatenated PEM of active CA and any retired CAs still within overlap window.
    pub fn trusted_roots_pem(&self, at_unix: i64) -> String {
        let mut out = self.active_ca.cert_pem.clone();
        for old in &self.previous_cas {
            if old.trusted_until.is_none_or(|until| until > at_unix) {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&old.cert_pem);
            }
        }
        out
    }

    /// Builds a `rustls::RootCertStore` containing ONLY trusted Agent CAs (no Caddy/system roots).
    pub fn root_cert_store(&self, at_unix: i64) -> Result<RootCertStore, String> {
        let mut store = RootCertStore::empty();
        for der in decode_pem_blocks(&self.trusted_roots_pem(at_unix), "CERTIFICATE")? {
            store
                .add(CertificateDer::from(der))
                .map_err(|e| format!("failed adding Agent CA root cert: {e}"))?;
        }
        Ok(store)
    }

    /// Exports an AES-256-GCM encrypted backup bundle keyed via PBKDF2-SHA256 from `passphrase`.
    pub fn export_encrypted_backup(&self, passphrase: &str) -> Result<EncryptedCaBackup, String> {
        if passphrase.len() < 12 {
            return Err("CA backup passphrase must be at least 12 characters".to_string());
        }
        let rng = SystemRandom::new();
        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut salt)
            .map_err(|_| "rng salt failed".to_string())?;
        rng.fill(&mut nonce_bytes)
            .map_err(|_| "rng nonce failed".to_string())?;
        let rounds = 100_000;
        let key_bytes = pbkdf2_sha256(passphrase.as_bytes(), &salt, rounds);
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| "invalid AES-256-GCM key".to_string())?;
        let key = LessSafeKey::new(unbound);
        let mut plaintext =
            serde_json::to_vec(self).map_err(|e| format!("failed serializing CA state: {e}"))?;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(b"rustmon-agent-ca-v1"),
            &mut plaintext,
        )
        .map_err(|_| "failed encrypting CA backup".to_string())?;
        Ok(EncryptedCaBackup {
            format: "rustmon-agent-ca-backup-v1".to_string(),
            kdf: "pbkdf2-sha256".to_string(),
            rounds,
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(plaintext),
        })
    }

    /// Decrypts and validates a CA backup bundle created by `export_encrypted_backup`.
    pub fn import_encrypted_backup(
        passphrase: &str,
        backup: &EncryptedCaBackup,
    ) -> Result<Self, String> {
        if backup.format != "rustmon-agent-ca-backup-v1" || backup.kdf != "pbkdf2-sha256" {
            return Err("unsupported CA backup format".to_string());
        }
        if backup.rounds < 10_000 {
            return Err("insecure KDF iteration count in backup".to_string());
        }
        let salt = B64
            .decode(backup.salt_b64.as_bytes())
            .map_err(|_| "invalid backup salt".to_string())?;
        let nonce_vec = B64
            .decode(backup.nonce_b64.as_bytes())
            .map_err(|_| "invalid backup nonce".to_string())?;
        let nonce_arr: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| "invalid backup nonce length".to_string())?;
        let mut buf = B64
            .decode(backup.ciphertext_b64.as_bytes())
            .map_err(|_| "invalid backup ciphertext".to_string())?;
        let key_bytes = pbkdf2_sha256(passphrase.as_bytes(), &salt, backup.rounds);
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| "invalid AES-256-GCM key".to_string())?;
        let key = LessSafeKey::new(unbound);
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_arr),
                Aad::from(b"rustmon-agent-ca-v1"),
                &mut buf,
            )
            .map_err(|_| {
                "CA backup decryption failed (wrong passphrase or tampered data)".to_string()
            })?;
        let restored: Self =
            serde_json::from_slice(plain).map_err(|e| format!("corrupt restored CA state: {e}"))?;
        let _ = decode_single_pem(&restored.active_ca.cert_pem, "CERTIFICATE")?;
        let _ = decode_single_pem(&restored.active_ca.key_pkcs8_pem, "PRIVATE KEY")?;
        Ok(restored)
    }

    /// Saves state to `<dir>/agent-ca.json` using restricted directory/file permissions (`0700`/`0600` on Unix).
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), String> {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating CA dir {}: {e}", dir.display()))?;
        restrict_dir_permissions(dir)?;
        let path = dir.join("agent-ca.json");
        let tmp = dir.join("agent-ca.json.tmp");
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed encoding CA state JSON: {e}"))?;
        write_restricted_file(&tmp, &json)?;
        if let Err(err) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&path);
            fs::rename(&tmp, &path).map_err(|e2| {
                format!("failed replacing CA file {}: {e2} ({err})", path.display())
            })?;
        }
        restrict_file_permissions(&path)?;
        Ok(())
    }

    /// Loads state from `<dir>/agent-ca.json` or initializes a new CA and persists it atomically.
    pub fn load_or_init_dir(dir: &Path, cn_prefix: &str) -> Result<Self, String> {
        let path = dir.join("agent-ca.json");
        if path.is_file() {
            verify_file_permissions(&path)?;
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed reading CA file {}: {e}", path.display()))?;
            let state: Self = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid CA file {}: {e}", path.display()))?;
            let _ = decode_single_pem(&state.active_ca.key_pkcs8_pem, "PRIVATE KEY")?;
            return Ok(state);
        }
        let state = Self::init_new(cn_prefix, now_unix())?;
        state.save_to_dir(dir)?;
        Ok(state)
    }
}

fn write_restricted_file(path: &Path, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("failed opening restricted CA file {}: {e}", path.display()))?;
        f.write_all(content)
            .map_err(|e| format!("failed writing CA file {}: {e}", path.display()))?;
        return Ok(());
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
            .map_err(|e| format!("failed writing CA file {}: {e}", path.display()))
    }
}

fn restrict_dir_permissions(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed locking CA dir {}: {e}", dir.display()))?;
    }
    let _ = dir;
    Ok(())
}

fn restrict_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed locking CA file {}: {e}", path.display()))?;
    }
    let _ = path;
    Ok(())
}

fn verify_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| format!("failed inspecting CA file {}: {e}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "refusing overly permissive CA key file {} (mode {:03o})",
                path.display(),
                mode
            ));
        }
    }
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::server::WebPkiClientVerifier;

    fn verify_leaf_against_roots(
        cert_pem: &str,
        ca_pem_bundle: &str,
        expected_dns: &str,
        at_unix: i64,
        is_client: bool,
    ) -> Result<(), String> {
        let cert_der = CertificateDer::from(decode_single_pem(cert_pem, "CERTIFICATE")?);
        let mut store = RootCertStore::empty();
        for d in decode_pem_blocks(ca_pem_bundle, "CERTIFICATE")? {
            store
                .add(CertificateDer::from(d))
                .map_err(|e| format!("bad CA anchor: {e:?}"))?;
        }
        let provider = ensure_crypto_provider();
        let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(at_unix as u64));
        if is_client {
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider)
                .build()
                .map_err(|e| format!("client verifier error: {e:?}"))?;
            verifier
                .verify_client_cert(&cert_der, &[], now)
                .map_err(|e| format!("client cert verify failed: {e:?}"))?;
            let cn = extract_single_cn(cert_der.as_ref())?;
            if cn != expected_dns {
                return Err(format!("client CN '{cn}' != '{expected_dns}'"));
            }
        } else {
            let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider)
                .build()
                .map_err(|e| format!("server verifier error: {e:?}"))?;
            let sn = ServerName::try_from(expected_dns.to_string())
                .map_err(|e| format!("invalid dns name: {e:?}"))?;
            verifier
                .verify_server_cert(&cert_der, &[], &sn, &[], now)
                .map_err(|e| format!("server cert verify failed: {e:?}"))?;
        }
        Ok(())
    }

    #[test]
    fn ca_signs_csr_verifies_with_webpki_and_sets_aki() {
        let t0 = now_unix();
        let ca = AgentCaState::init_new("AntiHWmonitoring Agent CA", t0).unwrap();
        let agent_uuid = "cf771eeb-b666-4673-95c9-683960fb2939";
        let (csr_pem, _key_pem) = generate_csr_and_key(agent_uuid).unwrap();
        let verified = verify_csr_pem(&csr_pem).unwrap();
        assert_eq!(verified.common_name, agent_uuid);

        let signed = ca.sign_agent_csr(&verified, t0, 86_400 * 90).unwrap();
        assert!(cert_has_aki(&signed.cert_pem).unwrap());
        assert_eq!(
            cert_san_dns_names(&signed.cert_pem).unwrap(),
            vec![agent_uuid.to_string()]
        );

        let roots_pem = ca.trusted_roots_pem(t0);
        verify_leaf_against_roots(&signed.cert_pem, &roots_pem, agent_uuid, t0 + 60, false)
            .unwrap();
        verify_leaf_against_roots(
            &ca.poller_identity.cert_pem,
            &roots_pem,
            POLLER_CLIENT_CN,
            t0 + 60,
            true,
        )
        .unwrap();
        assert!(!is_valid_uuid(&ca.poller_identity.common_name));
    }

    #[test]
    fn csr_rejects_tampered_signature_and_foreign_ca_is_rejected() {
        let t0 = now_unix();
        let ca_a = AgentCaState::init_new("CA-A", t0).unwrap();
        let ca_b = AgentCaState::init_new("CA-B", t0).unwrap();
        assert_ne!(ca_a.active_ca.sha256_hex, ca_b.active_ca.sha256_hex);

        let agent_uuid = "11111111-2222-4333-8444-555555555555";
        let (csr_pem, _k) = generate_csr_and_key(agent_uuid).unwrap();
        let verified = verify_csr_pem(&csr_pem).unwrap();
        let cert_from_b = ca_b.sign_agent_csr(&verified, t0, 86_400).unwrap();
        assert!(verify_leaf_against_roots(
            &cert_from_b.cert_pem,
            &ca_a.trusted_roots_pem(t0),
            agent_uuid,
            t0,
            false
        )
        .is_err());

        // Corrupt the final byte of base64 CSR signature
        let mut der = decode_single_pem(&csr_pem, "CERTIFICATE REQUEST").unwrap();
        let last = der.len() - 1;
        der[last] ^= 0x01;
        let bad_pem = encode_pem("CERTIFICATE REQUEST", &der);
        assert!(verify_csr_pem(&bad_pem).is_err());
    }

    #[test]
    fn ca_rotation_preserves_overlap_trust_and_backup_restore_roundtrips() {
        let t0 = now_unix();
        let mut ca = AgentCaState::init_new("AntiHWmonitoring Agent CA", t0).unwrap();
        let u1 = "a22b6f12-9e1a-4b47-9111-002233445566";
        let (csr1, _) = generate_csr_and_key(u1).unwrap();
        let c1 = ca
            .sign_agent_csr(&verify_csr_pem(&csr1).unwrap(), t0, 86_400 * 120)
            .unwrap();

        let t1 = t0 + 3600;
        ca.rotate("AntiHWmonitoring Agent CA", t1, 86_400 * 7)
            .unwrap();
        assert_eq!(ca.active_ca.generation, 2);
        assert_eq!(ca.previous_cas.len(), 1);

        let bundle = ca.trusted_roots_pem(t1);
        verify_leaf_against_roots(&c1.cert_pem, &bundle, u1, t1 + 60, false).unwrap();

        // After overlap expiry, old CA is dropped and pre-rotation agent cert no longer validates.
        let t_expired_overlap = t1 + 86_400 * 8;
        let post_bundle = ca.trusted_roots_pem(t_expired_overlap);
        assert!(verify_leaf_against_roots(
            &c1.cert_pem,
            &post_bundle,
            u1,
            t_expired_overlap,
            false
        )
        .is_err());

        // Encrypted backup & restore roundtrip + wrong passphrase rejection
        let mut backup = ca
            .export_encrypted_backup("strong-ca-passphrase-2026")
            .unwrap();
        assert!(AgentCaState::import_encrypted_backup("wrong-passphrase-2026", &backup).is_err());
        let restored =
            AgentCaState::import_encrypted_backup("strong-ca-passphrase-2026", &backup).unwrap();
        assert_eq!(restored, ca);

        // Flip a byte in ciphertext -> integrity failure
        let mut ct = B64.decode(&backup.ciphertext_b64).unwrap();
        ct[0] ^= 0xff;
        backup.ciphertext_b64 = B64.encode(ct);
        assert!(
            AgentCaState::import_encrypted_backup("strong-ca-passphrase-2026", &backup).is_err()
        );
    }

    #[test]
    fn dir_persistence_initializes_and_reloads_cleanly() {
        let dir = std::env::temp_dir().join(format!("rustmon-ca-test-{}", now_unix()));
        let _ = fs::remove_dir_all(&dir);
        let first = AgentCaState::load_or_init_dir(&dir, "AntiHWmonitoring Agent CA").unwrap();
        let second = AgentCaState::load_or_init_dir(&dir, "AntiHWmonitoring Agent CA").unwrap();
        assert_eq!(first, second);
        let _ = fs::remove_dir_all(&dir);
    }
}
