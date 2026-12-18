//! Native Authentication Security Plugin (TOTP 2FA, Toggleable Google OIDC,
//! Self-Service Profile/Contact Management, and Password Reset via Email / WhatsApp).
//!
//! Adopts validated defenses from Better Auth (atomic single-use challenges,
//! PKCE + nonce OIDC binding, redirect-refusing TLS fetches, origin checks,
//! encrypted at-rest secrets) while closing identified gaps (anti-replay TOTP
//! time-step persistence, one-way salted HMAC backup codes, zero auto-signup,
//! and strict Admin role protection on Google OAuth).

use crate::auth_local::{
    base32_decode, base32_encode, build_session_cookie, const_eq, hash_password, hex_decode,
    hex_encode, hmac_sha256, normalize_email_opt, normalize_whatsapp, sha256, verify_password,
    verify_totp_step, SESSION_TTL_SECS,
};
use crate::{db_err, App, Code, Result, Role, Shared, User};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hyper_util::rt::TokioIo;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CHALLENGE_TTL_SECS: i64 = 300;
const CHALLENGE_MAX_ATTEMPTS: i32 = 5;
const ACCOUNT_LOCKOUT_ATTEMPTS: i32 = 10;
const ACCOUNT_LOCKOUT_MINS: i64 = 15;
const RESET_WINDOW: Duration = Duration::from_secs(300);
const RESET_MAX_REQUESTS: usize = 4;
const MASKED_SECRET: &str = "••••••••";

fn auth_master_key(admin: &str, agent: &str) -> [u8; 32] {
    for var in ["AUTH_ENCRYPTION_KEY", "AGENT_CA_MASTER_KEY"] {
        if let Ok(raw) = std::env::var(var) {
            if raw.trim().len() >= 16 {
                let mut input = b"rustmon-auth-plugin-v1:".to_vec();
                input.extend_from_slice(raw.trim().as_bytes());
                return sha256(&input);
            }
        }
    }
    let mut input = b"rustmon-auth-plugin-v1:".to_vec();
    input.extend_from_slice(admin.as_bytes());
    input.push(b':');
    input.extend_from_slice(agent.as_bytes());
    sha256(&input)
}

fn seal_secret(key_bytes: &[u8; 32], plaintext: &str) -> std::result::Result<String, Code> {
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let key = LessSafeKey::new(unbound);
    let mut buf = plaintext.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(b"rustmon-auth-secret-v1"),
        &mut buf,
    )
    .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    Ok(format!(
        "auth1:{}:{}",
        URL_SAFE_NO_PAD.encode(nonce),
        URL_SAFE_NO_PAD.encode(buf)
    ))
}

fn open_secret(key_bytes: &[u8; 32], encoded: &str) -> std::result::Result<String, Code> {
    let rest = encoded
        .strip_prefix("auth1:")
        .ok_or(Code::INTERNAL_SERVER_ERROR)?;
    let (n_b64, ct_b64) = rest.split_once(':').ok_or(Code::INTERNAL_SERVER_ERROR)?;
    let n_vec = URL_SAFE_NO_PAD
        .decode(n_b64.as_bytes())
        .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let nonce: [u8; 12] = n_vec.try_into().map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let mut buf = URL_SAFE_NO_PAD
        .decode(ct_b64.as_bytes())
        .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let key = LessSafeKey::new(unbound);
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(b"rustmon-auth-secret-v1"),
            &mut buf,
        )
        .map_err(|_| Code::UNAUTHORIZED)?;
    String::from_utf8(plain.to_vec()).map_err(|_| Code::INTERNAL_SERVER_ERROR)
}

fn random_bytes(len: usize) -> std::result::Result<Vec<u8>, Code> {
    let mut buf = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    Ok(buf)
}

fn generate_backup_codes(count: usize) -> std::result::Result<Vec<String>, Code> {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes = random_bytes(10)?;
        let mut s = String::with_capacity(11);
        for (i, &b) in bytes.iter().enumerate() {
            if i == 5 {
                s.push('-');
            }
            s.push(char::from(CHARSET[(b as usize) % CHARSET.len()]));
        }
        out.push(s);
    }
    Ok(out)
}

fn canonical_backup_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t'))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn hash_backup_code(master: &[u8; 32], code: &str) -> std::result::Result<String, Code> {
    let salt = random_bytes(16)?;
    let canon = canonical_backup_code(code);
    let mut msg = Vec::with_capacity(salt.len() + canon.len());
    msg.extend_from_slice(&salt);
    msg.extend_from_slice(canon.as_bytes());
    let mac = hmac_sha256(master, &msg);
    Ok(format!("bch1${}${}", hex_encode(&salt), hex_encode(&mac)))
}

fn verify_backup_code_hash(master: &[u8; 32], code: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let (Some("bch1"), Some(salt_hex), Some(mac_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Some(salt), Some(expected)) = (hex_decode(salt_hex), hex_decode(mac_hex)) else {
        return false;
    };
    let canon = canonical_backup_code(code);
    if canon.len() < 8 {
        return false;
    }
    let mut msg = Vec::with_capacity(salt.len() + canon.len());
    msg.extend_from_slice(&salt);
    msg.extend_from_slice(canon.as_bytes());
    let actual = hmac_sha256(master, &msg);
    const_eq(&actual, &expected)
}

fn generate_numeric_otp(digits: usize) -> std::result::Result<String, Code> {
    let bytes = random_bytes(digits * 2)?;
    let mut out = String::with_capacity(digits);
    let mut idx = 0usize;
    while out.len() < digits {
        let b = bytes[idx % bytes.len()];
        idx += 1;
        // Rejection sampling to avoid modulo bias on 256 vs 10
        if b < 250 {
            out.push(char::from(b'0' + (b % 10)));
        }
        if idx >= bytes.len() && out.len() < digits {
            let extra = random_bytes(digits)?;
            for &eb in &extra {
                if eb < 250 && out.len() < digits {
                    out.push(char::from(b'0' + (eb % 10)));
                }
            }
            break;
        }
    }
    Ok(out)
}

fn hash_otp(master: &[u8; 32], otp: &str) -> String {
    hex_encode(&hmac_sha256(master, otp.trim().as_bytes()))
}

fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn build_otpauth_uri(username: &str, secret_b32: &str) -> String {
    let label = url_encode_component(&format!("RustMon:{username}"));
    let issuer = url_encode_component("RustMon");
    format!("otpauth://totp/{label}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits=6&period=30")
}

// ============================================================================
// Pure-Rust Offline ISO/IEC 18004 QR Code SVG Generator (EC Level L, V2-V7)
// ============================================================================

fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if (b & 1) != 0 {
            r ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    r
}

fn rs_remainder(data: &[u8], ec_len: usize) -> Vec<u8> {
    let mut gen = vec![1u8];
    let mut root = 1u8;
    for _ in 0..ec_len {
        let mut next = vec![0u8; gen.len() + 1];
        for i in 0..gen.len() {
            next[i] ^= gen[i];
            next[i + 1] ^= gf256_mul(gen[i], root);
        }
        gen = next;
        root = gf256_mul(root, 2);
    }
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[ec_len - 1] = 0;
        for (dst, &g) in rem.iter_mut().zip(&gen[1..]) {
            *dst ^= gf256_mul(g, factor);
        }
    }
    rem
}

fn place_finder(grid: &mut [Vec<i8>], r0: isize, c0: isize) {
    let n = grid.len() as isize;
    for dr in -1..=7 {
        for dc in -1..=7 {
            let r = r0 + dr;
            let c = c0 + dc;
            if r < 0 || c < 0 || r >= n || c >= n {
                continue;
            }
            let dark = if dr == -1 || dr == 7 || dc == -1 || dc == 7 {
                false
            } else {
                dr == 0
                    || dr == 6
                    || dc == 0
                    || dc == 6
                    || (2..=4).contains(&dr) && (2..=4).contains(&dc)
            };
            grid[r as usize][c as usize] = if dark { 1 } else { 0 };
        }
    }
}

fn place_alignment(grid: &mut [Vec<i8>], r0: usize, c0: usize) {
    for dr in 0..5 {
        for dc in 0..5 {
            let dark = dr == 0 || dr == 4 || dc == 0 || dc == 4 || (dr == 2 && dc == 2);
            grid[r0 + dr - 2][c0 + dc - 2] = if dark { 1 } else { 0 };
        }
    }
}

fn format_bits_ec_l(mask: u8) -> u16 {
    let data = u16::from((0b01 << 3) | (mask & 0x07));
    let mut rem = data << 10;
    for bit in (10..15).rev() {
        if (rem & (1 << bit)) != 0 {
            rem ^= 0x0537 << (bit - 10);
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

#[derive(Clone, Copy)]
struct QrSpec {
    version: usize,
    size: usize,
    total_data: usize,
    blocks: usize,
    ec_len: usize,
    aligns: &'static [usize],
}

/// Encodes `text` into a scannable offline ISO 18004 QR Code SVG (Byte mode, Level L, up to 154 bytes).
pub fn totp_qr_svg(text: &str) -> String {
    let payload = text.as_bytes();
    const SPECS: &[QrSpec] = &[
        QrSpec {
            version: 2,
            size: 25,
            total_data: 34,
            blocks: 1,
            ec_len: 10,
            aligns: &[6, 18],
        },
        QrSpec {
            version: 3,
            size: 29,
            total_data: 55,
            blocks: 1,
            ec_len: 15,
            aligns: &[6, 22],
        },
        QrSpec {
            version: 4,
            size: 33,
            total_data: 80,
            blocks: 1,
            ec_len: 20,
            aligns: &[6, 26],
        },
        QrSpec {
            version: 5,
            size: 37,
            total_data: 108,
            blocks: 1,
            ec_len: 26,
            aligns: &[6, 30],
        },
        QrSpec {
            version: 6,
            size: 41,
            total_data: 136,
            blocks: 2,
            ec_len: 18,
            aligns: &[6, 34],
        },
        QrSpec {
            version: 7,
            size: 45,
            total_data: 156,
            blocks: 2,
            ec_len: 20,
            aligns: &[6, 22, 38],
        },
    ];
    let spec = SPECS
        .iter()
        .find(|s| payload.len() + 2 <= s.total_data)
        .copied()
        .unwrap_or(SPECS[SPECS.len() - 1]);
    let QrSpec {
        version,
        size,
        total_data,
        blocks,
        ec_len,
        aligns,
    } = spec;

    // Bit buffer: 4-bit Byte mode (0100), 8-bit length, payload, 4-bit terminator, EC pad bytes
    let mut bits = Vec::with_capacity(total_data * 8);
    let push_bits = |buf: &mut Vec<u8>, val: u32, count: u8| {
        for shift in (0..count).rev() {
            buf.push(((val >> shift) & 1) as u8);
        }
    };
    push_bits(&mut bits, 0b0100, 4);
    push_bits(&mut bits, payload.len().min(total_data - 2) as u32, 8);
    for &b in payload.iter().take(total_data - 2) {
        push_bits(&mut bits, u32::from(b), 8);
    }
    let term_len = (total_data * 8).saturating_sub(bits.len()).min(4);
    push_bits(&mut bits, 0, term_len as u8);
    while bits.len() % 8 != 0 {
        bits.push(0);
    }
    let mut data_bytes = Vec::with_capacity(total_data);
    for chunk in bits.as_chunks::<8>().0 {
        let mut v = 0u8;
        for &bit in chunk {
            v = (v << 1) | bit;
        }
        data_bytes.push(v);
    }
    for (idx, pad) in [0xec_u8, 0x11_u8].into_iter().cycle().enumerate() {
        if data_bytes.len() >= total_data {
            break;
        }
        let _ = idx;
        data_bytes.push(pad);
    }

    let per_block = total_data / blocks;
    let mut data_blocks = Vec::with_capacity(blocks);
    let mut ec_blocks = Vec::with_capacity(blocks);
    for b in 0..blocks {
        let slice = &data_bytes[b * per_block..(b + 1) * per_block];
        data_blocks.push(slice);
        ec_blocks.push(rs_remainder(slice, ec_len));
    }

    let mut codewords = Vec::with_capacity(total_data + blocks * ec_len);
    for col in 0..per_block {
        for blk in &data_blocks {
            codewords.push(blk[col]);
        }
    }
    for col in 0..ec_len {
        for blk in &ec_blocks {
            codewords.push(blk[col]);
        }
    }

    // Reserve function modules (-1 = writable data cell)
    let mut grid = vec![vec![-1i8; size]; size];
    place_finder(&mut grid, 0, 0);
    place_finder(&mut grid, 0, (size - 7) as isize);
    place_finder(&mut grid, (size - 7) as isize, 0);
    for &ar in aligns {
        for &ac in aligns {
            let collides =
                (ar <= 8 && ac <= 8) || (ar <= 8 && ac >= size - 9) || (ar >= size - 9 && ac <= 8);
            if !collides {
                place_alignment(&mut grid, ar, ac);
            }
        }
    }
    for i in 8..size - 8 {
        let bit = i8::from(i % 2 == 0);
        grid[6][i] = bit;
        grid[i][6] = bit;
    }
    grid[size - 8][8] = 1; // dark module

    // Reserve format strips
    for i in 0..9 {
        if grid[8][i] == -1 {
            grid[8][i] = 0;
        }
        if grid[i][8] == -1 {
            grid[i][8] = 0;
        }
    }
    for i in 0..8 {
        if grid[8][size - 1 - i] == -1 {
            grid[8][size - 1 - i] = 0;
        }
        if grid[size - 1 - i][8] == -1 {
            grid[size - 1 - i][8] = 0;
        }
    }
    if version >= 7 {
        // Version 7 18-bit version info BCH = 0x07C94
        let mut ver_bits = 0x07C94u32;
        for i in 0..6 {
            for j in 0..3 {
                let bit = (ver_bits & 1) as i8;
                grid[size - 11 + j][i] = bit;
                grid[i][size - 11 + j] = bit;
                ver_bits >>= 1;
            }
        }
    }

    // Place data bits in zig-zag columns, apply mask 0 ((r + c) % 2 == 0)
    let mask = 0u8;
    let mut cw_bits = Vec::with_capacity(codewords.len() * 8 + 7);
    for cw in codewords {
        for shift in (0..8).rev() {
            cw_bits.push(((cw >> shift) & 1) as i8);
        }
    }
    let mut bit_idx = 0usize;
    let mut col = size as isize - 1;
    let mut upward = true;
    while col > 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..size {
            let r = if upward { size - 1 - step } else { step };
            for dc in 0..2 {
                let c = (col - dc) as usize;
                if grid[r][c] == -1 {
                    let raw_bit = cw_bits.get(bit_idx).copied().unwrap_or(0);
                    bit_idx += 1;
                    let masked = raw_bit ^ i8::from((r + c).is_multiple_of(2));
                    grid[r][c] = masked;
                }
            }
        }
        upward = !upward;
        col -= 2;
    }

    // Write format info for mask 0, Level L
    let fmt = format_bits_ec_l(mask);
    for i in 0..15 {
        let bit = ((fmt >> i) & 1) as i8;
        if i < 6 {
            grid[i][8] = bit;
        } else if i < 8 {
            grid[i + 1][8] = bit;
        } else {
            grid[size - 15 + i][8] = bit;
        }
        if i < 8 {
            grid[8][size - 1 - i] = bit;
        } else if i < 9 {
            grid[8][7] = bit;
        } else {
            grid[8][14 - i] = bit;
        }
    }

    let total_dim = size + 8;
    let mut paths = String::new();
    for (r, row) in grid.iter().enumerate() {
        for (c, &cell) in row.iter().enumerate() {
            if cell == 1 {
                paths.push_str(&format!("M{},{}h1v1h-1z", c + 4, r + 4));
            }
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total_dim} {total_dim}\" \
         width=\"196\" height=\"196\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR Code 2FA TOTP\">\
         <rect width=\"{total_dim}\" height=\"{total_dim}\" fill=\"#ffffff\"/>\
         <path d=\"{paths}\" fill=\"#11181d\"/></svg>"
    )
}

// ============================================================================
// Google OAuth2 / OIDC Verification & Redirect-Refusing TLS Fetch
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct GoogleClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub email: String,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub hd: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    pub exp: i64,
    pub iat: i64,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwksDoc {
    keys: Vec<RsaJwk>,
}

#[derive(Debug, Deserialize)]
struct RsaJwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let slice = if bytes.is_empty() {
        &[0u8][..]
    } else {
        &bytes[start..]
    };
    let need_zero = slice.first().is_some_and(|&b| b & 0x80 != 0);
    let len = slice.len() + usize::from(need_zero);
    let mut out = Vec::with_capacity(4 + len);
    out.push(0x02);
    push_der_len(&mut out, len);
    if need_zero {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
    out
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn rsa_pkcs1_der_from_jwk(n_b64: &str, e_b64: &str) -> std::result::Result<Vec<u8>, String> {
    let n = URL_SAFE_NO_PAD
        .decode(n_b64.as_bytes())
        .map_err(|_| "invalid JWK n".to_string())?;
    let e = URL_SAFE_NO_PAD
        .decode(e_b64.as_bytes())
        .map_err(|_| "invalid JWK e".to_string())?;
    let n_der = der_integer_positive(&n);
    let e_der = der_integer_positive(&e);
    let body_len = n_der.len() + e_der.len();
    let mut seq = Vec::with_capacity(4 + body_len);
    seq.push(0x30);
    push_der_len(&mut seq, body_len);
    seq.extend_from_slice(&n_der);
    seq.extend_from_slice(&e_der);
    Ok(seq)
}

pub fn is_google_hd_allowed(configured: &str, token_hd: Option<&str>) -> bool {
    let cfg = configured.trim();
    if cfg.is_empty() {
        return true;
    }
    let Some(actual) = token_hd.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if cfg == "*" {
        return true;
    }
    actual.eq_ignore_ascii_case(cfg)
}

/// Cryptographically verifies a Google OIDC `id_token` (RS256, JWKS `n`/`e`, issuer, aud,
/// expiry, `maxTokenAge <= 3600s`, single-use `nonce`, `email_verified`, and optional `hd`).
pub fn verify_google_id_token(
    id_token: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    expected_hd: &str,
    jwks_json: &str,
    now_unix: i64,
) -> std::result::Result<GoogleClaims, String> {
    let mut parts = id_token.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed JWT format".to_string());
    };
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64.as_bytes())
        .map_err(|_| "invalid JWT header base64".to_string())?;
    let hdr: JwtHeader =
        serde_json::from_slice(&hdr_bytes).map_err(|_| "invalid JWT header JSON".to_string())?;
    if hdr.alg != "RS256" {
        return Err("unsupported Google ID token algorithm (expected RS256)".to_string());
    }
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|_| "invalid JWT signature base64".to_string())?;
    let jwks: JwksDoc =
        serde_json::from_str(jwks_json).map_err(|_| "invalid Google JWKS JSON".to_string())?;
    let signing_input = format!("{hdr_b64}.{pay_b64}");

    let mut verified_sig = false;
    for key in jwks.keys {
        if key.kty != "RSA" {
            continue;
        }
        if let Some(ref want_kid) = hdr.kid {
            if key.kid.as_deref() != Some(want_kid.as_str()) {
                continue;
            }
        }
        let (Some(n), Some(e)) = (key.n.as_deref(), key.e.as_deref()) else {
            continue;
        };
        let Ok(rsa_der) = rsa_pkcs1_der_from_jwk(n, e) else {
            continue;
        };
        let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &rsa_der);
        if verifier
            .verify(signing_input.as_bytes(), &sig_bytes)
            .is_ok()
        {
            verified_sig = true;
            break;
        }
    }
    if !verified_sig {
        return Err("Google ID token RS256 signature verification failed".to_string());
    }

    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64.as_bytes())
        .map_err(|_| "invalid JWT payload base64".to_string())?;
    let claims: GoogleClaims =
        serde_json::from_slice(&pay_bytes).map_err(|_| "invalid JWT claims JSON".to_string())?;
    if !matches!(
        claims.iss.as_str(),
        "https://accounts.google.com" | "accounts.google.com"
    ) {
        return Err("invalid Google token issuer".to_string());
    }
    if claims.aud != expected_client_id.trim() || expected_client_id.trim().is_empty() {
        return Err("Google token audience mismatch".to_string());
    }
    if claims.exp <= now_unix.saturating_sub(30) {
        return Err("Google token expired".to_string());
    }
    if claims.iat > now_unix.saturating_add(60) || now_unix.saturating_sub(claims.iat) > 3600 {
        return Err("Google token issued_at out of allowed 1h window".to_string());
    }
    if expected_nonce.trim().is_empty()
        || claims
            .nonce
            .as_deref()
            .is_none_or(|n| !const_eq(n.as_bytes(), expected_nonce.as_bytes()))
    {
        return Err("Google token nonce mismatch".to_string());
    }
    if !claims.email_verified {
        return Err("Google email is not verified".to_string());
    }
    if !is_google_hd_allowed(expected_hd, claims.hd.as_deref()) {
        return Err("Google Workspace hosted domain rejected".to_string());
    }
    if claims.sub.trim().is_empty()
        || normalize_email_opt(&claims.email).is_none_or(|s| s.is_empty())
    {
        return Err("Google claims missing valid sub/email".to_string());
    }
    Ok(claims)
}

async fn https_fetch_no_redirect(
    host: &str,
    path_and_query: &str,
    method: &str,
    body: Option<&[u8]>,
    content_type: Option<&str>,
) -> std::result::Result<String, String> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let provider = crate::agent_ca::ensure_crypto_provider();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls version error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let sn = ServerName::try_from(host.to_string()).map_err(|e| format!("bad host {host}: {e}"))?;
    let addr = format!("{host}:443");

    tokio::time::timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("connect {addr} failed: {e}"))?;
        let tls = TlsConnector::from(Arc::new(cfg))
            .connect(sn, tcp)
            .await
            .map_err(|e| format!("TLS {host} failed: {e}"))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| format!("HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req = hyper::Request::builder()
            .method(method)
            .uri(path_and_query)
            .header("Host", host)
            .header("Accept", "application/json");
        if let Some(ct) = content_type {
            req = req.header("Content-Type", ct);
        }
        let body_bytes = axum::body::Bytes::copy_from_slice(body.unwrap_or(&[]));
        let built = req
            .body(http_body_util::Full::new(body_bytes))
            .map_err(|e| format!("build request failed: {e}"))?;
        let resp = sender
            .send_request(built)
            .await
            .map_err(|e| format!("send request failed: {e}"))?;
        let status = resp.status();
        // Refuse all HTTP redirects (anti-SSRF guard) and non-200 status
        if status.is_redirection() {
            return Err("refused HTTP redirect on Google OAuth fetch".to_string());
        }
        if status != Code::OK {
            return Err(format!("Google endpoint returned HTTP {status}"));
        }
        use http_body_util::BodyExt;
        let limited = http_body_util::Limited::new(resp.into_body(), 262_144);
        let bytes = limited
            .collect()
            .await
            .map_err(|e| format!("failed reading response: {e}"))?
            .to_bytes();
        String::from_utf8(bytes.to_vec()).map_err(|_| "non-utf8 response".to_string())
    })
    .await
    .map_err(|_| "timeout calling Google endpoint".to_string())?
}

// ============================================================================
// Database Helpers & Auth Settings Store
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct AuthSettingsPublic {
    pub totp_enabled: bool,
    pub google_login_enabled: bool,
    pub password_reset_enabled: bool,
    pub google_client_id: String,
    pub has_google_secret: bool,
    pub google_hosted_domain: String,
    pub google_public_origin: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveAuthSettingsBody {
    pub totp_enabled: bool,
    pub google_login_enabled: bool,
    pub password_reset_enabled: bool,
    #[serde(default)]
    pub google_client_id: String,
    #[serde(default)]
    pub google_client_secret: String,
    #[serde(default)]
    pub google_hosted_domain: String,
    #[serde(default)]
    pub google_public_origin: String,
}

async fn load_raw_settings(a: &App) -> Result<(bool, bool, bool, String, String, String, String)> {
    let row = a
        .db()
        .query_opt(
            "SELECT totp_enabled, google_login_enabled, password_reset_enabled, \
             google_client_id, google_client_secret_enc, google_hosted_domain, google_public_origin \
             FROM auth_settings WHERE singleton = true",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(match row {
        Some(r) => (
            r.get(0),
            r.get(1),
            r.get(2),
            r.get(3),
            r.get(4),
            r.get(5),
            r.get(6),
        ),
        None => (
            false,
            false,
            true,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ),
    })
}

async fn issue_user_session(
    a: &App,
    uid: i64,
    username: &str,
    role: &str,
    display_name: &str,
) -> Result<(String, String, Value)> {
    let token_row = a
        .db()
        .query_one(
            "WITH material AS (
                SELECT 'u.' || replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '') AS token
             ),
             saved AS (
                INSERT INTO user_sessions(id, user_id, username, role, expires)
                SELECT encode(sha256(convert_to(token, 'UTF8')), 'hex'), $1::bigint, $2::text, $3::text, now() + interval '12 hours'
                FROM material
             )
             SELECT token FROM material",
            &[&uid, &username, &role],
        )
        .await
        .map_err(db_err)?;
    let token: String = token_row.get(0);
    let cookie = build_session_cookie(&token, SESSION_TTL_SECS);
    let body = serde_json::json!({
        "token": token,
        "username": username,
        "role": role,
        "display_name": display_name,
    });
    Ok((token, cookie, body))
}

/// Checks whether a verified TOTP 2FA gate applies to `uid`, creating a single-use challenge when enabled.
pub(crate) async fn maybe_create_2fa_challenge(
    a: &App,
    uid: i64,
    two_factor_flag: bool,
    auth_method: &str,
) -> Result<Option<String>> {
    if !two_factor_flag {
        return Ok(None);
    }
    let (totp_global, _, _, _, _, _, _) = load_raw_settings(a).await?;
    if !totp_global {
        return Ok(None);
    }
    let tf_row = a
        .db()
        .query_opt(
            "SELECT verified FROM user_two_factor WHERE user_id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?;
    let verified = tf_row.is_some_and(|r| r.get::<_, bool>(0));
    if !verified {
        return Ok(None);
    }
    let raw_bytes = random_bytes(24)?;
    let challenge = format!("c2fa.{}", hex_encode(&raw_bytes));
    let id_hash = hex_encode(&sha256(challenge.as_bytes()));
    a.db()
        .execute(
            "INSERT INTO two_factor_challenges(id, user_id, auth_method, attempts, expires_at) \
             VALUES ($1::text, $2::bigint, $3::text, 0, now() + ($4 * interval '1 second'))",
            &[&id_hash, &uid, &auth_method, &(CHALLENGE_TTL_SECS as f64)],
        )
        .await
        .map_err(db_err)?;
    Ok(Some(challenge))
}

// ============================================================================
// HTTP Handlers (Public + Authenticated)
// ============================================================================

/// Public auth capabilities summary (no secrets exposed).
pub async fn providers(State(a): Shared) -> Result<Json<Value>> {
    let (totp_enabled, google_login_enabled, password_reset_enabled, cid, sec_enc, _hd, origin) =
        load_raw_settings(&a).await?;
    let (email_chan, wa_chan) = crate::noc::reset_channel_availability(a.db()).await;
    let google_configured = !cid.trim().is_empty()
        && !sec_enc.trim().is_empty()
        && origin.trim().starts_with("https://");
    Ok(Json(serde_json::json!({
        "local_login_enabled": true,
        "totp_enabled": totp_enabled,
        "google_login_enabled": google_login_enabled && google_configured,
        "google_toggle_on": google_login_enabled,
        "google_configured": google_configured,
        "password_reset_enabled": password_reset_enabled,
        "password_reset_channels": { "email": email_chan, "whatsapp": wa_chan },
        "roles": ["viewer", "auditor", "operator", "admin", "superadmin"],
    })))
}

pub async fn get_settings(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<AuthSettingsPublic>> {
    user.require(Role::Admin)?;
    let (totp_enabled, google_login_enabled, password_reset_enabled, cid, sec_enc, hd, origin) =
        load_raw_settings(&a).await?;
    Ok(Json(AuthSettingsPublic {
        totp_enabled,
        google_login_enabled,
        password_reset_enabled,
        google_client_id: cid,
        has_google_secret: !sec_enc.is_empty(),
        google_hosted_domain: hd,
        google_public_origin: origin,
    }))
}

pub async fn save_settings(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<SaveAuthSettingsBody>,
) -> Result<Json<AuthSettingsPublic>> {
    user.require(Role::Admin)?;
    let (_, _, _, _, cur_sec_enc, _, _) = load_raw_settings(&a).await?;
    let cid = req.google_client_id.trim().to_string();
    let hd = req.google_hosted_domain.trim().to_string();
    let origin = req
        .google_public_origin
        .trim()
        .trim_end_matches('/')
        .to_string();
    if cid.len() > 256 || hd.len() > 128 || origin.len() > 256 {
        return Err(Code::BAD_REQUEST);
    }
    if !origin.is_empty() && !origin.starts_with("https://") {
        let allow_http = std::env::var("ALLOW_INSECURE_OAUTH_ORIGIN").as_deref() == Ok("1");
        if !allow_http || !origin.starts_with("http://") {
            return Err(Code::BAD_REQUEST);
        }
    }
    let master = auth_master_key(&a.admin, &a.agent);
    let next_sec_enc = if req.google_client_secret.trim().is_empty()
        || req.google_client_secret.trim() == MASKED_SECRET
    {
        cur_sec_enc
    } else {
        seal_secret(&master, req.google_client_secret.trim())?
    };
    if req.google_login_enabled && (cid.is_empty() || next_sec_enc.is_empty() || origin.is_empty())
    {
        return Err(Code::BAD_REQUEST);
    }
    a.db()
        .execute(
            "INSERT INTO auth_settings(singleton, totp_enabled, google_login_enabled, password_reset_enabled, \
             google_client_id, google_client_secret_enc, google_hosted_domain, google_public_origin, updated_at) \
             VALUES (true, $1, $2, $3, $4, $5, $6, $7, now()) \
             ON CONFLICT (singleton) DO UPDATE SET \
             totp_enabled = EXCLUDED.totp_enabled, \
             google_login_enabled = EXCLUDED.google_login_enabled, \
             password_reset_enabled = EXCLUDED.password_reset_enabled, \
             google_client_id = EXCLUDED.google_client_id, \
             google_client_secret_enc = EXCLUDED.google_client_secret_enc, \
             google_hosted_domain = EXCLUDED.google_hosted_domain, \
             google_public_origin = EXCLUDED.google_public_origin, \
             updated_at = now()",
            &[
                &req.totp_enabled,
                &req.google_login_enabled,
                &req.password_reset_enabled,
                &cid,
                &next_sec_enc,
                &hd,
                &origin,
            ],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(AuthSettingsPublic {
        totp_enabled: req.totp_enabled,
        google_login_enabled: req.google_login_enabled,
        password_reset_enabled: req.password_reset_enabled,
        google_client_id: cid,
        has_google_secret: !next_sec_enc.is_empty(),
        google_hosted_domain: hd,
        google_public_origin: origin,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyTwoFactorLoginBody {
    challenge_token: String,
    code: String,
    #[serde(default)]
    use_backup_code: bool,
}

/// Verifies a single-use 2FA TOTP or backup code challenge after password / Google login.
pub async fn verify_two_factor_login(
    State(a): Shared,
    Json(req): Json<VerifyTwoFactorLoginBody>,
) -> Result<impl IntoResponse> {
    let tok = req.challenge_token.trim();
    if !tok.starts_with("c2fa.") || req.code.trim().is_empty() {
        return Err(Code::UNAUTHORIZED);
    }
    let id_hash = hex_encode(&sha256(tok.as_bytes()));
    // Atomically increment attempts before cryptographic check (prevents parallel brute force races)
    let ch_row = a
        .db()
        .query_opt(
            "UPDATE two_factor_challenges \
             SET attempts = attempts + 1 \
             WHERE id = $1::text AND consumed_at IS NULL AND expires_at > now() AND attempts < $2 \
             RETURNING user_id, attempts",
            &[&id_hash, &CHALLENGE_MAX_ATTEMPTS],
        )
        .await
        .map_err(db_err)?
        .ok_or_else(|| {
            a.ultimate.record_auth_rejected();
            Code::UNAUTHORIZED
        })?;
    let uid: i64 = ch_row.get(0);
    let _attempts: i32 = ch_row.get(1);

    let tf_row = a
        .db()
        .query_opt(
            "SELECT u.username, u.role, u.display_name, u.enabled, tf.secret_enc, tf.verified, \
             tf.last_totp_step, tf.failed_attempts, (tf.locked_until IS NOT NULL AND tf.locked_until > now()) \
             FROM local_users u \
             JOIN user_two_factor tf ON tf.user_id = u.id \
             WHERE u.id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::UNAUTHORIZED)?;

    let username: String = tf_row.get(0);
    let role: String = tf_row.get(1);
    let display_name: String = tf_row.get(2);
    let enabled: bool = tf_row.get(3);
    let secret_enc: String = tf_row.get(4);
    let verified: bool = tf_row.get(5);
    let last_step: i64 = tf_row.get(6);
    let acc_fails: i32 = tf_row.get(7);
    let locked: bool = tf_row.get(8);
    if !enabled || !verified || locked {
        a.ultimate.record_auth_rejected();
        return Err(if locked {
            Code::TOO_MANY_REQUESTS
        } else {
            Code::UNAUTHORIZED
        });
    }

    let master = auth_master_key(&a.admin, &a.agent);
    let matched = if req.use_backup_code {
        let codes = a
            .db()
            .query(
                "SELECT id, code_hash FROM user_two_factor_backup_codes \
                 WHERE user_id = $1::bigint AND used_at IS NULL",
                &[&uid],
            )
            .await
            .map_err(db_err)?;
        let mut matched_id: Option<i64> = None;
        for row in codes {
            let cid: i64 = row.get(0);
            let chash: String = row.get(1);
            if verify_backup_code_hash(&master, &req.code, &chash) && matched_id.is_none() {
                matched_id = Some(cid);
            }
        }
        if let Some(cid) = matched_id {
            let upd = a
                .db()
                .execute(
                    "UPDATE user_two_factor_backup_codes SET used_at = now() \
                     WHERE id = $1::bigint AND used_at IS NULL",
                    &[&cid],
                )
                .await
                .map_err(db_err)?;
            upd == 1
        } else {
            false
        }
    } else {
        let secret_b32 = open_secret(&master, &secret_enc)?;
        let secret = base32_decode(&secret_b32).map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
        let now = rustmon::now_unix();
        if let Some(step) = verify_totp_step(&secret, &req.code, now, last_step) {
            let step_i64 = step as i64;
            let upd = a
                .db()
                .execute(
                    "UPDATE user_two_factor \
                     SET last_totp_step = $2::bigint, failed_attempts = 0, locked_until = NULL, updated_at = now() \
                     WHERE user_id = $1::bigint AND last_totp_step < $2::bigint",
                    &[&uid, &step_i64],
                )
                .await
                .map_err(db_err)?;
            upd == 1
        } else {
            false
        }
    };

    if !matched {
        let next_fails = acc_fails + 1;
        if next_fails >= ACCOUNT_LOCKOUT_ATTEMPTS {
            let _ = a
                .db()
                .execute(
                    "UPDATE user_two_factor SET failed_attempts = $2, \
                     locked_until = now() + ($3 * interval '1 minute'), updated_at = now() \
                     WHERE user_id = $1::bigint",
                    &[&uid, &next_fails, &(ACCOUNT_LOCKOUT_MINS as f64)],
                )
                .await;
        } else {
            let _ = a
                .db()
                .execute(
                    "UPDATE user_two_factor SET failed_attempts = $2, updated_at = now() WHERE user_id = $1::bigint",
                    &[&uid, &next_fails],
                )
                .await;
        }
        a.ultimate.record_auth_failure();
        return Err(Code::UNAUTHORIZED);
    }

    let consumed = a
        .db()
        .execute(
            "UPDATE two_factor_challenges SET consumed_at = now() WHERE id = $1::text AND consumed_at IS NULL",
            &[&id_hash],
        )
        .await
        .map_err(db_err)?;
    if consumed != 1 {
        return Err(Code::UNAUTHORIZED);
    }
    if req.use_backup_code {
        let _ = a
            .db()
            .execute(
                "UPDATE user_two_factor SET failed_attempts = 0, locked_until = NULL, updated_at = now() \
                 WHERE user_id = $1::bigint",
                &[&uid],
            )
            .await;
    }
    let (_, cookie, body) = issue_user_session(&a, uid, &username, &role, &display_name).await?;
    Ok((
        [
            ("cache-control", "no-store".to_string()),
            ("set-cookie", cookie),
        ],
        Json(body),
    ))
}

pub async fn get_profile(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let (totp_global, _, _, _, _, _, _) = load_raw_settings(&a).await?;
    let Some(uname) = user.actor.strip_prefix("local/") else {
        return Ok(Json(serde_json::json!({
            "actor": user.actor,
            "role": user.role.label(),
            "is_local": false,
            "totp_feature_enabled": totp_global,
            "two_factor_enabled": false,
            "email": "",
            "whatsapp": "",
        })));
    };
    let row = a
        .db()
        .query_opt(
            "SELECT u.id, u.username, u.role, u.display_name, u.email, u.whatsapp, u.two_factor_enabled, \
             coalesce(tf.verified, false), \
             (SELECT count(*)::bigint FROM user_two_factor_backup_codes b WHERE b.user_id = u.id AND b.used_at IS NULL) \
             FROM local_users u LEFT JOIN user_two_factor tf ON tf.user_id = u.id \
             WHERE u.username = $1::text",
            &[&uname],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let email: String = row.get(4);
    let wa: String = row.get(5);
    Ok(Json(serde_json::json!({
        "is_local": true,
        "id": row.get::<_, i64>(0),
        "username": row.get::<_, String>(1),
        "role": row.get::<_, String>(2),
        "display_name": row.get::<_, String>(3),
        "email": email,
        "whatsapp": wa,
        "has_contact": !email.is_empty() || !wa.is_empty(),
        "two_factor_enabled": row.get::<_, bool>(6) && row.get::<_, bool>(7),
        "totp_feature_enabled": totp_global,
        "backup_codes_remaining": row.get::<_, i64>(8),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileContactBody {
    current_password: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    whatsapp: String,
}

async fn verify_local_user_password(a: &App, uname: &str, password: &str) -> Result<i64> {
    if password.is_empty() || password.len() > 128 {
        return Err(Code::BAD_REQUEST);
    }
    let _permit = a.auth_slots.try_acquire().map_err(|_| {
        a.ultimate.record_auth_rejected();
        Code::TOO_MANY_REQUESTS
    })?;
    let row = a
        .db()
        .query_opt(
            "SELECT id, password_hash FROM local_users WHERE username = $1::text AND enabled = true",
            &[&uname],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let uid: i64 = row.get(0);
    let hash: String = row.get(1);
    let pw = password.to_string();
    let ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
        .await
        .unwrap_or(false);
    if !ok {
        a.ultimate.record_auth_failure();
        return Err(Code::UNAUTHORIZED);
    }
    Ok(uid)
}

/// Self-service Email & WhatsApp update available for every RBAC role (Viewer..Superadmin).
pub async fn update_profile_contact(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<UpdateProfileContactBody>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let Some(uname) = user.actor.strip_prefix("local/") else {
        return Err(Code::BAD_REQUEST);
    };
    let display = req.display_name.trim().to_string();
    if display.len() > 100 {
        return Err(Code::BAD_REQUEST);
    }
    let email = normalize_email_opt(&req.email).ok_or(Code::BAD_REQUEST)?;
    let whatsapp = normalize_whatsapp(&req.whatsapp).ok_or(Code::BAD_REQUEST)?;
    let uid = verify_local_user_password(&a, uname, &req.current_password).await?;
    a.db()
        .execute(
            "UPDATE local_users SET display_name = $2::text, email = $3::text, whatsapp = $4::text, updated = now() \
             WHERE id = $1::bigint",
            &[&uid, &display, &email, &whatsapp],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(serde_json::json!({
        "display_name": display,
        "email": email,
        "whatsapp": whatsapp,
        "has_contact": !email.is_empty() || !whatsapp.is_empty(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordOnlyBody {
    current_password: String,
}

pub async fn enroll_totp(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<PasswordOnlyBody>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let (totp_global, _, _, _, _, _, _) = load_raw_settings(&a).await?;
    if !totp_global {
        return Err(Code::FORBIDDEN);
    }
    let Some(uname) = user.actor.strip_prefix("local/") else {
        return Err(Code::BAD_REQUEST);
    };
    let uid = verify_local_user_password(&a, uname, &req.current_password).await?;
    let secret_bytes = random_bytes(20)?;
    let secret_b32 = base32_encode(&secret_bytes);
    let master = auth_master_key(&a.admin, &a.agent);
    let secret_enc = seal_secret(&master, &secret_b32)?;
    let backup_codes = generate_backup_codes(10)?;
    let mut hashed_codes = Vec::with_capacity(backup_codes.len());
    for code in &backup_codes {
        hashed_codes.push(hash_backup_code(&master, code)?);
    }

    a.db()
        .execute(
            "INSERT INTO user_two_factor(user_id, secret_enc, verified, last_totp_step, failed_attempts, locked_until, updated_at) \
             VALUES ($1::bigint, $2::text, false, -1, 0, NULL, now()) \
             ON CONFLICT (user_id) DO UPDATE SET \
             secret_enc = EXCLUDED.secret_enc, verified = false, last_totp_step = -1, \
             failed_attempts = 0, locked_until = NULL, updated_at = now()",
            &[&uid, &secret_enc],
        )
        .await
        .map_err(db_err)?;
    a.db()
        .execute(
            "DELETE FROM user_two_factor_backup_codes WHERE user_id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?;
    for h in hashed_codes {
        a.db()
            .execute(
                "INSERT INTO user_two_factor_backup_codes(user_id, code_hash) VALUES ($1::bigint, $2::text)",
                &[&uid, &h],
            )
            .await
            .map_err(db_err)?;
    }
    let uri = build_otpauth_uri(uname, &secret_b32);
    let qr_svg = totp_qr_svg(&uri);
    Ok(Json(serde_json::json!({
        "secret_base32": secret_b32,
        "otpauth_uri": uri,
        "qr_svg": qr_svg,
        "backup_codes": backup_codes,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmTotpBody {
    code: String,
}

pub async fn confirm_totp(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<ConfirmTotpBody>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let (totp_global, _, _, _, _, _, _) = load_raw_settings(&a).await?;
    if !totp_global {
        return Err(Code::FORBIDDEN);
    }
    let Some(uname) = user.actor.strip_prefix("local/") else {
        return Err(Code::BAD_REQUEST);
    };
    let row = a
        .db()
        .query_opt(
            "SELECT u.id, tf.secret_enc, tf.last_totp_step \
             FROM local_users u JOIN user_two_factor tf ON tf.user_id = u.id \
             WHERE u.username = $1::text AND u.enabled = true",
            &[&uname],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let uid: i64 = row.get(0);
    let sec_enc: String = row.get(1);
    let last_step: i64 = row.get(2);
    let master = auth_master_key(&a.admin, &a.agent);
    let secret =
        base32_decode(&open_secret(&master, &sec_enc)?).map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
    let Some(step) = verify_totp_step(&secret, &req.code, rustmon::now_unix(), last_step) else {
        return Err(Code::UNAUTHORIZED);
    };
    let step_i64 = step as i64;
    a.db()
        .execute(
            "UPDATE user_two_factor SET verified = true, last_totp_step = $2::bigint, updated_at = now() \
             WHERE user_id = $1::bigint",
            &[&uid, &step_i64],
        )
        .await
        .map_err(db_err)?;
    a.db()
        .execute(
            "UPDATE local_users SET two_factor_enabled = true, updated = now() WHERE id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(serde_json::json!({ "enabled": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisableTotpBody {
    current_password: String,
    code: String,
}

pub async fn disable_totp(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(req): Json<DisableTotpBody>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let Some(uname) = user.actor.strip_prefix("local/") else {
        return Err(Code::BAD_REQUEST);
    };
    let uid = verify_local_user_password(&a, uname, &req.current_password).await?;
    let tf_row = a
        .db()
        .query_opt(
            "SELECT secret_enc, verified, last_totp_step FROM user_two_factor WHERE user_id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let sec_enc: String = tf_row.get(0);
    let verified: bool = tf_row.get(1);
    let last_step: i64 = tf_row.get(2);
    if verified {
        let master = auth_master_key(&a.admin, &a.agent);
        let secret = base32_decode(&open_secret(&master, &sec_enc)?)
            .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;
        if verify_totp_step(&secret, &req.code, rustmon::now_unix(), last_step).is_none() {
            return Err(Code::UNAUTHORIZED);
        }
    }
    a.db()
        .execute(
            "DELETE FROM user_two_factor_backup_codes WHERE user_id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?;
    a.db()
        .execute(
            "DELETE FROM user_two_factor WHERE user_id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?;
    a.db()
        .execute(
            "UPDATE local_users SET two_factor_enabled = false, updated = now() WHERE id = $1::bigint",
            &[&uid],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(serde_json::json!({ "enabled": false })))
}

pub async fn admin_reset_user_2fa(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(target_id): Path<i64>,
) -> Result<Code> {
    user.require(Role::Admin)?;
    let row = a
        .db()
        .query_opt(
            "SELECT role FROM local_users WHERE id = $1::bigint",
            &[&target_id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let target_role: String = row.get(0);
    if target_role == "superadmin" && user.role < Role::Superadmin {
        return Err(Code::FORBIDDEN);
    }
    a.db()
        .execute(
            "DELETE FROM user_two_factor_backup_codes WHERE user_id = $1::bigint",
            &[&target_id],
        )
        .await
        .map_err(db_err)?;
    a.db()
        .execute(
            "DELETE FROM user_two_factor WHERE user_id = $1::bigint",
            &[&target_id],
        )
        .await
        .map_err(db_err)?;
    a.db()
        .execute(
            "UPDATE local_users SET two_factor_enabled = false, updated = now() WHERE id = $1::bigint",
            &[&target_id],
        )
        .await
        .map_err(db_err)?;
    Ok(Code::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgotPasswordBody {
    username_or_contact: String,
    channel: String,
}

fn check_reset_rate(map: &mut HashMap<String, Vec<Instant>>, key: &str, now: Instant) -> bool {
    if map.len() > 256 {
        map.retain(|_, v| {
            v.retain(|&t| now.saturating_duration_since(t) < RESET_WINDOW);
            !v.is_empty()
        });
    }
    let list = map.entry(key.to_string()).or_default();
    list.retain(|&t| now.saturating_duration_since(t) < RESET_WINDOW);
    if list.len() >= RESET_MAX_REQUESTS {
        return false;
    }
    list.push(now);
    true
}

/// Requests a password reset OTP via `email` or `whatsapp` for ANY RBAC role (`viewer`..`superadmin`),
/// strictly requiring that the account already has that contact saved and the channel enabled.
pub async fn forgot_password(
    State(a): Shared,
    Json(req): Json<ForgotPasswordBody>,
) -> Result<Json<Value>> {
    let (_, _, reset_enabled, _, _, _, _) = load_raw_settings(&a).await?;
    if !reset_enabled {
        return Err(Code::FORBIDDEN);
    }
    let channel = req.channel.trim().to_ascii_lowercase();
    if !matches!(channel.as_str(), "email" | "whatsapp") {
        return Err(Code::BAD_REQUEST);
    }
    let ident_raw = req.username_or_contact.trim();
    if ident_raw.is_empty() || ident_raw.len() > 120 {
        return Err(Code::BAD_REQUEST);
    }
    let ident_lower = ident_raw.to_ascii_lowercase();
    let ident_wa = normalize_whatsapp(ident_raw).unwrap_or_default();
    {
        let mut guard = a.reset_failures.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        if !check_reset_rate(&mut guard, &ident_lower, now)
            || !check_reset_rate(&mut guard, "*", now)
        {
            return Err(Code::TOO_MANY_REQUESTS);
        }
    }

    let user_row = a
        .db()
        .query_opt(
            "SELECT id, username, role, email, whatsapp FROM local_users \
             WHERE enabled = true AND (lower(username) = $1::text OR (email <> '' AND lower(email) = $1::text) OR (whatsapp <> '' AND whatsapp = $2::text)) \
             LIMIT 1",
            &[&ident_lower, &ident_wa],
        )
        .await
        .map_err(db_err)?;

    let mut audit_tag = "unknown_account";
    if let Some(row) = user_row {
        let uid: i64 = row.get(0);
        let username: String = row.get(1);
        let email: String = row.get(3);
        let wa: String = row.get(4);
        let target = if channel == "email" {
            email.trim().to_string()
        } else {
            wa.trim().to_string()
        };
        if target.is_empty() {
            audit_tag = "no_registered_contact";
        } else {
            let otp = generate_numeric_otp(8)?;
            let master = auth_master_key(&a.admin, &a.agent);
            let otp_h = hash_otp(&master, &otp);
            let _ = a
                .db()
                .execute(
                    "UPDATE password_reset_tokens SET used_at = now() \
                     WHERE user_id = $1::bigint AND used_at IS NULL",
                    &[&uid],
                )
                .await;
            a.db()
                .execute(
                    "INSERT INTO password_reset_tokens(user_id, channel, target, otp_hash, attempts, expires_at) \
                     VALUES ($1::bigint, $2::text, $3::text, $4::text, 0, now() + interval '10 minutes')",
                    &[&uid, &channel, &target, &otp_h],
                )
                .await
                .map_err(db_err)?;
            match crate::noc::deliver_auth_otp(a.db(), &channel, &target, &username, &otp).await {
                Ok(()) => audit_tag = "sent",
                Err(_) => audit_tag = "delivery_failed",
            }
        }
    }
    let _ = a
        .db()
        .execute(
            "INSERT INTO access_audit(actor, role, action, status) VALUES ($1::text, 'public', $2::text, 200)",
            &[&ident_lower, &format!("POST /api/auth/forgot-password ({channel}:{audit_tag})")],
        )
        .await;
    Ok(Json(serde_json::json!({
        "status": "ok",
        "message": "Jika akun aktif memiliki email/WhatsApp terdaftar dan kanal pengiriman aktif, kode OTP reset telah dikirim.",
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetPasswordBody {
    username_or_contact: String,
    channel: String,
    otp_code: String,
    new_password: String,
}

/// Completes self-service password reset, consuming the single-use OTP and revoking all sessions.
pub async fn reset_password(
    State(a): Shared,
    Json(req): Json<ResetPasswordBody>,
) -> Result<Json<Value>> {
    let (_, _, reset_enabled, _, _, _, _) = load_raw_settings(&a).await?;
    if !reset_enabled {
        return Err(Code::FORBIDDEN);
    }
    let channel = req.channel.trim().to_ascii_lowercase();
    if !matches!(channel.as_str(), "email" | "whatsapp")
        || req.otp_code.trim().is_empty()
        || !(8..=128).contains(&req.new_password.len())
    {
        return Err(Code::BAD_REQUEST);
    }
    let ident_raw = req.username_or_contact.trim();
    if ident_raw.is_empty() || ident_raw.len() > 120 {
        return Err(Code::BAD_REQUEST);
    }
    let ident_lower = ident_raw.to_ascii_lowercase();
    let ident_wa = normalize_whatsapp(ident_raw).unwrap_or_default();

    let row = a
        .db()
        .query_opt(
            "SELECT t.id, u.id, u.username, u.role, t.otp_hash \
             FROM password_reset_tokens t \
             JOIN local_users u ON u.id = t.user_id \
             WHERE u.enabled = true \
               AND t.channel = $3::text \
               AND t.used_at IS NULL \
               AND t.expires_at > now() \
               AND t.attempts < 5 \
               AND (lower(u.username) = $1::text OR (u.email <> '' AND lower(u.email) = $1::text) OR (u.whatsapp <> '' AND u.whatsapp = $2::text)) \
             ORDER BY t.id DESC LIMIT 1",
            &[&ident_lower, &ident_wa, &channel],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::UNAUTHORIZED)?;

    let tid: i64 = row.get(0);
    let uid: i64 = row.get(1);
    let username: String = row.get(2);
    let role: String = row.get(3);
    let expected_hash: String = row.get(4);

    // Atomic attempt increment before verifying OTP
    let inc = a
        .db()
        .execute(
            "UPDATE password_reset_tokens SET attempts = attempts + 1 \
             WHERE id = $1::bigint AND used_at IS NULL AND expires_at > now() AND attempts < 5",
            &[&tid],
        )
        .await
        .map_err(db_err)?;
    if inc != 1 {
        return Err(Code::UNAUTHORIZED);
    }

    let master = auth_master_key(&a.admin, &a.agent);
    let actual_hash = hash_otp(&master, &req.otp_code);
    if !const_eq(actual_hash.as_bytes(), expected_hash.as_bytes()) {
        a.ultimate.record_auth_failure();
        return Err(Code::UNAUTHORIZED);
    }

    let _permit = a.auth_slots.try_acquire().map_err(|_| {
        a.ultimate.record_auth_rejected();
        Code::TOO_MANY_REQUESTS
    })?;
    let uuid_hex: String = a
        .db()
        .query_one("SELECT replace(gen_random_uuid()::text, '-', '')", &[])
        .await
        .map_err(db_err)?
        .get(0);
    let salt = hex_decode(&uuid_hex).ok_or(Code::INTERNAL_SERVER_ERROR)?;
    let new_pw = req.new_password.clone();
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&new_pw, &salt))
        .await
        .map_err(|_| Code::INTERNAL_SERVER_ERROR)?;

    a.db()
        .execute(
            "UPDATE password_reset_tokens SET used_at = now() WHERE user_id = $1::bigint AND used_at IS NULL",
            &[&uid],
        )
        .await
        .map_err(db_err)?;
    a.db()
        .execute(
            "UPDATE local_users SET password_hash = $2::text, updated = now() WHERE id = $1::bigint",
            &[&uid, &new_hash],
        )
        .await
        .map_err(db_err)?;
    // Revoke every existing session on reset and clear login rate throttle
    let _ = a
        .db()
        .execute(
            "DELETE FROM user_sessions WHERE user_id = $1::bigint",
            &[&uid],
        )
        .await;
    if let Ok(mut guard) = a.local_failures.lock() {
        guard.remove(&username);
    }
    let _ = a
        .db()
        .execute(
            "INSERT INTO access_audit(actor, role, action, status) VALUES ($1::text, $2::text, 'POST /api/auth/reset-password', 200)",
            &[&format!("local/{username}"), &role],
        )
        .await;

    Ok(Json(serde_json::json!({
        "status": "ok",
        "username": username,
        "role": role,
    })))
}

// ============================================================================
// Google OAuth2 Start & Callback (Gated by toggle ON + HTTPS origin)
// ============================================================================

pub async fn google_start(State(a): Shared) -> Result<Response> {
    let (_, google_on, _, cid, sec_enc, hd, origin) = load_raw_settings(&a).await?;
    if !google_on || cid.is_empty() || sec_enc.is_empty() || origin.is_empty() {
        return Err(Code::FORBIDDEN);
    }
    let state = URL_SAFE_NO_PAD.encode(random_bytes(24)?);
    let verifier = URL_SAFE_NO_PAD.encode(random_bytes(48)?);
    let nonce = URL_SAFE_NO_PAD.encode(random_bytes(24)?);
    let state_hash = hex_encode(&sha256(state.as_bytes()));
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));

    a.db()
        .execute(
            "INSERT INTO oauth_login_states(state_hash, code_verifier, nonce, expires_at) \
             VALUES ($1::text, $2::text, $3::text, now() + interval '10 minutes')",
            &[&state_hash, &verifier, &nonce],
        )
        .await
        .map_err(db_err)?;

    let redirect_uri = format!("{origin}/api/auth/google/callback");
    let mut url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        url_encode_component(&cid),
        url_encode_component(&redirect_uri),
        url_encode_component(&state),
        url_encode_component(&nonce),
        url_encode_component(&challenge),
    );
    if !hd.trim().is_empty() && hd.trim() != "*" {
        url.push_str("&hd=");
        url.push_str(&url_encode_component(hd.trim()));
    }
    Ok(Redirect::temporary(&url).into_response())
}

#[derive(Deserialize)]
pub struct GoogleCallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct GoogleTokenResponse {
    id_token: Option<String>,
}

pub async fn google_callback(
    State(a): Shared,
    _headers: HeaderMap,
    Query(q): Query<GoogleCallbackQuery>,
) -> Response {
    let err_redirect = |code: &str| {
        Redirect::temporary(&format!("/?auth_error={}", url_encode_component(code))).into_response()
    };
    if !q.error.is_empty() {
        return err_redirect("google_denied");
    }
    if q.code.trim().is_empty() || q.state.trim().is_empty() {
        return err_redirect("invalid_callback");
    }
    let Ok((_, google_on, _, cid, sec_enc, hd, origin)) = load_raw_settings(&a).await else {
        return err_redirect("internal_error");
    };
    if !google_on || cid.is_empty() || sec_enc.is_empty() || origin.is_empty() {
        return err_redirect("google_disabled");
    }
    let master = auth_master_key(&a.admin, &a.agent);
    let Ok(client_secret) = open_secret(&master, &sec_enc) else {
        return err_redirect("secret_error");
    };

    let state_hash = hex_encode(&sha256(q.state.as_bytes()));
    let Ok(Some(state_row)) = a
        .db()
        .query_opt(
            "UPDATE oauth_login_states SET consumed_at = now() \
             WHERE state_hash = $1::text AND consumed_at IS NULL AND expires_at > now() \
             RETURNING code_verifier, nonce",
            &[&state_hash],
        )
        .await
    else {
        return err_redirect("invalid_or_expired_state");
    };
    let verifier: String = state_row.get(0);
    let nonce: String = state_row.get(1);

    let redirect_uri = format!("{origin}/api/auth/google/callback");
    let form_body = format!(
        "grant_type=authorization_code&code={}&client_id={}&client_secret={}&redirect_uri={}&code_verifier={}",
        url_encode_component(q.code.trim()),
        url_encode_component(&cid),
        url_encode_component(&client_secret),
        url_encode_component(&redirect_uri),
        url_encode_component(&verifier),
    );
    let Ok(tok_json) = https_fetch_no_redirect(
        "oauth2.googleapis.com",
        "/token",
        "POST",
        Some(form_body.as_bytes()),
        Some("application/x-www-form-urlencoded"),
    )
    .await
    else {
        return err_redirect("token_exchange_failed");
    };
    let Ok(tok_resp) = serde_json::from_str::<GoogleTokenResponse>(&tok_json) else {
        return err_redirect("invalid_token_response");
    };
    let Some(id_token) = tok_resp.id_token else {
        return err_redirect("missing_id_token");
    };
    let Ok(jwks_json) =
        https_fetch_no_redirect("www.googleapis.com", "/oauth2/v3/certs", "GET", None, None).await
    else {
        return err_redirect("jwks_fetch_failed");
    };
    let Ok(claims) = verify_google_id_token(
        &id_token,
        &cid,
        &nonce,
        &hd,
        &jwks_json,
        rustmon::now_unix(),
    ) else {
        return err_redirect("id_token_rejected");
    };
    let email_norm = normalize_email_opt(&claims.email).unwrap_or_default();

    // Strict non-provisioning lookup: user MUST already exist, be enabled, and not collide on sub.
    let Ok(Some(u_row)) = a
        .db()
        .query_opt(
            "SELECT id, username, role, display_name, enabled, two_factor_enabled, coalesce(google_sub, '') \
             FROM local_users \
             WHERE google_sub = $1::text OR (email <> '' AND lower(email) = $2::text) \
             LIMIT 1",
            &[&claims.sub, &email_norm],
        )
        .await
    else {
        return err_redirect("account_not_registered");
    };
    let uid: i64 = u_row.get(0);
    let username: String = u_row.get(1);
    let role: String = u_row.get(2);
    let display_name: String = u_row.get(3);
    let enabled: bool = u_row.get(4);
    let two_factor_enabled: bool = u_row.get(5);
    let existing_sub: String = u_row.get(6);
    if !enabled {
        return err_redirect("account_disabled");
    }
    if !existing_sub.is_empty() && existing_sub != claims.sub {
        return err_redirect("google_identity_mismatch");
    }
    if existing_sub.is_empty() {
        let _ = a
            .db()
            .execute(
                "UPDATE local_users SET google_sub = $2::text, updated = now() WHERE id = $1::bigint",
                &[&uid, &claims.sub],
            )
            .await;
    }
    if let Ok(Some(ch)) = maybe_create_2fa_challenge(&a, uid, two_factor_enabled, "google").await {
        return Redirect::temporary(&format!(
            "/?two_factor_challenge={}",
            url_encode_component(&ch)
        ))
        .into_response();
    }
    let Ok((_, cookie, _)) = issue_user_session(&a, uid, &username, &role, &display_name).await
    else {
        return err_redirect("session_error");
    };
    let _ = a
        .db()
        .execute(
            "INSERT INTO access_audit(actor, role, action, status) VALUES ($1::text, $2::text, 'GET /api/auth/google/callback', 200)",
            &[&format!("google/{username}"), &role],
        )
        .await;
    ([(header::SET_COOKIE, cookie)], Redirect::temporary("/")).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_secret_and_backup_codes_roundtrip_and_reject_tamper() {
        let key = auth_master_key(
            "admin-secret-1234567890123456",
            "agent-secret-1234567890123456",
        );
        let sealed = seal_secret(&key, "JBSWY3DPEHPK3PXP").unwrap();
        assert!(!sealed.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(open_secret(&key, &sealed).unwrap(), "JBSWY3DPEHPK3PXP");
        let mut tampered = sealed.clone();
        tampered.pop();
        assert!(open_secret(&key, &tampered).is_err());

        let codes = generate_backup_codes(10).unwrap();
        assert_eq!(codes.len(), 10);
        assert_eq!(codes[0].len(), 11);
        let h = hash_backup_code(&key, &codes[0]).unwrap();
        assert!(!h.contains(&codes[0]));
        assert!(verify_backup_code_hash(&key, &codes[0], &h));
        assert!(verify_backup_code_hash(
            &key,
            &canonical_backup_code(&codes[0]),
            &h
        ));
        assert!(!verify_backup_code_hash(&key, "AAAAA-AAAAA", &h));
    }

    #[test]
    fn qr_svg_encodes_otpauth_offline_with_valid_gf256_ec() {
        let uri = build_otpauth_uri("cmkadmin", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        let svg = totp_qr_svg(&uri);
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.contains("<path d=\"M"));
        assert!(svg.ends_with("</svg>"));
    }

    #[test]
    fn google_id_token_rs256_verification_enforces_sig_aud_nonce_hd_and_verified_email() {
        // Real RSA-2048 JWK + RS256 signed JWT test fixture (no production secrets)
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": "k1",
                "n": "jusa-E1uFt-bK-bejPbYtpUbr37g0Pt4ozDoUSsrXrIxH0BA8B2-QZAV_RaOKvXmnkYIOXqOx0qG0h5nlswkam9enDvebSAvcS-Ft1Ujh9nUAoGHA9cP5I7R8n88W2bf6eL9q70LbtQJ_ajZUv7JA4ZeYKHqYVQdqUmmF7_XB28BEQxlAGUwpoHUIWc4_oDqrp2YeEKHk4Jyl5GPysRgqprv6mWXkI99MyUgD2REHvXBiJ65lNxnhWYL6q8qEcaWaArCwfuWnZMEiEp0kzYVQtm3JtJs5uxv7mEjovRhBPGXHwW0HnQ6zqx3qNI5L2ZC-4egBeboCzzKnHaBORzWnw",
                "e": "AQAB"
            }]
        })
        .to_string();
        let jwt = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLCJhdWQiOiJjaWQtMTIzIiwic3ViIjoic3ViLTk5OSIsImVtYWlsIjoib3BzQGV4YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQiOnRydWUsImhkIjoiZXhhbXBsZS5jb20iLCJub25jZSI6Im5vbmNlLWFiYyIsImlhdCI6MTc5NzU4MDY3MywiZXhwIjoxNzk3NTgwOTczfQ.f9GevU60iRWay0R9ONhfAKQ45SKnyCM4hmk5fjIhoJNZRSaIzyaw7z_jVOqg7RM7m7FM9dVG37F4DNPEHkYCZSf13Tr8c-hRz-j32Uh8GEwqhsA1xtXgzuCgkIJycJfcC8T9QHMAg-3IMXMa2wWEUkqs70pr3Ub4nOcVmzSj3H-dgSsnezDyx0CxcxwOjuMQ8MUwC80D1WRGfn_wwpjWYOAyMSwuBmrxA88djxJ8Kgp-EdHCsZtj143WhoKsHPX1mTK-efkcfYhJc28iEvNJG8Ugrkd_C92-rS4w8ZvkK5vfUu-L30S8gHVvFMjTIRtJKlIqoX5m8zDPQO_b4i7yGg";
        let t_now = 1_797_580_700;

        let claims =
            verify_google_id_token(jwt, "cid-123", "nonce-abc", "example.com", &jwks, t_now)
                .expect("valid signed Google ID token must pass");
        assert_eq!(claims.sub, "sub-999");
        assert_eq!(claims.email, "ops@example.com");

        // Negative cases: wrong nonce, wrong aud, wrong hd, expired, tampered signature
        assert!(
            verify_google_id_token(jwt, "cid-123", "wrong-nonce", "example.com", &jwks, t_now)
                .is_err()
        );
        assert!(
            verify_google_id_token(jwt, "other-cid", "nonce-abc", "example.com", &jwks, t_now)
                .is_err()
        );
        assert!(
            verify_google_id_token(jwt, "cid-123", "nonce-abc", "other.com", &jwks, t_now).is_err()
        );
        assert!(verify_google_id_token(
            jwt,
            "cid-123",
            "nonce-abc",
            "example.com",
            &jwks,
            t_now + 5000
        )
        .is_err());
        let mut tampered_jwt = jwt.to_string();
        let tail = tampered_jwt.pop().unwrap();
        tampered_jwt.push(if tail == 'A' { 'B' } else { 'A' });
        assert!(verify_google_id_token(
            &tampered_jwt,
            "cid-123",
            "nonce-abc",
            "example.com",
            &jwks,
            t_now
        )
        .is_err());
    }
}
