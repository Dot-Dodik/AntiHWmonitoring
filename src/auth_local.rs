pub const PBKDF2_ROUNDS: u32 = 60_000;
pub const SESSION_COOKIE: &str = "rustmon_session";
pub const SESSION_TTL_SECS: i64 = 43_200;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    let delta = [a, b, c, d, e, f, g, h];
    for (dst, add) in state.iter_mut().zip(delta) {
        *dst = dst.wrapping_add(add);
    }
}

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn finalize_with_prefix(mut state: [u32; 8], prefix_bytes: u64, data: &[u8]) -> [u8; 32] {
    let mut off = 0;
    while off + 64 <= data.len() {
        let arr: &[u8; 64] = data[off..off + 64].try_into().expect("chunk len 64");
        compress(&mut state, arr);
        off += 64;
    }
    let rem = &data[off..];
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_len_blocks = if rem.len() < 56 { 64 } else { 128 };
    let bit_len = prefix_bytes
        .wrapping_add(data.len() as u64)
        .wrapping_mul(8)
        .to_be_bytes();
    pad[total_len_blocks - 8..total_len_blocks].copy_from_slice(&bit_len);
    let mut p_off = 0;
    while p_off < total_len_blocks {
        let arr: &[u8; 64] = pad[p_off..p_off + 64].try_into().expect("pad block 64");
        compress(&mut state, arr);
        p_off += 64;
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    finalize_with_prefix(IV, 0, data)
}

fn precompute_hmac_states(key: &[u8]) -> ([u32; 8], [u32; 8]) {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }
    let mut ipad_state = IV;
    compress(&mut ipad_state, &ipad);
    let mut opad_state = IV;
    compress(&mut opad_state, &opad);
    (ipad_state, opad_state)
}

fn hmac_with_states(ipad_state: [u32; 8], opad_state: [u32; 8], msg: &[u8]) -> [u8; 32] {
    let inner_hash = finalize_with_prefix(ipad_state, 64, msg);
    finalize_with_prefix(opad_state, 64, &inner_hash)
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let (ipad_state, opad_state) = precompute_hmac_states(key);
    hmac_with_states(ipad_state, opad_state, msg)
}

pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let (ipad_state, opad_state) = precompute_hmac_states(password);
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_with_states(ipad_state, opad_state, &msg);
    let mut t = u;
    for _ in 1..rounds {
        u = hmac_with_states(ipad_state, opad_state, &u);
        for (dst, src) in t.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    t
}

pub fn const_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if (s.len() & 1) != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0;
    while idx < bytes.len() {
        let hi = hex_nibble(bytes[idx])?;
        let lo = hex_nibble(bytes[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn hash_password(password: &str, salt: &[u8]) -> String {
    let dk = pbkdf2_sha256(password.as_bytes(), salt, PBKDF2_ROUNDS);
    format!(
        "pbkdf2${PBKDF2_ROUNDS}${}${}",
        hex_encode(salt),
        hex_encode(&dk)
    )
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let mut parts = encoded.split('$');
    let (Some("pbkdf2"), Some(rounds_str), Some(salt_hex), Some(dk_hex), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let Ok(rounds) = rounds_str.parse::<u32>() else {
        return false;
    };
    if rounds == 0 || rounds > 500_000 {
        return false;
    }
    let (Some(salt), Some(expected)) = (hex_decode(salt_hex), hex_decode(dk_hex)) else {
        return false;
    };
    if expected.len() != 32 || salt.is_empty() {
        return false;
    }
    let actual = pbkdf2_sha256(password.as_bytes(), &salt, rounds);
    const_eq(&actual, &expected)
}

pub fn valid_username(u: &str) -> bool {
    (2..=64).contains(&u.len())
        && u.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@'))
}

pub fn extract_session_cookie(cookie_header: &str) -> Option<&str> {
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            if name.trim() == SESSION_COOKIE {
                let val = value.trim();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

pub fn build_session_cookie(token: &str, max_age_secs: i64) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}")
}

pub fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

/// Pure-Rust SHA-1 digest (used exclusively for RFC 6238 TOTP compatibility).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in w.iter_mut().enumerate().take(16) {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    let mut outer = [0u8; 84];
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);
    for i in 0..64 {
        outer[i] = k_block[i] ^ 0x5c;
    }
    outer[64..84].copy_from_slice(&inner_hash);
    sha1(&outer)
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(char::from(BASE32_ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(char::from(BASE32_ALPHABET[idx]));
    }
    out
}

pub fn base32_decode(raw: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in raw.bytes() {
        if matches!(ch, b' ' | b'-' | b'=') {
            continue;
        }
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err("invalid Base32 character".to_string()),
        };
        buf = (buf << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn totp_code_at(secret: &[u8], step: u64, digits: u32) -> String {
    let digest = hmac_sha1(secret, &step.to_be_bytes());
    let off = usize::from(digest[19] & 0x0f);
    let bin = ((u32::from(digest[off]) & 0x7f) << 24)
        | (u32::from(digest[off + 1]) << 16)
        | (u32::from(digest[off + 2]) << 8)
        | u32::from(digest[off + 3]);
    let modulo = 10u32.pow(digits);
    let val = bin % modulo;
    format!("{:0width$}", val, width = digits as usize)
}

/// Verifies a 6-digit TOTP code across `[-1, 0, +1]` 30s steps and prevents
/// same-window replay by requiring `matched_step > last_used_step`.
pub fn verify_totp_step(
    secret: &[u8],
    code: &str,
    now_unix: i64,
    last_used_step: i64,
) -> Option<u64> {
    let clean: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current_step = now_unix.max(0) / 30;
    let mut matched: Option<u64> = None;
    for delta in [-1i64, 0, 1] {
        let candidate = current_step + delta;
        if candidate < 0 || candidate <= last_used_step {
            continue;
        }
        let step_u64 = candidate as u64;
        let expected = totp_code_at(secret, step_u64, 6);
        if const_eq(clean.as_bytes(), expected.as_bytes()) && matched.is_none() {
            matched = Some(step_u64);
        }
    }
    matched
}

/// Normalizes a WhatsApp phone number into canonical `+digits` or `digits` (`8..=16` digits).
pub fn normalize_whatsapp(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return Some(String::new());
    }
    let has_plus = s.starts_with('+');
    let mut digits = String::with_capacity(s.len());
    for (idx, ch) in s.chars().enumerate() {
        if idx == 0 && ch == '+' {
            continue;
        }
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if matches!(ch, ' ' | '-' | '(' | ')') {
            continue;
        } else {
            return None;
        }
    }
    if !(8..=16).contains(&digits.len()) {
        return None;
    }
    if has_plus {
        Some(format!("+{digits}"))
    } else {
        Some(digits)
    }
}

pub fn normalize_email_opt(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Some(String::new());
    }
    if s.len() > 120
        || s.bytes()
            .any(|b| b <= 0x20 || matches!(b, b'<' | b'>' | b'"' | b'\'' | b'\\' | b','))
    {
        return None;
    }
    let (local, domain) = s.split_once('@')?;
    if local.is_empty() || domain.len() < 3 || !domain.contains('.') || domain.starts_with('.') {
        return None;
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_abc_matches_nist() {
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_tc1() {
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        assert_eq!(
            hex_encode(&hmac_sha256(&key, msg)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn pbkdf2_matches_rfc7914_vectors() {
        assert_eq!(
            hex_encode(&pbkdf2_sha256(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex_encode(&pbkdf2_sha256(b"password", b"salt", 4096)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn password_hash_and_verify_roundtrip() {
        let salt = b"0123456789abcdef";
        let encoded = hash_password("cmk-secret-pass", salt);
        assert!(encoded.starts_with("pbkdf2$60000$"));
        assert!(verify_password("cmk-secret-pass", &encoded));
        assert!(!verify_password("wrong-pass", &encoded));
        assert!(!verify_password("cmk-secret-pass", "pbkdf2$0$aa$bb"));
        assert!(!verify_password("cmk-secret-pass", "plaintext"));
    }

    #[test]
    fn username_and_cookie_helpers() {
        assert!(valid_username("cmkadmin"));
        assert!(valid_username("ops.user@cabang"));
        assert!(!valid_username("a"));
        assert!(!valid_username("-bad"));
        assert!(!valid_username("bad user"));
        assert_eq!(
            extract_session_cookie("theme=dark; rustmon_session=u.abc123; path=/"),
            Some("u.abc123")
        );
        assert_eq!(extract_session_cookie("theme=dark"), None);
    }

    #[test]
    fn totp_rfc6238_base32_anti_replay_and_contact_normalization() {
        // RFC 6238 official SHA-1 test seed "12345678901234567890"
        let seed = b"12345678901234567890";
        assert_eq!(totp_code_at(seed, 59 / 30, 8), "94287082");
        assert_eq!(totp_code_at(seed, 1_111_111_109 / 30, 8), "07081804");

        let b32 = base32_encode(seed);
        assert_eq!(base32_decode(&b32).unwrap(), seed);

        let now = 1_760_000_000i64;
        let step = (now / 30) as u64;
        let code = totp_code_at(seed, step, 6);
        // First verification succeeds and returns step
        let matched = verify_totp_step(seed, &code, now, -1).unwrap();
        assert_eq!(matched, step);
        // Replaying the same TOTP code in the same step (last_used_step == step) must fail!
        assert!(verify_totp_step(seed, &code, now, step as i64).is_none());

        assert_eq!(
            normalize_whatsapp("+62 812-3456-7890"),
            Some("+6281234567890".to_string())
        );
        assert!(normalize_whatsapp("123").is_none());
        assert_eq!(
            normalize_email_opt("Admin@Example.COM "),
            Some("admin@example.com".to_string())
        );
        assert!(normalize_email_opt("bad email@x.com").is_none());
    }
}
