//! mTLS Pull Transport & Wire Codec for Checkmk Agent 2.x/3.0 (`cmkagent-rust`) on Port 6556 (Stage D).
//!
//! Enforces strict mutual TLS authentication against the independent Agent CA:
//! - Requires pre-TLS 2-byte ASCII header `"16"` (no plain-TCP fallback).
//! - Presents poller client certificate (`CN != UUID`, signed by active Agent CA).
//! - Sends lowercase agent UUID in TLS SNI and verifies server cert against Agent CA
//!   plus matching Common Name / SAN and current validity window (rejects foreign CAs and expired certs).
//! - Decodes `\x00\x00\x01` + RFC 1950/1951 zlib payload bounded at 2 MiB.

use crate::agent_ca::{
    ensure_crypto_provider, extract_single_cn, is_valid_uuid, rustls_certificates,
    rustls_private_key, AgentCaState,
};
use crate::agent_receiver::ReceiverState;
use crate::compat;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustmon::protocol::Snapshot;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub const TLS_WIRE_ID: &[u8; 2] = b"16";
pub const HEADER_VERSION: &[u8; 2] = b"\x00\x00";
pub const COMPRESSION_PLAIN: u8 = 0x00;
pub const COMPRESSION_ZLIB: u8 = 0x01;
pub const MAX_AGENT_PAYLOAD_BYTES: usize = 2_097_152;
pub const PULL_TIMEOUT: Duration = Duration::from_secs(8);

/// Parses `cmk-mtls:` target specification: `<ip>:<port>` or `<ip>:<port>#<uuid>`.
pub fn parse_mtls_endpoint(raw: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = raw.trim();
    if let Some((addr, uuid)) = trimmed.split_once('#') {
        let addr = addr.trim();
        let uuid = uuid.trim();
        if !crate::snmp::allowed(addr) || !is_valid_uuid(uuid) {
            return None;
        }
        Some((addr, Some(uuid)))
    } else if crate::snmp::allowed(trimmed) {
        Some((trimmed, None))
    } else {
        None
    }
}

/// Custom server certificate verifier for mTLS pull on port 6556:
/// verifies chain against ONLY Agent CA roots, checks expiry at `now`,
/// and enforces agent CN matches expected UUID.
#[derive(Debug)]
struct AgentServerVerifier {
    provider: Arc<CryptoProvider>,
    inner: Arc<dyn ServerCertVerifier>,
    expected_uuid: String,
    now_override: Option<i64>,
}

impl AgentServerVerifier {
    fn new(
        ca: &AgentCaState,
        expected_uuid: &str,
        at_unix: i64,
        now_override: Option<i64>,
    ) -> Result<Self, String> {
        let provider = ensure_crypto_provider();
        let roots = ca.root_cert_store(at_unix)?;
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| format!("failed building WebPkiServerVerifier: {e}"))?;
        Ok(Self {
            provider,
            inner,
            expected_uuid: expected_uuid.trim().to_ascii_lowercase(),
            now_override,
        })
    }
}

impl ServerCertVerifier for AgentServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let cn = extract_single_cn(end_entity.as_ref()).map_err(RustlsError::General)?;
        if !cn.eq_ignore_ascii_case(&self.expected_uuid) {
            return Err(RustlsError::General(format!(
                "agent certificate CN '{cn}' does not match expected UUID '{}'",
                self.expected_uuid
            )));
        }
        let check_now = match self.now_override {
            Some(ts) if ts >= 0 => UnixTime::since_unix_epoch(Duration::from_secs(ts as u64)),
            _ => now,
        };
        let sn = ServerName::try_from(self.expected_uuid.as_str()).map_err(|e| {
            RustlsError::General(format!("expected UUID is not valid SNI DNS name: {e}"))
        })?;
        self.inner
            .verify_server_cert(end_entity, intermediates, &sn, ocsp_response, check_now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a strict mutual-TLS `rustls::ClientConfig` pinned solely to the Agent CA.
pub fn build_poller_client_config(
    ca: &AgentCaState,
    expected_uuid: &str,
    at_unix: i64,
    now_override: Option<i64>,
) -> Result<Arc<ClientConfig>, String> {
    let provider = ensure_crypto_provider();
    let verifier = Arc::new(AgentServerVerifier::new(
        ca,
        expected_uuid,
        at_unix,
        now_override,
    )?);
    let client_certs = rustls_certificates(&ca.poller_identity.cert_pem)?;
    let client_key = rustls_private_key(&ca.poller_identity.key_pkcs8_pem)?;
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed setting TLS protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| format!("failed configuring poller client certificate: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Pulls Checkmk metrics (and optional full HW/SW inventory) over mutual TLS on port 6556.
pub async fn pull_checkmk_mtls_full(
    site: &str,
    host: &str,
    endpoint: &str,
    receiver: &ReceiverState,
) -> Result<(Snapshot, Option<serde_json::Value>), String> {
    let (addr, explicit_uuid) =
        parse_mtls_endpoint(endpoint).ok_or_else(|| "endpoint cmk-mtls tidak valid".to_string())?;
    let uuid = explicit_uuid
        .map(str::to_ascii_lowercase)
        .or_else(|| receiver.active_uuid_for_host(site, host))
        .ok_or_else(|| {
            format!("host {site}/{host} belum terdaftar pada Agent CA (gunakan UUID di endpoint atau register agen)")
        })?;
    let reg = receiver.registration_by_uuid(&uuid);
    if reg.as_ref().is_some_and(|r| r.revoked_at.is_some()) {
        return Err(format!("sertifikat agen {uuid} telah dicabut (revoked)"));
    }
    let ca = receiver.ca_snapshot();
    pull_checkmk_mtls_with_ca_full(site, host, addr, &uuid, &ca, receiver.current_unix(), None)
        .await
}

/// Pulls Checkmk metrics over mutual TLS on port 6556 using registered agent UUID/CA in `ReceiverState`.
#[cfg(test)]
pub async fn pull_checkmk_mtls(
    site: &str,
    host: &str,
    endpoint: &str,
    receiver: &ReceiverState,
) -> Option<Snapshot> {
    pull_checkmk_mtls_full(site, host, endpoint, receiver)
        .await
        .ok()
        .map(|(s, _)| s)
}

/// Executes strict mTLS Checkmk pull returning both compact `Snapshot` and optional full HW/SW inventory.
pub async fn pull_checkmk_mtls_with_ca_full(
    site: &str,
    host: &str,
    addr: &str,
    agent_uuid: &str,
    ca: &AgentCaState,
    at_unix: i64,
    now_override: Option<i64>,
) -> Result<(Snapshot, Option<serde_json::Value>), String> {
    if !crate::snmp::allowed(addr) || !is_valid_uuid(agent_uuid) {
        return Err("alamat IP atau UUID mTLS tidak valid".to_string());
    }
    let uuid_lower = agent_uuid.trim().to_ascii_lowercase();
    let client_cfg = build_poller_client_config(ca, &uuid_lower, at_unix, now_override)
        .map_err(|e| format!("gagal membangun konfigurasi TLS: {e}"))?;
    let server_name =
        ServerName::try_from(uuid_lower).map_err(|_| "SNI UUID tidak valid".to_string())?;

    let framed = tokio::time::timeout(PULL_TIMEOUT, async {
        let mut tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("koneksi TCP ke {addr} gagal: {e}"))?;
        let mut wire_id = [0u8; 2];
        tcp.read_exact(&mut wire_id)
            .await
            .map_err(|e| format!("gagal membaca header TLS dari {addr}: {e}"))?;
        if &wire_id != TLS_WIRE_ID {
            // Strict no-fallback rule: reject plaintext <<< or unknown preambles.
            return Err(
                "agent tidak mengirim header mTLS '16' (no plain-TCP fallback)".to_string(),
            );
        }
        let connector = TlsConnector::from(client_cfg);
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("handshake mTLS gagal: {e}"))?;
        let mut buf = Vec::with_capacity(8192);
        let mut limited = (&mut tls).take((MAX_AGENT_PAYLOAD_BYTES + 4) as u64);
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("gagal membaca payload mTLS: {e}"))?;
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| format!("timeout mTLS ke {addr}"))??;

    let payload = decode_tls_payload(&framed, MAX_AGENT_PAYLOAD_BYTES)?;
    if payload.is_empty() || payload.len() > MAX_AGENT_PAYLOAD_BYTES || !payload.ends_with(b"\n") {
        return Err("payload mTLS kosong, terpotong, atau melebihi batas 2 MiB".to_string());
    }
    let text = std::str::from_utf8(&payload)
        .map_err(|_| "payload mTLS bukan teks UTF-8 valid".to_string())?;
    if !text.lines().any(|l| l.trim().starts_with("<<<check_mk")) {
        return Err("respons mTLS bukan output Checkmk/BMS Agent".to_string());
    }
    let now_unix = u64::try_from(rustmon::now_unix().max(0)).unwrap_or(0);
    compat::parse_checkmk_agent_full(site, host, text, now_unix)
}

/// Decodes Checkmk 2.x/3.0 framed TLS payload (`\x00\x00\x01` + zlib or `\x00\x00\x00` + plain).
pub fn decode_tls_payload(framed: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if framed.len() < 4 {
        return Err("truncated Checkmk TLS frame".to_string());
    }
    if &framed[..2] != HEADER_VERSION {
        return Err("invalid Checkmk TLS frame header version".to_string());
    }
    match framed[2] {
        COMPRESSION_ZLIB => decompress_zlib_bounded(&framed[3..], max_out),
        COMPRESSION_PLAIN => {
            if framed.len() - 3 > max_out {
                return Err("uncompressed TLS payload exceeds cap".to_string());
            }
            Ok(framed[3..].to_vec())
        }
        other => Err(format!(
            "unsupported Checkmk TLS compression flag: 0x{other:02x}"
        )),
    }
}

/// Encodes payload into Checkmk 2.x TLS format (`\x00\x00\x01` + valid zlib uncompressed-blocks stream)
/// without needing external C/zlib dependencies.
#[cfg(test)]
pub fn encode_tls_payload_zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 32);
    out.extend_from_slice(HEADER_VERSION);
    out.push(COMPRESSION_ZLIB);
    // RFC 1950 zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (check bits: 0x7801 % 31 == 0)
    out.push(0x78);
    out.push(0x01);
    let chunks: Vec<&[u8]> = if raw.is_empty() {
        vec![&[][..]]
    } else {
        raw.chunks(65_535).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_final = if idx + 1 == chunks.len() { 0x01 } else { 0x00 };
        out.push(is_final);
        let len = chunk.len() as u16;
        let nlen = !len;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    let checksum = adler32(raw);
    out.extend_from_slice(&checksum.to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5550) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bitcnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }

    fn bits(&mut self, need: u8) -> Result<u32, String> {
        while self.bitcnt < need {
            let b = *self
                .data
                .get(self.pos)
                .ok_or_else(|| "unexpected end of deflate stream".to_string())?;
            self.pos += 1;
            self.bitbuf |= (b as u32) << self.bitcnt;
            self.bitcnt += 8;
        }
        let val = if need == 0 {
            0
        } else {
            self.bitbuf & ((1u32 << need) - 1)
        };
        self.bitbuf >>= need;
        self.bitcnt -= need;
        Ok(val)
    }

    fn align_byte(&mut self) {
        self.bitbuf = 0;
        self.bitcnt = 0;
    }

    fn read_exact_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        self.align_byte();
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "stored block length overflow".to_string())?;
        if end > self.data.len() {
            return Err("truncated deflate stored block".to_string());
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

struct HuffmanTree {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl HuffmanTree {
    fn build(lengths: &[u8]) -> Result<Self, String> {
        let mut count = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err("huffman code length exceeds 15".to_string());
            }
            count[len as usize] += 1;
        }
        if count[0] as usize == lengths.len() {
            return Ok(Self {
                count,
                symbol: Vec::new(),
            });
        }
        let mut left: i32 = 1;
        for &c in &count[1..=15] {
            left <<= 1;
            left -= c as i32;
            if left < 0 {
                return Err("oversubscribed deflate huffman tree".to_string());
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let slot = offs[len as usize] as usize;
                symbol[slot] = sym as u16;
                offs[len as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=15 {
            code |= reader.bits(1)? as i32;
            let count = self.count[len] as i32;
            if code - count < first {
                let idx = (index + (code - first)) as usize;
                return self
                    .symbol
                    .get(idx)
                    .copied()
                    .ok_or_else(|| "invalid huffman symbol index".to_string());
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err("invalid huffman code sequence".to_string())
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), String> {
    let mut lit_len = [0u8; 288];
    lit_len[..144].fill(8);
    lit_len[144..256].fill(9);
    lit_len[256..280].fill(7);
    lit_len[280..288].fill(8);
    let dist = [5u8; 32];
    Ok((HuffmanTree::build(&lit_len)?, HuffmanTree::build(&dist)?))
}

fn dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), String> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let nlen = reader.bits(5)? as usize + 257;
    let ndist = reader.bits(5)? as usize + 1;
    let ncode = reader.bits(4)? as usize + 4;
    if nlen > 286 || ndist > 30 {
        return Err("invalid dynamic huffman table sizes".to_string());
    }
    let mut lengths = [0u8; 316];
    for idx in 0..ncode {
        lengths[ORDER[idx]] = reader.bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::build(&lengths[..19])?;

    let total = nlen + ndist;
    let mut idx = 0usize;
    while idx < total {
        let sym = cl_tree.decode(reader)?;
        if sym < 16 {
            lengths[idx] = sym as u8;
            idx += 1;
        } else {
            let (rep_val, count) = match sym {
                16 => {
                    if idx == 0 {
                        return Err("invalid repeat-prev code length".to_string());
                    }
                    (lengths[idx - 1], 3 + reader.bits(2)? as usize)
                }
                17 => (0u8, 3 + reader.bits(3)? as usize),
                18 => (0u8, 11 + reader.bits(7)? as usize),
                _ => return Err("unexpected code-length symbol".to_string()),
            };
            if idx + count > total {
                return Err("code-length run exceeds table".to_string());
            }
            lengths[idx..idx + count].fill(rep_val);
            idx += count;
        }
    }
    if lengths[256] == 0 {
        return Err("missing end-of-block symbol in dynamic huffman".to_string());
    }
    Ok((
        HuffmanTree::build(&lengths[..nlen])?,
        HuffmanTree::build(&lengths[nlen..total])?,
    ))
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    lit_tree: &HuffmanTree,
    dist_tree: &HuffmanTree,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), String> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        let sym = lit_tree.decode(reader)?;
        if sym < 256 {
            if out.len() >= max_out {
                return Err("decompressed zlib payload exceeds maximum size".to_string());
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let lidx = (sym as usize).saturating_sub(257);
            if lidx >= LEN_BASE.len() {
                return Err("invalid deflate length symbol".to_string());
            }
            let length = LEN_BASE[lidx] as usize + reader.bits(LEN_EXTRA[lidx])? as usize;
            let dsym = dist_tree.decode(reader)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err("invalid deflate distance symbol".to_string());
            }
            let dist = DIST_BASE[dsym] as usize + reader.bits(DIST_EXTRA[dsym])? as usize;
            if dist == 0 || dist > out.len() {
                return Err("deflate backreference precedes output start".to_string());
            }
            if out.len().saturating_add(length) > max_out {
                return Err("decompressed zlib payload exceeds maximum size".to_string());
            }
            for _ in 0..length {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
}

/// Pure-Rust bounded RFC 1950/1951 zlib decompressor with strict output cap and Adler-32 check.
pub fn decompress_zlib_bounded(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if input.len() < 7 {
        return Err("truncated zlib stream".to_string());
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
        return Err("unsupported zlib compression method/window".to_string());
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return Err("invalid zlib header checksum".to_string());
    }
    if (flg & 0x20) != 0 {
        return Err("preset zlib dictionaries are not supported".to_string());
    }

    let deflate_and_trailer = &input[2..];
    if deflate_and_trailer.len() < 4 {
        return Err("missing zlib trailer".to_string());
    }
    let deflate_end = deflate_and_trailer.len() - 4;
    let mut reader = BitReader::new(&deflate_and_trailer[..deflate_end]);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.bits(1)?;
        let btype = reader.bits(2)?;
        match btype {
            0 => {
                let hdr = reader.read_exact_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err("corrupt deflate stored block length".to_string());
                }
                let len_usize = len as usize;
                if out.len().saturating_add(len_usize) > max_out {
                    return Err("decompressed zlib payload exceeds maximum size".to_string());
                }
                let bytes = reader.read_exact_bytes(len_usize)?;
                out.extend_from_slice(bytes);
            }
            1 => {
                let (lt, dt) = fixed_trees()?;
                decode_huffman_block(&mut reader, &lt, &dt, &mut out, max_out)?;
            }
            2 => {
                let (lt, dt) = dynamic_trees(&mut reader)?;
                decode_huffman_block(&mut reader, &lt, &dt, &mut out, max_out)?;
            }
            _ => return Err("reserved deflate block type 3".to_string()),
        }
        if bfinal == 1 {
            break;
        }
    }

    reader.align_byte();
    if reader.pos != deflate_end {
        return Err("trailing bytes before zlib Adler-32 trailer".to_string());
    }
    let expected_adler = u32::from_be_bytes([
        deflate_and_trailer[deflate_end],
        deflate_and_trailer[deflate_end + 1],
        deflate_and_trailer[deflate_end + 2],
        deflate_and_trailer[deflate_end + 3],
    ]);
    if adler32(&out) != expected_adler {
        return Err("zlib Adler-32 checksum mismatch".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_ca::{
        generate_csr_and_key, now_unix, rustls_certificates, rustls_private_key, verify_csr_pem,
    };
    use crate::agent_receiver::{
        serve_receiver_tls, RegisterExistingResponse, RenewCertificateResponse,
    };
    use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
    use rustls::server::{ResolvesServerCertUsingSni, WebPkiClientVerifier};
    use rustls::sign::CertifiedKey;
    use rustls::ServerConfig;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// Mirror of `cmkagent-rust`'s `CnNoUuidClientVerifier` to test genuine mutual TLS acceptance/rejection.
    #[derive(Debug)]
    struct TestAgentClientVerifier {
        provider: Arc<CryptoProvider>,
        inner: Arc<dyn ClientCertVerifier>,
    }

    impl TestAgentClientVerifier {
        fn new(ca_pem: &str) -> Self {
            let provider = ensure_crypto_provider();
            let mut roots = rustls::RootCertStore::empty();
            for der in crate::agent_ca::decode_pem_blocks(ca_pem, "CERTIFICATE").unwrap() {
                roots.add(CertificateDer::from(der)).unwrap();
            }
            let inner =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .unwrap();
            Self { provider, inner }
        }
    }

    impl ClientCertVerifier for TestAgentClientVerifier {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            self.inner.root_hint_subjects()
        }
        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<ClientCertVerified, RustlsError> {
            let cn = extract_single_cn(end_entity.as_ref()).map_err(RustlsError::General)?;
            if is_valid_uuid(&cn) {
                return Err(RustlsError::General("client CN cannot be a UUID".into()));
            }
            self.inner
                .verify_client_cert(end_entity, intermediates, now)
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn build_simulated_cmkagent_server(
        agent_uuid: &str,
        agent_cert_pem: &str,
        agent_key_pem: &str,
        trusted_ca_pem: &str,
    ) -> Arc<ServerConfig> {
        let provider = ensure_crypto_provider();
        let verifier = Arc::new(TestAgentClientVerifier::new(trusted_ca_pem));
        let mut sni = ResolvesServerCertUsingSni::new();
        let certs = rustls_certificates(agent_cert_pem).unwrap();
        let key = rustls_private_key(agent_key_pem).unwrap();
        let signing_key = provider.key_provider.load_private_key(key).unwrap();
        sni.add(
            &agent_uuid.to_ascii_lowercase(),
            CertifiedKey::new(certs, signing_key),
        )
        .unwrap();
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::new(sni)),
        )
    }

    #[test]
    fn zlib_bounded_decoder_handles_dynamic_huffman_and_rejects_bombs() {
        let raw = b"<<<check_mk>>>\n<<<uptime>>>\n10.0 5.0\n";
        let stored_framed = encode_tls_payload_zlib_stored(raw);
        assert_eq!(decode_tls_payload(&stored_framed, 4096).unwrap(), raw);
        assert!(decode_tls_payload(&stored_framed, 10).is_err());

        // Real dynamic-Huffman zlib vector (deflated by standard zlib level 6)
        let dyn_zlib: [u8; 157] = [
            120, 156, 109, 141, 77, 11, 130, 48, 28, 135, 239, 251, 20, 255, 75, 80, 135, 198, 52,
            133, 154, 75, 80, 11, 58, 244, 6, 82, 87, 25, 58, 106, 184, 23, 113, 19, 191, 126, 204,
            115, 167, 31, 60, 15, 60, 63, 198, 88, 251, 21, 109, 223, 232, 62, 207, 115, 244, 22,
            163, 147, 214, 80, 40, 62, 194, 64, 121, 171, 129, 66, 132, 9, 142, 81, 0, 254, 81, 83,
            152, 165, 233, 236, 236, 208, 197, 58, 111, 184, 22, 20, 174, 69, 185, 189, 63, 78,
            103, 196, 24, 155, 6, 47, 181, 8, 169, 40, 222, 37, 56, 13, 76, 217, 150, 43, 234, 196,
            176, 38, 155, 96, 8, 84, 207, 87, 83, 133, 91, 152, 188, 84, 199, 36, 198, 233, 42,
            219, 147, 236, 176, 40, 80, 150, 119, 176, 64, 48, 118, 212, 92, 253, 29, 244, 3, 209,
            211, 56, 181,
        ];
        let mut dyn_framed = vec![0x00, 0x00, 0x01];
        dyn_framed.extend_from_slice(&dyn_zlib);
        let decoded = decode_tls_payload(&dyn_framed, 4096).unwrap();
        let expected_dyn = "<<<check_mk>>>\nVersion: Agen BMS : 1.0.2\nAgentOS: windows\nHostname: LAB-NODE\n<<<uptime>>>\n1234.5\n<<<local:sep(0)>>>\n0 CPU_Check util=42.5%;80;90 CPU load 42.5% normal normal normal normal\n";
        assert_eq!(std::str::from_utf8(&decoded).unwrap(), expected_dyn);
        assert!(decode_tls_payload(&dyn_framed, 50).is_err());

        // Verify Adler-32 mismatch rejection
        let mut corrupt = stored_framed.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x01;
        assert!(decode_tls_payload(&corrupt, 4096).is_err());

        let empty_framed = encode_tls_payload_zlib_stored(b"");
        assert_eq!(decode_tls_payload(&empty_framed, 64).unwrap(), b"");
    }

    #[tokio::test]
    async fn full_end_to_end_receiver_registration_mtls_pull_renewal_and_negative_gates() {
        let t0 = now_unix();
        let ca = AgentCaState::init_new("AntiHWmonitoring Agent CA", t0).unwrap();
        let st = ReceiverState::new(ca, 0);
        st.add_known_host("lab", "win-01");
        let ott = st
            .mint_token("lab", "win-01", "hwadmin", 600)
            .await
            .unwrap();

        // Start real HTTPS/TLS receiver on ephemeral loopback port (simulates port 8001)
        let recv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let recv_addr = recv_listener.local_addr().unwrap();
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let st_srv = st.clone();
        let recv_task = tokio::spawn(async move {
            serve_receiver_tls(recv_listener, st_srv, shut_rx).await;
        });

        // Perform real TLS registration (TOFU) over port recv_addr using hyper client + tokio_rustls
        let agent_uuid = "cf771eeb-b666-4673-95c9-683960fb2939";
        let (csr_pem, agent_key_pem) = generate_csr_and_key(agent_uuid).unwrap();
        let reg_body = serde_json::json!({
            "uuid": agent_uuid,
            "csr": csr_pem,
            "host_name": "win-01"
        })
        .to_string();

        #[derive(Debug)]
        struct TofuVerifier;
        impl ServerCertVerifier for TofuVerifier {
            fn verify_server_cert(
                &self,
                _e: &CertificateDer<'_>,
                _i: &[CertificateDer<'_>],
                _s: &ServerName<'_>,
                _o: &[u8],
                _n: UnixTime,
            ) -> Result<ServerCertVerified, RustlsError> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                m: &[u8],
                c: &CertificateDer<'_>,
                d: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, RustlsError> {
                verify_tls12_signature(
                    m,
                    c,
                    d,
                    &ensure_crypto_provider().signature_verification_algorithms,
                )
            }
            fn verify_tls13_signature(
                &self,
                m: &[u8],
                c: &CertificateDer<'_>,
                d: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, RustlsError> {
                verify_tls13_signature(
                    m,
                    c,
                    d,
                    &ensure_crypto_provider().signature_verification_algorithms,
                )
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                ensure_crypto_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let tofu_cfg = Arc::new(
            ClientConfig::builder_with_provider(ensure_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TofuVerifier))
                .with_no_client_auth(),
        );
        let tcp = TcpStream::connect(recv_addr).await.unwrap();
        let tls = TlsConnector::from(tofu_cfg)
            .connect(ServerName::try_from("anti-hwmon-receiver").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = hyper::Request::builder()
            .method("POST")
            .uri("/lab/agent-receiver/register_existing_token")
            .header("Host", "anti-hwmon-receiver")
            .header("Authorization", format!("CMK-TOKEN {}", ott.token))
            .header("Content-Type", "application/json")
            .body(http_body_util::Full::new(axum::body::Bytes::from(reg_body)))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        use http_body_util::BodyExt;
        let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let reg_resp: RegisterExistingResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(reg_resp.connection_mode, "pull-agent");

        // Now start a simulated cmkagent-rust listener (wire "16" + mTLS + "\x00\x00\x01" + zlib)
        let pull_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pull_addr = pull_listener.local_addr().unwrap();
        let agent_srv_cfg = build_simulated_cmkagent_server(
            agent_uuid,
            &reg_resp.agent_cert,
            &agent_key_pem,
            &reg_resp.root_cert,
        );
        let agent_payload = concat!(
            "<<<check_mk>>>\n",
            "Version: Agen BMS : 1.0.2\n",
            "AgentOS: windows\n",
            "Hostname: win-01\n",
            "<<<uptime>>>\n",
            "7200.0\n",
            "<<<local:sep(0)>>>\n",
            "0 \"mTLS_Test\" val=12.5;50;80 Secured via mTLS pull\n"
        );
        let encoded_payload = encode_tls_payload_zlib_stored(agent_payload.as_bytes());
        let srv_cfg_clone = agent_srv_cfg.clone();
        let encoded_clone = encoded_payload.clone();
        tokio::spawn(async move {
            let (mut tcp, _) = pull_listener.accept().await.unwrap();
            tcp.write_all(TLS_WIRE_ID).await.unwrap();
            tcp.flush().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(srv_cfg_clone)
                .accept(tcp)
                .await
                .unwrap();
            tls.write_all(&encoded_clone).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let snap = pull_checkmk_mtls("lab", "win-01", &pull_addr.to_string(), &st)
            .await
            .expect("valid mTLS pull must succeed");
        assert!(snap.valid());
        assert_eq!(snap.host, "win-01");
        assert!(snap
            .metrics
            .iter()
            .any(|m| m.id == "mTLS_Test" && m.value == Some(12.5)));

        // Test mTLS renewal over HTTPS on receiver port
        let (csr2, key2) = generate_csr_and_key(agent_uuid).unwrap();
        let mut renew_roots = rustls::RootCertStore::empty();
        for der in crate::agent_ca::decode_pem_blocks(&reg_resp.root_cert, "CERTIFICATE").unwrap() {
            renew_roots.add(CertificateDer::from(der)).unwrap();
        }
        let agent_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(ensure_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(renew_roots)
                .with_client_auth_cert(
                    rustls_certificates(&reg_resp.agent_cert).unwrap(),
                    rustls_private_key(&agent_key_pem).unwrap(),
                )
                .unwrap(),
        );
        let tcp2 = TcpStream::connect(recv_addr).await.unwrap();
        let tls2 = TlsConnector::from(agent_client_cfg)
            .connect(ServerName::try_from("anti-hwmon-receiver").unwrap(), tcp2)
            .await
            .unwrap();
        let (mut sender2, conn2) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls2))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn2.await;
        });
        let renew_body = serde_json::json!({ "csr": csr2 }).to_string();
        let renew_req = hyper::Request::builder()
            .method("POST")
            .uri(format!(
                "/lab/agent-receiver/renew_certificate/{agent_uuid}"
            ))
            .header("Host", "anti-hwmon-receiver")
            .header("Content-Type", "application/json")
            .body(http_body_util::Full::new(axum::body::Bytes::from(
                renew_body,
            )))
            .unwrap();
        let renew_http_resp = sender2.send_request(renew_req).await.unwrap();
        assert_eq!(renew_http_resp.status(), 200);
        let renew_bytes = renew_http_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let renew_parsed: RenewCertificateResponse = serde_json::from_slice(&renew_bytes).unwrap();
        let _ = key2;
        assert!(renew_parsed.agent_cert.contains("BEGIN CERTIFICATE"));

        // Negative 1: Foreign CA agent on port 6556 is REJECTED (no fallback)
        let foreign_ca = AgentCaState::init_new("Rogue External CA", t0).unwrap();
        let foreign_csr = verify_csr_pem(&generate_csr_and_key(agent_uuid).unwrap().0).unwrap();
        let (f_csr_pem, f_key_pem) = generate_csr_and_key(agent_uuid).unwrap();
        let f_signed = foreign_ca
            .sign_agent_csr(&verify_csr_pem(&f_csr_pem).unwrap(), t0, 86_400)
            .unwrap();
        let _ = foreign_csr;
        let foreign_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let foreign_addr = foreign_listener.local_addr().unwrap();
        let foreign_srv_cfg = build_simulated_cmkagent_server(
            agent_uuid,
            &f_signed.cert_pem,
            &f_key_pem,
            &st.ca_snapshot().trusted_roots_pem(t0),
        );
        tokio::spawn(async move {
            let (mut tcp, _) = foreign_listener.accept().await.unwrap();
            let _ = tcp.write_all(TLS_WIRE_ID).await;
            let _ = tcp.flush().await;
            let _ = tokio_rustls::TlsAcceptor::from(foreign_srv_cfg)
                .accept(tcp)
                .await;
        });
        assert!(
            pull_checkmk_mtls("lab", "win-01", &foreign_addr.to_string(), &st)
                .await
                .is_none()
        );

        // Negative 2: Expired agent cert on port 6556 is REJECTED
        let (exp_csr, exp_key) = generate_csr_and_key(agent_uuid).unwrap();
        let exp_signed = st
            .ca_snapshot()
            .sign_agent_csr(&verify_csr_pem(&exp_csr).unwrap(), t0 - 7200, 60)
            .unwrap();
        let exp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exp_addr = exp_listener.local_addr().unwrap();
        let exp_srv_cfg = build_simulated_cmkagent_server(
            agent_uuid,
            &exp_signed.cert_pem,
            &exp_key,
            &st.ca_snapshot().trusted_roots_pem(t0),
        );
        tokio::spawn(async move {
            let (mut tcp, _) = exp_listener.accept().await.unwrap();
            let _ = tcp.write_all(TLS_WIRE_ID).await;
            let _ = tcp.flush().await;
            let _ = tokio_rustls::TlsAcceptor::from(exp_srv_cfg)
                .accept(tcp)
                .await;
        });
        assert!(
            pull_checkmk_mtls("lab", "win-01", &exp_addr.to_string(), &st)
                .await
                .is_none()
        );

        // Negative 3: Plain TCP response on an mTLS target is REJECTED (NO plain fallback)
        let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();
        let plain_copy = agent_payload.to_string();
        tokio::spawn(async move {
            let (mut tcp, _) = plain_listener.accept().await.unwrap();
            let _ = tcp.write_all(plain_copy.as_bytes()).await;
            let _ = tcp.shutdown().await;
        });
        assert!(
            pull_checkmk_mtls("lab", "win-01", &plain_addr.to_string(), &st)
                .await
                .is_none()
        );

        // Test CA rotation overlap: existing agent keeps pulling cleanly via trusted previous CA,
        // and explicit #<uuid> endpoint syntax parses accurately.
        assert_eq!(
            parse_mtls_endpoint(&format!("{pull_addr}#{agent_uuid}")),
            Some((pull_addr.to_string().as_str(), Some(agent_uuid)))
        );
        assert!(parse_mtls_endpoint("127.0.0.1:6556#not-a-uuid").is_none());
        st.rotate_ca(86_400).await.unwrap();
        let rot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rot_addr = rot_listener.local_addr().unwrap();
        let rot_srv_cfg = build_simulated_cmkagent_server(
            agent_uuid,
            &reg_resp.agent_cert,
            &agent_key_pem,
            &st.ca_snapshot().trusted_roots_pem(t0),
        );
        tokio::spawn(async move {
            let (mut tcp, _) = rot_listener.accept().await.unwrap();
            tcp.write_all(TLS_WIRE_ID).await.unwrap();
            tcp.flush().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(rot_srv_cfg)
                .accept(tcp)
                .await
                .unwrap();
            tls.write_all(&encoded_payload).await.unwrap();
            tls.shutdown().await.unwrap();
        });
        assert!(
            pull_checkmk_mtls("lab", "win-01", &format!("{rot_addr}#{agent_uuid}"), &st)
                .await
                .is_some()
        );

        // Cleanup background task
        let _ = shut_tx.send(true);
        let _ = recv_task.await;
    }
}
