//! Independent mTLS Agent Receiver & Registration Store (Stage C).
//!
//! Serves Checkmk-compatible agent registration and certificate renewal routes
//! on a configurable bind address (`AGENT_RECEIVER_BIND`, e.g. `0.0.0.0:8001`),
//! isolated from Caddy HTTPS and external Checkmk CAs.

use crate::agent_ca::{
    ensure_crypto_provider, extract_single_cn, is_valid_uuid, now_unix, rustls_certificates,
    rustls_private_key, verify_csr_pem, AgentCaState, CaRecord, EncryptedCaBackup,
    DEFAULT_LEAF_VALIDITY_SECS, DEFAULT_ROTATION_OVERLAP_SECS,
};
use crate::auth_local::{const_eq, hex_encode, sha256, verify_password};
use axum::extract::{Extension, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::server::WebPkiClientVerifier;
use rustls::ServerConfig;
use rustmon::valid_id;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub const DEFAULT_RECEIVER_PORT: u16 = 8001;
pub const DEFAULT_TOKEN_TTL_SECS: i64 = 900;

#[derive(Debug, Clone)]
pub struct VerifiedPeerCn(pub Option<String>);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenEntry {
    pub token_hash: String,
    pub site: String,
    pub host: String,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub used_uuid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationRecord {
    pub uuid: String,
    pub site: String,
    pub host: String,
    pub endpoint: String,
    pub connection_mode: String,
    pub cert_serial: String,
    pub cert_sha256: String,
    pub cert_pem: String,
    pub ca_id: String,
    pub registered_by: String,
    pub not_before: i64,
    pub not_after: i64,
    pub revoked_at: Option<i64>,
    pub revoked_by: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterExistingBody {
    pub uuid: String,
    pub csr: String,
    pub host_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterExistingResponse {
    pub root_cert: String,
    pub agent_cert: String,
    pub connection_mode: String,
}

#[derive(Debug, Deserialize)]
pub struct RenewCertificateBody {
    pub csr: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RenewCertificateResponse {
    pub agent_cert: String,
}

#[derive(Debug, Serialize)]
pub struct MintedTokenResponse {
    pub token: String,
    pub site: String,
    pub host: String,
    pub expires_at: i64,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    detail: String,
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { detail: msg.into() })).into_response()
}

pub struct ReceiverState {
    ca: RwLock<AgentCaState>,
    tokens: Mutex<HashMap<String, TokenEntry>>,
    registrations: RwLock<HashMap<String, RegistrationRecord>>,
    active_by_host: RwLock<HashMap<(String, String), String>>,
    known_hosts: RwLock<Option<HashSet<(String, String)>>>,
    admin_basic: RwLock<Option<(String, String)>>,
    ca_dir: Option<PathBuf>,
    receiver_port: AtomicU16,
    time_offset_secs: AtomicI64,
    db_client: Option<Arc<tokio_postgres::Client>>,
    ca_master_key: [u8; 32],
}

impl ReceiverState {
    /// Creates an isolated receiver state for unit/integration tests or ephemeral operation.
    #[cfg(test)]
    pub fn new(ca: AgentCaState, receiver_port: u16) -> Arc<Self> {
        let mut master_key = [0u8; 32];
        let _ = SystemRandom::new().fill(&mut master_key);
        Arc::new(Self {
            ca: RwLock::new(ca),
            tokens: Mutex::new(HashMap::new()),
            registrations: RwLock::new(HashMap::new()),
            active_by_host: RwLock::new(HashMap::new()),
            known_hosts: RwLock::new(None),
            admin_basic: RwLock::new(None),
            ca_dir: None,
            receiver_port: AtomicU16::new(receiver_port),
            time_offset_secs: AtomicI64::new(0),
            db_client: None,
            ca_master_key: master_key,
        })
    }

    /// Initializes persistent CA + database state from environment variables and PostgreSQL.
    pub async fn init_persistent(
        db_client: Option<Arc<tokio_postgres::Client>>,
        admin_user: String,
        admin_secret: String,
        configured_port: u16,
        seed_ca_if_empty: bool,
    ) -> Arc<Self> {
        let ca_dir = std::env::var("AGENT_CA_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let master_key = resolve_master_key(ca_dir.as_deref());
        let ca = if let Some(ref dir) = ca_dir {
            AgentCaState::load_or_init_dir(dir, "AntiHWmonitoring Agent CA")
                .unwrap_or_else(|e| panic!("failed initializing Agent CA dir: {e}"))
        } else {
            AgentCaState::init_new("AntiHWmonitoring Agent CA", now_unix())
                .unwrap_or_else(|e| panic!("failed initializing ephemeral Agent CA: {e}"))
        };
        let state = Arc::new(Self {
            ca: RwLock::new(ca),
            tokens: Mutex::new(HashMap::new()),
            registrations: RwLock::new(HashMap::new()),
            active_by_host: RwLock::new(HashMap::new()),
            known_hosts: RwLock::new(None),
            admin_basic: RwLock::new(Some((admin_user, admin_secret))),
            ca_dir,
            receiver_port: AtomicU16::new(configured_port),
            time_offset_secs: AtomicI64::new(0),
            db_client,
            ca_master_key: master_key,
        });
        if let Err(err) = state.sync_from_db(seed_ca_if_empty).await {
            rustmon::log_event("WARN", "agent_receiver", &format!("db sync note: {err}"));
        }
        state
    }

    pub fn current_unix(&self) -> i64 {
        now_unix().saturating_add(self.time_offset_secs.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub fn advance_clock(&self, delta_secs: i64) {
        self.time_offset_secs
            .fetch_add(delta_secs, Ordering::Relaxed);
    }

    pub fn set_receiver_port(&self, port: u16) {
        self.receiver_port.store(port, Ordering::Relaxed);
    }

    pub fn receiver_port(&self) -> u16 {
        self.receiver_port.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_admin_basic(&self, user: impl Into<String>, secret: impl Into<String>) {
        if let Ok(mut g) = self.admin_basic.write() {
            *g = Some((user.into(), secret.into()));
        }
    }

    #[cfg(test)]
    pub fn set_known_hosts(&self, hosts: Option<HashSet<(String, String)>>) {
        if let Ok(mut g) = self.known_hosts.write() {
            *g = hosts;
        }
    }

    #[cfg(test)]
    pub fn add_known_host(&self, site: impl Into<String>, host: impl Into<String>) {
        if let Ok(mut g) = self.known_hosts.write() {
            let set = g.get_or_insert_with(HashSet::new);
            set.insert((site.into(), host.into()));
        }
    }

    pub fn ca_snapshot(&self) -> AgentCaState {
        self.ca.read().expect("ca lock").clone()
    }

    /// Looks up the active registered mTLS agent UUID for `(site, host)`.
    pub fn active_uuid_for_host(&self, site: &str, host: &str) -> Option<String> {
        let host_map = self.active_by_host.read().ok()?;
        host_map.get(&(site.to_string(), host.to_string())).cloned()
    }

    pub fn registration_by_uuid(&self, uuid: &str) -> Option<RegistrationRecord> {
        let norm = uuid.trim().to_ascii_lowercase();
        let regs = self.registrations.read().ok()?;
        regs.get(&norm).cloned()
    }

    pub fn list_registrations(&self) -> Vec<RegistrationRecord> {
        let Ok(regs) = self.registrations.read() else {
            return Vec::new();
        };
        let mut out: Vec<RegistrationRecord> = regs.values().cloned().collect();
        out.sort_by(|a, b| a.site.cmp(&b.site).then_with(|| a.host.cmp(&b.host)));
        out
    }

    /// Rotates the active Agent CA while preserving trust for previous CA during `overlap_secs`.
    pub async fn rotate_ca(&self, overlap_secs: i64) -> Result<AgentCaState, String> {
        let updated = {
            let mut guard = self.ca.write().map_err(|_| "ca lock poisoned")?;
            let at = self.current_unix();
            guard.rotate("AntiHWmonitoring Agent CA", at, overlap_secs)?;
            if let Some(ref dir) = self.ca_dir {
                guard.save_to_dir(dir)?;
            }
            guard.clone()
        };
        self.persist_ca_to_db(&updated).await;
        Ok(updated)
    }

    pub fn export_ca_backup(&self, passphrase: &str) -> Result<EncryptedCaBackup, String> {
        let guard = self.ca.read().map_err(|_| "ca lock poisoned")?;
        guard.export_encrypted_backup(passphrase)
    }

    pub async fn restore_ca_backup(
        &self,
        passphrase: &str,
        backup: &EncryptedCaBackup,
    ) -> Result<AgentCaState, String> {
        let restored = AgentCaState::import_encrypted_backup(passphrase, backup)?;
        {
            let mut guard = self.ca.write().map_err(|_| "ca lock poisoned")?;
            if let Some(ref dir) = self.ca_dir {
                restored.save_to_dir(dir)?;
            }
            *guard = restored.clone();
        }
        self.persist_ca_to_db(&restored).await;
        Ok(restored)
    }

    /// Issues a single-use registration token scoped strictly to `(site, host)`.
    pub async fn mint_token(
        &self,
        site: &str,
        host: &str,
        created_by: &str,
        ttl_secs: i64,
    ) -> Result<MintedTokenResponse, String> {
        if !valid_id(site) || !valid_id(host) {
            return Err("invalid site or host identifier".to_string());
        }
        let ttl = ttl_secs.clamp(60, 86_400);
        let mut raw_bytes = [0u8; 24];
        SystemRandom::new()
            .fill(&mut raw_bytes)
            .map_err(|_| "rng failed minting token".to_string())?;
        let token = hex_encode(&raw_bytes);
        let token_hash = hex_encode(&sha256(token.as_bytes()));
        let created_at = self.current_unix();
        let expires_at = created_at.saturating_add(ttl);
        let entry = TokenEntry {
            token_hash: token_hash.clone(),
            site: site.to_string(),
            host: host.to_string(),
            created_by: created_by.to_string(),
            created_at,
            expires_at,
            used_at: None,
            used_uuid: None,
        };
        {
            let mut guard = self.tokens.lock().map_err(|_| "token lock poisoned")?;
            guard.insert(token_hash.clone(), entry);
        }
        if let Some(ref db) = self.db_client {
            if let Err(err) = db
                .execute(
                    "INSERT INTO agent_registration_tokens(token_hash, site, host, created_by, expires_at) \
                     VALUES ($1, $2, $3, $4, now() + ($5 * interval '1 second'))",
                    &[&token_hash, &site, &host, &created_by, &(ttl as f64)],
                )
                .await
            {
                rustmon::log_event("WARN", "agent_receiver", &format!("token db insert failed: {err}"));
            }
        }
        Ok(MintedTokenResponse {
            token,
            site: site.to_string(),
            host: host.to_string(),
            expires_at,
        })
    }

    /// Revokes a registered agent UUID so renewals and active pulls stop trusting it.
    pub async fn revoke_registration(&self, uuid: &str, actor: &str) -> Result<bool, String> {
        let norm = uuid.trim().to_ascii_lowercase();
        let now = self.current_unix();
        let mut found = false;
        if let (Ok(mut regs), Ok(mut by_host)) =
            (self.registrations.write(), self.active_by_host.write())
        {
            if let Some(rec) = regs.get_mut(&norm) {
                rec.revoked_at = Some(now);
                rec.revoked_by = Some(actor.to_string());
                by_host.remove(&(rec.site.clone(), rec.host.clone()));
                found = true;
            }
        }
        if let Some(ref db) = self.db_client {
            let rows = db
                .execute(
                    "UPDATE agent_mtls_registrations SET revoked_at=now(), revoked_by=$2, updated_at=now() \
                     WHERE uuid=$1 AND revoked_at IS NULL",
                    &[&norm, &actor],
                )
                .await
                .map_err(|e| format!("db revoke failed: {e}"))?;
            if rows > 0 {
                found = true;
            }
        }
        Ok(found)
    }

    /// Builds a `rustls::ServerConfig` for port 8001 supporting both initial TLS TOFU registration
    /// and optional verified mTLS client certificates (required by `/renew_certificate/{uuid}`).
    pub fn build_receiver_tls_config(&self) -> Result<Arc<ServerConfig>, String> {
        let provider = ensure_crypto_provider();
        let snap = self.ca_snapshot();
        let roots = snap.root_cert_store(self.current_unix())?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .allow_unauthenticated()
                .build()
                .map_err(|e| format!("failed building receiver client verifier: {e}"))?;
        let certs = rustls_certificates(&snap.receiver_identity.cert_pem)?;
        let key = rustls_private_key(&snap.receiver_identity.key_pkcs8_pem)?;
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls protocol error: {e}"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| format!("failed setting receiver TLS cert: {e}"))?;
        Ok(Arc::new(cfg))
    }

    async fn host_exists(&self, site: &str, host: &str) -> Result<bool, StatusCode> {
        if let Some(ref db) = self.db_client {
            let row = db
                .query_opt(
                    "SELECT 1 FROM monitored_hosts WHERE site=$1 AND host=$2",
                    &[&site, &host],
                )
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            return Ok(row.is_some());
        }
        if let Ok(guard) = self.known_hosts.read() {
            if let Some(set) = guard.as_ref() {
                return Ok(set.contains(&(site.to_string(), host.to_string())));
            }
        }
        Ok(true)
    }

    fn check_token_candidate(
        &self,
        raw_token: &str,
        site: &str,
        host: &str,
    ) -> std::result::Result<(String, String), Response> {
        let token = raw_token.trim();
        if token.is_empty() {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "empty registration token",
            ));
        }
        let token_hash = hex_encode(&sha256(token.as_bytes()));
        let now = self.current_unix();

        let guard = self
            .tokens
            .lock()
            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "token store lock error"))?;
        let Some(entry) = guard.get(&token_hash) else {
            return Err(api_error(
                StatusCode::UNAUTHORIZED,
                "unknown registration token",
            ));
        };
        if entry.used_at.is_some() {
            return Err(api_error(
                StatusCode::CONFLICT,
                "registration token already consumed (replay rejected)",
            ));
        }
        if now >= entry.expires_at {
            return Err(api_error(StatusCode::GONE, "registration token expired"));
        }
        if entry.site != site || entry.host != host {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "registration token does not match site/host identity",
            ));
        }
        Ok((token_hash, entry.created_by.clone()))
    }

    async fn consume_token_atomic(
        &self,
        token_hash: &str,
        site: &str,
        host: &str,
        uuid: &str,
    ) -> std::result::Result<String, Response> {
        let now = self.current_unix();
        let created_by = {
            let mut guard = self.tokens.lock().map_err(|_| {
                api_error(StatusCode::INTERNAL_SERVER_ERROR, "token store lock error")
            })?;
            let Some(entry) = guard.get_mut(token_hash) else {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "unknown registration token",
                ));
            };
            if entry.used_at.is_some() {
                return Err(api_error(
                    StatusCode::CONFLICT,
                    "registration token already consumed (replay rejected)",
                ));
            }
            if now >= entry.expires_at {
                return Err(api_error(StatusCode::GONE, "registration token expired"));
            }
            if entry.site != site || entry.host != host {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "registration token does not match site/host identity",
                ));
            }
            entry.used_at = Some(now);
            entry.used_uuid = Some(uuid.to_string());
            entry.created_by.clone()
        };

        if let Some(ref db) = self.db_client {
            let res = db
                .execute(
                    "UPDATE agent_registration_tokens SET used_at=now(), used_uuid=$2 \
                     WHERE token_hash=$1 AND site=$3 AND host=$4 AND used_at IS NULL AND expires_at > now()",
                    &[&token_hash, &uuid, &site, &host],
                )
                .await;
            match res {
                Ok(0) => {
                    return Err(api_error(
                        StatusCode::CONFLICT,
                        "registration token rejected in persistent store",
                    ));
                }
                Err(_) => {
                    return Err(api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "database unavailable verifying registration token",
                    ));
                }
                Ok(_) => {}
            }
        }

        Ok(format!("token:{created_by}"))
    }

    async fn sync_from_db(&self, seed_ca_if_empty: bool) -> Result<(), String> {
        let Some(ref db) = self.db_client else {
            return Ok(());
        };
        if let Ok(rows) = db
            .query(
                "SELECT ca_id, generation, subject_cn, cert_pem, key_enc, is_active, \
                 EXTRACT(EPOCH FROM created_at)::bigint, \
                 EXTRACT(EPOCH FROM trusted_until)::bigint \
                 FROM agent_ca_state ORDER BY generation ASC",
                &[],
            )
            .await
        {
            if !rows.is_empty() {
                let mut active: Option<CaRecord> = None;
                let mut previous = Vec::new();
                for row in rows {
                    let ca_id: String = row.get(0);
                    let generation = row.get::<_, i32>(1) as u32;
                    let subject_cn: String = row.get(2);
                    let cert_pem: String = row.get(3);
                    let key_enc: String = row.get(4);
                    let is_active: bool = row.get(5);
                    let nb: i64 = row.get(6);
                    let trusted_until: Option<i64> = row.get(7);
                    let Ok(key_pkcs8_pem) = decrypt_db_secret(&self.ca_master_key, &key_enc) else {
                        continue;
                    };
                    let der = crate::agent_ca::decode_single_pem(&cert_pem, "CERTIFICATE")
                        .unwrap_or_default();
                    let rec = CaRecordSync {
                        ca_id,
                        generation,
                        subject_cn,
                        cert_pem,
                        key_pkcs8_pem,
                        sha256_hex: hex_encode(&sha256(&der)),
                        not_before: nb,
                        not_after: nb + crate::agent_ca::DEFAULT_CA_VALIDITY_SECS,
                        trusted_until,
                    };
                    if is_active {
                        active = Some(rec.into_ca_record());
                    } else {
                        previous.push(rec.into_ca_record());
                    }
                }
                if let Some(act) = active {
                    if let Ok(mut guard) = self.ca.write() {
                        guard.active_ca = act;
                        guard.previous_cas = previous;
                    }
                }
            } else if seed_ca_if_empty {
                let snap = self.ca_snapshot();
                self.persist_ca_to_db(&snap).await;
            }
        }

        if let Ok(rows) = db
            .query(
                "SELECT uuid, site, host, endpoint, connection_mode, cert_serial, cert_sha256, \
                 cert_pem, ca_id, registered_by, \
                 EXTRACT(EPOCH FROM not_before)::bigint, \
                 EXTRACT(EPOCH FROM not_after)::bigint, \
                 EXTRACT(EPOCH FROM revoked_at)::bigint, revoked_by \
                 FROM agent_mtls_registrations",
                &[],
            )
            .await
        {
            if let (Ok(mut regs), Ok(mut by_host)) =
                (self.registrations.write(), self.active_by_host.write())
            {
                for row in rows {
                    let rec = RegistrationRecord {
                        uuid: row.get(0),
                        site: row.get(1),
                        host: row.get(2),
                        endpoint: row.get(3),
                        connection_mode: row.get(4),
                        cert_serial: row.get(5),
                        cert_sha256: row.get(6),
                        cert_pem: row.get(7),
                        ca_id: row.get(8),
                        registered_by: row.get(9),
                        not_before: row.get(10),
                        not_after: row.get(11),
                        revoked_at: row.get(12),
                        revoked_by: row.get(13),
                    };
                    if rec.revoked_at.is_none() {
                        by_host.insert((rec.site.clone(), rec.host.clone()), rec.uuid.clone());
                    }
                    regs.insert(rec.uuid.clone(), rec);
                }
            }
        }
        Ok(())
    }

    async fn persist_ca_to_db(&self, ca: &AgentCaState) {
        let Some(ref db) = self.db_client else {
            return;
        };
        if let Err(err) = db
            .execute(
                "UPDATE agent_ca_state SET is_active=false WHERE is_active",
                &[],
            )
            .await
        {
            rustmon::log_event(
                "WARN",
                "agent_receiver",
                &format!("ca deactivate note: {err}"),
            );
        }
        let Ok(enc_active) = encrypt_db_secret(&self.ca_master_key, &ca.active_ca.key_pkcs8_pem)
        else {
            return;
        };
        let _ = db
            .execute(
                "INSERT INTO agent_ca_state(ca_id, generation, subject_cn, cert_pem, key_enc, is_active, trusted_until) \
                 VALUES ($1, $2, $3, $4, $5, true, NULL) \
                 ON CONFLICT (ca_id) DO UPDATE SET is_active=true, cert_pem=EXCLUDED.cert_pem, key_enc=EXCLUDED.key_enc, trusted_until=NULL",
                &[
                    &ca.active_ca.ca_id,
                    &(ca.active_ca.generation as i32),
                    &ca.active_ca.subject_cn,
                    &ca.active_ca.cert_pem,
                    &enc_active,
                ],
            )
            .await;
        for old in &ca.previous_cas {
            if let Ok(enc_old) = encrypt_db_secret(&self.ca_master_key, &old.key_pkcs8_pem) {
                let until_delta = old
                    .trusted_until
                    .map(|u| (u - self.current_unix()).max(0) as f64)
                    .unwrap_or(0.0);
                let _ = db
                    .execute(
                        "INSERT INTO agent_ca_state(ca_id, generation, subject_cn, cert_pem, key_enc, is_active, trusted_until) \
                         VALUES ($1, $2, $3, $4, $5, false, now() + ($6 * interval '1 second')) \
                         ON CONFLICT (ca_id) DO UPDATE SET is_active=false, trusted_until=EXCLUDED.trusted_until",
                        &[
                            &old.ca_id,
                            &(old.generation as i32),
                            &old.subject_cn,
                            &old.cert_pem,
                            &enc_old,
                            &until_delta,
                        ],
                    )
                    .await;
            }
        }
    }

    async fn persist_registration_to_db(&self, rec: &RegistrationRecord) -> Result<(), String> {
        let Some(ref db) = self.db_client else {
            return Ok(());
        };
        let nb_delta = (rec.not_before - now_unix()) as f64;
        let na_delta = (rec.not_after - now_unix()) as f64;
        db
            .execute(
                "INSERT INTO agent_mtls_registrations \
                 (uuid, site, host, endpoint, connection_mode, cert_serial, cert_sha256, cert_pem, ca_id, registered_by, not_before, not_after, revoked_at, revoked_by, updated_at) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, now() + ($11 * interval '1 second'), now() + ($12 * interval '1 second'), NULL, NULL, now()) \
                 ON CONFLICT (uuid) DO UPDATE SET \
                 cert_serial=EXCLUDED.cert_serial, cert_sha256=EXCLUDED.cert_sha256, cert_pem=EXCLUDED.cert_pem, \
                 ca_id=EXCLUDED.ca_id, not_before=EXCLUDED.not_before, not_after=EXCLUDED.not_after, updated_at=now()",
                &[
                    &rec.uuid,
                    &rec.site,
                    &rec.host,
                    &rec.endpoint,
                    &rec.connection_mode,
                    &rec.cert_serial,
                    &rec.cert_sha256,
                    &rec.cert_pem,
                    &rec.ca_id,
                    &rec.registered_by,
                    &nb_delta,
                    &na_delta,
                ],
            )
            .await
            .map_err(|e| format!("db save registration failed: {e}"))?;
        Ok(())
    }
}

struct CaRecordSync {
    ca_id: String,
    generation: u32,
    subject_cn: String,
    cert_pem: String,
    key_pkcs8_pem: String,
    sha256_hex: String,
    not_before: i64,
    not_after: i64,
    trusted_until: Option<i64>,
}

impl CaRecordSync {
    fn into_ca_record(self) -> crate::agent_ca::CaRecord {
        crate::agent_ca::CaRecord {
            ca_id: self.ca_id,
            generation: self.generation,
            subject_cn: self.subject_cn,
            cert_pem: self.cert_pem,
            key_pkcs8_pem: self.key_pkcs8_pem,
            sha256_hex: self.sha256_hex,
            not_before: self.not_before,
            not_after: self.not_after,
            trusted_until: self.trusted_until,
        }
    }
}

fn resolve_master_key(ca_dir: Option<&std::path::Path>) -> [u8; 32] {
    if let Ok(raw) = std::env::var("AGENT_CA_MASTER_KEY") {
        if raw.trim().len() >= 16 {
            return sha256(raw.trim().as_bytes());
        }
    }
    if let Some(dir) = ca_dir {
        let key_path = dir.join("master.key");
        if let Ok(raw) = std::fs::read(&key_path) {
            if raw.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                return arr;
            }
        }
        let mut generated = [0u8; 32];
        if SystemRandom::new().fill(&mut generated).is_ok() && std::fs::create_dir_all(dir).is_ok()
        {
            let _ = std::fs::write(&key_path, generated);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
        }
        return generated;
    }
    let mut ephemeral = [0u8; 32];
    let _ = SystemRandom::new().fill(&mut ephemeral);
    ephemeral
}

fn encrypt_db_secret(key_bytes: &[u8; 32], plaintext: &str) -> Result<String, String> {
    let mut nonce = [0u8; 12];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "rng failed".to_string())?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| "bad key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut buf = plaintext.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(b"rustmon-ca-db-v1"),
        &mut buf,
    )
    .map_err(|_| "seal failed".to_string())?;
    Ok(format!("enc1:{}:{}", B64.encode(nonce), B64.encode(buf)))
}

fn decrypt_db_secret(key_bytes: &[u8; 32], encoded: &str) -> Result<String, String> {
    let rest = encoded
        .strip_prefix("enc1:")
        .ok_or_else(|| "invalid encrypted secret format".to_string())?;
    let (nonce_b64, ct_b64) = rest
        .split_once(':')
        .ok_or_else(|| "malformed encrypted secret".to_string())?;
    let nonce_vec = B64
        .decode(nonce_b64.as_bytes())
        .map_err(|_| "invalid nonce".to_string())?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "bad nonce length".to_string())?;
    let mut buf = B64
        .decode(ct_b64.as_bytes())
        .map_err(|_| "invalid ciphertext".to_string())?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| "bad key".to_string())?;
    let key = LessSafeKey::new(unbound);
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(b"rustmon-ca-db-v1"),
            &mut buf,
        )
        .map_err(|_| "decrypt failed".to_string())?;
    String::from_utf8(plain.to_vec()).map_err(|_| "non-utf8 key".to_string())
}

fn extract_basic_creds(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?;
    let decoded = B64.decode(b64.trim().as_bytes()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn extract_cmk_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    raw.strip_prefix("CMK-TOKEN ")
        .or_else(|| raw.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub async fn discover_receiver_port(
    Path(site): Path<String>,
    State(state): State<Arc<ReceiverState>>,
) -> Response {
    if !valid_id(&site) {
        return api_error(StatusCode::BAD_REQUEST, "invalid site identifier");
    }
    (StatusCode::OK, state.receiver_port().to_string()).into_response()
}

async fn complete_registration(
    state: &Arc<ReceiverState>,
    site: &str,
    body: &RegisterExistingBody,
    mut actor: String,
    token_to_consume: Option<&str>,
) -> Response {
    if !valid_id(site) || !valid_id(&body.host_name) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid site or host_name identifier",
        );
    }
    let uuid = body.uuid.trim().to_ascii_lowercase();
    if !is_valid_uuid(&uuid) {
        return api_error(StatusCode::BAD_REQUEST, "invalid agent UUID format");
    }
    let verified_csr = match verify_csr_pem(&body.csr) {
        Ok(c) => c,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
    };
    if !verified_csr.common_name.eq_ignore_ascii_case(&uuid) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "CSR CommonName does not match agent uuid",
        );
    }
    let checked_token_hash = if let Some(raw_token) = token_to_consume {
        match state.check_token_candidate(raw_token, site, &body.host_name) {
            Ok((hash, _)) => Some(hash),
            Err(resp) => return resp,
        }
    } else {
        None
    };
    match state.host_exists(site, &body.host_name).await {
        Ok(true) => {}
        Ok(false) => {
            return api_error(
                StatusCode::NOT_FOUND,
                format!(
                    "host '{}' does not exist in site '{}'",
                    body.host_name, site
                ),
            );
        }
        Err(code) => return api_error(code, "failed verifying target host"),
    }

    {
        let Ok(regs) = state.registrations.read() else {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "registry lock poisoned");
        };
        if regs.contains_key(&uuid) {
            return api_error(
                StatusCode::CONFLICT,
                "agent uuid already registered (duplicate rejected)",
            );
        }
        let Ok(by_host) = state.active_by_host.read() else {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "host lock poisoned");
        };
        if by_host.contains_key(&(site.to_string(), body.host_name.clone())) {
            return api_error(
                StatusCode::CONFLICT,
                "host already has an active mTLS registration; revoke before re-registering",
            );
        }
    }

    if let Some(ref hash) = checked_token_hash {
        actor = match state
            .consume_token_atomic(hash, site, &body.host_name, &uuid)
            .await
        {
            Ok(a) => a,
            Err(resp) => return resp,
        };
    }

    let now = state.current_unix();
    let (signed, root_cert) = {
        let Ok(ca) = state.ca.read() else {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "ca lock poisoned");
        };
        let signed = match ca.sign_agent_csr(&verified_csr, now, DEFAULT_LEAF_VALIDITY_SECS) {
            Ok(s) => s,
            Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err),
        };
        let root_cert = ca.trusted_roots_pem(now);
        (signed, root_cert)
    };

    let rec = RegistrationRecord {
        uuid: uuid.clone(),
        site: site.to_string(),
        host: body.host_name.clone(),
        endpoint: String::new(),
        connection_mode: "pull-agent".to_string(),
        cert_serial: signed.serial_hex,
        cert_sha256: signed.sha256_hex,
        cert_pem: signed.cert_pem.clone(),
        ca_id: signed.ca_id,
        registered_by: actor,
        not_before: signed.not_before,
        not_after: signed.not_after,
        revoked_at: None,
        revoked_by: None,
    };

    if let Err(err) = state.persist_registration_to_db(&rec).await {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, err);
    }

    if let (Ok(mut regs), Ok(mut by_host)) =
        (state.registrations.write(), state.active_by_host.write())
    {
        by_host.insert((site.to_string(), body.host_name.clone()), uuid.clone());
        regs.insert(uuid, rec);
    }

    (
        StatusCode::OK,
        Json(RegisterExistingResponse {
            root_cert,
            agent_cert: signed.cert_pem,
            connection_mode: "pull-agent".to_string(),
        }),
    )
        .into_response()
}

pub async fn register_existing_basic(
    Path(site): Path<String>,
    State(state): State<Arc<ReceiverState>>,
    headers: HeaderMap,
    Json(body): Json<RegisterExistingBody>,
) -> Response {
    let Some((user, pass)) = extract_basic_creds(&headers) else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "missing or invalid Basic authorization",
        );
    };
    let ok = {
        let Ok(guard) = state.admin_basic.read() else {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "auth lock poisoned");
        };
        match guard.as_ref() {
            Some((expected_user, expected_secret)) if user == *expected_user => {
                if expected_secret.starts_with("pbkdf2$") {
                    verify_password(&pass, expected_secret)
                } else {
                    !expected_secret.is_empty()
                        && const_eq(pass.as_bytes(), expected_secret.as_bytes())
                }
            }
            _ => false,
        }
    };
    if !ok {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid administrator credentials",
        );
    }
    complete_registration(&state, &site, &body, format!("basic:{user}"), None).await
}

pub async fn register_existing_token(
    Path(site): Path<String>,
    State(state): State<Arc<ReceiverState>>,
    headers: HeaderMap,
    Json(body): Json<RegisterExistingBody>,
) -> Response {
    let Some(ott) = extract_cmk_token(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "missing CMK-TOKEN authorization");
    };
    complete_registration(&state, &site, &body, "token".to_string(), Some(ott)).await
}

pub async fn renew_certificate(
    Path((site, uuid)): Path<(String, String)>,
    State(state): State<Arc<ReceiverState>>,
    peer: Option<Extension<VerifiedPeerCn>>,
    Json(body): Json<RenewCertificateBody>,
) -> Response {
    if !valid_id(&site) {
        return api_error(StatusCode::BAD_REQUEST, "invalid site identifier");
    }
    let norm_uuid = uuid.trim().to_ascii_lowercase();
    if !is_valid_uuid(&norm_uuid) {
        return api_error(StatusCode::BAD_REQUEST, "invalid agent UUID");
    }
    let Some(Extension(VerifiedPeerCn(Some(peer_cn)))) = peer else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "mTLS client certificate required for renew_certificate",
        );
    };
    if !peer_cn.eq_ignore_ascii_case(&norm_uuid) {
        return api_error(
            StatusCode::FORBIDDEN,
            "mTLS client certificate CN does not match target UUID",
        );
    }

    let existing = match state.registration_by_uuid(&norm_uuid) {
        Some(r) => r,
        None => return api_error(StatusCode::NOT_FOUND, "unknown agent registration"),
    };
    if existing.site != site || existing.revoked_at.is_some() {
        return api_error(
            StatusCode::FORBIDDEN,
            "registration inactive or site mismatch",
        );
    }

    let verified_csr = match verify_csr_pem(&body.csr) {
        Ok(c) => c,
        Err(err) => return api_error(StatusCode::BAD_REQUEST, err),
    };
    if !verified_csr.common_name.eq_ignore_ascii_case(&norm_uuid) {
        return api_error(StatusCode::BAD_REQUEST, "CSR CN does not match target UUID");
    }

    let now = state.current_unix();
    let signed = {
        let Ok(ca) = state.ca.read() else {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "ca lock poisoned");
        };
        match ca.sign_agent_csr(&verified_csr, now, DEFAULT_LEAF_VALIDITY_SECS) {
            Ok(s) => s,
            Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, err),
        }
    };

    let mut updated = existing;
    updated.cert_serial = signed.serial_hex;
    updated.cert_sha256 = signed.sha256_hex;
    updated.cert_pem = signed.cert_pem.clone();
    updated.ca_id = signed.ca_id;
    updated.not_before = signed.not_before;
    updated.not_after = signed.not_after;

    if let Err(err) = state.persist_registration_to_db(&updated).await {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, err);
    }
    if let Ok(mut regs) = state.registrations.write() {
        regs.insert(norm_uuid, updated);
    }

    (
        StatusCode::OK,
        Json(RenewCertificateResponse {
            agent_cert: signed.cert_pem,
        }),
    )
        .into_response()
}

/// Builds the Axum router served by the dedicated Agent Receiver listener (port `8001` default).
pub fn receiver_router(state: Arc<ReceiverState>) -> Router {
    Router::new()
        .route(
            "/{site}/check_mk/api/1.0/domain-types/internal/actions/discover-receiver/invoke",
            get(discover_receiver_port),
        )
        .route(
            "/{site}/agent-receiver/register_existing",
            post(register_existing_basic),
        )
        .route(
            "/{site}/agent-receiver/register_existing_token",
            post(register_existing_token),
        )
        .route(
            "/{site}/agent-receiver/renew_certificate/{uuid}",
            post(renew_certificate),
        )
        .layer(axum::extract::DefaultBodyLimit::max(32_768))
        .with_state(state)
}

/// Accepts TLS connections on `listener`, enforcing Agent CA client-cert validation when provided
/// and injecting `VerifiedPeerCn` into each request.
pub async fn serve_receiver_tls(
    listener: TcpListener,
    state: Arc<ReceiverState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let local_port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(DEFAULT_RECEIVER_PORT);
    state.set_receiver_port(local_port);
    let router = receiver_router(state.clone());

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (tcp, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let tls_cfg = match state.build_receiver_tls_config() {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let acceptor = TlsAcceptor::from(tls_cfg);
                let svc_router = router.clone();
                tokio::spawn(async move {
                    let tls_stream = match tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        acceptor.accept(tcp),
                    )
                    .await
                    {
                        Ok(Ok(s)) => s,
                        _ => return,
                    };
                    let peer_cn = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .and_then(|cert| extract_single_cn(cert.as_ref()).ok());
                    let per_conn_svc = svc_router.layer(Extension(VerifiedPeerCn(peer_cn)));
                    let io = TokioIo::new(tls_stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, TowerToHyperService::new(per_conn_svc))
                        .await;
                });
            }
        }
    }
}

/// Starts the configurable Agent Receiver (`AGENT_RECEIVER_BIND`) if configured in the environment.
pub async fn maybe_spawn_receiver(state: Arc<ReceiverState>) {
    let bind = std::env::var("AGENT_RECEIVER_BIND").unwrap_or_default();
    let bind = bind.trim().to_string();
    if bind.is_empty() {
        return;
    }
    let listener = TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|e| panic!("failed binding AGENT_RECEIVER_BIND '{bind}': {e}"));
    let port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(DEFAULT_RECEIVER_PORT);
    state.set_receiver_port(port);
    rustmon::log_event(
        "INFO",
        "agent_receiver",
        &format!("listening on {bind} (TLS)"),
    );
    let (_tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(serve_receiver_tls(listener, state, rx));
}

#[derive(Debug, Serialize)]
pub struct CaSummary {
    pub ca_id: String,
    pub generation: u32,
    pub subject_cn: String,
    pub sha256_hex: String,
    pub active_overlap_count: usize,
    pub receiver_port: u16,
    pub registrations_count: usize,
}

#[derive(Debug, Deserialize)]
pub struct MintTokenBody {
    pub site: String,
    pub host: String,
    #[serde(default = "default_ttl")]
    pub ttl_secs: i64,
}
fn default_ttl() -> i64 {
    DEFAULT_TOKEN_TTL_SECS
}

#[derive(Debug, Deserialize)]
pub struct RotateCaBody {
    #[serde(default = "default_overlap")]
    pub overlap_secs: i64,
}
fn default_overlap() -> i64 {
    DEFAULT_ROTATION_OVERLAP_SECS
}

#[derive(Debug, Deserialize)]
pub struct BackupPassphraseBody {
    pub passphrase: String,
}

#[derive(Debug, Deserialize)]
pub struct RestoreBackupBody {
    pub passphrase: String,
    pub backup: EncryptedCaBackup,
}

fn build_ca_summary(st: &ReceiverState) -> CaSummary {
    let snap = st.ca_snapshot();
    let now = st.current_unix();
    let overlap_count = snap
        .previous_cas
        .iter()
        .filter(|c| c.trusted_until.is_none_or(|until| until > now))
        .count();
    CaSummary {
        ca_id: snap.active_ca.ca_id,
        generation: snap.active_ca.generation,
        subject_cn: snap.active_ca.subject_cn,
        sha256_hex: snap.active_ca.sha256_hex,
        active_overlap_count: overlap_count,
        receiver_port: st.receiver_port(),
        registrations_count: st
            .registrations
            .read()
            .map(|r| r.values().filter(|v| v.revoked_at.is_none()).count())
            .unwrap_or(0),
    }
}

/// Returns active Agent CA status for authenticated dashboard users.
pub async fn api_ca_status(
    Extension(user): Extension<crate::User>,
    State(a): State<Arc<crate::App>>,
) -> std::result::Result<Json<CaSummary>, StatusCode> {
    user.require(crate::Role::Viewer)?;
    Ok(Json(build_ca_summary(&a.agent_receiver)))
}

/// Rotates the active Agent CA while preserving trust for previously issued certs during overlap.
pub async fn api_ca_rotate(
    Extension(user): Extension<crate::User>,
    State(a): State<Arc<crate::App>>,
    Json(body): Json<RotateCaBody>,
) -> std::result::Result<Json<CaSummary>, StatusCode> {
    user.require(crate::Role::Admin)?;
    let overlap = body.overlap_secs.clamp(0, 365 * 86_400);
    a.agent_receiver
        .rotate_ca(overlap)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(build_ca_summary(&a.agent_receiver)))
}

/// Exports an AES-256-GCM encrypted Agent CA backup bundle (Admin only).
pub async fn api_ca_backup(
    Extension(user): Extension<crate::User>,
    State(a): State<Arc<crate::App>>,
    Json(body): Json<BackupPassphraseBody>,
) -> std::result::Result<Json<EncryptedCaBackup>, StatusCode> {
    user.require(crate::Role::Admin)?;
    let bundle = a
        .agent_receiver
        .export_ca_backup(&body.passphrase)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Json(bundle))
}

/// Restores an encrypted Agent CA backup bundle (Admin only).
pub async fn api_ca_restore(
    Extension(user): Extension<crate::User>,
    State(a): State<Arc<crate::App>>,
    Json(body): Json<RestoreBackupBody>,
) -> std::result::Result<Json<CaSummary>, StatusCode> {
    user.require(crate::Role::Admin)?;
    a.agent_receiver
        .restore_ca_backup(&body.passphrase, &body.backup)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Json(build_ca_summary(&a.agent_receiver)))
}

/// Mints a one-time registration token scoped to `(site, host)` (Admin only).
pub async fn api_mint_token(
    Extension(user): Extension<crate::User>,
    State(a): State<Arc<crate::App>>,
    Json(body): Json<MintTokenBody>,
) -> std::result::Result<Json<MintedTokenResponse>, StatusCode> {
    user.require(crate::Role::Admin)?;
    let minted = a
        .agent_receiver
        .mint_token(&body.site, &body.host, &user.actor, body.ttl_secs)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Json(minted))
}

/// Lists registered mTLS agents (Viewer+ read-only status, zero private keys).
pub async fn api_list_registrations(
    Extension(user): Extension<crate::User>,
    State(a): State<Arc<crate::App>>,
) -> std::result::Result<Json<Vec<RegistrationRecord>>, StatusCode> {
    user.require(crate::Role::Viewer)?;
    Ok(Json(a.agent_receiver.list_registrations()))
}

/// Revokes an agent's mTLS registration by UUID (Admin only).
pub async fn api_revoke_registration(
    Extension(user): Extension<crate::User>,
    Path(uuid): Path<String>,
    State(a): State<Arc<crate::App>>,
) -> std::result::Result<StatusCode, StatusCode> {
    user.require(crate::Role::Admin)?;
    if !is_valid_uuid(&uuid) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let removed = a
        .agent_receiver
        .revoke_registration(&uuid, &user.actor)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if removed {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}

/// Handles Checkmk receiver discovery on main server router using `App`.
pub async fn api_discover_receiver(
    Path(site): Path<String>,
    State(a): State<Arc<crate::App>>,
) -> Response {
    discover_receiver_port(Path(site), State(a.agent_receiver.clone())).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_ca::generate_csr_and_key;
    use axum::body::Bytes;
    use axum::http::Request;
    use http_body_util::{BodyExt, Full};

    fn test_state() -> Arc<ReceiverState> {
        let ca = AgentCaState::init_new("AntiHWmonitoring Agent CA", now_unix()).unwrap();
        let st = ReceiverState::new(ca, 8001);
        st.set_admin_basic("cmkadmin", "super-secret-admin-pass");
        st.set_known_hosts(Some(HashSet::from([(
            "lab".to_string(),
            "PC-99".to_string(),
        )])));
        st
    }

    async fn call_router(
        router: &Router,
        method: &str,
        uri: &str,
        auth: Option<&str>,
        json_body: Option<serde_json::Value>,
    ) -> (StatusCode, String) {
        call_router_with_peer(router, method, uri, auth, None, json_body).await
    }

    async fn call_router_with_peer(
        router: &Router,
        method: &str,
        uri: &str,
        auth: Option<&str>,
        peer_cn: Option<String>,
        json_body: Option<serde_json::Value>,
    ) -> (StatusCode, String) {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let svc = router.clone().layer(Extension(VerifiedPeerCn(peer_cn)));
        tokio::spawn(async move {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server_io), TowerToHyperService::new(svc))
                .await;
        });
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("Host", "localhost");
        if let Some(a) = auth {
            builder = builder.header(header::AUTHORIZATION, a);
        }
        let body = if let Some(val) = json_body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Full::new(Bytes::from(val.to_string()))
        } else {
            Full::new(Bytes::new())
        };
        let req = builder.body(body).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn receiver_authorized_token_and_basic_registration_with_replay_expiry_and_identity_rejects(
    ) {
        let st = test_state();
        let router = receiver_router(st.clone());

        let (st_disc, port_str) = call_router(
            &router,
            "GET",
            "/lab/check_mk/api/1.0/domain-types/internal/actions/discover-receiver/invoke",
            None,
            None,
        )
        .await;
        assert_eq!(st_disc, StatusCode::OK);
        assert_eq!(port_str, "8001");

        // 1. Expired OTT must be rejected (410 Gone)
        let expired = st.mint_token("lab", "PC-99", "admin", 60).await.unwrap();
        st.advance_clock(65);
        let u1 = "11111111-2222-4333-8444-000000000001";
        let (csr1, _) = generate_csr_and_key(u1).unwrap();
        let (code_exp, _) = call_router(
            &router,
            "POST",
            "/lab/agent-receiver/register_existing_token",
            Some(&format!("CMK-TOKEN {}", expired.token)),
            Some(serde_json::json!({"uuid": u1, "csr": csr1, "host_name": "PC-99"})),
        )
        .await;
        assert_eq!(code_exp, StatusCode::GONE);

        // 2. Wrong host / site identity with valid OTT must be rejected (403 Forbidden)
        let valid_ott = st.mint_token("lab", "PC-99", "admin", 300).await.unwrap();
        let (code_wrong_host, _) = call_router(
            &router,
            "POST",
            "/lab/agent-receiver/register_existing_token",
            Some(&format!("CMK-TOKEN {}", valid_ott.token)),
            Some(serde_json::json!({"uuid": u1, "csr": csr1, "host_name": "OTHER-HOST"})),
        )
        .await;
        assert_eq!(code_wrong_host, StatusCode::FORBIDDEN);

        // 3. Valid authorized OTT registration succeeds
        let (code_ok, ok_body) = call_router(
            &router,
            "POST",
            "/lab/agent-receiver/register_existing_token",
            Some(&format!("CMK-TOKEN {}", valid_ott.token)),
            Some(serde_json::json!({"uuid": u1, "csr": csr1, "host_name": "PC-99"})),
        )
        .await;
        assert_eq!(code_ok, StatusCode::OK, "body: {ok_body}");
        let reg_resp: RegisterExistingResponse = serde_json::from_str(&ok_body).unwrap();
        assert_eq!(reg_resp.connection_mode, "pull-agent");
        assert!(reg_resp.agent_cert.contains("BEGIN CERTIFICATE"));
        assert_eq!(st.active_uuid_for_host("lab", "PC-99").as_deref(), Some(u1));

        // 4. Repeating the exact same OTT (replay attack) is rejected (409 Conflict)
        let u2 = "11111111-2222-4333-8444-000000000002";
        let (csr2, _) = generate_csr_and_key(u2).unwrap();
        let (code_replay, _) = call_router(
            &router,
            "POST",
            "/lab/agent-receiver/register_existing_token",
            Some(&format!("CMK-TOKEN {}", valid_ott.token)),
            Some(serde_json::json!({"uuid": u2, "csr": csr2, "host_name": "PC-99"})),
        )
        .await;
        assert_eq!(code_replay, StatusCode::CONFLICT);

        // 5. Duplicate host registration via Basic auth fails with 409 Conflict while active
        let basic = B64.encode(b"cmkadmin:super-secret-admin-pass");
        let (code_dup, _) = call_router(
            &router,
            "POST",
            "/lab/agent-receiver/register_existing",
            Some(&format!("Basic {basic}")),
            Some(serde_json::json!({"uuid": u2, "csr": csr2, "host_name": "PC-99"})),
        )
        .await;
        assert_eq!(code_dup, StatusCode::CONFLICT);

        // 6. Unknown host or CSR CN mismatch rejected cleanly
        let (code_unknown, _) = call_router(
            &router,
            "POST",
            "/lab/agent-receiver/register_existing",
            Some(&format!("Basic {basic}")),
            Some(serde_json::json!({"uuid": u2, "csr": csr2, "host_name": "UNKNOWN-HOST"})),
        )
        .await;
        assert_eq!(code_unknown, StatusCode::NOT_FOUND);

        st.add_known_host("lab", "PC-100");
        let (code_bad_cn, _) = call_router(
            &router,
            "POST",
            "/lab/agent-receiver/register_existing",
            Some(&format!("Basic {basic}")),
            Some(serde_json::json!({"uuid": u1, "csr": csr2, "host_name": "PC-100"})),
        )
        .await;
        assert_eq!(code_bad_cn, StatusCode::BAD_REQUEST);

        // 7. mTLS renew_certificate rejects missing/mismatched client cert and succeeds for matching UUID
        let (code_unauth_renew, _) = call_router_with_peer(
            &router,
            "POST",
            &format!("/lab/agent-receiver/renew_certificate/{u1}"),
            None,
            None,
            Some(serde_json::json!({"csr": csr1})),
        )
        .await;
        assert_eq!(code_unauth_renew, StatusCode::UNAUTHORIZED);

        let (code_wrong_peer, _) = call_router_with_peer(
            &router,
            "POST",
            &format!("/lab/agent-receiver/renew_certificate/{u1}"),
            None,
            Some(u2.to_string()),
            Some(serde_json::json!({"csr": csr1})),
        )
        .await;
        assert_eq!(code_wrong_peer, StatusCode::FORBIDDEN);

        let (code_renew_ok, renew_body) = call_router_with_peer(
            &router,
            "POST",
            &format!("/lab/agent-receiver/renew_certificate/{u1}"),
            None,
            Some(u1.to_string()),
            Some(serde_json::json!({"csr": csr1})),
        )
        .await;
        assert_eq!(code_renew_ok, StatusCode::OK, "renew body: {renew_body}");
    }
}
