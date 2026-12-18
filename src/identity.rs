use super::*;
use axum::{extract::Request, middleware::Next, response::Response};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

const LOGIN_WINDOW: Duration = Duration::from_secs(60);
const MAX_USER_FAILURES: usize = 5;
const MAX_UNKNOWN_FAILURES: usize = 20;

fn rate_bucket(known: bool, user: &str) -> (&str, usize) {
    if known {
        (user, MAX_USER_FAILURES)
    } else {
        ("*", MAX_UNKNOWN_FAILURES)
    }
}

fn rate_allowed(
    map: &mut HashMap<String, Vec<Instant>>,
    key: &str,
    limit: usize,
    now: Instant,
) -> bool {
    if let Some(times) = map.get_mut(key) {
        times.retain(|&t| now.saturating_duration_since(t) < LOGIN_WINDOW);
        if times.is_empty() {
            map.remove(key);
            return true;
        }
        return times.len() < limit;
    }
    true
}

fn prune_stale_failures(map: &mut HashMap<String, Vec<Instant>>, now: Instant) {
    if map.len() > 256 {
        map.retain(|_, times| {
            times.retain(|&t| now.saturating_duration_since(t) < LOGIN_WINDOW);
            !times.is_empty()
        });
    }
}

fn record_failure(map: &mut HashMap<String, Vec<Instant>>, key: &str, now: Instant) {
    prune_stale_failures(map, now);
    let entry = map.entry(key.to_string()).or_default();
    entry.retain(|&t| now.saturating_duration_since(t) < LOGIN_WINDOW);
    entry.push(now);
}

fn clear_failures(map: &mut HashMap<String, Vec<Instant>>, key: &str) {
    map.remove(key);
}

pub struct Directory {
    url: String,
    base: String,
    users: HashMap<String, Role>,
    slots: tokio::sync::Semaphore,
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

impl Directory {
    pub fn load() -> Option<Self> {
        let url = std::env::var("LDAP_URL").unwrap_or_default();
        if url.is_empty() {
            return None;
        }
        let authority = url.strip_prefix("ldaps://").expect("LDAPS required");
        assert!(
            !authority.is_empty() && !authority.contains(['/', '@', '#', '?']),
            "invalid LDAPS endpoint"
        );
        let base = std::env::var("LDAP_BASE_DN").expect("LDAP_BASE_DN");
        assert!(!base.trim().is_empty());
        let mut users = HashMap::new();
        for pair in std::env::var("LDAP_ROLES").expect("LDAP_ROLES").split(',') {
            let (user, name) = pair.split_once('=').expect("expected uid=role");
            let role = match name {
                "superadmin" => Role::Superadmin,
                "admin" => Role::Admin,
                "operator" => Role::Operator,
                "auditor" => Role::Auditor,
                "viewer" => Role::Viewer,
                _ => panic!("invalid directory role"),
            };
            assert!(
                rustmon::valid_id(user) && users.insert(user.to_ascii_lowercase(), role).is_none(),
                "invalid or duplicate directory user"
            );
        }
        Some(Self {
            url,
            base,
            users,
            slots: tokio::sync::Semaphore::new(8),
            failures: Mutex::new(HashMap::new()),
        })
    }
    async fn bind(&self, user: &str, password: &str) -> Result<Role> {
        let known = self.users.get(user).copied();
        let (bucket, limit) = rate_bucket(known.is_some(), user);
        {
            let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
            if !rate_allowed(&mut guard, bucket, limit, Instant::now()) {
                return Err(Code::TOO_MANY_REQUESTS);
            }
        }
        let Some(role) = known else {
            let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
            record_failure(&mut guard, bucket, Instant::now());
            return Err(Code::UNAUTHORIZED);
        };
        if password.is_empty() || password.len() > 1024 {
            let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
            record_failure(&mut guard, bucket, Instant::now());
            return Err(Code::UNAUTHORIZED);
        }
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| Code::TOO_MANY_REQUESTS)?;
        let (connection, mut ldap) = ldap3::LdapConnAsync::new(&self.url)
            .await
            .map_err(|_| Code::SERVICE_UNAVAILABLE)?;
        ldap3::drive!(connection);
        let dn = format!("uid={user},{}", self.base);
        let bind = ldap
            .simple_bind(&dn, password)
            .await
            .map_err(|_| Code::SERVICE_UNAVAILABLE)?;
        if bind.rc != 0 {
            let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
            record_failure(&mut guard, bucket, Instant::now());
            return Err(Code::UNAUTHORIZED);
        }
        let mut guard = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        clear_failures(&mut guard, bucket);
        Ok(role)
    }
}

#[derive(Clone)]
pub struct User {
    pub actor: String,
    pub role: Role,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Auditor => "auditor",
            Self::Operator => "operator",
            Self::Admin => "admin",
            Self::Superadmin => "superadmin",
        }
    }
}
impl User {
    pub fn require(&self, minimum: Role) -> Result<&'static str> {
        if self.role < minimum {
            return Err(Code::FORBIDDEN);
        }
        Ok(self.role.label())
    }
    /// Allows audit-log visibility only for dedicated Auditor, Admin, and Superadmin roles.
    pub fn require_audit_read(&self) -> Result<&'static str> {
        if matches!(self.role, Role::Auditor | Role::Admin | Role::Superadmin) {
            Ok(self.role.label())
        } else {
            Err(Code::FORBIDDEN)
        }
    }
}

fn parse_role(s: &str) -> Option<Role> {
    match s {
        "viewer" => Some(Role::Viewer),
        "auditor" => Some(Role::Auditor),
        "operator" => Some(Role::Operator),
        "admin" => Some(Role::Admin),
        "superadmin" => Some(Role::Superadmin),
        _ => None,
    }
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn bearer_or_cookie(h: &HeaderMap) -> Option<&str> {
    bearer(h).or_else(|| {
        h.get("cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(crate::auth_local::extract_session_cookie)
    })
}

async fn identify(a: &App, h: &HeaderMap) -> Result<User> {
    let key = bearer_or_cookie(h).ok_or(Code::UNAUTHORIZED)?;
    let is_admin = rustmon::secret_eq(key, &a.admin);
    let is_operator = a
        .operator
        .as_deref()
        .is_some_and(|expected| rustmon::secret_eq(key, expected));
    let is_viewer = a
        .viewer
        .as_deref()
        .is_some_and(|expected| rustmon::secret_eq(key, expected));
    let role = if is_admin {
        Role::Admin
    } else if is_operator {
        Role::Operator
    } else if is_viewer {
        Role::Viewer
    } else if key.starts_with("u.") && key.len() == 66 {
        let row = a
            .db()
            .query_opt(
                "SELECT u.username, u.role
                 FROM user_sessions s
                 JOIN local_users u ON u.id = s.user_id
                 WHERE s.id = encode(sha256(convert_to($1, 'UTF8')), 'hex')
                   AND s.expires > now()
                   AND u.enabled = true",
                &[&key],
            )
            .await
            .map_err(db_err)?
            .ok_or(Code::UNAUTHORIZED)?;
        let name: String = row.get(0);
        let role_str: String = row.get(1);
        let role = parse_role(&role_str).ok_or(Code::FORBIDDEN)?;
        return Ok(User {
            actor: format!("local/{name}"),
            role,
        });
    } else {
        let directory = a.directory.as_ref().ok_or(Code::UNAUTHORIZED)?;
        if !key.starts_with("s.") || key.len() != 66 {
            return Err(Code::UNAUTHORIZED);
        }
        let row=a.db().query_opt("SELECT username FROM directory_sessions WHERE digest=sha256(convert_to($1,'UTF8')) AND expires>now()", &[&key]).await.map_err(db_err)?.ok_or(Code::UNAUTHORIZED)?;
        let name: String = row.get(0);
        let role = *directory.users.get(&name).ok_or(Code::FORBIDDEN)?;
        return Ok(User {
            actor: format!("ldap/{name}"),
            role,
        });
    };
    Ok(User {
        actor: format!("token/{}", role.label()),
        role,
    })
}

#[derive(Deserialize)]
pub struct Credentials {
    username: String,
    password: String,
}

pub async fn login(
    State(a): Shared,
    Json(c): Json<Credentials>,
) -> Result<axum::response::Response> {
    use axum::response::IntoResponse;
    let name = c.username.trim().to_ascii_lowercase();
    if name.len() > 64 || c.password.len() > 128 {
        return Err(Code::BAD_REQUEST);
    }
    if name.is_empty() || c.password.is_empty() {
        return Err(Code::UNAUTHORIZED);
    }
    let local_row = a
        .db()
        .query_opt(
            "SELECT id, password_hash, role, display_name, enabled, two_factor_enabled FROM local_users WHERE username = $1",
            &[&name],
        )
        .await
        .map_err(db_err)?;
    if let Some(row) = local_row {
        let now = Instant::now();
        let (bucket, limit) = rate_bucket(true, &name);
        {
            let mut guard = a
                .local_failures
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if !rate_allowed(&mut guard, bucket, limit, now) {
                a.ultimate.record_auth_rejected();
                return Err(Code::TOO_MANY_REQUESTS);
            }
        }
        let _hash_permit = a.auth_slots.try_acquire().map_err(|_| {
            a.ultimate.record_auth_rejected();
            Code::TOO_MANY_REQUESTS
        })?;
        let uid: i64 = row.get(0);
        let hash: String = row.get(1);
        let role_str: String = row.get(2);
        let display_name: String = row.get(3);
        let enabled: bool = row.get(4);
        let two_factor_enabled: bool = row.get(5);
        let pw = c.password.clone();
        let valid =
            tokio::task::spawn_blocking(move || crate::auth_local::verify_password(&pw, &hash))
                .await
                .unwrap_or(false);
        if !enabled || !valid {
            let mut guard = a
                .local_failures
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            record_failure(&mut guard, bucket, Instant::now());
            a.ultimate.record_auth_failure();
            return Err(Code::UNAUTHORIZED);
        }
        {
            let mut guard = a
                .local_failures
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            clear_failures(&mut guard, &name);
        }
        if let Some(challenge_token) =
            crate::auth_plugin::maybe_create_2fa_challenge(&a, uid, two_factor_enabled, "password")
                .await?
        {
            return Ok((
                [("cache-control", "no-store".to_string())],
                Json(serde_json::json!({
                    "requires_two_factor": true,
                    "challenge_token": challenge_token,
                    "methods": ["totp", "backup_code"],
                    "username": name,
                })),
            )
                .into_response());
        }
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
                &[&uid, &name, &role_str],
            )
            .await
            .map_err(db_err)?;
        let token: String = token_row.get(0);
        let cookie =
            crate::auth_local::build_session_cookie(&token, crate::auth_local::SESSION_TTL_SECS);
        return Ok((
            [
                ("cache-control", "no-store".to_string()),
                ("set-cookie", cookie),
            ],
            Json(serde_json::json!({
                "token": token,
                "username": name,
                "role": role_str,
                "display_name": display_name,
            })),
        )
            .into_response());
    }

    let Some(directory) = a.directory.as_ref() else {
        let now = Instant::now();
        let (bucket, limit) = rate_bucket(false, &name);
        let mut guard = a
            .local_failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if !rate_allowed(&mut guard, bucket, limit, now) {
            a.ultimate.record_auth_rejected();
            return Err(Code::TOO_MANY_REQUESTS);
        }
        record_failure(&mut guard, bucket, now);
        a.ultimate.record_auth_failure();
        return Err(Code::UNAUTHORIZED);
    };
    let role = tokio::time::timeout(Duration::from_secs(6), directory.bind(&name, &c.password))
        .await
        .map_err(|_| Code::GATEWAY_TIMEOUT)??;
    let row=a.db().query_one("WITH material AS (SELECT 's.'||replace(gen_random_uuid()::text||gen_random_uuid()::text,'-','') AS token),
    saved AS (INSERT INTO directory_sessions(digest,username) SELECT sha256(convert_to(token,'UTF8')),$1 FROM material)
    SELECT token FROM material",&[&name]).await.map_err(db_err)?;
    let token: String = row.get(0);
    let cookie = crate::auth_local::build_session_cookie(&token, 28_800);
    Ok((
        [
            ("cache-control", "no-store".to_string()),
            ("set-cookie", cookie),
        ],
        Json(
            serde_json::json!({"token":token,"username":name,"role":role.label(),"display_name":name}),
        ),
    )
        .into_response())
}
pub async fn logout(State(a): Shared, h: HeaderMap) -> Result<impl axum::response::IntoResponse> {
    if let Some(key) = bearer_or_cookie(&h) {
        a.db()
            .execute(
                "DELETE FROM user_sessions WHERE id = encode(sha256(convert_to($1, 'UTF8')), 'hex')",
                &[&key],
            )
            .await
            .map_err(db_err)?;
        a.db()
            .execute(
                "DELETE FROM directory_sessions WHERE digest=sha256(convert_to($1,'UTF8'))",
                &[&key],
            )
            .await
            .map_err(db_err)?;
    }
    Ok((
        Code::NO_CONTENT,
        [("set-cookie", crate::auth_local::clear_session_cookie())],
    ))
}

pub async fn guard(State(a): Shared, mut req: Request, next: Next) -> Result<Response> {
    let user = identify(&a, req.headers()).await?;
    let ticket = if matches!(
        req.method(),
        &axum::http::Method::POST | &axum::http::Method::DELETE
    ) {
        let path = req.uri().path();
        if path.len() > 256 {
            return Err(Code::URI_TOO_LONG);
        }
        Some(
            a.db()
                .query_one(
                    "INSERT INTO access_audit(actor,role,action) VALUES($1,$2,$3) RETURNING id",
                    &[&user.actor, &user.role.label(), &path],
                )
                .await
                .map_err(db_err)?
                .get::<_, i64>(0),
        )
    } else {
        None
    };
    req.extensions_mut().insert(user);
    let response = next.run(req).await;
    a.ultimate
        .record_http_outcome(response.status().is_server_error());
    if let Some(id) = ticket {
        let status = i32::from(response.status().as_u16());
        if a.db()
            .execute(
                "UPDATE access_audit SET status=$1 WHERE id=$2",
                &[&status, &id],
            )
            .await
            .is_err()
        {
            rustmon::log_event(
                "WARN",
                "audit",
                &format!("audit outcome unavailable for {id}"),
            );
        }
    }
    Ok(response)
}
pub async fn audit(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require_audit_read()?;
    let row=a.db().query_one("SELECT coalesce(jsonb_agg(e ORDER BY id DESC),'[]') FROM (SELECT * FROM access_audit ORDER BY id DESC LIMIT 100)e",&[]).await.map_err(db_err)?;
    Ok(Json(row.get(0)))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rate_limiter_throttles_repeated_failures_and_caps_unknown_users() {
        let mut map = HashMap::new();
        let start = Instant::now();
        let (bucket, limit) = rate_bucket(true, "andi");
        for _ in 0..MAX_USER_FAILURES {
            assert!(rate_allowed(&mut map, bucket, limit, start));
            record_failure(&mut map, bucket, start);
        }
        assert!(!rate_allowed(
            &mut map,
            bucket,
            limit,
            start + Duration::from_secs(10)
        ));
        assert!(rate_allowed(
            &mut map,
            bucket,
            limit,
            start + Duration::from_secs(61)
        ));
        clear_failures(&mut map, bucket);
        assert!(rate_allowed(
            &mut map,
            bucket,
            limit,
            start + Duration::from_secs(10)
        ));
        let (u_bucket, u_limit) = rate_bucket(false, "nonexistent");
        assert_eq!(u_bucket, "*");
        for _ in 0..MAX_UNKNOWN_FAILURES {
            assert!(rate_allowed(&mut map, u_bucket, u_limit, start));
            record_failure(&mut map, u_bucket, start);
        }
        assert!(!rate_allowed(&mut map, u_bucket, u_limit, start));
    }

    #[test]
    fn rbac_hierarchy_enforces_auditor_and_superadmin_boundaries() {
        let mk = |r| User {
            actor: "local/u".into(),
            role: r,
        };
        assert!(mk(Role::Viewer).require(Role::Viewer).is_ok());
        assert!(mk(Role::Viewer).require_audit_read().is_err());

        // Auditor can read Viewer views and Audit logs, but cannot operate or admin.
        assert!(mk(Role::Auditor).require(Role::Viewer).is_ok());
        assert!(mk(Role::Auditor).require_audit_read().is_ok());
        assert!(mk(Role::Auditor).require(Role::Operator).is_err());

        // Operator can operate, but cannot read Audit logs or perform Admin actions.
        assert!(mk(Role::Operator).require(Role::Operator).is_ok());
        assert!(mk(Role::Operator).require_audit_read().is_err());
        assert!(mk(Role::Operator).require(Role::Admin).is_err());

        // Admin passes Admin + Audit, blocked from Superadmin-only checks.
        assert!(mk(Role::Admin).require(Role::Admin).is_ok());
        assert!(mk(Role::Admin).require_audit_read().is_ok());
        assert!(mk(Role::Admin).require(Role::Superadmin).is_err());

        // Superadmin passes all hierarchy gates.
        assert!(mk(Role::Superadmin).require(Role::Admin).is_ok());
        assert!(mk(Role::Superadmin).require(Role::Superadmin).is_ok());
        assert!(mk(Role::Superadmin).require_audit_read().is_ok());
    }
}
