use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    unit: String,
    revision: i64,
    warn: Option<f64>,
    crit: Option<f64>,
    #[serde(default)]
    max_attempts: Option<i32>,
}
fn valid(v: &Rule) -> bool {
    let range = match v.unit.as_str() {
        "%" => 0.0..=100.0,
        "dBm" => -200.0..=100.0,
        "°C" => -273.15..=10000.0,
        "s" | "ms" => 0.0..=1e15,
        _ => return false,
    };
    let attempts_ok = v.max_attempts.is_none_or(|m| (1..=10).contains(&m));
    attempts_ok
        && match (v.warn, v.crit) {
            (None, None) => true,
            (Some(w), Some(c)) => w != c && range.contains(&w) && range.contains(&c),
            _ => false,
        }
}
pub async fn save(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(r): Json<Rule>,
) -> Result<Code> {
    user.require(Role::Admin)?;
    if !valid(&r) {
        return Err(Code::BAD_REQUEST);
    }
    let n = a
        .db()
        .execute(
            "UPDATE checks SET
               rule_warn=$1,
               rule_crit=$2,
               rule_unit=CASE WHEN $1::float8 IS NULL THEN NULL ELSE unit END,
               max_attempts=coalesce($6::int,max_attempts),
               attempt=least(attempt,coalesce($6::int,max_attempts)),
               state_type=CASE WHEN state='OK' OR least(attempt,coalesce($6::int,max_attempts))>=coalesce($6::int,max_attempts) THEN 'HARD' ELSE 'SOFT' END,
               rule_revision=rule_revision+1
             WHERE id=$3 AND unit=$4 AND rule_revision=$5",
            &[&r.warn, &r.crit, &id, &r.unit, &r.revision, &r.max_attempts],
        )
        .await
        .map_err(db_err)?;
    if n == 0 {
        return Err(Code::CONFLICT);
    }
    a.ultimate.invalidate_cache();
    Ok(Code::NO_CONTENT)
}
pub async fn list(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let row = a
        .db()
        .query_one(
            "SELECT jsonb_build_object(
      'unread',(SELECT count(*) FROM notifications WHERE read_at IS NULL),
      'items',(SELECT coalesce(jsonb_agg(x ORDER BY (read_at IS NULL) DESC,id DESC),'[]') FROM
        (SELECT n.*,c.site,c.host,c.service FROM notifications n JOIN checks c ON c.id=n.check_id
          ORDER BY (read_at IS NULL) DESC,n.id DESC LIMIT 50) x))",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(row.get(0)))
}
pub async fn read(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Code> {
    user.require(Role::Operator)?;
    let n = a
        .db()
        .execute(
            "UPDATE notifications SET read_at=coalesce(read_at,now()) WHERE id=$1",
            &[&id],
        )
        .await
        .map_err(db_err)?;
    if n == 0 {
        return Err(Code::NOT_FOUND);
    }
    Ok(Code::NO_CONTENT)
}
