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
    let updated: i64 = a
        .db()
        .query_one(
            "WITH prev AS (
               SELECT id, site, host, service, unit, rule_revision,
                      CASE WHEN rule_unit = unit THEN rule_warn END AS old_warn,
                      CASE WHEN rule_unit = unit THEN rule_crit END AS old_crit
               FROM checks
               WHERE id = $3::bigint AND unit = $4::text AND rule_revision = $5::bigint
               FOR UPDATE
             ),
             upd AS (
               UPDATE checks c SET
                 rule_warn = $1::float8,
                 rule_crit = $2::float8,
                 rule_unit = CASE WHEN $1::float8 IS NULL THEN NULL ELSE c.unit END,
                 max_attempts = coalesce($6::int, c.max_attempts),
                 attempt = least(c.attempt, coalesce($6::int, c.max_attempts)),
                 state_type = CASE WHEN c.state = 'OK' OR least(c.attempt, coalesce($6::int, c.max_attempts)) >= coalesce($6::int, c.max_attempts) THEN 'HARD' ELSE 'SOFT' END,
                 rule_revision = c.rule_revision + 1
               FROM prev p
               WHERE c.id = p.id
               RETURNING c.id, c.rule_revision
             ),
             hist AS (
               INSERT INTO rule_history(
                 activation, check_id, actor, site, host, service, unit,
                 prev_revision, new_revision, old_warn, old_crit, new_warn, new_crit
               )
               SELECT nextval('rule_activation_seq'), p.id, $7::text, p.site, p.host, p.service, p.unit,
                      p.rule_revision, u.rule_revision, p.old_warn, p.old_crit, $1::float8, $2::float8
               FROM prev p JOIN upd u ON u.id = p.id
             )
             SELECT count(*)::bigint FROM upd",
            &[
                &r.warn,
                &r.crit,
                &id,
                &r.unit,
                &r.revision,
                &r.max_attempts,
                &user.actor,
            ],
        )
        .await
        .map_err(db_err)?
        .get(0);
    if updated == 0 {
        return Err(Code::CONFLICT);
    }
    a.ultimate.invalidate_cache();
    Ok(Code::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulateRequest {
    unit: String,
    warn: Option<f64>,
    crit: Option<f64>,
    #[serde(default)]
    include_peers: bool,
}

pub async fn simulate(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(req): Json<SimulateRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    let probe = Rule {
        unit: req.unit.clone(),
        revision: 0,
        warn: req.warn,
        crit: req.crit,
        max_attempts: None,
    };
    if !valid(&probe) {
        return Err(Code::BAD_REQUEST);
    }
    let anchor = a
        .db()
        .query_opt(
            "SELECT service, unit FROM checks WHERE id = $1::bigint",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let svc_name: String = anchor.get(0);
    let unit_name: String = anchor.get(1);
    if unit_name != req.unit {
        return Err(Code::BAD_REQUEST);
    }

    let rows = if req.include_peers {
        a.db()
            .query(
                "SELECT c.id, c.site, c.host, c.service, c.value, c.unit, c.state,
                        evaluate_rule(c.value, c.state, $3::float8, $4::float8) AS predicted
                 FROM checks c
                 JOIN monitored_hosts h USING(site, host)
                 WHERE h.status = 'enabled' AND c.decision = 'active'
                   AND c.service = $1::text AND c.unit = $2::text
                 ORDER BY (c.id = $5::bigint) DESC, c.site, c.host
                 LIMIT 50",
                &[&svc_name, &req.unit, &req.warn, &req.crit, &id],
            )
            .await
            .map_err(db_err)?
    } else {
        a.db()
            .query(
                "SELECT c.id, c.site, c.host, c.service, c.value, c.unit, c.state,
                        evaluate_rule(c.value, c.state, $2::float8, $3::float8) AS predicted
                 FROM checks c
                 WHERE c.id = $1::bigint AND c.unit = $4::text",
                &[&id, &req.warn, &req.crit, &req.unit],
            )
            .await
            .map_err(db_err)?
    };

    let mut changed_count = 0usize;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let cur_state: String = r.get(6);
            let pred_state: String = r.get(7);
            let will_change = req.warn.is_some() && cur_state != pred_state;
            if will_change {
                changed_count += 1;
            }
            serde_json::json!({
                "id": r.get::<_, i64>(0),
                "site": r.get::<_, String>(1),
                "host": r.get::<_, String>(2),
                "service": r.get::<_, String>(3),
                "value": r.get::<_, Option<f64>>(4),
                "unit": r.get::<_, String>(5),
                "current_state": cur_state,
                "predicted_state": if req.warn.is_some() { pred_state } else { cur_state },
                "would_change": will_change
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "effective_source": if req.warn.is_some() { "custom" } else { "agent" },
        "changed_count": changed_count,
        "items": items
    })))
}

pub async fn history(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let chk = a
        .db()
        .query_opt(
            "SELECT site, host, service, unit, rule_unit, rule_warn, rule_crit, rule_revision
             FROM checks WHERE id = $1::bigint",
            &[&id],
        )
        .await
        .map_err(db_err)?
        .ok_or(Code::NOT_FOUND)?;
    let unit: String = chk.get(3);
    let rule_unit: Option<String> = chk.get(4);
    let rule_warn: Option<f64> = chk.get(5);
    let rule_crit: Option<f64> = chk.get(6);
    let is_custom = rule_unit.as_deref() == Some(unit.as_str()) && rule_warn.is_some();

    let rows = a
        .db()
        .query(
            "WITH recent AS (
                SELECT activation FROM rule_history WHERE check_id = $1::bigint ORDER BY activation DESC LIMIT 20
             )
             SELECT jsonb_build_object(
                'activation', h.activation,
                'actor', h.actor,
                'created', to_jsonb(h.created),
                'restored_from', h.restored_from,
                'restorable', bool_and(c.id IS NOT NULL AND c.unit = h.unit AND c.rule_revision = h.new_revision),
                'items', jsonb_agg(jsonb_build_object(
                    'id', h.check_id,
                    'site', h.site,
                    'host', h.host,
                    'service', h.service,
                    'unit', h.unit,
                    'prev_revision', h.prev_revision,
                    'new_revision', h.new_revision,
                    'old_warn', h.old_warn,
                    'old_crit', h.old_crit,
                    'new_warn', h.new_warn,
                    'new_crit', h.new_crit
                ) ORDER BY h.check_id)
             )
             FROM recent
             JOIN rule_history h USING(activation)
             LEFT JOIN checks c ON c.id = h.check_id
             GROUP BY h.activation, h.actor, h.created, h.restored_from
             ORDER BY h.activation DESC",
            &[&id],
        )
        .await
        .map_err(db_err)?;

    let activations: Vec<Value> = rows.into_iter().map(|r| r.get(0)).collect();
    Ok(Json(serde_json::json!({
        "check_id": id,
        "site": chk.get::<_, String>(0),
        "host": chk.get::<_, String>(1),
        "service": chk.get::<_, String>(2),
        "unit": unit,
        "effective_source": if is_custom { "custom" } else { "agent" },
        "effective_warn": if is_custom { rule_warn } else { None },
        "effective_crit": if is_custom { rule_crit } else { None },
        "rule_revision": chk.get::<_, i64>(7),
        "activations": activations
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
    activation: i64,
}

pub async fn restore(
    State(a): Shared,
    Extension(user): Extension<User>,
    Path(id): Path<i64>,
    Json(req): Json<RestoreRequest>,
) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let belongs: i64 = a
        .db()
        .query_one(
            "SELECT count(*)::bigint FROM rule_history WHERE activation = $1::bigint AND check_id = $2::bigint",
            &[&req.activation, &id],
        )
        .await
        .map_err(db_err)?
        .get(0);
    if belongs == 0 {
        return Err(Code::NOT_FOUND);
    }

    let restored: i64 = a
        .db()
        .query_one(
            "WITH group_rows AS (
               SELECT check_id, unit, new_revision, old_warn, old_crit, new_warn, new_crit
               FROM rule_history
               WHERE activation = $1::bigint
               ORDER BY check_id
             ),
             locked AS MATERIALIZED (
               SELECT c.id, c.site, c.host, c.service, c.unit, c.rule_revision,
                      g.old_warn, g.old_crit, g.new_warn, g.new_crit, g.new_revision AS expected_rev,
                      (c.unit = g.unit AND c.rule_revision = g.new_revision) AS ok
               FROM group_rows g
               JOIN checks c ON c.id = g.check_id
               ORDER BY c.id
               FOR UPDATE OF c
             ),
             eligible AS MATERIALIZED (
               SELECT * FROM locked
               WHERE (SELECT count(*) FROM locked) = (SELECT count(*) FROM group_rows)
                 AND NOT EXISTS (SELECT 1 FROM locked WHERE NOT ok)
             ),
             upd AS (
               UPDATE checks c SET
                 rule_warn = e.old_warn,
                 rule_crit = e.old_crit,
                 rule_unit = CASE WHEN e.old_warn IS NULL THEN NULL ELSE c.unit END,
                 rule_revision = c.rule_revision + 1
               FROM eligible e
               WHERE c.id = e.id
               RETURNING c.id, c.site, c.host, c.service, c.unit, c.rule_revision,
                         e.expected_rev, e.new_warn, e.new_crit, e.old_warn, e.old_crit
             ),
             seq AS (
               SELECT nextval('rule_activation_seq') AS act
               WHERE EXISTS (SELECT 1 FROM upd)
             ),
             hist AS (
               INSERT INTO rule_history(
                 activation, check_id, actor, site, host, service, unit,
                 prev_revision, new_revision, old_warn, old_crit, new_warn, new_crit, restored_from
               )
               SELECT s.act, u.id, $2::text, u.site, u.host, u.service, u.unit,
                      u.expected_rev, u.rule_revision, u.new_warn, u.new_crit, u.old_warn, u.old_crit, $1::bigint
               FROM upd u CROSS JOIN seq s
             )
             SELECT count(*)::bigint FROM upd",
            &[&req.activation, &user.actor],
        )
        .await
        .map_err(db_err)?
        .get(0);
    if restored == 0 {
        return Err(Code::CONFLICT);
    }
    a.ultimate.invalidate_cache();
    Ok(Json(serde_json::json!({
        "restored": restored,
        "restored_from": req.activation
    })))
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
