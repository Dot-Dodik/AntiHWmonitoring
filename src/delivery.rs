//! One configured destination. Claim leases survive replica failures.
use super::*;
use std::process::Stdio;
use tokio::{io::AsyncWriteExt, process::Command, time::sleep};

const CLAIM: &str = r#"
WITH candidate AS (
 SELECT notification FROM webhook_queue
 WHERE channel=$1 AND due<=now()
 ORDER BY due,notification LIMIT 1 FOR UPDATE SKIP LOCKED
), leased AS (
 UPDATE webhook_queue q SET attempts=attempts+1,due=now()+interval '30 seconds'
 FROM candidate c WHERE q.notification=c.notification
 RETURNING q.notification,q.attempts
)
SELECT l.notification,l.attempts,jsonb_build_object(
 'id',n.id,'time',n.ts,'state',n.state,'previous',n.previous,
 'site',c.site,'host',c.host,'service',c.service)
FROM leased l JOIN notifications n ON n.id=l.notification JOIN checks c ON c.id=n.check_id
"#;

fn valid(url: &str) -> bool {
    let Ok(uri) = url.parse::<axum::http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else { return false };
    !host.is_empty()
        && !url.contains(['@', '?', '#', '{', '}', '\\'])
        && (uri.scheme_str() == Some("https")
            || (uri.scheme_str() == Some("http") && host == "127.0.0.1"))
}

pub async fn start(app: Arc<App>) {
    let url = std::env::var("WEBHOOK_URL").unwrap_or_default();
    let id = std::env::var("WEBHOOK_ID").unwrap_or_default();
    let channel = if url.is_empty() && id.is_empty() {
        None
    } else {
        assert!(
            valid(&url) && rustmon::valid_id(&id),
            "invalid webhook settings"
        );
        Some(id)
    };
    app.db().execute("INSERT INTO webhook_config(channel) VALUES($1) ON CONFLICT(singleton) DO UPDATE SET channel=excluded.channel",&[&channel]).await.expect("configure webhook");
    if let Some(key) = channel {
        tokio::spawn(async move {
            let db = ingestion::connect().await;
            loop {
                match deliver(&db, &url, &key).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(e) => {
                        db_err(e);
                    }
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
    }
}

async fn post(url: &str, key: &str, id: i64, data: Value) -> Option<i32> {
    let proto = if url.starts_with("https://") {
        "=https"
    } else {
        "=http"
    };
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--globoff",
            "--noproxy",
            "*",
            "--proto",
            proto,
            "--max-redirs",
            "0",
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "--header",
            "Content-Type: application/json",
            "--header",
            &format!("Idempotency-Key: {key}-{id}"),
            "--data-binary",
            "@-",
            "--url",
            url,
        ])
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child
        .stdin
        .take()?
        .write_all(data.to_string().as_bytes())
        .await
        .ok()?;
    let out = child.wait_with_output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    std::str::from_utf8(&out.stdout).ok()?.parse().ok()
}

async fn deliver(
    db: &Client,
    url: &str,
    key: &str,
) -> std::result::Result<bool, tokio_postgres::Error> {
    let Some(row) = db.query_opt(CLAIM, &[&key]).await? else {
        return Ok(false);
    };
    let (id, attempts, payload): (i64, i32, Value) = (row.get(0), row.get(1), row.get(2));
    let code = if attempts > 5 {
        0
    } else {
        tokio::time::timeout(Duration::from_secs(10), post(url, key, id, payload))
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
    };
    let success = (200..300).contains(&code);
    db.execute(
        "UPDATE webhook_queue SET response=$3,
         delivered=CASE WHEN $4 THEN now() END,
         due=CASE WHEN NOT $4 AND attempts<5 THEN now()+interval '1 second' * power(2,attempts) END
         WHERE notification=$1 AND attempts=$2",
        &[&id, &attempts, &code, &success],
    )
    .await?;
    Ok(true)
}

pub async fn summary(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    user.require(Role::Admin)?;
    let row=a.db().query_one("SELECT jsonb_build_object('channel',c.channel,
        'pending',count(q.notification) FILTER(WHERE due IS NOT NULL),
        'sent',count(delivered),'failed',count(q.notification) FILTER(WHERE delivered IS NULL AND due IS NULL))
        FROM webhook_config c LEFT JOIN webhook_queue q ON q.channel=c.channel GROUP BY c.channel",&[]).await.map_err(db_err)?;
    Ok(Json(row.get(0)))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destination() {
        assert!(valid("http://127.0.0.1:9090/hook"));
        assert!(valid("https://example.invalid/alerts"));
        for url in [
            "http://example.invalid",
            "https://user@example.invalid",
            "https://example.invalid/?a=b",
            "file:///tmp/no",
        ] {
            assert!(!valid(url));
        }
    }
}
