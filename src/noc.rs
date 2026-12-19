//! Native PostgreSQL NOC Command Center, Cardbook, and HA-safe Escalation Engine.

use super::*;
use crate::xlsx::{build_xlsx_bytes, CellVal, Worksheet};
use axum::http::header;
use axum::response::IntoResponse;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::upper_case_acronyms)]
pub enum HostState {
    UP,
    DOWN,
    UNREACH,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::upper_case_acronyms)]
pub enum ServiceState {
    OK,
    WARN,
    CRIT,
    UNKNOWN,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmkHost {
    pub id: i64,
    pub site: String,
    pub host: String,
    pub name: String,
    pub alias: String,
    pub address: String,
    pub folder: String,
    pub mode: String,
    pub state: HostState,
    pub acknowledged: bool,
    pub in_downtime: bool,
    pub output: String,
    pub last_check: String,
    pub state_age_seconds: u64,
    pub services_ok: u32,
    pub services_warn: u32,
    pub services_crit: u32,
    pub services_unknown: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ram_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_health_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_type_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    pub device_category: String,
    pub down_hw_crit: u32,
    pub down_hw_warn: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmkService {
    pub id: String,
    pub check_id: i64,
    pub host_name: String,
    pub description: String,
    pub state: ServiceState,
    pub acknowledged: bool,
    pub in_downtime: bool,
    pub output: String,
    pub last_check: String,
    pub state_age_seconds: u64,
    pub unit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_measured_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertItem {
    pub id: String,
    pub check_id: Option<i64>,
    pub kind: String,
    pub severity: String,
    pub host_name: String,
    pub host_address: String,
    pub folder: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_description: Option<String>,
    pub output: String,
    pub duration_seconds: u64,
    pub acknowledged: bool,
    pub in_downtime: bool,
    pub device_category: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetSummary {
    pub hosts_total: u32,
    pub hosts_up: u32,
    pub hosts_down: u32,
    pub hosts_unreach: u32,
    pub services_total: u32,
    pub services_ok: u32,
    pub services_warn: u32,
    pub services_crit: u32,
    pub services_unknown: u32,
    pub unhandled_problems: u32,
    pub health_score: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_cpu_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_ram_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_disk_health_percent: Option<f64>,
    pub degraded_disks_count: u32,
    pub infra_total: u32,
    pub infra_up: u32,
    pub infra_down: u32,
    pub infra_crit_up: u32,
    pub endpoint_total: u32,
    pub endpoint_up: u32,
    pub endpoint_down: u32,
    pub down_hw_crit_hosts: u32,
    pub down_hw_crit_services: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionInfo {
    pub mode: String,
    pub engine: String,
    pub source: String,
    pub connected: bool,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSnapshot {
    pub timestamp: String,
    pub connection: ConnectionInfo,
    pub summary: FleetSummary,
    pub hosts: Vec<CmkHost>,
    pub services: Vec<CmkService>,
    pub alerts: Vec<AlertItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmtpConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub password: String,
    pub from_header: String,
    pub starttls: bool,
    pub default_to: String,
    #[serde(default)]
    pub default_supervisor_to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramConfig {
    pub enabled: bool,
    #[serde(default)]
    pub bot_token: String,
    pub default_chat_id: String,
    pub default_thread_id: String,
    #[serde(default)]
    pub default_supervisor_chat_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WhatsAppConfig {
    pub enabled: bool,
    pub webhook_url: String,
    #[serde(default)]
    pub bearer_token: String,
    pub default_target: String,
    #[serde(default)]
    pub default_supervisor_target: String,
}

fn default_schedule_mode() -> String {
    "daily_schedule".into()
}
fn default_tz_offset() -> i32 {
    7
}
fn default_noc_times() -> Vec<String> {
    vec!["08:00".into(), "13:00".into()]
}
fn default_user_times() -> Vec<String> {
    vec!["09:00".into(), "14:00".into()]
}
fn default_sup_times() -> Vec<String> {
    vec!["16:00".into()]
}
fn default_signature_title() -> String {
    "RustMon NOC Center".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRulesConfig {
    pub auto_dispatch_enabled: bool,
    pub poll_interval_sec: u64,
    pub cooldown_minutes: u64,
    pub escalate_to_supervisor_after_min: u64,
    pub notify_up_critical: bool,
    pub notify_up_warning: bool,
    pub notify_host_down: bool,
    #[serde(default = "default_schedule_mode")]
    pub schedule_mode: String,
    #[serde(default = "default_tz_offset")]
    pub timezone_offset_hours: i32,
    #[serde(default)]
    pub schedule_weekdays_only: bool,
    #[serde(default = "default_noc_times")]
    pub noc_schedule_times: Vec<String>,
    #[serde(default = "default_user_times")]
    pub user_schedule_times: Vec<String>,
    #[serde(default = "default_sup_times")]
    pub supervisor_schedule_times: Vec<String>,
    #[serde(default = "default_signature_title")]
    pub signature_title: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactPerson {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default)]
    pub whatsapp_number: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostContactProfile {
    pub host_name: String,
    #[serde(default)]
    pub device_type: String,
    #[serde(default)]
    pub pic: ContactPerson,
    #[serde(default)]
    pub it_ops: ContactPerson,
    #[serde(default)]
    pub supervisor: ContactPerson,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationLogEntry {
    pub timestamp: String,
    pub channel: String,
    pub role: String,
    pub host_name: String,
    pub recipient: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(default)]
pub struct NocSettings {
    pub smtp: SmtpConfig,
    pub telegram: TelegramConfig,
    pub whatsapp: WhatsAppConfig,
    pub alert_rules: AlertRulesConfig,
}

impl Default for NocSettings {
    fn default() -> Self {
        Self {
            smtp: SmtpConfig {
                enabled: false,
                host: String::new(),
                port: 587,
                username: String::new(),
                password: String::new(),
                from_header: "RustMon NOC Alert <alert@company.local>".into(),
                starttls: true,
                default_to: String::new(),
                default_supervisor_to: String::new(),
            },
            telegram: TelegramConfig {
                enabled: false,
                bot_token: String::new(),
                default_chat_id: String::new(),
                default_thread_id: String::new(),
                default_supervisor_chat_id: String::new(),
            },
            whatsapp: WhatsAppConfig {
                enabled: false,
                webhook_url: String::new(),
                bearer_token: String::new(),
                default_target: String::new(),
                default_supervisor_target: String::new(),
            },
            alert_rules: AlertRulesConfig {
                auto_dispatch_enabled: false,
                poll_interval_sec: 30,
                cooldown_minutes: 15,
                escalate_to_supervisor_after_min: 15,
                notify_up_critical: true,
                notify_up_warning: false,
                notify_host_down: true,
                schedule_mode: default_schedule_mode(),
                timezone_offset_hours: default_tz_offset(),
                schedule_weekdays_only: false,
                noc_schedule_times: default_noc_times(),
                user_schedule_times: default_user_times(),
                supervisor_schedule_times: default_sup_times(),
                signature_title: default_signature_title(),
            },
        }
    }
}

struct IncidentPayload {
    host_name: String,
    host_address: String,
    folder: String,
    service_description: Option<String>,
    severity: String,
    output: String,
    duration_seconds: u64,
    is_test: bool,
}

fn rate_allowed(scope: &str, actor: &str, max_per_min: usize) -> bool {
    static BUCKETS: OnceLock<Mutex<HashMap<String, Vec<Instant>>>> = OnceLock::new();
    let lock = BUCKETS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = lock.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if map.len() > 512 {
        map.retain(|_, list| {
            list.retain(|&t| now.saturating_duration_since(t) < Duration::from_secs(60));
            !list.is_empty()
        });
    }
    let key = format!("{scope}:{actor}");
    let list = map.entry(key).or_default();
    list.retain(|&t| now.saturating_duration_since(t) < Duration::from_secs(60));
    if list.len() >= max_per_min {
        return false;
    }
    list.push(now);
    true
}

pub async fn page() -> impl IntoResponse {
    (
        [
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "SAMEORIGIN"),
            ("content-security-policy", "frame-ancestors 'self'"),
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ],
        Html(include_str!("../web/noc.html")),
    )
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn is_down_eligible_health_service(description: &str) -> bool {
    let d = description.trim().to_ascii_lowercase();
    d == "battery"
        || d.contains("health_battery")
        || d.contains("battery_health")
        || d.contains("storage_health")
        || d.contains("health_storage")
        || d.starts_with("smart")
}

fn contains_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let tbytes = token.as_bytes();
    if tbytes.is_empty() || bytes.len() < tbytes.len() {
        return false;
    }
    let is_sep = |b: u8| matches!(b, b'.' | b'-' | b'_' | b' ' | b'/');
    let mut i = 0usize;
    while let Some(pos) = haystack[i..].find(token) {
        let start = i + pos;
        let end = start + tbytes.len();
        let left_ok = start == 0 || is_sep(bytes[start - 1]);
        let right_ok = end == bytes.len() || is_sep(bytes[end]) || bytes[end].is_ascii_digit();
        if left_ok && right_ok {
            return true;
        }
        i = start + 1;
    }
    false
}

pub fn classify_device_category(
    host: &str,
    alias: &str,
    site: &str,
    services: &[&str],
    is_snmp_pull: bool,
    custom_device_type: Option<&str>,
) -> String {
    if let Some(dt) = custom_device_type.map(|s| s.trim().to_ascii_lowercase()) {
        if !dt.is_empty() && dt != "auto" {
            if [
                "infra",
                "jaringan",
                "network",
                "mikrotik",
                "router",
                "ruijie",
                "ap",
                "access point",
                "unifi",
                "switch",
                "poe",
                "firewall",
                "server",
            ]
            .iter()
            .any(|k| dt.contains(k))
            {
                return "INFRA".into();
            }
            if [
                "endpoint",
                "client",
                "pc",
                "laptop",
                "pda",
                "android",
                "workstation",
                "kasir",
            ]
            .iter()
            .any(|k| dt.contains(k))
            {
                return "ENDPOINT".into();
            }
        }
    }

    if is_snmp_pull {
        return "INFRA".into();
    }

    let site_l = site.to_ascii_lowercase();
    let name_l = host.to_ascii_lowercase();
    let combined = format!("{name_l} {}", alias.to_ascii_lowercase());

    if site_l.contains("android")
        || site_l.contains("pda")
        || site_l.contains("laptop")
        || site_l.contains("pc")
        || site_l.contains("mobile")
        || name_l.starts_with("pda-")
        || name_l.starts_with("pda_")
        || name_l.starts_with("pc-")
        || name_l.starts_with("pc_")
        || name_l.starts_with("nb-")
        || name_l.starts_with("laptop-")
        || name_l.starts_with("phone-")
    {
        return "ENDPOINT".into();
    }

    let infra_tokens = [
        "jaringan",
        "network",
        "infra",
        "datacenter",
        "mikrotik",
        "routeros",
        "ruijie",
        "reyee",
        "unifi",
        "ubnt",
        "ubiquiti",
        "omada",
        "cisco",
        "fortigate",
        "pfsense",
        "opnsense",
        "router",
        "rtr",
        "switch",
        "sw",
        "poe",
        "ap",
        "wifi",
        "firewall",
        "fw",
        "core",
        "server",
        "srv",
    ];
    if infra_tokens
        .iter()
        .any(|k| contains_token(&combined, k) || contains_token(&site_l, k))
    {
        return "INFRA".into();
    }

    if services.iter().any(|s| {
        let dl = s.to_ascii_lowercase();
        dl == "uptime"
            || dl.contains("ifinoctets")
            || dl.contains("ifoperstatus")
            || dl.contains("snmp")
            || dl.starts_with("poe ")
            || dl.starts_with("ospf ")
            || dl.starts_with("bgp ")
            || dl.starts_with("uplink")
    }) {
        return "INFRA".into();
    }

    "ENDPOINT".into()
}

fn detect_disk_type(desc: &str) -> &'static str {
    let dl = desc.to_ascii_lowercase();
    if dl.contains("nvme") {
        "NVMe"
    } else if dl.contains("ssd") {
        "SSD"
    } else if dl.contains("hdd") {
        "HDD"
    } else {
        "SSD/HDD"
    }
}

fn format_output(service: &str, value: Option<f64>, unit: &str, ack: &str) -> String {
    let u = match unit {
        "percent" => "%",
        "dbm" => "dBm",
        _ => unit,
    };
    let vtxt = match value {
        Some(v) => format!("{service}: {v:.1} {u}"),
        None => format!("{service}: tanpa nilai"),
    };
    if ack.is_empty() {
        vtxt
    } else {
        format!("{vtxt} [ACK: {ack}]")
    }
}

async fn load_contacts_map(db: &Client) -> Result<HashMap<String, HostContactProfile>> {
    let rows = db
        .query(
            "SELECT host_name, device_type, profile FROM noc_contacts ORDER BY host_name",
            &[],
        )
        .await
        .map_err(db_err)?;
    let mut map = HashMap::new();
    for r in rows {
        let host_name: String = r.get(0);
        let device_type: String = r.get(1);
        let val: Value = r.get(2);
        let mut prof: HostContactProfile = serde_json::from_value(val).unwrap_or_default();
        prof.host_name = host_name.clone();
        if !device_type.is_empty() {
            prof.device_type = device_type;
        }
        map.insert(host_name, prof);
    }
    Ok(map)
}

async fn load_settings_only(db: &Client) -> Result<NocSettings> {
    let row = db
        .query_opt(
            "SELECT config FROM noc_settings WHERE singleton = true",
            &[],
        )
        .await
        .map_err(db_err)?;
    match row {
        Some(r) => {
            let val: Value = r.get(0);
            Ok(serde_json::from_value(val).unwrap_or_default())
        }
        None => Ok(NocSettings::default()),
    }
}

async fn append_log(db: &Client, entry: &NotificationLogEntry) {
    if let Err(e) = db
        .execute(
            "INSERT INTO noc_logs(channel, role, host_name, recipient, status, error) VALUES($1,$2,$3,$4,$5,$6)",
            &[
                &entry.channel,
                &entry.role,
                &entry.host_name,
                &entry.recipient,
                &entry.status,
                &entry.error,
            ],
        )
        .await
    {
        db_err(e);
    }
}

async fn build_snapshot(db: &Client, pull: &management::Pull) -> Result<DashboardSnapshot> {
    let started = Instant::now();
    let host_rows = db
        .query(
            "SELECT h.id, h.site, h.host, h.alias, h.mode,
                    extract(epoch FROM h.last_seen)::bigint AS last_seen_s,
                    coalesce(greatest(0, extract(epoch FROM (now() - h.last_seen))::bigint), 999999)::bigint AS age_s
             FROM monitored_hosts h
             WHERE h.status = 'enabled'
             ORDER BY h.site, h.host",
            &[],
        )
        .await
        .map_err(db_err)?;

    let check_rows = db
        .query(
            "SELECT c.id, c.site, c.host, c.service, c.value, c.state, c.unit, c.ack,
                    extract(epoch FROM c.seen)::bigint AS seen_s,
                    greatest(0, extract(epoch FROM (now() - c.changed))::bigint)::bigint AS state_age_s
             FROM checks c
             JOIN monitored_hosts h ON h.site = c.site AND h.host = c.host
             WHERE h.status = 'enabled' AND c.decision = 'active'
             ORDER BY c.site, c.host, c.service",
            &[],
        )
        .await
        .map_err(db_err)?;

    let contacts = load_contacts_map(db).await?;

    let hint_rows = db
        .query(
            "SELECT DISTINCT ON (s.check_id)
                    s.check_id, s.state, s.value, s.unit,
                    extract(epoch FROM s.ts)::bigint AS ts_s
             FROM samples s
             JOIN checks c ON c.id = s.check_id
             WHERE c.decision = 'active'
               AND c.state = 'UNKNOWN'
               AND c.seen < now() - interval '180 seconds'
               AND s.ts >= now() - interval '24 hours'
               AND s.state IN ('OK', 'WARN', 'CRIT')
               AND s.value IS NOT NULL
             ORDER BY s.check_id, s.ts DESC",
            &[],
        )
        .await
        .map_err(db_err)?;
    let mut hints_24h: HashMap<i64, String> = HashMap::new();
    for hr in hint_rows {
        let cid: i64 = hr.get(0);
        let h_state: String = hr.get(1);
        let h_val: Option<f64> = hr.get(2);
        let h_unit: Option<String> = hr.get(3);
        let h_ts: i64 = hr.get(4);
        if let Some(h_val) = h_val {
            let h_unit_str = h_unit.unwrap_or_default();
            let u = match h_unit_str.as_str() {
                "percent" => "%",
                "dbm" => "dBm",
                _ => h_unit_str.as_str(),
            };
            hints_24h.insert(
                cid,
                format!(
                    "Terukur 24j terakhir: {h_state} ({h_val:.1} {u} pada {})",
                    rustmon::format_ts_hm(h_ts, 7)
                ),
            );
        }
    }

    let mut seen_host_sites: HashMap<String, HashSet<String>> = HashMap::new();
    for r in &host_rows {
        let site: String = r.get(1);
        let host: String = r.get(2);
        seen_host_sites.entry(host).or_default().insert(site);
    }
    let dup_hosts: HashSet<String> = seen_host_sites
        .into_iter()
        .filter(|(_, s)| s.len() > 1)
        .map(|(h, _)| h)
        .collect();

    struct RawCheck {
        id: i64,
        service: String,
        value: Option<f64>,
        state: String,
        unit: String,
        ack: String,
        seen_s: i64,
        state_age_s: u64,
    }

    let mut checks_by_host: HashMap<(String, String), Vec<RawCheck>> = HashMap::new();
    for r in check_rows {
        let site: String = r.get(1);
        let host: String = r.get(2);
        let raw = RawCheck {
            id: r.get(0),
            service: r.get(3),
            value: r.get(4),
            state: r.get(5),
            unit: r.get(6),
            ack: r.get(7),
            seen_s: r.get(8),
            state_age_s: r.get::<_, i64>(9).max(0) as u64,
        };
        checks_by_host.entry((site, host)).or_default().push(raw);
    }

    let mut hosts = Vec::with_capacity(host_rows.len());
    let mut services = Vec::new();
    let mut alerts = Vec::new();
    let mut summary = FleetSummary::default();

    let mut cpu_sum = 0.0f64;
    let mut cpu_cnt = 0u32;
    let mut ram_sum = 0.0f64;
    let mut ram_cnt = 0u32;
    let mut disk_sum = 0.0f64;
    let mut disk_cnt = 0u32;

    for r in host_rows {
        let hid: i64 = r.get(0);
        let site: String = r.get(1);
        let host: String = r.get(2);
        let alias: String = r.get(3);
        let mode: String = r.get(4);
        let last_seen_s: Option<i64> = r.get(5);
        let age_s: u64 = r.get::<_, i64>(6).max(0) as u64;

        let disp_name = if dup_hosts.contains(&host) {
            format!("{site}/{host}")
        } else {
            host.clone()
        };

        let host_state = if last_seen_s.is_some() && age_s <= 180 {
            HostState::UP
        } else {
            HostState::DOWN
        };

        let raw_list = checks_by_host
            .remove(&(site.clone(), host.clone()))
            .unwrap_or_default();
        let svc_names: Vec<&str> = raw_list.iter().map(|c| c.service.as_str()).collect();
        let is_snmp = pull
            .target(&site, &host)
            .is_some_and(|addr| addr.starts_with("snmpv3:"));
        let custom_dt = contacts
            .get(&disp_name)
            .or_else(|| contacts.get(&host))
            .map(|p| p.device_type.as_str());

        let category =
            classify_device_category(&host, &alias, &site, &svc_names, is_snmp, custom_dt);

        let mut ok = 0u32;
        let mut warn = 0u32;
        let mut crit = 0u32;
        let mut unk = 0u32;
        let mut down_hw_crit = 0u32;
        let mut down_hw_warn = 0u32;
        let mut all_acked = !raw_list.is_empty();

        let mut cpu_val: Option<f64> = None;
        let mut ram_val: Option<f64> = None;
        let mut smart_disk: Option<(f64, String)> = None;
        let mut free_disk: Option<f64> = None;
        let mut latency_ms: Option<f64> = None;

        for c in &raw_list {
            let st = match c.state.as_str() {
                "OK" => {
                    ok += 1;
                    ServiceState::OK
                }
                "WARN" => {
                    warn += 1;
                    ServiceState::WARN
                }
                "CRIT" => {
                    crit += 1;
                    ServiceState::CRIT
                }
                _ => {
                    unk += 1;
                    ServiceState::UNKNOWN
                }
            };
            let acked = !c.ack.is_empty();
            if st != ServiceState::OK && !acked {
                all_acked = false;
            }
            if host_state != HostState::UP && is_down_eligible_health_service(&c.service) {
                match st {
                    ServiceState::CRIT => down_hw_crit += 1,
                    ServiceState::WARN => down_hw_warn += 1,
                    _ => {}
                }
            }

            let dl = c.service.to_ascii_lowercase();
            if let Some(val) = c.value {
                if cpu_val.is_none()
                    && (dl == "cpu"
                        || dl == "info_cpu"
                        || dl == "cpu_info"
                        || dl.starts_with("cpu"))
                {
                    cpu_val = Some(round1(val.clamp(0.0, 100.0)));
                } else if ram_val.is_none()
                    && !dl.contains("health_ram")
                    && (dl == "memory"
                        || dl == "ram"
                        || dl == "info_ram_usage"
                        || dl.starts_with("memory"))
                {
                    ram_val = Some(round1(val.clamp(0.0, 100.0)));
                } else if dl.starts_with("health_storage")
                    || dl.starts_with("storage_health")
                    || dl.starts_with("disk_health")
                    || dl.starts_with("smart")
                {
                    let h = round1(val.clamp(0.0, 100.0));
                    let dtype = detect_disk_type(&c.service).to_string();
                    if smart_disk.as_ref().is_none_or(|(prev, _)| h < *prev) {
                        smart_disk = Some((h, dtype));
                    }
                } else if dl == "disk" || dl.starts_with("disk.") || dl.starts_with("filesystem") {
                    let free_pct = round1((100.0 - val).clamp(0.0, 100.0));
                    if free_disk.is_none_or(|prev| free_pct < prev) {
                        free_disk = Some(free_pct);
                    }
                }

                if latency_ms.is_none()
                    && (dl.contains("ping")
                        || dl.contains("rta")
                        || dl.contains("rtt")
                        || dl.contains("latency")
                        || matches!(c.unit.as_str(), "ms" | "us" | "s"))
                {
                    let ms = match c.unit.as_str() {
                        "s" => val * 1000.0,
                        "us" => val / 1000.0,
                        _ => val,
                    };
                    if ms > 0.0 && ms.is_finite() {
                        latency_ms = Some(round2(ms));
                    }
                }
            }

            let stale_health_hint = if st == ServiceState::UNKNOWN
                && is_down_eligible_health_service(&c.service)
                && rustmon::now_unix().saturating_sub(c.seen_s) > 180
            {
                hints_24h.get(&c.id).cloned()
            } else {
                None
            };
            let base_out = format_output(&c.service, c.value, &c.unit, &c.ack);
            let out_text = if let Some(ref hint) = stale_health_hint {
                format!("{base_out} · {hint}")
            } else {
                base_out
            };
            services.push(CmkService {
                id: c.id.to_string(),
                check_id: c.id,
                host_name: disp_name.clone(),
                description: c.service.clone(),
                state: st,
                acknowledged: acked,
                in_downtime: false,
                output: out_text.clone(),
                last_check: rustmon::format_utc_rfc3339(c.seen_s),
                state_age_seconds: c.state_age_s,
                unit: c.unit.clone(),
                last_measured_hint: stale_health_hint,
            });

            if matches!(st, ServiceState::WARN | ServiceState::CRIT) {
                let include_alert = host_state == HostState::UP
                    || category == "INFRA"
                    || is_down_eligible_health_service(&c.service);
                if include_alert {
                    let sev = if st == ServiceState::CRIT {
                        "CRITICAL"
                    } else {
                        "WARNING"
                    };
                    alerts.push(AlertItem {
                        id: format!("svc:{}", c.id),
                        check_id: Some(c.id),
                        kind: "SERVICE".into(),
                        severity: sev.into(),
                        host_name: disp_name.clone(),
                        host_address: site.clone(),
                        folder: format!("/{site}"),
                        service_description: Some(c.service.clone()),
                        output: out_text,
                        duration_seconds: c.state_age_s,
                        acknowledged: acked,
                        in_downtime: false,
                        device_category: category.clone(),
                    });
                }
            }
        }

        let (disk_health, disk_type_label, degraded) = if let Some((h, lbl)) = smart_disk {
            (Some(h), Some(lbl), h <= 80.0)
        } else if let Some(free_pct) = free_disk {
            (Some(free_pct), Some("FREE".into()), free_pct <= 15.0)
        } else {
            (None, None, false)
        };

        if host_state == HostState::UP {
            if let Some(c) = cpu_val {
                cpu_sum += c;
                cpu_cnt += 1;
            }
            if let Some(m) = ram_val {
                ram_sum += m;
                ram_cnt += 1;
            }
            if let Some(d) = disk_health {
                disk_sum += d;
                disk_cnt += 1;
            }
        }
        if degraded {
            summary.degraded_disks_count += 1;
        }

        summary.hosts_total += 1;
        summary.services_total += ok + warn + crit + unk;
        summary.services_ok += ok;
        summary.services_warn += warn;
        summary.services_crit += crit;
        summary.services_unknown += unk;

        if category == "INFRA" {
            summary.infra_total += 1;
            if host_state == HostState::UP {
                summary.infra_up += 1;
                if crit > 0 {
                    summary.infra_crit_up += 1;
                }
            } else {
                summary.infra_down += 1;
            }
        } else {
            summary.endpoint_total += 1;
            if host_state == HostState::UP {
                summary.endpoint_up += 1;
            } else {
                summary.endpoint_down += 1;
                if down_hw_crit > 0 {
                    summary.down_hw_crit_hosts += 1;
                    summary.down_hw_crit_services += down_hw_crit;
                }
            }
        }

        match host_state {
            HostState::UP => summary.hosts_up += 1,
            HostState::DOWN => {
                summary.hosts_down += 1;
                if category == "INFRA" {
                    alerts.push(AlertItem {
                        id: format!("host:{hid}"),
                        check_id: None,
                        kind: "HOST".into(),
                        severity: "DOWN".into(),
                        host_name: disp_name.clone(),
                        host_address: site.clone(),
                        folder: format!("/{site}"),
                        service_description: None,
                        output: format!("Tidak ada laporan agen dalam {age_s} detik"),
                        duration_seconds: age_s,
                        acknowledged: all_acked && !raw_list.is_empty(),
                        in_downtime: false,
                        device_category: category.clone(),
                    });
                }
            }
            HostState::UNREACH => summary.hosts_unreach += 1,
        }

        let host_out = if host_state == HostState::UP {
            format!("Online ({ok} OK, {warn} WARN, {crit} CRIT)")
        } else {
            format!("Offline (update terakhir {age_s} dtk lalu)")
        };

        hosts.push(CmkHost {
            id: hid,
            site: site.clone(),
            host: host.clone(),
            name: disp_name,
            alias,
            address: format!("site: {site} ({mode})"),
            folder: format!("/{site}"),
            mode,
            state: host_state,
            acknowledged: host_state != HostState::UP && all_acked,
            in_downtime: false,
            output: host_out,
            last_check: last_seen_s
                .map(rustmon::format_utc_rfc3339)
                .unwrap_or_else(|| "Belum pernah".into()),
            state_age_seconds: age_s,
            services_ok: ok,
            services_warn: warn,
            services_crit: crit,
            services_unknown: unk,
            cpu_percent: if host_state == HostState::UP {
                cpu_val
            } else {
                None
            },
            ram_percent: if host_state == HostState::UP {
                ram_val
            } else {
                None
            },
            disk_health_percent: disk_health,
            disk_type_label,
            latency_ms,
            device_category: category,
            down_hw_crit,
            down_hw_warn,
        });
    }

    summary.unhandled_problems = alerts.iter().filter(|a| !a.acknowledged).count() as u32;
    summary.avg_cpu_percent = (cpu_cnt > 0).then(|| round1(cpu_sum / f64::from(cpu_cnt)));
    summary.avg_ram_percent = (ram_cnt > 0).then(|| round1(ram_sum / f64::from(ram_cnt)));
    summary.avg_disk_health_percent =
        (disk_cnt > 0).then(|| round1(disk_sum / f64::from(disk_cnt)));

    let base_units = f64::from(summary.hosts_total.max(1));
    let penalty = f64::from(summary.infra_down) * 12.0
        + f64::from(summary.infra_crit_up) * 5.0
        + f64::from(summary.services_crit) * 1.5
        + f64::from(summary.services_warn) * 0.5;
    summary.health_score = round1((100.0 - (penalty / base_units) * 10.0).clamp(0.0, 100.0));

    let latency_ms = started.elapsed().as_millis() as u64;
    Ok(DashboardSnapshot {
        timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
        connection: ConnectionInfo {
            mode: "live".into(),
            engine: "rustmon-native".into(),
            source: "postgresql".into(),
            connected: true,
            latency_ms,
        },
        summary,
        hosts,
        services,
        alerts,
    })
}

pub async fn overview(State(a): Shared, Extension(user): Extension<User>) -> Result<Json<Value>> {
    let role = user.require(Role::Viewer)?;
    let snap = build_snapshot(a.db(), &a.pull).await?;
    let mut val = serde_json::to_value(&snap).unwrap_or_default();
    val["role"] = Value::from(role);
    val["actor"] = Value::from(user.actor);
    Ok(Json(val))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AckPayload {
    id: String,
    kind: String,
    host_name: String,
    service_description: Option<String>,
    comment: String,
}

pub async fn acknowledge(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(p): Json<AckPayload>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    let note = if p.comment.trim().is_empty() {
        "Acknowledged dari RustMon NOC"
    } else {
        p.comment.trim()
    };
    if note.len() > 500 || p.host_name.trim().is_empty() {
        return Err(Code::BAD_REQUEST);
    }

    let updated = if let Ok(cid) = p.id.strip_prefix("svc:").unwrap_or(&p.id).parse::<i64>() {
        a.db()
            .execute(
                "UPDATE checks SET ack = $2 WHERE id = $1 AND state <> 'OK'",
                &[&cid, &note],
            )
            .await
            .map_err(db_err)?
    } else if let Some(svc) = p.service_description.as_deref() {
        if let Some((site, host)) = p.host_name.split_once('/') {
            a.db()
                .execute(
                    "UPDATE checks SET ack = $4 WHERE site = $1 AND host = $2 AND service = $3 AND decision = 'active' AND state <> 'OK'",
                    &[&site, &host, &svc, &note],
                )
                .await
                .map_err(db_err)?
        } else {
            a.db()
                .execute(
                    "UPDATE checks SET ack = $3 WHERE host = $1 AND service = $2 AND decision = 'active' AND state <> 'OK'",
                    &[&p.host_name, &svc, &note],
                )
                .await
                .map_err(db_err)?
        }
    } else if p.kind.eq_ignore_ascii_case("HOST") {
        if let Some((site, host)) = p.host_name.split_once('/') {
            a.db()
                .execute(
                    "UPDATE checks SET ack = $3 WHERE site = $1 AND host = $2 AND decision = 'active' AND state <> 'OK'",
                    &[&site, &host, &note],
                )
                .await
                .map_err(db_err)?
        } else {
            a.db()
                .execute(
                    "UPDATE checks SET ack = $2 WHERE host = $1 AND decision = 'active' AND state <> 'OK'",
                    &[&p.host_name, &note],
                )
                .await
                .map_err(db_err)?
        }
    } else {
        0
    };

    if updated == 0 {
        return Err(Code::CONFLICT);
    }
    Ok(Json(serde_json::json!({ "ok": true, "updated": updated })))
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct NocExportQuery {
    format: String,
}

pub async fn export(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(q): Query<NocExportQuery>,
) -> Result<impl IntoResponse> {
    user.require(Role::Viewer)?;
    let snap = build_snapshot(a.db(), &a.pull).await?;
    let stamp = rustmon::now_unix();
    let fmt = q.format.trim().to_ascii_lowercase();

    if fmt == "csv" || fmt == "csv_semi" {
        let sep = if fmt == "csv_semi" { ';' } else { ',' };
        let sep_s = sep.to_string();
        let mut csv = String::from("\u{FEFF}");
        csv.push_str(&format!(
            "Host{sep}Site{sep}Kategori{sep}Status{sep}CPU (%){sep}RAM (%){sep}Disk Type{sep}Disk Health (%){sep}RTT (ms){sep}OK{sep}WARN{sep}CRIT{sep}Output\r\n"
        ));
        for h in &snap.hosts {
            let row = [
                rustmon::csv_cell(&h.name, sep),
                rustmon::csv_cell(&h.site, sep),
                h.device_category.clone(),
                format!("{:?}", h.state),
                h.cpu_percent.map(|v| format!("{v:.1}")).unwrap_or_default(),
                h.ram_percent.map(|v| format!("{v:.1}")).unwrap_or_default(),
                rustmon::csv_cell(h.disk_type_label.as_deref().unwrap_or("-"), sep),
                h.disk_health_percent
                    .map(|v| format!("{v:.1}"))
                    .unwrap_or_default(),
                h.latency_ms.map(|v| format!("{v:.2}")).unwrap_or_default(),
                h.services_ok.to_string(),
                h.services_warn.to_string(),
                h.services_crit.to_string(),
                rustmon::csv_cell(&h.output, sep),
            ];
            csv.push_str(&row.join(&sep_s));
            csv.push_str("\r\n");
        }
        return Ok((
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"rustmon_noc_{stamp}.csv\""),
                ),
                (header::CACHE_CONTROL, "no-store".to_string()),
            ],
            csv.into_bytes(),
        )
            .into_response());
    }

    let mut rows = vec![vec![
        CellVal::StyledText("Host".into(), 1),
        CellVal::StyledText("Site".into(), 1),
        CellVal::StyledText("Kategori".into(), 1),
        CellVal::StyledText("Status".into(), 1),
        CellVal::StyledText("CPU (%)".into(), 1),
        CellVal::StyledText("RAM (%)".into(), 1),
        CellVal::StyledText("Disk Tipe".into(), 1),
        CellVal::StyledText("Disk Health (%)".into(), 1),
        CellVal::StyledText("RTT (ms)".into(), 1),
        CellVal::StyledText("OK".into(), 1),
        CellVal::StyledText("WARN".into(), 1),
        CellVal::StyledText("CRIT".into(), 1),
        CellVal::StyledText("Output".into(), 1),
    ]];
    for h in &snap.hosts {
        let st_txt = format!("{:?}", h.state);
        let st_style = match h.state {
            HostState::UP => 2,
            HostState::DOWN => 4,
            HostState::UNREACH => 3,
        };
        rows.push(vec![
            CellVal::Text(h.name.clone()),
            CellVal::Text(h.site.clone()),
            CellVal::Text(h.device_category.clone()),
            CellVal::StyledText(st_txt, st_style),
            h.cpu_percent.map(CellVal::Num).unwrap_or(CellVal::Empty),
            h.ram_percent.map(CellVal::Num).unwrap_or(CellVal::Empty),
            CellVal::Text(h.disk_type_label.clone().unwrap_or_else(|| "-".into())),
            h.disk_health_percent
                .map(CellVal::Num)
                .unwrap_or(CellVal::Empty),
            h.latency_ms.map(CellVal::Num).unwrap_or(CellVal::Empty),
            CellVal::Num(f64::from(h.services_ok)),
            CellVal::Num(f64::from(h.services_warn)),
            CellVal::Num(f64::from(h.services_crit)),
            CellVal::Text(h.output.clone()),
        ]);
    }
    let bytes = build_xlsx_bytes(
        &[Worksheet {
            name: "NOC Hosts".into(),
            rows,
        }],
        None,
    );
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"rustmon_noc_{stamp}.xlsx\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    )
        .into_response())
}

fn to_public_settings_json(
    s: &NocSettings,
    contacts: &HashMap<String, HostContactProfile>,
    logs: &[NotificationLogEntry],
) -> Value {
    serde_json::json!({
        "smtp": {
            "enabled": s.smtp.enabled,
            "host": s.smtp.host,
            "port": s.smtp.port,
            "username": s.smtp.username,
            "hasPassword": !s.smtp.password.is_empty(),
            "fromHeader": s.smtp.from_header,
            "starttls": s.smtp.starttls,
            "defaultTo": s.smtp.default_to,
            "defaultSupervisorTo": s.smtp.default_supervisor_to,
        },
        "telegram": {
            "enabled": s.telegram.enabled,
            "hasBotToken": !s.telegram.bot_token.is_empty(),
            "defaultChatId": s.telegram.default_chat_id,
            "defaultThreadId": s.telegram.default_thread_id,
            "defaultSupervisorChatId": s.telegram.default_supervisor_chat_id,
        },
        "whatsapp": {
            "enabled": s.whatsapp.enabled,
            "webhookUrl": s.whatsapp.webhook_url,
            "hasBearerToken": !s.whatsapp.bearer_token.is_empty(),
            "defaultTarget": s.whatsapp.default_target,
            "defaultSupervisorTarget": s.whatsapp.default_supervisor_target,
        },
        "alertRules": s.alert_rules,
        "contacts": contacts,
        "logs": logs,
    })
}

async fn load_recent_logs(db: &Client) -> Result<Vec<NotificationLogEntry>> {
    let rows = db
        .query(
            "SELECT extract(epoch FROM ts)::bigint AS ts_s, channel, role, host_name, recipient, status, error
             FROM noc_logs
             ORDER BY id DESC
             LIMIT 100",
            &[],
        )
        .await
        .map_err(db_err)?;
    Ok(rows
        .into_iter()
        .map(|r| NotificationLogEntry {
            timestamp: rustmon::format_utc_rfc3339(r.get::<_, i64>(0)),
            channel: r.get(1),
            role: r.get(2),
            host_name: r.get(3),
            recipient: r.get(4),
            status: r.get(5),
            error: r.get(6),
        })
        .collect())
}

pub async fn get_settings(
    State(a): Shared,
    Extension(user): Extension<User>,
) -> Result<Json<Value>> {
    user.require(Role::Viewer)?;
    let cfg = load_settings_only(a.db()).await?;
    let contacts = load_contacts_map(a.db()).await?;
    let logs = load_recent_logs(a.db()).await?;
    Ok(Json(to_public_settings_json(&cfg, &contacts, &logs)))
}

fn sanitize_time_list(arr: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for item in arr {
        if let Some(raw) = item.as_str() {
            let parts: Vec<&str> = raw.trim().split(':').collect();
            if parts.len() == 2 {
                if let (Ok(h), Ok(m)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                    if h <= 23 && m <= 59 {
                        let norm = format!("{h:02}:{m:02}");
                        if !out.contains(&norm) {
                            out.push(norm);
                        }
                    }
                }
            }
        }
    }
    out.sort();
    out
}

pub fn merge_settings_patch(
    mut cur: NocSettings,
    body: &Value,
) -> std::result::Result<NocSettings, &'static str> {
    if let Some(smtp) = body.get("smtp") {
        if let Some(b) = smtp.get("enabled").and_then(|v| v.as_bool()) {
            cur.smtp.enabled = b;
        }
        if let Some(v) = smtp.get("host").and_then(|v| v.as_str()) {
            let h = v.trim();
            if !h.is_empty() && !rustmon::valid_id(h) {
                return Err("Host SMTP tidak valid");
            }
            cur.smtp.host = h.to_string();
        }
        if let Some(p) = smtp.get("port").and_then(|v| v.as_u64()) {
            cur.smtp.port = (p.clamp(1, 65_535)) as u16;
        }
        if let Some(v) = smtp.get("username").and_then(|v| v.as_str()) {
            cur.smtp.username = v.trim().to_string();
        }
        if let Some(pw) = smtp.get("password").and_then(|v| v.as_str()) {
            if !pw.is_empty() && pw != "••••••••" {
                cur.smtp.password = pw.to_string();
            }
        }
        if let Some(v) = smtp.get("fromHeader").and_then(|v| v.as_str()) {
            cur.smtp.from_header = v.trim().replace(['\r', '\n'], "");
        }
        if let Some(b) = smtp.get("starttls").and_then(|v| v.as_bool()) {
            cur.smtp.starttls = b;
        }
        if let Some(v) = smtp.get("defaultTo").and_then(|v| v.as_str()) {
            cur.smtp.default_to = v.trim().to_string();
        }
        if let Some(v) = smtp.get("defaultSupervisorTo").and_then(|v| v.as_str()) {
            cur.smtp.default_supervisor_to = v.trim().to_string();
        }
    }

    if let Some(tg) = body.get("telegram") {
        if let Some(b) = tg.get("enabled").and_then(|v| v.as_bool()) {
            cur.telegram.enabled = b;
        }
        if let Some(tok) = tg.get("botToken").and_then(|v| v.as_str()) {
            let t = tok.trim();
            if !t.is_empty() && t != "••••••••" {
                if !valid_telegram_token(t) {
                    return Err("Format Telegram Bot Token tidak valid");
                }
                cur.telegram.bot_token = t.to_string();
            }
        }
        if let Some(v) = tg.get("defaultChatId").and_then(|v| v.as_str()) {
            cur.telegram.default_chat_id = v.trim().to_string();
        }
        if let Some(v) = tg.get("defaultThreadId").and_then(|v| v.as_str()) {
            cur.telegram.default_thread_id = v.trim().to_string();
        }
        if let Some(v) = tg.get("defaultSupervisorChatId").and_then(|v| v.as_str()) {
            cur.telegram.default_supervisor_chat_id = v.trim().to_string();
        }
    }

    if let Some(wa) = body.get("whatsapp") {
        if let Some(b) = wa.get("enabled").and_then(|v| v.as_bool()) {
            cur.whatsapp.enabled = b;
        }
        if let Some(v) = wa.get("webhookUrl").and_then(|v| v.as_str()) {
            let u = v.trim();
            if !u.is_empty() && !valid_outbound_url(u) {
                return Err("URL webhook WhatsApp harus https://");
            }
            cur.whatsapp.webhook_url = u.to_string();
        }
        if let Some(tok) = wa.get("bearerToken").and_then(|v| v.as_str()) {
            let t = tok.trim();
            if !t.is_empty() && t != "••••••••" {
                if t.contains(['\r', '\n', '\0']) {
                    return Err("Bearer token tidak valid");
                }
                cur.whatsapp.bearer_token = t.to_string();
            }
        }
        if let Some(v) = wa.get("defaultTarget").and_then(|v| v.as_str()) {
            cur.whatsapp.default_target = v.trim().to_string();
        }
        if let Some(v) = wa.get("defaultSupervisorTarget").and_then(|v| v.as_str()) {
            cur.whatsapp.default_supervisor_target = v.trim().to_string();
        }
    }

    if let Some(rules) = body.get("alertRules") {
        if let Some(b) = rules.get("autoDispatchEnabled").and_then(|v| v.as_bool()) {
            cur.alert_rules.auto_dispatch_enabled = b;
        }
        if let Some(n) = rules.get("pollIntervalSec").and_then(|v| v.as_u64()) {
            cur.alert_rules.poll_interval_sec = n.clamp(15, 3600);
        }
        if let Some(n) = rules.get("cooldownMinutes").and_then(|v| v.as_u64()) {
            cur.alert_rules.cooldown_minutes = n.clamp(1, 1440);
        }
        if let Some(n) = rules
            .get("escalateToSupervisorAfterMin")
            .and_then(|v| v.as_u64())
        {
            cur.alert_rules.escalate_to_supervisor_after_min = n.min(1440);
        }
        if let Some(b) = rules.get("notifyUpCritical").and_then(|v| v.as_bool()) {
            cur.alert_rules.notify_up_critical = b;
        }
        if let Some(b) = rules.get("notifyUpWarning").and_then(|v| v.as_bool()) {
            cur.alert_rules.notify_up_warning = b;
        }
        if let Some(b) = rules.get("notifyHostDown").and_then(|v| v.as_bool()) {
            cur.alert_rules.notify_host_down = b;
        }
        if let Some(v) = rules.get("scheduleMode").and_then(|v| v.as_str()) {
            let m = v.trim();
            if matches!(m, "daily_schedule" | "interval" | "both") {
                cur.alert_rules.schedule_mode = m.to_string();
            }
        }
        if let Some(tz) = rules.get("timezoneOffsetHours").and_then(|v| v.as_i64()) {
            cur.alert_rules.timezone_offset_hours = (tz as i32).clamp(-12, 14);
        }
        if let Some(b) = rules.get("scheduleWeekdaysOnly").and_then(|v| v.as_bool()) {
            cur.alert_rules.schedule_weekdays_only = b;
        }
        if let Some(arr) = rules.get("nocScheduleTimes").and_then(|v| v.as_array()) {
            cur.alert_rules.noc_schedule_times = sanitize_time_list(arr);
        }
        if let Some(arr) = rules.get("userScheduleTimes").and_then(|v| v.as_array()) {
            cur.alert_rules.user_schedule_times = sanitize_time_list(arr);
        }
        if let Some(arr) = rules
            .get("supervisorScheduleTimes")
            .and_then(|v| v.as_array())
        {
            cur.alert_rules.supervisor_schedule_times = sanitize_time_list(arr);
        }
        if let Some(v) = rules.get("signatureTitle").and_then(|v| v.as_str()) {
            let t = v.trim();
            if !t.is_empty() && t.len() <= 80 {
                cur.alert_rules.signature_title = t.to_string();
            }
        }
    }

    Ok(cur)
}

pub async fn save_settings(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>)> {
    user.require(Role::Admin)?;
    let cur = load_settings_only(a.db()).await?;
    let updated = match merge_settings_patch(cur, &body) {
        Ok(cfg) => cfg,
        Err(msg) => {
            return Ok((
                Code::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": msg })),
            ));
        }
    };
    let json_cfg = serde_json::to_value(&updated).unwrap_or_default();
    a.db()
        .execute(
            "INSERT INTO noc_settings(singleton, config, updated_at) VALUES(true, $1, now())
             ON CONFLICT(singleton) DO UPDATE SET config = excluded.config, updated_at = now()",
            &[&json_cfg],
        )
        .await
        .map_err(db_err)?;
    let contacts = load_contacts_map(a.db()).await?;
    let logs = load_recent_logs(a.db()).await?;
    Ok((
        Code::OK,
        Json(serde_json::json!({
            "ok": true,
            "settings": to_public_settings_json(&updated, &contacts, &logs),
        })),
    ))
}

pub async fn upsert_contact(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(mut profile): Json<HostContactProfile>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    profile.host_name = profile.host_name.trim().to_string();
    if profile.host_name.is_empty() || profile.host_name.len() > 201 {
        return Err(Code::BAD_REQUEST);
    }
    let existing = a
        .db()
        .query_opt(
            "SELECT device_type, profile FROM noc_contacts WHERE host_name = $1",
            &[&profile.host_name],
        )
        .await
        .map_err(db_err)?;
    if let Some(row) = existing {
        let prev_dt: String = row.get(0);
        let prev_prof: HostContactProfile = serde_json::from_value(row.get(1)).unwrap_or_default();
        if profile.device_type == "__keep__" {
            profile.device_type = prev_dt;
        }
        let is_blank = |c: &ContactPerson| {
            c.name.is_empty()
                && c.email.is_empty()
                && c.telegram_chat_id.is_empty()
                && c.whatsapp_number.is_empty()
        };
        if is_blank(&profile.pic) && is_blank(&profile.it_ops) && is_blank(&profile.supervisor) {
            profile.pic = prev_prof.pic;
            profile.it_ops = prev_prof.it_ops;
            profile.supervisor = prev_prof.supervisor;
        }
    } else if profile.device_type == "__keep__" {
        profile.device_type.clear();
    }

    let prof_json = serde_json::to_value(&profile).unwrap_or_default();
    a.db()
        .execute(
            "INSERT INTO noc_contacts(host_name, device_type, profile, updated_at) VALUES($1,$2,$3,now())
             ON CONFLICT(host_name) DO UPDATE SET device_type=excluded.device_type, profile=excluded.profile, updated_at=now()",
            &[&profile.host_name, &profile.device_type, &prof_json],
        )
        .await
        .map_err(db_err)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Default, Deserialize)]
#[serde(default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteContactQuery {
    host_name: String,
}

pub async fn delete_contact(
    State(a): Shared,
    Extension(user): Extension<User>,
    Query(q): Query<DeleteContactQuery>,
) -> Result<Json<Value>> {
    user.require(Role::Operator)?;
    let key = q.host_name.trim();
    if key.is_empty() {
        return Err(Code::BAD_REQUEST);
    }
    a.db()
        .execute("DELETE FROM noc_contacts WHERE host_name = $1", &[&key])
        .await
        .map_err(db_err)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub fn valid_outbound_url(url: &str) -> bool {
    let Ok(uri) = url.parse::<axum::http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    !host.is_empty()
        && !url.contains(['@', '\\', '\r', '\n', ' '])
        && !url.bytes().any(|b| b < 0x20)
        && (uri.scheme_str() == Some("https")
            || (uri.scheme_str() == Some("http") && host == "127.0.0.1"))
}

pub fn valid_telegram_token(tok: &str) -> bool {
    (1..=128).contains(&tok.len())
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_-".contains(&b))
}

pub fn sanitize_email_addr(raw: &str) -> Option<String> {
    let s = raw.trim();
    let candidate = if let (Some(a), Some(b)) = (s.find('<'), s.rfind('>')) {
        if b > a + 1 {
            s[a + 1..b].trim()
        } else {
            return None;
        }
    } else {
        s
    };
    if candidate.is_empty()
        || candidate.len() > 254
        || candidate.starts_with('-')
        || candidate
            .bytes()
            .any(|b| b <= 0x20 || b"<>\\,;\"'".contains(&b))
    {
        return None;
    }
    let (local, domain) = candidate.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    if !(rustmon::valid_id(domain) && (domain.contains('.') || domain == "localhost")) {
        return None;
    }
    Some(candidate.to_string())
}

async fn curl_post_json(
    url: &str,
    bearer: Option<&str>,
    body: &Value,
) -> std::result::Result<(), String> {
    if !valid_outbound_url(url) {
        return Err("URL tujuan tidak diizinkan (wajib HTTPS)".into());
    }
    let proto = if url.starts_with("https://") {
        "=https"
    } else {
        "=http"
    };
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "--silent",
        "--show-error",
        "--globoff",
        "--noproxy",
        "*",
        "--proto",
        proto,
        "--max-redirs",
        "0",
        "--connect-timeout",
        "4",
        "--max-time",
        "10",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}",
        "--header",
        "Content-Type: application/json",
    ]);
    if let Some(tok) = bearer {
        if !tok.trim().is_empty() && !tok.contains(['\r', '\n', '\0']) {
            cmd.args(["--header", &format!("Authorization: Bearer {}", tok.trim())]);
        }
    }
    cmd.args(["--data-binary", "@-", "--url", url])
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Gagal menjalankan curl: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body.to_string().as_bytes()).await;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("Timeout atau error proses curl: {e}"))?;
    let code: u16 = std::str::from_utf8(&out.stdout)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    if out.status.success() && (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("Endpoint eksternal mengembalikan HTTP {code}"))
    }
}

async fn send_telegram_message(
    cfg: &TelegramConfig,
    chat_id: &str,
    html_text: &str,
) -> std::result::Result<(), String> {
    let tok = cfg.bot_token.trim();
    if !valid_telegram_token(tok) || chat_id.trim().is_empty() {
        return Err("Bot Token atau Chat ID Telegram tidak valid/kosong".into());
    }
    let base = std::env::var("TELEGRAM_API_BASE")
        .ok()
        .filter(|s| valid_outbound_url(s.trim()))
        .unwrap_or_else(|| "https://api.telegram.org".into());
    let url = format!("{}/bot{tok}/sendMessage", base.trim_end_matches('/'));
    let mut payload = serde_json::json!({
        "chat_id": chat_id.trim(),
        "text": html_text,
        "parse_mode": "HTML",
        "disable_web_page_preview": true,
    });
    if let Ok(tid) = cfg.default_thread_id.trim().parse::<i64>() {
        if tid > 0 {
            payload["message_thread_id"] = Value::from(tid);
        }
    }
    curl_post_json(&url, None, &payload).await
}

async fn send_whatsapp_webhook(
    cfg: &WhatsAppConfig,
    target: &str,
    plain_text: &str,
) -> std::result::Result<(), String> {
    if cfg.webhook_url.trim().is_empty() || target.trim().is_empty() {
        return Err("Webhook URL atau nomor tujuan WhatsApp kosong".into());
    }
    let payload = serde_json::json!({
        "target": target.trim(),
        "to": target.trim(),
        "message": plain_text,
        "text": plain_text,
    });
    curl_post_json(
        cfg.webhook_url.trim(),
        Some(cfg.bearer_token.as_str()),
        &payload,
    )
    .await
}

async fn send_smtp_email(
    cfg: &SmtpConfig,
    to_addr: &str,
    subject: &str,
    body: &str,
) -> std::result::Result<(), String> {
    let host = cfg.host.trim();
    if !rustmon::valid_id(host) || cfg.port == 0 {
        return Err("Host atau port SMTP tidak valid".into());
    }
    let to_clean = sanitize_email_addr(to_addr).ok_or("Alamat email tujuan tidak valid")?;
    let from_header_clean = cfg.from_header.trim().replace(['\r', '\n'], "");
    let from_clean = sanitize_email_addr(&from_header_clean)
        .or_else(|| sanitize_email_addr(&cfg.username))
        .unwrap_or_else(|| "noc@localhost".into());
    let subj_clean = subject.replace(['\r', '\n'], " ");

    let url = if cfg.port == 465 {
        format!("smtps://{host}:{}", cfg.port)
    } else {
        format!("smtp://{host}:{}", cfg.port)
    };
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "5",
        "--max-time",
        "12",
        "--mail-from",
        &from_clean,
        "--mail-rcpt",
        &to_clean,
        "--upload-file",
        "-",
        "--url",
        &url,
    ]);
    if cfg.port == 465 || cfg.starttls {
        cmd.arg("--ssl-reqd");
    }
    if !cfg.username.trim().is_empty() && !cfg.username.contains(['\r', '\n', '\0']) {
        let pass = cfg.password.replace(['\r', '\n', '\0'], "");
        cmd.args(["--user", &format!("{}:{pass}", cfg.username.trim())]);
    }
    let from_disp = if from_header_clean.is_empty() {
        from_clean.clone()
    } else {
        from_header_clean
    };
    let body_crlf = body.replace("\r\n", "\n").replace('\n', "\r\n");
    let raw_mail = format!(
        "From: {from_disp}\r\nTo: {to_clean}\r\nSubject: {subj_clean}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body_crlf}\r\n"
    );

    let mut child = cmd
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Gagal menjalankan curl SMTP: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(raw_mail.as_bytes()).await;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("Timeout atau error curl SMTP: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("SMTP curl gagal: {msg}"))
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn format_duration(sec: u64) -> String {
    if sec < 60 {
        format!("{sec} dtk")
    } else if sec < 3600 {
        format!("{} mnt", sec / 60)
    } else {
        let h = sec / 3600;
        let m = (sec % 3600) / 60;
        if m > 0 {
            format!("{h} jam {m} mnt")
        } else {
            format!("{h} jam")
        }
    }
}

fn build_plain_body(inc: &IncidentPayload, role: &str, contact_name: &str) -> String {
    let header = if inc.is_test {
        "=== UJI COBA NOTIFIKASI RUSTMON NOC ==="
    } else {
        "=== RUSTMON NOC ALERT ==="
    };
    let target = if contact_name.is_empty() {
        role.to_string()
    } else {
        format!("{contact_name} ({role})")
    };
    let mut lines = vec![
        header.to_string(),
        format!("Tujuan   : {target}"),
        format!("Severity : {}", inc.severity),
        format!("Host     : {} ({})", inc.host_name, inc.host_address),
        format!("Site     : {}", inc.folder),
    ];
    if let Some(svc) = &inc.service_description {
        lines.push(format!("Service  : {svc}"));
    }
    lines.push(format!(
        "Durasi   : {}",
        format_duration(inc.duration_seconds)
    ));
    lines.push(format!("Detail   : {}", inc.output));
    lines.push(format!(
        "Waktu    : {}",
        rustmon::format_ts_hms(rustmon::now_unix(), 7)
    ));
    lines.join("\n")
}

fn build_telegram_html(inc: &IncidentPayload, role: &str, contact_name: &str) -> String {
    let prefix = if inc.is_test {
        "[TEST ALERT] "
    } else {
        "[NOC ALERT] "
    };
    let target = if contact_name.is_empty() {
        escape_html(role)
    } else {
        format!("{} ({})", escape_html(contact_name), escape_html(role))
    };
    let mut lines = vec![
        format!(
            "<b>{}{}</b>",
            escape_html(prefix),
            escape_html(&inc.severity)
        ),
        format!("<b>Tujuan:</b> {target}"),
        format!(
            "<b>Host:</b> <code>{}</code> ({})",
            escape_html(&inc.host_name),
            escape_html(&inc.host_address)
        ),
    ];
    if let Some(svc) = &inc.service_description {
        lines.push(format!("<b>Service:</b> <code>{}</code>", escape_html(svc)));
    }
    lines.push(format!(
        "<b>Durasi:</b> {}",
        escape_html(&format_duration(inc.duration_seconds))
    ));
    lines.push(format!("<b>Output:</b> {}", escape_html(&inc.output)));
    lines.join("\n")
}

async fn send_role_channels(
    db: &Client,
    cfg: &NocSettings,
    role: &str,
    contact: (&str, &str, &str, &str),
    inc: &IncidentPayload,
) -> Vec<Value> {
    let (name, email, tg_chat, wa_num) = contact;
    let subject = format!(
        "[NOC ALERT] {} - {}{}",
        inc.severity,
        inc.host_name,
        inc.service_description
            .as_ref()
            .map(|s| format!(" / {s}"))
            .unwrap_or_default()
    );
    let plain = build_plain_body(inc, role, name);
    let html = build_telegram_html(inc, role, name);
    let mut results = Vec::new();

    if cfg.smtp.enabled && !email.trim().is_empty() {
        let res = send_smtp_email(&cfg.smtp, email, &subject, &plain).await;
        let entry = NotificationLogEntry {
            timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
            channel: "EMAIL".into(),
            role: role.into(),
            host_name: inc.host_name.clone(),
            recipient: email.trim().into(),
            status: if res.is_ok() { "SENT" } else { "FAILED" }.into(),
            error: res.err(),
        };
        append_log(db, &entry).await;
        results.push(serde_json::to_value(entry).unwrap_or_default());
    }
    if cfg.telegram.enabled && !tg_chat.trim().is_empty() {
        let res = send_telegram_message(&cfg.telegram, tg_chat, &html).await;
        let entry = NotificationLogEntry {
            timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
            channel: "TELEGRAM".into(),
            role: role.into(),
            host_name: inc.host_name.clone(),
            recipient: tg_chat.trim().into(),
            status: if res.is_ok() { "SENT" } else { "FAILED" }.into(),
            error: res.err(),
        };
        append_log(db, &entry).await;
        results.push(serde_json::to_value(entry).unwrap_or_default());
    }
    if cfg.whatsapp.enabled && !wa_num.trim().is_empty() {
        let res = send_whatsapp_webhook(&cfg.whatsapp, wa_num, &plain).await;
        let entry = NotificationLogEntry {
            timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
            channel: "WHATSAPP".into(),
            role: role.into(),
            host_name: inc.host_name.clone(),
            recipient: wa_num.trim().into(),
            status: if res.is_ok() { "SENT" } else { "FAILED" }.into(),
            error: res.err(),
        };
        append_log(db, &entry).await;
        results.push(serde_json::to_value(entry).unwrap_or_default());
    }
    results
}

async fn dispatch_incident(
    db: &Client,
    cfg: &NocSettings,
    contacts: &HashMap<String, HostContactProfile>,
    inc: &IncidentPayload,
    send_main: bool,
    send_supervisor: bool,
) -> Vec<Value> {
    let mut out = Vec::new();
    let profile = contacts.get(&inc.host_name);
    let mut roles: Vec<(&str, String, String, String, String)> = Vec::new();

    if send_main {
        if let Some(p) = profile {
            if !p.pic.email.is_empty()
                || !p.pic.telegram_chat_id.is_empty()
                || !p.pic.whatsapp_number.is_empty()
            {
                roles.push((
                    "PIC",
                    p.pic.name.clone(),
                    p.pic.email.clone(),
                    p.pic.telegram_chat_id.clone(),
                    p.pic.whatsapp_number.clone(),
                ));
            }
            if !p.it_ops.email.is_empty()
                || !p.it_ops.telegram_chat_id.is_empty()
                || !p.it_ops.whatsapp_number.is_empty()
            {
                roles.push((
                    "IT_OPS",
                    p.it_ops.name.clone(),
                    p.it_ops.email.clone(),
                    p.it_ops.telegram_chat_id.clone(),
                    p.it_ops.whatsapp_number.clone(),
                ));
            }
        }
        if roles.is_empty() {
            roles.push((
                "IT_OPS",
                "Default IT Ops".into(),
                cfg.smtp.default_to.clone(),
                cfg.telegram.default_chat_id.clone(),
                cfg.whatsapp.default_target.clone(),
            ));
        }
    }

    if send_supervisor {
        let mut added_sup = false;
        if let Some(p) = profile {
            if !p.supervisor.email.is_empty()
                || !p.supervisor.telegram_chat_id.is_empty()
                || !p.supervisor.whatsapp_number.is_empty()
            {
                roles.push((
                    "ATASAN",
                    p.supervisor.name.clone(),
                    p.supervisor.email.clone(),
                    p.supervisor.telegram_chat_id.clone(),
                    p.supervisor.whatsapp_number.clone(),
                ));
                added_sup = true;
            }
        }
        if !added_sup
            && (!cfg.smtp.default_supervisor_to.is_empty()
                || !cfg.telegram.default_supervisor_chat_id.is_empty()
                || !cfg.whatsapp.default_supervisor_target.is_empty())
        {
            roles.push((
                "ATASAN",
                "Atasan / Supervisor".into(),
                cfg.smtp.default_supervisor_to.clone(),
                cfg.telegram.default_supervisor_chat_id.clone(),
                cfg.whatsapp.default_supervisor_target.clone(),
            ));
        }
    }

    for (role, name, email, tg, wa) in roles {
        let mut part = send_role_channels(db, cfg, role, (&name, &email, &tg, &wa), inc).await;
        out.append(&mut part);
    }
    out
}

pub async fn test_channel(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>)> {
    user.require(Role::Admin)?;
    if !rate_allowed("test", &user.actor, 10) {
        return Ok((
            Code::TOO_MANY_REQUESTS,
            Json(
                serde_json::json!({ "ok": false, "error": "Batas laju uji notifikasi tercapai." }),
            ),
        ));
    }
    let cfg = load_settings_only(a.db()).await?;
    let channel = body
        .get("channel")
        .and_then(|v| v.as_str())
        .unwrap_or("TELEGRAM")
        .to_ascii_uppercase();
    let override_target = body
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let res = match channel.as_str() {
        "EMAIL" => {
            let to = override_target.unwrap_or(&cfg.smtp.default_to);
            send_smtp_email(
                &cfg.smtp,
                to,
                "[TEST ALERT] RustMon NOC Center",
                "Uji coba pengiriman notifikasi SMTP dari RustMon NOC berhasil.",
            )
            .await
        }
        "WHATSAPP" => {
            let to = override_target.unwrap_or(&cfg.whatsapp.default_target);
            send_whatsapp_webhook(
                &cfg.whatsapp,
                to,
                "[TEST ALERT] RustMon NOC Center: uji coba kanal WhatsApp berhasil.",
            )
            .await
        }
        _ => {
            let chat = override_target.unwrap_or(&cfg.telegram.default_chat_id);
            send_telegram_message(
                &cfg.telegram,
                chat,
                "<b>[TEST ALERT] RustMon NOC Center</b>\nKanal Telegram terhubung dengan baik.",
            )
            .await
        }
    };

    match res {
        Ok(()) => Ok((
            Code::OK,
            Json(serde_json::json!({
                "ok": true,
                "message": format!("Tes notifikasi {channel} berhasil dikirim.")
            })),
        )),
        Err(e) => Ok((
            Code::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )),
    }
}

pub async fn send_host(
    State(a): Shared,
    Extension(user): Extension<User>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>)> {
    user.require(Role::Operator)?;
    if !rate_allowed("send_host", &user.actor, 20) {
        return Ok((
            Code::TOO_MANY_REQUESTS,
            Json(
                serde_json::json!({ "ok": false, "error": "Batas laju pengiriman host tercapai." }),
            ),
        ));
    }
    let host_name = body
        .get("hostName")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim();
    if host_name.is_empty() {
        return Ok((
            Code::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Nama host wajib diisi." })),
        ));
    }
    let role_filter = body
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("ALL")
        .to_ascii_uppercase();

    let cfg = load_settings_only(a.db()).await?;
    let contacts = load_contacts_map(a.db()).await?;
    let snap = build_snapshot(a.db(), &a.pull).await?;
    let Some(host) = snap.hosts.iter().find(|h| h.name == host_name) else {
        return Ok((
            Code::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Host tidak ditemukan." })),
        ));
    };

    let related_alert = snap.alerts.iter().find(|al| al.host_name == host_name);
    let inc = IncidentPayload {
        host_name: host.name.clone(),
        host_address: host.address.clone(),
        folder: host.folder.clone(),
        service_description: related_alert.and_then(|al| al.service_description.clone()),
        severity: related_alert
            .map(|al| al.severity.clone())
            .unwrap_or_else(|| format!("{:?}", host.state)),
        output: related_alert
            .map(|al| al.output.clone())
            .unwrap_or_else(|| host.output.clone()),
        duration_seconds: related_alert
            .map(|al| al.duration_seconds)
            .unwrap_or(host.state_age_seconds),
        is_test: false,
    };

    let (send_main, send_sup) = match role_filter.as_str() {
        "SUPERVISOR" | "ATASAN" => (false, true),
        "ALL" => (true, true),
        _ => (true, false),
    };
    let results = dispatch_incident(a.db(), &cfg, &contacts, &inc, send_main, send_sup).await;
    Ok((
        Code::OK,
        Json(serde_json::json!({ "ok": true, "attempts": results })),
    ))
}

pub(crate) async fn reset_channel_availability(db: &Client) -> (bool, bool) {
    let Ok(cfg) = load_settings_only(db).await else {
        return (false, false);
    };
    let email_ok = cfg.smtp.enabled && !cfg.smtp.host.trim().is_empty() && cfg.smtp.port > 0;
    let wa_ok = cfg.whatsapp.enabled && !cfg.whatsapp.webhook_url.trim().is_empty();
    (email_ok, wa_ok)
}

pub(crate) async fn deliver_auth_otp(
    db: &Client,
    channel: &str,
    target: &str,
    username: &str,
    otp: &str,
) -> std::result::Result<(), String> {
    let cfg = load_settings_only(db)
        .await
        .map_err(|_| "pengaturan kanal notifikasi tidak tersedia".to_string())?;
    let body = format!(
        "AntiHWmonitoring - Reset Password\nAkun: {username}\nKode OTP: {otp}\n\
         Kode berlaku 10 menit dan hanya untuk satu kali pakai. Abaikan jika Anda tidak meminta reset."
    );
    let (chan_label, res) = match channel {
        "email" => {
            if !cfg.smtp.enabled {
                return Err("kanal SMTP belum diaktifkan di NOC Settings".to_string());
            }
            (
                "EMAIL",
                send_smtp_email(&cfg.smtp, target, "[RustMon] Kode Reset Password", &body).await,
            )
        }
        "whatsapp" => {
            if !cfg.whatsapp.enabled {
                return Err("kanal WhatsApp belum diaktifkan di NOC Settings".to_string());
            }
            (
                "WHATSAPP",
                send_whatsapp_webhook(&cfg.whatsapp, target, &body).await,
            )
        }
        _ => return Err("kanal pengiriman tidak dikenal".to_string()),
    };
    let entry = NotificationLogEntry {
        timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
        channel: chan_label.into(),
        role: "AUTH_RESET".into(),
        host_name: username.to_string(),
        recipient: target.to_string(),
        status: if res.is_ok() { "SENT" } else { "FAILED" }.into(),
        error: res.as_ref().err().cloned(),
    };
    append_log(db, &entry).await;
    res
}

fn is_alert_eligible(alert: &AlertItem, rules: &AlertRulesConfig) -> bool {
    if alert.acknowledged || alert.in_downtime {
        return false;
    }
    if alert.kind == "SERVICE" {
        match alert.severity.as_str() {
            "CRITICAL" => rules.notify_up_critical,
            "WARNING" => rules.notify_up_warning,
            _ => false,
        }
    } else {
        rules.notify_host_down && alert.device_category == "INFRA"
    }
}

fn tz_label(offset_hours: i32) -> &'static str {
    match offset_hours {
        7 => "WIB",
        8 => "WITA",
        9 => "WIT",
        0 => "UTC",
        _ => "LOCAL",
    }
}

fn build_digest_content(
    role_title: &str,
    contact_name: &str,
    slot_hm: &str,
    tz_name: &str,
    signature: &str,
    items: &[&AlertItem],
) -> (String, String, String) {
    let down_cnt = items.iter().filter(|a| a.severity == "DOWN").count();
    let crit_cnt = items.iter().filter(|a| a.severity == "CRITICAL").count();
    let warn_cnt = items.iter().filter(|a| a.severity == "WARNING").count();

    let greet = if contact_name.trim().is_empty() {
        format!("Halo {role_title},")
    } else {
        format!("Halo {},", contact_name.trim())
    };
    let subject = format!(
        "[RUSTMON DIGEST {slot_hm} {tz_name}] {} Masalah Aktif ({down_cnt} DOWN, {crit_cnt} CRIT, {warn_cnt} WARN)",
        items.len()
    );

    let mut plain = vec![
        format!("=== RINGKASAN TERJADWAL RUSTMON ({slot_hm} {tz_name}) ==="),
        greet.clone(),
        format!(
            "Terdapat {} masalah aktif ({down_cnt} DOWN, {crit_cnt} CRIT, {warn_cnt} WARN):",
            items.len()
        ),
        String::new(),
    ];
    let mut html = vec![
        format!(
            "<b>=== RINGKASAN TERJADWAL RUSTMON ({} {}) ===</b>",
            escape_html(slot_hm),
            escape_html(tz_name)
        ),
        escape_html(&greet),
        format!(
            "Terdapat <b>{}</b> masalah aktif ({down_cnt} DOWN, {crit_cnt} CRIT, {warn_cnt} WARN):",
            items.len()
        ),
        String::new(),
    ];

    for a in items.iter().take(25) {
        let svc = a.service_description.as_deref().unwrap_or("HOST");
        plain.push(format!(
            "- [{}] {} / {} : {}",
            a.severity, a.host_name, svc, a.output
        ));
        html.push(format!(
            "• <b>[{}]</b> <code>{}</code> / {} : {}",
            escape_html(&a.severity),
            escape_html(&a.host_name),
            escape_html(svc),
            escape_html(&a.output)
        ));
    }
    plain.push(String::new());
    plain.push(format!("-- {signature}"));
    html.push(String::new());
    html.push(format!("<i>{}</i>", escape_html(signature)));

    (subject, plain.join("\n"), html.join("\n"))
}

async fn dispatch_scheduled_digest(
    db: &Client,
    cfg: &NocSettings,
    contacts: &HashMap<String, HostContactProfile>,
    target_role: &str,
    slot_hm: &str,
    alerts: &[AlertItem],
) {
    let mut email_buckets: BTreeMap<String, (String, Vec<&AlertItem>)> = BTreeMap::new();
    let mut wa_buckets: BTreeMap<String, (String, Vec<&AlertItem>)> = BTreeMap::new();
    let mut tg_buckets: BTreeMap<String, (String, Vec<&AlertItem>)> = BTreeMap::new();

    for alert in alerts {
        let profile = contacts.get(&alert.host_name);
        let (name, email, tg, wa) = match target_role {
            "PIC" => {
                let Some(p) = profile else { continue };
                (
                    p.pic.name.clone(),
                    p.pic.email.trim().to_string(),
                    p.pic.telegram_chat_id.trim().to_string(),
                    p.pic.whatsapp_number.trim().to_string(),
                )
            }
            "ATASAN" => {
                if let Some(p) = profile.filter(|p| {
                    !p.supervisor.email.trim().is_empty()
                        || !p.supervisor.telegram_chat_id.trim().is_empty()
                        || !p.supervisor.whatsapp_number.trim().is_empty()
                }) {
                    (
                        p.supervisor.name.clone(),
                        p.supervisor.email.trim().to_string(),
                        p.supervisor.telegram_chat_id.trim().to_string(),
                        p.supervisor.whatsapp_number.trim().to_string(),
                    )
                } else {
                    (
                        "Atasan / Supervisor".into(),
                        cfg.smtp.default_supervisor_to.trim().to_string(),
                        cfg.telegram.default_supervisor_chat_id.trim().to_string(),
                        cfg.whatsapp.default_supervisor_target.trim().to_string(),
                    )
                }
            }
            _ => {
                if let Some(p) = profile.filter(|p| {
                    !p.it_ops.email.trim().is_empty()
                        || !p.it_ops.telegram_chat_id.trim().is_empty()
                        || !p.it_ops.whatsapp_number.trim().is_empty()
                }) {
                    (
                        p.it_ops.name.clone(),
                        p.it_ops.email.trim().to_string(),
                        p.it_ops.telegram_chat_id.trim().to_string(),
                        p.it_ops.whatsapp_number.trim().to_string(),
                    )
                } else {
                    (
                        "Tim NOC / IT Ops".into(),
                        cfg.smtp.default_to.trim().to_string(),
                        cfg.telegram.default_chat_id.trim().to_string(),
                        cfg.whatsapp.default_target.trim().to_string(),
                    )
                }
            }
        };

        if !email.is_empty() {
            email_buckets
                .entry(email)
                .or_insert_with(|| (name.clone(), Vec::new()))
                .1
                .push(alert);
        }
        if !wa.is_empty() {
            wa_buckets
                .entry(wa)
                .or_insert_with(|| (name.clone(), Vec::new()))
                .1
                .push(alert);
        }
        if !tg.is_empty() {
            tg_buckets
                .entry(tg)
                .or_insert_with(|| (name.clone(), Vec::new()))
                .1
                .push(alert);
        }
    }

    let tz_name = tz_label(cfg.alert_rules.timezone_offset_hours);
    let sig = cfg.alert_rules.signature_title.trim();
    let role_title = match target_role {
        "PIC" => "User / PIC",
        "ATASAN" => "Atasan / Supervisor",
        _ => "NOC / IT Ops",
    };

    if cfg.smtp.enabled {
        for (email, (name, items)) in email_buckets {
            let (subject, plain, _) =
                build_digest_content(role_title, &name, slot_hm, tz_name, sig, &items);
            let res = send_smtp_email(&cfg.smtp, &email, &subject, &plain).await;
            let entry = NotificationLogEntry {
                timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
                channel: "EMAIL".into(),
                role: target_role.into(),
                host_name: format!("JADWAL {slot_hm} ({} item)", items.len()),
                recipient: email,
                status: if res.is_ok() { "SENT" } else { "FAILED" }.into(),
                error: res.err(),
            };
            append_log(db, &entry).await;
        }
    }
    if cfg.whatsapp.enabled {
        for (wa, (name, items)) in wa_buckets {
            let (_, plain, _) =
                build_digest_content(role_title, &name, slot_hm, tz_name, sig, &items);
            let res = send_whatsapp_webhook(&cfg.whatsapp, &wa, &plain).await;
            let entry = NotificationLogEntry {
                timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
                channel: "WHATSAPP".into(),
                role: target_role.into(),
                host_name: format!("JADWAL {slot_hm} ({} item)", items.len()),
                recipient: wa,
                status: if res.is_ok() { "SENT" } else { "FAILED" }.into(),
                error: res.err(),
            };
            append_log(db, &entry).await;
        }
    }
    if cfg.telegram.enabled {
        for (tg, (name, items)) in tg_buckets {
            let (_, _, html) =
                build_digest_content(role_title, &name, slot_hm, tz_name, sig, &items);
            let res = send_telegram_message(&cfg.telegram, &tg, &html).await;
            let entry = NotificationLogEntry {
                timestamp: rustmon::format_utc_rfc3339(rustmon::now_unix()),
                channel: "TELEGRAM".into(),
                role: target_role.into(),
                host_name: format!("JADWAL {slot_hm} ({} item)", items.len()),
                recipient: tg,
                status: if res.is_ok() { "SENT" } else { "FAILED" }.into(),
                error: res.err(),
            };
            append_log(db, &entry).await;
        }
    }
}

async fn run_worker_cycle(
    db: &Client,
    pull: &management::Pull,
    last_interval_poll: &mut Option<Instant>,
) -> std::result::Result<(), String> {
    let cfg = load_settings_only(db).await.map_err(|e| format!("{e}"))?;
    if !cfg.alert_rules.auto_dispatch_enabled {
        return Ok(());
    }
    let contacts = load_contacts_map(db).await.map_err(|e| format!("{e}"))?;
    let mode = cfg.alert_rules.schedule_mode.as_str();
    let run_daily = mode == "daily_schedule" || mode == "both";
    let run_interval = mode == "interval" || mode == "both";

    let mut cached_snap: Option<DashboardSnapshot> = None;

    if run_daily {
        let local =
            rustmon::civil_from_unix(rustmon::now_unix(), cfg.alert_rules.timezone_offset_hours);
        let is_weekend = local.weekday_mon0 >= 5;
        if !(cfg.alert_rules.schedule_weekdays_only && is_weekend) {
            let today = format!("{:04}-{:02}-{:02}", local.year, local.month, local.day);
            let hm = format!("{:02}:{:02}", local.hour, local.minute);
            let checks = [
                ("NOC", &cfg.alert_rules.noc_schedule_times),
                ("PIC", &cfg.alert_rules.user_schedule_times),
                ("ATASAN", &cfg.alert_rules.supervisor_schedule_times),
            ];
            for (role, times) in checks {
                if !times.iter().any(|t| t == &hm) {
                    continue;
                }
                let slot_key = format!("{today}|{role}|{hm}");
                let inserted = db
                    .execute(
                        "INSERT INTO noc_schedule_fired(slot_key) VALUES($1) ON CONFLICT DO NOTHING",
                        &[&slot_key],
                    )
                    .await
                    .unwrap_or(0);
                if inserted == 1 {
                    if cached_snap.is_none() {
                        cached_snap = build_snapshot(db, pull).await.ok();
                    }
                    if let Some(snap) = cached_snap.as_ref() {
                        let eligible: Vec<AlertItem> = snap
                            .alerts
                            .iter()
                            .filter(|al| is_alert_eligible(al, &cfg.alert_rules))
                            .cloned()
                            .collect();
                        if !eligible.is_empty() {
                            rustmon::log_event(
                                "INFO",
                                "noc",
                                &format!("digest {role} {hm} count={}", eligible.len()),
                            );
                            dispatch_scheduled_digest(db, &cfg, &contacts, role, &hm, &eligible)
                                .await;
                        }
                    }
                }
            }
        }
    }

    if !run_interval {
        return Ok(());
    }
    let poll_interval = Duration::from_secs(cfg.alert_rules.poll_interval_sec.max(15));
    if last_interval_poll
        .as_ref()
        .is_some_and(|prev| prev.elapsed() < poll_interval)
    {
        return Ok(());
    }
    *last_interval_poll = Some(Instant::now());

    let snap = match cached_snap {
        Some(s) => s,
        None => build_snapshot(db, pull).await.map_err(|e| format!("{e}"))?,
    };
    let active_keys: Vec<String> = snap.alerts.iter().map(|a| a.id.clone()).collect();
    if active_keys.is_empty() {
        let _ = db.execute("DELETE FROM noc_alert_state", &[]).await;
    } else {
        let _ = db
            .execute(
                "DELETE FROM noc_alert_state WHERE NOT (incident_key = ANY($1))",
                &[&active_keys],
            )
            .await;
    }

    let cooldown_sec = (cfg.alert_rules.cooldown_minutes.max(1) * 60) as i64;
    let esc_min = cfg.alert_rules.escalate_to_supervisor_after_min;
    let now_s = rustmon::now_unix();

    for alert in &snap.alerts {
        if !is_alert_eligible(alert, &cfg.alert_rules) {
            continue;
        }
        let row = db
            .query_opt(
                "SELECT extract(epoch FROM main_sent_at)::bigint, extract(epoch FROM supervisor_sent_at)::bigint
                 FROM noc_alert_state WHERE incident_key = $1",
                &[&alert.id],
            )
            .await
            .map_err(|e| format!("{e}"))?;
        let (main_s, sup_s): (Option<i64>, Option<i64>) = match row {
            Some(r) => (r.get(0), r.get(1)),
            None => (None, None),
        };
        let duration_min = alert.duration_seconds / 60;
        let sup_eligible = esc_min == 0 || duration_min >= esc_min;
        let need_main = main_s.is_none_or(|t| now_s - t >= cooldown_sec);
        let need_sup = sup_eligible && sup_s.is_none_or(|t| now_s - t >= cooldown_sec);
        if !need_main && !need_sup {
            continue;
        }

        let inc = IncidentPayload {
            host_name: alert.host_name.clone(),
            host_address: alert.host_address.clone(),
            folder: alert.folder.clone(),
            service_description: alert.service_description.clone(),
            severity: alert.severity.clone(),
            output: alert.output.clone(),
            duration_seconds: alert.duration_seconds,
            is_test: false,
        };
        dispatch_incident(db, &cfg, &contacts, &inc, need_main, need_sup).await;
        let _ = db
            .execute(
                "INSERT INTO noc_alert_state(incident_key, main_sent_at, supervisor_sent_at)
                 VALUES($1, CASE WHEN $2 THEN now() END, CASE WHEN $3 THEN now() END)
                 ON CONFLICT(incident_key) DO UPDATE SET
                   main_sent_at = CASE WHEN $2 THEN now() ELSE noc_alert_state.main_sent_at END,
                   supervisor_sent_at = CASE WHEN $3 THEN now() ELSE noc_alert_state.supervisor_sent_at END",
                &[&alert.id, &need_main, &need_sup],
            )
            .await;
    }

    Ok(())
}

pub fn start(app: Arc<App>) {
    tokio::spawn(async move {
        let worker_db = ingestion::connect().await;
        loop {
            match worker_db
                .query_one("SELECT pg_try_advisory_lock(78462003)", &[])
                .await
            {
                Ok(row) if row.get::<_, bool>(0) => break,
                Ok(_) => {}
                Err(e) => {
                    db_err(e);
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        rustmon::log_event("INFO", "noc", "HA alert worker leader lock acquired");
        let mut last_interval_poll: Option<Instant> = None;
        loop {
            if let Err(err) = run_worker_cycle(&worker_db, &app.pull, &mut last_interval_poll).await
            {
                rustmon::log_event("WARN", "noc", &err);
            }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_classification_and_validators() {
        assert_eq!(
            classify_device_category("rtr-mikrotik-01", "Core", "prod", &["CPU"], false, None),
            "INFRA"
        );
        assert_eq!(
            classify_device_category("pc-kasir-02", "Kasir", "store", &["CPU"], false, None),
            "ENDPOINT"
        );
        assert_eq!(
            classify_device_category("pc-custom", "PC", "store", &["CPU"], false, Some("INFRA")),
            "INFRA"
        );
        assert_eq!(
            classify_device_category("edge-01", "Edge", "lab", &["ifInOctets"], true, None),
            "INFRA"
        );
        assert_eq!(
            classify_device_category("srv01", "App", "prod", &["CPU"], false, None),
            "INFRA"
        );
        assert_eq!(
            classify_device_category("laptop-sales-01", "User", "branch", &["CPU"], false, None),
            "ENDPOINT"
        );
        assert!(is_down_eligible_health_service("Health_Battery"));
        assert!(is_down_eligible_health_service("Storage_Health"));
        assert!(!is_down_eligible_health_service("CPU"));
        assert!(valid_outbound_url("https://hooks.example.invalid/wa"));
        assert!(valid_outbound_url("http://127.0.0.1:9999/wa"));
        assert!(!valid_outbound_url("http://hooks.example.invalid/wa"));
        assert_eq!(
            sanitize_email_addr("NOC <noc@example.com>").as_deref(),
            Some("noc@example.com")
        );
        assert!(sanitize_email_addr("bad\r\n@example.com").is_none());
    }

    #[test]
    fn settings_patch_preserves_masked_secrets() {
        let mut init = NocSettings::default();
        init.smtp.password = "s3cr3t".into();
        init.telegram.bot_token = "123456:ABC_def".into();
        let patch = serde_json::json!({
            "smtp": { "enabled": true, "password": "••••••••" },
            "telegram": { "enabled": true, "botToken": "" },
            "alertRules": { "timezoneOffsetHours": 8, "nocScheduleTimes": ["13:00", "08:00", "99:99"] }
        });
        let updated = merge_settings_patch(init, &patch).unwrap();
        assert!(updated.smtp.enabled);
        assert_eq!(updated.smtp.password, "s3cr3t");
        assert_eq!(updated.telegram.bot_token, "123456:ABC_def");
        assert_eq!(updated.alert_rules.timezone_offset_hours, 8);
        assert_eq!(
            updated.alert_rules.noc_schedule_times,
            vec!["08:00".to_string(), "13:00".to_string()]
        );
    }
}
