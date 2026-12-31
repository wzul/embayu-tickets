use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Gmail personal accounts: 25 MB sending limit (attachments), ~50 MB receive limit.
/// We accept up to 50 MB per raw SMTP message and keep attachments up to 25 MB each.
const MAX_MESSAGE_BYTES: usize = 50 * 1024 * 1024;
const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use minijinja::{context, AutoEscape, Environment};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::mysql::MySqlPoolOptions;
use sqlx::{MySqlPool, Row};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

type HmacSha256 = Hmac<Sha256>;

const STYLE_CSS: &str = include_str!("../static/style.css");

#[derive(Clone)]
struct App {
    db: MySqlPool,
    secret: Vec<u8>,
    office: String,
    own: String,
    cookie_secure: bool,
    tpl: Arc<Environment<'static>>,
    tls: TlsAcceptor,
    overdue_days: i64,
    router_url: String,
    router_key: String,
    router_model: String,
    events: tokio::sync::broadcast::Sender<String>,
    mcp_token: String,
    login_guard: Arc<std::sync::Mutex<std::collections::HashMap<String, LoginGuard>>>,
}

#[derive(Default, Clone, Copy)]
struct LoginGuard {
    fails: u32,
    first: i64,
    blocked_until: i64,
}

struct AuthUser {
    #[allow(dead_code)]
    id: i64,
    email: String,
    name: String,
    is_admin: bool,
}

impl FromRequestParts<App> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &App) -> Result<Self, Self::Rejection> {
        let Some(tok) = cookie_value(&parts.headers, "tk_sess") else {
            return Err(Redirect::to("/login").into_response());
        };
        let Some((uid, exp)) = verify_token(&state.secret, &tok) else {
            return Err(Redirect::to("/login").into_response());
        };
        if exp < unix_now() {
            return Err(Redirect::to("/login").into_response());
        }
        let row = sqlx::query("SELECT email, name, is_admin FROM users WHERE id = ?")
            .bind(uid)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| Redirect::to("/login").into_response())?;
        let Some(row) = row else {
            return Err(Redirect::to("/login").into_response());
        };
        let email: String = row.get("email");
        let name: Option<String> = row.get("name");
        Ok(AuthUser {
            id: uid,
            name: name
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| email.split('@').next().unwrap_or("JMB member").to_string()),
            email,
            is_admin: row.get::<i8, _>("is_admin") != 0,
        })
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn sign_token(secret: &[u8], uid: i64, exp: i64) -> String {
    let msg = format!("{uid}:{exp}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{msg}:{sig}")
}

fn verify_token(secret: &[u8], tok: &str) -> Option<(i64, i64)> {
    let mut it = tok.splitn(3, ':');
    let uid: i64 = it.next()?.parse().ok()?;
    let exp: i64 = it.next()?.parse().ok()?;
    let sig = it.next()?;
    let msg = format!("{uid}:{exp}");
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(msg.as_bytes());
    let sigb = hex::decode(sig).ok()?;
    mac.verify_slice(&sigb).ok()?;
    Some((uid, exp))
}

fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 100_000, &mut dk);
    format!("pbkdf2$100000${}${}", hex::encode(salt), hex::encode(dk))
}

fn verify_password(password: &str, stored: &str) -> bool {
    let mut it = stored.split('$');
    if it.next() != Some("pbkdf2") {
        return false;
    }
    let Some(iter) = it.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(salt) = it.next().and_then(|s| hex::decode(s).ok()) else {
        return false;
    };
    let Some(want) = it.next().and_then(|s| hex::decode(s).ok()) else {
        return false;
    };
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iter, &mut dk);
    dk.as_slice() == want.as_slice()
}

fn now_utc() -> NaiveDateTime {
    Utc::now().naive_utc()
}

fn myt(dt: NaiveDateTime) -> DateTime<FixedOffset> {
    let off = FixedOffset::east_opt(8 * 3600).unwrap();
    Utc.from_utc_datetime(&dt).with_timezone(&off)
}

const MONTHS_EN: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn fmt_date_ms(dt: DateTime<FixedOffset>) -> String {
    format!(
        "{} {}",
        dt.day(),
        MONTHS_EN[(dt.month0() as usize).min(11)]
    )
}

fn fmt_when(dt: NaiveDateTime) -> String {
    let local = myt(dt);
    let now = myt(now_utc());
    let same_day = local.date_naive() == now.date_naive();
    let yesterday = now.date_naive().pred_opt() == Some(local.date_naive());
    if same_day {
        format!("today {}", local.format("%H:%M"))
    } else if yesterday {
        format!("yesterday {}", local.format("%H:%M"))
    } else {
        let base = fmt_date_ms(local);
        if local.year() == now.year() {
            base
        } else {
            format!("{base} {}", local.year())
        }
    }
}

fn fmt_span(from: NaiveDateTime, to: NaiveDateTime) -> String {
    let secs = (to - from).num_seconds().max(0);
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        if days == 1 { "1 day".to_string() } else { format!("{days} days") }
    } else if hours > 0 {
        if mins > 0 {
            format!("{hours}h {mins}m")
        } else if hours == 1 {
            "1 hour".to_string()
        } else {
            format!("{hours} hours")
        }
    } else if mins > 0 {
        if mins == 1 { "1 minute".to_string() } else { format!("{mins} minutes") }
    } else {
        "under 1 minute".to_string()
    }
}

/// Malaysian federal + Selangor state public holidays (source: 2026 timeanddate/Kabinet,
/// 2027 official HKA 2027 schedule incl. Selangor replacement days).
const HOLIDAYS_MY_SGR: &[&str] = &[
    // 2026 - federal + Selangor state
    "2026-01-01", // New Year's Day (Selangor)
    "2026-02-01", // Thaipusam
    "2026-02-02", // Thaipusam (day off)
    "2026-02-17", // Chinese New Year
    "2026-02-18", // Chinese New Year (day 2)
    "2026-03-07", // Nuzul Al-Quran
    "2026-03-20", // Hari Raya Aidilfitri holiday
    "2026-03-21", // Hari Raya Aidilfitri
    "2026-05-01", // Labour Day
    "2026-05-27", // Hari Raya Haji
    "2026-05-31", // Wesak Day
    "2026-06-01", // Agong's Birthday
    "2026-06-17", // Awal Muharram
    "2026-08-25", // Maulidur Rasul
    "2026-08-31", // National Day
    "2026-09-01", // Selangor: Malaysia Games win holiday
    "2026-09-16", // Malaysia Day
    "2026-10-25", // Selangor: Sultan of Selangor rule anniversary
    "2026-10-26", // Selangor: day off for above
    "2026-11-08", // Deepavali
    "2026-12-11", // Sultan of Selangor's Birthday
    "2026-12-25", // Christmas Day
    // 2027 - federal + Selangor state (incl. replacement days)
    "2027-01-01", // New Year's Day
    "2027-01-22", // Thaipusam
    "2027-02-06", // Chinese New Year
    "2027-02-07", // Chinese New Year (day 2)
    "2027-02-08", // Replacement: CNY day 2
    "2027-02-24", // Nuzul Al-Quran
    "2027-03-10", // Hari Raya Aidilfitri
    "2027-03-11", // Hari Raya Aidilfitri (day 2)
    "2027-05-01", // Labour Day
    "2027-05-17", // Hari Raya Haji
    "2027-05-20", // Wesak Day
    "2027-06-06", // Awal Muharram
    "2027-06-07", // Agong's Birthday
    "2027-06-08", // Replacement: Awal Muharram
    "2027-08-15", // Maulidur Rasul
    "2027-08-16", // Replacement: Maulidur Rasul
    "2027-08-31", // National Day
    "2027-09-16", // Malaysia Day
    "2027-10-28", // Deepavali
    "2027-12-11", // Sultan of Selangor's Birthday
    "2027-12-25", // Christmas Day
];

fn is_holiday(d: chrono::NaiveDate) -> bool {
    let s = d.format("%Y-%m-%d").to_string();
    HOLIDAYS_MY_SGR.iter().any(|h| *h == s)
}

fn is_business_day(d: chrono::NaiveDate) -> bool {
    use chrono::Datelike;
    use chrono::Weekday;
    !matches!(d.weekday(), Weekday::Sat | Weekday::Sun) && !is_holiday(d)
}

/// Start (MYT midnight, as UTC naive) of the earliest received date that is overdue:
/// a ticket older than `threshold` business days (skipping weekends and MY/Selangor holidays).
fn late_cutoff_utc(now: NaiveDateTime, threshold: i64) -> NaiveDateTime {
    let today = myt(now).date_naive();
    let mut d = today;
    let mut count = 0i64;
    loop {
        if is_business_day(d) {
            count += 1;
            if count >= threshold {
                break;
            }
        }
        d -= chrono::Duration::days(1);
    }
    myt_day_start_utc(d)
}

/// Business days elapsed between the received date and today (MYT), excluding weekends/holidays.
fn business_days_elapsed(from: NaiveDateTime, now: NaiveDateTime) -> i64 {
    let start = myt(from).date_naive();
    let end = myt(now).date_naive();
    let mut d = start + chrono::Duration::days(1);
    let mut c = 0i64;
    while d <= end {
        if is_business_day(d) {
            c += 1;
        }
        d += chrono::Duration::days(1);
    }
    c
}

fn clean_mid(v: &str) -> Option<String> {
    let t = v.trim().trim_start_matches('<').trim_end_matches('>').trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn split_refs(v: &str) -> Vec<String> {
    v.split_whitespace()
        .filter_map(clean_mid)
        .collect::<Vec<_>>()
}

fn norm_subject(s: &str) -> String {
    let mut t = s.trim().to_lowercase();
    loop {
        let orig = t.clone();
        for p in ["re:", "fwd:", "fw:", "balasan:", "tr:"] {
            if let Some(rest) = t.strip_prefix(p) {
                t = rest.trim_start().to_string();
            }
        }
        if t == orig {
            break;
        }
    }
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_html(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    let out = out
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    out.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_links(text: &str, needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(needle) {
        let tail = &rest[i..];
        let end = tail
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '>' || c == '<')
            .unwrap_or(tail.len());
        let url = tail[..end].trim_end_matches(['.', ',', ')']);
        if url.len() > needle.len() + 8 && url.len() < 700 {
            out.push(url.to_string());
        }
        if end >= tail.len() {
            break;
        }
        rest = &tail[end..];
    }
    out
}

// ---------------- date, HTTP & LLM helpers ----------------// ---------------- date, HTTP & LLM helpers ----------------

fn parse_day(s: &str) -> Option<chrono::NaiveDate> {
    chrono::NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").ok()
}

fn myt_day_start_utc(d: chrono::NaiveDate) -> NaiveDateTime {
    d.and_hms_opt(0, 0, 0).unwrap() - chrono::Duration::hours(8)
}

fn today_myt() -> chrono::NaiveDate {
    myt(now_utc()).date_naive()
}

fn fmt_day_ms(d: chrono::NaiveDate) -> String {
    format!("{} {}", d.day(), MONTHS_EN[(d.month0() as usize).min(11)])
}

fn decode_chunked(s: &str) -> anyhow::Result<String> {
    let mut out = String::new();
    let mut rest = s;
    loop {
        let Some((sz_line, after)) = rest.split_once("\r\n") else { break; };
        let sz = usize::from_str_radix(sz_line.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        if sz == 0 {
            break;
        }
        if after.len() < sz + 2 {
            out.push_str(after);
            break;
        }
        out.push_str(&after[..sz]);
        rest = &after[sz + 2..];
    }
    Ok(out)
}

async fn http_post_json(url: &str, bearer: &str, body: &serde_json::Value) -> anyhow::Result<String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("hanya URL http disokong"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let body_s = body.to_string();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nAccept: application/json\r\nUser-Agent: embayu-ticket/0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_s}",
        body_s.len()
    );
    let mut stream = TcpStream::connect(hostport).await?;
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf);
    let (head, rest) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("respons tiada header"))?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        anyhow::bail!("router jawab: {}", head.lines().next().unwrap_or("?"));
    }
    if head.to_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked(rest)
    } else {
        Ok(rest.to_string())
    }
}

async fn llm_summary(app: &App, facts: &str) -> anyhow::Result<String> {
    if app.router_key.is_empty() {
        anyhow::bail!("ROUTER_KEY belum diset");
    }
    let body = serde_json::json!({
        "model": app.router_model,
        "messages": [
            {"role": "system", "content": "You are the assistant to the JMB secretary of Embayu Condominium. Write a concise daily summary in English as 3 to 6 sentences or bullet points. Use ONLY the facts provided — never invent names, numbers, dates or events. State the number of emails received, how many were replied, how many are unanswered, how many are overdue, and list the main items needing action with who wrote them."},
            {"role": "user", "content": facts}
        ],
        "max_tokens": 500,
        "temperature": 0.2
    });
    let text = http_post_json(&app.router_url, &app.router_key, &body).await?;
    let v: serde_json::Value = serde_json::from_str(&text)?;
    let content = v["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    if content.is_empty() {
        anyhow::bail!("jawapan model kosong");
    }
    Ok(content)
}

// ---------------- mail parsing & ingest ----------------

struct ParsedAttachment {
    filename: String,
    content_type: String,
    data: Vec<u8>,
}

struct ParsedMail {
    from_name: Option<String>,
    from_addr: String,
    to: Vec<String>,
    cc: Vec<String>,
    subject: String,
    message_id: Option<String>,
    refs: Vec<String>,
    body: String,
    attachments: Vec<ParsedAttachment>,
}

fn parse_addrs(v: Option<String>) -> Vec<(Option<String>, String)> {
    let Some(v) = v else {
        return Vec::new();
    };
    match mailparse::addrparse(&v) {
        Ok(list) => list
            .iter()
            .flat_map(|a| match a {
                mailparse::MailAddr::Single(s) => {
                    vec![(s.display_name.clone(), s.addr.clone())]
                }
                mailparse::MailAddr::Group(g) => g
                    .addrs
                    .iter()
                    .map(|s| (s.display_name.clone(), s.addr.clone()))
                    .collect(),
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn body_text(p: &mailparse::ParsedMail) -> String {
    if !p.subparts.is_empty() {
        for s in &p.subparts {
            if s.ctype.mimetype == "text/plain" {
                if let Ok(b) = s.get_body() {
                    let t = b.trim();
                    if !t.is_empty() {
                        return t.to_string();
                    }
                }
            }
        }
        for s in &p.subparts {
            let t = body_text(s);
            if !t.trim().is_empty() {
                return t;
            }
        }
        String::new()
    } else {
        match p.get_body() {
            Ok(b) => {
                if p.ctype.mimetype == "text/html" {
                    strip_html(&b)
                } else {
                    b
                }
            }
            Err(_) => String::new(),
        }
    }
}

fn collect_attachments(p: &mailparse::ParsedMail, out: &mut Vec<ParsedAttachment>) {
    use mailparse::MailHeaderMap;
    if !p.subparts.is_empty() {
        for s in &p.subparts {
            collect_attachments(s, out);
        }
        return;
    }
    let mt = p.ctype.mimetype.to_lowercase();
    let disp = p
        .headers
        .get_first_value("Content-Disposition")
        .unwrap_or_default();
    let disp_l = disp.to_lowercase();
    let mut filename = p.ctype.params.get("name").cloned();
    if filename.is_none() {
        if let Some(i) = disp_l.find("filename=") {
            let rest = &disp[i + 9..];
            let fname = if rest.starts_with('"') {
                rest[1..].split('"').next().unwrap_or("").to_string()
            } else {
                rest.split(';').next().unwrap_or("").trim().to_string()
            };
            if !fname.is_empty() {
                filename = Some(fname);
            }
        }
    }
    let is_att = filename.is_some()
        || disp_l.starts_with("attachment")
        || (mt != "text/plain" && mt != "text/html" && !mt.starts_with("multipart/"));
    if !is_att {
        return;
    }
    let data = match p.get_body_raw() {
        Ok(b) => b,
        Err(_) => return,
    };
    if data.is_empty() || data.len() > MAX_ATTACHMENT_BYTES {
        return;
    }
    let filename: String = filename
        .unwrap_or_else(|| "attachment.bin".to_string())
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '/' | '\\' | '\0'))
        .collect();
    let content_type = if mt.is_empty() {
        "application/octet-stream".to_string()
    } else {
        mt
    };
    out.push(ParsedAttachment {
        filename,
        content_type,
        data,
    });
}


async fn invalidate_summary(app: &App, ts: NaiveDateTime) {
    let day = myt(ts).format("%Y-%m-%d").to_string();
    let _ = sqlx::query("DELETE FROM daily_summaries WHERE day = ?")
        .bind(&day)
        .execute(&app.db)
        .await;
    let _ = sqlx::query("DELETE FROM kv WHERE k IN (?, ?)")
        .bind(format!("sumgen:{day}"))
        .bind(format!("sumfail:{day}"))
        .execute(&app.db)
        .await;
}


fn render_summary_md(text: &str) -> String {
    fn esc(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }
    fn inline(s: &str) -> String {
        let e = esc(s);
        let mut out = String::new();
        let mut rest = e.as_str();
        while let Some(i) = rest.find("**") {
            out.push_str(&rest[..i]);
            rest = &rest[i + 2..];
            if let Some(j) = rest.find("**") {
                out.push_str("<strong>");
                out.push_str(&rest[..j]);
                out.push_str("</strong>");
                rest = &rest[j + 2..];
            } else {
                out.push_str("**");
                break;
            }
        }
        out.push_str(rest);
        out
    }
    let mut html = String::new();
    let mut in_ul = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim_start();
        let bullet = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")).or_else(|| trimmed.strip_prefix("• "));
        if let Some(item) = bullet {
            if !in_ul {
                if !html.is_empty() { html.push('\n'); }
                html.push_str("<ul>");
                in_ul = true;
            }
            html.push_str("<li>");
            html.push_str(&inline(item));
            html.push_str("</li>");
        } else {
            if in_ul {
                html.push_str("</ul>");
                in_ul = false;
            }
            if !trimmed.is_empty() {
                if !html.is_empty() && !html.ends_with('>') && !html.ends_with("</ul>") {
                    html.push('\n');
                }
                html.push_str("<p>");
                html.push_str(&inline(trimmed));
                html.push_str("</p>");
            }
        }
    }
    if in_ul { html.push_str("</ul>"); }
    html
}

fn notify(app: &App, kind: &str) {
    let _ = app.events.send(format!("{{\"type\":\"{kind}\"}}"));
}

async fn save_attachments(
    app: &App,
    msg_row_id: u64,
    ticket_id: Option<i64>,
    attachments: &[ParsedAttachment],
) {
    if msg_row_id == 0 {
        return;
    }
    for a in attachments {
        let res = sqlx::query(
            "INSERT INTO attachments (message_id, ticket_id, filename, content_type, size_bytes, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(msg_row_id as i64)
        .bind(ticket_id)
        .bind(&a.filename)
        .bind(&a.content_type)
        .bind(a.data.len() as i64)
        .bind(&a.data)
        .bind(now_utc())
        .execute(&app.db)
        .await;
        if let Err(e) = res {
            eprintln!("attachment save failed ({}): {e}", a.filename);
        }
    }
}

fn parse_mail(raw: &[u8]) -> Option<ParsedMail> {
    use mailparse::MailHeaderMap;
    let parsed = mailparse::parse_mail(raw).ok()?;
    let from = parse_addrs(parsed.headers.get_first_value("From"));
    let (from_name, from_addr) = from
        .first()
        .cloned()
        .unwrap_or((None, String::new()));
    let to = parse_addrs(parsed.headers.get_first_value("To"))
        .into_iter()
        .map(|(_, a)| a.to_lowercase())
        .collect::<Vec<_>>();
    let cc = parse_addrs(parsed.headers.get_first_value("Cc"))
        .into_iter()
        .map(|(_, a)| a.to_lowercase())
        .collect::<Vec<_>>();
    let subject = parsed
        .headers
        .get_first_value("Subject")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(tiada subjek)".to_string());
    let message_id = parsed
        .headers
        .get_first_value("Message-ID")
        .and_then(|v| clean_mid(&v));
    let mut refs = Vec::new();
    if let Some(v) = parsed.headers.get_first_value("In-Reply-To") {
        refs.extend(split_refs(&v));
    }
    if let Some(v) = parsed.headers.get_first_value("References") {
        refs.extend(split_refs(&v));
    }
    let mut body = body_text(&parsed);
    if body.chars().count() > 100_000 {
        body = body.chars().take(100_000).collect();
    }
    let mut attachments = Vec::new();
    collect_attachments(&parsed, &mut attachments);
    Some(ParsedMail {
        from_name: from_name.filter(|n| !n.trim().is_empty()),
        from_addr: from_addr.to_lowercase(),
        to,
        cc,
        subject,
        message_id,
        refs,
        body,
        attachments,
    })
}

async fn kv_add_links(app: &App, links: &[String]) -> anyhow::Result<()> {
    if links.is_empty() {
        return Ok(());
    }
    let cur: Option<String> = sqlx::query("SELECT v FROM kv WHERE k = 'verify_links'")
        .fetch_optional(&app.db)
        .await?
        .map(|r| r.get::<String, _>("v"));
    let mut all: Vec<String> = cur
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|s| s.to_string())
        .collect();
    for l in links {
        if !all.contains(l) {
            all.push(l.clone());
        }
    }
    if all.len() > 3 {
        let len = all.len();
        all = all.split_off(len - 3);
    }
    let joined = all.join("\n");
    sqlx::query("INSERT INTO kv (k, v) VALUES ('verify_links', ?) ON DUPLICATE KEY UPDATE v = VALUES(v)")
        .bind(joined)
        .execute(&app.db)
        .await?;
    Ok(())
}

async fn kv_get(app: &App, key: &str) -> anyhow::Result<Option<String>> {
    let row = sqlx::query("SELECT v FROM kv WHERE k = ?")
        .bind(key)
        .fetch_optional(&app.db)
        .await?;
    Ok(row.map(|r| r.get::<String, _>("v")))
}

async fn process_mail(app: &App, raw: &[u8]) -> anyhow::Result<()> {
    let Some(m) = parse_mail(raw) else {
        eprintln!("ingest: bukan emel yang sah ({} bait)", raw.len());
        return Ok(());
    };
    let now = now_utc();
    let office_lower = app.office.to_lowercase();
    let own_lower = app.own.to_lowercase();

    if m.from_addr.contains("forwarding-noreply@google.com")
        || m.subject.to_lowercase().contains("forwarding confirmation")
    {
        let links = extract_links(&m.body, "https://mail.google.com/");
        if !links.is_empty() {
            kv_add_links(app, &links).await?;
            println!("ingest: pautan pengesahan forwarder disimpan ({})", links.len());
            notify(app, "inbox");
        }
        return Ok(());
    }

    let is_out = m.from_addr == office_lower || m.cc.iter().any(|a| *a == own_lower);

    if is_out {
        let mut ticket_id: Option<i64> = None;
        for r in &m.refs {
            if let Some(row) = sqlx::query(
                "SELECT ticket_id FROM messages WHERE message_id = ? AND ticket_id IS NOT NULL LIMIT 1",
            )
            .bind(r)
            .fetch_optional(&app.db)
            .await?
            {
                ticket_id = Some(row.get::<i64, _>("ticket_id"));
                break;
            }
        }

        if ticket_id.is_none() {
            let recipients: Vec<String> = m
                .to
                .iter()
                .chain(m.cc.iter())
                .filter(|a| **a != own_lower && **a != office_lower)
                .cloned()
                .collect();
            let mut candidates: Vec<(i64, String)> = Vec::new();
            for rcpt in &recipients {
                let rows = sqlx::query(
                    "SELECT id, subject FROM tickets WHERE status = 'open' AND sender_email = ? ORDER BY received_at DESC LIMIT 20",
                )
                .bind(rcpt)
                .fetch_all(&app.db)
                .await?;
                for row in rows {
                    candidates.push((row.get::<i64, _>("id"), row.get::<String, _>("subject")));
                }
            }
            let want = norm_subject(&m.subject);
            ticket_id = candidates
                .iter()
                .find(|(_, s)| norm_subject(s) == want)
                .or_else(|| candidates.first())
                .map(|(id, _)| *id);
        }

        let reply_to = ticket_id.unwrap_or(0);
        if let Some(tid) = ticket_id {
            sqlx::query(
                "UPDATE tickets SET status = 'replied', replied_at = ?, reply_message_id = ? WHERE id = ? AND status = 'open'",
            )
            .bind(now)
            .bind(m.message_id.as_deref())
            .bind(tid)
            .execute(&app.db)
            .await?;
        }
        let mres = sqlx::query(
            "INSERT IGNORE INTO messages (ticket_id, direction, message_id, from_addr, from_name, to_addrs, cc_addrs, subject, body_text, received_at) VALUES (?, 'out', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(if reply_to > 0 { Some(reply_to) } else { None })
        .bind(m.message_id.as_deref())
        .bind(&m.from_addr)
        .bind(m.from_name.as_deref())
        .bind(m.to.join(", "))
        .bind(m.cc.join(", "))
        .bind(&m.subject)
        .bind(&m.body)
        .bind(now)
        .execute(&app.db)
        .await?;
        if !m.attachments.is_empty() {
            save_attachments(app, mres.last_insert_id(), if reply_to > 0 { Some(reply_to) } else { None }, &m.attachments).await;
        }
        println!(
            "ingest: balasan daripada {} -> tiket {:?} (lampiran: {})",
            m.from_addr,
            ticket_id,
            m.attachments.len()
        );
        invalidate_summary(app, now).await;
        notify(app, "inbox");
        return Ok(());
    }

    if let Some(mid) = &m.message_id {
        let exists = sqlx::query("SELECT id FROM tickets WHERE message_id = ? LIMIT 1")
            .bind(mid)
            .fetch_optional(&app.db)
            .await?;
        if exists.is_some() {
            println!("ingest: pendua Message-ID {mid}, dilangkau");
            return Ok(());
        }
    }

    let sender_name = m
        .from_name
        .clone()
        .unwrap_or_else(|| m.from_addr.split('@').next().unwrap_or("Tanpa nama").to_string());
    let res = sqlx::query(
        "INSERT INTO tickets (message_id, sender_name, sender_email, subject, received_at, status) VALUES (?, ?, ?, ?, ?, 'open')",
    )
    .bind(m.message_id.as_deref())
    .bind(&sender_name)
    .bind(&m.from_addr)
    .bind(&m.subject)
    .bind(now)
    .execute(&app.db)
    .await?;
    let tid = res.last_insert_id() as i64;
    let mres = sqlx::query(
        "INSERT IGNORE INTO messages (ticket_id, direction, message_id, from_addr, from_name, to_addrs, cc_addrs, subject, body_text, received_at) VALUES (?, 'in', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(tid)
    .bind(m.message_id.as_deref())
    .bind(&m.from_addr)
    .bind(&sender_name)
    .bind(m.to.join(", "))
    .bind(m.cc.join(", "))
    .bind(&m.subject)
    .bind(&m.body)
    .bind(now)
    .execute(&app.db)
    .await?;
    if !m.attachments.is_empty() {
        save_attachments(app, mres.last_insert_id(), Some(tid), &m.attachments).await;
    }
    println!(
        "ingest: tiket #{tid} daripada {} — {} (lampiran: {})",
        m.from_addr,
        m.subject,
        m.attachments.len()
    );
    invalidate_summary(app, now).await;
    notify(app, "inbox");
    Ok(())
}

// ---------------- SMTP listener (dengan STARTTLS) ----------------

fn extract_rfc_addr(cmd: &str) -> String {
    if let (Some(a), Some(b)) = (cmd.find('<'), cmd.find('>')) {
        if b > a + 1 {
            return cmd[a + 1..b].trim().to_string();
        }
    }
    cmd.split_once(':').map(|(_, r)| r.trim().to_string()).unwrap_or_default()
}

fn make_tls() -> anyhow::Result<TlsAcceptor> {
    let mut params = rcgen::CertificateParams::new(vec!["ticket.embayu.com.my".to_string()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ticket.embayu.com.my");
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = cert.der().clone();
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

struct LineReader<S> {
    inner: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> LineReader<S> {
    fn new(inner: S) -> Self {
        Self { inner, buf: Vec::new() }
    }
    async fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.inner.write_all(data).await?;
        self.inner.flush().await
    }
    async fn read_line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(Some(line));
            }
            let mut chunk = [0u8; 4096];
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            self.buf.extend_from_slice(&chunk[..n]);
            if self.buf.len() > 2_000_000 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "baris terlalu panjang",
                ));
            }
        }
    }
}

enum DialogEnd<S> {
    Done,
    Upgrade(S),
}

async fn smtp_dialog<S: AsyncRead + AsyncWrite + Unpin>(
    mut r: LineReader<S>,
    app: &App,
    allow_starttls: bool,
) -> std::io::Result<DialogEnd<S>> {
    let mut rcpt_ok = false;
    loop {
        let Some(raw) = r.read_line().await? else {
            return Ok(DialogEnd::Done);
        };
        let line = String::from_utf8_lossy(&raw);
        let cmd = line.trim_end_matches(['\r', '\n']);
        let up = cmd.to_uppercase();
        if up.starts_with("EHLO") || up.starts_with("HELO") {
            if allow_starttls {
                r.send(b"250-ticket.embayu.com.my\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n250 STARTTLS\r\n")
                    .await?;
            } else {
                r.send(b"250-ticket.embayu.com.my\r\n250-SIZE 52428800\r\n250 8BITMIME\r\n")
                    .await?;
            }
        } else if up.starts_with("MAIL FROM") {
            rcpt_ok = false;
            r.send(b"250 OK\r\n").await?;
        } else if up.starts_with("RCPT TO") {
            let addr = extract_rfc_addr(cmd).to_lowercase();
            if addr == app.own.to_lowercase() {
                rcpt_ok = true;
                r.send(b"250 OK\r\n").await?;
            } else {
                r.send(b"550 5.1.1 No such user\r\n").await?;
            }
        } else if up == "STARTTLS" {
            if allow_starttls {
                r.send(b"220 2.0.0 Ready to start TLS\r\n").await?;
                if !r.buf.is_empty() {
                    return Ok(DialogEnd::Done);
                }
                return Ok(DialogEnd::Upgrade(r.inner));
            } else {
                r.send(b"503 5.5.1 STARTTLS sudah aktif\r\n").await?;
            }
        } else if up == "DATA" {
            if !rcpt_ok {
                r.send(b"503 5.5.1 RCPT dahulu\r\n").await?;
                continue;
            }
            r.send(b"354 Akhir data dengan <CR><LF>.<CR><LF>\r\n").await?;
            let mut raw: Vec<u8> = Vec::new();
            let mut too_big = false;
            loop {
                let Some(l) = r.read_line().await? else {
                    return Ok(DialogEnd::Done);
                };
                let t: &[u8] = l.strip_suffix(b"\n").unwrap_or(&l);
                let t: &[u8] = t.strip_suffix(b"\r").unwrap_or(t);
                if t == b"." {
                    break;
                }
                let sl: &[u8] = if l.starts_with(b"..") { &l[1..] } else { &l[..] };
                if raw.len() + sl.len() > MAX_MESSAGE_BYTES {
                    too_big = true;
                } else if !too_big {
                    raw.extend_from_slice(sl);
                }
            }
            if too_big {
                r.send(b"552 5.3.4 Mesej terlalu besar\r\n").await?;
                continue;
            }
            r.send(b"250 2.0.0 OK: queued\r\n").await?;
            let app2 = app.clone();
            tokio::spawn(async move {
                if let Err(e) = process_mail(&app2, &raw).await {
                    eprintln!("ingest gagal: {e:#}");
                }
            });
            rcpt_ok = false;
        } else if up == "RSET" {
            rcpt_ok = false;
            r.send(b"250 OK\r\n").await?;
        } else if up == "NOOP" {
            r.send(b"250 OK\r\n").await?;
        } else if up == "QUIT" {
            r.send(b"221 Bye\r\n").await?;
            return Ok(DialogEnd::Done);
        } else {
            r.send(b"250 OK\r\n").await?;
        }
    }
}

async fn handle_smtp(stream: TcpStream, app: App) -> anyhow::Result<()> {
    let mut lr = LineReader::new(stream);
    lr.send(b"220 ticket.embayu.com.my ESMTP\r\n").await?;
    match smtp_dialog(lr, &app, true).await? {
        DialogEnd::Done => {}
        DialogEnd::Upgrade(stream) => {
            let tls = app.tls.accept(stream).await?;
            let lr2 = LineReader::new(tls);
            let _ = smtp_dialog(lr2, &app, false).await?;
        }
    }
    Ok(())
}

async fn run_smtp(app: App, bind: String) {
    let listener = match TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("SMTP bind {bind} gagal: {e}");
            return;
        }
    };
    println!("SMTP mendengar pada {bind}");
    loop {
        match listener.accept().await {
            Ok((sock, _peer)) => {
                let app = app.clone();
                tokio::spawn(async move {
                    let _ = handle_smtp(sock, app).await;
                });
            }
            Err(e) => {
                eprintln!("SMTP accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

// ---------------- web handlers ----------------

#[derive(Deserialize)]
struct DashQuery {
    f: Option<String>,
    q: Option<String>,
    from: Option<String>,
    to: Option<String>,
    tag: Option<String>,
    sel: Option<i64>,
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct RowView {
    id: i64,
    initial: String,
    sender_name: String,
    sender_email: String,
    subject: String,
    snippet: String,
    received_text: String,
    status_class: String,
    status_label: String,
    age_text: String,
    tags: Vec<String>,
    late: bool,
    late_text: String,
    comment_count: i64,
}

#[derive(Serialize)]
struct AttView {
    id: i64,
    filename: String,
    size_text: String,
}

#[derive(Serialize)]
struct MsgView {
    cls: String,
    label: String,
    when_text: String,
    from_text: String,
    body: String,
    attachments: Vec<AttView>,
}

#[derive(Serialize)]
struct NoteView {
    author: String,
    name: String,
    body: String,
    when_text: String,
}

#[derive(Serialize)]
struct TicketHead {
    id: i64,
    subject: String,
    sender_name: String,
    sender_email: String,
    received_text: String,
    status: String,
    status_label: String,
    status_class: String,
    is_open: bool,
    is_replied: bool,
    is_closed: bool,
    age_text: String,
    late: bool,
    late_text: String,
    tags: Vec<String>,
}

fn render(app: &App, name: &str, ctx: minijinja::value::Value) -> Response {
    match app.tpl.get_template(name).and_then(|t| t.render(ctx)) {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            eprintln!("template {name}: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response()
        }
    }
}

async fn ticket_tag_names(db: &MySqlPool, ticket_id: i64) -> Vec<String> {
    let rows = sqlx::query(
        "SELECT g.name FROM tags g JOIN ticket_tags tt ON tt.tag_id = g.id WHERE tt.ticket_id = ? ORDER BY g.name",
    )
    .bind(ticket_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.iter().map(|r| r.get::<String, _>("name")).collect()
}

async fn tag_counts(db: &MySqlPool) -> Vec<(String, i64)> {
    let rows = sqlx::query(
        "SELECT g.name, COUNT(tt.ticket_id) AS c FROM tags g LEFT JOIN ticket_tags tt ON tt.tag_id = g.id GROUP BY g.id, g.name HAVING c > 0 ORDER BY g.name",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.iter()
        .map(|r| (r.get::<String, _>("name"), r.get::<i64, _>("c")))
        .collect()
}

fn csv_esc(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn fmt_size(n: i64) -> String {
    if n >= 1_048_576 {
        format!("{:.1} MB", n as f64 / 1_048_576.0)
    } else if n >= 1024 {
        format!("{:.0} KB", n as f64 / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn collapse_ws(s: &str, max: usize) -> String {
    let joined = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = joined.chars().take(max).collect();
    if joined.chars().count() > max {
        format!("{cut}…")
    } else {
        cut
    }
}

async fn build_reader(
    app: &App,
    id: i64,
    now: NaiveDateTime,
    late_cutoff: NaiveDateTime,
) -> Option<(TicketHead, Vec<MsgView>, Vec<NoteView>)> {
    let row = sqlx::query(
        "SELECT id, sender_name, sender_email, subject, received_at, status, replied_at, closed_at FROM tickets WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await
    .ok()
    .flatten()?;
    let received_at: NaiveDateTime = row.get("received_at");
    let status: String = row.get("status");
    let replied_at: Option<NaiveDateTime> = row.get("replied_at");
    let closed_at: Option<NaiveDateTime> = row.get("closed_at");
    let (status_class, status_label, age_text) = match status.as_str() {
        "replied" => (
            "done".to_string(),
            "Replied".to_string(),
            fmt_span(received_at, replied_at.unwrap_or(now)),
        ),
        "closed" => (
            "closed".to_string(),
            "Closed".to_string(),
            fmt_span(received_at, closed_at.unwrap_or(now)),
        ),
        _ => (
            "wait".to_string(),
            "Waiting".to_string(),
            fmt_span(received_at, now),
        ),
    };
    let late = status == "open" && received_at < late_cutoff;
    let late_text = if late {
        let n = business_days_elapsed(received_at, now);
        format!("Overdue · {n} business days")
    } else {
        String::new()
    };
    let tags = ticket_tag_names(&app.db, id).await;
    let head = TicketHead {
        id: row.get("id"),
        subject: row.get("subject"),
        sender_name: row.get("sender_name"),
        sender_email: row.get("sender_email"),
        received_text: fmt_when(received_at),
        is_open: status == "open",
        is_replied: status == "replied",
        is_closed: status == "closed",
        status,
        status_class,
        status_label,
        age_text,
        late,
        late_text,
        tags,
    };

    let mrows = sqlx::query(
        "SELECT id, direction, from_name, from_addr, body_text, received_at FROM messages WHERE ticket_id = ? ORDER BY received_at ASC, id ASC",
    )
    .bind(id)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let mut messages: Vec<MsgView> = Vec::new();
    for m in mrows {
        let mid: i64 = m.get("id");
        let dir: String = m.get("direction");
        let from_addr: String = m.get::<Option<String>, _>("from_addr").unwrap_or_default();
        let from_name: Option<String> = m.get("from_name");
        let body: String = m.get::<Option<String>, _>("body_text").unwrap_or_default();
        let when: NaiveDateTime = m.get("received_at");
        let is_out = dir == "out";
        let from_text = match from_name {
            Some(n) if !n.trim().is_empty() => format!("{n} <{from_addr}>"),
            _ => from_addr,
        };
        let arows = sqlx::query(
            "SELECT id, filename, size_bytes FROM attachments WHERE message_id = ? ORDER BY id ASC",
        )
        .bind(mid)
        .fetch_all(&app.db)
        .await
        .unwrap_or_default();
        let mut attachments: Vec<AttView> = Vec::new();
        for a in arows {
            attachments.push(AttView {
                id: a.get("id"),
                filename: a.get("filename"),
                size_text: fmt_size(a.get("size_bytes")),
            });
        }
        messages.push(MsgView {
            cls: if is_out { "out".into() } else { "in".into() },
            label: if is_out { "Reply".into() } else { "Received".into() },
            when_text: fmt_when(when),
            from_text,
            body,
            attachments,
        });
    }

    let nrows = sqlx::query(
        "SELECT author_email, author_name, body, created_at FROM ticket_notes WHERE ticket_id = ? ORDER BY created_at ASC, id ASC",
    )
    .bind(id)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let mut notes: Vec<NoteView> = Vec::new();
    for n in nrows {
        let when: NaiveDateTime = n.get("created_at");
        let author_email: String = n.get("author_email");
        let author_name: Option<String> = n.get("author_name");
        let name = author_name
            .filter(|x| !x.trim().is_empty())
            .unwrap_or_else(|| {
                if author_email == "mcp@embayu" {
                    "AI assistant".to_string()
                } else {
                    author_email.split('@').next().unwrap_or("JMB member").to_string()
                }
            });
        notes.push(NoteView {
            author: author_email,
            name,
            body: n.get::<String, _>("body"),
            when_text: fmt_when(when),
        });
    }

    Some((head, messages, notes))
}

fn client_ip(headers: &HeaderMap) -> String {
    for h in ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.to_string();
            }
        }
    }
    "unknown".to_string()
}

async fn login_get(State(app): State<App>) -> Response {
    let count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users")
        .fetch_one(&app.db)
        .await
        .map(|r| r.get::<i64, _>("c"))
        .unwrap_or(0);
    render(
        &app,
        "login.html",
        context! { error => Option::<String>::None, no_users => count == 0 },
    )
}

async fn login_post(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let ip = client_ip(&headers);
    let now = unix_now();
    {
        let mut map = app.login_guard.lock().unwrap();
        if let Some(e) = map.get(&ip) {
            if e.blocked_until > now {
                let mins = ((e.blocked_until - now) / 60).max(1);
                let body = render(
                    &app,
                    "login.html",
                    context! { error => format!("Too many failed attempts. Try again in {mins} minute(s)."), no_users => false },
                );
                return (StatusCode::TOO_MANY_REQUESTS, body).into_response();
            }
        }
    }
    let email = form.email.trim().to_lowercase();
    let row = sqlx::query("SELECT id, pass_hash FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let ok = match &row {
        Some(r) => verify_password(&form.password, &r.get::<String, _>("pass_hash")),
        None => false,
    };
    if !ok {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let (msg, locked) = {
            let mut map = app.login_guard.lock().unwrap();
            if map.len() > 5000 {
                map.clear();
            }
            let e = map.entry(ip.clone()).or_insert(LoginGuard { fails: 0, first: now, blocked_until: 0 });
            if now - e.first > 900 {
                e.fails = 0;
                e.first = now;
                e.blocked_until = 0;
            }
            e.fails += 1;
            if e.fails >= 3 {
                e.blocked_until = now + 900;
                ("Too many failed attempts. Try again in 15 minute(s).".to_string(), true)
            } else {
                (format!("Incorrect email or password. {} attempt(s) left before a 15-minute lock.", 3 - e.fails), false)
            }
        };
        let body = render(
            &app,
            "login.html",
            context! { error => msg, no_users => false },
        );
        if locked {
            return (StatusCode::TOO_MANY_REQUESTS, body).into_response();
        }
        return body;
    }
    app.login_guard.lock().unwrap().remove(&ip);
    let uid = row.unwrap().get::<i64, _>("id");
    let exp = unix_now() + 60 * 60 * 24 * 14;
    let tok = sign_token(&app.secret, uid, exp);
    let secure = if app.cookie_secure { "; Secure" } else { "" };
    let cookie = format!("tk_sess={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600{secure}");
    let mut resp = Redirect::to("/").into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn setup_get(State(app): State<App>) -> Response {
    let count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users")
        .fetch_one(&app.db)
        .await
        .map(|r| r.get::<i64, _>("c"))
        .unwrap_or(0);
    if count > 0 {
        return Redirect::to("/login").into_response();
    }
    render(&app, "setup.html", context! { error => Option::<String>::None })
}

async fn setup_post(State(app): State<App>, Form(form): Form<LoginForm>) -> Response {
    let count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users")
        .fetch_one(&app.db)
        .await
        .map(|r| r.get::<i64, _>("c"))
        .unwrap_or(0);
    if count > 0 {
        return Redirect::to("/login").into_response();
    }
    let email = form.email.trim().to_lowercase();
    if !email.contains('@') || form.password.chars().count() < 10 {
        return render(
            &app,
            "setup.html",
            context! { error => "Invalid email or password shorter than 10 characters." },
        );
    }
    let hash = hash_password(&form.password);
    if let Err(e) = sqlx::query("INSERT INTO users (email, name, pass_hash, is_admin, created_at) VALUES (?, ?, ?, 1, ?)")
        .bind(&email)
        .bind(email.split('@').next().unwrap_or("JMB member"))
        .bind(hash)
        .bind(now_utc())
        .execute(&app.db)
        .await
    {
        eprintln!("setup failed: {e}");
        return render(
            &app,
            "setup.html",
            context! { error => "Could not save the account." },
        );
    }
    Redirect::to("/login").into_response()
}

async fn logout() -> Response {
    let mut resp = Redirect::to("/login").into_response();
    if let Ok(v) = HeaderValue::from_str("tk_sess=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0") {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn dashboard(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<DashQuery>,
) -> Response {
    let f = match q.f.as_deref() {
        Some("wait") => "wait",
        Some("late") => "late",
        Some("done") => "done",
        Some("closed") => "closed",
        _ => "all",
    };
    let now = now_utc();
    let late_cutoff = late_cutoff_utc(now, app.overdue_days);
    let q_text = q.q.as_deref().map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
    let tag_sel = q.tag.as_deref().map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
    let from_utc = q.from.as_deref().and_then(parse_day).map(myt_day_start_utc);
    let to_utc = q
        .to
        .as_deref()
        .and_then(parse_day)
        .map(|d| myt_day_start_utc(d + chrono::Duration::days(1)));

    let counts = sqlx::query("SELECT status, COUNT(*) AS c FROM tickets GROUP BY status")
        .fetch_all(&app.db)
        .await
        .unwrap_or_default();
    let mut open_count = 0i64;
    let mut replied_count = 0i64;
    let mut closed_count = 0i64;
    for row in counts {
        let c: i64 = row.get("c");
        match row.get::<String, _>("status").as_str() {
            "open" => open_count = c,
            "replied" => replied_count = c,
            "closed" => closed_count = c,
            _ => {}
        }
    }
    let all_count = open_count + replied_count + closed_count;
    let late_count: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM tickets WHERE status = 'open' AND received_at < ?",
    )
    .bind(late_cutoff)
    .fetch_one(&app.db)
    .await
    .map(|r| r.get::<i64, _>("c"))
    .unwrap_or(0);

    let mut qb = sqlx::QueryBuilder::<sqlx::MySql>::new(
        "SELECT id, sender_name, sender_email, subject, received_at, status, replied_at, closed_at, COALESCE(LEFT((SELECT body_text FROM messages m WHERE m.ticket_id = tickets.id ORDER BY m.id DESC LIMIT 1), 240), '') AS snippet, (SELECT COUNT(*) FROM ticket_notes n WHERE n.ticket_id = tickets.id) AS comment_count FROM tickets WHERE 1 = 1",
    );
    match f {
        "wait" => { qb.push(" AND status = 'open'"); }
        "late" => { qb.push(" AND status = 'open' AND received_at < ").push_bind(late_cutoff); }
        "done" => { qb.push(" AND status = 'replied'"); }
        "closed" => { qb.push(" AND status = 'closed'"); }
        _ => {}
    }
    if let Some(qt) = &q_text {
        let like = format!("%{qt}%");
        qb.push(" AND (sender_name LIKE ").push_bind(like.clone())
            .push(" OR sender_email LIKE ").push_bind(like.clone())
            .push(" OR subject LIKE ").push_bind(like.clone())
            .push(" OR EXISTS (SELECT 1 FROM messages m WHERE m.ticket_id = tickets.id AND m.body_text LIKE ")
            .push_bind(like)
            .push("))");
    }
    if let Some(fu) = from_utc {
        qb.push(" AND received_at >= ").push_bind(fu);
    }
    if let Some(tu) = to_utc {
        qb.push(" AND received_at < ").push_bind(tu);
    }
    if let Some(tg) = &tag_sel {
        qb.push(" AND EXISTS (SELECT 1 FROM ticket_tags tt JOIN tags g ON g.id = tt.tag_id WHERE tt.ticket_id = tickets.id AND g.name = ")
            .push_bind(tg.clone())
            .push(")");
    }
    qb.push(" ORDER BY FIELD(status, 'open', 'replied', 'closed'), received_at ASC");
    let rows = qb.build().fetch_all(&app.db).await.unwrap_or_default();
    let mut tag_map: std::collections::HashMap<i64, Vec<String>> = std::collections::HashMap::new();
    if let Ok(trows) = sqlx::query(
        "SELECT tt.ticket_id AS tid, g.name AS name FROM ticket_tags tt JOIN tags g ON g.id = tt.tag_id ORDER BY g.name",
    )
    .fetch_all(&app.db)
    .await
    {
        for r in trows {
            tag_map
                .entry(r.get::<i64, _>("tid"))
                .or_default()
                .push(r.get::<String, _>("name"));
        }
    }
    let mut tickets: Vec<RowView> = Vec::new();
    for r in rows {
        let id: i64 = r.get("id");
        let sender_name: String = r.get("sender_name");
        let sender_email: String = r.get("sender_email");
        let subject: String = r.get("subject");
        let snippet_raw: String = r.get("snippet");
        let received_at: NaiveDateTime = r.get("received_at");
        let status: String = r.get("status");
        let replied_at: Option<NaiveDateTime> = r.get("replied_at");
        let closed_at: Option<NaiveDateTime> = r.get("closed_at");
        let initial = sender_name
            .chars()
            .next()
            .or_else(|| sender_email.chars().next())
            .unwrap_or('?')
            .to_uppercase()
            .to_string();
        let (status_class, status_label, age_text) = match status.as_str() {
            "replied" => (
                "done".to_string(),
                "Replied".to_string(),
                fmt_span(received_at, replied_at.unwrap_or(now)),
            ),
            "closed" => (
                "closed".to_string(),
                "Closed".to_string(),
                fmt_span(received_at, closed_at.unwrap_or(now)),
            ),
            _ => (
                "wait".to_string(),
                "Waiting".to_string(),
                fmt_span(received_at, now),
            ),
        };
        let tags = tag_map.remove(&id).unwrap_or_default();
        let comment_count: i64 = r.get("comment_count");
        let late = status == "open" && received_at < late_cutoff;
        let late_text = if late {
            format!("Overdue · {} business days", business_days_elapsed(received_at, now))
        } else {
            String::new()
        };
        tickets.push(RowView {
            id,
            initial,
            sender_name,
            sender_email,
            subject,
            snippet: collapse_ws(&snippet_raw, 90),
            received_text: fmt_when(received_at),
            status_class,
            status_label,
            age_text,
            tags,
            late,
            late_text,
            comment_count,
        });
    }

    let sel = q.sel.or_else(|| tickets.first().map(|t| t.id));
    let mut reader_ticket: Option<TicketHead> = None;
    let mut messages: Vec<MsgView> = Vec::new();
    let mut notes: Vec<NoteView> = Vec::new();
    if let Some(id) = sel {
        if let Some((head, msgs, ns)) = build_reader(&app, id, now, late_cutoff).await {
            reader_ticket = Some(head);
            messages = msgs;
            notes = ns;
        }
    }

    let all_tags = tag_counts(&app.db).await;
    let verify_links: Vec<String> = kv_get(&app, "verify_links")
        .await
        .unwrap_or(None)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|s| s.to_string())
        .collect();
    let title = match f {
        "wait" => "Unanswered",
        "late" => "Overdue",
        "done" => "Replied",
        "closed" => "Closed",
        _ => "All mail",
    };
    let today = today_myt();
    let quick_today = today.format("%Y-%m-%d").to_string();
    let quick_7 = (today - chrono::Duration::days(6)).format("%Y-%m-%d").to_string();
    let quick_30 = (today - chrono::Duration::days(29)).format("%Y-%m-%d").to_string();

    render(
        &app,
        "inbox.html",
        context! {
            f => f,
            title => title,
            open_count => open_count,
            late_count => late_count,
            replied_count => replied_count,
            closed_count => closed_count,
            all_count => all_count,
            overdue_days => app.overdue_days,
            tickets => tickets,
            all_tags => all_tags,
            q => q.q.clone().unwrap_or_default(),
            from => q.from.clone().unwrap_or_default(),
            to => q.to.clone().unwrap_or_default(),
            tag_sel => tag_sel.clone().unwrap_or_default(),
            sel => sel,
            ticket => reader_ticket,
            messages => messages,
            notes => notes,
            verify_links => verify_links,
            user_email => user.email,
            user_name => user.name,
            user_is_admin => user.is_admin,
            quick_today => quick_today,
            quick_7 => quick_7,
            quick_30 => quick_30,
            today => today.format("%Y-%m-%d").to_string(),
        },
    )
}

async fn verify_clear(State(app): State<App>, _user: AuthUser) -> Response {
    let _ = sqlx::query("DELETE FROM kv WHERE k = 'verify_links'")
        .execute(&app.db)
        .await;
    notify(&app, "inbox");
    Redirect::to("/").into_response()
}

async fn redirect_sel(Path(id): Path<i64>) -> Response {
    Redirect::to(&format!("/?sel={id}")).into_response()
}

#[derive(Deserialize)]
struct NoteForm {
    body: String,
}

#[derive(Deserialize)]
struct StatusForm {
    status: String,
}

#[derive(Deserialize)]
struct TagForm {
    name: String,
}

async fn add_note(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<NoteForm>,
) -> Response {
    let body = form.body.trim();
    if !body.is_empty() {
        let _ = sqlx::query(
            "INSERT INTO ticket_notes (ticket_id, author_email, author_name, body, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&user.email)
        .bind(&user.name)
        .bind(body)
        .bind(now_utc())
        .execute(&app.db)
        .await;
        notify(&app, "inbox");
    }
    Redirect::to(&format!("/?sel={id}")).into_response()
}

async fn set_status(
    State(app): State<App>,
    _user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<StatusForm>,
) -> Response {
    let now = now_utc();
    let res = match form.status.as_str() {
        "replied" => {
            sqlx::query(
                "UPDATE tickets SET status = 'replied', replied_at = COALESCE(replied_at, ?), closed_at = NULL WHERE id = ?",
            )
            .bind(now)
            .bind(id)
            .execute(&app.db)
            .await
        }
        "closed" => {
            sqlx::query("UPDATE tickets SET status = 'closed', closed_at = ? WHERE id = ?")
                .bind(now)
                .bind(id)
                .execute(&app.db)
                .await
        }
        _ => {
            sqlx::query(
                "UPDATE tickets SET status = 'open', replied_at = NULL, closed_at = NULL WHERE id = ?",
            )
            .bind(id)
            .execute(&app.db)
            .await
        }
    };
    if let Err(e) = res {
        eprintln!("set_status failed: {e}");
    } else {
        if let Ok(Some(t)) = sqlx::query("SELECT received_at FROM tickets WHERE id = ?")
            .bind(id)
            .fetch_optional(&app.db)
            .await
        {
            invalidate_summary(&app, t.get::<NaiveDateTime, _>("received_at")).await;
        }
        notify(&app, "inbox");
    }
    Redirect::to(&format!("/?sel={id}")).into_response()
}

async fn add_tag(
    State(app): State<App>,
    _user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<TagForm>,
) -> Response {
    let name = form.name.trim().to_string();
    if !name.is_empty() && name.chars().count() <= 40 {
        let _ = sqlx::query("INSERT IGNORE INTO tags (name) VALUES (?)")
            .bind(&name)
            .execute(&app.db)
            .await;
        if let Ok(Some(row)) = sqlx::query("SELECT id FROM tags WHERE name = ?")
            .bind(&name)
            .fetch_optional(&app.db)
            .await
        {
            let tid: i64 = row.get("id");
            let _ = sqlx::query("INSERT IGNORE INTO ticket_tags (ticket_id, tag_id) VALUES (?, ?)")
                .bind(id)
                .bind(tid)
                .execute(&app.db)
                .await;
        }
        if let Ok(Some(t)) = sqlx::query("SELECT received_at FROM tickets WHERE id = ?")
            .bind(id)
            .fetch_optional(&app.db)
            .await
        {
            invalidate_summary(&app, t.get::<NaiveDateTime, _>("received_at")).await;
        }
        notify(&app, "inbox");
    }
    Redirect::to(&format!("/?sel={id}")).into_response()
}

async fn remove_tag(
    State(app): State<App>,
    _user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<TagForm>,
) -> Response {
    let name = form.name.trim().to_string();
    let _ = sqlx::query(
        "DELETE tt FROM ticket_tags tt JOIN tags g ON g.id = tt.tag_id WHERE tt.ticket_id = ? AND g.name = ?",
    )
    .bind(id)
    .bind(&name)
    .execute(&app.db)
    .await;
    if let Ok(Some(t)) = sqlx::query("SELECT received_at FROM tickets WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
    {
        invalidate_summary(&app, t.get::<NaiveDateTime, _>("received_at")).await;
    }
    notify(&app, "inbox");
    Redirect::to(&format!("/?sel={id}")).into_response()
}


async fn member_name(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<NameForm>,
) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can manage members.").into_response();
    }
    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Redirect::to("/members?err=invalid").into_response();
    }
    let _ = sqlx::query("UPDATE users SET name = ? WHERE id = ?")
        .bind(name)
        .bind(id)
        .execute(&app.db)
        .await;
    Redirect::to("/members?ok=1").into_response()
}

#[derive(Deserialize)]
struct AdminToggle {
    make: String,
}

async fn member_admin(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<AdminToggle>,
) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can manage members.").into_response();
    }
    let make_admin = form.make == "1";
    if !make_admin {
        if id == user.id {
            return Redirect::to("/members?err=self").into_response();
        }
        let admins: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users WHERE is_admin = 1")
            .fetch_one(&app.db)
            .await
            .map(|r| r.get::<i64, _>("c"))
            .unwrap_or(0);
        if admins <= 1 {
            return Redirect::to("/members?err=lastadmin").into_response();
        }
    }
    let _ = sqlx::query("UPDATE users SET is_admin = ? WHERE id = ?")
        .bind(if make_admin { 1i8 } else { 0i8 })
        .bind(id)
        .execute(&app.db)
        .await;
    Redirect::to("/members?ok=1").into_response()
}

#[derive(Deserialize)]
struct ResetPasswordForm {
    password: String,
}

async fn member_password(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<ResetPasswordForm>,
) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can manage members.").into_response();
    }
    if form.password.chars().count() < 8 {
        return Redirect::to("/members?err=invalid").into_response();
    }
    let hash = hash_password(&form.password);
    let _ = sqlx::query("UPDATE users SET pass_hash = ? WHERE id = ?")
        .bind(hash)
        .bind(id)
        .execute(&app.db)
        .await;
    Redirect::to("/members?ok=1").into_response()
}

async fn member_delete(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can manage members.").into_response();
    }
    if id == user.id {
        return Redirect::to("/members?err=self").into_response();
    }
    let admins: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users WHERE is_admin = 1")
        .fetch_one(&app.db)
        .await
        .map(|r| r.get::<i64, _>("c"))
        .unwrap_or(0);
    let target_admin: Option<i8> = sqlx::query("SELECT is_admin FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten()
        .map(|r| r.get::<i8, _>("is_admin"));
    if target_admin.unwrap_or(0) != 0 && admins <= 1 {
        return Redirect::to("/members?err=lastadmin").into_response();
    }
    let _ = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "inbox");
    Redirect::to("/members?ok=1").into_response()
}

// ---------------- daily summary ----------------

#[derive(Deserialize)]
struct DayQuery {
    d: Option<String>,
}

#[derive(Deserialize)]
struct GenForm {
    day: String,
}

#[derive(Serialize)]
struct DayTicketView {
    id: i64,
    initial: String,
    sender_name: String,
    subject: String,
    when_text: String,
    status_class: String,
    status_label: String,
    age_text: String,
    tags: Vec<String>,
}

async fn day_stats(
    app: &App,
    day: chrono::NaiveDate,
) -> (i64, i64, i64, i64, i64, String, Vec<DayTicketView>, String) {
    let start = myt_day_start_utc(day);
    let end = myt_day_start_utc(day + chrono::Duration::days(1));
    let now = now_utc();
    let late_cutoff = late_cutoff_utc(now, app.overdue_days);
    let rows = sqlx::query(
        "SELECT id, sender_name, subject, status, received_at, replied_at FROM tickets WHERE received_at >= ? AND received_at < ? ORDER BY received_at ASC",
    )
    .bind(start)
    .bind(end)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let mut total = 0i64;
    let mut replied = 0i64;
    let mut open = 0i64;
    let mut closed = 0i64;
    let mut late = 0i64;
    let mut reply_secs: Vec<i64> = Vec::new();
    let mut list: Vec<DayTicketView> = Vec::new();
    let mut facts_lines: Vec<String> = Vec::new();
    for r in rows {
        total += 1;
        let id: i64 = r.get("id");
        let sender_name: String = r.get("sender_name");
        let subject: String = r.get("subject");
        let status: String = r.get("status");
        let received_at: NaiveDateTime = r.get("received_at");
        let replied_at: Option<NaiveDateTime> = r.get("replied_at");
        let initial = sender_name.chars().next().unwrap_or('?').to_uppercase().to_string();
        let (class, label, age_text) = match status.as_str() {
            "replied" => {
                replied += 1;
                let rsec = (replied_at.unwrap_or(now) - received_at).num_seconds().max(0);
                reply_secs.push(rsec);
                (
                    "done".to_string(),
                    "Replied".to_string(),
                    fmt_span(received_at, replied_at.unwrap_or(now)),
                )
            }
            "closed" => {
                closed += 1;
                ("closed".to_string(), "Closed".to_string(), String::new())
            }
            _ => {
                open += 1;
                if received_at < late_cutoff {
                    late += 1;
                }
                (
                    "wait".to_string(),
                    "Waiting".to_string(),
                    fmt_span(received_at, now),
                )
            }
        };
        let tags = ticket_tag_names(&app.db, id).await;
        let tagtxt = if tags.is_empty() { String::new() } else { format!(", tags: {}", tags.join("/")) };
        facts_lines.push(format!(
            "- {} | {} | {} | {}{}{}",
            myt(received_at).format("%H:%M"),
            sender_name,
            subject,
            label,
            if age_text.is_empty() { String::new() } else { format!(" ({age_text})") },
            tagtxt
        ));
        list.push(DayTicketView {
            id,
            initial,
            sender_name,
            subject,
            when_text: myt(received_at).format("%H:%M").to_string(),
            status_class: class,
            status_label: label,
            age_text,
            tags,
        });
    }
    let avg_text = if reply_secs.is_empty() {
        "—".to_string()
    } else {
        let avg = reply_secs.iter().sum::<i64>() / reply_secs.len() as i64;
        let hours = avg / 3600;
        let mins = (avg % 3600) / 60;
        if hours > 0 {
            format!("{hours}h {mins}m")
        } else {
            format!("{mins} minutes")
        }
    };
    let mut facts = format!(
        "Date: {} (Malaysia time)\nEmails received: {}\nReplied: {}\nUnanswered: {}\nManually closed: {}\nOverdue (more than {} business days): {}\nAverage reply time: {}\n",
        day.format("%Y-%m-%d"),
        total,
        replied,
        open,
        closed,
        app.overdue_days,
        late,
        avg_text
    );
    if facts_lines.is_empty() {
        facts.push_str("No emails arrived on this day.");
    } else {
        facts.push_str("Emails:\n");
        for l in &facts_lines {
            facts.push_str(l);
            facts.push_str("\n");
        }
    }
    (total, replied, open, closed, late, avg_text, list, facts)
}

async fn ringkasan_get(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<DayQuery>,
) -> Response {
    let day = q.d.as_deref().and_then(parse_day).unwrap_or_else(today_myt);
    let (total, replied, open, closed, late, avg_text, tickets, _facts) = day_stats(&app, day).await;
    let day_str = day.format("%Y-%m-%d").to_string();
    let mut summary: Option<String> = sqlx::query("SELECT summary FROM daily_summaries WHERE day = ?")
        .bind(&day_str)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten()
        .map(|r| r.get::<String, _>("summary"));
    let mut pending = false;
    if summary.is_none() {
        let gen_key = format!("sumgen:{day_str}");
        let fail_key = format!("sumfail:{day_str}");
        let now = unix_now();
        let fail_recent = kv_get(&app, &fail_key)
            .await
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
            .map(|t| now - t < 60)
            .unwrap_or(false);
        if !fail_recent {
            let gen_recent = kv_get(&app, &gen_key)
                .await
                .ok()
                .flatten()
                .and_then(|v| v.parse::<i64>().ok())
                .map(|t| now - t < 120)
                .unwrap_or(false);
            pending = true;
            if !gen_recent {
                let _ = sqlx::query(
                    "INSERT INTO kv (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)",
                )
                .bind(&gen_key)
                .bind(now.to_string())
                .execute(&app.db)
                .await;
                let app2 = app.clone();
                let gen_key2 = gen_key.clone();
                let fail_key2 = fail_key.clone();
                let day_str2 = day_str.clone();
                tokio::spawn(async move {
                    let (_t, _r, _o, _c, _l, _a, _list, facts) = day_stats(&app2, day).await;
                    match llm_summary(&app2, &facts).await {
                        Ok(text) => {
                            let _ = sqlx::query(
                                "INSERT INTO daily_summaries (day, summary, created_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE summary = VALUES(summary), created_at = VALUES(created_at)",
                            )
                            .bind(&day_str2)
                            .bind(&text)
                            .bind(now_utc())
                            .execute(&app2.db)
                            .await;
                            let _ = sqlx::query("DELETE FROM kv WHERE k IN (?, ?)")
                                .bind(&gen_key2)
                                .bind(&fail_key2)
                                .execute(&app2.db)
                                .await;
                            println!("AI summary generated (auto) for {day_str2}");
                        }
                        Err(e) => {
                            eprintln!("AI summary failed (auto): {e:#}");
                            let _ = sqlx::query(
                                "INSERT INTO kv (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)",
                            )
                            .bind(&fail_key2)
                            .bind(unix_now().to_string())
                            .execute(&app2.db)
                            .await;
                            let _ = sqlx::query("DELETE FROM kv WHERE k = ?")
                                .bind(&gen_key2)
                                .execute(&app2.db)
                                .await;
                        }
                    }
                    notify(&app2, "summary");
                });
            }
        }
    }
    let prev = (day - chrono::Duration::days(1)).format("%Y-%m-%d").to_string();
    let next = (day + chrono::Duration::days(1)).format("%Y-%m-%d").to_string();
    render(
        &app,
        "ringkasan.html",
        context! {
            day_str => day_str,
            day_label => fmt_day_ms(day),
            prev_day => prev,
            next_day => next,
            total => total,
            replied => replied,
            open => open,
            closed => closed,
            late => late,
            overdue_days => app.overdue_days,
            avg_text => avg_text,
            tickets => tickets,
            summary => summary.clone(),
            summary_html => summary.as_deref().map(render_summary_md),
            pending => pending,
            is_today => day == today_myt(),
            user_name => user.name,
            user_is_admin => user.is_admin,
        },
    )
}

async fn ringkasan_generate(
    State(app): State<App>,
    _user: AuthUser,
    Form(form): Form<GenForm>,
) -> Response {
    let Some(day) = parse_day(&form.day) else {
        return Redirect::to("/ringkasan").into_response();
    };
    let (_t, _r, _o, _c, _l, _a, _list, facts) = day_stats(&app, day).await;
    match llm_summary(&app, &facts).await {
        Ok(text) => {
            let _ = sqlx::query(
                "INSERT INTO daily_summaries (day, summary, created_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE summary = VALUES(summary), created_at = VALUES(created_at)",
            )
            .bind(day.format("%Y-%m-%d").to_string())
            .bind(&text)
            .bind(now_utc())
            .execute(&app.db)
            .await;
            println!("AI summary generated for {}", day);
            notify(&app, "summary");
        }
        Err(e) => eprintln!("AI summary failed: {e:#}"),
    }
    Redirect::to(&format!("/ringkasan?d={}", day.format("%Y-%m-%d"))).into_response()
}

// ---------------- monthly report ----------------

#[derive(Deserialize)]
struct MonthQuery {
    m: Option<String>,
}

fn parse_month(m: &str) -> Option<(chrono::NaiveDate, chrono::NaiveDate)> {
    let start = chrono::NaiveDate::parse_from_str(&format!("{m}-01"), "%Y-%m-%d").ok()?;
    let next = if start.month() == 12 {
        chrono::NaiveDate::from_ymd_opt(start.year() + 1, 1, 1)?
    } else {
        chrono::NaiveDate::from_ymd_opt(start.year(), start.month() + 1, 1)?
    };
    Some((start, next))
}

#[derive(Serialize)]
struct RepTicket {
    id: i64,
    when_text: String,
    sender_name: String,
    sender_email: String,
    subject: String,
    tags_text: String,
    status_label: String,
    status_class: String,
    reply_text: String,
}

#[derive(Serialize)]
struct TagStat {
    name: String,
    count: i64,
}

#[derive(Serialize)]
struct DayStat {
    label: String,
    total: i64,
    replied: i64,
}

async fn month_report(app: &App, start: chrono::NaiveDate, end: chrono::NaiveDate) -> (i64, i64, i64, String, Vec<RepTicket>, Vec<TagStat>, Vec<DayStat>) {
    let now = now_utc();
    let rows = sqlx::query(
        "SELECT id, sender_name, sender_email, subject, status, received_at, replied_at FROM tickets WHERE received_at >= ? AND received_at < ? ORDER BY received_at ASC",
    )
    .bind(myt_day_start_utc(start))
    .bind(myt_day_start_utc(end))
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let mut total = 0i64;
    let mut replied_n = 0i64;
    let mut closed_n = 0i64;
    let mut reply_secs: Vec<i64> = Vec::new();
    let mut tickets: Vec<RepTicket> = Vec::new();
    let mut tag_map: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    let mut day_map: std::collections::BTreeMap<chrono::NaiveDate, (i64, i64)> = std::collections::BTreeMap::new();
    for r in rows {
        total += 1;
        let id: i64 = r.get("id");
        let sender_name: String = r.get("sender_name");
        let sender_email: String = r.get("sender_email");
        let subject: String = r.get("subject");
        let status: String = r.get("status");
        let received_at: NaiveDateTime = r.get("received_at");
        let replied_at: Option<NaiveDateTime> = r.get("replied_at");
        let local = myt(received_at);
        let d = local.date_naive();
        let entry = day_map.entry(d).or_insert((0, 0));
        entry.0 += 1;
        let (status_label, status_class, reply_text) = match status.as_str() {
            "replied" => {
                replied_n += 1;
                entry.1 += 1;
                let secs = (replied_at.unwrap_or(now) - received_at).num_seconds().max(0);
                reply_secs.push(secs);
                let h = secs / 3600;
                let m = (secs % 3600) / 60;
                (
                    "Replied".to_string(),
                    "done".to_string(),
                    if h > 0 { format!("{h}h {m}m") } else { format!("{m} minutes") },
                )
            }
            "closed" => {
                closed_n += 1;
                ("Closed".to_string(), "closed".to_string(), String::new())
            }
            _ => ("Waiting".to_string(), "wait".to_string(), String::new()),
        };
        let tags = ticket_tag_names(&app.db, id).await;
        for t in &tags {
            *tag_map.entry(t.clone()).or_insert(0) += 1;
        }
        tickets.push(RepTicket {
            id,
            when_text: format!("{} {}", fmt_day_ms(d), local.format("%H:%M")),
            sender_name,
            sender_email,
            subject,
            tags_text: tags.join(", "),
            status_label,
            status_class,
            reply_text,
        });
    }
    let avg_text = if reply_secs.is_empty() {
        "—".to_string()
    } else {
        let avg = reply_secs.iter().sum::<i64>() / reply_secs.len() as i64;
        let h = avg / 3600;
        let m = (avg % 3600) / 60;
        if h > 0 { format!("{h}h {m}m") } else { format!("{m} minutes") }
    };
    let tags_v: Vec<TagStat> = tag_map.into_iter().map(|(name, count)| TagStat { name, count }).collect();
    let days_v: Vec<DayStat> = day_map
        .into_iter()
        .map(|(d, (t, r))| DayStat { label: fmt_day_ms(d), total: t, replied: r })
        .collect();
    (total, replied_n, closed_n, avg_text, tickets, tags_v, days_v)
}

async fn laporan_get(State(app): State<App>, user: AuthUser, Query(q): Query<MonthQuery>) -> Response {
    let m = q.m.unwrap_or_else(|| myt(now_utc()).format("%Y-%m").to_string());
    let Some((start, end)) = parse_month(&m) else {
        return (StatusCode::BAD_REQUEST, "Month format: YYYY-MM").into_response();
    };
    let (total, replied, closed, avg_text, tickets, tags, days) = month_report(&app, start, end).await;
    let pct = if total > 0 { (replied * 100) / total } else { 0 };
    let prev = (start - chrono::Duration::days(1)).format("%Y-%m").to_string();
    let next = end.format("%Y-%m").to_string();
    render(
        &app,
        "laporan.html",
        context! {
            month => m,
            month_label => format!("{} {}", MONTHS_EN[(start.month0() as usize).min(11)], start.year()),
            prev_month => prev,
            next_month => next,
            total => total,
            replied => replied,
            closed => closed,
            pct => pct,
            avg_text => avg_text,
            tickets => tickets,
            tags => tags,
            days => days,
            user_name => user.name,
            user_is_admin => user.is_admin,
        },
    )
}

async fn laporan_csv(State(app): State<App>, _user: AuthUser, Query(q): Query<MonthQuery>) -> Response {
    let m = q.m.unwrap_or_else(|| myt(now_utc()).format("%Y-%m").to_string());
    let Some((start, end)) = parse_month(&m) else {
        return (StatusCode::BAD_REQUEST, "Month format: YYYY-MM").into_response();
    };
    let (_t, _r, _c, _a, tickets, _tags, _days) = month_report(&app, start, end).await;
    let mut out = String::from("id,date_received,sender,email,subject,tags,status,response_time\n");
    for t in tickets {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            t.id,
            csv_esc(&t.when_text),
            csv_esc(&t.sender_name),
            csv_esc(&t.sender_email),
            csv_esc(&t.subject),
            csv_esc(&t.tags_text),
            csv_esc(&t.status_label),
            csv_esc(&t.reply_text)
        ));
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"embayu-report-{m}.csv\""),
            ),
        ],
        out,
    )
        .into_response()
}

async fn static_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE_CSS,
    )
        .into_response()
}

async fn healthz() -> &'static str {
    "ok"
}

// ---------------- websocket live updates ----------------

async fn ws_handler(
    ws: WebSocketUpgrade,
    _user: AuthUser,
    State(app): State<App>,
) -> Response {
    ws.on_upgrade(move |socket| ws_loop(socket, app))
}

async fn ws_loop(mut socket: WebSocket, app: App) {
    let mut rx = app.events.subscribe();
    loop {
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(msg) => {
                        if socket.send(Message::Text(msg.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

// ---------------- attachments ----------------

async fn attachment_download(
    State(app): State<App>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    let row = sqlx::query("SELECT filename, content_type, data FROM attachments WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return (StatusCode::NOT_FOUND, "Attachment not found").into_response();
    };
    let filename: String = row.get("filename");
    let ctype: String = row.get("content_type");
    let data: Vec<u8> = row.get("data");
    let cd = format!(
        "attachment; filename=\"{}\"",
        filename.replace(['"', '\r', '\n'], "")
    );
    (
        [
            (header::CONTENT_TYPE, ctype),
            (header::CONTENT_DISPOSITION, cd),
            (header::CACHE_CONTROL, "private, max-age=3600".to_string()),
        ],
        data,
    )
        .into_response()
}

// ---------------- MCP server (stateless streamable HTTP, JSON-RPC 2.0) ----------------

fn rpc_ok(id: serde_json::Value, result: serde_json::Value) -> Response {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": id, "result": result});
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn rpc_err(id: serde_json::Value, code: i64, message: &str) -> Response {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}});
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn tool_text(text: String, is_error: bool) -> serde_json::Value {
    serde_json::json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error
    })
}

fn mcp_tools() -> serde_json::Value {
    serde_json::json!([
        {
            "name": "list_tickets",
            "description": "List resident email tickets. Filter by status (all, open/unanswered, overdue, replied, closed), free-text query, tag, or date range (YYYY-MM-DD). Returns tickets with age, status, overdue flag and tags.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["all", "open", "overdue", "replied", "closed"], "description": "Filter by status (default all)"},
                    "query": {"type": "string", "description": "Search sender, email, subject or message text"},
                    "tag": {"type": "string", "description": "Filter by tag name"},
                    "from": {"type": "string", "description": "Received on/after date, YYYY-MM-DD (Malaysia time)"},
                    "to": {"type": "string", "description": "Received on/before date, YYYY-MM-DD (Malaysia time)"},
                    "limit": {"type": "integer", "description": "Max tickets to return (default 20, max 100)"}
                }
            }
        },
        {
            "name": "get_ticket",
            "description": "Get one ticket in full: sender, subject, status, tags, every email message (received and replies), JMB notes and attachment list with download links.",
            "inputSchema": {
                "type": "object",
                "properties": {"id": {"type": "integer", "description": "Ticket id"}},
                "required": ["id"]
            }
        },
        {
            "name": "add_note",
            "description": "Add an internal JMB note to a ticket (e.g. 'called the owner, contractor coming Thursday').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ticket_id": {"type": "integer"},
                    "note": {"type": "string"}
                },
                "required": ["ticket_id", "note"]
            }
        },
        {
            "name": "set_ticket_status",
            "description": "Change a ticket status: open (waiting for reply), replied (answered) or closed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ticket_id": {"type": "integer"},
                    "status": {"type": "string", "enum": ["open", "replied", "closed"]}
                },
                "required": ["ticket_id", "status"]
            }
        },
        {
            "name": "add_tag",
            "description": "Add a tag to a ticket (e.g. Lift, Plumbing, Hall booking, Finance).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ticket_id": {"type": "integer"},
                    "tag": {"type": "string"}
                },
                "required": ["ticket_id", "tag"]
            }
        },
        {
            "name": "daily_summary",
            "description": "Daily summary for a date (default today, Malaysia time): counts of emails received, replied, unanswered, overdue, average reply time, the day's tickets and an AI-written digest. Generates the digest if not yet generated.",
            "inputSchema": {
                "type": "object",
                "properties": {"date": {"type": "string", "description": "YYYY-MM-DD (default today)"}}
            }
        },
        {
            "name": "monthly_report",
            "description": "Monthly report for a month (default current, YYYY-MM): volumes, reply rate, average reply time, breakdown by tag and by day.",
            "inputSchema": {
                "type": "object",
                "properties": {"month": {"type": "string", "description": "YYYY-MM (default current month)"}}
            }
        }
    ])
}

async fn mcp_call_tool(app: &App, name: &str, args: &serde_json::Value) -> serde_json::Value {
    let arg_s = |k: &str| args.get(k).and_then(|v| v.as_str()).map(|x| x.trim().to_string()).filter(|x| !x.is_empty());
    let arg_i = |k: &str| args.get(k).and_then(|v| v.as_i64());
    match name {
        "list_tickets" => {
            let now = now_utc();
            let late_cutoff = late_cutoff_utc(now, app.overdue_days);
            let status = arg_s("status").unwrap_or_else(|| "all".into());
            let qtext = arg_s("query");
            let tag = arg_s("tag");
            let from_utc = arg_s("from").and_then(|v| parse_day(&v)).map(myt_day_start_utc);
            let to_utc = arg_s("to").and_then(|v| parse_day(&v)).map(|d| myt_day_start_utc(d + chrono::Duration::days(1)));
            let limit = arg_i("limit").unwrap_or(20).clamp(1, 100);
            let mut qb = sqlx::QueryBuilder::<sqlx::MySql>::new(
                "SELECT id, sender_name, sender_email, subject, received_at, status, replied_at, closed_at FROM tickets WHERE 1 = 1",
            );
            match status.as_str() {
                "open" | "unanswered" => { qb.push(" AND status = 'open'"); }
                "overdue" | "late" => { qb.push(" AND status = 'open' AND received_at < ").push_bind(late_cutoff); }
                "replied" | "done" => { qb.push(" AND status = 'replied'"); }
                "closed" => { qb.push(" AND status = 'closed'"); }
                _ => {}
            }
            if let Some(qt) = &qtext {
                let like = format!("%{qt}%");
                qb.push(" AND (sender_name LIKE ").push_bind(like.clone())
                    .push(" OR sender_email LIKE ").push_bind(like.clone())
                    .push(" OR subject LIKE ").push_bind(like.clone())
                    .push(" OR EXISTS (SELECT 1 FROM messages m WHERE m.ticket_id = tickets.id AND m.body_text LIKE ")
                    .push_bind(like)
                    .push("))");
            }
            if let Some(fu) = from_utc { qb.push(" AND received_at >= ").push_bind(fu); }
            if let Some(tu) = to_utc { qb.push(" AND received_at < ").push_bind(tu); }
            if let Some(tg) = &tag {
                qb.push(" AND EXISTS (SELECT 1 FROM ticket_tags tt JOIN tags g ON g.id = tt.tag_id WHERE tt.ticket_id = tickets.id AND g.name = ")
                    .push_bind(tg.clone()).push(")");
            }
            qb.push(" ORDER BY FIELD(status, 'open', 'replied', 'closed'), received_at ASC LIMIT ")
                .push_bind(limit);
            let rows = qb.build().fetch_all(&app.db).await.unwrap_or_default();
            let mut out = Vec::new();
            for r in rows {
                let id: i64 = r.get("id");
                let st: String = r.get("status");
                let received_at: NaiveDateTime = r.get("received_at");
                let replied_at: Option<NaiveDateTime> = r.get("replied_at");
                let closed_at: Option<NaiveDateTime> = r.get("closed_at");
                let (label, age_text) = match st.as_str() {
                    "replied" => ("Replied", fmt_span(received_at, replied_at.unwrap_or(now))),
                    "closed" => ("Closed", fmt_span(received_at, closed_at.unwrap_or(now))),
                    _ => ("Waiting", fmt_span(received_at, now)),
                };
                let late = st == "open" && received_at < late_cutoff;
                let tags = ticket_tag_names(&app.db, id).await;
                out.push(serde_json::json!({
                    "id": id,
                    "sender_name": r.get::<String, _>("sender_name"),
                    "sender_email": r.get::<String, _>("sender_email"),
                    "subject": r.get::<String, _>("subject"),
                    "status": st,
                    "status_label": label,
                    "received_at": myt(received_at).format("%Y-%m-%d %H:%M").to_string(),
                    "age": age_text,
                    "overdue": late,
                    "overdue_business_days": if late { business_days_elapsed(received_at, now) } else { 0 },
                    "tags": tags,
                    "url": format!("https://ticket.embayu.com.my/?sel={id}")
                }));
            }
            tool_text(serde_json::json!({"count": out.len(), "tickets": out}).to_string(), false)
        }
        "get_ticket" => {
            let Some(id) = arg_i("id") else {
                return tool_text("Missing required argument: id".into(), true);
            };
            let now = now_utc();
            let late_cutoff = late_cutoff_utc(now, app.overdue_days);
            let Some(row) = sqlx::query(
                "SELECT id, sender_name, sender_email, subject, received_at, status, replied_at, closed_at FROM tickets WHERE id = ?",
            )
            .bind(id)
            .fetch_optional(&app.db)
            .await
            .ok()
            .flatten() else {
                return tool_text(format!("Ticket {id} not found"), true);
            };
            let received_at: NaiveDateTime = row.get("received_at");
            let st: String = row.get("status");
            let replied_at: Option<NaiveDateTime> = row.get("replied_at");
            let closed_at: Option<NaiveDateTime> = row.get("closed_at");
            let (label, age_text) = match st.as_str() {
                "replied" => ("Replied", fmt_span(received_at, replied_at.unwrap_or(now))),
                "closed" => ("Closed", fmt_span(received_at, closed_at.unwrap_or(now))),
                _ => ("Waiting", fmt_span(received_at, now)),
            };
            let tags = ticket_tag_names(&app.db, id).await;
            let mrows = sqlx::query(
                "SELECT id, direction, from_name, from_addr, subject, body_text, received_at FROM messages WHERE ticket_id = ? ORDER BY received_at ASC, id ASC",
            )
            .bind(id)
            .fetch_all(&app.db)
            .await
            .unwrap_or_default();
            let mut msgs = Vec::new();
            for m in mrows {
                let mid: i64 = m.get("id");
                let arows = sqlx::query(
                    "SELECT id, filename, content_type, size_bytes FROM attachments WHERE message_id = ? ORDER BY id ASC",
                )
                .bind(mid)
                .fetch_all(&app.db)
                .await
                .unwrap_or_default();
                let atts: Vec<serde_json::Value> = arows
                    .iter()
                    .map(|a| {
                        serde_json::json!({
                            "id": a.get::<i64, _>("id"),
                            "filename": a.get::<String, _>("filename"),
                            "content_type": a.get::<String, _>("content_type"),
                            "size_bytes": a.get::<i64, _>("size_bytes"),
                            "url": format!("https://ticket.embayu.com.my/att/{}", a.get::<i64, _>("id"))
                        })
                    })
                    .collect();
                let when: NaiveDateTime = m.get("received_at");
                msgs.push(serde_json::json!({
                    "direction": m.get::<String, _>("direction"),
                    "from": m.get::<Option<String>, _>("from_addr").unwrap_or_default(),
                    "from_name": m.get::<Option<String>, _>("from_name"),
                    "received_at": myt(when).format("%Y-%m-%d %H:%M").to_string(),
                    "body": m.get::<Option<String>, _>("body_text").unwrap_or_default(),
                    "attachments": atts
                }));
            }
            let nrows = sqlx::query(
                "SELECT author_email, body, created_at FROM ticket_notes WHERE ticket_id = ? ORDER BY created_at ASC, id ASC",
            )
            .bind(id)
            .fetch_all(&app.db)
            .await
            .unwrap_or_default();
            let notes: Vec<serde_json::Value> = nrows
                .iter()
                .map(|n| {
                    let w: NaiveDateTime = n.get("created_at");
                    serde_json::json!({
                        "author": n.get::<String, _>("author_email"),
                        "created_at": myt(w).format("%Y-%m-%d %H:%M").to_string(),
                        "body": n.get::<String, _>("body")
                    })
                })
                .collect();
            tool_text(
                serde_json::json!({
                    "id": id,
                    "subject": row.get::<String, _>("subject"),
                    "sender_name": row.get::<String, _>("sender_name"),
                    "sender_email": row.get::<String, _>("sender_email"),
                    "status": st,
                    "status_label": label,
                    "received_at": myt(received_at).format("%Y-%m-%d %H:%M").to_string(),
                    "age": age_text,
                    "overdue": st == "open" && received_at < late_cutoff,
                    "tags": tags,
                    "messages": msgs,
                    "notes": notes,
                    "url": format!("https://ticket.embayu.com.my/?sel={id}")
                })
                .to_string(),
                false,
            )
        }
        "add_note" => {
            let Some(tid) = arg_i("ticket_id") else {
                return tool_text("Missing required argument: ticket_id".into(), true);
            };
            let Some(note) = arg_s("note") else {
                return tool_text("Missing required argument: note".into(), true);
            };
            match sqlx::query(
                "INSERT INTO ticket_notes (ticket_id, author_email, author_name, body, created_at) VALUES (?, 'mcp@embayu', 'AI assistant', ?, ?)",
            )
            .bind(tid)
            .bind(&note)
            .bind(now_utc())
            .execute(&app.db)
            .await
            {
                Ok(_) => {
                    notify(app, "inbox");
                    tool_text(format!("Note added to ticket {tid}."), false)
                }
                Err(e) => tool_text(format!("Could not add note: {e}"), true),
            }
        }
        "set_ticket_status" => {
            let Some(tid) = arg_i("ticket_id") else {
                return tool_text("Missing required argument: ticket_id".into(), true);
            };
            let status = arg_s("status").unwrap_or_default();
            let now = now_utc();
            let res = match status.as_str() {
                "replied" => sqlx::query("UPDATE tickets SET status = 'replied', replied_at = COALESCE(replied_at, ?), closed_at = NULL WHERE id = ?").bind(now).bind(tid).execute(&app.db).await,
                "closed" => sqlx::query("UPDATE tickets SET status = 'closed', closed_at = ? WHERE id = ?").bind(now).bind(tid).execute(&app.db).await,
                "open" => sqlx::query("UPDATE tickets SET status = 'open', replied_at = NULL, closed_at = NULL WHERE id = ?").bind(tid).execute(&app.db).await,
                _ => return tool_text("status must be open, replied or closed".into(), true),
            };
            match res {
                Ok(r) if r.rows_affected() > 0 => {
                    if let Ok(Some(t)) = sqlx::query("SELECT received_at FROM tickets WHERE id = ?")
                        .bind(tid)
                        .fetch_optional(&app.db)
                        .await
                    {
                        invalidate_summary(app, t.get::<NaiveDateTime, _>("received_at")).await;
                    }
                    notify(app, "inbox");
                    tool_text(format!("Ticket {tid} set to {status}."), false)
                }
                Ok(_) => tool_text(format!("Ticket {tid} not found"), true),
                Err(e) => tool_text(format!("Update failed: {e}"), true),
            }
        }
        "add_tag" => {
            let Some(tid) = arg_i("ticket_id") else {
                return tool_text("Missing required argument: ticket_id".into(), true);
            };
            let Some(tag) = arg_s("tag") else {
                return tool_text("Missing required argument: tag".into(), true);
            };
            let _ = sqlx::query("INSERT IGNORE INTO tags (name) VALUES (?)").bind(&tag).execute(&app.db).await;
            if let Ok(Some(row)) = sqlx::query("SELECT id FROM tags WHERE name = ?").bind(&tag).fetch_optional(&app.db).await {
                let tag_id: i64 = row.get("id");
                match sqlx::query("INSERT IGNORE INTO ticket_tags (ticket_id, tag_id) VALUES (?, ?)").bind(tid).bind(tag_id).execute(&app.db).await {
                    Ok(_) => {
                        if let Ok(Some(t)) = sqlx::query("SELECT received_at FROM tickets WHERE id = ?")
                            .bind(tid)
                            .fetch_optional(&app.db)
                            .await
                        {
                            invalidate_summary(app, t.get::<NaiveDateTime, _>("received_at")).await;
                        }
                        notify(app, "inbox");
                        tool_text(format!("Tag '{tag}' added to ticket {tid}."), false)
                    }
                    Err(e) => tool_text(format!("Could not add tag: {e}"), true),
                }
            } else {
                tool_text("Could not create tag".into(), true)
            }
        }
        "daily_summary" => {
            let day = arg_s("date").and_then(|d| parse_day(&d)).unwrap_or_else(today_myt);
            let (total, replied, open, closed, late, avg_text, tickets, facts) = day_stats(app, day).await;
            let day_str = day.format("%Y-%m-%d").to_string();
            let mut summary: Option<String> = sqlx::query("SELECT summary FROM daily_summaries WHERE day = ?")
                .bind(&day_str)
                .fetch_optional(&app.db)
                .await
                .ok()
                .flatten()
                .map(|r| r.get::<String, _>("summary"));
            if summary.is_none() {
                if let Ok(text) = llm_summary(app, &facts).await {
                    let _ = sqlx::query(
                        "INSERT INTO daily_summaries (day, summary, created_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE summary = VALUES(summary), created_at = VALUES(created_at)",
                    )
                    .bind(&day_str)
                    .bind(&text)
                    .bind(now_utc())
                    .execute(&app.db)
                    .await;
                    notify(app, "summary");
                    summary = Some(text);
                }
            }
            let list: Vec<serde_json::Value> = tickets
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "id": t.id,
                        "sender": t.sender_name,
                        "subject": t.subject,
                        "time": t.when_text,
                        "status": t.status_label,
                        "tags": t.tags
                    })
                })
                .collect();
            tool_text(
                serde_json::json!({
                    "date": day_str,
                    "emails_received": total,
                    "replied": replied,
                    "unanswered": open,
                    "closed": closed,
                    "overdue": late,
                    "average_reply": avg_text,
                    "summary": summary,
                    "tickets": list
                })
                .to_string(),
                false,
            )
        }
        "monthly_report" => {
            let m = arg_s("month").unwrap_or_else(|| myt(now_utc()).format("%Y-%m").to_string());
            let Some((start, end)) = parse_month(&m) else {
                return tool_text("month must be YYYY-MM".into(), true);
            };
            let (total, replied, closed, avg_text, tickets, tags, days) = month_report(app, start, end).await;
            let pct = if total > 0 { (replied * 100) / total } else { 0 };
            let tags_v: Vec<serde_json::Value> = tags.iter().map(|t| serde_json::json!({"tag": t.name, "count": t.count})).collect();
            let days_v: Vec<serde_json::Value> = days.iter().map(|d| serde_json::json!({"date": d.label, "received": d.total, "replied": d.replied})).collect();
            tool_text(
                serde_json::json!({
                    "month": m,
                    "emails_received": total,
                    "replied": replied,
                    "reply_rate_percent": pct,
                    "closed": closed,
                    "average_reply": avg_text,
                    "by_tag": tags_v,
                    "by_day": days_v,
                    "ticket_count": tickets.len()
                })
                .to_string(),
                false,
            )
        }
        other => tool_text(format!("Unknown tool: {other}"), true),
    }
}

async fn mcp_endpoint(State(app): State<App>, headers: HeaderMap, body: String) -> Response {
    if app.mcp_token.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, "MCP is not configured").into_response();
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected = format!("Bearer {}", app.mcp_token);
    if auth.len() != expected.len()
        || auth
            .as_bytes()
            .iter()
            .zip(expected.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0
    {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::json!({"error": "unauthorized"}).to_string(),
        )
            .into_response();
    }
    let req: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(_) => return rpc_err(serde_json::Value::Null, -32700, "Parse error"),
    };
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(serde_json::json!({}));
    if id.is_null() {
        // notification — no response body
        return StatusCode::ACCEPTED.into_response();
    }
    match method {
        "initialize" => {
            let pv = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-06-18")
                .to_string();
            rpc_ok(
                id,
                serde_json::json!({
                    "protocolVersion": pv,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": "embayu-tickets", "version": "0.1.0"},
                    "instructions": "Read and manage resident email tickets for JMB Pangsapuri Embun Bayu. Use list_tickets/get_ticket first; actions (add_note, set_ticket_status, add_tag) change the live portal."
                }),
            )
        }
        "ping" => rpc_ok(id, serde_json::json!({})),
        "tools/list" => rpc_ok(id, serde_json::json!({"tools": mcp_tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(serde_json::json!({}));
            let result = mcp_call_tool(&app, name, &args).await;
            rpc_ok(id, result)
        }
        other => rpc_err(id, -32601, &format!("Method not found: {other}")),
    }
}

async fn mcp_info(State(app): State<App>, user: AuthUser) -> Response {
    render(
        &app,
        "mcp.html",
        context! {
            mcp_url => "https://ticket.embayu.com.my/mcp",
            mcp_token => app.mcp_token,
            user_name => user.name,
            user_is_admin => user.is_admin,
        },
    )
}

// ---------------- own account ----------------

#[derive(Deserialize)]
struct AccountQuery {
    ok: Option<String>,
    err: Option<String>,
}

#[derive(Deserialize)]
struct NameForm {
    name: String,
}

#[derive(Deserialize)]
struct PasswordForm {
    current: String,
    new_password: String,
}

async fn account_get(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<AccountQuery>,
) -> Response {
    render(
        &app,
        "account.html",
        context! {
            user_name => user.name,
            user_email => user.email,
            user_is_admin => user.is_admin,
            ok => match q.ok.as_deref() {
                Some("name") => Some("Name updated.".to_string()),
                Some("password") => Some("Password updated.".to_string()),
                _ => None,
            },
            error => match q.err.as_deref() {
                Some("password") => Some("Current password is incorrect.".to_string()),
                Some("short") => Some("New password must be at least 8 characters.".to_string()),
                _ => None,
            },
        },
    )
}

async fn account_name(
    State(app): State<App>,
    user: AuthUser,
    Form(form): Form<NameForm>,
) -> Response {
    let name = form.name.trim();
    if !name.is_empty() && name.chars().count() <= 120 {
        let _ = sqlx::query("UPDATE users SET name = ? WHERE id = ?")
            .bind(name)
            .bind(user.id)
            .execute(&app.db)
            .await;
        notify(&app, "inbox");
        return Redirect::to("/account?ok=name").into_response();
    }
    Redirect::to("/account?err=name").into_response()
}

async fn account_password(
    State(app): State<App>,
    user: AuthUser,
    Form(form): Form<PasswordForm>,
) -> Response {
    let row = sqlx::query("SELECT pass_hash FROM users WHERE id = ?")
        .bind(user.id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return Redirect::to("/login").into_response();
    };
    if !verify_password(&form.current, &row.get::<String, _>("pass_hash")) {
        return Redirect::to("/account?err=password").into_response();
    }
    if form.new_password.chars().count() < 8 {
        return Redirect::to("/account?err=short").into_response();
    }
    let hash = hash_password(&form.new_password);
    let _ = sqlx::query("UPDATE users SET pass_hash = ? WHERE id = ?")
        .bind(hash)
        .bind(user.id)
        .execute(&app.db)
        .await;
    Redirect::to("/account?ok=password").into_response()
}

// ---------------- JMB members ----------------

#[derive(Deserialize)]
struct MemberForm {
    email: String,
    name: String,
    password: String,
}

#[derive(Serialize)]
struct MemberView {
    id: i64,
    name: String,
    email: String,
    is_admin: bool,
    created_text: String,
}

#[derive(Deserialize)]
struct MembersQuery {
    err: Option<String>,
    ok: Option<String>,
}

async fn members_get(State(app): State<App>, user: AuthUser, Query(q): Query<MembersQuery>) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can manage members.").into_response();
    }
    let rows = sqlx::query("SELECT id, email, name, is_admin, created_at FROM users ORDER BY id ASC")
        .fetch_all(&app.db)
        .await
        .unwrap_or_default();
    let mut members: Vec<MemberView> = Vec::new();
    for r in rows {
        let email: String = r.get("email");
        let name: Option<String> = r.get("name");
        let created: NaiveDateTime = r.get("created_at");
        members.push(MemberView {
            id: r.get("id"),
            name: name
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| email.split('@').next().unwrap_or("JMB member").to_string()),
            email,
            is_admin: r.get::<i8, _>("is_admin") != 0,
            created_text: fmt_when(created),
        });
    }
    render(
        &app,
        "members.html",
        context! {
            members => members,
            error => match q.err.as_deref() {
                Some("duplicate") => Some("That email already has an account.".to_string()),
                Some("invalid") => Some("Enter a name, a valid email and a password of at least 8 characters.".to_string()),
                Some("self") => Some("You cannot remove or demote your own admin account.".to_string()),
                Some("lastadmin") => Some("At least one admin account must remain.".to_string()),
                _ => None,
            },
            ok => if q.ok.is_some() { Some("Member account updated.".to_string()) } else { None },
            user_id => user.id,
            user_name => user.name,
            user_is_admin => user.is_admin,
        },
    )
}

async fn members_post(
    State(app): State<App>,
    user: AuthUser,
    Form(form): Form<MemberForm>,
) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can manage members.").into_response();
    }
    let email = form.email.trim().to_lowercase();
    let name = form.name.trim().to_string();
    if !email.contains('@') || name.is_empty() || form.password.chars().count() < 8 {
        return Redirect::to("/members?err=invalid").into_response();
    }
    let hash = hash_password(&form.password);
    let res = sqlx::query(
        "INSERT INTO users (email, name, pass_hash, is_admin, created_at) VALUES (?, ?, ?, 0, ?)",
    )
    .bind(&email)
    .bind(&name)
    .bind(hash)
    .bind(now_utc())
    .execute(&app.db)
    .await;
    match res {
        Ok(_) => Redirect::to("/members?ok=1").into_response(),
        Err(_) => Redirect::to("/members?err=duplicate").into_response(),
    }
}

// ---------------- startup ----------------

async fn run_migrations(db: &MySqlPool) -> anyhow::Result<()> {
    let stmts = [
        "CREATE TABLE IF NOT EXISTS users (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            email VARCHAR(190) NOT NULL UNIQUE,
            pass_hash VARCHAR(255) NOT NULL,
            created_at DATETIME NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS tickets (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            message_id VARCHAR(255) NULL,
            sender_name VARCHAR(255) NULL,
            sender_email VARCHAR(320) NOT NULL,
            subject VARCHAR(500) NOT NULL,
            received_at DATETIME NOT NULL,
            status ENUM('open','replied') NOT NULL DEFAULT 'open',
            replied_at DATETIME NULL,
            reply_message_id VARCHAR(255) NULL,
            UNIQUE KEY uq_tickets_mid (message_id),
            KEY idx_tickets_status (status),
            KEY idx_tickets_sender (sender_email)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS messages (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            ticket_id BIGINT NULL,
            direction ENUM('in','out') NOT NULL,
            message_id VARCHAR(255) NULL,
            from_addr VARCHAR(320) NULL,
            from_name VARCHAR(255) NULL,
            to_addrs TEXT NULL,
            cc_addrs TEXT NULL,
            subject VARCHAR(500) NULL,
            body_text MEDIUMTEXT NULL,
            received_at DATETIME NOT NULL,
            UNIQUE KEY uq_msg_mid (message_id),
            KEY idx_msg_ticket (ticket_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS kv (
            k VARCHAR(100) PRIMARY KEY,
            v MEDIUMTEXT NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS ticket_notes (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            ticket_id BIGINT NOT NULL,
            author_email VARCHAR(190) NOT NULL,
            body TEXT NOT NULL,
            created_at DATETIME NOT NULL,
            KEY idx_notes_ticket (ticket_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS tags (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(60) NOT NULL UNIQUE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS ticket_tags (
            ticket_id BIGINT NOT NULL,
            tag_id BIGINT NOT NULL,
            PRIMARY KEY (ticket_id, tag_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS daily_summaries (
            day DATE PRIMARY KEY,
            summary MEDIUMTEXT NOT NULL,
            created_at DATETIME NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS attachments (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            message_id BIGINT NULL,
            ticket_id BIGINT NULL,
            filename VARCHAR(255) NOT NULL,
            content_type VARCHAR(160) NOT NULL,
            size_bytes BIGINT NOT NULL,
            data LONGBLOB NOT NULL,
            created_at DATETIME NOT NULL,
            KEY idx_att_message (message_id),
            KEY idx_att_ticket (ticket_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
    ];
    for s in stmts {
        sqlx::query(s).execute(db).await?;
    }
    let has_closed: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'tickets' AND column_name = 'closed_at'",
    )
    .fetch_one(db)
    .await?
    .get("c");
    if has_closed == 0 {
        sqlx::query("ALTER TABLE tickets ADD COLUMN closed_at DATETIME NULL")
            .execute(db)
            .await?;
    }
    sqlx::query("ALTER TABLE tickets MODIFY COLUMN status ENUM('open','replied','closed') NOT NULL DEFAULT 'open'")
        .execute(db)
        .await?;

    let add_col = |col: &'static str, ddl: &'static str| async move {
        let _ = col;
        let _ = ddl;
    };
    let _ = add_col;
    for (col, ddl) in [
        ("name", "ALTER TABLE users ADD COLUMN name VARCHAR(120) NULL"),
        ("is_admin", "ALTER TABLE users ADD COLUMN is_admin TINYINT(1) NOT NULL DEFAULT 0"),
        (
            "author_name",
            "ALTER TABLE ticket_notes ADD COLUMN author_name VARCHAR(120) NULL",
        ),
    ] {
        let table = if col == "author_name" { "ticket_notes" } else { "users" };
        let has: i64 = sqlx::query(
            "SELECT COUNT(*) AS c FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
        )
        .bind(table)
        .bind(col)
        .fetch_one(db)
        .await?
        .get("c");
        if has == 0 {
            sqlx::query(ddl).execute(db).await?;
        }
    }
    // Guarantee at least one admin exists (first account becomes admin).
    let admins: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users WHERE is_admin = 1")
        .fetch_one(db)
        .await?
        .get("c");
    if admins == 0 {
        sqlx::query("UPDATE users SET is_admin = 1 ORDER BY id ASC LIMIT 1")
            .execute(db)
            .await?;
    }
    sqlx::query(
        "UPDATE ticket_notes n JOIN users u ON u.email = n.author_email SET n.author_name = COALESCE(u.name, SUBSTRING_INDEX(u.email, '@', 1)) WHERE n.author_name IS NULL",
    )
    .execute(db)
    .await?;
    Ok(())
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn build_templates() -> Environment<'static> {
    let mut env = Environment::new();
    env.add_filter("urlq", |v: String| url_encode(&v));
    env.set_auto_escape_callback(|name| {
        if name.ends_with(".html") {
            AutoEscape::Html
        } else {
            AutoEscape::None
        }
    });
    env.add_template("base.html", include_str!("../templates/base.html"))
        .unwrap();
    env.add_template("login.html", include_str!("../templates/login.html"))
        .unwrap();
    env.add_template("setup.html", include_str!("../templates/setup.html"))
        .unwrap();
    env.add_template("inbox.html", include_str!("../templates/inbox.html"))
        .unwrap();
    env.add_template("ringkasan.html", include_str!("../templates/ringkasan.html"))
        .unwrap();
    env.add_template("laporan.html", include_str!("../templates/laporan.html"))
        .unwrap();
    env.add_template("mcp.html", include_str!("../templates/mcp.html"))
        .unwrap();
    env.add_template("members.html", include_str!("../templates/members.html"))
        .unwrap();
    env.add_template("account.html", include_str!("../templates/account.html"))
        .unwrap();
    env
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL mesti diset");

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let smtp_bind = std::env::var("SMTP_BIND").unwrap_or_else(|_| "0.0.0.0:2525".into());
    let secret = std::env::var("SESSION_SECRET").expect("SESSION_SECRET mesti diset");
    let office = std::env::var("OFFICE_ADDRESS").unwrap_or_else(|_| "moembayu@gmail.com".into());
    let own = std::env::var("OWN_ADDRESS").unwrap_or_else(|_| "tracker@ticket.embayu.com.my".into());
    let cookie_secure = std::env::var("COOKIE_SECURE").unwrap_or_else(|_| "1".into()) != "0";
    let overdue_days: i64 = std::env::var("OVERDUE_BUSINESS_DAYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let router_url = std::env::var("ROUTER_URL")
        .unwrap_or_else(|_| "http://172.80.0.1:8788/v1/chat/completions".into());
    let router_key = std::env::var("ROUTER_KEY").unwrap_or_default();
    let router_model =
        std::env::var("ROUTER_MODEL").unwrap_or_else(|_| "deepseek-v4.1-flash".into());
    let tls = make_tls()?;
    let mcp_token = std::env::var("MCP_TOKEN").unwrap_or_default();
    let (events, _) = tokio::sync::broadcast::channel::<String>(64);

    let db = MySqlPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await?;
    run_migrations(&db).await?;

    let app = App {
        db,
        secret: secret.into_bytes(),
        office,
        own,
        cookie_secure,
        tpl: Arc::new(build_templates()),
        tls,
        overdue_days,
        router_url,
        router_key,
        router_model,
        events,
        mcp_token,
        login_guard: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
    };

    let smtp_app = app.clone();
    let smtp_addr = smtp_bind.clone();
    tokio::spawn(async move { run_smtp(smtp_app, smtp_addr).await });

    let router = Router::new()
        .route("/", get(dashboard))
        .route("/t/{id}", get(redirect_sel))
        .route("/t/{id}/note", post(add_note))
        .route("/t/{id}/status", post(set_status))
        .route("/t/{id}/tag", post(add_tag))
        .route("/t/{id}/tag/delete", post(remove_tag))
        .route("/ringkasan", get(ringkasan_get))
        .route("/ringkasan/generate", post(ringkasan_generate))
        .route("/laporan", get(laporan_get))
        .route("/laporan.csv", get(laporan_csv))
        .route("/login", get(login_get).post(login_post))
        .route("/setup", get(setup_get).post(setup_post))
        .route("/logout", get(logout))
        .route("/verify/clear", get(verify_clear))
        .route("/static/style.css", get(static_css))
        .route("/healthz", get(healthz))
        .route("/ws", get(ws_handler))
        .route("/att/{id}", get(attachment_download))
        .route("/mcp", post(mcp_endpoint))
        .route("/mcp-info", get(mcp_info))
        .route("/members", get(members_get).post(members_post))
        .route("/members/{id}/name", post(member_name))
        .route("/members/{id}/admin", post(member_admin))
        .route("/members/{id}/password", post(member_password))
        .route("/members/{id}/delete", post(member_delete))
        .route("/account", get(account_get))
        .route("/account/name", post(account_name))
        .route("/account/password", post(account_password))
        .with_state(app);

    let listener = TcpListener::bind(&bind_addr).await?;
    println!("HTTP mendengar pada {bind_addr}");
    axum::serve(listener, router).await?;
    Ok(())
}
