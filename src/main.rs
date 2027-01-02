use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Gmail personal accounts: 25 MB sending limit (attachments), ~50 MB receive limit.
/// We accept up to 50 MB per raw SMTP message and keep attachments up to 25 MB each.
const MAX_MESSAGE_BYTES: usize = 50 * 1024 * 1024;
const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, FromRequestParts, Multipart, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDateTime, TimeZone, Utc};
use hmac::{Hmac, Mac};
use minijinja::{context, AutoEscape, Environment};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::mysql::MySqlPoolOptions;
use sqlx::{MySqlPool, Row};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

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
        let hm = local.format("%H:%M");
        if local.year() == now.year() {
            format!("{base}, {hm}")
        } else {
            format!("{base} {}, {hm}", local.year())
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
            let low = item.to_lowercase();
            let warn = low.contains("action") || low.contains("needs") || (low.contains("waiting") && !low.contains("waiting 0"));
            html.push_str(if warn { "<li class=\"warn\">" } else { "<li>" });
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


fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn rand_digits(n: usize) -> String {
    let mut out = String::new();
    let mut rng = rand::thread_rng();
    for _ in 0..n {
        let mut b = [0u8; 1];
        rng.fill_bytes(&mut b);
        out.push(char::from(b'0' + (b[0] % 10)));
    }
    out
}

fn b64_encode(data: &[u8], url_safe: bool) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i + 2 < data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push('=');
    }
    if url_safe {
        out.chars()
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                _ => c,
            })
            .collect()
    } else {
        out
    }
}

fn b64_wrap(s: &str, width: usize) -> String {
    s.as_bytes()
        .chunks(width)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn b64_url_nopad(data: &[u8]) -> String {
    b64_encode(data, true).trim_end_matches('=').to_string()
}

// ---------- outbound email (via local SES relay, STARTTLS + AUTH) ----------

trait SmtpIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> SmtpIo for T {}

#[derive(Debug)]
struct NoCertVerify;
impl rustls::client::danger::ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn smtp_read<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> String {
    let mut out = String::new();
    loop {
        let mut line = Vec::new();
        loop {
            let mut b = [0u8; 1];
            match stream.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    line.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
            }
        }
        if line.is_empty() {
            break;
        }
        let s = String::from_utf8_lossy(&line).to_string();
        out.push_str(&s);
        let sb = s.as_bytes();
        if sb.len() < 4 || sb[3] == b' ' {
            break;
        }
    }
    out
}

async fn smtp_cmd<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, cmd: &str) -> String {
    let _ = stream.write_all(cmd.as_bytes()).await;
    let _ = stream.write_all(b"\r\n").await;
    let _ = stream.flush().await;
    smtp_read(stream).await
}

async fn send_email(to_email: &str, to_name: &str, subject: &str, plain: &str, html: &str) -> anyhow::Result<()> {
    let host = std::env::var("SMTP_HOST").unwrap_or_default();
    if host.is_empty() {
        anyhow::bail!("SMTP_HOST not configured");
    }
    let port: u16 = std::env::var("SMTP_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(587);
    let user = std::env::var("SMTP_USER").unwrap_or_default();
    let pass = std::env::var("SMTP_PASS").unwrap_or_default();
    let from_env = std::env::var("MAIL_FROM").unwrap_or_else(|_| "Embayu Condominium <no-reply@embayu.com.my>".to_string());
    let from_addr = from_env
        .split('<')
        .nth(1)
        .map(|x| x.trim_end_matches('>').trim().to_string())
        .unwrap_or_else(|| from_env.trim().to_string());
    let from_name = from_env.split('<').next().unwrap_or("").trim().trim_matches('"').to_string();

    let boundary = format!("=_embayu_{}", rand_hex(8));
    let msg = format!(
        "From: {} <{}>\r\nTo: {} <{}>\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"{b}\"\r\n\r\n--{b}\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{p}\r\n--{b}\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{h}\r\n--{b}--\r\n",
        from_name.replace(['\r', '\n'], ""),
        from_addr,
        to_email.replace(['\r', '\n'], ""),
        to_email.replace(['\r', '\n'], ""),
        subject.replace(['\r', '\n'], ""),
        b = boundary,
        p = b64_wrap(&b64_encode(plain.as_bytes(), false), 76),
        h = b64_wrap(&b64_encode(html.as_bytes(), false), 76),
    );
    let mut data = String::new();
    for line in msg.split("\r\n") {
        if line.starts_with('.') {
            data.push('.');
        }
        data.push_str(line);
        data.push_str("\r\n");
    }

    let mut tcp = TcpStream::connect((host.as_str(), port)).await?;
    let greet = smtp_read(&mut tcp).await;
    if !greet.starts_with("220") {
        anyhow::bail!("SMTP greeting failed: {}", greet.lines().next().unwrap_or(""));
    }
    let _ = smtp_cmd(&mut tcp, "EHLO ticket.embayu.com.my").await;
    let st = smtp_cmd(&mut tcp, "STARTTLS").await;
    if !st.starts_with("220") {
        anyhow::bail!("STARTTLS failed: {}", st.lines().next().unwrap_or(""));
    }
    let mut roots = rustls::RootCertStore::empty();
    let _ = roots;
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerify))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host.clone())?;
    let mut tls = connector.connect(server_name, tcp).await?;
    let _ = smtp_cmd(&mut tls, "EHLO ticket.embayu.com.my").await;
    let auth1 = smtp_cmd(&mut tls, "AUTH LOGIN").await;
    if !auth1.starts_with("334") {
        anyhow::bail!("AUTH LOGIN rejected: {}", auth1.lines().next().unwrap_or(""));
    }
    let _ = smtp_cmd(&mut tls, &b64_encode(user.as_bytes(), false)).await;
    let auth3 = smtp_cmd(&mut tls, &b64_encode(pass.as_bytes(), false)).await;
    if !auth3.starts_with("235") {
        anyhow::bail!("SMTP auth failed: {}", auth3.lines().next().unwrap_or(""));
    }
    let mf = smtp_cmd(&mut tls, &format!("MAIL FROM:<{from_addr}>")).await;
    if !mf.starts_with("250") {
        anyhow::bail!("MAIL FROM rejected: {}", mf.lines().next().unwrap_or(""));
    }
    let rt = smtp_cmd(&mut tls, &format!("RCPT TO:<{}>", to_email.trim())).await;
    if !rt.starts_with("250") && !rt.starts_with("251") {
        anyhow::bail!("RCPT TO rejected: {}", rt.lines().next().unwrap_or(""));
    }
    let d = smtp_cmd(&mut tls, "DATA").await;
    if !d.starts_with("354") {
        anyhow::bail!("DATA rejected: {}", d.lines().next().unwrap_or(""));
    }
    let _ = tls.write_all(data.as_bytes()).await;
    let _ = tls.write_all(b".\r\n").await;
    let _ = tls.flush().await;
    let after = smtp_read(&mut tls).await;
    let _ = smtp_cmd(&mut tls, "QUIT").await;
    if !after.starts_with("250") {
        anyhow::bail!("message rejected: {}", after.lines().next().unwrap_or(""));
    }
    Ok(())
}

fn app_url() -> String {
    std::env::var("APP_URL").unwrap_or_else(|_| "https://ticket.embayu.com.my".to_string())
}

fn email_wrap(heading: &str, intro: &str, body: &str, cta: Option<(&str, &str)>, foot: &str) -> String {
    let cta_html = match cta {
        Some((label, url)) => format!(
            r#"<table role="presentation" cellpadding="0" cellspacing="0" style="margin:26px 0 8px"><tr><td style="background:#2f6b1f;border-radius:10px"><a href="{url}" style="display:inline-block;padding:13px 26px;font-family:'Segoe UI',Arial,sans-serif;font-size:15px;font-weight:700;color:#ffffff;text-decoration:none;border-radius:10px">{label}</a></td></tr></table><p style="margin:10px 0 0;font-size:12px;color:#5a6672;word-break:break-all">{url}</p>"#,
            url = url,
            label = label
        ),
        None => String::new(),
    };
    format!(
        r#"<!doctype html><html><body style="margin:0;padding:0;background:#eef2f4">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef2f4;padding:32px 12px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;border:1px solid #dde4e9;border-radius:16px;overflow:hidden">
<tr><td style="padding:26px 32px 0">
  <table role="presentation" cellpadding="0" cellspacing="0"><tr>
    <td style="padding-right:10px;vertical-align:middle"><span style="display:inline-block;width:26px;height:26px;vertical-align:middle;font-size:0;line-height:0"><span style="display:inline-block;width:6px;height:12px;background:#3b5a74;margin-right:2px;vertical-align:top;margin-top:8px"></span><span style="display:inline-block;width:6px;height:20px;background:#3b5a74;margin-right:2px;vertical-align:top"></span><span style="display:inline-block;width:6px;height:15px;background:#3b5a74;vertical-align:top;margin-top:5px"></span></span></td>
    <td style="vertical-align:middle;font-family:'Segoe UI',Arial,sans-serif;font-size:13px;font-weight:800;letter-spacing:.14em;color:#1d2b3a">EMBAYU <span style="font-weight:600;color:#5a6672;font-size:11px">CONDOMINIUM</span></td>
  </tr></table>
</td></tr>
<tr><td style="padding:22px 32px 0">
  <h1 style="margin:0 0 12px;font-family:Georgia,'Times New Roman',serif;font-size:23px;font-weight:600;color:#101820">{heading}</h1>
  <p style="margin:0 0 14px;font-family:'Segoe UI',Arial,sans-serif;font-size:15px;line-height:1.55;color:#24303b">{intro}</p>
  {body}
  {cta}
</td></tr>
<tr><td style="padding:26px 32px 24px"><hr style="border:0;border-top:1px solid #e3e8ec;margin:0 0 14px"><p style="margin:0;font-family:'Segoe UI',Arial,sans-serif;font-size:12px;line-height:1.5;color:#6b7681">{foot}</p></td></tr>
</table>
<p style="margin:14px 0 0;font-family:'Segoe UI',Arial,sans-serif;font-size:11px;color:#8a95a0">Embayu Tickets · JMB Pangsapuri Embun Bayu</p>
</td></tr></table></body></html>"#,
        heading = heading,
        intro = intro,
        body = body,
        cta = cta_html,
        foot = foot
    )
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

    let is_member: bool = sqlx::query("SELECT 1 FROM users WHERE email = ? LIMIT 1")
        .bind(m.from_addr.to_lowercase())
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten()
        .is_some();
    // A JMB member writing *to* the tracker address (no CC to own) is a new report,
    // not a reply. Replies from a member go to the resident with the tracker in CC.
    let to_tracker = m
        .to
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&own_lower) || a.eq_ignore_ascii_case(&office_lower));
    let is_out = m.from_addr == office_lower
        || m.cc.iter().any(|a| a.eq_ignore_ascii_case(&own_lower))
        || (is_member && !to_tracker);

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
                    "SELECT id, subject FROM tickets WHERE status IN ('open','replied') AND sender_email = ? ORDER BY received_at DESC LIMIT 20",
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

        // Never store an orphaned outgoing message (it would be invisible in the UI).
        let Some(tid) = ticket_id else {
            println!(
                "ingest: emel keluar daripada {} tanpa tiket sepadan, dilangkau",
                m.from_addr
            );
            return Ok(());
        };
        let reply_to = tid;
        if Some(tid).is_some() {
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

    // Inbound follow-up: try to attach to an existing ticket (thread refs, then sender + subject)
    let mut follow_tid: Option<i64> = None;
    for r in &m.refs {
        if let Some(row) = sqlx::query(
            "SELECT ticket_id FROM messages WHERE message_id = ? AND ticket_id IS NOT NULL LIMIT 1",
        )
        .bind(r)
        .fetch_optional(&app.db)
        .await?
        {
            follow_tid = Some(row.get::<i64, _>("ticket_id"));
            break;
        }
    }
    if follow_tid.is_none() {
        let want = norm_subject(&m.subject);
        let rows = sqlx::query(
            "SELECT id, subject FROM tickets WHERE LOWER(sender_email) = ? AND status IN ('open','replied') AND received_at > ? ORDER BY received_at DESC LIMIT 25",
        )
        .bind(m.from_addr.to_lowercase())
        .bind(now - chrono::Duration::days(120))
        .fetch_all(&app.db)
        .await?;
        if let Some(row) = rows.iter().find(|r| norm_subject(&r.get::<String, _>("subject")) == want) {
            follow_tid = Some(row.get::<i64, _>("id"));
        }
    }
    if let Some(tid) = follow_tid {
        let sender_name = m
            .from_name
            .clone()
            .unwrap_or_else(|| m.from_addr.split('@').next().unwrap_or("Tanpa nama").to_string());
        let orig_received: Option<NaiveDateTime> = sqlx::query("SELECT received_at FROM tickets WHERE id = ?")
            .bind(tid)
            .fetch_optional(&app.db)
            .await?
            .map(|r| r.get("received_at"));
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
        sqlx::query("UPDATE tickets SET status = 'open', replied_at = NULL, closed_at = NULL WHERE id = ?")
            .bind(tid)
            .execute(&app.db)
            .await?;
        println!(
            "ingest: susulan masuk ke tiket #{tid} daripada {} — {} (lampiran: {})",
            m.from_addr,
            m.subject,
            m.attachments.len()
        );
        if let Some(t) = orig_received {
            invalidate_summary(app, t).await;
        }
        invalidate_summary(app, now).await;
        notify(app, "inbox");
        return Ok(());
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
    #[serde(default)]
    next: Option<String>,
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
    quoted: Option<String>,
    quoted_lines: usize,
    attachments: Vec<AttView>,
}

/// Split an email body into the fresh reply text and the quoted history that
/// Gmail / Outlook / Apple Mail / mobile clients append below it.
pub fn split_quoted_body(body: &str) -> (String, Option<String>) {
    let lines: Vec<&str> = body.lines().collect();
    if lines.is_empty() {
        return (String::new(), None);
    }
    let is_attr = |i: usize| -> bool {
        let t = lines[i].trim();
        let low = t.to_lowercase();
        let starts = low.starts_with("on ") || low.starts_with("pada ");
        if starts && low.contains("wrote:") {
            return true;
        }
        if starts && low.ends_with("menulis:") {
            return true;
        }
        if starts {
            if let Some(nx) = lines.get(i + 1) {
                let nl = nx.trim().to_lowercase();
                if nl.ends_with("wrote:") || nl.ends_with("menulis:") {
                    return true;
                }
            }
        }
        low.ends_with("menulis:") && (low.starts_with("pada ") || low.contains(" pada "))
    };
    let mut cut: Option<usize> = None;
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        let low = t.to_lowercase();
        if t.starts_with('>') {
            let prev_blank = i == 0 || lines[i - 1].trim().is_empty();
            if prev_blank {
                cut = Some(i);
                break;
            }
            continue;
        }
        if is_attr(i) {
            cut = Some(i);
            break;
        }
        if low.starts_with("-----original message")
            || low.starts_with("---- original message")
            || low.starts_with("----- original message")
            || low.starts_with("begin forwarded message")
        {
            cut = Some(i);
            break;
        }
        // Outlook style header block
        if low.starts_with("from:") && i + 1 < lines.len() {
            let end = (i + 6).min(lines.len());
            let ahead: Vec<String> = lines[i + 1..end]
                .iter()
                .map(|x| x.trim().to_lowercase())
                .collect();
            let has_sent = ahead
                .iter()
                .any(|x| x.starts_with("sent:") || x.starts_with("date:") || x.starts_with("dihantar:"));
            let has_to = ahead
                .iter()
                .any(|x| x.starts_with("to:") || x.starts_with("kepada:"));
            if has_sent && has_to {
                cut = Some(i);
                break;
            }
        }
        // ______ / ------ separator before an original message
        if t.len() >= 10 && t.chars().all(|c| c == '_' || c == '-') {
            if let Some(nx) = lines.get(i + 1) {
                let nl = nx.trim().to_lowercase();
                if nl.starts_with("from:") || nl.starts_with("-----original") || nl.starts_with("sent:") {
                    cut = Some(i);
                    break;
                }
            }
        }
    }
    let Some(cut) = cut else {
        return (body.trim_end().to_string(), None);
    };
    let main = lines[..cut].join("
").trim_end().to_string();
    if main.trim().is_empty() {
        return (body.trim_end().to_string(), None);
    }
    let quoted = lines[cut..].join("
").trim().to_string();
    if quoted.is_empty() {
        (main, None)
    } else {
        (main, Some(quoted))
    }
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


async fn shell_ctx(app: &App, user: &AuthUser, active: &str) -> serde_json::Value {
    let late_cutoff = late_cutoff_utc(now_utc(), app.overdue_days);
    let counts = sqlx::query(
        "SELECT COUNT(*) AS all_c, CAST(COALESCE(SUM(status='open'),0) AS SIGNED) AS open_c, CAST(COALESCE(SUM(status='open' AND received_at < ?),0) AS SIGNED) AS late_c, CAST(COALESCE(SUM(status='replied'),0) AS SIGNED) AS replied_c, CAST(COALESCE(SUM(status='closed'),0) AS SIGNED) AS closed_c FROM tickets",
    )
    .bind(late_cutoff)
    .fetch_optional(&app.db)
    .await
    .ok()
    .flatten();
    let all_count: i64 = counts.as_ref().map(|r| r.get("all_c")).unwrap_or(0);
    let open_count: i64 = counts.as_ref().map(|r| r.get("open_c")).unwrap_or(0);
    let late_count: i64 = counts.as_ref().map(|r| r.get("late_c")).unwrap_or(0);
    let replied_count: i64 = counts.as_ref().map(|r| r.get("replied_c")).unwrap_or(0);
    let closed_count: i64 = counts.as_ref().map(|r| r.get("closed_c")).unwrap_or(0);
    let all_tags: Vec<serde_json::Value> = tag_counts(&app.db)
        .await
        .into_iter()
        .map(|(n, c)| serde_json::json!([n, c]))
        .collect();
    let today = today_myt();
    let today_s = today.format("%Y-%m-%d").to_string();
    let ic = sqlx::query(
        "SELECT COUNT(*) AS all_c, CAST(COALESCE(SUM(status='open'),0) AS SIGNED) AS open_c, CAST(COALESCE(SUM(status='in_progress'),0) AS SIGNED) AS prog_c, CAST(COALESCE(SUM(status='waiting'),0) AS SIGNED) AS wait_c, CAST(COALESCE(SUM(status='resolved'),0) AS SIGNED) AS res_c, CAST(COALESCE(SUM(status='closed'),0) AS SIGNED) AS closed_c, CAST(COALESCE(SUM(status IN ('open','in_progress','waiting') AND due_date IS NOT NULL AND due_date < ?),0) AS SIGNED) AS late_c FROM issues",
    )
    .bind(&today_s)
    .fetch_optional(&app.db)
    .await
    .ok()
    .flatten();
    let issue_all: i64 = ic.as_ref().map(|r| r.get("all_c")).unwrap_or(0);
    let issue_open: i64 = ic.as_ref().map(|r| r.get("open_c")).unwrap_or(0);
    let issue_progress: i64 = ic.as_ref().map(|r| r.get("prog_c")).unwrap_or(0);
    let issue_waiting: i64 = ic.as_ref().map(|r| r.get("wait_c")).unwrap_or(0);
    let issue_resolved: i64 = ic.as_ref().map(|r| r.get("res_c")).unwrap_or(0);
    let issue_closed: i64 = ic.as_ref().map(|r| r.get("closed_c")).unwrap_or(0);
    let issue_overdue: i64 = ic.as_ref().map(|r| r.get("late_c")).unwrap_or(0);
    let search_action = if active.starts_with("issue") { "/issues" } else { "/" };
    let search_placeholder = if active.starts_with("issue") { "Search issues…" } else { "Search emails…" };
    let hide_search = matches!(active, "home" | "meetings" | "actions" | "compliance" | "documents" | "contractors" | "letters");
    let wc = sqlx::query("SELECT (SELECT COUNT(*) FROM actions WHERE status IN ('open','in_progress')) AS actions_c, (SELECT COUNT(*) FROM compliance_items WHERE status='pending' AND due_date < ?) AS comp_late_c")
        .bind(&today_s)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let ws_actions_open: i64 = wc.as_ref().map(|r| r.get("actions_c")).unwrap_or(0);
    let ws_compliance_late: i64 = wc.as_ref().map(|r| r.get("comp_late_c")).unwrap_or(0);
    let quick_7 = (today - chrono::Duration::days(6)).format("%Y-%m-%d").to_string();
    let quick_30 = (today - chrono::Duration::days(29)).format("%Y-%m-%d").to_string();
    serde_json::json!({
        "active": active,
        "all_count": all_count,
        "open_count": open_count,
        "late_count": late_count,
        "replied_count": replied_count,
        "closed_count": closed_count,
        "all_tags": all_tags,
        "today": today_s,
        "quick_today": today_s,
        "quick_7": quick_7,
        "quick_30": quick_30,
        "f": "",
        "q": "",
        "from": "",
        "to": "",
        "tag_sel": "",
        "sel": 0,
        "user_email": user.email,
        "user_name": user.name,
        "user_is_admin": user.is_admin,
        "user_id": user.id,
        "issue_all": issue_all,
        "issue_open": issue_open,
        "issue_progress": issue_progress,
        "issue_waiting": issue_waiting,
        "issue_resolved": issue_resolved,
        "issue_closed": issue_closed,
        "issue_overdue": issue_overdue,
        "search_action": search_action,
        "search_placeholder": search_placeholder,
        "hide_search": hide_search,
        "topbar_title": match active {
            "home" => "Workspace",
            _ => "",
        },
        "ws_actions_open": ws_actions_open,
        "ws_compliance_late": ws_compliance_late,
        "today_s": today_s,
    })
}

fn merge_ctx(base: &mut serde_json::Value, extra: serde_json::Value) {
    if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
}

async fn page_ctx(app: &App, user: &AuthUser, active: &str, extra: minijinja::Value) -> minijinja::Value {
    let mut ctx = shell_ctx(app, user, active).await;
    let extra_json = serde_json::to_value(&extra).unwrap_or(serde_json::json!({}));
    merge_ctx(&mut ctx, extra_json);
    minijinja::Value::from_serialize(&ctx)
}

fn render(app: &App, name: &str, ctx: minijinja::value::Value) -> Response {
    match app.tpl.get_template(name).and_then(|t| t.render(ctx)) {
        Ok(html) => {
            let mut resp = Html(html).into_response();
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, no-transform"),
            );
            resp
        }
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
        let (body_main, quoted) = split_quoted_body(&body);
        let quoted_lines = quoted.as_deref().map(|q| q.lines().count()).unwrap_or(0);
        messages.push(MsgView {
            cls: if is_out { "out".into() } else { "in".into() },
            label: if is_out { "Reply".into() } else { "Received".into() },
            when_text: fmt_when(when),
            from_text,
            body: body_main,
            quoted,
            quoted_lines,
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

#[derive(Deserialize)]
struct LoginQuery {
    next: Option<String>,
    ok: Option<String>,
}

fn safe_next(n: &Option<String>) -> String {
    match n.as_deref() {
        Some(v) if v.starts_with('/') && !v.starts_with("//") => v.to_string(),
        _ => "/home".to_string(),
    }
}

async fn login_get(State(app): State<App>, Query(q): Query<LoginQuery>) -> Response {
    let count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM users")
        .fetch_one(&app.db)
        .await
        .map(|r| r.get::<i64, _>("c"))
        .unwrap_or(0);
    render(
        &app,
        "login.html",
        context! {
            error => Option::<String>::None,
            no_users => count == 0,
            next => q.next.unwrap_or_default(),
            ok => if q.ok.as_deref() == Some("password") { Some("Password updated. You can log in now.") } else { None },
        },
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
                    context! { error => format!("Too many failed attempts. Try again in {mins} minute(s)."), no_users => false, next => form.next.clone().unwrap_or_default(), ok => Option::<String>::None },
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
            context! { error => msg, no_users => false, next => form.next.clone().unwrap_or_default(), ok => Option::<String>::None },
        );
        if locked {
            return (StatusCode::TOO_MANY_REQUESTS, body).into_response();
        }
        return body;
    }
    app.login_guard.lock().unwrap().remove(&ip);
    let uid = row.unwrap().get::<i64, _>("id");
    session_response(&app, uid, &safe_next(&form.next))
}

fn session_response(app: &App, uid: i64, target: &str) -> Response {
    let exp = unix_now() + 60 * 60 * 24 * 14;
    let tok = sign_token(&app.secret, uid, exp);
    let secure = if app.cookie_secure { "; Secure" } else { "" };
    let cookie = format!("tk_sess={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=1209600{secure}");
    let mut resp = Redirect::to(target).into_response();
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

    let sel = q.sel;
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

    let extra = context! {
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
        };
    render(
        &app,
        "inbox.html",
        page_ctx(&app, &user, "mail", extra).await,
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


#[derive(Deserialize)]
struct MergeForm {
    into: i64,
}

#[derive(Deserialize)]
struct MergeTargetQuery {
    q: Option<String>,
    exclude: Option<i64>,
}

fn ft_tokens(q: &str) -> Vec<String> {
    q.split_whitespace()
        .map(|w| {
            w.chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>()
        })
        .filter(|w| w.chars().count() >= 2)
        .collect()
}

async fn merge_targets(
    State(app): State<App>,
    _user: AuthUser,
    Query(q): Query<MergeTargetQuery>,
) -> Response {
    let query = q.q.unwrap_or_default().trim().to_string();
    let exclude = q.exclude.unwrap_or(0);
    let mut rows: Vec<sqlx::mysql::MySqlRow> = Vec::new();
    let mut seen: std::collections::HashSet<i64> = std::collections::HashSet::new();
    let mut exact_id: Option<i64> = None;

    // who is the source ticket (to prioritise same-sender duplicates)
    let src_sender: Option<String> = sqlx::query_scalar("SELECT sender_email FROM tickets WHERE id = ?")
        .bind(exclude)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let src_sender = src_sender.unwrap_or_default();

    let mut push = |r: sqlx::mysql::MySqlRow, rows: &mut Vec<sqlx::mysql::MySqlRow>, seen: &mut std::collections::HashSet<i64>| {
        let i: i64 = r.get("id");
        if seen.insert(i) {
            rows.push(r);
        }
    };

    if query.is_empty() {
        // same sender first (most duplicates are repeat emails from one person)
        if !src_sender.is_empty() {
            if let Ok(rs) = sqlx::query(
                "SELECT id, sender_name, sender_email, subject, received_at, status FROM tickets WHERE sender_email = ? AND id <> ? ORDER BY received_at DESC LIMIT 5",
            )
            .bind(&src_sender)
            .bind(exclude)
            .fetch_all(&app.db)
            .await
            {
                for r in rs {
                    push(r, &mut rows, &mut seen);
                }
            }
        }
        if rows.len() < 8 {
            if let Ok(rs) = sqlx::query(
                "SELECT id, sender_name, sender_email, subject, received_at, status FROM tickets WHERE id <> ? ORDER BY received_at DESC LIMIT 12",
            )
            .bind(exclude)
            .fetch_all(&app.db)
            .await
            {
                for r in rs {
                    if rows.len() >= 8 {
                        break;
                    }
                    push(r, &mut rows, &mut seen);
                }
            }
        }
    } else {
        let num = query.trim_start_matches('#').trim().parse::<i64>().ok();
        if let Some(n) = num {
            if n > 0 && n != exclude {
                if let Ok(Some(r)) = sqlx::query(
                    "SELECT id, sender_name, sender_email, subject, received_at, status FROM tickets WHERE id = ?",
                )
                .bind(n)
                .fetch_optional(&app.db)
                .await
                {
                    exact_id = Some(n);
                    push(r, &mut rows, &mut seen);
                }
            }
        }
        let tokens = ft_tokens(&query);
        if tokens.len() >= 1 && query.chars().count() >= 3 {
            // AND first (all words), falling back to OR when nothing matches
            for joiner in ["+", ""] {
                if rows.len() >= 8 {
                    break;
                }
                let ftq = tokens
                    .iter()
                    .map(|t| format!("{joiner}{t}*"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let rs = sqlx::query(
                    "SELECT id, sender_name, sender_email, subject, received_at, status FROM tickets WHERE id <> ? AND MATCH(subject, sender_name, sender_email) AGAINST (? IN BOOLEAN MODE) ORDER BY received_at DESC LIMIT 12",
                )
                .bind(exclude)
                .bind(&ftq)
                .fetch_all(&app.db)
                .await
                .unwrap_or_default();
                if rs.is_empty() {
                    continue;
                }
                // same-sender hits first, then newest
                let mut sorted: Vec<sqlx::mysql::MySqlRow> = rs;
                sorted.sort_by_key(|r| {
                    let se: String = r.get("sender_email");
                    let ts: NaiveDateTime = r.get("received_at");
                    (se != src_sender, std::cmp::Reverse(ts))
                });
                for r in sorted {
                    if rows.len() >= 8 {
                        break;
                    }
                    push(r, &mut rows, &mut seen);
                }
                break;
            }
        } else if tokens.is_empty() {
            // too short for fulltext: prefix search on the indexed sender email
            if let Ok(rs) = sqlx::query(
                "SELECT id, sender_name, sender_email, subject, received_at, status FROM tickets WHERE id <> ? AND sender_email LIKE CONCAT(?, '%') ORDER BY received_at DESC LIMIT 8",
            )
            .bind(exclude)
            .bind(&query)
            .fetch_all(&app.db)
            .await
            {
                for r in rs {
                    push(r, &mut rows, &mut seen);
                }
            }
        }
    }

    rows.truncate(8);
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            let ts: NaiveDateTime = r.get("received_at");
            let se: String = r.get("sender_email");
            let id: i64 = r.get("id");
            serde_json::json!({
                "id": id,
                "sender": r.get::<String, _>("sender_name"),
                "subject": r.get::<String, _>("subject"),
                "date": myt(ts).format("%d %b %Y").to_string(),
                "status": r.get::<String, _>("status"),
                "same_sender": !src_sender.is_empty() && se.eq_ignore_ascii_case(&src_sender),
                "exact": exact_id == Some(id)
            })
        })
        .collect();
    let too_short = !query.is_empty()
        && exact_id.is_none()
        && (query.chars().count() < 3 || ft_tokens(&query).is_empty());
    json_response(StatusCode::OK, serde_json::json!({"results": out, "too_short": too_short}))
}


#[allow(clippy::too_many_arguments)]
async fn merge_move_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    id: i64,
    target: i64,
    src_subject: &str,
    src_sender: &str,
    src_status: &str,
    src_received: NaiveDateTime,
    dst_status: &str,
    dst_received: NaiveDateTime,
    user_email: &str,
    user_name: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE messages SET ticket_id = ? WHERE ticket_id = ?")
        .bind(target)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE attachments SET ticket_id = ? WHERE ticket_id = ?")
        .bind(target)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE ticket_notes SET ticket_id = ? WHERE ticket_id = ?")
        .bind(target)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT IGNORE INTO ticket_tags (ticket_id, tag_id) SELECT ?, tag_id FROM ticket_tags WHERE ticket_id = ?")
        .bind(target)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM ticket_tags WHERE ticket_id = ?")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    let earliest = if src_received < dst_received { src_received } else { dst_received };
    if src_status == "open" && dst_status != "open" {
        sqlx::query("UPDATE tickets SET status = 'open', replied_at = NULL, closed_at = NULL, received_at = ? WHERE id = ?")
            .bind(earliest)
            .bind(target)
            .execute(&mut **tx)
            .await?;
    } else {
        sqlx::query("UPDATE tickets SET received_at = ? WHERE id = ?")
            .bind(earliest)
            .bind(target)
            .execute(&mut **tx)
            .await?;
    }
    sqlx::query(
        "INSERT INTO ticket_notes (ticket_id, author_email, author_name, body, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(target)
    .bind(user_email)
    .bind(user_name)
    .bind(format!(
        "Merged ticket #{id} ({src_sender} — {src_subject}) into this ticket."
    ))
    .bind(now_utc())
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM tickets WHERE id = ?")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn merge_ticket(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<MergeForm>,
) -> Response {
    let target = form.into;
    if target == id || target <= 0 {
        return Redirect::to(&format!("/?sel={id}")).into_response();
    }
    let mut tx = match app.db.begin().await {
        Ok(t) => t,
        Err(_) => return Redirect::to(&format!("/?sel={id}")).into_response(),
    };
    let src = sqlx::query("SELECT sender_name, sender_email, subject, status, received_at FROM tickets WHERE id = ? FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten();
    let dst = sqlx::query("SELECT subject, status, received_at FROM tickets WHERE id = ? FOR UPDATE")
        .bind(target)
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten();
    let (Some(src), Some(dst)) = (src, dst) else {
        let _ = tx.rollback().await;
        return Redirect::to(&format!("/?sel={id}")).into_response();
    };
    let src_subject: String = src.get("subject");
    let src_sender: String = src.get("sender_name");
    let src_status: String = src.get("status");
    let src_received: NaiveDateTime = src.get("received_at");
    let dst_status: String = dst.get("status");
    let dst_received: NaiveDateTime = dst.get("received_at");

    let done = merge_move_tx(
        &mut tx,
        id,
        target,
        &src_subject,
        &src_sender,
        &src_status,
        src_received,
        &dst_status,
        dst_received,
        &user.email,
        &user.name,
    )
    .await;

    if done.is_err() {
        let _ = tx.rollback().await;
        return Redirect::to(&format!("/?sel={id}")).into_response();
    }
    if tx.commit().await.is_err() {
        return Redirect::to(&format!("/?sel={id}")).into_response();
    }
    invalidate_summary(&app, src_received).await;
    invalidate_summary(&app, dst_received).await;
    invalidate_summary(&app, now_utc()).await;
    notify(&app, "inbox");
    Redirect::to(&format!("/?sel={target}")).into_response()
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
) -> (i64, i64, i64, i64, i64, String, Vec<DayTicketView>, String, serde_json::Value) {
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
    // ---- issues for the daily summary ----
    let today = today_myt();
    let ic_rows = sqlx::query(
        "SELECT id, title, description, category, location, priority, status, assignee, reporter_name, reporter_contact, due_date, created_by_name, created_at, updated_at, resolved_at FROM issues WHERE created_at >= ? AND created_at < ? OR resolved_at >= ? AND resolved_at < ? OR (status NOT IN ('resolved','closed') AND (priority IN ('urgent','high') OR (due_date IS NOT NULL AND due_date < ?))) ORDER BY FIELD(priority,'urgent','high','normal','low'), (due_date IS NULL), due_date ASC, updated_at DESC LIMIT 12",
    )
    .bind(start).bind(end).bind(start).bind(end).bind(today)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let created_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE created_at >= ? AND created_at < ?")
        .bind(start).bind(end).fetch_one(&app.db).await.unwrap_or(0);
    let resolved_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE resolved_at >= ? AND resolved_at < ?")
        .bind(start).bind(end).fetch_one(&app.db).await.unwrap_or(0);
    let open_urgent_high: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE status NOT IN ('resolved','closed') AND priority IN ('urgent','high')")
        .fetch_one(&app.db).await.unwrap_or(0);
    let overdue_issues: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE status NOT IN ('resolved','closed') AND due_date IS NOT NULL AND due_date < ?")
        .bind(today).fetch_one(&app.db).await.unwrap_or(0);
    let mut issue_items: Vec<serde_json::Value> = Vec::new();
    let mut issue_facts: Vec<String> = Vec::new();
    for r in ic_rows {
        let card = issue_card_from_row(&r, today);
        issue_facts.push(format!(
            "- #{} [{}] {} | {} | {}{}{}{}",
            card.id,
            card.priority_label,
            card.title,
            issue_status_label(&card.status),
            if card.category.is_empty() { String::new() } else { format!(" | {}", card.category) },
            if card.location.is_empty() { String::new() } else { format!(" | {}", card.location) },
            if card.assignee.is_empty() { String::new() } else { format!(" | assignee: {}", card.assignee) },
            if card.has_due { format!(" | due {}", card.due_text) } else { String::new() }
        ));
        issue_items.push(serde_json::json!({
            "id": card.id,
            "title": card.title,
            "category": card.category,
            "location": card.location,
            "priority_label": card.priority_label,
            "priority_class": card.priority_class,
            "status_label": issue_status_label(&card.status),
            "status_class": issue_status_class(&card.status),
            "assignee": card.assignee,
            "late": card.late,
            "late_text": card.late_text,
            "due_text": card.due_text,
            "has_due": card.has_due
        }));
    }
    facts.push_str(&format!(
        "\nIssues created today: {}\nIssues resolved today: {}\nOpen urgent/high issues (all time): {}\nOverdue issues (all time): {}\n",
        created_count, resolved_count, open_urgent_high, overdue_issues
    ));
    if !issue_facts.is_empty() {
        facts.push_str("Issues needing attention (urgent/high/overdue or touched today):\n");
        for l in &issue_facts {
            facts.push_str(l);
            facts.push_str("\n");
        }
    }
    let issue_stats = serde_json::json!({
        "created": created_count,
        "resolved": resolved_count,
        "urgent_high": open_urgent_high,
        "overdue": overdue_issues,
        "items": issue_items
    });
    (total, replied, open, closed, late, avg_text, list, facts, issue_stats)
}

async fn ringkasan_get(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<DayQuery>,
) -> Response {
    let day = q.d.as_deref().and_then(parse_day).unwrap_or_else(today_myt);
    let (total, replied, open, closed, late, avg_text, tickets, _facts, issue_stats) = day_stats(&app, day).await;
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
                    let (_t, _r, _o, _c, _l, _a, _list, facts, _is) = day_stats(&app2, day).await;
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
    let extra = context! {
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
            issue_stats => issue_stats,
            summary => summary.clone(),
            summary_html => summary.as_deref().map(render_summary_md),
            pending => pending,
            is_today => day == today_myt(),
            user_name => user.name,
            user_is_admin => user.is_admin,
        };
    render(
        &app,
        "ringkasan.html",
        page_ctx(&app, &user, "summary", extra).await,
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
    let (_t, _r, _o, _c, _l, _a, _list, facts, _is) = day_stats(&app, day).await;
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
    let mstart = myt_day_start_utc(start);
    let mend = myt_day_start_utc(end);
    let today = today_myt();
    let iss_created: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE created_at >= ? AND created_at < ?")
        .bind(mstart).bind(mend).fetch_one(&app.db).await.unwrap_or(0);
    let iss_resolved: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE resolved_at >= ? AND resolved_at < ?")
        .bind(mstart).bind(mend).fetch_one(&app.db).await.unwrap_or(0);
    let iss_active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE status NOT IN ('resolved','closed')")
        .fetch_one(&app.db).await.unwrap_or(0);
    let iss_overdue: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issues WHERE status NOT IN ('resolved','closed') AND due_date IS NOT NULL AND due_date < ?")
        .bind(today).fetch_one(&app.db).await.unwrap_or(0);
    let iss_rows = sqlx::query("SELECT id, title, description, category, location, priority, status, assignee, reporter_name, reporter_contact, due_date, created_by_name, created_at, updated_at FROM issues WHERE (created_at >= ? AND created_at < ?) OR (status NOT IN ('resolved','closed') AND (priority IN ('urgent','high') OR (due_date IS NOT NULL AND due_date < ?))) ORDER BY FIELD(priority,'urgent','high','normal','low'), (due_date IS NULL), due_date ASC, updated_at DESC LIMIT 8")
        .bind(mstart).bind(mend).bind(today).fetch_all(&app.db).await.unwrap_or_default();
    let iss_items: Vec<serde_json::Value> = iss_rows.iter().map(|r| {
        let c = issue_card_from_row(r, today);
        serde_json::json!({
            "id": c.id, "title": c.title, "category": c.category, "location": c.location, "priority_label": c.priority_label,
            "priority_class": c.priority_class, "status_label": issue_status_label(&c.status), "status_class": issue_status_class(&c.status),
            "assignee": c.assignee, "late": c.late, "late_text": c.late_text, "has_due": c.has_due, "due_text": c.due_text
        })
    }).collect();
    let issue_stats = serde_json::json!({"created": iss_created, "resolved": iss_resolved, "active": iss_active, "overdue": iss_overdue, "items": iss_items});
    let extra = context! {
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
            issue_stats => issue_stats,
            user_name => user.name,
            user_is_admin => user.is_admin,
        };
    render(
        &app,
        "laporan.html",
        page_ctx(&app, &user, "report", extra).await,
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


// ---------------- Issue tracker ----------------

const ISSUE_CATEGORIES: &[&str] = &[
    "Pool & Safety",
    "Plumbing",
    "Electrical",
    "Lift",
    "Security",
    "Cleanliness",
    "Car Park",
    "Landscaping",
    "Finance",
    "Other",
];

const ISSUE_STATUSES: &[(&str, &str)] = &[
    ("open", "Open"),
    ("in_progress", "In progress"),
    ("waiting", "Waiting"),
    ("resolved", "Resolved"),
    ("closed", "Closed"),
];

const ISSUE_PRIORITIES: &[(&str, &str)] = &[
    ("urgent", "Urgent"),
    ("high", "High"),
    ("normal", "Normal"),
    ("low", "Low"),
];

fn issue_status_label(st: &str) -> &'static str {
    match st {
        "in_progress" => "In progress",
        "waiting" => "Waiting",
        "resolved" => "Resolved",
        "closed" => "Closed",
        _ => "Open",
    }
}

fn issue_status_class(st: &str) -> &'static str {
    match st {
        "in_progress" => "progress",
        "waiting" => "waiting",
        "resolved" => "resolved",
        "closed" => "closed",
        _ => "open",
    }
}

fn issue_priority_label(p: &str) -> &'static str {
    match p {
        "urgent" => "Urgent",
        "high" => "High",
        "low" => "Low",
        _ => "Normal",
    }
}

fn issue_priority_class(p: &str) -> &'static str {
    match p {
        "urgent" => "urgent",
        "high" => "high",
        "low" => "low",
        _ => "normal",
    }
}

fn clean_issue_category(c: &str) -> String {
    if ISSUE_CATEGORIES.contains(&c) {
        c.to_string()
    } else {
        "Other".to_string()
    }
}

fn valid_issue_status(st: &str) -> bool {
    ISSUE_STATUSES.iter().any(|(k, _)| *k == st)
}

fn valid_issue_priority(p: &str) -> bool {
    ISSUE_PRIORITIES.iter().any(|(k, _)| *k == p)
}

fn clean_filename(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
        .take(180)
        .collect();
    if cleaned.trim().is_empty() {
        "attachment".to_string()
    } else {
        cleaned.trim().to_string()
    }
}

/// Only allow image (non-svg) and PDF uploads so we never serve active HTML/JS inline.
fn safe_issue_content_type(declared: &str, filename: &str) -> Option<String> {
    let ct = declared.split(';').next().unwrap_or("").trim().to_lowercase();
    let lower = filename.to_lowercase();
    let is_pdf_ext = lower.ends_with(".pdf");
    if ct == "application/pdf" || (ct.is_empty() && is_pdf_ext) {
        return Some("application/pdf".to_string());
    }
    if lower.ends_with(".svg") || ct.contains("svg") || ct.contains("html") {
        return None;
    }
    let ok_image = matches!(
        ct.as_str(),
        "image/jpeg" | "image/jpg" | "image/png" | "image/webp" | "image/gif" | "image/heic" | "image/heif"
    );
    if ok_image {
        return Some(if ct == "image/jpg" { "image/jpeg".to_string() } else { ct });
    }
    // Phone uploads sometimes arrive as application/octet-stream with an image extension.
    if ct.is_empty() || ct == "application/octet-stream" {
        let by_ext = if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
            Some("image/jpeg")
        } else if lower.ends_with(".png") {
            Some("image/png")
        } else if lower.ends_with(".webp") {
            Some("image/webp")
        } else if lower.ends_with(".gif") {
            Some("image/gif")
        } else if lower.ends_with(".heic") {
            Some("image/heic")
        } else if lower.ends_with(".heif") {
            Some("image/heif")
        } else if is_pdf_ext {
            Some("application/pdf")
        } else {
            None
        };
        return by_ext.map(|x| x.to_string());
    }
    None
}

#[derive(Serialize, Clone)]
struct IssuePhotoView {
    id: i64,
    filename: String,
    size_text: String,
    is_image: bool,
}

#[derive(Serialize, Clone)]
struct IssueUpdateView {
    id: i64,
    kind: String,
    author_name: String,
    author_initial: String,
    body: String,
    when_text: String,
    photos: Vec<IssuePhotoView>,
}

#[derive(Serialize, Clone)]
struct IssueCardView {
    id: i64,
    title: String,
    category: String,
    location: String,
    priority: String,
    priority_label: String,
    priority_class: String,
    status: String,
    status_label: String,
    status_class: String,
    assignee: String,
    reporter_name: String,
    reporter_contact: String,
    has_due: bool,
    due_text: String,
    due_input: String,
    late: bool,
    late_text: String,
    age_text: String,
    created_text: String,
    updated_text: String,
    initial: String,
    photo_count: i64,
    update_count: i64,
    description: String,
    created_by_name: String,
}

fn issue_card_from_row(r: &sqlx::mysql::MySqlRow, today: chrono::NaiveDate) -> IssueCardView {
    let id: i64 = r.get("id");
    let title: String = r.get("title");
    let category: String = r.get("category");
    let location: String = r.get::<Option<String>, _>("location").unwrap_or_default();
    let priority: String = r.get("priority");
    let status: String = r.get("status");
    let assignee: String = r.get::<Option<String>, _>("assignee").unwrap_or_default();
    let reporter_name: String = r.get::<Option<String>, _>("reporter_name").unwrap_or_default();
    let reporter_contact: String = r.get::<Option<String>, _>("reporter_contact").unwrap_or_default();
    let due_date: Option<chrono::NaiveDate> = r.get("due_date");
    let created_at: NaiveDateTime = r.get("created_at");
    let updated_at: NaiveDateTime = r.get("updated_at");
    let created_by_name: String = r.get::<Option<String>, _>("created_by_name").unwrap_or_default();
    let description: String = r.get::<Option<String>, _>("description").unwrap_or_default();
    let active = !matches!(status.as_str(), "resolved" | "closed");
    let mut late = false;
    let mut late_text = String::new();
    if let Some(d) = due_date {
        if active {
            if d < today {
                late = true;
                late_text = format!("Overdue {} day{}", (today - d).num_days(), if (today - d).num_days() == 1 { "" } else { "s" });
            } else if d == today {
                late_text = "Due today".to_string();
            } else if (d - today).num_days() <= 3 {
                late_text = format!("Due in {} day{}", (d - today).num_days(), if (d - today).num_days() == 1 { "" } else { "s" });
            }
        }
    }
    let initial = title.chars().next().unwrap_or('?').to_uppercase().to_string();
    IssueCardView {
        id,
        title,
        category,
        location,
        priority_label: issue_priority_label(&priority).to_string(),
        priority_class: issue_priority_class(&priority).to_string(),
        status_label: issue_status_label(&status).to_string(),
        status_class: issue_status_class(&status).to_string(),
        priority,
        status,
        assignee,
        reporter_name,
        reporter_contact,
        has_due: due_date.is_some(),
        due_text: due_date.map(|d| d.format("%d %b %Y").to_string()).unwrap_or_default(),
        due_input: due_date.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
        late,
        late_text,
        age_text: fmt_span(created_at, now_utc()),
        created_text: myt(created_at).format("%d %b %Y, %H:%M").to_string(),
        updated_text: myt(updated_at).format("%d %b %Y, %H:%M").to_string(),
        initial,
        photo_count: 0,
        update_count: 0,
        description,
        created_by_name,
    }
}

#[derive(Deserialize)]
struct IssueListQuery {
    status: Option<String>,
    priority: Option<String>,
    q: Option<String>,
}

async fn issues_list(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<IssueListQuery>,
) -> Response {
    let status = q.status.unwrap_or_else(|| "all".into());
    let priority = q.priority.unwrap_or_else(|| "all".into());
    let qtext = q.q.unwrap_or_default().trim().to_string();
    let today = today_myt();
    let mut qb = sqlx::QueryBuilder::<sqlx::MySql>::new(
        "SELECT i.id, i.title, i.description, i.category, i.location, i.priority, i.status, i.reporter_name, i.reporter_contact, i.assignee, i.due_date, i.created_by_name, i.created_at, i.updated_at, (SELECT COUNT(*) FROM issue_attachments a WHERE a.issue_id = i.id) AS photo_count, (SELECT COUNT(*) FROM issue_updates u WHERE u.issue_id = i.id AND u.kind = 'comment') AS update_count FROM issues i WHERE 1 = 1",
    );
    if valid_issue_status(&status) {
        qb.push(" AND i.status = ").push_bind(status.clone());
    } else if status == "overdue" {
        qb.push(" AND i.status IN ('open','in_progress','waiting') AND i.due_date IS NOT NULL AND i.due_date < ")
            .push_bind(today);
    } else {
        qb.push(" AND i.status <> 'closed'");
    }
    if valid_issue_priority(&priority) {
        qb.push(" AND i.priority = ").push_bind(priority.clone());
    }
    if !qtext.is_empty() {
        let like = format!("%{qtext}%");
        qb.push(" AND (i.title LIKE ").push_bind(like.clone())
            .push(" OR i.description LIKE ").push_bind(like.clone())
            .push(" OR i.location LIKE ").push_bind(like.clone())
            .push(" OR i.assignee LIKE ").push_bind(like.clone())
            .push(" OR i.reporter_name LIKE ").push_bind(like.clone())
            .push(" OR i.reporter_contact LIKE ").push_bind(like.clone())
            .push(" OR i.category LIKE ").push_bind(like.clone())
            .push(" OR CAST(i.id AS CHAR) = ").push_bind(qtext.trim_start_matches('#').to_string())
            .push(")");
    }
    qb.push(" ORDER BY FIELD(i.status, 'open', 'in_progress', 'waiting', 'resolved', 'closed'), FIELD(i.priority, 'urgent', 'high', 'normal', 'low'), (i.due_date IS NULL), i.due_date ASC, i.updated_at DESC LIMIT 300");
    let rows = qb.build().fetch_all(&app.db).await.unwrap_or_default();
    let mut items: Vec<IssueCardView> = Vec::new();
    for r in rows {
        let mut card = issue_card_from_row(&r, today);
        card.photo_count = r.get("photo_count");
        card.update_count = r.get("update_count");
        items.push(card);
    }
    let total_shown = items.len();
    let tab_defs: [(&str, &str); 6] = [
        ("open", "Open"),
        ("in_progress", "In progress"),
        ("waiting", "Waiting"),
        ("overdue", "Overdue"),
        ("resolved", "Resolved"),
        ("closed", "Closed"),
    ];
    let status_tabs = tab_defs
        .iter()
        .map(|(k, l)| serde_json::json!({"key": k, "label": l, "active": status == *k}))
        .collect::<Vec<_>>();
    let priority_opts = ISSUE_PRIORITIES
        .iter()
        .map(|(k, l)| serde_json::json!({"key": k, "label": l, "active": priority == *k}))
        .collect::<Vec<_>>();
    let extra = context! {
        issues => items,
        status_sel => status.clone(),
        priority_sel => priority.clone(),
        q => qtext.clone(),
        shown => total_shown,
        status_tabs => status_tabs,
        priority_opts => priority_opts,
        categories => ISSUE_CATEGORIES.to_vec(),
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "issues.html", page_ctx(&app, &user, "issues", extra).await)
}

#[derive(Deserialize)]
struct IssueErrQuery {
    err: Option<String>,
    ok: Option<String>,
}

async fn issue_new_get(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<IssueErrQuery>,
) -> Response {
    let extra = context! {
        err => q.err.unwrap_or_default(),
        categories => ISSUE_CATEGORIES.to_vec(),
        priorities => ISSUE_PRIORITIES.iter().map(|(k, l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "issue_new.html", page_ctx(&app, &user, "issue_new", extra).await)
}

struct UploadFile {
    filename: String,
    content_type: String,
    data: Vec<u8>,
}

async fn issue_create(
    State(app): State<App>,
    user: AuthUser,
    mut mp: Multipart,
) -> Response {
    let mut title = String::new();
    let mut description = String::new();
    let mut category = String::from("Other");
    let mut location = String::new();
    let mut priority = String::from("normal");
    let mut reporter_name = String::new();
    let mut reporter_contact = String::new();
    let mut assignee = String::new();
    let mut due_date_s = String::new();
    let mut files: Vec<UploadFile> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut bad_type = false;
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if let Some(fname) = field.file_name().map(|x| x.to_string()) {
            if fname.trim().is_empty() {
                continue;
            }
            let ct = field.content_type().unwrap_or("").to_string();
            let data = match field.bytes().await {
                Ok(b) => b.to_vec(),
                Err(_) => continue,
            };
            if data.is_empty() {
                continue;
            }
            let Some(safe_ct) = safe_issue_content_type(&ct, &fname) else {
                bad_type = true;
                continue;
            };
            if data.len() > MAX_ATTACHMENT_BYTES || total_bytes + data.len() > MAX_MESSAGE_BYTES || files.len() >= 10 {
                bad_type = true;
                continue;
            }
            total_bytes += data.len();
            files.push(UploadFile {
                filename: clean_filename(&fname),
                content_type: safe_ct,
                data,
            });
        } else {
            let val = field.text().await.unwrap_or_default();
            match name.as_str() {
                "title" => title = val.trim().to_string(),
                "description" => description = val.trim().to_string(),
                "category" => category = val.trim().to_string(),
                "location" => location = val.trim().to_string(),
                "priority" => priority = val.trim().to_string(),
                "reporter_name" => reporter_name = val.trim().to_string(),
                "reporter_contact" => reporter_contact = val.trim().to_string(),
                "assignee" => assignee = val.trim().to_string(),
                "due_date" => due_date_s = val.trim().to_string(),
                _ => {}
            }
        }
    }
    if title.is_empty() {
        return Redirect::to("/issues/new?err=title").into_response();
    }
    if bad_type {
        // continue but remember; handled below
    }
    let category = clean_issue_category(&category);
    let priority = if valid_issue_priority(&priority) { priority } else { "normal".to_string() };
    let due_date = chrono::NaiveDate::parse_from_str(&due_date_s, "%Y-%m-%d").ok();
    let now = now_utc();
    let res = sqlx::query(
        "INSERT INTO issues (title, description, category, location, priority, status, reporter_name, reporter_contact, assignee, due_date, created_by_email, created_by_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(if title.len() > 480 { &title[..480] } else { &title })
    .bind(&description)
    .bind(&category)
    .bind(&location)
    .bind(&priority)
    .bind(&reporter_name)
    .bind(&reporter_contact)
    .bind(&assignee)
    .bind(due_date)
    .bind(&user.email)
    .bind(&user.name)
    .bind(now)
    .bind(now)
    .execute(&app.db)
    .await;
    let issue_id = match res {
        Ok(r) => r.last_insert_id() as i64,
        Err(e) => {
            eprintln!("issue create: {e:#}");
            return Redirect::to("/issues/new?err=save").into_response();
        }
    };
    let _ = sqlx::query(
        "INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'created', ?, ?)",
    )
    .bind(issue_id)
    .bind(&user.email)
    .bind(&user.name)
    .bind("Issue created")
    .bind(now)
    .execute(&app.db)
    .await;
    for f in &files {
        let _ = sqlx::query(
            "INSERT INTO issue_attachments (issue_id, update_id, filename, content_type, size_bytes, data, created_at) VALUES (?, NULL, ?, ?, ?, ?, ?)",
        )
        .bind(issue_id)
        .bind(&f.filename)
        .bind(&f.content_type)
        .bind(f.data.len() as i64)
        .bind(&f.data)
        .bind(now)
        .execute(&app.db)
        .await;
    }
    invalidate_summary(&app, now).await;
    notify(&app, "issues");
    Redirect::to(&format!("/issues/{issue_id}")).into_response()
}

async fn issue_detail(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    let row = sqlx::query(
        "SELECT id, title, description, category, location, priority, status, reporter_name, reporter_contact, assignee, due_date, created_by_name, created_by_email, created_at, updated_at, resolved_at, closed_at FROM issues WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else {
        return (StatusCode::NOT_FOUND, "Issue not found").into_response();
    };
    let today = today_myt();
    let mut card = issue_card_from_row(&row, today);
    card.description = row.get::<Option<String>, _>("description").unwrap_or_default();
    card.created_by_name = row.get::<Option<String>, _>("created_by_name").unwrap_or_default();
    let photo_count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM issue_attachments WHERE issue_id = ?")
        .bind(id)
        .fetch_one(&app.db)
        .await
        .map(|r| r.get("c"))
        .unwrap_or(0);
    card.photo_count = photo_count;

    // attachments grouped by update_id (NULL = attached at creation)
    let arows = sqlx::query(
        "SELECT id, update_id, filename, content_type, size_bytes FROM issue_attachments WHERE issue_id = ? ORDER BY id ASC",
    )
    .bind(id)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let mut photos: Vec<IssuePhotoView> = Vec::new();
    let mut by_update: std::collections::HashMap<i64, Vec<IssuePhotoView>> = std::collections::HashMap::new();
    for a in arows {
        let view = IssuePhotoView {
            id: a.get("id"),
            filename: a.get("filename"),
            size_text: fmt_size(a.get("size_bytes")),
            is_image: a.get::<String, _>("content_type").starts_with("image/"),
        };
        let uid: Option<i64> = a.get("update_id");
        match uid {
            Some(u) => by_update.entry(u).or_default().push(view),
            None => photos.push(view),
        }
    }

    let urows = sqlx::query(
        "SELECT id, kind, author_email, author_name, body, created_at FROM issue_updates WHERE issue_id = ? ORDER BY created_at ASC, id ASC",
    )
    .bind(id)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let mut updates: Vec<IssueUpdateView> = Vec::new();
    for u in urows {
        let uid: i64 = u.get("id");
        let author_name: String = u
            .get::<Option<String>, _>("author_name")
            .filter(|x| !x.trim().is_empty())
            .or_else(|| u.get::<Option<String>, _>("author_email"))
            .unwrap_or_else(|| "System".into());
        let when: NaiveDateTime = u.get("created_at");
        updates.push(IssueUpdateView {
            id: uid,
            kind: u.get("kind"),
            author_initial: author_name.chars().next().unwrap_or('?').to_uppercase().to_string(),
            body: u.get::<Option<String>, _>("body").unwrap_or_default(),
            when_text: myt(when).format("%d %b %Y, %H:%M").to_string(),
            photos: by_update.remove(&uid).unwrap_or_default(),
            author_name,
        });
    }

    let extra = context! {
        issue => card.clone(),
        photos => photos,
        updates => updates,
        categories => ISSUE_CATEGORIES.to_vec(),
        priorities => ISSUE_PRIORITIES.iter().map(|(k, l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        statuses => ISSUE_STATUSES.iter().map(|(k, l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "issue.html", page_ctx(&app, &user, "issue", extra).await)
}

#[derive(Deserialize)]
struct IssueStatusForm {
    status: String,
}

async fn issue_status(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<IssueStatusForm>,
) -> Response {
    let new_status = form.status.trim().to_string();
    if !valid_issue_status(&new_status) {
        return Redirect::to(&format!("/issues/{id}")).into_response();
    }
    let old: Option<String> = sqlx::query_scalar("SELECT status FROM issues WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(old) = old else {
        return (StatusCode::NOT_FOUND, "Issue not found").into_response();
    };
    if old == new_status {
        return Redirect::to(&format!("/issues/{id}")).into_response();
    }
    let now = now_utc();
    let _ = match new_status.as_str() {
        "resolved" => sqlx::query("UPDATE issues SET status = ?, resolved_at = COALESCE(resolved_at, ?), closed_at = NULL, updated_at = ? WHERE id = ?")
            .bind(&new_status).bind(now).bind(now).bind(id).execute(&app.db).await,
        "closed" => sqlx::query("UPDATE issues SET status = ?, closed_at = ?, resolved_at = COALESCE(resolved_at, ?), updated_at = ? WHERE id = ?")
            .bind(&new_status).bind(now).bind(now).bind(now).bind(id).execute(&app.db).await,
        _ => sqlx::query("UPDATE issues SET status = ?, resolved_at = NULL, closed_at = NULL, updated_at = ? WHERE id = ?")
            .bind(&new_status).bind(now).bind(id).execute(&app.db).await,
    };
    let _ = sqlx::query(
        "INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'status', ?, ?)",
    )
    .bind(id)
    .bind(&user.email)
    .bind(&user.name)
    .bind(format!(
        "Status changed: {} → {}",
        issue_status_label(&old),
        issue_status_label(&new_status)
    ))
    .bind(now)
    .execute(&app.db)
    .await;
    invalidate_summary(&app, now).await;
    notify(&app, "issues");
    Redirect::to(&format!("/issues/{id}")).into_response()
}

async fn issue_add_update(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    mut mp: Multipart,
) -> Response {
    let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM issues WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    if exists.is_none() {
        return (StatusCode::NOT_FOUND, "Issue not found").into_response();
    }
    let mut body = String::new();
    let mut files: Vec<UploadFile> = Vec::new();
    let mut total_bytes: usize = 0;
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if let Some(fname) = field.file_name().map(|x| x.to_string()) {
            if fname.trim().is_empty() {
                continue;
            }
            let ct = field.content_type().unwrap_or("").to_string();
            let data = match field.bytes().await {
                Ok(b) => b.to_vec(),
                Err(_) => continue,
            };
            if data.is_empty() {
                continue;
            }
            let Some(safe_ct) = safe_issue_content_type(&ct, &fname) else {
                continue;
            };
            if data.len() > MAX_ATTACHMENT_BYTES || total_bytes + data.len() > MAX_MESSAGE_BYTES || files.len() >= 10 {
                continue;
            }
            total_bytes += data.len();
            files.push(UploadFile {
                filename: clean_filename(&fname),
                content_type: safe_ct,
                data,
            });
        } else if name == "body" {
            body = field.text().await.unwrap_or_default().trim().to_string();
        }
    }
    if body.is_empty() && files.is_empty() {
        return Redirect::to(&format!("/issues/{id}")).into_response();
    }
    let now = now_utc();
    let res = sqlx::query(
        "INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'comment', ?, ?)",
    )
    .bind(id)
    .bind(&user.email)
    .bind(&user.name)
    .bind(if body.is_empty() { "(photo)" } else { &body })
    .bind(now)
    .execute(&app.db)
    .await;
    let update_id = res.map(|r| r.last_insert_id() as i64).unwrap_or(0);
    for f in &files {
        let _ = sqlx::query(
            "INSERT INTO issue_attachments (issue_id, update_id, filename, content_type, size_bytes, data, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(if update_id > 0 { Some(update_id) } else { None })
        .bind(&f.filename)
        .bind(&f.content_type)
        .bind(f.data.len() as i64)
        .bind(&f.data)
        .bind(now)
        .execute(&app.db)
        .await;
    }
    let _ = sqlx::query("UPDATE issues SET updated_at = ? WHERE id = ?")
        .bind(now)
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "issues");
    Redirect::to(&format!("/issues/{id}")).into_response()
}

#[derive(Deserialize)]
struct IssueEditForm {
    title: String,
    description: Option<String>,
    category: String,
    location: Option<String>,
    priority: String,
    reporter_name: Option<String>,
    reporter_contact: Option<String>,
    assignee: Option<String>,
    due_date: Option<String>,
}

async fn issue_edit(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
    Form(form): Form<IssueEditForm>,
) -> Response {
    let old = sqlx::query("SELECT title, description, category, location, priority, assignee, due_date FROM issues WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(old) = old else {
        return (StatusCode::NOT_FOUND, "Issue not found").into_response();
    };
    let title = form.title.trim().to_string();
    if title.is_empty() {
        return Redirect::to(&format!("/issues/{id}?err=title")).into_response();
    }
    let category = clean_issue_category(form.category.trim());
    let priority = if valid_issue_priority(form.priority.trim()) { form.priority.trim().to_string() } else { "normal".into() };
    let location = form.location.unwrap_or_default().trim().to_string();
    let description = form.description.unwrap_or_default().trim().to_string();
    let reporter_name = form.reporter_name.unwrap_or_default().trim().to_string();
    let reporter_contact = form.reporter_contact.unwrap_or_default().trim().to_string();
    let assignee = form.assignee.unwrap_or_default().trim().to_string();
    let due_s = form.due_date.unwrap_or_default().trim().to_string();
    let due_date = chrono::NaiveDate::parse_from_str(&due_s, "%Y-%m-%d").ok();

    let old_title: String = old.get("title");
    let old_cat: String = old.get("category");
    let old_loc: String = old.get::<Option<String>, _>("location").unwrap_or_default();
    let old_pri: String = old.get("priority");
    let old_asg: String = old.get::<Option<String>, _>("assignee").unwrap_or_default();
    let old_due: Option<chrono::NaiveDate> = old.get("due_date");
    let mut changes: Vec<String> = Vec::new();
    if old_title != title { changes.push("title".into()); }
    if old_cat != category { changes.push("category".into()); }
    if old_loc != location { changes.push("location".into()); }
    if old_pri != priority { changes.push(format!("priority {} → {}", issue_priority_label(&old_pri), issue_priority_label(&priority))); }
    if old_asg != assignee { changes.push(if assignee.is_empty() { "assignee cleared".into() } else { format!("assignee → {assignee}") }); }
    if old_due != due_date { changes.push("due date".into()); }

    let now = now_utc();
    let _ = sqlx::query(
        "UPDATE issues SET title = ?, description = ?, category = ?, location = ?, priority = ?, reporter_name = ?, reporter_contact = ?, assignee = ?, due_date = ?, updated_at = ? WHERE id = ?",
    )
    .bind(if title.len() > 480 { &title[..480] } else { &title })
    .bind(&description)
    .bind(&category)
    .bind(&location)
    .bind(&priority)
    .bind(&reporter_name)
    .bind(&reporter_contact)
    .bind(&assignee)
    .bind(due_date)
    .bind(now)
    .bind(id)
    .execute(&app.db)
    .await;
    if !changes.is_empty() {
        let _ = sqlx::query(
            "INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'edit', ?, ?)",
        )
        .bind(id)
        .bind(&user.email)
        .bind(&user.name)
        .bind(format!("Details updated: {}", changes.join(", ")))
        .bind(now)
        .execute(&app.db)
        .await;
    }
    notify(&app, "issues");
    Redirect::to(&format!("/issues/{id}")).into_response()
}

async fn issue_delete(
    State(app): State<App>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can delete issues.").into_response();
    }
    let _ = sqlx::query("DELETE FROM issue_attachments WHERE issue_id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    let _ = sqlx::query("DELETE FROM issue_updates WHERE issue_id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    let _ = sqlx::query("DELETE FROM issues WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "issues");
    Redirect::to("/issues").into_response()
}

async fn issue_attachment_download(
    State(app): State<App>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> Response {
    let row = sqlx::query("SELECT filename, content_type, data FROM issue_attachments WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return (StatusCode::NOT_FOUND, "Attachment not found").into_response();
    };
    let filename: String = row.get("filename");
    let ct: String = row.get("content_type");
    let data: Vec<u8> = row.get("data");
    let inline = ct.starts_with("image/") || ct == "application/pdf";
    let disp = format!(
        "{}; filename=\"{}\"",
        if inline { "inline" } else { "attachment" },
        clean_filename(&filename)
    );
    (
        [
            (header::CONTENT_TYPE, ct),
            (header::CONTENT_DISPOSITION, disp),
            (header::CACHE_CONTROL, "private, max-age=300".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        data,
    )
        .into_response()
}


// ---------------- JMB Workspace: meetings, actions, compliance, home ----------------

fn fmt_date_long(d: chrono::NaiveDate) -> String {
    d.format("%a, %d %b %Y").to_string()
}

fn meeting_kind_label(k: &str) -> &'static str {
    match k {
        "agm" => "AGM",
        "egm" => "EGM",
        _ => "Committee meeting",
    }
}

fn meeting_status_label(s: &str) -> &'static str {
    match s {
        "confirmed" => "Confirmed",
        "completed" => "Completed",
        "cancelled" => "Cancelled",
        _ => "Planned",
    }
}

fn meeting_status_class(s: &str) -> &'static str {
    match s {
        "confirmed" => "st-progress",
        "completed" => "st-resolved",
        "cancelled" => "st-closed",
        _ => "st-waiting",
    }
}

fn action_status_label(s: &str) -> &'static str {
    match s {
        "in_progress" => "In progress",
        "done" => "Done",
        "cancelled" => "Cancelled",
        _ => "Open",
    }
}

fn action_status_class(s: &str) -> &'static str {
    match s {
        "in_progress" => "st-progress",
        "done" => "st-resolved",
        "cancelled" => "st-closed",
        _ => "st-open",
    }
}

fn compliance_cat_label(c: &str) -> &'static str {
    match c {
        "agm" => "AGM",
        "audit" => "Audit",
        "cob" => "COB filing",
        "insurance" => "Insurance",
        "contract" => "Contract",
        "by_laws" => "By-laws",
        "tax" => "Tax",
        _ => "Other",
    }
}

fn recurrence_label(r: &str) -> &'static str {
    match r {
        "monthly" => "Monthly",
        "2months" => "Every 2 months",
        "quarterly" => "Every 3 months",
        "yearly" => "Yearly",
        _ => "One-off",
    }
}

fn next_due_date(d: chrono::NaiveDate, recurrence: &str) -> Option<chrono::NaiveDate> {
    let months = match recurrence {
        "monthly" => 1,
        "2months" => 2,
        "quarterly" => 3,
        "yearly" => 12,
        _ => return None,
    };
    d.checked_add_months(chrono::Months::new(months))
}

fn active_due_text(due: chrono::NaiveDate, today: chrono::NaiveDate) -> (bool, String) {
    if due < today {
        let n = (today - due).num_days();
        (true, format!("Overdue {n} day{}", if n == 1 { "" } else { "s" }))
    } else if due == today {
        (false, "Due today".to_string())
    } else {
        let n = (due - today).num_days();
        if n == 1 {
            (false, "Due tomorrow".to_string())
        } else {
            (false, format!("Due in {n} days"))
        }
    }
}

#[derive(Serialize, Clone)]
struct MeetingView {
    id: i64,
    title: String,
    kind: String,
    kind_label: String,
    date_input: String,
    date_text: String,
    time_text: String,
    location: String,
    status: String,
    status_label: String,
    status_class: String,
    agenda: String,
    attendees: String,
    resolutions: String,
    minutes: String,
    is_past: bool,
    when_text: String,
    created_by_name: String,
    updated_text: String,
    open_actions: i64,
    total_actions: i64,
}

fn meeting_from_row(r: &sqlx::mysql::MySqlRow, today: chrono::NaiveDate) -> MeetingView {
    let date: chrono::NaiveDate = r.get("meeting_date");
    let status: String = r.get("status");
    let kind: String = r.get("kind");
    let updated: NaiveDateTime = r.get("updated_at");
    let (_, due_txt) = active_due_text(date, today);
    let when_text = if date < today && status != "completed" && status != "cancelled" {
        format!("{} ({})", fmt_date_long(date), due_txt)
    } else {
        fmt_date_long(date)
    };
    MeetingView {
        id: r.get("id"),
        title: r.get("title"),
        kind_label: meeting_kind_label(&kind).to_string(),
        kind,
        date_input: date.format("%Y-%m-%d").to_string(),
        date_text: fmt_date_long(date),
        time_text: r.get::<Option<String>, _>("meeting_time").unwrap_or_default(),
        location: r.get::<Option<String>, _>("location").unwrap_or_default(),
        status_label: meeting_status_label(&status).to_string(),
        status_class: meeting_status_class(&status).to_string(),
        status,
        agenda: r.get::<Option<String>, _>("agenda").unwrap_or_default(),
        attendees: r.get::<Option<String>, _>("attendees").unwrap_or_default(),
        resolutions: r.get::<Option<String>, _>("resolutions").unwrap_or_default(),
        minutes: r.get::<Option<String>, _>("minutes").unwrap_or_default(),
        is_past: date < today,
        when_text,
        created_by_name: r.get::<Option<String>, _>("created_by_name").unwrap_or_default(),
        updated_text: myt(updated).format("%d %b %Y, %H:%M").to_string(),
        open_actions: 0,
        total_actions: 0,
    }
}

#[derive(Serialize, Clone)]
struct ActionView {
    id: i64,
    title: String,
    detail: String,
    owner: String,
    is_mine: bool,
    priority: String,
    priority_label: String,
    priority_class: String,
    status: String,
    status_label: String,
    status_class: String,
    has_due: bool,
    due_input: String,
    due_text: String,
    late: bool,
    late_text: String,
    meeting_id: Option<i64>,
    meeting_title: Option<String>,
    issue_id: Option<i64>,
    created_text: String,
    completed_text: String,
}

fn action_from_row(r: &sqlx::mysql::MySqlRow, today: chrono::NaiveDate, user_name: &str) -> ActionView {
    let status: String = r.get("status");
    let active = matches!(status.as_str(), "open" | "in_progress");
    let due: Option<chrono::NaiveDate> = r.get("due_date");
    let priority: String = r.get("priority");
    let owner: String = r.get::<Option<String>, _>("owner").unwrap_or_default();
    let created: NaiveDateTime = r.get("created_at");
    let completed: Option<NaiveDateTime> = r.get("completed_at");
    let mut late = false;
    let mut late_text = String::new();
    if let Some(d) = due {
        if active {
            let (l, t) = active_due_text(d, today);
            late = l;
            late_text = t;
        }
    }
    ActionView {
        id: r.get("id"),
        title: r.get("title"),
        detail: r.get::<Option<String>, _>("detail").unwrap_or_default(),
        is_mine: !owner.is_empty() && owner.eq_ignore_ascii_case(user_name),
        owner,
        priority_label: issue_priority_label(&priority).to_string(),
        priority_class: issue_priority_class(&priority).to_string(),
        priority,
        status_label: action_status_label(&status).to_string(),
        status_class: action_status_class(&status).to_string(),
        status,
        has_due: due.is_some(),
        due_input: due.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
        due_text: due.map(fmt_date_long).unwrap_or_default(),
        late,
        late_text,
        meeting_id: r.get("meeting_id"),
        meeting_title: r.get("meeting_title"),
        issue_id: r.get("issue_id"),
        created_text: myt(created).format("%d %b %Y").to_string(),
        completed_text: completed.map(|c| myt(c).format("%d %b %Y").to_string()).unwrap_or_default(),
    }
}

#[derive(Serialize, Clone)]
struct ComplianceView {
    id: i64,
    title: String,
    category: String,
    category_label: String,
    due_input: String,
    due_text: String,
    late: bool,
    late_text: String,
    days_text: String,
    done: bool,
    recurrence: String,
    recurrence_label: String,
    owner: String,
    notes: String,
    done_text: String,
}

fn compliance_from_row(r: &sqlx::mysql::MySqlRow, today: chrono::NaiveDate) -> ComplianceView {
    let due: chrono::NaiveDate = r.get("due_date");
    let status: String = r.get("status");
    let done = status == "done";
    let category: String = r.get("category");
    let recurrence: String = r.get("recurrence");
    let completed: Option<NaiveDateTime> = r.get("completed_at");
    let mut late = false;
    let mut late_text = String::new();
    let mut days_text = String::new();
    if !done {
        let (l, t) = active_due_text(due, today);
        late = l;
        late_text = t.clone();
        let n = (due - today).num_days();
        if l {
            days_text = format!("{} days overdue", -n);
        } else if n > 7 {
            days_text = format!("in {n} days");
        } else {
            days_text = t;
        }
    }
    ComplianceView {
        id: r.get("id"),
        title: r.get("title"),
        category_label: compliance_cat_label(&category).to_string(),
        category,
        due_input: due.format("%Y-%m-%d").to_string(),
        due_text: fmt_date_long(due),
        late,
        late_text,
        days_text,
        done,
        recurrence_label: recurrence_label(&recurrence).to_string(),
        recurrence,
        owner: r.get::<Option<String>, _>("owner").unwrap_or_default(),
        notes: r.get::<Option<String>, _>("notes").unwrap_or_default(),
        done_text: completed.map(|c| myt(c).format("%d %b %Y").to_string()).unwrap_or_default(),
    }
}

async fn load_action_row(app: &App, id: i64) -> Option<sqlx::mysql::MySqlRow> {
    sqlx::query(
        "SELECT a.id, a.title, a.detail, a.owner, a.priority, a.status, a.due_date, a.meeting_id, a.issue_id, a.created_at, a.completed_at, m.title AS meeting_title FROM actions a LEFT JOIN meetings m ON m.id = a.meeting_id WHERE a.id = ?",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await
    .ok()
    .flatten()
}

async fn home_dashboard(State(app): State<App>, user: AuthUser) -> Response {
    let today = today_myt();
    let now = now_utc();
    // next meeting + upcoming
    let mrows = sqlx::query(
        "SELECT id, title, kind, meeting_date, meeting_time, location, status, agenda, attendees, resolutions, minutes, created_by_name, created_at, updated_at FROM meetings WHERE status <> 'cancelled' AND meeting_date >= ? ORDER BY meeting_date ASC LIMIT 3",
    )
    .bind(today)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let upcoming: Vec<MeetingView> = mrows.iter().map(|r| meeting_from_row(r, today)).collect();
    let next_meeting = upcoming.first().cloned();
    let past_rows = sqlx::query(
        "SELECT id, title, kind, meeting_date, meeting_time, location, status, agenda, attendees, resolutions, minutes, created_by_name, created_at, updated_at FROM meetings WHERE status <> 'cancelled' AND meeting_date < ? ORDER BY meeting_date DESC LIMIT 3",
    )
    .bind(today)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let past_meetings: Vec<MeetingView> = past_rows.iter().map(|r| meeting_from_row(r, today)).collect();

    // action stats (user-specific + global)
    let astats = sqlx::query(
        "SELECT (SELECT COUNT(*) FROM actions WHERE status IN ('open','in_progress')) AS open_c, (SELECT COUNT(*) FROM actions WHERE status IN ('open','in_progress') AND due_date IS NOT NULL AND due_date < ?) AS late_c, (SELECT COUNT(*) FROM actions WHERE status = 'done') AS done_c, (SELECT COUNT(*) FROM actions WHERE status IN ('open','in_progress') AND LOWER(owner) = LOWER(?)) AS mine_c",
    )
    .bind(today)
    .bind(&user.name)
    .fetch_one(&app.db)
    .await
    .ok();
    let actions_open: i64 = astats.as_ref().map(|r| r.get("open_c")).unwrap_or(0);
    let actions_late: i64 = astats.as_ref().map(|r| r.get("late_c")).unwrap_or(0);
    let actions_done: i64 = astats.as_ref().map(|r| r.get("done_c")).unwrap_or(0);
    let actions_mine: i64 = astats.as_ref().map(|r| r.get("mine_c")).unwrap_or(0);

    let arows = sqlx::query(
        "SELECT a.id, a.title, a.detail, a.owner, a.priority, a.status, a.due_date, a.meeting_id, a.issue_id, a.created_at, a.completed_at, m.title AS meeting_title FROM actions a LEFT JOIN meetings m ON m.id = a.meeting_id WHERE a.status IN ('open','in_progress') AND a.due_date IS NOT NULL AND a.due_date <= ? ORDER BY a.due_date ASC, FIELD(a.priority,'high','normal','low') LIMIT 6",
    )
    .bind(today + chrono::Duration::days(7))
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let due_actions: Vec<ActionView> = arows.iter().map(|r| action_from_row(r, today, &user.name)).collect();

    // compliance
    let cstats = sqlx::query(
        "SELECT (SELECT COUNT(*) FROM compliance_items WHERE status = 'pending') AS pending_c, (SELECT COUNT(*) FROM compliance_items WHERE status = 'pending' AND due_date < ?) AS late_c, (SELECT COUNT(*) FROM compliance_items WHERE status = 'pending' AND due_date >= ? AND due_date <= ?) AS soon_c",
    )
    .bind(today)
    .bind(today)
    .bind(today + chrono::Duration::days(30))
    .fetch_one(&app.db)
    .await
    .ok();
    let comp_pending: i64 = cstats.as_ref().map(|r| r.get("pending_c")).unwrap_or(0);
    let comp_late: i64 = cstats.as_ref().map(|r| r.get("late_c")).unwrap_or(0);
    let comp_soon: i64 = cstats.as_ref().map(|r| r.get("soon_c")).unwrap_or(0);

    let crows = sqlx::query(
        "SELECT id, title, category, due_date, recurrence, status, owner, notes, completed_at FROM compliance_items WHERE status = 'pending' ORDER BY due_date ASC LIMIT 6",
    )
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let compliance_due: Vec<ComplianceView> = crows.iter().map(|r| compliance_from_row(r, today)).collect();

    // urgent/high/overdue issues
    let irows = sqlx::query(
        "SELECT id, title, description, category, location, priority, status, assignee, reporter_name, reporter_contact, due_date, created_by_name, created_at, updated_at FROM issues WHERE status NOT IN ('resolved','closed') AND (priority IN ('urgent','high') OR (due_date IS NOT NULL AND due_date < ?)) ORDER BY FIELD(priority,'urgent','high','normal','low'), (due_date IS NULL), due_date ASC, updated_at DESC LIMIT 5",
    )
    .bind(today)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let urgent_issues: Vec<IssueCardView> = irows.iter().map(|r| issue_card_from_row(r, today)).collect();

    // documents expiring within 60 days or already expired
    let d_rows = sqlx::query(
        "SELECT id, title, category, party, reference, doc_date, expiry_date, notes, filename, content_type, size_bytes, uploaded_by_name, created_at FROM documents WHERE expiry_date IS NOT NULL AND expiry_date <= ? ORDER BY expiry_date ASC LIMIT 5",
    )
    .bind(today + chrono::Duration::days(60))
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let expiring_docs: Vec<DocumentView> = d_rows.iter().map(|r| document_from_row(r, today)).collect();
    // contractors with contract or insurance expiring within 60 days / expired
    let ct_rows = sqlx::query(
        "SELECT id, name, trade, contact_person, phone, email, contract_start, contract_end, fee, insurance_expiry, scope, notes, active, created_at FROM contractors WHERE active = 1 AND ((contract_end IS NOT NULL AND contract_end <= ?) OR (insurance_expiry IS NOT NULL AND insurance_expiry <= ?)) ORDER BY (contract_end IS NULL), contract_end ASC LIMIT 5",
    )
    .bind(today + chrono::Duration::days(60))
    .bind(today + chrono::Duration::days(60))
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let expiring_contractors: Vec<ContractorView> = ct_rows.iter().map(|r| contractor_from_row(r, today)).collect();
    let extra = context! {
        today_long => fmt_date_long(today),
        expiring_docs => expiring_docs,
        expiring_contractors => expiring_contractors,
        upcoming_meetings => upcoming,
        next_meeting => next_meeting,
        past_meetings => past_meetings,
        actions_open => actions_open,
        actions_late => actions_late,
        actions_done => actions_done,
        actions_mine => actions_mine,
        due_actions => due_actions,
        comp_pending => comp_pending,
        comp_late => comp_late,
        comp_soon => comp_soon,
        compliance_due => compliance_due,
        urgent_issues => urgent_issues,
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "home.html", page_ctx(&app, &user, "home", extra).await)
}

// ---------- Meetings ----------
async fn meetings_list(State(app): State<App>, user: AuthUser) -> Response {
    let today = today_myt();
    let up_rows = sqlx::query(
        "SELECT id, title, kind, meeting_date, meeting_time, location, status, agenda, attendees, resolutions, minutes, created_by_name, created_at, updated_at FROM meetings WHERE status <> 'cancelled' AND meeting_date >= ? ORDER BY meeting_date ASC LIMIT 50",
    )
    .bind(today)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let mut upcoming: Vec<MeetingView> = Vec::new();
    for r in &up_rows {
        let mut v = meeting_from_row(r, today);
        let counts = sqlx::query("SELECT CAST(COALESCE(SUM(status IN ('open','in_progress')),0) AS SIGNED) AS o, COUNT(*) AS t FROM actions WHERE meeting_id = ?")
            .bind(v.id)
            .fetch_one(&app.db)
            .await
            .ok();
        v.open_actions = counts.as_ref().map(|c| c.get("o")).unwrap_or(0);
        v.total_actions = counts.as_ref().map(|c| c.get("t")).unwrap_or(0);
        upcoming.push(v);
    }
    let past_rows = sqlx::query(
        "SELECT id, title, kind, meeting_date, meeting_time, location, status, agenda, attendees, resolutions, minutes, created_by_name, created_at, updated_at FROM meetings WHERE status = 'cancelled' OR meeting_date < ? ORDER BY meeting_date DESC LIMIT 50",
    )
    .bind(today)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let past: Vec<MeetingView> = past_rows.iter().map(|r| meeting_from_row(r, today)).collect();
    let extra = context! {
        today_input => today.format("%Y-%m-%d").to_string(),
        upcoming => upcoming,
        past => past,
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "meetings.html", page_ctx(&app, &user, "meetings", extra).await)
}

#[derive(Deserialize)]
struct MeetingForm {
    title: String,
    kind: String,
    meeting_date: String,
    meeting_time: Option<String>,
    location: Option<String>,
    status: String,
    agenda: Option<String>,
    attendees: Option<String>,
    resolutions: Option<String>,
    minutes: Option<String>,
    back: Option<String>,
}

fn clean_back(b: Option<String>, fallback: &str) -> String {
    match b {
        Some(x) if x.starts_with('/') && !x.starts_with("//") => x,
        _ => fallback.to_string(),
    }
}

async fn meeting_create(State(app): State<App>, user: AuthUser, Form(f): Form<MeetingForm>) -> Response {
    let title = f.title.trim().to_string();
    let Some(date) = parse_day(&f.meeting_date) else {
        return Redirect::to("/meetings?err=date").into_response();
    };
    if title.is_empty() {
        return Redirect::to("/meetings?err=title").into_response();
    }
    let kind = match f.kind.trim() {
        "agm" => "agm",
        "egm" => "egm",
        _ => "committee",
    };
    let status = match f.status.trim() {
        "confirmed" => "confirmed",
        "completed" => "completed",
        "cancelled" => "cancelled",
        _ => "planned",
    };
    let now = now_utc();
    let res = sqlx::query(
        "INSERT INTO meetings (title, kind, meeting_date, meeting_time, location, status, agenda, attendees, resolutions, minutes, created_by_email, created_by_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(if title.len() > 240 { &title[..240] } else { &title })
    .bind(kind)
    .bind(date)
    .bind(f.meeting_time.unwrap_or_default().trim().to_string())
    .bind(f.location.unwrap_or_default().trim().to_string())
    .bind(status)
    .bind(f.agenda.unwrap_or_default().trim().to_string())
    .bind(f.attendees.unwrap_or_default().trim().to_string())
    .bind(f.resolutions.unwrap_or_default().trim().to_string())
    .bind(f.minutes.unwrap_or_default().trim().to_string())
    .bind(&user.email)
    .bind(&user.name)
    .bind(now)
    .bind(now)
    .execute(&app.db)
    .await;
    match res {
        Ok(r) => {
            notify(&app, "workspace");
            Redirect::to(&format!("/meetings/{}", r.last_insert_id())).into_response()
        }
        Err(e) => {
            eprintln!("meeting create: {e:#}");
            Redirect::to("/meetings?err=save").into_response()
        }
    }
}

async fn meeting_detail(State(app): State<App>, user: AuthUser, Path(id): Path<i64>) -> Response {
    let today = today_myt();
    let row = sqlx::query(
        "SELECT id, title, kind, meeting_date, meeting_time, location, status, agenda, attendees, resolutions, minutes, created_by_name, created_at, updated_at FROM meetings WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&app.db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else {
        return (StatusCode::NOT_FOUND, "Meeting not found").into_response();
    };
    let meeting = meeting_from_row(&row, today);
    let arows = sqlx::query(
        "SELECT a.id, a.title, a.detail, a.owner, a.priority, a.status, a.due_date, a.meeting_id, a.issue_id, a.created_at, a.completed_at, m.title AS meeting_title FROM actions a LEFT JOIN meetings m ON m.id = a.meeting_id WHERE a.meeting_id = ? ORDER BY FIELD(a.status,'open','in_progress','done','cancelled'), (a.due_date IS NULL), a.due_date ASC, a.id ASC",
    )
    .bind(id)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let actions: Vec<ActionView> = arows.iter().map(|r| action_from_row(r, today, &user.name)).collect();
    let extra = context! {
        meeting => meeting,
        actions => actions,
        today_input => today.format("%Y-%m-%d").to_string(),
        priorities => [("high","High"),("normal","Normal"),("low","Low")].iter().map(|(k,l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "meeting.html", page_ctx(&app, &user, "meetings", extra).await)
}

async fn meeting_update(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<MeetingForm>) -> Response {
    let title = f.title.trim().to_string();
    let Some(date) = parse_day(&f.meeting_date) else {
        return Redirect::to(&format!("/meetings/{id}?err=date")).into_response();
    };
    if title.is_empty() {
        return Redirect::to(&format!("/meetings/{id}?err=title")).into_response();
    }
    let kind = match f.kind.trim() { "agm" => "agm", "egm" => "egm", _ => "committee" };
    let status = match f.status.trim() {
        "confirmed" => "confirmed",
        "completed" => "completed",
        "cancelled" => "cancelled",
        _ => "planned",
    };
    let _ = sqlx::query(
        "UPDATE meetings SET title = ?, kind = ?, meeting_date = ?, meeting_time = ?, location = ?, status = ?, agenda = ?, attendees = ?, resolutions = ?, minutes = ?, updated_at = ? WHERE id = ?",
    )
    .bind(if title.len() > 240 { &title[..240] } else { &title })
    .bind(kind)
    .bind(date)
    .bind(f.meeting_time.unwrap_or_default().trim().to_string())
    .bind(f.location.unwrap_or_default().trim().to_string())
    .bind(status)
    .bind(f.agenda.unwrap_or_default().trim().to_string())
    .bind(f.attendees.unwrap_or_default().trim().to_string())
    .bind(f.resolutions.unwrap_or_default().trim().to_string())
    .bind(f.minutes.unwrap_or_default().trim().to_string())
    .bind(now_utc())
    .bind(id)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to(&format!("/meetings/{id}")).into_response()
}

async fn meeting_delete(State(app): State<App>, user: AuthUser, Path(id): Path<i64>) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can delete meetings.").into_response();
    }
    let _ = sqlx::query("UPDATE actions SET meeting_id = NULL WHERE meeting_id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    let _ = sqlx::query("DELETE FROM meetings WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "workspace");
    Redirect::to("/meetings").into_response()
}

// ---------- Actions ----------
#[derive(Deserialize)]
struct ActionListQuery {
    status: Option<String>,
    mine: Option<String>,
    q: Option<String>,
}

async fn actions_list(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<ActionListQuery>,
) -> Response {
    let today = today_myt();
    let status = q.status.unwrap_or_else(|| "active".into());
    let only_mine = q.mine.as_deref() == Some("1");
    let qtext = q.q.unwrap_or_default().trim().to_string();
    let mut qb = sqlx::QueryBuilder::<sqlx::MySql>::new(
        "SELECT a.id, a.title, a.detail, a.owner, a.priority, a.status, a.due_date, a.meeting_id, a.issue_id, a.created_at, a.completed_at, m.title AS meeting_title FROM actions a LEFT JOIN meetings m ON m.id = a.meeting_id WHERE 1 = 1",
    );
    match status.as_str() {
        "all" => {}
        "open" => { qb.push(" AND a.status = 'open'"); }
        "in_progress" => { qb.push(" AND a.status = 'in_progress'"); }
        "done" => { qb.push(" AND a.status = 'done'"); }
        "cancelled" => { qb.push(" AND a.status = 'cancelled'"); }
        "overdue" => {
            qb.push(" AND a.status IN ('open','in_progress') AND a.due_date IS NOT NULL AND a.due_date < ").push_bind(today);
        }
        _ => { qb.push(" AND a.status IN ('open','in_progress')"); }
    }
    if only_mine {
        qb.push(" AND LOWER(a.owner) = LOWER(").push_bind(&user.name).push(")");
    }
    if !qtext.is_empty() {
        let like = format!("%{qtext}%");
        qb.push(" AND (a.title LIKE ").push_bind(like.clone())
            .push(" OR a.detail LIKE ").push_bind(like.clone())
            .push(" OR a.owner LIKE ").push_bind(like.clone())
            .push(" OR CAST(a.id AS CHAR) = ").push_bind(qtext.trim_start_matches('#').to_string())
            .push(")");
    }
    qb.push(" ORDER BY FIELD(a.status, 'open', 'in_progress', 'done', 'cancelled'), (a.due_date IS NULL), a.due_date ASC, FIELD(a.priority, 'high','normal','low'), a.id DESC LIMIT 300");
    let rows = qb.build().fetch_all(&app.db).await.unwrap_or_default();
    let items: Vec<ActionView> = rows.iter().map(|r| action_from_row(r, today, &user.name)).collect();
    let stats = sqlx::query(
        "SELECT (SELECT COUNT(*) FROM actions WHERE status IN ('open','in_progress')) AS active_c, (SELECT COUNT(*) FROM actions WHERE status IN ('open','in_progress') AND due_date IS NOT NULL AND due_date < ?) AS late_c, (SELECT COUNT(*) FROM actions WHERE status = 'done') AS done_c, (SELECT COUNT(*) FROM actions WHERE status IN ('open','in_progress') AND LOWER(owner) = LOWER(?)) AS mine_c",
    )
    .bind(today)
    .bind(&user.name)
    .fetch_one(&app.db)
    .await
    .ok();
    let active_count: i64 = stats.as_ref().map(|r| r.get("active_c")).unwrap_or(0);
    let late_count: i64 = stats.as_ref().map(|r| r.get("late_c")).unwrap_or(0);
    let done_count: i64 = stats.as_ref().map(|r| r.get("done_c")).unwrap_or(0);
    let mine_count: i64 = stats.as_ref().map(|r| r.get("mine_c")).unwrap_or(0);
    let extra = context! {
        actions => items,
        status_sel => status,
        only_mine => only_mine,
        q => qtext,
        active_count => active_count,
        late_count => late_count,
        done_count => done_count,
        mine_count => mine_count,
        today_input => today.format("%Y-%m-%d").to_string(),
        priorities => [("high","High"),("normal","Normal"),("low","Low")].iter().map(|(k,l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "actions.html", page_ctx(&app, &user, "actions", extra).await)
}

#[derive(Deserialize)]
struct ActionForm {
    title: String,
    detail: Option<String>,
    owner: Option<String>,
    priority: Option<String>,
    status: Option<String>,
    due_date: Option<String>,
    meeting_id: Option<i64>,
    issue_id: Option<i64>,
    back: Option<String>,
}

async fn action_create(State(app): State<App>, user: AuthUser, Form(f): Form<ActionForm>) -> Response {
    let title = f.title.trim().to_string();
    let back = clean_back(f.back, "/actions");
    if title.is_empty() {
        return Redirect::to(&back).into_response();
    }
    let priority = match f.priority.as_deref().unwrap_or("normal") {
        "high" => "high",
        "low" => "low",
        _ => "normal",
    };
    let due = f.due_date.as_deref().and_then(parse_day);
    let now = now_utc();
    let _ = sqlx::query(
        "INSERT INTO actions (title, detail, owner, priority, status, due_date, meeting_id, issue_id, created_by_email, created_by_name, created_at, updated_at) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(if title.len() > 480 { &title[..480] } else { &title })
    .bind(f.detail.unwrap_or_default().trim().to_string())
    .bind(f.owner.unwrap_or_default().trim().to_string())
    .bind(priority)
    .bind(due)
    .bind(f.meeting_id.filter(|x| *x > 0))
    .bind(f.issue_id.filter(|x| *x > 0))
    .bind(&user.email)
    .bind(&user.name)
    .bind(now)
    .bind(now)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

#[derive(Deserialize)]
struct SimpleStatusForm {
    status: Option<String>,
    back: Option<String>,
}

async fn action_status(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<SimpleStatusForm>) -> Response {
    let back = clean_back(f.back, "/actions");
    let status = match f.status.as_deref().unwrap_or("open") {
        "in_progress" => "in_progress",
        "done" => "done",
        "cancelled" => "cancelled",
        _ => "open",
    };
    let now = now_utc();
    let _ = if status == "done" {
        sqlx::query("UPDATE actions SET status = ?, completed_at = ?, updated_at = ? WHERE id = ?")
            .bind(status).bind(now).bind(now).bind(id).execute(&app.db).await
    } else {
        sqlx::query("UPDATE actions SET status = ?, completed_at = NULL, updated_at = ? WHERE id = ?")
            .bind(status).bind(now).bind(id).execute(&app.db).await
    };
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn action_edit(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<ActionForm>) -> Response {
    let back = clean_back(f.back, "/actions");
    let title = f.title.trim().to_string();
    if title.is_empty() {
        return Redirect::to(&back).into_response();
    }
    let priority = match f.priority.as_deref().unwrap_or("normal") {
        "high" => "high",
        "low" => "low",
        _ => "normal",
    };
    let status = match f.status.as_deref().unwrap_or("open") {
        "in_progress" => "in_progress",
        "done" => "done",
        "cancelled" => "cancelled",
        _ => "open",
    };
    let due = f.due_date.as_deref().and_then(parse_day);
    let now = now_utc();
    let _ = sqlx::query(
        "UPDATE actions SET title = ?, detail = ?, owner = ?, priority = ?, status = ?, due_date = ?, completed_at = CASE WHEN ? = 'done' THEN COALESCE(completed_at, ?) ELSE NULL END, updated_at = ? WHERE id = ?",
    )
    .bind(if title.len() > 480 { &title[..480] } else { &title })
    .bind(f.detail.unwrap_or_default().trim().to_string())
    .bind(f.owner.unwrap_or_default().trim().to_string())
    .bind(priority)
    .bind(status)
    .bind(due)
    .bind(status)
    .bind(now)
    .bind(now)
    .bind(id)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn action_delete(State(app): State<App>, user: AuthUser, Path(id): Path<i64>, Form(f): Form<SimpleStatusForm>) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can delete actions.").into_response();
    }
    let _ = sqlx::query("DELETE FROM actions WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "workspace");
    Redirect::to(&clean_back(f.back, "/actions")).into_response()
}

// ---------- Compliance ----------
async fn compliance_list(State(app): State<App>, user: AuthUser) -> Response {
    let today = today_myt();
    let rows = sqlx::query(
        "SELECT id, title, category, due_date, recurrence, status, owner, notes, completed_at FROM compliance_items WHERE status = 'pending' ORDER BY due_date ASC, id ASC",
    )
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let pending: Vec<ComplianceView> = rows.iter().map(|r| compliance_from_row(r, today)).collect();
    let drows = sqlx::query(
        "SELECT id, title, category, due_date, recurrence, status, owner, notes, completed_at FROM compliance_items WHERE status = 'done' ORDER BY completed_at DESC, due_date DESC LIMIT 30",
    )
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let done: Vec<ComplianceView> = drows.iter().map(|r| compliance_from_row(r, today)).collect();
    let overdue = pending.iter().filter(|c| c.late).count();
    let soon = pending.iter().filter(|c| !c.late && (chrono::NaiveDate::parse_from_str(&c.due_input, "%Y-%m-%d").ok().map(|d| (d - today).num_days() <= 30).unwrap_or(false))).count();
    let extra = context! {
        pending => pending,
        done => done,
        pending_count => pending.len(),
        overdue_count => overdue,
        soon_count => soon,
        today_input => today.format("%Y-%m-%d").to_string(),
        categories => [("agm","AGM"),("audit","Audit"),("cob","COB filing"),("insurance","Insurance"),("contract","Contract"),("by_laws","By-laws"),("tax","Tax"),("other","Other")].iter().map(|(k,l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        recurrences => [("none","One-off"),("2months","Every 2 months"),("monthly","Monthly"),("quarterly","Every 3 months"),("yearly","Yearly")].iter().map(|(k,l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "compliance.html", page_ctx(&app, &user, "compliance", extra).await)
}

#[derive(Deserialize)]
struct ComplianceForm {
    title: String,
    category: Option<String>,
    due_date: String,
    recurrence: Option<String>,
    owner: Option<String>,
    notes: Option<String>,
    back: Option<String>,
}

fn clean_compliance_cat(c: Option<&str>) -> &'static str {
    match c.unwrap_or("other") {
        "agm" => "agm",
        "audit" => "audit",
        "cob" => "cob",
        "insurance" => "insurance",
        "contract" => "contract",
        "by_laws" => "by_laws",
        "tax" => "tax",
        _ => "other",
    }
}

fn clean_recurrence(r: Option<&str>) -> &'static str {
    match r.unwrap_or("none") {
        "monthly" => "monthly",
        "2months" => "2months",
        "quarterly" => "quarterly",
        "yearly" => "yearly",
        _ => "none",
    }
}

async fn compliance_create(State(app): State<App>, user: AuthUser, Form(f): Form<ComplianceForm>) -> Response {
    let title = f.title.trim().to_string();
    let back = clean_back(f.back, "/compliance");
    let Some(due) = parse_day(&f.due_date) else {
        return Redirect::to(&back).into_response();
    };
    if title.is_empty() {
        return Redirect::to(&back).into_response();
    }
    let now = now_utc();
    let _ = sqlx::query(
        "INSERT INTO compliance_items (title, category, due_date, recurrence, status, owner, notes, created_by_email, created_by_name, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)",
    )
    .bind(if title.len() > 240 { &title[..240] } else { &title })
    .bind(clean_compliance_cat(f.category.as_deref()))
    .bind(due)
    .bind(clean_recurrence(f.recurrence.as_deref()))
    .bind(f.owner.unwrap_or_default().trim().to_string())
    .bind(f.notes.unwrap_or_default().trim().to_string())
    .bind(&user.email)
    .bind(&user.name)
    .bind(now)
    .bind(now)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn compliance_done(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<SimpleStatusForm>) -> Response {
    let back = clean_back(f.back, "/compliance");
    let row = sqlx::query("SELECT title, category, due_date, recurrence, owner, notes, status FROM compliance_items WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return Redirect::to(&back).into_response();
    };
    let now = now_utc();
    let _ = sqlx::query("UPDATE compliance_items SET status = 'done', completed_at = ?, updated_at = ? WHERE id = ?")
        .bind(now)
        .bind(now)
        .bind(id)
        .execute(&app.db)
        .await;
    let recurrence: String = row.get("recurrence");
    if recurrence != "none" {
        let due: chrono::NaiveDate = row.get("due_date");
        let today = today_myt();
        if let Some(mut next) = next_due_date(due, &recurrence) {
            let mut guard = 0;
            while next <= today && guard < 24 {
                next = match next_due_date(next, &recurrence) {
                    Some(n) => n,
                    None => break,
                };
                guard += 1;
            }
            let _ = sqlx::query(
                "INSERT INTO compliance_items (title, category, due_date, recurrence, status, owner, notes, created_by_email, created_by_name, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, ?, NULL, 'auto', ?, ?)",
            )
            .bind(row.get::<String, _>("title"))
            .bind(row.get::<String, _>("category"))
            .bind(next)
            .bind(&recurrence)
            .bind(row.get::<Option<String>, _>("owner").unwrap_or_default())
            .bind(row.get::<Option<String>, _>("notes").unwrap_or_default())
            .bind(now)
            .bind(now)
            .execute(&app.db)
            .await;
        }
    }
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn compliance_reopen(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<SimpleStatusForm>) -> Response {
    let back = clean_back(f.back, "/compliance");
    let _ = sqlx::query("UPDATE compliance_items SET status = 'pending', completed_at = NULL, updated_at = ? WHERE id = ?")
        .bind(now_utc())
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn compliance_edit(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<ComplianceForm>) -> Response {
    let back = clean_back(f.back, "/compliance");
    let Some(due) = parse_day(&f.due_date) else {
        return Redirect::to(&back).into_response();
    };
    let title = f.title.trim().to_string();
    if title.is_empty() {
        return Redirect::to(&back).into_response();
    }
    let _ = sqlx::query(
        "UPDATE compliance_items SET title = ?, category = ?, due_date = ?, recurrence = ?, owner = ?, notes = ?, updated_at = ? WHERE id = ?",
    )
    .bind(if title.len() > 240 { &title[..240] } else { &title })
    .bind(clean_compliance_cat(f.category.as_deref()))
    .bind(due)
    .bind(clean_recurrence(f.recurrence.as_deref()))
    .bind(f.owner.unwrap_or_default().trim().to_string())
    .bind(f.notes.unwrap_or_default().trim().to_string())
    .bind(now_utc())
    .bind(id)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn compliance_delete(State(app): State<App>, user: AuthUser, Path(id): Path<i64>, Form(f): Form<SimpleStatusForm>) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can delete compliance items.").into_response();
    }
    let _ = sqlx::query("DELETE FROM compliance_items WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "workspace");
    Redirect::to(&clean_back(f.back, "/compliance")).into_response()
}


// ---------------- JMB Workspace Phase 2: documents, contractors, letters ----------------

const DOC_CATEGORIES: &[(&str, &str)] = &[
    ("contract", "Contract"),
    ("insurance", "Insurance"),
    ("by_laws", "By-laws"),
    ("cob", "COB / statutory"),
    ("meeting", "Meeting record"),
    ("finance", "Finance"),
    ("handover", "Handover"),
    ("plan", "Plan / drawing"),
    ("correspondence", "Correspondence"),
    ("other", "Other"),
];

fn doc_cat_label(c: &str) -> &'static str {
    DOC_CATEGORIES.iter().find(|(k, _)| *k == c).map(|(_, l)| *l).unwrap_or("Other")
}

fn valid_doc_cat(c: &str) -> bool {
    DOC_CATEGORIES.iter().any(|(k, _)| *k == c)
}

/// Document uploads: PDF, common office docs and images (no SVG/HTML/JS).
fn safe_doc_content_type(declared: &str, filename: &str) -> Option<String> {
    let ct = declared.split(';').next().unwrap_or("").trim().to_lowercase();
    let lower = filename.to_lowercase();
    if lower.ends_with(".svg") || ct.contains("svg") || ct.contains("html") || lower.ends_with(".html") || lower.ends_with(".htm") {
        return None;
    }
    if let Some(img) = safe_issue_content_type(&ct, filename) {
        return Some(img);
    }
    if ct == "application/pdf" || lower.ends_with(".pdf") {
        return Some("application/pdf".to_string());
    }
    let office = if ct == "application/vnd.openxmlformats-officedocument.wordprocessingml.document" || lower.ends_with(".docx") {
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    } else if ct == "application/msword" || lower.ends_with(".doc") {
        Some("application/msword")
    } else if ct == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" || lower.ends_with(".xlsx") {
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    } else if ct == "application/vnd.ms-excel" || lower.ends_with(".xls") {
        Some("application/vnd.ms-excel")
    } else if ct == "text/plain" || lower.ends_with(".txt") {
        Some("text/plain")
    } else if ct == "application/zip" || lower.ends_with(".zip") {
        Some("application/zip")
    } else {
        None
    };
    office.map(|x| x.to_string())
}

#[derive(Serialize, Clone)]
struct DocumentView {
    id: i64,
    title: String,
    category: String,
    category_label: String,
    party: String,
    reference: String,
    doc_date_text: String,
    doc_date_input: String,
    expiry_text: String,
    expiry_input: String,
    expiry_state: String,
    expiry_label: String,
    notes: String,
    has_file: bool,
    filename: String,
    size_text: String,
    is_image: bool,
    uploaded_by: String,
    created_text: String,
}

fn document_from_row(r: &sqlx::mysql::MySqlRow, today: chrono::NaiveDate) -> DocumentView {
    let category: String = r.get("category");
    let doc_date: Option<chrono::NaiveDate> = r.get("doc_date");
    let expiry: Option<chrono::NaiveDate> = r.get("expiry_date");
    let filename: Option<String> = r.get("filename");
    let content_type: Option<String> = r.get("content_type");
    let created: NaiveDateTime = r.get("created_at");
    let mut expiry_state = "none".to_string();
    let mut expiry_label = String::new();
    if let Some(d) = expiry {
        let _ = d;
    }
    if let Some(e) = expiry {
        if e < today {
            expiry_state = "expired".to_string();
            expiry_label = format!("Expired {} day{} ago", (today - e).num_days(), if (today - e).num_days() == 1 { "" } else { "s" });
        } else {
            let n = (e - today).num_days();
            if n <= 60 {
                expiry_state = "soon".to_string();
                expiry_label = if n == 0 { "Expires today".to_string() } else { format!("Expires in {n} days") };
            }
        }
    }
    let has_file = filename.is_some();
    let size_bytes: Option<i64> = r.get("size_bytes");
    DocumentView {
        id: r.get("id"),
        title: r.get("title"),
        category_label: doc_cat_label(&category).to_string(),
        category,
        party: r.get::<Option<String>, _>("party").unwrap_or_default(),
        reference: r.get::<Option<String>, _>("reference").unwrap_or_default(),
        doc_date_text: doc_date.map(fmt_date_long).unwrap_or_default(),
        doc_date_input: doc_date.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
        expiry_text: expiry.map(fmt_date_long).unwrap_or_default(),
        expiry_input: expiry.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
        expiry_state,
        expiry_label,
        notes: r.get::<Option<String>, _>("notes").unwrap_or_default(),
        has_file,
        filename: filename.unwrap_or_default(),
        size_text: size_bytes.map(fmt_size).unwrap_or_default(),
        is_image: content_type.unwrap_or_default().starts_with("image/"),
        uploaded_by: r.get::<Option<String>, _>("uploaded_by_name").unwrap_or_default(),
        created_text: myt(created).format("%d %b %Y").to_string(),
    }
}

#[derive(Deserialize)]
struct DocListQuery {
    category: Option<String>,
    q: Option<String>,
    err: Option<String>,
}

async fn documents_list(
    State(app): State<App>,
    user: AuthUser,
    Query(q): Query<DocListQuery>,
) -> Response {
    let today = today_myt();
    let cat = q.category.unwrap_or_else(|| "all".into());
    let qtext = q.q.unwrap_or_default().trim().to_string();
    let mut qb = sqlx::QueryBuilder::<sqlx::MySql>::new(
        "SELECT id, title, category, party, reference, doc_date, expiry_date, notes, filename, content_type, size_bytes, uploaded_by_name, created_at FROM documents WHERE 1 = 1",
    );
    if valid_doc_cat(&cat) {
        qb.push(" AND category = ").push_bind(cat.clone());
    }
    if !qtext.is_empty() {
        let like = format!("%{qtext}%");
        qb.push(" AND (title LIKE ").push_bind(like.clone())
            .push(" OR party LIKE ").push_bind(like.clone())
            .push(" OR reference LIKE ").push_bind(like.clone())
            .push(" OR notes LIKE ").push_bind(like.clone())
            .push(")");
    }
    qb.push(" ORDER BY (expiry_date IS NULL), expiry_date ASC, created_at DESC LIMIT 300");
    let rows = qb.build().fetch_all(&app.db).await.unwrap_or_default();
    let docs: Vec<DocumentView> = rows.iter().map(|r| document_from_row(r, today)).collect();
    let expired = docs.iter().filter(|d| d.expiry_state == "expired").count();
    let soon = docs.iter().filter(|d| d.expiry_state == "soon").count();
    let extra = context! {
        docs => docs,
        cat_sel => cat,
        q => qtext,
        err => q.err.unwrap_or_default(),
        total_count => 0,
        expired_count => expired,
        soon_count => soon,
        categories => DOC_CATEGORIES.iter().map(|(k,l)| serde_json::json!({"key": k, "label": l})).collect::<Vec<_>>(),
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "documents.html", page_ctx(&app, &user, "documents", extra).await)
}

async fn document_create(
    State(app): State<App>,
    user: AuthUser,
    mut mp: Multipart,
) -> Response {
    let mut title = String::new();
    let mut category = String::from("other");
    let mut party = String::new();
    let mut reference = String::new();
    let mut doc_date_s = String::new();
    let mut expiry_s = String::new();
    let mut notes = String::new();
    let mut file: Option<UploadFile> = None;
    let mut bad_file = false;
    while let Ok(Some(field)) = mp.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if let Some(fname) = field.file_name().map(|x| x.to_string()) {
            if fname.trim().is_empty() {
                continue;
            }
            let ct = field.content_type().unwrap_or("").to_string();
            let data = match field.bytes().await {
                Ok(b) => b.to_vec(),
                Err(_) => continue,
            };
            if data.is_empty() {
                continue;
            }
            let Some(safe_ct) = safe_doc_content_type(&ct, &fname) else {
                bad_file = true;
                continue;
            };
            if data.len() > MAX_ATTACHMENT_BYTES {
                bad_file = true;
                continue;
            }
            file = Some(UploadFile { filename: clean_filename(&fname), content_type: safe_ct, data });
        } else {
            let val = field.text().await.unwrap_or_default();
            match name.as_str() {
                "title" => title = val.trim().to_string(),
                "category" => category = val.trim().to_string(),
                "party" => party = val.trim().to_string(),
                "reference" => reference = val.trim().to_string(),
                "doc_date" => doc_date_s = val.trim().to_string(),
                "expiry_date" => expiry_s = val.trim().to_string(),
                "notes" => notes = val.trim().to_string(),
                _ => {}
            }
        }
    }
    if title.is_empty() {
        return Redirect::to("/documents?err=title").into_response();
    }
    if bad_file {
        return Redirect::to("/documents?err=file").into_response();
    }
    let category = if valid_doc_cat(&category) { category } else { "other".to_string() };
    let doc_date = parse_day(&doc_date_s);
    let expiry_date = parse_day(&expiry_s);
    let now = now_utc();
    let fname = file.as_ref().map(|f| f.filename.as_str());
    let fct = file.as_ref().map(|f| f.content_type.as_str());
    let fsize = file.as_ref().map(|f| f.data.len() as i64);
    let fdata = file.as_ref().map(|f| f.data.as_slice());
    let res = sqlx::query(
        "INSERT INTO documents (title, category, party, reference, doc_date, expiry_date, notes, filename, content_type, size_bytes, data, uploaded_by_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(if title.len() > 240 { &title[..240] } else { &title })
    .bind(&category)
    .bind(&party)
    .bind(&reference)
    .bind(doc_date)
    .bind(expiry_date)
    .bind(&notes)
    .bind(fname)
    .bind(fct)
    .bind(fsize)
    .bind(fdata)
    .bind(&user.name)
    .bind(now)
    .bind(now)
    .execute(&app.db)
    .await;
    match res {
        Ok(_) => {
            notify(&app, "workspace");
            Redirect::to("/documents").into_response()
        }
        Err(e) => {
            eprintln!("document create: {e:#}");
            Redirect::to("/documents?err=save").into_response()
        }
    }
}

async fn document_file(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>) -> Response {
    let row = sqlx::query("SELECT filename, content_type, data FROM documents WHERE id = ?")
        .bind(id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return (StatusCode::NOT_FOUND, "Document not found").into_response();
    };
    let filename: Option<String> = row.get("filename");
    let ct: Option<String> = row.get("content_type");
    let data: Option<Vec<u8>> = row.get("data");
    let (Some(filename), Some(data)) = (filename, data) else {
        return (StatusCode::NOT_FOUND, "No file attached").into_response();
    };
    let ct = ct.unwrap_or_else(|| "application/octet-stream".into());
    let inline = ct.starts_with("image/") || ct == "application/pdf";
    let disp = format!("{}; filename=\"{}\"", if inline { "inline" } else { "attachment" }, clean_filename(&filename));
    (
        [
            (header::CONTENT_TYPE, ct),
            (header::CONTENT_DISPOSITION, disp),
            (header::CACHE_CONTROL, "private, max-age=300".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        data,
    )
        .into_response()
}

#[derive(Deserialize)]
struct DocEditForm {
    title: String,
    category: String,
    party: Option<String>,
    reference: Option<String>,
    doc_date: Option<String>,
    expiry_date: Option<String>,
    notes: Option<String>,
    back: Option<String>,
}

async fn document_edit(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<DocEditForm>) -> Response {
    let back = clean_back(f.back, "/documents");
    let title = f.title.trim().to_string();
    if title.is_empty() {
        return Redirect::to(&back).into_response();
    }
    let category = if valid_doc_cat(f.category.trim()) { f.category.trim().to_string() } else { "other".into() };
    let _ = sqlx::query(
        "UPDATE documents SET title = ?, category = ?, party = ?, reference = ?, doc_date = ?, expiry_date = ?, notes = ?, updated_at = ? WHERE id = ?",
    )
    .bind(if title.len() > 240 { &title[..240] } else { &title })
    .bind(&category)
    .bind(f.party.unwrap_or_default().trim().to_string())
    .bind(f.reference.unwrap_or_default().trim().to_string())
    .bind(parse_day(f.doc_date.as_deref().unwrap_or("")))
    .bind(parse_day(f.expiry_date.as_deref().unwrap_or("")))
    .bind(f.notes.unwrap_or_default().trim().to_string())
    .bind(now_utc())
    .bind(id)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn document_delete(State(app): State<App>, user: AuthUser, Path(id): Path<i64>, Form(f): Form<SimpleStatusForm>) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can delete documents.").into_response();
    }
    let _ = sqlx::query("DELETE FROM documents WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "workspace");
    Redirect::to(&clean_back(f.back, "/documents")).into_response()
}

// ---------- Contractors ----------
#[derive(Serialize, Clone)]
struct ContractorView {
    id: i64,
    name: String,
    trade: String,
    contact_person: String,
    phone: String,
    email: String,
    start_input: String,
    end_input: String,
    start_text: String,
    end_text: String,
    fee: String,
    insurance_input: String,
    insurance_text: String,
    insurance_state: String,
    insurance_label: String,
    end_state: String,
    end_label: String,
    over_12_months: bool,
    scope: String,
    notes: String,
    active: bool,
    created_text: String,
}

fn contractor_from_row(r: &sqlx::mysql::MySqlRow, today: chrono::NaiveDate) -> ContractorView {
    let start: Option<chrono::NaiveDate> = r.get("contract_start");
    let end: Option<chrono::NaiveDate> = r.get("contract_end");
    let ins: Option<chrono::NaiveDate> = r.get("insurance_expiry");
    let created: NaiveDateTime = r.get("created_at");
    let active: i8 = r.get("active");
    let over_12 = match (start, end) {
        (Some(a), Some(b)) => (b - a).num_days() > 365,
        _ => false,
    };
    let mut end_state = "none".to_string();
    let mut end_label = String::new();
    if let Some(e) = end {
        if active != 0 {
            let (late, txt) = active_due_text(e, today);
            if late {
                end_state = "expired".to_string();
            } else if (e - today).num_days() <= 60 {
                end_state = "soon".to_string();
            }
            end_label = txt;
        }
    }
    let mut insurance_state = "none".to_string();
    let mut insurance_label = String::new();
    if let Some(e) = ins {
        let (late, txt) = active_due_text(e, today);
        if late {
            insurance_state = "expired".to_string();
            insurance_label = txt;
        } else if (e - today).num_days() <= 60 {
            insurance_state = "soon".to_string();
            insurance_label = txt;
        }
    }
    ContractorView {
        id: r.get("id"),
        name: r.get("name"),
        trade: r.get::<Option<String>, _>("trade").unwrap_or_default(),
        contact_person: r.get::<Option<String>, _>("contact_person").unwrap_or_default(),
        phone: r.get::<Option<String>, _>("phone").unwrap_or_default(),
        email: r.get::<Option<String>, _>("email").unwrap_or_default(),
        start_input: start.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
        end_input: end.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
        start_text: start.map(fmt_date_long).unwrap_or_default(),
        end_text: end.map(fmt_date_long).unwrap_or_default(),
        fee: r.get::<Option<String>, _>("fee").unwrap_or_default(),
        insurance_input: ins.map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default(),
        insurance_text: ins.map(fmt_date_long).unwrap_or_default(),
        insurance_state,
        insurance_label,
        end_state,
        end_label,
        over_12_months: over_12,
        scope: r.get::<Option<String>, _>("scope").unwrap_or_default(),
        notes: r.get::<Option<String>, _>("notes").unwrap_or_default(),
        active: active != 0,
        created_text: myt(created).format("%d %b %Y").to_string(),
    }
}

async fn contractors_list(State(app): State<App>, user: AuthUser) -> Response {
    let today = today_myt();
    let rows = sqlx::query(
        "SELECT id, name, trade, contact_person, phone, email, contract_start, contract_end, fee, insurance_expiry, scope, notes, active, created_at FROM contractors ORDER BY active DESC, (contract_end IS NULL), contract_end ASC, name ASC LIMIT 300",
    )
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    let items: Vec<ContractorView> = rows.iter().map(|r| contractor_from_row(r, today)).collect();
    let active_count = items.iter().filter(|c| c.active).count();
    let expiring = items.iter().filter(|c| c.active && (c.end_state == "soon" || c.end_state == "expired" || c.insurance_state == "soon" || c.insurance_state == "expired")).count();
    let extra = context! {
        contractors => items,
        active_count => active_count,
        expiring_count => expiring,
        total_count => 0,
        user_name => user.name,
        user_is_admin => user.is_admin,
    };
    render(&app, "contractors.html", page_ctx(&app, &user, "contractors", extra).await)
}

#[derive(Deserialize)]
struct ContractorForm {
    name: String,
    trade: Option<String>,
    contact_person: Option<String>,
    phone: Option<String>,
    email: Option<String>,
    contract_start: Option<String>,
    contract_end: Option<String>,
    fee: Option<String>,
    insurance_expiry: Option<String>,
    scope: Option<String>,
    notes: Option<String>,
    active: Option<String>,
    back: Option<String>,
}

async fn contractor_create(State(app): State<App>, _user: AuthUser, Form(f): Form<ContractorForm>) -> Response {
    let name = f.name.trim().to_string();
    if name.is_empty() {
        return Redirect::to("/contractors").into_response();
    }
    let now = now_utc();
    let _ = sqlx::query(
        "INSERT INTO contractors (name, trade, contact_person, phone, email, contract_start, contract_end, fee, insurance_expiry, scope, notes, active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
    )
    .bind(if name.len() > 150 { &name[..150] } else { &name })
    .bind(f.trade.unwrap_or_default().trim().to_string())
    .bind(f.contact_person.unwrap_or_default().trim().to_string())
    .bind(f.phone.unwrap_or_default().trim().to_string())
    .bind(f.email.unwrap_or_default().trim().to_string())
    .bind(parse_day(f.contract_start.as_deref().unwrap_or("")))
    .bind(parse_day(f.contract_end.as_deref().unwrap_or("")))
    .bind(f.fee.unwrap_or_default().trim().to_string())
    .bind(parse_day(f.insurance_expiry.as_deref().unwrap_or("")))
    .bind(f.scope.unwrap_or_default().trim().to_string())
    .bind(f.notes.unwrap_or_default().trim().to_string())
    .bind(now)
    .bind(now)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to("/contractors").into_response()
}

async fn contractor_edit(State(app): State<App>, _user: AuthUser, Path(id): Path<i64>, Form(f): Form<ContractorForm>) -> Response {
    let back = clean_back(f.back, "/contractors");
    let name = f.name.trim().to_string();
    if name.is_empty() {
        return Redirect::to(&back).into_response();
    }
    let active: i8 = if f.active.as_deref() == Some("1") || f.active.as_deref() == Some("on") { 1 } else { 0 };
    let _ = sqlx::query(
        "UPDATE contractors SET name = ?, trade = ?, contact_person = ?, phone = ?, email = ?, contract_start = ?, contract_end = ?, fee = ?, insurance_expiry = ?, scope = ?, notes = ?, active = ?, updated_at = ? WHERE id = ?",
    )
    .bind(if name.len() > 150 { &name[..150] } else { &name })
    .bind(f.trade.unwrap_or_default().trim().to_string())
    .bind(f.contact_person.unwrap_or_default().trim().to_string())
    .bind(f.phone.unwrap_or_default().trim().to_string())
    .bind(f.email.unwrap_or_default().trim().to_string())
    .bind(parse_day(f.contract_start.as_deref().unwrap_or("")))
    .bind(parse_day(f.contract_end.as_deref().unwrap_or("")))
    .bind(f.fee.unwrap_or_default().trim().to_string())
    .bind(parse_day(f.insurance_expiry.as_deref().unwrap_or("")))
    .bind(f.scope.unwrap_or_default().trim().to_string())
    .bind(f.notes.unwrap_or_default().trim().to_string())
    .bind(active)
    .bind(now_utc())
    .bind(id)
    .execute(&app.db)
    .await;
    notify(&app, "workspace");
    Redirect::to(&back).into_response()
}

async fn contractor_delete(State(app): State<App>, user: AuthUser, Path(id): Path<i64>, Form(f): Form<SimpleStatusForm>) -> Response {
    if !user.is_admin {
        return (StatusCode::FORBIDDEN, "Only the admin can delete contractors.").into_response();
    }
    let _ = sqlx::query("DELETE FROM contractors WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await;
    notify(&app, "workspace");
    Redirect::to(&clean_back(f.back, "/contractors")).into_response()
}

// ---------- Letters & notices ----------
fn fmt_date_bm(d: chrono::NaiveDate) -> String {
    const MONTHS_BM: [&str; 12] = [
        "Januari", "Februari", "Mac", "April", "Mei", "Jun", "Julai", "Ogos", "September", "Oktober", "November", "Disember",
    ];
    format!("{} {} {}", d.day(), MONTHS_BM[(d.month0() as usize).min(11)], d.year())
}

async fn letters_get(State(app): State<App>, user: AuthUser) -> Response {
    let today = today_myt();
    let extra = context! {
        today_input => today.format("%Y-%m-%d").to_string(),
        today_text => fmt_date_bm(today),
        user_name => user.name,
    };
    render(&app, "letters.html", page_ctx(&app, &user, "letters", extra).await)
}

#[derive(Deserialize)]
struct LetterForm {
    kind: String,
    ref_no: Option<String>,
    letter_date: Option<String>,
    recipient_name: Option<String>,
    unit_no: Option<String>,
    meeting_date: Option<String>,
    meeting_time: Option<String>,
    venue: Option<String>,
    agenda: Option<String>,
    amount: Option<String>,
    period: Option<String>,
    due_date: Option<String>,
    bylaw_no: Option<String>,
    breach: Option<String>,
    subject: Option<String>,
    body: Option<String>,
}

async fn letters_preview(State(app): State<App>, user: AuthUser, Form(f): Form<LetterForm>) -> Response {
    let kind = f.kind.trim().to_string();
    let today = today_myt();
    let letter_date = parse_day(f.letter_date.as_deref().unwrap_or("")).unwrap_or(today);
    let ref_no = f.ref_no.unwrap_or_default().trim().to_string();
    let recipient = f.recipient_name.unwrap_or_default().trim().to_string();
    let unit = f.unit_no.unwrap_or_default().trim().to_string();
    let venue = f.venue.unwrap_or_default().trim().to_string();
    let time = f.meeting_time.unwrap_or_default().trim().to_string();
    let meeting_date = parse_day(f.meeting_date.as_deref().unwrap_or(""));
    let due_date = parse_day(f.due_date.as_deref().unwrap_or(""));
    let agenda_lines: Vec<String> = f
        .agenda
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let mut title = String::new();
    let mut subject = String::new();
    let mut paragraphs: Vec<String> = Vec::new();
    match kind.as_str() {
        "agm" | "egm" | "committee" => {
            let (lbl, notice_days, quorum_note) = match kind.as_str() {
                "agm" => ("NOTIS MESYUARAT AGUNG TAHUNAN", 14, "Minit Mesyuarat Agung yang lepas dan akaun teraudit disertakan bersama notis ini."),
                "egm" => ("NOTIS MESYUARAT AGUNG LUAR BIASA", 14, "Mesyuarat ini diadakan atas permintaan pemilik petak."),
                _ => ("NOTIS MESYUARAT JAWATANKUASA PENGURUSAN", 7, "Notis ini juga ditampalkan di papan notis mengikut jadual kedua Akta Pengurusan Strata 2013."),
            };
            title = lbl.to_string();
            subject = f.subject.unwrap_or_default().trim().to_string();
            let mdate = meeting_date.map(fmt_date_bm).unwrap_or_else(|| "[tarikh]".to_string());
            paragraphs.push(format!("Adalah dimaklumkan bahawa {} akan diadakan seperti berikut:", lbl.to_lowercase()));
            paragraphs.push(format!("Tarikh: {}\nMasa: {}\nTempat: {}", mdate, if time.is_empty() { "[masa]" } else { &time }, if venue.is_empty() { "[tempat]" } else { &venue }));
            if !agenda_lines.is_empty() {
                let mut ag = String::from("Agenda:\n");
                for (i, l) in agenda_lines.iter().enumerate() {
                    let first = l.chars().next().unwrap_or(' ');
                    let already_numbered = first.is_ascii_digit()
                        && (l.contains(". ") || l.starts_with(") "))
                        || l.starts_with("- ")
                        || l.starts_with("• ");
                    if already_numbered {
                        ag.push_str(&format!("{}\n", l));
                    } else {
                        ag.push_str(&format!("{}. {}\n", i + 1, l));
                    }
                }
                paragraphs.push(ag.trim_end().to_string());
            }
            paragraphs.push(quorum_note.to_string());
            paragraphs.push(format!(
                "Notis ini dikeluarkan sekurang-kurangnya {} hari sebelum mesyuarat. Kehadiran tuan/puan amat diharapkan.",
                notice_days
            ));
        }
        "arrears" => {
            title = "SURAT PERINGATAN TUNGGAKAN CHARGES".to_string();
            subject = "Tunggakan Charges / Sinking Fund".to_string();
            let amt = f.amount.unwrap_or_default().trim().to_string();
            let period = f.period.unwrap_or_default().trim().to_string();
            paragraphs.push(format!(
                "Berdasarkan rekod akaun JMB, tuan/puan bagi petak {} mempunyai tunggakan Charges/Sinking Fund berjumlah RM{} bagi tempoh {}.",
                if unit.is_empty() { "[no. petak]" } else { &unit },
                if amt.is_empty() { "[jumlah]" } else { &amt },
                if period.is_empty() { "[tempoh]" } else { &period }
            ));
            paragraphs.push(format!(
                "Tuan/puan diminta menjelaskan tunggakan tersebut dalam tempoh 14 hari dari tarikh surat ini, iaitu selewat-lewatnya pada {}. Pembayaran boleh dibuat di pejabat pengurusan atau melalui kaedah pembayaran yang ditetapkan JMB.",
                due_date.map(fmt_date_bm).unwrap_or_else(|| "[tarikh akhir]".to_string())
            ));
            paragraphs.push("Seksyen 25(5) Akta Pengurusan Strata 2013 memperuntukkan bahawa Charges hendaklah dibayar dalam tempoh empat belas hari dari tarikh notis. Kegagalan berbuat demikian boleh menyebabkan interest dikenakan tidak melebihi 10% setahun dan tindakan undang-undang/tribunal diambil untuk menuntut tunggakan.".to_string());
            paragraphs.push("Jika tuan/puan telah membuat pembayaran, sila abaikan surat ini dan kemukakan bukti bayaran kepada pejabat pengurusan.".to_string());
        }
        "bylaw" => {
            title = "NOTIS PENGUATKUASAAN BY-LAWS".to_string();
            subject = "Pelanggaran By-laws JMB".to_string();
            let bn = f.bylaw_no.unwrap_or_default().trim().to_string();
            let breach = f.breach.unwrap_or_default().trim().to_string();
            paragraphs.push(format!(
                "Adalah dimaklumkan bahawa terdapat pelanggaran {} oleh pemilik/penduduk petak {}.",
                if bn.is_empty() { "by-laws JMB".to_string() } else { format!("By-law {}", bn) },
                if unit.is_empty() { "[no. petak]" } else { &unit }
            ));
            if !breach.is_empty() {
                paragraphs.push(format!("Perincian pelanggaran:\n{}", breach));
            }
            paragraphs.push("Tuan/puan diminta mengambil tindakan pembetulan serta-merta dan memastikan pelanggaran ini tidak berulang.".to_string());
            paragraphs.push("Di bawah seksyen 32 Akta Pengurusan Strata 2013, JMB boleh mengenakan denda tidak melebihi RM200 bagi setiap pelanggaran by-laws yang berterusan, di samping tindakan lain yang dibenarkan oleh undang-undang.".to_string());
        }
        _ => {
            title = "MAKLUMAN KEPADA PENDUDUK".to_string();
            subject = f.subject.unwrap_or_default().trim().to_string();
            let b = f.body.unwrap_or_default().trim().to_string();
            for para in b.split("\n\n") {
                let p = para.trim();
                if !p.is_empty() {
                    paragraphs.push(p.to_string());
                }
            }
        }
    }
    if paragraphs.is_empty() {
        paragraphs.push("[Sila isi kandungan surat]".to_string());
    }
    let salutation = if recipient.is_empty() {
        "Kepada Tuan/Puan".to_string()
    } else {
        format!("Kepada {}", recipient)
    };
    let extra = context! {
        letter_title => title,
        subject => subject,
        ref_no => ref_no,
        letter_date_text => fmt_date_bm(letter_date),
        salutation => salutation,
        unit_no => unit,
        paragraphs => paragraphs,
        signer_name => user.name,
        kind => kind,
    };
    render(&app, "letter_preview.html", page_ctx(&app, &user, "letters", extra).await)
}

async fn static_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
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
            "name": "merge_tickets",
            "description": "Merge a duplicate ticket into another ticket: moves all emails, comments, attachments and tags into the target and closes the duplicate. Use when the same issue was reported several times.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ticket_id": {"type": "integer", "description": "Duplicate ticket id to merge away"},
                    "into_ticket_id": {"type": "integer", "description": "Ticket id to keep"}
                },
                "required": ["ticket_id", "into_ticket_id"]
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
        ,
        {
            "name": "list_issues",
            "description": "List maintenance/safety issues from the issue tracker. Filter by status (all, active, open, in_progress, waiting, resolved, closed, overdue), priority (urgent, high, normal, low), free-text query or category. Returns id, title, category, location, priority, status, assignee, reporter, due date and overdue flag.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["all", "active", "open", "in_progress", "waiting", "resolved", "closed", "overdue"], "description": "Filter by status (default active)"},
                    "priority": {"type": "string", "enum": ["urgent", "high", "normal", "low"]},
                    "query": {"type": "string", "description": "Search title, description, location, assignee, reporter or #id"},
                    "limit": {"type": "integer", "description": "Max issues to return (default 20, max 100)"}
                }
            }
        },
        {
            "name": "get_issue",
            "description": "Get one issue in full: details, status, priority, assignee, due date, all update history (comments/status changes) and photo/attachment links.",
            "inputSchema": {
                "type": "object",
                "properties": {"id": {"type": "integer", "description": "Issue id"}},
                "required": ["id"]
            }
        },
        {
            "name": "create_issue",
            "description": "Create a new maintenance/safety issue (e.g. from a WhatsApp report). Categories: Pool & Safety, Plumbing, Electrical, Lift, Security, Cleanliness, Car Park, Landscaping, Finance, Other. Priority: urgent, high, normal, low.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "category": {"type": "string"},
                    "location": {"type": "string"},
                    "priority": {"type": "string", "enum": ["urgent", "high", "normal", "low"]},
                    "reporter_name": {"type": "string"},
                    "reporter_contact": {"type": "string"},
                    "assignee": {"type": "string", "description": "JMB member or contractor name"},
                    "due_date": {"type": "string", "description": "YYYY-MM-DD"}
                },
                "required": ["title"]
            }
        },
        {
            "name": "update_issue",
            "description": "Update an issue: status (open, in_progress, waiting, resolved, closed), priority, assignee, due date, location, category, title or description. Status changes are logged in the issue history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "status": {"type": "string", "enum": ["open", "in_progress", "waiting", "resolved", "closed"]},
                    "priority": {"type": "string", "enum": ["urgent", "high", "normal", "low"]},
                    "assignee": {"type": "string"},
                    "due_date": {"type": "string", "description": "YYYY-MM-DD (empty to clear)"},
                    "location": {"type": "string"},
                    "category": {"type": "string"},
                    "title": {"type": "string"},
                    "description": {"type": "string"}
                },
                "required": ["id"]
            }
        },
        {
            "name": "add_issue_update",
            "description": "Add a comment/update to an issue (e.g. 'contractor coming Thursday', 'filter replaced, photo verified').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "issue_id": {"type": "integer"},
                    "note": {"type": "string"}
                },
                "required": ["issue_id", "note"]
            }
        }
    ])
}

async fn mcp_call_tool(app: &App, name: &str, args: &serde_json::Value, actor: &AuthUser) -> serde_json::Value {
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
                let raw_body: String = m.get::<Option<String>, _>("body_text").unwrap_or_default();
                let (msg_body, msg_quoted) = split_quoted_body(&raw_body);
                msgs.push(serde_json::json!({
                    "direction": m.get::<String, _>("direction"),
                    "from": m.get::<Option<String>, _>("from_addr").unwrap_or_default(),
                    "from_name": m.get::<Option<String>, _>("from_name"),
                    "received_at": myt(when).format("%Y-%m-%d %H:%M").to_string(),
                    "body": msg_body,
                    "quoted_text": msg_quoted,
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
                "INSERT INTO ticket_notes (ticket_id, author_email, author_name, body, created_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(tid)
            .bind(&actor.email)
            .bind(format!("{} (via AI)", actor.name))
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
        "merge_tickets" => {
            let (Some(tid), Some(into)) = (arg_i("ticket_id"), arg_i("into_ticket_id")) else {
                return tool_text("Missing required arguments: ticket_id and into_ticket_id".into(), true);
            };
            if tid == into {
                return tool_text("ticket_id and into_ticket_id must differ".into(), true);
            }
            let dst = sqlx::query("SELECT status FROM tickets WHERE id = ?").bind(into).fetch_optional(&app.db).await.ok().flatten();
            let src = sqlx::query("SELECT sender_name, subject, status, received_at FROM tickets WHERE id = ?").bind(tid).fetch_optional(&app.db).await.ok().flatten();
            let (Some(dst), Some(src)) = (dst, src) else {
                return tool_text("One of the tickets does not exist".into(), true);
            };
            let src_status: String = src.get("status");
            let dst_status: String = dst.get("status");
            let _ = sqlx::query("UPDATE messages SET ticket_id = ? WHERE ticket_id = ?").bind(into).bind(tid).execute(&app.db).await;
            let _ = sqlx::query("UPDATE attachments SET ticket_id = ? WHERE ticket_id = ?").bind(into).bind(tid).execute(&app.db).await;
            let _ = sqlx::query("UPDATE ticket_notes SET ticket_id = ? WHERE ticket_id = ?").bind(into).bind(tid).execute(&app.db).await;
            let _ = sqlx::query("INSERT IGNORE INTO ticket_tags (ticket_id, tag_id) SELECT ?, tag_id FROM ticket_tags WHERE ticket_id = ?").bind(into).bind(tid).execute(&app.db).await;
            let _ = sqlx::query("DELETE FROM ticket_tags WHERE ticket_id = ?").bind(tid).execute(&app.db).await;
            if src_status == "open" && dst_status != "open" {
                let _ = sqlx::query("UPDATE tickets SET status = 'open', replied_at = NULL, closed_at = NULL WHERE id = ?").bind(into).execute(&app.db).await;
            }
            let _ = sqlx::query("INSERT INTO ticket_notes (ticket_id, author_email, author_name, body, created_at) VALUES (?, ?, ?, ?, ?)")
                .bind(into).bind(&actor.email).bind(format!("{} (via AI)", actor.name))
                .bind(format!("Merged ticket #{tid} ({} — {}) into this ticket.", src.get::<String,_>("sender_name"), src.get::<String,_>("subject")))
                .bind(now_utc()).execute(&app.db).await;
            let _ = sqlx::query("DELETE FROM tickets WHERE id = ?").bind(tid).execute(&app.db).await;
            invalidate_summary(app, src.get::<NaiveDateTime,_>("received_at")).await;
            notify(app, "inbox");
            tool_text(format!("Ticket {tid} merged into {into}."), false)
        }
        "daily_summary" => {
            let day = arg_s("date").and_then(|d| parse_day(&d)).unwrap_or_else(today_myt);
            let (total, replied, open, closed, late, avg_text, tickets, facts, issue_stats) = day_stats(app, day).await;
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
                    "tickets": list,
                    "issues": issue_stats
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
        "list_issues" => {
            let today = today_myt();
            let status = arg_s("status").unwrap_or_else(|| "active".into());
            let priority = arg_s("priority");
            let qtext = arg_s("query");
            let limit = arg_i("limit").unwrap_or(20).clamp(1, 100);
            let mut qb = sqlx::QueryBuilder::<sqlx::MySql>::new(
                "SELECT id, title, description, category, location, priority, status, assignee, reporter_name, reporter_contact, due_date, created_by_name, created_at, updated_at FROM issues WHERE 1 = 1",
            );
            match status.as_str() {
                "all" => {}
                "active" => { qb.push(" AND status NOT IN ('resolved','closed')"); }
                "overdue" => {
                    qb.push(" AND status NOT IN ('resolved','closed') AND due_date IS NOT NULL AND due_date < ")
                        .push_bind(today);
                }
                other if valid_issue_status(other) => { qb.push(" AND status = ").push_bind(other.to_string()); }
                _ => { qb.push(" AND status NOT IN ('resolved','closed')"); }
            }
            if let Some(pr) = &priority {
                if valid_issue_priority(pr) { qb.push(" AND priority = ").push_bind(pr.clone()); }
            }
            if let Some(qt) = &qtext {
                let like = format!("%{qt}%");
                qb.push(" AND (title LIKE ").push_bind(like.clone())
                    .push(" OR description LIKE ").push_bind(like.clone())
                    .push(" OR location LIKE ").push_bind(like.clone())
                    .push(" OR assignee LIKE ").push_bind(like.clone())
                    .push(" OR reporter_name LIKE ").push_bind(like.clone())
                    .push(" OR category LIKE ").push_bind(like.clone())
                    .push(" OR CAST(id AS CHAR) = ").push_bind(qt.trim_start_matches('#').to_string())
                    .push(")");
            }
            qb.push(" ORDER BY FIELD(status, 'open', 'in_progress', 'waiting', 'resolved', 'closed'), FIELD(priority, 'urgent', 'high', 'normal', 'low'), (due_date IS NULL), due_date ASC, updated_at DESC LIMIT ")
                .push_bind(limit);
            let rows = qb.build().fetch_all(&app.db).await.unwrap_or_default();
            let mut out = Vec::new();
            for r in rows {
                let card = issue_card_from_row(&r, today);
                out.push(serde_json::json!({
                    "id": card.id,
                    "title": card.title,
                    "category": card.category,
                    "location": card.location,
                    "priority": card.priority,
                    "status": card.status,
                    "assignee": card.assignee,
                    "reporter_name": card.reporter_name,
                    "reporter_contact": card.reporter_contact,
                    "due_date": if card.has_due { card.due_input.clone() } else { String::new() },
                    "overdue": card.late,
                    "overdue_text": card.late_text,
                    "created_at": card.created_text,
                    "updated_at": card.updated_text
                }));
            }
            tool_text(serde_json::json!({"issues": out, "count": out.len()}).to_string(), false)
        }
        "get_issue" => {
            let Some(id) = arg_i("id") else {
                return tool_text("id is required".into(), true);
            };
            let row = sqlx::query(
                "SELECT id, title, description, category, location, priority, status, assignee, reporter_name, reporter_contact, due_date, created_by_name, created_at, updated_at FROM issues WHERE id = ?",
            )
            .bind(id)
            .fetch_optional(&app.db)
            .await
            .ok()
            .flatten();
            let Some(row) = row else {
                return tool_text(format!("Issue #{id} not found"), true);
            };
            let card = issue_card_from_row(&row, today_myt());
            let urows = sqlx::query(
                "SELECT id, kind, author_name, body, created_at FROM issue_updates WHERE issue_id = ? ORDER BY created_at ASC, id ASC",
            )
            .bind(id)
            .fetch_all(&app.db)
            .await
            .unwrap_or_default();
            let mut ups = Vec::new();
            for u in urows {
                let when: NaiveDateTime = u.get("created_at");
                ups.push(serde_json::json!({
                    "kind": u.get::<String, _>("kind"),
                    "author": u.get::<Option<String>, _>("author_name").unwrap_or_default(),
                    "body": u.get::<Option<String>, _>("body").unwrap_or_default(),
                    "at": myt(when).format("%Y-%m-%d %H:%M").to_string()
                }));
            }
            let arows = sqlx::query("SELECT id, filename, content_type, size_bytes FROM issue_attachments WHERE issue_id = ? ORDER BY id ASC")
                .bind(id)
                .fetch_all(&app.db)
                .await
                .unwrap_or_default();
            let atts: Vec<serde_json::Value> = arows.iter().map(|a| serde_json::json!({
                "id": a.get::<i64, _>("id"),
                "filename": a.get::<String, _>("filename"),
                "content_type": a.get::<String, _>("content_type"),
                "size_bytes": a.get::<i64, _>("size_bytes"),
                "url": format!("https://ticket.embayu.com.my/issue-att/{}", a.get::<i64, _>("id"))
            })).collect();
            tool_text(serde_json::json!({
                "id": card.id,
                "title": card.title,
                "description": card.description,
                "category": card.category,
                "location": card.location,
                "priority": card.priority,
                "status": card.status,
                "assignee": card.assignee,
                "reporter_name": card.reporter_name,
                "reporter_contact": card.reporter_contact,
                "due_date": if card.has_due { card.due_input.clone() } else { String::new() },
                "overdue": card.late,
                "overdue_text": card.late_text,
                "created_at": card.created_text,
                "created_by": card.created_by_name,
                "updates": ups,
                "attachments": atts
            }).to_string(), false)
        }
        "create_issue" => {
            let Some(title) = arg_s("title") else {
                return tool_text("title is required".into(), true);
            };
            let category = clean_issue_category(&arg_s("category").unwrap_or_else(|| "Other".into()));
            let priority = arg_s("priority").unwrap_or_else(|| "normal".into());
            let priority = if valid_issue_priority(&priority) { priority } else { "normal".into() };
            let due_date = arg_s("due_date").and_then(|d| chrono::NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok());
            let now = now_utc();
            let res = sqlx::query(
                "INSERT INTO issues (title, description, category, location, priority, status, reporter_name, reporter_contact, assignee, due_date, created_by_email, created_by_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(if title.len() > 480 { &title[..480] } else { &title })
            .bind(arg_s("description").unwrap_or_default())
            .bind(&category)
            .bind(arg_s("location").unwrap_or_default())
            .bind(&priority)
            .bind(arg_s("reporter_name").unwrap_or_default())
            .bind(arg_s("reporter_contact").unwrap_or_default())
            .bind(arg_s("assignee").unwrap_or_default())
            .bind(due_date)
            .bind(&actor.email)
            .bind(&actor.name)
            .bind(now)
            .bind(now)
            .execute(&app.db)
            .await;
            match res {
                Ok(r) => {
                    let id = r.last_insert_id() as i64;
                    let _ = sqlx::query("INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'created', 'Issue created via MCP', ?)")
                        .bind(id).bind(&actor.email).bind(&actor.name).bind(now).execute(&app.db).await;
                    notify(app, "issues");
                    tool_text(serde_json::json!({"ok": true, "id": id, "url": format!("https://ticket.embayu.com.my/issues/{id}")}).to_string(), false)
                }
                Err(e) => tool_text(format!("Create failed: {e}"), true),
            }
        }
        "update_issue" => {
            let Some(id) = arg_i("id") else {
                return tool_text("id is required".into(), true);
            };
            let row = sqlx::query("SELECT title, description, category, location, priority, status, reporter_name, reporter_contact, assignee, due_date FROM issues WHERE id = ?")
                .bind(id).fetch_optional(&app.db).await.ok().flatten();
            let Some(row) = row else { return tool_text(format!("Issue #{id} not found"), true); };
            let old_status: String = row.get("status");
            let title = arg_s("title").unwrap_or_else(|| row.get("title"));
            let description = arg_s("description").unwrap_or_else(|| row.get::<Option<String>, _>("description").unwrap_or_default());
            let category = clean_issue_category(&arg_s("category").unwrap_or_else(|| row.get("category")));
            let location = arg_s("location").unwrap_or_else(|| row.get::<Option<String>, _>("location").unwrap_or_default());
            let priority_in = arg_s("priority").unwrap_or_else(|| row.get("priority"));
            let priority = if valid_issue_priority(&priority_in) { priority_in } else { "normal".into() };
            let reporter_name = arg_s("reporter_name").unwrap_or_else(|| row.get::<Option<String>, _>("reporter_name").unwrap_or_default());
            let reporter_contact = arg_s("reporter_contact").unwrap_or_else(|| row.get::<Option<String>, _>("reporter_contact").unwrap_or_default());
            let assignee = if args.get("assignee").is_some() { arg_s("assignee").unwrap_or_default() } else { row.get::<Option<String>, _>("assignee").unwrap_or_default() };
            let old_due: Option<chrono::NaiveDate> = row.get("due_date");
            let due_date = if args.get("due_date").is_some() {
                arg_s("due_date").and_then(|d| chrono::NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok())
            } else { old_due };
            let new_status = arg_s("status").unwrap_or_else(|| old_status.clone());
            if !valid_issue_status(&new_status) {
                return tool_text("Invalid status".into(), true);
            }
            let now = now_utc();
            match new_status.as_str() {
                "resolved" => {
                    let _ = sqlx::query("UPDATE issues SET title=?, description=?, category=?, location=?, priority=?, status=?, reporter_name=?, reporter_contact=?, assignee=?, due_date=?, resolved_at=COALESCE(resolved_at, ?), closed_at=NULL, updated_at=? WHERE id=?")
                        .bind(&title).bind(&description).bind(&category).bind(&location).bind(&priority).bind(&new_status)
                        .bind(&reporter_name).bind(&reporter_contact).bind(&assignee).bind(due_date).bind(now).bind(now).bind(id).execute(&app.db).await;
                }
                "closed" => {
                    let _ = sqlx::query("UPDATE issues SET title=?, description=?, category=?, location=?, priority=?, status=?, reporter_name=?, reporter_contact=?, assignee=?, due_date=?, closed_at=?, resolved_at=COALESCE(resolved_at, ?), updated_at=? WHERE id=?")
                        .bind(&title).bind(&description).bind(&category).bind(&location).bind(&priority).bind(&new_status)
                        .bind(&reporter_name).bind(&reporter_contact).bind(&assignee).bind(due_date).bind(now).bind(now).bind(now).bind(id).execute(&app.db).await;
                }
                _ => {
                    let _ = sqlx::query("UPDATE issues SET title=?, description=?, category=?, location=?, priority=?, status=?, reporter_name=?, reporter_contact=?, assignee=?, due_date=?, resolved_at=NULL, closed_at=NULL, updated_at=? WHERE id=?")
                        .bind(&title).bind(&description).bind(&category).bind(&location).bind(&priority).bind(&new_status)
                        .bind(&reporter_name).bind(&reporter_contact).bind(&assignee).bind(due_date).bind(now).bind(id).execute(&app.db).await;
                }
            }
            if old_status != new_status {
                let _ = sqlx::query("INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'status', ?, ?)")
                    .bind(id).bind(&actor.email).bind(&actor.name)
                    .bind(format!("Status changed: {} → {}", issue_status_label(&old_status), issue_status_label(&new_status)))
                    .bind(now).execute(&app.db).await;
            } else {
                let _ = sqlx::query("INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'edit', 'Issue updated via MCP', ?)")
                    .bind(id).bind(&actor.email).bind(&actor.name).bind(now).execute(&app.db).await;
            }
            notify(app, "issues");
            tool_text(serde_json::json!({"ok": true, "id": id, "status": new_status}).to_string(), false)
        }
        "add_issue_update" => {
            let Some(issue_id) = arg_i("issue_id").or_else(|| arg_i("id")) else {
                return tool_text("issue_id is required".into(), true);
            };
            let Some(note) = arg_s("note").or_else(|| arg_s("body")) else {
                return tool_text("note is required".into(), true);
            };
            let exists: Option<i64> = sqlx::query_scalar("SELECT id FROM issues WHERE id = ?")
                .bind(issue_id).fetch_optional(&app.db).await.ok().flatten();
            if exists.is_none() {
                return tool_text(format!("Issue #{issue_id} not found"), true);
            }
            let now = now_utc();
            let _ = sqlx::query("INSERT INTO issue_updates (issue_id, author_email, author_name, kind, body, created_at) VALUES (?, ?, ?, 'comment', ?, ?)")
                .bind(issue_id).bind(&actor.email).bind(&actor.name).bind(&note).bind(now).execute(&app.db).await;
            let _ = sqlx::query("UPDATE issues SET updated_at = ? WHERE id = ?").bind(now).bind(issue_id).execute(&app.db).await;
            notify(app, "issues");
            tool_text(serde_json::json!({"ok": true, "issue_id": issue_id}).to_string(), false)
        }
        other => tool_text(format!("Unknown tool: {other}"), true),
    }
}

async fn mcp_unauthorized(app: &App) -> Response {
    let meta = format!("{}/.well-known/oauth-protected-resource", app_url());
    let www = format!("Bearer resource_metadata=\"{meta}\", error=\"invalid_token\"");
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({"error": "invalid_token", "error_description": "Authorize through OAuth to use this MCP server"}).to_string(),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&www) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

async fn mcp_endpoint(State(app): State<App>, headers: HeaderMap, body: String) -> Response {
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = auth_hdr.strip_prefix("Bearer ").or_else(|| auth_hdr.strip_prefix("bearer ")).unwrap_or("").trim();
    if token.is_empty() {
        return mcp_unauthorized(&app).await;
    }
    let row = sqlx::query("SELECT t.user_id, t.scope, t.expires_at, u.email, u.name, u.is_admin FROM oauth_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?")
        .bind(sha256_hex(token))
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return mcp_unauthorized(&app).await;
    };
    let expires_at: NaiveDateTime = row.get("expires_at");
    if expires_at <= now_utc() {
        return mcp_unauthorized(&app).await;
    }
    {
        let _ = sqlx::query("DELETE FROM oauth_tokens WHERE expires_at <= ? AND (refresh_expires_at IS NULL OR refresh_expires_at <= ?)")
            .bind(now_utc())
            .bind(now_utc())
            .execute(&app.db)
            .await;
    }
    let email: String = row.get("email");
    let name: Option<String> = row.get("name");
    let actor = AuthUser {
        id: row.get("user_id"),
        name: name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| email.split('@').next().unwrap_or("JMB member").to_string()),
        email,
        is_admin: row.get::<i8, _>("is_admin") != 0,
    };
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
            let result = mcp_call_tool(&app, name, &args, &actor).await;
            rpc_ok(id, result)
        }
        other => rpc_err(id, -32601, &format!("Method not found: {other}")),
    }
}

async fn mcp_info(State(app): State<App>, user: AuthUser, Query(_q): Query<serde_json::Value>) -> Response {
    let rows = sqlx::query("SELECT DISTINCT c.client_name, c.client_id FROM oauth_tokens t JOIN oauth_clients c ON c.client_id = t.client_id WHERE t.user_id = ?")
        .bind(user.id)
        .fetch_all(&app.db)
        .await
        .unwrap_or_default();
    let clients: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| serde_json::json!({"name": r.get::<String, _>("client_name")}))
        .collect();
    let extra = context! {
        mcp_url => format!("{}/mcp", app_url()),
        clients => clients,
    };
    render(&app, "mcp.html", page_ctx(&app, &user, "mcp", extra).await)
}

async fn mcp_revoke(State(app): State<App>, user: AuthUser) -> Response {
    let _ = sqlx::query("DELETE FROM oauth_tokens WHERE user_id = ?")
        .bind(user.id)
        .execute(&app.db)
        .await;
    Redirect::to("/mcp-info?revoked=1").into_response()
}

// ---------------- password reset & email login code ----------------

#[derive(Deserialize)]
struct EmailForm {
    email: String,
}

async fn forgot_get(State(app): State<App>) -> Response {
    render(&app, "forgot.html", context! { error => Option::<String>::None, sent => false })
}

async fn forgot_post(State(app): State<App>, Form(form): Form<EmailForm>) -> Response {
    let email = form.email.trim().to_lowercase();
    let user = sqlx::query("SELECT id, name FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    if let Some(u) = user {
        let name: String = u.get::<Option<String>, _>("name").unwrap_or_else(|| "JMB member".to_string());
        let token = rand_hex(32);
        let now = now_utc();
        let exp = now + chrono::Duration::minutes(30);
        let _ = sqlx::query("DELETE FROM auth_codes WHERE email = ? AND purpose = 'reset' AND used = 0")
            .bind(&email)
            .execute(&app.db)
            .await;
        let _ = sqlx::query(
            "INSERT INTO auth_codes (email, purpose, token_hash, expires_at, created_at) VALUES (?, 'reset', ?, ?, ?)",
        )
        .bind(&email)
        .bind(sha256_hex(&token))
        .bind(exp)
        .bind(now)
        .execute(&app.db)
        .await;
        let link = format!("{}/reset?token={}", app_url(), token);
        let html = email_wrap(
            "Reset your password",
            &format!("Hi {}, we received a request to reset the password for your Embayu Tickets account. This link is valid for 30 minutes and can be used once.", name),
            "",
            Some(("Choose a new password", &link)),
            "If you did not request a password reset, you can ignore this email — your password stays unchanged.",
        );
        let plain = format!("Hi {name},\n\nReset your Embayu Tickets password using this link (valid 30 minutes):\n{link}\n\nIf you did not request this, ignore this email.");
        if let Err(e) = send_email(&email, &name, "Reset your Embayu Tickets password", &plain, &html).await {
            eprintln!("reset email failed: {e:#}");
        }
    }
    render(&app, "forgot.html", context! { error => Option::<String>::None, sent => true })
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct ResetForm {
    token: String,
    password: String,
    confirm: String,
}

async fn valid_reset_token(app: &App, token: &str) -> Option<(i64, String)> {
    if token.is_empty() {
        return None;
    }
    sqlx::query("SELECT id, email FROM auth_codes WHERE token_hash = ? AND purpose = 'reset' AND used = 0 AND expires_at > ?")
        .bind(sha256_hex(token))
        .bind(now_utc())
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten()
        .map(|r| (r.get::<i64, _>("id"), r.get::<String, _>("email")))
}

async fn reset_get(State(app): State<App>, Query(q): Query<TokenQuery>) -> Response {
    let token = q.token.unwrap_or_default();
    let valid = valid_reset_token(&app, &token).await.is_some();
    render(
        &app,
        "reset.html",
        context! {
            token => token,
            valid => valid,
            error => Option::<String>::None,
        },
    )
}

async fn reset_post(State(app): State<App>, Form(form): Form<ResetForm>) -> Response {
    let Some((cid, email)) = valid_reset_token(&app, &form.token).await else {
        return render(&app, "reset.html", context! { token => form.token, valid => false, error => Some("This reset link is invalid or has expired. Request a new one.".to_string()) });
    };
    if form.password.chars().count() < 8 {
        return render(&app, "reset.html", context! { token => form.token, valid => true, error => Some("Password must be at least 8 characters.".to_string()) });
    }
    if form.password != form.confirm {
        return render(&app, "reset.html", context! { token => form.token, valid => true, error => Some("Passwords do not match.".to_string()) });
    }
    let hash = hash_password(&form.password);
    let _ = sqlx::query("UPDATE users SET pass_hash = ? WHERE email = ?")
        .bind(&hash)
        .bind(&email)
        .execute(&app.db)
        .await;
    let _ = sqlx::query("UPDATE auth_codes SET used = 1 WHERE id = ?").bind(cid).execute(&app.db).await;
    let _ = sqlx::query("UPDATE auth_codes SET used = 1 WHERE email = ? AND purpose = 'reset'").bind(&email).execute(&app.db).await;
    Redirect::to("/login?ok=password").into_response()
}

async fn login_code_get(State(app): State<App>) -> Response {
    render(
        &app,
        "login_code.html",
        context! { step => "request", email => "", error => Option::<String>::None, next => "" },
    )
}

async fn login_code_post(State(app): State<App>, Form(form): Form<EmailForm>) -> Response {
    let email = form.email.trim().to_lowercase();
    let user = sqlx::query("SELECT id, name FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let now = now_utc();
    let recent: i64 = sqlx::query("SELECT COUNT(*) AS c FROM auth_codes WHERE email = ? AND purpose = 'login' AND created_at > ?")
        .bind(&email)
        .bind(now - chrono::Duration::minutes(10))
        .fetch_one(&app.db)
        .await
        .map(|r| r.get::<i64, _>("c"))
        .unwrap_or(0);
    if recent >= 3 {
        return render(
            &app,
            "login_code.html",
            context! { step => "request", email => email, error => Some("A code was just sent. Please wait a few minutes before requesting another.".to_string()), next => "" },
        );
    }
    if let Some(u) = user {
        let name: String = u.get::<Option<String>, _>("name").unwrap_or_else(|| "JMB member".to_string());
        let code = rand_digits(6);
        let _ = sqlx::query("UPDATE auth_codes SET used = 1 WHERE email = ? AND purpose = 'login' AND used = 0")
            .bind(&email)
            .execute(&app.db)
            .await;
        let _ = sqlx::query(
            "INSERT INTO auth_codes (email, purpose, token_hash, expires_at, created_at) VALUES (?, 'login', ?, ?, ?)",
        )
        .bind(&email)
        .bind(sha256_hex(&code))
        .bind(now + chrono::Duration::minutes(10))
        .bind(now)
        .execute(&app.db)
        .await;
        let html = email_wrap(
            "Your sign-in code",
            &format!("Hi {}, enter this code to sign in to Embayu Tickets.", name),
            &format!(r#"<div style="margin:18px 0;padding:18px;border:1px solid #d5dde3;border-radius:12px;background:#f7f9fa;text-align:center"><span style="font-family:'Courier New',monospace;font-size:34px;font-weight:700;letter-spacing:10px;color:#101820">{code}</span></div><p style="margin:0 0 14px;font-family:'Segoe UI',Arial,sans-serif;font-size:14px;color:#4c5864">The code expires in 10 minutes.</p>"#),
            None,
            "If you did not try to sign in, someone may be trying to access this account — you can ignore this email, the code cannot be used without access to this inbox.",
        );
        let plain = format!("Hi {name},\n\nYour Embayu Tickets sign-in code is: {code}\nIt expires in 10 minutes.\n\nIf you did not request this, ignore this email.");
        if let Err(e) = send_email(&email, &name, "Your Embayu Tickets sign-in code", &plain, &html).await {
            eprintln!("login code email failed: {e:#}");
        }
    }
    render(
        &app,
        "login_code.html",
        context! { step => "code", email => email, error => Option::<String>::None, next => "" },
    )
}

#[derive(Deserialize)]
struct CodeVerifyForm {
    email: String,
    code: String,
}

async fn login_code_verify(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CodeVerifyForm>,
) -> Response {
    let ip = client_ip(&headers);
    let now_i = unix_now();
    {
        let map = app.login_guard.lock().unwrap();
        if let Some(e) = map.get(&ip) {
            if e.blocked_until > now_i {
                let mins = ((e.blocked_until - now_i) / 60).max(1);
                return render(&app, "login_code.html", context! { step => "code", email => form.email.clone(), error => Some(format!("Too many attempts. Try again in {mins} minute(s).")), next => "" });
            }
        }
    }
    let email = form.email.trim().to_lowercase();
    let code = form.code.trim().to_string();
    let row = sqlx::query("SELECT id, attempts FROM auth_codes WHERE email = ? AND purpose = 'login' AND used = 0 AND expires_at > ? ORDER BY id DESC LIMIT 1")
        .bind(&email)
        .bind(now_utc())
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let ok = if let Some(r) = &row {
        let attempts: i32 = r.get("attempts");
        let cid: i64 = r.get("id");
        if code.len() == 6 && sha256_hex(&code) == sqlx::query("SELECT token_hash FROM auth_codes WHERE id = ?").bind(cid).fetch_one(&app.db).await.map(|x| x.get::<String, _>("token_hash")).unwrap_or_default() {
            let _ = sqlx::query("UPDATE auth_codes SET used = 1 WHERE id = ?").bind(cid).execute(&app.db).await;
            true
        } else {
            let _ = sqlx::query("UPDATE auth_codes SET attempts = attempts + 1 WHERE id = ?").bind(cid).execute(&app.db).await;
            if attempts + 1 >= 5 {
                let _ = sqlx::query("UPDATE auth_codes SET used = 1 WHERE id = ?").bind(cid).execute(&app.db).await;
            }
            false
        }
    } else {
        false
    };
    if !ok {
        {
            let mut map = app.login_guard.lock().unwrap();
            let e = map.entry(ip).or_insert(LoginGuard { fails: 0, first: now_i, blocked_until: 0 });
            if now_i - e.first > 900 {
                e.fails = 0;
                e.first = now_i;
                e.blocked_until = 0;
            }
            e.fails += 1;
            if e.fails >= 3 {
                e.blocked_until = now_i + 900;
            }
        }
        return render(&app, "login_code.html", context! { step => "code", email => form.email.clone(), error => Some("That code is incorrect or has expired. Request a new code if needed.".to_string()), next => "" });
    }
    app.login_guard.lock().unwrap().remove(&ip);
    let uid: i64 = sqlx::query("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_one(&app.db)
        .await
        .map(|r| r.get("id"))
        .unwrap_or(0);
    if uid == 0 {
        return Redirect::to("/login").into_response();
    }
    session_response(&app, uid, "/")
}

// ---------------- OAuth 2.1 for MCP ----------------

fn json_response(status: StatusCode, body: serde_json::Value) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], body.to_string()).into_response()
}

async fn protected_resource_metadata(State(_app): State<App>) -> Response {
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "resource": app_url(),
            "authorization_servers": [app_url()],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["tickets:read", "tickets:write"]
        }),
    )
}

async fn auth_server_metadata(State(_app): State<App>) -> Response {
    let base = app_url();
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/oauth/authorize"),
            "token_endpoint": format!("{base}/oauth/token"),
            "registration_endpoint": format!("{base}/oauth/register"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": ["tickets:read", "tickets:write"]
        }),
    )
}

async fn oauth_register(State(app): State<App>, Json(body): Json<serde_json::Value>) -> Response {
    let name = body.get("client_name").and_then(|v| v.as_str()).unwrap_or("MCP client").trim().to_string();
    let name = if name.is_empty() { "MCP client".to_string() } else { name.chars().take(160).collect() };
    let uris: Vec<String> = match body.get("redirect_uris") {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect(),
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        _ => vec![],
    };
    let uris: Vec<String> = uris.into_iter().filter(|u| u.starts_with("https://") || u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost")).collect();
    if uris.is_empty() {
        return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_redirect_uri","error_description":"redirect_uris must be https:// or http://localhost URLs"}));
    }
    let client_id = format!("mcp_{}", rand_hex(12));
    let _ = sqlx::query("INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at) VALUES (?, ?, ?, ?)")
        .bind(&client_id)
        .bind(&name)
        .bind(uris.join("\n"))
        .bind(now_utc())
        .execute(&app.db)
        .await;
    json_response(
        StatusCode::CREATED,
        serde_json::json!({
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }),
    )
}

#[derive(Deserialize)]
struct OAuthAuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    scope: Option<String>,
}

async fn current_user(app: &App, headers: &HeaderMap) -> Option<AuthUser> {
    let tok = cookie_value(headers, "tk_sess")?;
    let (uid, exp) = verify_token(&app.secret, &tok)?;
    if exp < unix_now() {
        return None;
    }
    let row = sqlx::query("SELECT email, name, is_admin FROM users WHERE id = ?")
        .bind(uid)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten()?;
    let email: String = row.get("email");
    let name: Option<String> = row.get("name");
    Some(AuthUser {
        id: uid,
        name: name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| email.split('@').next().unwrap_or("JMB member").to_string()),
        email,
        is_admin: row.get::<i8, _>("is_admin") != 0,
    })
}

async fn oauth_authorize_get(
    State(app): State<App>,
    headers: HeaderMap,
    uri: axum::extract::OriginalUri,
    Query(q): Query<OAuthAuthorizeQuery>,
) -> Response {
    if current_user(&app, &headers).await.is_none() {
        let orig = format!("{}", uri.0);
        return Redirect::to(&format!("/login?next={}", url_encode(&orig))).into_response();
    }
    let client_id = q.client_id.clone().unwrap_or_default();
    let redirect_uri = q.redirect_uri.clone().unwrap_or_default();
    let row = sqlx::query("SELECT client_name, redirect_uris FROM oauth_clients WHERE client_id = ?")
        .bind(&client_id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten();
    let Some(row) = row else {
        return (StatusCode::BAD_REQUEST, "Unknown OAuth client. Register again from your AI client.").into_response();
    };
    let uris: Vec<String> = row.get::<String, _>("redirect_uris").split('\n').map(|s| s.to_string()).collect();
    if !uris.iter().any(|u| u == &redirect_uri) {
        return (StatusCode::BAD_REQUEST, "redirect_uri does not match the registered client.").into_response();
    }
    if q.response_type.as_deref() != Some("code") {
        return (StatusCode::BAD_REQUEST, "response_type must be code").into_response();
    }
    if q.code_challenge.as_deref().unwrap_or("").is_empty() || q.code_challenge_method.as_deref() != Some("S256") {
        return (StatusCode::BAD_REQUEST, "PKCE with S256 code_challenge is required").into_response();
    }
    let scope = q.scope.clone().unwrap_or_else(|| "tickets:read tickets:write".to_string());
    render(
        &app,
        "consent.html",
        context! {
            client_name => row.get::<String, _>("client_name"),
            client_id => client_id,
            redirect_uri => redirect_uri,
            state => q.state.clone().unwrap_or_default(),
            code_challenge => q.code_challenge.clone().unwrap_or_default(),
            scope => scope,
            user_name => current_user(&app, &headers).await.map(|u| u.name).unwrap_or_default(),
        },
    )
}

#[derive(Deserialize)]
struct OAuthAuthorizeForm {
    decision: String,
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: String,
    scope: Option<String>,
}

fn with_query(base: &str, params: &[(&str, &str)]) -> String {
    let sep = if base.contains('?') { "&" } else { "?" };
    let qs: Vec<String> = params.iter().map(|(k, v)| format!("{}={}", k, url_encode(v))).collect();
    format!("{base}{sep}{}", qs.join("&"))
}

async fn oauth_authorize_post(
    State(app): State<App>,
    user: AuthUser,
    Form(form): Form<OAuthAuthorizeForm>,
) -> Response {
    let uris: Option<String> = sqlx::query("SELECT redirect_uris FROM oauth_clients WHERE client_id = ?")
        .bind(&form.client_id)
        .fetch_optional(&app.db)
        .await
        .ok()
        .flatten()
        .map(|r| r.get("redirect_uris"));
    let Some(uris) = uris else {
        return (StatusCode::BAD_REQUEST, "Unknown OAuth client").into_response();
    };
    if !uris.split('\n').any(|u| u == form.redirect_uri) {
        return (StatusCode::BAD_REQUEST, "redirect_uri mismatch").into_response();
    }
    if form.decision != "approve" {
        return Redirect::to(&with_query(&form.redirect_uri, &[("error", "access_denied"), ("state", form.state.as_deref().unwrap_or(""))])).into_response();
    }
    let code = rand_hex(24);
    let scope = form.scope.unwrap_or_else(|| "tickets:read tickets:write".to_string());
    let _ = sqlx::query(
        "INSERT INTO oauth_codes (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(sha256_hex(&code))
    .bind(&form.client_id)
    .bind(user.id)
    .bind(&form.redirect_uri)
    .bind(&scope)
    .bind(&form.code_challenge)
    .bind(now_utc() + chrono::Duration::minutes(5))
    .bind(now_utc())
    .execute(&app.db)
    .await;
    let st = form.state.unwrap_or_default();
    let target = if st.is_empty() {
        with_query(&form.redirect_uri, &[("code", &code)])
    } else {
        with_query(&form.redirect_uri, &[("code", &code), ("state", &st)])
    };
    Redirect::to(&target).into_response()
}

#[derive(Deserialize)]
struct OAuthTokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

async fn issue_oauth_tokens(app: &App, client_id: &str, user_id: i64, scope: &str) -> serde_json::Value {
    let access = rand_hex(32);
    let refresh = rand_hex(32);
    let now = now_utc();
    let _ = sqlx::query(
        "INSERT INTO oauth_tokens (token_hash, refresh_hash, client_id, user_id, scope, expires_at, refresh_expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(sha256_hex(&access))
    .bind(sha256_hex(&refresh))
    .bind(client_id)
    .bind(user_id)
    .bind(scope)
    .bind(now + chrono::Duration::hours(1))
    .bind(now + chrono::Duration::days(30))
    .bind(now)
    .execute(&app.db)
    .await;
    serde_json::json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": refresh,
        "scope": scope
    })
}

async fn oauth_token(State(app): State<App>, Form(form): Form<OAuthTokenForm>) -> Response {
    match form.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(redirect_uri), Some(client_id), Some(verifier)) = (form.code, form.redirect_uri, form.client_id, form.code_verifier) else {
                return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_request"}));
            };
            let row = sqlx::query("SELECT user_id, redirect_uri, code_challenge, scope FROM oauth_codes WHERE code_hash = ? AND used = 0 AND expires_at > ?")
                .bind(sha256_hex(&code))
                .bind(now_utc())
                .fetch_optional(&app.db)
                .await
                .ok()
                .flatten();
            let Some(row) = row else {
                return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_grant","error_description":"code invalid, used or expired"}));
            };
            let stored_redirect: String = row.get("redirect_uri");
            let challenge: String = row.get("code_challenge");
            if stored_redirect != redirect_uri {
                return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_grant","error_description":"redirect_uri mismatch"}));
            }
            let mut h = Sha256::new();
            h.update(verifier.as_bytes());
            let computed = b64_url_nopad(&h.finalize());
            if computed != challenge {
                return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_grant","error_description":"PKCE verification failed"}));
            }
            let _ = sqlx::query("UPDATE oauth_codes SET used = 1 WHERE code_hash = ?").bind(sha256_hex(&code)).execute(&app.db).await;
            let out = issue_oauth_tokens(&app, &client_id, row.get::<i64, _>("user_id"), &row.get::<String, _>("scope")).await;
            json_response(StatusCode::OK, out)
        }
        "refresh_token" => {
            let (Some(refresh), Some(client_id)) = (form.refresh_token, form.client_id) else {
                return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_request"}));
            };
            let row = sqlx::query("SELECT user_id, scope, client_id FROM oauth_tokens WHERE refresh_hash = ? AND refresh_expires_at > ?")
                .bind(sha256_hex(&refresh))
                .bind(now_utc())
                .fetch_optional(&app.db)
                .await
                .ok()
                .flatten();
            let Some(row) = row else {
                return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_grant","error_description":"refresh token invalid or expired"}));
            };
            if row.get::<String, _>("client_id") != client_id {
                return json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"invalid_grant"}));
            }
            let _ = sqlx::query("DELETE FROM oauth_tokens WHERE refresh_hash = ?").bind(sha256_hex(&refresh)).execute(&app.db).await;
            let out = issue_oauth_tokens(&app, &client_id, row.get::<i64, _>("user_id"), &row.get::<String, _>("scope")).await;
            json_response(StatusCode::OK, out)
        }
        _ => json_response(StatusCode::BAD_REQUEST, serde_json::json!({"error":"unsupported_grant_type"})),
    }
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
    let extra = context! {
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
        };
    render(
        &app,
        "account.html",
        page_ctx(&app, &user, "account", extra).await,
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
    let extra = context! {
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
        };
    render(
        &app,
        "members.html",
        page_ctx(&app, &user, "members", extra).await,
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
            closed_at DATETIME NULL,
            KEY idx_tickets_status (status),
            KEY idx_tickets_sender (sender_email),
            KEY idx_tickets_received (received_at),
            FULLTEXT KEY ft_tickets_search (subject, sender_name, sender_email)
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
        "CREATE TABLE IF NOT EXISTS auth_codes (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            email VARCHAR(255) NOT NULL,
            purpose VARCHAR(16) NOT NULL,
            token_hash CHAR(64) NOT NULL,
            attempts INT NOT NULL DEFAULT 0,
            expires_at DATETIME NOT NULL,
            used TINYINT(1) NOT NULL DEFAULT 0,
            created_at DATETIME NOT NULL,
            KEY idx_auth_email (email, purpose)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS oauth_clients (
            client_id VARCHAR(64) PRIMARY KEY,
            client_name VARCHAR(160) NOT NULL,
            redirect_uris TEXT NOT NULL,
            created_at DATETIME NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS oauth_codes (
            code_hash CHAR(64) PRIMARY KEY,
            client_id VARCHAR(64) NOT NULL,
            user_id BIGINT NOT NULL,
            redirect_uri VARCHAR(500) NOT NULL,
            scope VARCHAR(160) NOT NULL,
            code_challenge VARCHAR(128) NOT NULL,
            expires_at DATETIME NOT NULL,
            used TINYINT(1) NOT NULL DEFAULT 0,
            created_at DATETIME NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS oauth_tokens (
            token_hash CHAR(64) PRIMARY KEY,
            refresh_hash CHAR(64) NULL,
            client_id VARCHAR(64) NOT NULL,
            user_id BIGINT NOT NULL,
            scope VARCHAR(160) NOT NULL,
            expires_at DATETIME NOT NULL,
            refresh_expires_at DATETIME NULL,
            created_at DATETIME NOT NULL,
            KEY idx_oauth_refresh (refresh_hash),
            KEY idx_oauth_user (user_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS issues (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(500) NOT NULL,
            description MEDIUMTEXT NULL,
            category VARCHAR(60) NOT NULL DEFAULT 'Other',
            location VARCHAR(255) NULL,
            priority ENUM('urgent','high','normal','low') NOT NULL DEFAULT 'normal',
            status ENUM('open','in_progress','waiting','resolved','closed') NOT NULL DEFAULT 'open',
            reporter_name VARCHAR(120) NULL,
            reporter_contact VARCHAR(160) NULL,
            assignee VARCHAR(160) NULL,
            due_date DATE NULL,
            created_by_email VARCHAR(320) NULL,
            created_by_name VARCHAR(120) NULL,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            resolved_at DATETIME NULL,
            closed_at DATETIME NULL,
            KEY idx_issues_status (status),
            KEY idx_issues_priority (priority),
            KEY idx_issues_due (due_date),
            KEY idx_issues_created (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS issue_updates (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            issue_id BIGINT NOT NULL,
            author_email VARCHAR(320) NULL,
            author_name VARCHAR(120) NULL,
            kind ENUM('comment','status','edit','created') NOT NULL DEFAULT 'comment',
            body TEXT NULL,
            created_at DATETIME NOT NULL,
            KEY idx_issue_updates_issue (issue_id, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS issue_attachments (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            issue_id BIGINT NOT NULL,
            update_id BIGINT NULL,
            filename VARCHAR(255) NOT NULL,
            content_type VARCHAR(120) NOT NULL,
            size_bytes BIGINT NOT NULL,
            data LONGBLOB NOT NULL,
            created_at DATETIME NOT NULL,
            KEY idx_issue_att_issue (issue_id),
            KEY idx_issue_att_update (update_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS meetings (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(255) NOT NULL,
            kind ENUM('committee','agm','egm') NOT NULL DEFAULT 'committee',
            meeting_date DATE NOT NULL,
            meeting_time VARCHAR(20) NULL,
            location VARCHAR(255) NULL,
            status ENUM('planned','confirmed','completed','cancelled') NOT NULL DEFAULT 'planned',
            agenda MEDIUMTEXT NULL,
            attendees TEXT NULL,
            resolutions MEDIUMTEXT NULL,
            minutes MEDIUMTEXT NULL,
            created_by_email VARCHAR(320) NULL,
            created_by_name VARCHAR(120) NULL,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            KEY idx_meetings_date (meeting_date),
            KEY idx_meetings_status (status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS actions (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(500) NOT NULL,
            detail TEXT NULL,
            owner VARCHAR(160) NULL,
            priority ENUM('high','normal','low') NOT NULL DEFAULT 'normal',
            status ENUM('open','in_progress','done','cancelled') NOT NULL DEFAULT 'open',
            due_date DATE NULL,
            meeting_id BIGINT NULL,
            issue_id BIGINT NULL,
            created_by_email VARCHAR(320) NULL,
            created_by_name VARCHAR(120) NULL,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            completed_at DATETIME NULL,
            KEY idx_actions_status (status),
            KEY idx_actions_due (due_date),
            KEY idx_actions_meeting (meeting_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS compliance_items (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(255) NOT NULL,
            category ENUM('agm','audit','cob','insurance','contract','by_laws','tax','other') NOT NULL DEFAULT 'other',
            due_date DATE NOT NULL,
            recurrence ENUM('none','monthly','2months','quarterly','yearly') NOT NULL DEFAULT 'none',
            status ENUM('pending','done') NOT NULL DEFAULT 'pending',
            owner VARCHAR(160) NULL,
            notes TEXT NULL,
            created_by_email VARCHAR(320) NULL,
            created_by_name VARCHAR(120) NULL,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            completed_at DATETIME NULL,
            KEY idx_compliance_due (due_date),
            KEY idx_compliance_status (status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS documents (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(255) NOT NULL,
            category ENUM('contract','insurance','by_laws','cob','meeting','finance','handover','plan','correspondence','other') NOT NULL DEFAULT 'other',
            party VARCHAR(160) NULL,
            reference VARCHAR(160) NULL,
            doc_date DATE NULL,
            expiry_date DATE NULL,
            notes TEXT NULL,
            filename VARCHAR(255) NULL,
            content_type VARCHAR(120) NULL,
            size_bytes BIGINT NULL,
            data LONGBLOB NULL,
            uploaded_by_name VARCHAR(120) NULL,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            KEY idx_documents_category (category),
            KEY idx_documents_expiry (expiry_date)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "CREATE TABLE IF NOT EXISTS contractors (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(160) NOT NULL,
            trade VARCHAR(80) NULL,
            contact_person VARCHAR(120) NULL,
            phone VARCHAR(60) NULL,
            email VARCHAR(160) NULL,
            contract_start DATE NULL,
            contract_end DATE NULL,
            fee VARCHAR(80) NULL,
            insurance_expiry DATE NULL,
            scope TEXT NULL,
            notes TEXT NULL,
            active TINYINT(1) NOT NULL DEFAULT 1,
            created_at DATETIME NOT NULL,
            updated_at DATETIME NOT NULL,
            KEY idx_contractors_active (active),
            KEY idx_contractors_end (contract_end)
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
    for (idx_name, ddl) in [
        (
            "idx_tickets_received",
            "ALTER TABLE tickets ADD KEY idx_tickets_received (received_at)",
        ),
        (
            "ft_tickets_search",
            "ALTER TABLE tickets ADD FULLTEXT KEY ft_tickets_search (subject, sender_name, sender_email)",
        ),
    ] {
        let has_idx: i64 = sqlx::query(
            "SELECT COUNT(*) AS c FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'tickets' AND index_name = ?",
        )
        .bind(idx_name)
        .fetch_one(db)
        .await?
        .get("c");
        if has_idx == 0 {
            let _ = sqlx::query(ddl).execute(db).await;
        }
    }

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
    for (name, src) in [
        ("shell_base.html", include_str!("../templates/shell_base.html")),
        ("_topbar.html", include_str!("../templates/_topbar.html")),
        ("_sidebar.html", include_str!("../templates/_sidebar.html")),
        ("forgot.html", include_str!("../templates/forgot.html")),
        ("reset.html", include_str!("../templates/reset.html")),
        ("login_code.html", include_str!("../templates/login_code.html")),
        ("consent.html", include_str!("../templates/consent.html")),
        ("issues.html", include_str!("../templates/issues.html")),
        ("issue_new.html", include_str!("../templates/issue_new.html")),
        ("issue.html", include_str!("../templates/issue.html")),
        ("home.html", include_str!("../templates/home.html")),
        ("meetings.html", include_str!("../templates/meetings.html")),
        ("meeting.html", include_str!("../templates/meeting.html")),
        ("actions.html", include_str!("../templates/actions.html")),
        ("compliance.html", include_str!("../templates/compliance.html")),
        ("documents.html", include_str!("../templates/documents.html")),
        ("contractors.html", include_str!("../templates/contractors.html")),
        ("letters.html", include_str!("../templates/letters.html")),
        ("letter_preview.html", include_str!("../templates/letter_preview.html")),
    ] {
        env.add_template(name, src).unwrap();
    }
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
        .route("/t/{id}/merge", post(merge_ticket))
        .route("/merge-targets", get(merge_targets))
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
        .route("/mcp-info/revoke", post(mcp_revoke))
        .route("/forgot", get(forgot_get).post(forgot_post))
        .route("/reset", get(reset_get).post(reset_post))
        .route("/login-code", get(login_code_get).post(login_code_post))
        .route("/login-code/verify", post(login_code_verify))
        .route("/.well-known/oauth-protected-resource", get(protected_resource_metadata))
        .route("/.well-known/oauth-protected-resource/mcp", get(protected_resource_metadata))
        .route("/.well-known/oauth-authorization-server", get(auth_server_metadata))
        .route("/oauth/register", post(oauth_register))
        .route("/oauth/authorize", get(oauth_authorize_get).post(oauth_authorize_post))
        .route("/oauth/token", post(oauth_token))
        .route("/members", get(members_get).post(members_post))
        .route("/members/{id}/name", post(member_name))
        .route("/members/{id}/admin", post(member_admin))
        .route("/members/{id}/password", post(member_password))
        .route("/members/{id}/delete", post(member_delete))
        .route("/account", get(account_get))
        .route("/account/name", post(account_name))
        .route("/account/password", post(account_password))
        .route("/issues", get(issues_list))
        .route("/issues/new", get(issue_new_get))
        .route("/issues", post(issue_create))
        .route("/issues/{id}", get(issue_detail))
        .route("/issues/{id}/status", post(issue_status))
        .route("/issues/{id}/update", post(issue_add_update))
        .route("/issues/{id}/edit", post(issue_edit))
        .route("/issues/{id}/delete", post(issue_delete))
        .route("/issue-att/{id}", get(issue_attachment_download))
        .route("/home", get(home_dashboard))
        .route("/meetings", get(meetings_list))
        .route("/meetings", post(meeting_create))
        .route("/meetings/{id}", get(meeting_detail))
        .route("/meetings/{id}/edit", post(meeting_update))
        .route("/meetings/{id}/delete", post(meeting_delete))
        .route("/actions", get(actions_list))
        .route("/actions", post(action_create))
        .route("/actions/{id}/status", post(action_status))
        .route("/actions/{id}/edit", post(action_edit))
        .route("/actions/{id}/delete", post(action_delete))
        .route("/compliance", get(compliance_list))
        .route("/compliance", post(compliance_create))
        .route("/compliance/{id}/done", post(compliance_done))
        .route("/compliance/{id}/reopen", post(compliance_reopen))
        .route("/compliance/{id}/edit", post(compliance_edit))
        .route("/compliance/{id}/delete", post(compliance_delete))
        .route("/documents", get(documents_list).post(document_create))
        .route("/documents/{id}/file", get(document_file))
        .route("/documents/{id}/edit", post(document_edit))
        .route("/documents/{id}/delete", post(document_delete))
        .route("/contractors", get(contractors_list).post(contractor_create))
        .route("/contractors/{id}/edit", post(contractor_edit))
        .route("/contractors/{id}/delete", post(contractor_delete))
        .route("/letters", get(letters_get))
        .route("/letters/preview", post(letters_preview))
        .layer(DefaultBodyLimit::max(MAX_MESSAGE_BYTES))
        .with_state(app);

    let listener = TcpListener::bind(&bind_addr).await?;
    println!("HTTP mendengar pada {bind_addr}");
    axum::serve(listener, router).await?;
    Ok(())
}
