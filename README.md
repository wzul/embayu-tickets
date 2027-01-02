# Embayu Tickets

Self-hosted email tracking and ticketing for a Joint Management Body (JMB) — built for
**JMB Pangsapuri Embun Bayu** and released as open source.

Residents email the management mailbox. Gmail forwards incoming mail to a dedicated tracker
address, and the management office CCs that address on every reply. Embayu Tickets receives
both, matches each reply to the original email, and shows at a glance which resident emails are
still waiting, how long they have waited, and how fast replies go out.

## Features

- **Three-pane inbox** (filters, conversation list, reading pane) with full-text search, date
  filters, tags and statuses: Waiting / Replied / Closed.
- **Automatic reply tracking** — replies from the management mailbox (CC to tracker) are matched
  by `In-Reply-To` / `References`, or by subject + recipient, and the ticket becomes `Replied`
  with response time recorded.
- **Overdue flag in business days** — skips weekends and Malaysian federal + Selangor public
  holidays (2026–2027 incl. replacement days); configurable threshold.
- **Attachments** — files in resident emails and replies are stored with the ticket and
  downloadable from the reading pane (up to 25 MB per file — matching Gmail's attachment limit; up to 50 MB per incoming message).
- **Thread-aware replies & merging** — replies/follow-ups from residents join their existing ticket by
  `In-Reply-To`/`References` or sender + subject; a reply sent from the office or a JMB member
  account marks the ticket Replied. Repeated reports can be merged into one ticket ("Merge
  duplicate") from the reader or via MCP `merge_tickets` — messages, comments, attachments and
  tags move to the target and an audit comment records it.
- **Quoted replies are trimmed automatically.** Gmail (`On … wrote:`), Malay (`Pada … menulis:`),
-  Outlook (`From:/Sent:/To:` header blocks, `-----Original Message-----`) and `>` quote blocks are
-  hidden from the message body; the original stays one tap away under "Show quoted text (N lines)".
-  Only the fresh reply is used in the UI and MCP responses; raw email is still stored in the database.
- **Merge picker built for scale:** the reader's ⋯ menu searches duplicates live via
  `GET /merge-targets?q=…&exclude=<id>` — at most 8 results, same-sender duplicates ranked first,
  backed by a MySQL FULLTEXT index on subject/sender name/sender email plus `#id` lookup. Merging
  runs in a single SQL transaction. Benchmarked with 100,000 tickets: ~0.05–0.13 s per search.
- **JMB comments** — every member has their own login, can comment on any ticket and sees all
  other members' comments. Admins add members from the Members page.
- **Live updates over WebSocket** — new mail, replies, comments, tags and status changes push
  to every open browser immediately; no refresh needed.
- **Daily AI summary** — a plain-English digest generated from the day's real tickets through an
  OpenAI-compatible endpoint (e.g. a local router serving DeepSeek/other models).
- **Monthly report** — volumes, reply rate, average reply time, breakdown by tag and by day,
  with CSV export.
- **MCP server with OAuth 2.1** — `/mcp` exposes the ticket system to any MCP-capable AI assistant;
  clients self-register (dynamic client registration) and members approve access in the browser
  with PKCE — no API keys to copy. Includes protected-resource & authorization-server metadata,
  access/refresh tokens and a connected-apps list with revoke.
- **Password reset & email sign-in codes** — `/forgot` sends a 30-minute reset link; `/login-code`
  sends a 6-digit one-time code (10 minutes). Both use the built-in mailer.
- **Material-style navigation drawer** — hamburger app bar toggles a left navigation drawer
  (icons, active pill, counts) on every page; state persists in localStorage. On phones the drawer
  slides over the content with a scrim.
- **Live search** — debounced search-as-you-type updates only the list pane.
- **STARTTLS inbound mail** — built-in SMTP server with opportunistic TLS (self-signed
  certificate), accepting mail only for the configured tracker address.
- **Single Rust binary** — axum + sqlx (MySQL) + minijinja templates; no JavaScript framework,
  no build toolchain for the frontend.

## Architecture

```
Resident ──▶ moembayu@gmail.com ──(Gmail forward)──▶ tracker@ticket.embayu.com.my
                                                              │  SMTP :25 (STARTTLS)
Management office replies from moembayu@gmail.com             ▼
with CC to tracker@ ────────────────────────────────▶  Embayu Tickets (Rust)
                                                      │  parse MIME, thread, store
                                                      ▼
                                                    MySQL
                                                      │
Browser (WebSocket live) / AI assistants (MCP) ◀──────┘
```

## Quick start

1. **DNS** — point the tracker domain at your server:
   - `A  <domain>            → <server-ip>` (or a Cloudflare Tunnel CNAME for the UI)
   - `MX <domain>            → mx.<domain>` with `A mx.<domain> → <server-ip>` (DNS-only)
   - `TXT <domain>           "v=spf1 -all"`

2. **Database** — create a MySQL 8 database and a dedicated user:

   ```sql
   CREATE DATABASE embayu_ticket CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   CREATE USER 'embayu_ticket'@'%' IDENTIFIED BY 'change-me';
   GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX ON embayu_ticket.* TO 'embayu_ticket'@'%';
   ```

   Tables are created automatically at startup.

3. **Environment** — copy `.env.example` to `.env` and fill in (see below).

4. **Run** — `docker compose up -d --build` (add `--profile tunnel` for the Cloudflare Tunnel
   sidecar). The first visit to `/setup` creates the admin account.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | yes | `mysql://user:pass@host:3306/embayu_ticket` |
| `SESSION_SECRET` | yes | HMAC secret for session cookies (long random hex) |
| `OWN_ADDRESS` | yes | Tracker address, e.g. `tracker@ticket.example.com` |
| `OFFICE_ADDRESS` | yes | Management mailbox, e.g. `moembayu@gmail.com` |
| `OVERDUE_BUSINESS_DAYS` | no | Business days before a waiting ticket is overdue (default `2`) |
| `ROUTER_URL` | no | OpenAI-compatible chat completions URL for the AI digest |
| `ROUTER_KEY` | no | Bearer token for that endpoint |
| `ROUTER_MODEL` | no | Model name (e.g. `deepseek-v4.1-flash`) |
| `SMTP_HOST` / `SMTP_PORT` | for login emails | SMTP relay for reset links and sign-in codes |
| `SMTP_USER` / `SMTP_PASS` | for login emails | SMTP credentials |
| `MAIL_FROM` | no | Sender, e.g. `Embayu Condominium <no-reply@embayu.com.my>` |
| `APP_URL` | no | Public base URL used in links and OAuth metadata (default `https://ticket.embayu.com.my`) |
| `BIND_ADDR` / `SMTP_BIND` | no | Listen addresses (default `0.0.0.0:8080` / `0.0.0.0:2525`) |
| `COOKIE_SECURE` | no | `1` (default) sets the `Secure` cookie flag; `0` for plain HTTP dev |

## Connecting the mailbox

- **Gmail (moembayu@gmail.com)**
  1. Settings → Forwarding and POP/IMAP → add `tracker@<domain>` as a forwarding address and
     confirm it (the confirmation email arrives at the tracker address and the portal shows
     the link at the top of the inbox).
  2. Forward a copy of all incoming mail to it.
- **Management office**: reply from the same Gmail account and **CC the tracker address**.
  The portal matches the reply and marks the ticket `Replied`.

## Accounts & sign-in

- Users can reset their own password at `/forgot` or sign in with a one-time code at `/login-code`
  (requires the SMTP variables above).
- Login attempts are rate-limited per client IP (3 failures → 15-minute lock).

## Users & comments

This portal is private to the JMB — there is **no public sign-up**. Accounts are only for JMB
committee members:

- The first account created at `/setup` is the admin.
- The admin adds JMB committee accounts at `/members` (name, email, password). Every committee
  member sees all tickets and can post comments; comments show the author's name, email and time.
- Comments are stored in `ticket_notes`; MCP-posted comments appear as "AI assistant".

## MCP server (OAuth 2.1)

The portal serves a stateless JSON-RPC 2.0 MCP endpoint at `/mcp` using the MCP authorization
flow:

- `/.well-known/oauth-protected-resource` — protected resource metadata
- `/.well-known/oauth-authorization-server` — authorization server metadata
- `POST /oauth/register` — dynamic client registration (RFC 7591, public clients)
- `GET/POST /oauth/authorize` — browser consent (requires portal login; PKCE S256 mandatory)
- `POST /oauth/token` — authorization_code + refresh_token grants

Add `https://<domain>/mcp` in Claude, ChatGPT desktop, Cursor or any MCP client: it registers
itself, opens the portal for the member to sign in and approve, and receives short-lived tokens
(1 hour, refreshed automatically). The `/mcp-info` page shows the connector URL, instructions
and a list of connected apps with a disconnect button. Tools: `list_tickets`, `get_ticket`,
`add_note`, `set_ticket_status`, `add_tag`, `daily_summary`, `monthly_report`.

## Public holidays

Overdue counting skips weekends plus Malaysian federal and Selangor state holidays. The list
lives in `HOLIDAYS_MY_SGR` in `src/main.rs` (2026–2027, including replacement days) — extend
it each year from the official calendar.

## Development

```bash
cargo run            # needs the environment variables above
docker compose up -d --build
```

The binary serves HTTP (axum) and SMTP (tokio) in the same process. Source layout:

- `src/main.rs` — HTTP handlers, SMTP server (STARTTLS), MIME parsing, WebSocket, MCP server
- `templates/` — minijinja HTML pages (inbox, daily summary, monthly report, members, MCP)
- `static/style.css` — plain CSS
- `docker-compose.yml`, `Dockerfile`, `cloudflared/config.example.yml` — deployment

## License

MIT — see [LICENSE](LICENSE).


## Issue tracker

Besides email tickets, the portal tracks maintenance/safety issues logged from WhatsApp,
walk-ins or phone calls (e.g. an uncovered pool suction port).

- **New issue** (`/issues/new`): title, category, location, priority (Urgent/High/Normal/Low),
  reporter name + contact, assignee (JMB member or contractor), target date, description and up
  to 10 photos/PDFs (25 MB each). Attach "after" photos from the issue page.
- **Workflow:** Open → In progress → Waiting → Resolved → Closed, with an audit timeline of
  status changes, edits and comments/photos.
- **Overdue:** target date in the past while still Open/In progress/Waiting flags the issue and
  rolls up into the sidebar count, Daily summary and Monthly report.
- **Search/filters:** status tabs (All/Open/In progress/Waiting/Overdue/Resolved/Closed),
  priority filter, top-bar live search.
- **MCP tools:** `list_issues`, `get_issue`, `create_issue`, `update_issue`, `add_issue_update`;
  `daily_summary` / `monthly_report` now include issue stats.
- **Security:** login required for all issue pages and `/issue-att/{id}`; only images (non-SVG)
  and PDFs are accepted and served with `X-Content-Type-Options: nosniff`; delete is admin-only.


## JMB Workspace — Phase 1 & 2

Beyond mail and issues, the app is the JMB committee workspace:

- **Dashboard** (`/home`): counts, next meeting, due/overdue actions, compliance deadlines,
  urgent issues, documents expiring and contractor contracts/insurance expiring.
- **Meetings** (`/meetings`): committee/AGM/EGM, agenda, attendees, resolutions, minutes, status;
  action items per meeting.
- **Actions** (`/actions`): owners, priority, due date, status; linked to meetings; filters and
  "My actions".
- **Compliance calendar** (`/compliance`): statutory/operational deadlines with recurrence
  (recurring items auto-advance when marked done) and overdue tracking.
- **Documents** (`/documents`): metadata + PDF/Office/image/zip uploads (max 25 MB, auth-only
  download), categories, expiry/renewal date warnings (60 days).
- **Contractors** (`/contractors`): directory, contract start/end, fee, insurance expiry,
  active flag, >12-month contract warning (s21(3) SMA 2013).
- **Letters & notices** (`/letters`): BM templates (committee/AGM/EGM notice, arrears reminder,
  by-law enforcement, circular), JMB letterhead and printable/Save-as-PDF preview.
