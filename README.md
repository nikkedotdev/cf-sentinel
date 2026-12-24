# cf-sentinel

Account-wide Cloudflare security monitoring and active defense Telegram bot, running serverless on Cloudflare Workers with zero runtime dependencies.

Monitor every active domain (zone) and every Cloudflare Worker in your Cloudflare account automatically, receive real-time attack and cost-spike alerts in Telegram, and mitigate incidents in two taps with **Under Attack Mode** and **Top Attacking IP blocking**.

## Features

- **Automatic Account Discovery** — Monitors all active domains and all Cloudflare Workers under your account without maintaining a manual list.
- **Two-Layer Detection**:
  - **Real-Time Push** (`/webhook/cloudflare`) — Relays native Cloudflare Notifications (HTTP DDoS, SSL status, Usage-based Billing) to Telegram in seconds.
  - **5-Minute Patrol** (Cron Trigger) — Queries Cloudflare's Free-plan compatible GraphQL Analytics API (`httpRequestsAdaptiveGroups`, `firewallEventsAdaptive`, `workersInvocationsAdaptive`) for traffic surges, 5xx spikes, WAF bursts, Worker error storms, and UTC daily Worker quota warnings.
- **Active Defense from Telegram**:
  - One-click **Under Attack Mode** toggle that remembers and restores each zone's prior `security_level`.
  - One-click **Block Top Attacking IP** (IPv4 and IPv6 via Zone IP Access Rules) with one-click **Unblock** undo.
  - **Two-step confirmation** backed by single-use, 10-minute TTL KV tokens for every state-changing action.
- **Alert Hygiene** — Per-resource KV cooldown deduplication with automatic **2x escalation bypass** so growing attacks are never silenced.
- **Zero Observability Log Cost** — Disables Worker Observability logs by default (`observability.enabled = false`) and uses free GraphQL Analytics instead of GB-billed log ingestion.

## Architecture

```mermaid
flowchart LR
    CFN["Cloudflare Notifications<br/>(DDoS / SSL / Billing)"] -- "POST /webhook/cloudflare<br/>(cf-webhook-auth)" --> W["cf-sentinel Worker"]
    CRON["Cron Trigger<br/>(every 5 min)"] --> W
    W -- "GraphQL Analytics<br/>& Zones/Workers API" --> CFAPI["Cloudflare API"]
    W <--> KV["SENTINEL_KV<br/>(Cooldowns, Action Tokens,<br/>Saved Security Levels)"]
    W -- "Alerts & Inline Controls" --> TG["Telegram Bot"]
    TG -- "POST /webhook/telegram<br/>(Secret Token + User Allowlist)" --> W
    W -- "Under Attack Toggle<br/>& IP Access Rules" --> CFAPI
```

> [!IMPORTANT]
> Deploy `cf-sentinel` on a dedicated `*.workers.dev` URL or isolated monitoring subdomain rather than behind a production domain you expect to be targeted by DDoS.

## Telegram Commands

| Command | Description |
| :--- | :--- |
| `/status` | 1-hour overview of all active domains and Workers, UTC daily Worker quota, and quick Under Attack / Top IPs buttons. |
| `/check` | Run an immediate 5-minute anomaly patrol across all domains and Workers. |
| `/top <domain>` | Inspect Top 5 attacking IPs and paths (1-hour WAF events) with one-click block buttons. |
| `/help` | Display command reference. |

## Getting Started

### Prerequisites

- A Cloudflare account (Free or Paid plan)
- A Telegram bot token from [@BotFather](https://t.me/BotFather) and your numeric Telegram user/chat ID
- Node.js 22+ and pnpm 10+ (for local development)

### 1. Create a Scoped Cloudflare API Token

Create a custom API Token in **Cloudflare Dashboard → My Profile → API Tokens** with the minimum required permissions:

| Scope | Permission | Access | Purpose |
| :--- | :--- | :--- | :--- |
| Account | Account Analytics | Read | Query `workersInvocationsAdaptive` |
| Account | Workers Scripts | Read | List all Workers for `/status` |
| Account | Access: Apps and Policies | Read | *(Optional)* Auto-detect Cloudflare Access-protected hostnames for alert triage |
| Zone | Zone | Read | Auto-discover all active domains |
| Zone | Analytics | Read | Query HTTP & Firewall GraphQL metrics |
| Zone | Zone Settings | Edit | Toggle `security_level` (Under Attack Mode) |
| Zone | Firewall Services | Edit | Create/delete IP Access Rules (Block/Unblock IP) |

> [!TIP]
> If you prefer read-only monitoring first, omit **Zone Settings:Edit** and **Firewall Services:Edit**. Alerts and `/status` will work without write permissions.

### 2. Create a KV Namespace

```bash
pnpm dlx wrangler kv namespace create SENTINEL_KV
```

Note the returned KV namespace `id`. Never commit your real namespace ID or secrets to a public repository.

### 3. Configure GitHub Actions Secrets (CI/CD)

The repository ships with two GitHub Actions workflows:

- **CI** (`.github/workflows/ci.yml`): Runs lint, typecheck, unit tests, and `wrangler deploy --dry-run` on pull requests. Pure documentation PRs (`**/*.md`, `docs/**`, `LICENSE`) are skipped automatically.
- **Deploy** (`.github/workflows/deploy.yml`): Deploys to Cloudflare Workers on push to `main` (or manual dispatch), injecting `SENTINEL_KV` from secrets at deploy time.

Add these **Repository Secrets** in GitHub (**Settings → Secrets and variables → Actions**):

| GitHub Secret | Description |
| :--- | :--- |
| `CLOUDFLARE_API_TOKEN` | Token with Workers Scripts:Edit permission for Wrangler deployment |
| `CLOUDFLARE_ACCOUNT_ID` | Your Cloudflare Account ID |
| `CF_SENTINEL_KV_ID` | KV Namespace ID created in Step 2 |

### 4. Set Runtime Worker Secrets

Upload runtime secrets directly to Cloudflare Workers (one-time setup):

```bash
pnpm dlx wrangler secret put CLOUDFLARE_ACCOUNT_ID
pnpm dlx wrangler secret put CLOUDFLARE_API_TOKEN
pnpm dlx wrangler secret put TELEGRAM_BOT_TOKEN
pnpm dlx wrangler secret put TELEGRAM_CHAT_ID
pnpm dlx wrangler secret put ALLOWED_TELEGRAM_USER_IDS
pnpm dlx wrangler secret put TELEGRAM_WEBHOOK_SECRET
pnpm dlx wrangler secret put CF_WEBHOOK_SECRET
```

> [!WARNING]
> Both webhooks and the Telegram user allowlist are **fail-closed**. If `ALLOWED_TELEGRAM_USER_IDS`, `TELEGRAM_WEBHOOK_SECRET`, or `CF_WEBHOOK_SECRET` is empty, requests are rejected.

### 5. Register Telegram & Cloudflare Webhooks

**Telegram Bot Webhook:**

```bash
curl -X POST "https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://<your-worker-url>/webhook/telegram",
    "secret_token": "<TELEGRAM_WEBHOOK_SECRET>"
  }'
```

**Cloudflare Notifications Webhook:**

1. Open **Cloudflare Dashboard → Notifications → Destinations → Webhooks → Create**.
2. Set **URL** to `https://<your-worker-url>/webhook/cloudflare`.
3. Set **Secret** to `<CF_WEBHOOK_SECRET>` (Cloudflare sends this in the `cf-webhook-auth` header).
4. Attach this webhook to **HTTP DDoS Attack Alerts**, **Universal SSL**, and **Usage-based Billing** policies.

## Configuration

Thresholds are configured via `[vars]` in `wrangler.jsonc`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ZONE_REQ_THRESHOLD` | `1000` | Alert when a domain exceeds this many requests in 5 minutes |
| `ZONE_5XX_THRESHOLD` | `50` | Alert when a domain returns this many 5xx responses in 5 minutes |
| `ZONE_WAF_THRESHOLD` | `50` | Alert when a domain logs this many WAF/firewall events in 5 minutes |
| `WORKER_REQ_THRESHOLD` | `2000` | Alert when a single Worker exceeds this many requests in 5 minutes |
| `WORKER_ERROR_THRESHOLD` | `20` | Alert when a single Worker logs this many errors in 5 minutes |
| `WORKER_DAILY_QUOTA_WARN` | `80000` | Alert when account UTC daily Worker requests reach this threshold |
| `ALERT_COOLDOWN_SECONDS` | `900` | Cooldown window (seconds) before repeating an alert (bypassed at 2x surge) |
| `IGNORE_WORKER_NAMES` | `cf-sentinel` | Comma-separated Worker names excluded from self-alerting |
| `ACCESS_PROTECTED_HOSTS` | *(unset)* | Optional comma-separated Access-protected hostnames (e.g. `app.example.com,*.internal.example.com`) used as fallback when the API token lacks `Access: Apps and Policies: Read`. Set via `wrangler secret put ACCESS_PROTECTED_HOSTS` to keep private hostnames out of git. |

## Local Development

```bash
cp .dev.vars.example .dev.vars
# Fill in your local secrets in .dev.vars
pnpm install
pnpm run check   # lint + typecheck + vitest + wrangler dry-run
pnpm run dev     # start local Wrangler dev server
```

> [!NOTE]
> All unit tests in `test/sentinel.test.ts` run offline against in-memory mocks for Cloudflare API, Telegram API, and KV — no live credentials are required.

### Scheduled patrol heartbeat

Patrols and alerts still run every five minutes. Only the runs scheduled at :00, :15,
:30 and :45 UTC update the heartbeat. Manual checks and the two intervening patrols
do not affect the statistics. Their failures may not appear in the samples.

Each quarter-hour sample updates one rolling KV snapshot (96 writes per normal day).
`/status` reports the last successful sample in UTC and up to 96 samples over 24 hours.
A reported patrol error or exception counts as failed. An absent sample counts as
missing after five minutes. An incident detected by a working patrol is not a failure.
The window starts with the first new sample. Old five-minute counts are not mixed in.

`/health/cron` returns 200 for a successful sample less than 20 minutes old
(15 minutes plus five minutes for execution and KV propagation), otherwise 503.
During migration it can use the previous last-success timestamp. KV is eventually
consistent, so concurrent retries can race. No external monitoring is required.
