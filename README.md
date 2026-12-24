# RateGuard

Full-stack, production-ready distributed API rate limiter built with **Node.js**, **Express**, **Redis 7 (atomic Lua scripts)**, **PostgreSQL** (`pg` + idempotent migrations), a built-in **Web Control Plane Dashboard**, **Prometheus monitoring**, **Docker Compose**, and **GitHub Actions CI**.

## Features

- **3 Atomic Redis Lua Algorithms** (Redis server `TIME` prevents multi-instance clock skew):
  - `fixed-window` — Fixed Window Counter
  - `sliding-window` — Weighted two-bucket Sliding Window Counter (reduces boundary bursts in O(1) memory)
  - `token-bucket` — Smooth Token Bucket with configurable burst capacity and refill rate
- **Full-Stack Web Control Plane (`/` or `/dashboard`)**:
  - Live health pills, KPI cards, algorithm breakdown bars, and recent decision feed
  - Built-in public probe (`GET /api/limited`) right on the Overview tab
  - Interactive **Redis Lua Simulator** (concurrent or sequential bursts with per-request latency)
  - Policies CRUD (`fixed-window`, `sliding-window`, `token-bucket`, fail mode)
  - API Keys management (one-time secret reveal modal; stores **only** SHA-256 / HMAC-SHA256 hashes)
  - Per-route dynamic rules (`GET`/`POST`/`*` + prefix wildcards like `/api/v1/*`)
  - Admin audit log view
  - Zero-dependency, XSS-safe, CSP-strict (`script-src 'self'`), key stored in `sessionStorage` only
- **Precedence Order**: `API Key Policy` → `Matching Route Rule` (lowest priority number first) → `Default Config`
- **Resilience & Failure Policy**:
  - `disableOfflineQueue: true` (fails fast in milliseconds during Redis outages instead of hanging)
  - Per-command timeouts and bounded exponential backoff reconnect with jitter
  - Explicit `RATE_LIMIT_FAIL_MODE=closed` (`503`) or `open` (allow with `X-RateLimit-Status: degraded`)
- **PostgreSQL Persistence & Migrations**:
  - `pg` driver installed and wired in [policyStore.js](src/repositories/policyStore.js)
  - Idempotent SQL migrations (`migrations/001_init.sql`, `migrations/002_route_rules_and_audit.sql`)
  - Run manually via `npm run migrate` or automatically with `AUTO_MIGRATE=true`
  - Gracefully falls back to an in-memory store when `DATABASE_URL` is unset
- **Observability & Security**:
  - Structured JSON logging with automatic redaction of keys, tokens, and authorization headers
  - Request correlation IDs (`X-Request-Id`)
  - Prometheus metrics (`GET /metrics`) + ready-to-use `monitoring/prometheus.yml` & `monitoring/alerts.yml`
  - Liveness (`/health`, `/livez`) and readiness (`/readyz`, `/redis-health`) probes
  - Safe `TRUST_PROXY` validation (rejects `true`), allowlist-only CORS, body limits, strict API CSP (`default-src 'none'`), and graceful `SIGTERM`/`SIGINT` shutdown
- **Containers, Load Testing & CI**:
  - Hardened multi-stage `Dockerfile` (non-root user, healthcheck)
  - `docker-compose.yml` with optional `postgres` and `monitoring` (Prometheus) profiles
  - Built-in load tester (`npm run loadtest`) reporting RPS and p50/p95/p99 latency
  - GitHub Actions CI running syntax checks, tests, live Redis 7 Lua tests, and Docker build

## Quick Start

### Option 1: Full Stack with Docker Compose (Recommended)

```bash
cp .env.example .env
# Optionally set ADMIN_API_KEY (min 16 chars) and API_KEY_PEPPER in .env
docker compose --profile postgres --profile monitoring up --build -d
```

- Dashboard: http://localhost:3000
- Prometheus: http://localhost:9090

For Redis + API only (in-memory policies):

```bash
docker compose up --build -d
```

### Option 2: Local Node.js Development

```bash
cp .env.example .env
docker compose up -d redis
npm ci
npm run dev
```

With PostgreSQL locally:

```bash
npm run migrate
AUTO_MIGRATE=true npm run dev
```

## API Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/`, `/dashboard` | Public | Full-stack web control plane |
| `GET` | `/health`, `/livez` | Public | Liveness probe |
| `GET` | `/readyz`, `/redis-health` | Public | Readiness probe (Redis + optional Postgres) |
| `GET` | `/metrics` | Optional `METRICS_AUTH_TOKEN` | Prometheus metrics |
| `GET` | `/api/limited` | Optional API key | Rate-limited endpoint (API key > route rule > default) |
| `GET`, `POST` | `/api/v1/resource` | Optional API key | Rate-limited resource returning matched rule & policy |
| `GET` | `/api/v1/status` | Required API key | Authenticated client & active policy info |
| `GET` | `/api/v1/admin/overview` | `ADMIN_API_KEY` | Live KPI snapshot, decision feed, counts, recent audit |
| `GET`/`POST`/`PATCH`/`DELETE` | `/api/v1/admin/policies` | `ADMIN_API_KEY` | Manage rate-limit policies |
| `GET`/`POST`/`DELETE` | `/api/v1/admin/keys` | `ADMIN_API_KEY` | Issue (one-time secret) and revoke API keys |
| `GET`/`POST`/`DELETE` | `/api/v1/admin/rules` | `ADMIN_API_KEY` | Manage per-method/path route rules |
| `GET` | `/api/v1/admin/audit` | `ADMIN_API_KEY` | View administrative audit logs |
| `POST` | `/api/v1/admin/simulate` | `ADMIN_API_KEY` | Run live atomic Redis simulations |

> `/api/v1/admin/*` returns `404` when `ADMIN_API_KEY` is not set.

## Testing & Load Testing

```bash
npm run check       # Syntax check all source, UI, and script files
npm test            # Unit, HTTP integration, dashboard, rules, and migration tests
npm run test:live   # Live Redis Lua atomicity tests (auto-skips if Redis is offline)
npm run loadtest    # Run concurrent HTTP load test against localhost:3000/api/limited
```

Custom load test target:

```bash
node scripts/loadtest.js --url http://localhost:3000/api/v1/resource --requests 200 --concurrency 20
```

## Production Checklist

- Terminate TLS at your reverse proxy/ingress and set `TRUST_PROXY` to the exact hop count or proxy CIDRs.
- Use managed Redis with TLS (`rediss://`) and auth enabled.
- Provide strong `ADMIN_API_KEY`, `API_KEY_PEPPER`, `METRICS_AUTH_TOKEN`, and `DATABASE_URL` via your secrets manager.
- Enable `AUTO_MIGRATE=true` (or run `npm run migrate` as a release job) with PostgreSQL for shared multi-replica keys, policies, rules, and audit logs.
- Scrape `/metrics` using `monitoring/prometheus.yml` and wire alerts from `monitoring/alerts.yml`.
