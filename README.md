# VulnScanner — Vulnerability Scanner

Authorized network assessment workbench: a raw-socket TCP scanner (C), a FastAPI/Celery backend and a Next.js dashboard that turns open ports into **explainable, prioritized CVE findings**.

> **Authorized use only.** Scan systems you own or have explicit written permission to test. The scanner performs TCP SYN discovery and banner grabbing only: it does not exploit vulnerabilities, test credentials or run denial-of-service checks. See [SECURITY.md](SECURITY.md).

![Backend CI](https://github.com/Nol3/Escaner-de-vulnerabilidades/actions/workflows/backend-ci.yml/badge.svg)
![Frontend CI](https://github.com/Nol3/Escaner-de-vulnerabilidades/actions/workflows/frontend-ci.yml/badge.svg)
![C Engine CI](https://github.com/Nol3/Escaner-de-vulnerabilidades/actions/workflows/engine-ci.yml/badge.svg)

## Features

- **TCP SYN scanning** with a raw-socket C engine (`CAP_NET_RAW`, no root required in the worker container) and bounded concurrency.
- **Banner grabbing and reverse DNS** to identify service/version evidence.
- **CPE-first CVE matching** against NVD with deterministic product/version maps, keyword-search fallback and explicit `matched_by` / `confidence` metadata.
- **Explainable priority** (0–100) combining CVSS, FIRST EPSS, CISA KEV and match confidence. The UI and PDF show *why* a CVE ranks where it does.
- **Authorized scope policy**: targets must belong to the asset CIDR and respect `ALLOW_PRIVATE_TARGETS`, `ALLOW_SPECIAL_TARGETS` and `SCAN_ALLOWED_CIDRS`.
- **Auth and RBAC**: httpOnly cookies, token-version revocation on logout, admin/operator/viewer roles, API keys, TOTP with local QR and hashed single-use backup codes.
- **Async operations**: Celery worker + beat, scheduled scans, stale-scan recovery, idempotent result persistence, Prometheus metrics.
- **Reports**: self-contained PDF (executive summary, scope, top findings, escape-safe HTML, `data:`-only resource fetcher) and formula-safe CSV.
- **Dashboard UX**: responsive portfolio-aligned dark UI, loading/empty/error states, filters, scan diff and priority explanations.

## Quick start

### Prerequisites

- Docker Desktop (or Docker Engine + Compose v2) with at least ~4 GB free
- Git and Bash (WSL/Git Bash on Windows) or PowerShell for `run.bat`
- Outbound HTTPS access for NVD, EPSS and CISA KEV (all optional at runtime; lookups fail gracefully)

### Run everything

```bash
# Linux / macOS / WSL
./run.sh

# Windows
.\run.bat
```

The launcher:

1. Creates `backend/.env` from `.env.example` (LF line endings) and generates a random `SECRET_KEY`.
2. Builds the backend/worker/beat image (C engine included, `setcap cap_net_raw+ep`) and frontend image.
3. Generates an initial admin password and stores **only its bcrypt hash** in `backend/.env`; the password is printed once at the end. Save it.
4. Starts PostgreSQL 16, Redis 7, backend (runs Alembic migrations), worker, beat and frontend.
5. Waits for `/health/live` and `http://localhost:3000` and prints URLs.

| Service | URL / port |
|---|---|
| Dashboard | http://localhost:3000 |
| API + Swagger | http://localhost:8000 · `/docs` |
| Health | `/health/live`, `/health/ready` |
| Metrics | `/metrics` (Prometheus) |
| PostgreSQL | internal compose network only |

> Port 3000 must be free. If another local service is bound there, stop it or change the mapping in `docker-compose.yml`.
> The admin password is printed only when no non-empty `ADMIN_PASSWORD_HASH` exists in `backend/.env`. If you lose it, generate a new hash with `cd backend && uv run python -m app.cli.hash_password "<new-password>"` and update `.env`.

### First scan

1. Sign in at http://localhost:3000.
2. **Assets** → add an authorized CIDR (for example your lab subnet) → **Scan now**.
3. Enter a target IP inside that CIDR, choose the port range and launch the scan.
4. Open the scan detail page: findings are ranked by priority with CVSS, EPSS, KEV and match confidence; use **Compare with a previous scan** for a diff.
5. Download PDF/CSV from a completed scan. For container smoke tests, the compose Redis service is reachable inside the compose network (e.g. port 6379 on its container IP).

## Priority model

| Factor | Weight | Source |
|---|---|---|
| CVSS base score | 50% (`cvss * 5`) | NVD metrics (v3.1 → v3.0 → v2) |
| EPSS | 20% (`epss * 20`) | FIRST EPSS API |
| CISA KEV | 25% | CISA Known Exploited Vulnerabilities feed |
| Match confidence | 5% | CPE product+version `0.95`; keyword fallback `0.55` |

Priority is `round(CVSS×5 + EPSS×20 + KEV×25 + confidence×5)`, clamped to 0–100. A CPE match for a mapped service with the exact scanned version is stronger evidence than a keyword query; the API returns `matched_by`, `confidence`, `priority` and `priority_reason`.

## Architecture

```
Browser (Next.js 15, App Router)
   │  same-origin /api rewrite, httpOnly cookies
   ▼
FastAPI (Python 3.12, async SQLAlchemy + Alembic)
   ├── PostgreSQL 16   assets, scans, vulnerabilities, users, audit log
   ├── Redis           Celery broker/results, CVE/KEV cache, optional rate-limit storage
   └── Celery worker   runs vuln-scanner (C, SYN + banner + reverse DNS)
         ├── NVD / EPSS / CISA KEV enrichment
         └── idempotent save → DONE, alerts, Prometheus metrics
Celery beat: due schedules + stale-scan recovery
```

The engine is embedded in the worker image; there is no standalone `engine` compose service. `backend/Dockerfile` builds it in a Debian stage and applies `setcap cap_net_raw+ep` so the non-root `appuser` can open raw sockets. If your runtime drops `NET_RAW` from the container bounding set, the engine returns an explicit JSON error (`error_code: 1`) instead of reporting every port as filtered.

```text
engine/src/        C scanner (main, scanner, tcp_scan, udp_unsupported, banner, dns, json_output)
engine/tests/      contract tests (invalid range, 65535 edge, capability error, UDP rejected)
backend/app/       api, core, db, domain (target_policy, priority), repositories, schemas, services, workers
backend/alembic/   migrations 0001 → 0014
frontend/app/      Next.js pages (dashboard, assets, scans, settings, login)
frontend/lib/      cookie-based API client, priority helpers
frontend/e2e/      Playwright functional + axe accessibility specs
```

## Configuration

Copy `backend/.env.example` or let the launcher create it. Key variables:

| Variable | Purpose | Default / note |
|---|---|---|
| `SECRET_KEY` | JWT signing key | Required, ≥32 chars, must not start with `change-me` |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH` | Bootstrap admin | Generate a bcrypt hash; leave plaintext `ADMIN_PASSWORD` empty |
| `COOKIE_SECURE` | `Secure` cookies | `false` locally, `true` behind HTTPS (prod compose sets it) |
| `ALLOW_PRIVATE_TARGETS` | Allow RFC1918 targets | `true` in example; set `false` for public-only deployments |
| `ALLOW_SPECIAL_TARGETS` | Loopback/link-local/reserved | `false` |
| `SCAN_ALLOWED_CIDRS` | Extra allowlist (JSON list) | `[]`; if non-empty, targets must match asset CIDR **and** one CIDR here |
| `LOGIN_RATE_LIMIT` | Login attempts per IP | `5/minute` (raise only for local e2e) |
| `RATE_LIMIT_STORAGE_URI` | slowapi storage | `memory://` single worker; `redis://redis:6379/3` multi-worker |
| `NVD_API_KEY` | NVD rate limit | Optional; recommended |
| `DISCORD_WEBHOOK_URL`, `SMTP_*`, `ALERT_EMAIL_TO` | Critical alerts | Optional |
| `DATABASE_URL`, `REDIS_URL`, `CELERY_*` | Infrastructure | Compose defaults target service names |

## API examples

The browser uses httpOnly cookies. For scripts, create an API key in the UI or log in and keep the cookie jar:

```bash
# Login (cookie jar)
curl -s -c cookies.txt -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<your-password>"}'

# Create an authorized asset
curl -s -b cookies.txt -X POST http://localhost:8000/api/v1/scans/assets \
  -H "Content-Type: application/json" \
  -d '{"subnet":"192.168.1.0/24","label":"lab"}'

# Trigger a scan inside the asset CIDR
curl -s -b cookies.txt -X POST http://localhost:8000/api/v1/scans/assets/1/scan \
  -H "Content-Type: application/json" \
  -d '{"target_ip":"192.168.1.10","port_start":1,"port_end":1024,"banner_grab":true}'

# Scan detail (includes priority + priority_reason per CVE)
curl -s -b cookies.txt http://localhost:8000/api/v1/scans/1

# Reports
curl -s -b cookies.txt -o scan-1.pdf http://localhost:8000/api/v1/reports/1/pdf
curl -s -b cookies.txt -o scan-1.csv http://localhost:8000/api/v1/reports/1/csv
```

RBAC: `viewer` is read-only; `operator` can manage assets/scans/schedules/tags/API keys; `admin` additionally manages users and can read `/api/v1/audit`. `Authorization: ApiKey <key>` is accepted for automation. UDP scanning is intentionally rejected.

## Testing and CI

```bash
# Backend — needs Docker (testcontainers PostgreSQL + Alembic)
cd backend
uv sync --extra dev
uv run ruff check .
uv run mypy app/
uv run pytest tests/ -q --cov=app --cov-fail-under=80

# C engine — Linux/WSL
cd engine && make && make test && python3 tests/test_engine.py

# Frontend unit tests + build
cd frontend
npm ci
npm test          # vitest
npx tsc --noEmit
npm run build

# Frontend E2E + axe (requires a running stack and ADMIN_PASSWORD)
ADMIN_PASSWORD="<password>" npx playwright test
```

Current local baseline: backend **170 tests / 92.05 % line coverage** (with `greenlet,thread` coverage concurrency enabled for SQLAlchemy), engine 6 contract tests + banner parser unit test, frontend 6 vitest tests + Playwright functional and axe WCAG 2.1 A/AA specs. CI runs Backend (ruff, mypy, pytest ≥80 %), Frontend (tsc, vitest, build) and Engine (make, banner parser test, contract tests).

## Limitations

- TCP SYN scan only; UDP is not supported (rejected explicitly by API, schema and engine).
- CVE matching depends on banner/version evidence and a small curated CPE product map; keyword fallback can produce false positives/negatives. Priority is triage guidance, not proof of exploitability.
- Unauthenticated network assessment: it does not log in to services, enumerate credentials, or validate exploit chains.
- Raw sockets need `CAP_NET_RAW`; without it the engine returns a visible error instead of silently marking ports filtered.
- Compose defaults are for local/lab use. For internet-facing deployments follow the checklist in [SECURITY.md](SECURITY.md) (HTTPS, secure cookies, strong DB/Redis credentials, private networking).

## License

GPL-3.0 — see [LICENSE](LICENSE).
