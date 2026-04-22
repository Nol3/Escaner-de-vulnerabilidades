<<<<<<< HEAD
# Vulnerability Scanner
=======
# Escáner de Vulnerabilidades 
>>>>>>> ceecea96106fa6c2083f9121965705c9fc29b862

Enterprise-grade network vulnerability scanner combining raw socket C engine, Python async backend, and Next.js dashboard.

## Features

- **TCP SYN Stealth Scanning** — Raw socket implementation (SOCK_RAW) for accurate port detection
- **UDP Port Scanning** — ICMP-based port unreachable detection
- **Banner Grabbing** — Service version identification (SSH, HTTP, etc.)
- **Reverse DNS** — Hostname resolution within scanned subnets
- **CVE Enrichment** — Automatic NVD API integration for vulnerability matching
- **Asset Management** — Define trusted subnets and target ranges
- **Async Scanning** — Celery task queue for concurrent scan execution
- **PDF Reports** — Professional vulnerability reports with severity scoring
- **Discord Alerts** — Real-time notifications on critical findings
- **Risk Dashboard** — At-a-glance security posture visualization

## Quick Start

### Prerequisites

- Docker Desktop 4.0+ (or Docker + Compose on Linux)
- Git, curl
- Internet access (for NVD API)

### Run Everything

```bash
# Windows (PowerShell)
.\run.bat

# macOS/Linux
chmod +x run.sh && ./run.sh
```

The script will:
- ✅ Verify Docker installation
- ✅ Build all Docker images
- ✅ Start 7 services (backend, frontend, worker, beat, postgres, redis, engine)
- ✅ Run database migrations
- ✅ Health check everything
- ✅ Print access URLs

**Access:**
- 🌐 Frontend: http://localhost:3000
- 🔌 API: http://localhost:8000 (docs at /docs)
- 💾 Database: localhost:5432 (user: scanner, password: scanner)

## First Scan

1. Open http://localhost:3000
2. **Assets** → **Create Asset** (e.g., `192.168.1.0/24`)
3. Click **Trigger Scan**
4. View progress in **Scans** page
5. Download PDF report when `status === "done"`

## Configuration

### NVD API (Optional but Recommended)

```bash
# Get free key from https://nvd.nist.gov/developers/request-an-api-key
# Edit backend/.env
NVD_API_KEY=your-api-key-here

# Restart backend
docker-compose restart backend
```

### Environment

Copy `backend/.env.example` to `backend/.env` and customize:
```env
SECRET_KEY=your-32-char-min-secret
DATABASE_URL=postgresql+asyncpg://scanner:scanner@postgres:5432/scanner
REDIS_URL=redis://redis:6379/0
CELERY_BROKER_URL=redis://redis:6379/1
NVD_API_KEY=                    # Optional
DISCORD_WEBHOOK_URL=            # Optional
```

## API Examples

```bash
# Create asset
curl -X POST http://localhost:8000/api/v1/scans/assets \
  -H "Content-Type: application/json" \
  -d '{"subnet":"192.168.1.0/24","label":"Office"}'

# Trigger scan
curl -X POST http://localhost:8000/api/v1/scans/assets/1/scan \
  -H "Content-Type: application/json" \
  -d '{"target_ip":"192.168.1.100","port_start":1,"port_end":1024}'

# Get scan
curl http://localhost:8000/api/v1/scans/1

# Risk summary
curl http://localhost:8000/api/v1/scans/dashboard/risk

# Download PDF
curl -O http://localhost:8000/api/v1/reports/1/pdf
```

## Common Tasks

```bash
# View logs
docker-compose logs -f backend          # FastAPI
docker-compose logs -f worker           # Celery worker
docker-compose logs -f postgres         # Database

# Database access
psql postgresql://scanner:scanner@localhost:5432/scanner

# Run migrations
docker-compose exec backend uv run alembic upgrade head

# Run tests
docker-compose exec backend uv run pytest tests/ --cov=app

# Stop all
docker-compose down                     # Keep volumes
docker-compose down -v                  # Remove everything
```

## Architecture

```
Frontend (Next.js 3000)
    ↓
Backend API (FastAPI 8000)
    ├─ PostgreSQL (scan results, vulns)
    ├─ Redis (task queue, cache)
    └─ Celery Worker (async scans)
        └─ C Engine (port scanning)
```

## Known Limitations

### Docker Desktop (macOS/Windows)

The C engine uses `network_mode: host`, which doesn't work in Docker Desktop. Workaround:

```bash
# Build C engine natively
cd engine && make
./scanner 192.168.1.100 1 1024
```

Kubernetes requires `CAP_NET_RAW` capability.

## Development

### Project Structure

```
.
├── engine/                  # C scanner (raw sockets)
├── backend/                 # FastAPI + SQLAlchemy
│   ├── app/
│   │   ├── api/            # Routers
│   │   ├── services/       # Business logic
│   │   ├── repositories/   # DB layer
│   │   └── workers/        # Celery tasks
│   └── tests/              # Unit + integration
├── frontend/               # Next.js dashboard
│   ├── app/                # Pages
│   └── lib/                # API client
└── docker-compose.yml      # Orchestration
```

### Running Tests

```bash
# Backend
cd backend && uv run pytest tests/ -v --cov=app --cov-fail-under=80

# Frontend (if tests added)
cd frontend && npm test
```

### CI/CD

GitHub Actions runs automatically:
- Backend: lint + mypy + pytest (80% coverage)
- Frontend: tsc + build
- Engine: make + verify binary

## Troubleshooting

### Backend won't start
```bash
docker-compose logs backend
docker-compose exec backend uv run alembic upgrade head
```

### Frontend blank
```bash
curl http://localhost:8000/health
docker-compose logs frontend
```

### No scans appearing
```bash
docker-compose logs worker
docker-compose logs engine
```

## License

Copyright © 2026. All rights reserved.

**Last Updated:** April 21, 2026
