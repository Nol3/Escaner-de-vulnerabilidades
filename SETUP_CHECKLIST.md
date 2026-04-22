# Setup & Execution Checklist

Complete guide to verify and run the vulnerability scanner.

## Quick Start (5 minutes)

### 1. Start Services
```bash
cd "Proyectos/1. Escaner de vulnerabilidades/Escaner"

# Windows (PowerShell)
.\run.bat

# macOS/Linux
chmod +x run.sh && ./run.sh
```

### 2. Verify
```bash
# All services running?
docker-compose ps

# Backend OK?
curl http://localhost:8000/health

# Frontend OK?
curl http://localhost:3000
```

### 3. Test API
```bash
# Create asset
curl -X POST http://localhost:8000/api/v1/scans/assets \
  -H "Content-Type: application/json" \
  -d '{"subnet":"192.168.1.0/24"}'

# List assets
curl http://localhost:8000/api/v1/scans/assets

# List scans
curl http://localhost:8000/api/v1/scans

# Risk summary
curl http://localhost:8000/api/v1/scans/dashboard/risk
```

### 4. Open Browser
- Frontend: http://localhost:3000
- API Docs: http://localhost:8000/docs

## Services Status

| Service | Port | URL | Status |
|---------|------|-----|--------|
| Frontend | 3000 | http://localhost:3000 | Docker |
| Backend | 8000 | http://localhost:8000 | Docker |
| API Docs | 8000 | http://localhost:8000/docs | Auto |
| PostgreSQL | 5432 | localhost:5432 | Docker |
| Redis | 6379 | localhost:6379 | Docker |
| Celery Worker | — | — | Docker |
| Celery Beat | — | — | Docker |

## Files Created

✅ Backend:
- `backend/app/schemas/__init__.py` (fix import error)
- `backend/alembic.ini` (migration config)
- `backend/alembic/env.py` (migration environment)
- `backend/alembic/versions/0001_initial_schema.py` (initial migration)

✅ Repository & Service:
- `ScanRepository.get_all()` (added to scan_repo.py)
- `ScanService.list_scans()` (added to scan_service.py)
- `GET /v1/scans` endpoint (added to scans.py)

✅ Frontend:
- `frontend/app/scans/page.tsx` (scans list page)
- `api.scans.list()` (added to lib/api.ts)

✅ CI/CD:
- `.github/workflows/backend-ci.yml`
- `.github/workflows/frontend-ci.yml`
- `.github/workflows/engine-ci.yml`

✅ Scripts:
- `run.sh` (Unix startup script)
- `run.bat` (Windows startup script)
- `Makefile` (common tasks)
- `README.md` (full documentation)

✅ Apr 22 fixes:
- `scan_repo.save_results()` — now persists Vulnerability rows (was silently dropping CVEs)
- `frontend/app/assets/[id]/scan/page.tsx` — trigger scan form (was a dead link)
- `frontend/app/scans/[id]/page.tsx` — CVE table + PDF download button added
- `frontend/lib/api.ts` — Vulnerability interface + PortResult.vulnerabilities field
- `backend/app/workers/tasks.py` — email alerts via SMTP (alongside Discord)
- `cve-mapper/cve_mapper.py` — standalone CLI tool (single/batch NVD lookup)
- `backend/.env.example` — environment template

## Troubleshooting

### Services won't start
```bash
docker-compose down -v
./run.sh  # or run.bat
```

### Backend errors
```bash
docker-compose logs backend
docker-compose exec backend uv run alembic upgrade head
```

### Database issues
```bash
psql postgresql://scanner:scanner@localhost:5432/scanner
\dt  # List tables
\q   # Quit
```

### Tests failing
```bash
docker-compose exec backend uv run pytest tests/ -vv --cov=app
```

## Common Commands

```bash
# Logs
docker-compose logs -f backend
docker-compose logs -f worker
docker-compose logs -f postgres

# Management
docker-compose ps           # Status
docker-compose stop         # Stop
docker-compose down         # Stop + cleanup
docker-compose down -v      # Full cleanup

# Development
docker-compose exec backend uv run pytest tests/ -v
docker-compose exec backend uv run alembic upgrade head
docker-compose exec backend uv run ruff check .
docker-compose exec backend uv run mypy app/
```

## Success Checklist

- [ ] `./run.sh` or `.\run.bat` completes without errors
- [ ] All 7 services shown as "Up" in `docker-compose ps`
- [ ] `curl http://localhost:8000/health` returns `{"status":"ok"}`
- [ ] `curl http://localhost:3000` returns HTML with "VulnScanner"
- [ ] `curl http://localhost:8000/api/v1/scans/assets` returns `[]`
- [ ] Frontend loads on http://localhost:3000
- [ ] Can create asset: POST /api/v1/scans/assets
- [ ] Can view asset: GET /api/v1/scans/assets
- [ ] Can list scans: GET /api/v1/scans
- [ ] Can get risk summary: GET /api/v1/scans/dashboard/risk
- [ ] Backend tests pass: `docker-compose exec backend uv run pytest tests/`
- [ ] GitHub Actions workflows pass (check Actions tab)

## Next Steps

1. Update `backend/.env` with your NVD_API_KEY from https://nvd.nist.gov/developers/request-an-api-key
2. (Optional) Add DISCORD_WEBHOOK_URL for CVE alerts
3. Try creating an asset and triggering a scan
4. Download PDF report when scan completes
5. Deploy to production using docker-compose or Kubernetes

---

**Status:** ✅ Ready for use  
**Last Updated:** April 21, 2026
