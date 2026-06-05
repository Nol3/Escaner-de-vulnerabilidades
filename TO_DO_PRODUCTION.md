# TO_DO — Ruta a Producción (Vulnerability Scanner)

**Última actualización**: 2026-05-11  
**Estado**: Bloques 1-2 COMPLETADOS ✅ | Bloque 3 COMPLETADO ✅ | Pendiente: hardening pre-deploy

---

## ✅ BLOQUE 1: CRÍTICOS — COMPLETADO (12/12)

| Item | Estado |
|------|--------|
| A1 Tests auth endpoints | ✅ Arreglado hoy — hash + envelope correcto |
| A2 Bare except cancel_scan | ✅ |
| A3 Health endpoints live/ready | ✅ |
| A4 NVD API retry + circuit break | ✅ |
| A5 Repo abstraction | ✅ cancel_atomic, update_status_and_task_id |
| A6 IP privadas validation | ✅ @field_validator en ScanCreate |
| A14 Race condition cancel | ✅ SELECT FOR UPDATE |
| A18 Password startup check | ✅ lifespan() valida |
| A19 Port range validation | ✅ @model_validator |
| A20 DB timestamps timezone | ✅ DateTime(timezone=True) |
| A21 CORS config-driven | ✅ settings.allowed_origins |
| A22 Asset label opcional | ✅ str \| None = None |

---

## ✅ BLOQUE 2: MEJORAS — COMPLETADO (12/12)

| Item | Estado |
|------|--------|
| A7 Error boundaries frontend | ✅ Next.js error.tsx en app/, assets/, scans/ |
| A8 Asset FK validation | ✅ 404 antes de crear scan |
| A9 Response envelope | ✅ APIResponse[T] en todos los endpoints |
| A10 Rate limiting | ✅ 5/min login, 10/min scan, 30/min refresh |
| A11 Keyset pagination | ✅ Implementado hoy — GET /scans?cursor=&limit= |
| A12 Asset detail enriquecido | ✅ last_scanned_at, latest_scan_status, vuln_count |
| A13 Search + filter | ✅ GET /scans?status=&target_ip= \| GET /assets?q=&label= |
| A15 Structured logging | ✅ structlog con trace_id en cada request |
| A16 CVE cache TTL config | ✅ settings.cve_cache_ttl_seconds |
| A17 WebSocket live updates | ✅ /ws/scans/{id} — status_changed + completed events |
| A23 Celery retry logic | ✅ autoretry_for + max_retries=2 |
| A24 Soft delete assets | ✅ repo.soft_delete() + migración 0002 |

---

## 🚀 BLOQUE 3: FEATURES POST-V1

### ✅ Implementados hoy (Tier 1-2)

| Feature | Estado |
|---------|--------|
| F16 Audit log | ✅ `audit_logs` table + repo + GET /api/v1/audit — auto-loguea create_asset, trigger_scan |
| F19 Prometheus /metrics | ✅ scans_total, active_scans, cves_found_total, http_request_duration |

### ❌ Tier 2: Medium Impact (3-5 días)

- [x] **F6. Multi-user auth con roles** ✅
  - Tabla `users` + enum `userrole` — migración 0004
  - `UserRepository` con find, create, update_role, deactivate
  - `CurrentUser` dataclass + `get_current_user` + `require_role(*roles)` dep
  - Login desde DB con fallback a settings admin
  - Bootstrap admin en lifespan si tabla vacía
  - `GET/POST/PUT/DELETE /api/v1/users` — admin only
  - 12 unit tests en `tests/unit/test_role_auth.py`

- [x] **F7. Asset tags** ✅
  - Tablas `tags` + `asset_tags` — migración 0005
  - `TagRepository` con bulk fetch `get_tags_by_assets`/`get_asset_ids_by_tags`
  - `GET/POST/DELETE /api/v1/tags` + `POST/DELETE /assets/{id}/tags`
  - `GET /assets?tags=prod,pci` via `allowed_ids` pre-filter
  - `AssetResponse.tags: list[str]` — 9 unit tests

- [x] **F8. Bulk asset import (CSV)** ✅
  - `POST /assets/bulk` acepta UploadFile CSV
  - `_parse_csv_rows()` — helper puro con validación por fila
  - Response con `created` y `errors` por fila (BulkImportResult)
  - 8 unit tests en `test_bulk_import.py`

- [x] **F9. Recurring scans** ✅
  - Tabla `scan_schedules` con `interval_hours` + `next_run_at` — migración 0006
  - `ScheduleRepository`: `get_due()`, `update_next_run()`, `toggle_active()`
  - Celery task `run_scheduled_scans` — each minute via beat
  - `GET/POST/DELETE/PUT /api/v1/schedules` + toggle endpoint
  - 9 unit tests en `test_schedules.py`

- [x] **F10. Email/Webhook alerts CVE** ✅
  - `_filter_new_critical_cves()` compara vs scan anterior del mismo asset
  - Solo alerta por CVEs CRITICAL no vistos en el scan previo (anti-fatiga)
  - Discord webhook + SMTP email
  - `scan_repo.get_previous_critical_cve_ids()` — query prev DONE scan
  - 15 unit tests en `tests/unit/test_notifications.py`

### ❌ Tier 3: Polish & Ops (5+ días)

- [x] **F11. PDF/CSV export** — `GET /scans/{id}/report?format=pdf|csv`
- [x] **F12. Scan diff** — `GET /scans/{id1}/diff/{id2}`
- [x] **F13. EPSS + CISA KEV enrichment** — API externa
- [x] **F14. Asset discovery automático** — `POST /assets/discover?network=10.0.0.0/24`
- [x] **F15. API keys** — tabla + `POST /api-keys` + Bearer auth alternativo
- [x] **F17. Dashboard charts** — `GET /dashboard/stats` + Chart.js frontend
- [x] **F18. MFA TOTP** — `pyotp` + `POST /auth/totp/setup`

---

---

## ⚠️ BLOQUE 4: HARDENING REAL ANTES DE DEPLOY

Cosas encontradas en el audit de 2026-05-11 que **no están hechas** y bloquean o degradan producción.

### 🔴 Críticos (no deployar sin esto)

| # | Item | Estado | Detalle |
|---|------|--------|---------|
| H1 | **README.md tiene merge conflict** | ✅ | Resuelto — título conflicto eliminado, queda `# Vulnerability Scanner` |
| H2 | **Security headers ausentes** | ✅ | Añadidos en `trace_middleware`: `X-Content-Type-Options`, `X-Frame-Options`, `CSP`, `Referrer-Policy`, `HSTS` (prod) |
| H3 | **Contenedores corren como root** | ✅ | Ambos Dockerfiles tienen `USER appuser` (grupo no-root creado en build) |
| H4 | **Backend sin healthcheck en Docker** | ✅ | `docker-compose.yml` backend tiene `healthcheck` con `python -c urllib.request.urlopen(health/live)` |
| H5 | **JWT en localStorage / cookie sin httpOnly** | ✅ | `login`/`refresh`/`logout` emiten `Set-Cookie httpOnly;Secure;SameSite=strict`; `deps.py` lee cookie como fallback del Bearer |

### 🟡 Importantes (hacerlo antes de abrir al público)

| # | Item | Estado | Detalle |
|---|------|--------|---------|
| H6 | **Sin E2E tests (Playwright)** | ✅ | `frontend/e2e/flows.spec.ts` ya existía con 4 suites: Auth, Assets, Scan flow, PDF report |
| H7 | **TOTP sin backup codes** | ✅ | Migración 0011, `TotpBackupCode` model, `TotpBackupCodeRepository`, `/totp/setup` genera 8 códigos; login acepta `backup_code` field |
| H8 | **Rate limiting en endpoints TOTP** | ✅ | Ya implementado con `@limiter.limit("5/minute")` (setup) y `@limiter.limit("10/minute")` (verify/disable) |
| H9 | **API keys sin expiración** | ✅ | Migración 0010, `ApiKey.expires_at` + `is_valid` property, `find_by_raw` rechaza claves expiradas |
| H10 | **Sin rotación de logs** | ✅ | Todos los servicios en `docker-compose.yml` tienen `logging.driver: json-file` con `max-size: 50m, max-file: 3` |
| H11 | **Redis sin persistencia** | ✅ | Redis en `docker-compose.yml` tiene `command: redis-server --appendonly yes --appendfsync everysec` + volumen `redis_data` |

### 🟢 Mejoras (post-deploy)

| # | Item | Estado | Detalle |
|---|------|--------|---------|
| H12 | **Sin Grafana / alertas Prometheus** | ❌ | `/metrics` expone datos pero nadie los lee. Añadir Grafana + dashboard + alertas para CPU, cola Celery, error rate |
| H13 | **Sin load testing** | ❌ | No hay benchmark de cuántos scans concurrentes aguanta el stack. Usar `locust` o `k6` antes de abrir |
| H14 | **DB connection pool sin tunear** | ❌ | SQLAlchemy usa `pool_size=5` por defecto. Con 4 workers Celery + uvicorn puede quedarse corto bajo carga |
| H15 | **Sin proceso de rotación de SECRET_KEY** | ❌ | Si se rota `SECRET_KEY` todos los JWT activos invalidan instantáneamente. Documentar procedimiento |

### Checklist H1–H11

- [x] H1 — Resuelto merge conflict en README.md
- [x] H2 — Security headers añadidos en `trace_middleware` de `app/main.py`
- [x] H3 — `USER appuser` añadido en ambos Dockerfiles
- [x] H4 — `healthcheck` añadido al servicio `backend` en `docker-compose.yml`
- [x] H5 — `Set-Cookie httpOnly` en login/refresh/logout; `deps.py` lee cookie como fallback
- [x] H6 — E2E tests ya existían en `frontend/e2e/flows.spec.ts`
- [x] H7 — Backup codes TOTP: migración 0011, modelo, `TotpBackupCodeRepository`, auth endpoint actualizado
- [x] H8 — Rate limiting TOTP ya implementado vía `@limiter.limit`
- [x] H9 — `expires_at` + `is_valid` en `ApiKey`, migración 0010, repo enforced
- [x] H10 — Log rotation añadida a todos los servicios en `docker-compose.yml`
- [x] H11 — Redis AOF activado (`--appendonly yes --appendfsync everysec`)

---

## 📋 CAMBIOS SESIÓN 2026-05-10

### Nuevos archivos
- `app/core/logging.py` — configure_logging() con structlog + JSON renderer en prod
- `app/core/metrics.py` — counters/gauges Prometheus: scans_total, active_scans, cves_found_total, http_request_duration
- `app/repositories/audit_repo.py` — AuditRepository: log(), get_recent(), get_by_resource()
- `app/api/v1/endpoints/audit.py` — GET /api/v1/audit, GET /api/v1/audit/{resource}/{id}
- `alembic/versions/0003_add_audit_logs.py` — tabla audit_logs con índices

### Archivos modificados
| Archivo | Cambio |
|---------|--------|
| `tests/conftest.py` | ADMIN_PASSWORD_HASH bcrypt en test setup + fixture test_admin_password |
| `tests/integration/test_auth_api.py` | Fix envelope assertions + password determinístico |
| `app/repositories/scan_repo.py` | get_all_with_meta(q, label) + get_all keyset + filtros |
| `app/schemas/response.py` | ResponseMeta.next_cursor |
| `app/services/scan_service.py` | list_scans keyset, limpieza imports no usados |
| `app/api/v1/endpoints/scans.py` | GET /scans cursor+filtros, GET /assets q+label, audit logging |
| `app/api/v1/__init__.py` | Registra audit router |
| `app/main.py` | structlog + trace_id middleware + /metrics + WebSocket /ws/scans/{id} |
| `app/workers/tasks.py` | structlog + métricas Prometheus en cada estado |
| `app/db/models/scan.py` | Clase AuditLog |
| `app/api/v1/endpoints/auth.py` | structlog |

### Nuevas dependencias
- `structlog==25.5.0`
- `prometheus-client==0.25.0`

---

## 🔄 PARA PRODUCCIÓN AHORA

```bash
# 1. Ejecutar migración
cd backend && uv run alembic upgrade head

# 2. Correr tests
uv run pytest tests/ -v --cov=app --cov-report=term-missing

# 3. Build y deploy
docker-compose -f docker-compose.prod.yml build
docker-compose -f docker-compose.prod.yml up -d

# 4. Verificar health
curl http://localhost:8000/health/ready
curl http://localhost:8000/metrics
```

## 📊 MÉTRICAS DE ÉXITO

- [x] Bloque 1: 12/12 críticos ✅
- [x] Bloque 2: 12/12 mejoras ✅
- [x] F16 Audit log ✅
- [x] F19 Prometheus metrics ✅
- [x] Tier 2 features (F6-F10) ✅
- [x] Tier 3 features (F11-F18) ✅ — todos completados
- [x] Tests: 108 unit tests pasan (NO_DOCKER=1); 7 de test_scan_repo requieren Docker
- [x] Next.js actualizado a 15.5.18 (CVE críticos corregidos)
- [x] Frontend: build limpio, /settings con TOTP, login con MFA
- [ ] Migración 0009 ejecutada en staging (alembic upgrade head)
- [ ] Uptime 99.5% staging por 1 semana
