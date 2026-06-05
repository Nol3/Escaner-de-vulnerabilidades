# TODO — Estado post-build y mejoras pendientes

Issues ordenados por impacto. Los bloqueadores rompen funcionalidad existente
y deben resolverse antes de testear el stack completo.

---

## BLOQUEADORES

### 1. Tests de integración rompen con auth

`conftest.py` crea un `client` que llama endpoints sin token JWT.
Todos los endpoints protegidos con `Depends(verify_token)` devuelven 401.

**Fix:** añadir fixture de auth en conftest y pasar header en tests:
```python
@pytest_asyncio.fixture
async def auth_headers() -> dict[str, str]:
    from app.core.security import create_access_token
    token = create_access_token("test-admin")
    return {"Authorization": f"Bearer {token}"}

# en cada test:
resp = await client.post("/api/v1/scans/assets", ..., headers=auth_headers)
```
Afecta todos los tests en `tests/integration/test_scans_api.py`.

---

### 2. Rate limiter en login — brute force desprotegido

`POST /auth/login` no tiene `@limiter.limit(...)`. Un atacante puede
iterar contraseñas sin restricción.

**Fix:** añadir al endpoint de login:
```python
@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
async def login(request: Request, body: LoginRequest) -> TokenResponse:
```
Requiere añadir `request: Request` como primer parámetro.

---

### 3. Sin refresh token — usuario expulsado a los 15 minutos

`access_token_expire_minutes = 15`. Cuando expira, todas las peticiones
devuelven 401 y el middleware redirige a `/login`. No hay mecanismo de
renovación sin credenciales.

**Fix mínimo:** aumentar `access_token_expire_minutes` a 60 o 480 en `.env`.
**Fix completo:** endpoint `POST /auth/refresh` con refresh token de vida larga
(JWT separado con `type: "refresh"` y expiración de 7 días).

---

### 4. `NewAssetForm` no refresca la lista tras crear un asset

El componente llama `api.assets.create()` pero `assets/page.tsx` es un Server
Component. Tras la creación, la lista muestra los assets viejos hasta que el
usuario navega fuera y vuelve.

**Fix:** en `NewAssetForm.tsx`, llamar `router.refresh()` después de crear:
```tsx
const asset = await api.assets.create({ subnet, label });
router.refresh(); // fuerza al Server Component a re-fetchear
```

---

## BUGS FUNCIONALES

### 5. Scan bloqueado permanentemente si el worker muere a mitad

Si el proceso worker cae durante un scan, el registro queda en estado
`running` para siempre. No hay mecanismo de recuperación.

**Fix:** Celery beat task que detecte scans en `running` con
`started_at` más de X minutos atrás y los marque `failed`:
```python
@celery_app.task
def mark_stale_scans() -> None:
    # scans en running > 10 min → failed
```
Añadir a `beat_schedule` en `celery_app.py`.

---

### 6. NVD API sin caché — misma query por cada scan

`cve_service.py` consulta NVD por cada puerto abierto en cada scan.
Para `nginx 1.24` en 100 scans = 100 peticiones idénticas a NVD.
Con la API sin key hay rate limit de 5 req/30s.

**Fix:** caché Redis con TTL de 24h:
```python
CACHE_KEY = "nvd:{service}:{version}"
cached = await redis.get(key)
if cached:
    return json.loads(cached)
result = await query_nvd(service, version)
await redis.setex(key, 86400, json.dumps(result))
```

---

### 7. Cookie JWT sin flag `Secure` en producción

`auth.ts` establece la cookie sin `Secure`:
```typescript
document.cookie = `vuln-scanner-token=${token}; path=/; SameSite=Strict`;
```
En producción con HTTPS, los navegadores modernos (Chrome 80+) pueden
rechazar cookies `SameSite=Strict` sin `Secure` en ciertos contextos.

**Fix:**
```typescript
const secure = location.protocol === "https:" ? "; Secure" : "";
document.cookie = `vuln-scanner-token=${token}; path=/; SameSite=Strict${secure}`;
```

---

### 8. Engine service en docker-compose es redundante

El binary `vuln-scanner` ahora está embebido en el worker vía multi-stage
build. El servicio `engine` en `docker-compose.yml` no es llamado por nadie
(tasks.py llama el binary directamente como subprocess).

**Fix:** eliminar el servicio `engine` del compose, o mantenerlo
documentado explícitamente como herramienta de debug manual.

---

## SEGURIDAD

### 9. `ADMIN_PASSWORD` en plaintext en `.env`

Cualquiera con acceso al `.env` (logs, CI, etc.) ve la contraseña en claro.
`hmac.compare_digest` protege contra timing attacks pero no contra exposición.

**Fix:** almacenar hash bcrypt en `.env`:
```
ADMIN_PASSWORD_HASH=$2b$12$...
```
En `config.py`:
```python
admin_password_hash: str
```
En `auth.py` usar `verify_password(body.password, settings.admin_password_hash)`.
Generar hash inicial: `python -c "from passlib.context import CryptContext; print(CryptContext(['bcrypt']).hash('tu-password'))"`.

---

### 10. Sin validación de IP objetivo — escanear localhost posible

`ScanCreate` acepta cualquier `IPvAnyAddress` incluyendo `127.0.0.1`,
`::1`, rangos privados, etc. Un usuario autenticado puede escanear
la propia infraestructura interna (el host Docker, otros contenedores).

**Fix:** validador Pydantic en `ScanCreate`:
```python
@field_validator("target_ip")
@classmethod
def no_loopback_or_link_local(cls, v: IPvAnyAddress) -> IPvAnyAddress:
    addr = ip_address(str(v))
    if addr.is_loopback or addr.is_link_local or addr.is_multicast:
        raise ValueError("Target IP not allowed")
    return v
```
Opcionalmente comparar contra los subnets registrados como assets.

---

## UX / FRONTEND

### 11. Scans page no hace auto-refresh

`/scans` es un Server Component con `cache: "no-store"`. Si el usuario
tiene la pestaña abierta mientras un scan corre, no ve el cambio
de estado hasta que navega fuera y vuelve.

**Fix:** convertir `scans/page.tsx` a Client Component con polling
cada 10s (similar al patrón ya aplicado en `scans/[id]/page.tsx`).

---

### 12. Sin página de detalle de asset

No existe `/assets/{id}` que muestre el historial de scans de ese asset.
La única acción disponible es "Scan now →" que va directo al formulario.

**Fix:** crear `app/assets/[id]/page.tsx` con:
- Info del asset (subnet, label, fecha de creación)
- Lista de scans pasados con links a sus detalles
- Botón "Trigger new scan"

---

### 13. Sin indicador de carga en páginas de Server Components

`/assets`, `/scans` y `/` no muestran nada hasta que los datos cargan
desde el backend. Con el backend lento o caído, pantalla en blanco.

**Fix:** crear `loading.tsx` en cada directorio de ruta:
```tsx
// app/scans/loading.tsx
export default function Loading() {
  return <p className="text-gray-400 animate-pulse">Loading…</p>;
}
```

---

### 14. Sin cancelación de scans en curso

Una vez lanzado un scan, no hay forma de detenerlo desde la UI ni la API.
Si el usuario lanzó parámetros erróneos debe esperar el timeout de 300s.

**Fix:**
- Backend: `DELETE /scans/{id}` que revoke la tarea Celery y marque `failed`
- Frontend: botón "Cancel" en `scans/[id]/page.tsx` cuando status es `running`

---

## OPS / INFRAESTRUCTURA

### 15. Sin `docker-compose.override.yml` para desarrollo

El compose principal inicia el backend sin hot-reload. Desarrollar
requiere rebuild del contenedor en cada cambio.

**Fix:** `docker-compose.override.yml` montando el código y usando `--reload`:
```yaml
services:
  backend:
    volumes:
      - ./backend/app:/app/app
    command: uv run uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
  frontend:
    volumes:
      - ./frontend:/app
      - /app/node_modules
      - /app/.next
    command: npm run dev
```

---

### 16. Tests de integración usan SQLite, no PostgreSQL

`conftest.py` usa `sqlite+aiosqlite:///` que no soporta:
- `ENUM` types de SQLAlchemy (divergen entre SQLite y PG)
- Comportamiento exacto de `asyncpg`
- Las mismas migraciones Alembic

Los tests pueden pasar en SQLite y fallar en producción con Postgres.

**Fix:** usar `testcontainers-python` o una PostgreSQL de test en CI:
```python
# pyproject.toml dev deps
"testcontainers[postgres]>=4.0"

# conftest.py
from testcontainers.postgres import PostgresContainer
@pytest.fixture(scope="session")
def pg():
    with PostgresContainer("postgres:16-alpine") as pg:
        yield pg.get_connection_url().replace("psycopg2", "asyncpg")
```

---

### 17. Sin Traefik/Dokploy labels para producción

El `docker-compose.yml` no tiene labels para Traefik. Desplegar en
Dokploy requiere añadirlos manualmente cada vez.

**Fix:** crear `docker-compose.prod.yml` con labels:
```yaml
services:
  frontend:
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.scanner.rule=Host(`scanner.tu-dominio.com`)"
      - "traefik.http.routers.scanner.tls.certresolver=letsencrypt"
  backend:
    labels:
      - "traefik.enable=false"  # solo accesible internamente
```

---

### 18. Sin límites de recursos en contenedores

Sin `mem_limit` / `cpus`, el worker puede consumir todos los recursos
del host si lanza scans pesados simultáneamente.

**Fix:**
```yaml
worker:
  deploy:
    resources:
      limits:
        cpus: "2"
        memory: 512M
```

---

## MEJORAS DE CÓDIGO

### 19. `tasks.py` — timeout de scan hardcodeado a 300s

```python
proc = subprocess.run(cmd, capture_output=True, timeout=300)
```
No hay forma de configurarlo por scan ni globalmente.

**Fix:** añadir `SCAN_TIMEOUT_SECONDS: int = 300` a `config.py` y usarlo en tasks.py.

---

### 20. `conftest.py` usa `create_all` directo, no Alembic

Las tablas de test se crean con `Base.metadata.create_all`, que diverge
de las migraciones Alembic reales. Un schema cambiado en Alembic pero no
en el modelo rompe en producción sin que los tests lo detecten.

**Fix:** en `conftest.py`, correr las migraciones Alembic contra la DB de test
en lugar de `create_all`:
```python
from alembic.config import Config
from alembic import command

@pytest_asyncio.fixture(scope="session", autouse=True)
async def run_migrations():
    cfg = Config("alembic.ini")
    command.upgrade(cfg, "head")
    yield
```

---

## CHECKLIST FINAL

- [x] Tests integración con auth (`auth_headers` fixture en `conftest.py`)
- [x] Rate limiting en `/auth/login` (`5/minute`)
- [x] Refresh token completo — JWT separado `type:refresh` (7d), endpoint `POST /auth/refresh`, auto-retry en 401 en `api.ts`, `setTokens` en login page
- [x] `NewAssetForm` llama `router.refresh()`
- [x] Stale scan recovery (beat task `mark_stale_scans` cada 5 min)
- [x] CVE cache en Redis (TTL 24h, `cve_service._cache_{get,set}`)
- [x] Cookie con flag `Secure` en producción (detecta `https:`)
- [x] Engine service eliminado del compose (embebido en worker)
- [x] Password admin con hash bcrypt (`ADMIN_PASSWORD_HASH` + CLI helper)
- [x] Validación de IP objetivo — rechaza loopback/link-local/multicast/reserved
- [x] Auto-refresh en `/scans` (polling 10s, Client Component)
- [x] Página de detalle de asset con historial (`/assets/[id]`)
- [x] `loading.tsx` en `/assets`, `/scans`, `/` (dashboard)
- [x] Cancelación de scan (`DELETE /scans/{id}` + botón UI)
- [x] `docker-compose.override.yml` para dev (hot-reload backend + frontend)
- [x] Tests integración contra PostgreSQL real — `testcontainers[postgres]>=4.0` instalado; `conftest.py` usa `PostgresContainer("postgres:16-alpine")` en `pytest_sessionstart` + Alembic `upgrade head`. Requiere Docker Desktop corriendo.
- [x] `docker-compose.prod.yml` — **sin labels Traefik manuales** (Dokploy los gestiona, por regla de CLAUDE.md)
- [x] Resource limits en worker (`mem_limit: 512m`, `cpus: 2.0`) y beat (`128m` / `0.5`)
- [x] `SCAN_TIMEOUT_SECONDS` configurable (`settings.scan_timeout_seconds`)
- [x] Tests usan Alembic (`command.upgrade(cfg, "head")` en `run_migrations` fixture)

## Cleanup tasks (2026-04-24 session)

- [x] `verify_token` + `HTTPBearer` → `app/api/deps.py` (extraído de security.py)
- [x] `api.auth.login()` centraliza fetch login (login page delega a api.auth)
- [x] Auth Pydantic schemas → `app/schemas/auth.py` (LoginRequest, TokenResponse, etc.)
- [x] `conftest.py` limpio: `make_url().set()` + `pytest.StashKey` (sin module globals)

---

## Pendiente de aprobación

**V1 completo**: 20 items + 4 cleanup tasks ✅
**Audit iniciado**: 24 issues A1-A24 por revisar + 18 features F1-F18 roadmap

---

# AUDIT — Issues identificados (2026-04-24)

## CRÍTICOS — Acción inmediata

- [x] **A1. Auth endpoints sin tests** — `tests/integration/test_auth_api.py` creado con 11 casos: login válido/inválido, refresh válido/inválido/expirado/access-as-refresh, endpoint protegido sin/con token. `conftest.py` separa `client` (auth bypass) vs `anon_client` (auth real).
- [x] **A2. Bare except en ScanService.cancel_scan** — Cambiado a `except (ConnectionError, OSError, TimeoutError)` + `logger.warning` con task_id y exc details.
- [x] **A3. Health endpoint fake** — `/health/live` (sin I/O) y `/health/ready` (DB ping + Redis ping, 503 si degraded). `/health` mantenido como alias backward-compatible.
- [x] **A4. CVE service crash on NVD error** — `_fetch_nvd_with_retry()` con exponential backoff en 429/timeout/ConnectError (3 retries, 2s base). JSON parse errors también manejados.
- [x] **A5. Private IP validation** — Ya presente loopback/link-local/multicast/reserved. `is_private` NO bloqueado (scanner corporativo necesita 10.x/192.168.x). + port range validation (`port_start <= port_end`, `1..65535`).
- [x] **A6. Scan service rompe encapsulation** — Nuevo `ScanRepository.attach_task_and_mark_pending(scan_id, task_id)`. Zero `_db` direct access en service layer.

## MEJORAS — Siguiente sprint (Tier 1)

- [x] **A7. Error boundaries en frontend** — `app/error.tsx` + `app/assets/error.tsx` + `app/scans/error.tsx` con Retry + link a Dashboard.
- [x] **A8. Validación asset_id en scan trigger** — `repo.get_by_id(asset_id)` en `trigger_scan` endpoint; 404 si no existe.
- [x] **A9. API response envelope standard** — `APIResponse[T]` genérico en `schemas/response.py`; todos los endpoints v1 retornan `ok(data)`; frontend extrae `.data` en `request<T>`, `serverRequest<T>`, `loginRequest`, y `refreshAccessToken`.
- [x] **A10. Rate limiter diferenciado** — `/auth/login` 5/min, `/scans/assets/*/scan` 10/min autenticado. Ya implementado.
- [ ] **A11. Pagination cursor-based** — Offset no escalable con inserts/deletes concurrentes. Cambiar a keyset: `?last_id=123&limit=20`.
- [x] **A12. Asset metadata en API** — `AssetResponse` añade `last_scanned_at`, `latest_scan_status`, `vulnerability_count`; repo usa subquery para latest scan + vuln count; assets page muestra columnas "Last scan" y "Vulns".
- [ ] **A13. Search + filter UI** — `/scans`, `/assets` sin search, sort, filter. Agregar: `?q=subnet&severity=CRITICAL&status=running`. Frontend: Combobox + debounce.
- [x] **A14. Scan cancel race condition** — `cancel_atomic()` en repo usa `.with_for_update()`; check+mark FAILED en una transacción; revoke Celery fuera del lock.
- [ ] **A15. Structured logging + trace_id** — Logging básico, imposible correlate requests. Integrar `structlog` con `trace_id`, `user`, `scan_id` en cada log.
- [x] **A16. CVE cache timeout handling** — `cve_cache_ttl_seconds: int = 86400` en `config.py`; `_cache_set` usa `settings.cve_cache_ttl_seconds`. Error handling ya existía (`log.warning` en SETEX).
- [ ] **A17. Live scan updates (WebSocket)** — Frontend pollea cada 5s. Implementar `ws://backend/ws/scans/{id}` con fallback a polling + ETag.
- [x] **A18. Password validation strict** — `_check_password` rechaza plaintext en producción (`debug=False`); log warning + instrucción para generar hash.
- [x] **A19. Port range validation** — Completado en A5: `Field(ge=1, le=65535)` + `@model_validator` `port_start <= port_end`.
- [x] **A20. DB timestamps timezone-aware** — Todos los campos `DateTime(timezone=True)` ya en modelo. Default `datetime.now(timezone.utc)`.
- [x] **A21. CORS per-environment** — `allowed_origins: list[str]` en `settings`; `main.py` usa `settings.allowed_origins`. Ya implementado.
- [x] **A22. Asset label optional handling** — `AssetCreate.label: str | None = None`; repo convierte `None → ""`; UI muestra `label || subnet`.
- [x] **A23. Celery beat error handling** — `mark_stale_scans` usa `autoretry_for=(Exception,)`, `max_retries=3`, `default_retry_delay=60`; logger.info en éxito.
- [x] **A24. Soft-delete assets** — `is_deleted`/`deleted_at` en modelo; migración `0002`; `soft_delete()` en repo; `DELETE /assets/{id}` endpoint; `DeleteAssetButton` en frontend con confirm dialog.

---

# Features propuestas — Roadmap post-v1

Ordenadas por impacto y ajuste al stack actual (FastAPI + Celery + Next.js + Postgres + Redis + WeasyPrint).

## Alto impacto

### F1. Scans programados (recurring)
Cron por asset: "escanea esta subnet cada 24h a las 3am". Extiende `celery_app.beat_schedule` con tareas dinámicas desde DB. Modelo nuevo `ScanSchedule(asset_id, cron_expr, enabled)`. Endpoint `POST /assets/{id}/schedule`, UI en detalle de asset.

### F2. Notificaciones email/webhook en CVE crítico
Tras cada scan, Celery task `notify_critical_findings` que:
- Email vía `aiosmtplib` con plantilla Jinja si hay CVE `CRITICAL` (CVSS ≥ 9.0)
- POST JSON a webhook URL configurable (Slack/Discord/Teams compatible)
- Dedup: no renotificar si la misma CVE+asset ya se notificó en las últimas 24h (Redis set)

### F3. Export PDF/CSV de reports
`reports.py` + WeasyPrint ya existen. Completar:
- `GET /scans/{id}/report.pdf` — ejecutivo + técnico
- `GET /scans/{id}/report.csv` — plano para BI/Excel
- Plantilla HTML con logo, portada, tabla CVE, gráfico de severidad

### F4. Diff entre scans
`GET /assets/{id}/scans/diff?from={scan_a}&to={scan_b}` → devuelve:
- `new_vulnerabilities[]` — aparecidas en `to`
- `resolved_vulnerabilities[]` — solo en `from`
- `new_ports[]`, `closed_ports[]`
UI: nueva pestaña "Changes" en detalle de asset con vista lado a lado.

### F5. Enrichment con EPSS + CISA KEV
Prioriza por probabilidad real de explotación, no solo CVSS:
- **EPSS** (FIRST.org): probabilidad 0–1 de que la CVE sea explotada en 30 días
- **CISA KEV** (Known Exploited Vulnerabilities): boolean, CVE ya activamente explotada
Cache Redis 24h (mismo patrón que `cve_service`). Badge rojo "KEV" en la UI.

### F6. Asset discovery (network sweep)
Nuevo endpoint `POST /assets/{id}/discover` que lanza Celery task con `nmap -sn` sobre la subnet. Crea sub-assets tipo `host` bajo la subnet (nuevo campo `parent_asset_id`). Botón "Discover hosts" en detalle de asset.

### F7. Tags y filtros en assets
Tabla `tags(id, name, color)` + `asset_tags(asset_id, tag_id)` M:N. Facet UI con filtrado en listado de assets. Ejemplo: `env:prod`, `owner:infra`, `pci`.

## Medio impacto

### F8. Webhooks salientes configurables
Tabla `webhooks(url, events[], secret)`. Eventos: `scan.completed`, `scan.failed`, `vulnerability.critical`. Firma HMAC-SHA256 en header `X-Signature`. UI admin para gestionar.

### F9. API keys para integraciones
Además de JWT user, soporte `X-API-Key` con scope limitado (solo lectura o disparar scans). Tabla `api_keys(key_hash, name, scopes[], last_used_at)`. Útil para CI/CD y scripts.

### F10. Audit log
Tabla `audit_events(user, action, resource, timestamp, ip, metadata)`. Middleware FastAPI que registra mutaciones (`POST`/`PUT`/`DELETE`). Vista `/admin/audit` paginada.

### F11. Dashboard con tendencia histórica
Gráfico `recharts` en `/` con:
- CVE críticas por semana (últimas 12)
- Assets scanneados por día
- Top 10 CVEs por frecuencia en el estate

### F12. Bulk asset import (CSV / CIDR list)
`POST /assets/bulk` acepta CSV con columnas `subnet,label,tags`. UI con drag-and-drop en `/assets`.

### F13. RBAC multi-usuario
Hoy solo admin único. Roles: `admin` (todo), `operator` (scan + read), `viewer` (read-only). Tabla `users` con `role` enum. JWT lleva el rol en claim. Decorador `@requires_role("admin")` en endpoints sensibles.

### F14. MFA TOTP para admin
`pyotp` + QR en `/settings/mfa`. Flag `mfa_enabled` en user, verificación post-login vía `POST /auth/mfa/verify`.

## Ops / Observabilidad

### F15. Prometheus `/metrics`
`prometheus-fastapi-instrumentator`. Métricas clave: request latency, scan duration, CVE lookups, queue depth Celery.

### F16. Structured logging JSON
`structlog` con formatter JSON. Logs con `trace_id`, `user_id`, `scan_id`. Compatible con Loki/Datadog.

### F17. Healthchecks separados
- `GET /health/live` — proceso arriba (sin tocar DB/Redis)
- `GET /health/ready` — DB + Redis reachable, migraciones al día
Usados por Kubernetes/Dokploy probes.

### F18. Rate limit global configurable por endpoint
Centralizar límites en `settings` (`config.py`) en vez de hardcoded en decoradores. Permite ajuste por entorno sin redeploy.

