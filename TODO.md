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

- [x] Tests integración con auth (`auth_headers` fixture) — PENDIENTE fix #1
- [x] Rate limiting en `/auth/login` — PENDIENTE fix #2
- [x] Refresh token o TTL extendido — PENDIENTE fix #3
- [x] `NewAssetForm` llama `router.refresh()` — PENDIENTE fix #4
- [ ] Stale scan recovery (beat task)
- [ ] CVE cache en Redis
- [ ] Cookie con flag `Secure` en producción
- [ ] Engine service eliminado o documentado en compose
- [ ] Password admin con hash bcrypt
- [ ] Validación de IP objetivo (no loopback/localhost)
- [ ] Auto-refresh en `/scans`
- [ ] Página de detalle de asset con historial
- [ ] `loading.tsx` en rutas Server Component
- [ ] Cancelación de scan (API + UI)
- [ ] `docker-compose.override.yml` para dev
- [ ] Tests integración contra PostgreSQL real
- [ ] `docker-compose.prod.yml` con Traefik labels
- [ ] Resource limits en worker
- [ ] `SCAN_TIMEOUT_SECONDS` configurable
- [ ] Tests usan Alembic, no `create_all`
