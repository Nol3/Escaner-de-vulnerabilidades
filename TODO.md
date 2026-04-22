# TODO — Build definitiva y perfectamente funcional

Ordenado por impacto. Los bloqueadores impiden que el stack arranque o que las
funciones core funcionen. Resolver todos antes de llamar a esto "terminado".

---

## BLOQUEADORES DE BUILD

### 1. `backend/.env` no existe

docker-compose usa `env_file: ./backend/.env` en los servicios `backend`, `worker`
y `beat`. Sin ese archivo el stack no arranca.

**Fix:** copiar `.env.example` a `.env` y rellenar al menos:
```
SECRET_KEY=<32 chars aleatorios>
DATABASE_URL=postgresql+asyncpg://scanner:scanner@postgres:5432/scanner
```

---

### 2. Frontend Dockerfile espera `standalone` output pero Next.js no lo produce

`frontend/Dockerfile` copia `.next/standalone`:
```dockerfile
COPY --from=builder /app/.next/standalone ./
```
Pero `next.config.ts` no tiene `output: 'standalone'`. El directorio no se genera,
el COPY falla y la imagen no se construye.

**Fix:** en `next.config.ts`:
```ts
const config: NextConfig = {
  output: "standalone",
  async rewrites() { ... }
};
```

---

### 3. El worker no tiene el binario `vuln-scanner`

`tasks.py` llama:
```python
subprocess.run(["vuln-scanner", "-p", f"{port_start}-{port_end}", ...])
```
El servicio `worker` se construye desde `./backend` (imagen Python). El binario
`vuln-scanner` solo existe en el contenedor `engine`. Resultado: `FileNotFoundError`
en cada tarea de escaneo; ningun scan completa.

**Fix:** multi-stage en `backend/Dockerfile` que compila el engine y copia el binario:
```dockerfile
FROM debian:bookworm-slim AS engine-builder
RUN apt-get update && apt-get install -y gcc make && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY ../engine/src ./src
COPY ../engine/Makefile .
RUN make

FROM python:3.12-slim
COPY --from=engine-builder /build/vuln-scanner /usr/local/bin/vuln-scanner
# ... resto del Dockerfile del backend
```
Requiere ajustar el contexto de build en docker-compose para incluir ambos
directorios (`engine/` y `backend/`).

---

### 4. `network_mode: host` en el worker rompe el DNS interno de Docker

```yaml
worker:
  network_mode: host   # rompe resolucion de 'postgres' y 'redis'
```
Con host networking el worker no puede resolver los hostnames de los otros
servicios Docker. Celery no conecta al broker ni a la DB; todas las tareas fallan.

`CAP_NET_RAW` no necesita `network_mode: host`. Fix:
```yaml
worker:
  cap_add:
    - NET_RAW
    - NET_ADMIN
  # eliminar network_mode: host
```

---

### 5. `PortResultResponse` no expone `vulnerabilities` — tabla CVE siempre vacia

En `backend/app/schemas/scan.py`, `PortResultResponse` no incluye vulns:
```python
class PortResultResponse(BaseModel):
    id: int
    port: int
    state: str
    service: str
    version: str
    banner: str
    # vulnerabilities: list[VulnerabilityResponse] = []  <-- FALTA
```
`VulnerabilityResponse` ya esta definido en el mismo archivo pero nunca se usa.
El endpoint `GET /scans/{id}` devuelve puertos sin CVEs aunque esten en la DB.
La tabla del frontend siempre mostrara cero vulnerabilidades.

**Fix:**
```python
class PortResultResponse(BaseModel):
    id: int
    port: int
    state: str
    service: str
    version: str
    banner: str
    vulnerabilities: list[VulnerabilityResponse] = []

    model_config = {"from_attributes": True}
```

---

## BUGS FUNCIONALES

### 6. `ScanService.trigger_scan` pierde el `celery_task_id`

Despues de asignar el task ID no hay commit:
```python
scan_obj.celery_task_id = task.id
scan_obj.status = ScanStatus.PENDING
# falta: await self._scan_repo._db.commit()
```
El campo siempre queda vacio en la DB; no se puede rastrear la tarea Celery.

**Fix:** anadir `await self._scan_repo._db.commit()` al final de `trigger_scan`.

---

### 7. WeasyPrint falla en produccion — faltan librerias de sistema

`python:3.12-slim` no incluye Cairo, Pango ni GDK-Pixbuf. `generate_pdf()` lanza
`OSError` en runtime aunque WeasyPrint este instalado como paquete Python.

**Fix:** en `backend/Dockerfile` antes de `uv sync`:
```dockerfile
RUN apt-get update && apt-get install -y \
    libcairo2 libpango-1.0-0 libpangocairo-1.0-0 \
    libgdk-pixbuf2.0-0 libffi-dev shared-mime-info \
    && rm -rf /var/lib/apt/lists/*
```

---

### 8. `uv.lock` no existe — builds no deterministas

El Dockerfile hace `uv sync --no-dev` sin lockfile. uv resuelve dependencias de
nuevo en cada build y las versiones pueden cambiar entre entornos o deploys.

**Fix:** ejecutar `uv lock` en local una vez, commitear `uv.lock`, y en el Dockerfile:
```dockerfile
COPY pyproject.toml uv.lock ./
RUN uv sync --no-dev --frozen
```

---

### 9. `create_all` en lifespan y migraciones Alembic coexisten

`main.py` corre `Base.metadata.create_all` en el lifespan. Tambien existe la
migracion `0001_initial_schema.py`. En el primer arranque ambos crean las mismas
tablas. En migraciones futuras, Alembic y el schema real se pueden desincronizar.

**Fix:** eliminar `create_all` del lifespan y usar solo Alembic. Lanzar el
backend con migraciones previas al servidor:
```yaml
backend:
  command: >
    sh -c "uv run alembic upgrade head &&
           uv run uvicorn app.main:app --host 0.0.0.0 --port 8000"
```

---

## SEGURIDAD

### 10. Cero autenticacion en la API

Cualquiera que alcance el puerto 8000 puede crear assets, disparar escaneos contra
cualquier IP y descargar reports de cualquier scan.

La infraestructura ya existe: `app/core/security.py` tiene el helper JWT y
`config.py` tiene `secret_key`. Solo faltan:
- Endpoint `POST /auth/login` que devuelva un JWT
- `Depends(verify_token)` en los routers de assets, scans y reports

---

### 11. CORS hardcodeado a `localhost:3000`

```python
allow_origins=["http://localhost:3000"]
```
En produccion el frontend corre en otro dominio y todas las peticiones del
navegador son bloqueadas por CORS.

**Fix:** leer el origin desde config:
```python
# config.py
allowed_origins: list[str] = ["http://localhost:3000"]

# main.py
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, ...)
```

---

## MEJORAS PARA BUILD DEFINITIVA

### 12. Next.js 15: `params` en Client Components debe usar `React.use()`

`frontend/app/assets/[id]/scan/page.tsx` accede a `params.id` directamente.
Next.js 15 emite deprecation warning — en versiones futuras se rompera.

**Fix:**
```tsx
import { use } from "react";

export default function TriggerScanPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = use(params);
  const assetId = Number(id);
  // ...
}
```

---

### 13. Sin rate limiting en el endpoint de scan trigger

`POST /scans/assets/{asset_id}/scan` lanza tareas Celery sin limite. Un usuario
puede inundar la cola con miles de tareas y saturar el worker.

**Fix:** anadir `slowapi` (wrapper de limits nativo para FastAPI) con un limite
razonable por IP, ej. 10 scans/minuto.

---

### 14. Sin polling de estado en el scan detail

La pagina usa `revalidate = 10` (ISR estatico de Next.js). Si el scan esta en
`running`, el usuario tiene que refrescar manualmente para ver el resultado final.

**Fix:** en el Client Component del scan detail, hacer `fetch` al endpoint cada
5s mientras `status === "running"` usando `setInterval` + `useEffect`.

---

### 15. Tests E2E (Playwright) no implementados

`package.json` tiene `"test:e2e": "playwright test"` pero no hay directorio `e2e/`
ni tests escritos.

Flujos minimos a cubrir:
1. Crear asset -> trigger scan -> ver detalle con puertos y CVEs
2. Descargar PDF de un scan completado
3. Dashboard muestra metricas reales (no "—")

---

### 16. Sin health checks en `worker` y `beat`

docker-compose tiene healthchecks para `postgres` y `redis` pero no para `worker`
ni `beat`. Si un worker muere silenciosamente no hay sennal.

**Fix:**
```yaml
worker:
  healthcheck:
    test: ["CMD", "uv", "run", "celery", "-A", "app.workers.celery_app", "inspect", "ping"]
    interval: 30s
    timeout: 10s
    retries: 3
```

---

## CHECKLIST FINAL

- [ ] `backend/.env` creado con valores reales
- [ ] `next.config.ts` con `output: "standalone"`
- [ ] Engine binary disponible en el worker (multi-stage build)
- [ ] `network_mode: host` eliminado del worker
- [ ] `PortResultResponse` incluye `vulnerabilities`
- [ ] `trigger_scan` hace commit del `celery_task_id`
- [ ] Dockerfile backend instala librerias WeasyPrint
- [ ] `uv.lock` generado y commiteado
- [ ] Alembic como unica fuente de verdad del schema
- [ ] Autenticacion JWT implementada
- [ ] CORS configurable por variable de entorno
- [ ] `React.use(params)` en trigger scan page
- [ ] Rate limiting en endpoint de scan
- [ ] Polling de estado en scan detail
- [ ] Tests E2E escritos y pasando
- [ ] Health checks en worker y beat
