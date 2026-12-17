<!-- BORRADOR DE PUBLICACIÓN: no sustituir el README actual hasta cerrar las Fases 0–4 del plan (docs/auditoria-2026-12-17.md). Las cifras y badges solo deben publicarse tras verificar CI y un clon limpio. -->

# Escáner de Vulnerabilidades

**Exposición de red con motor C propio, priorización CVE explicable y reportes con evidencia.**

[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](backend/pyproject.toml)
[![Next.js 15](https://img.shields.io/badge/frontend-Next.js%2015-black.svg)](frontend/)
[![Backend CI](https://github.com/Nol3/Escaner-de-vulnerabilidades/actions/workflows/backend-ci.yml/badge.svg)](https://github.com/Nol3/Escaner-de-vulnerabilidades/actions)
[![Engine CI](https://github.com/Nol3/Escaner-de-vulnerabilidades/actions/workflows/engine-ci.yml/badge.svg)](https://github.com/Nol3/Escaner-de-vulnerabilidades/actions)

> **Uso autorizado.** Escanea únicamente equipos y redes propios o para los que tengas autorización escrita. El escáner está pensado para auditoría defensiva, laboratorio y concienciación; no incluye explotación ni evasión.

## Qué es

Una plataforma self-hosted de **evaluación de exposición de red**:

- Descubre puertos TCP con un motor **C** de sockets raw (SYN) y identifica servicios a partir de banner/versión.
- Gestiona **activos** por CIDR, etiquetas, escaneos programados y un historial por activo con *diff* entre scans.
- Enriquece los hallazgos contra **NVD** y los prioriza combinando **CVSS, EPSS y CISA KEV** con un motivo visible: por qué este CVE primero.
- Genera **informes PDF/CSV** con alcance, fecha, severidad y evidencia técnica, y ofrece un dashboard Next.js.
- Aplica **alcance autorizado** (`TargetPolicy`), RBAC (`admin`/`operator`/`viewer`), auditoría y límites de tasa.

## Qué no es

- No es un sustituto de Nessus, Qualys o OpenVAS: no aspira a su catálogo de plugins ni a escaneo autenticado multi-OS.
- No es un framework de explotación ni un servicio de pentesting online.
- No promete “sigilo absoluto”: un SYN scan requiere `CAP_NET_RAW` y deja tráfico visible en la red.

## Estado

Proyecto en **estabilización**. La arquitectura y las capacidades base están construidas; la publicación como proyecto estrella del portfolio se hará cuando el plan P0 esté cerrado y CI esté verde. El roadmap activo vive en [`docs/auditoria-2026-12-17.md`](docs/auditoria-2026-12-17.md).

## Arquitectura

```
Frontend Next.js (3000)
        │  /api/* (rewrite same-origin)
        ▼
FastAPI async (8000) ──► PostgreSQL (activos, scans, hallazgos, auditoría)
        │
        ├──► Redis (broker Celery, caché NVD/EPSS/KEV)
        ▼
Celery worker + beat ──► motor C `vuln-scanner` (CAP_NET_RAW)
```

- **Backend:** FastAPI, SQLAlchemy async, Alembic, Pydantic v2, Celery, structlog, Prometheus.
- **Frontend:** Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS v4, Recharts.
- **Motor:** C sin dependencias externas; JSON versionado; falla de forma visible si no puede abrir sockets raw.

## Inicio rápido

Requisitos: Docker Desktop (Windows/macOS) o Docker Engine + Compose (Linux), y Git.

```bash
git clone https://github.com/Nol3/Escaner-de-vulnerabilidades.git
cd Escaner-de-vulnerabilidades

# Linux/macOS
chmod +x run.sh && ./run.sh

# Windows (PowerShell o CMD)
run.bat
```

El script crea `backend/.env` con secretos aleatorios y credenciales de administrador iniciales, construye las imágenes, levanta los servicios, aplica migraciones y espera a que `/health/ready` responda.

- Dashboard: <http://localhost:3000>
- API y `/docs`: <http://localhost:8000> (en producción, docs desactivadas o protegidas)
- Salud: `GET /health/live`, `GET /health/ready`

> Cambia la contraseña de administrador en el primer arranque y no reutilices los valores de `.env.example`.

## Configuración

Copia `backend/.env.example` a `backend/.env` solo si prefieres configurar a mano.

| Variable | Descripción |
|---|---|
| `SECRET_KEY` | Secreto de firma JWT; ≥32 caracteres aleatorios y obligatorio |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH` | Administrador inicial; el hash se genera con `python -m app.cli.hash_password` |
| `DATABASE_URL` | `postgresql+asyncpg://…` |
| `REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND` | Redis y colas |
| `ALLOW_PRIVATE_TARGETS` | Permite objetivos RFC1918 (el caso de uso de laboratorio) |
| `SCAN_ALLOWED_CIDRS` | Allowlist JSON de redes autorizadas; vacío = sin restricción adicional |
| `NVD_API_KEY` | Opcional; sube el límite de la API de NVD |
| `DISCORD_WEBHOOK_URL`, `SMTP_*`, `ALERT_EMAIL_TO` | Alertas de CVEs críticos nuevos |
| `SCAN_TIMEOUT_SECONDS`, `STALE_SCAN_MINUTES` | Límites del worker |

## Uso

```bash
# 1. Crear un activo autorizado
curl -X POST http://localhost:8000/api/v1/scans/assets \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"subnet":"192.168.1.0/24","label":"laboratorio"}'

# 2. Lanzar un scan de un objetivo dentro del activo
curl -X POST http://localhost:8000/api/v1/scans/assets/1/scan \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target_ip":"192.168.1.10","port_start":1,"port_end":1024}'

# 3. Consultar resultado y reporte
curl http://localhost:8000/api/v1/scans/1
curl -OJ http://localhost:8000/api/v1/reports/1/pdf
```

El dashboard permite crear activos, lanzar/cancelar scans, ver el detalle con severidad, KEV/EPSS y descargar PDF/CSV. Las API keys están pensadas para automatización con permisos acotados.

## Desarrollo

```bash
cd backend
uv sync --extra dev
uv run alembic upgrade head
uv run pytest tests/ -q
uv run ruff check . && uv run mypy app/

cd ../frontend
npm ci
npm run build
npx playwright test
```

CI ejecuta lint, typecheck, tests con PostgreSQL real (testcontainers), build del frontend y compilación del motor. El workflow de Compose verifica el arranque real de la pila.

## Seguridad y límites

- **Alcance:** todo scan se valida contra el CIDR del activo y la allowlist de despliegue. Los rangos loopback/link-local/reservados están bloqueados salvo en desarrollo explícito.
- **Sesiones:** cookies httpOnly/Secure/SameSite, refresh con rotación y revocación; RBAC por rol; TOTP con códigos de respaldo de un solo uso.
- **Reportes:** plantillas con escape automático y sin carga de recursos externos.
- **Limitaciones conocidas:** fingerprint no autenticado y basado en banner; sin escaneo de aplicaciones web; sin escaneo UDP; sin elusión de IDS; la precisión depende de la calidad del banner y de la base NVD.
- **Divulgación responsable:** abre un *security advisory* privado en GitHub en lugar de un issue público. No incluyas datos de terceros en el reporte.

## Roadmap

- [ ] Cierre de P0: arranque reproducible, auth/RBAC/sesiones, worker async, motor C y reportes seguros.
- [ ] Priorización CPE + EPSS/KEV visible en UI y PDF.
- [ ] Rediseño visual alineado con el portfolio (navy + azul/cian, Space Grotesk + JetBrains Mono).
- [ ] Escaneo UDP con contrato explícito (o retirada definitiva de la documentación).
- [ ] Demo estática con fixtures etiquetados y caso de estudio en `nol3.vercel.app`.

## Licencia

GPL-3.0. Ver [`LICENSE`](LICENSE).
