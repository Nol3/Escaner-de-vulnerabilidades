# Setup Local en Windows — VulnScanner

Dos vías: **Docker Desktop** (recomendado, todo en contenedores) o **WSL2** (más Linux-nativo).  
Última actualización: 2026-05-11

---

## Prerrequisitos comunes

| Herramienta | Versión mínima | Verificar |
|-------------|----------------|-----------|
| Docker Desktop | 4.30+ | `docker --version` |
| Git | 2.40+ | `git --version` |
| PowerShell | 7+ | `$PSVersionTable.PSVersion` |

> Docker Desktop incluye Docker Compose v2. **No instalar docker-compose separado.**

---

## Opción A — Docker Desktop (recomendado)

### 1. Instalar Docker Desktop

1. Descarga desde https://www.docker.com/products/docker-desktop/
2. Instala → reinicia Windows si pide
3. Abre Docker Desktop, espera a que el ícono de la barra de sistema sea verde

```powershell
# Verificar que funciona
docker run --rm hello-world
```

### 2. Clonar el proyecto

```powershell
git clone <url-de-tu-repo> "C:\proyectos\vulnscanner"
cd "C:\proyectos\vulnscanner"
```

O si ya lo tienes:
```powershell
cd "C:\Users\aleja\Desktop\claude\Proyectos\1. Escaner de vulnerabilidades\Escaner"
```

### 3. Configurar el entorno

```powershell
# Copiar plantilla de variables de entorno
Copy-Item backend\.env.example backend\.env
```

Edita `backend\.env` con Notepad o VS Code:
```powershell
notepad backend\.env
# o
code backend\.env
```

Valores mínimos que cambiar para desarrollo local:

```env
DEBUG=true
SECRET_KEY=dev-secret-key-only-for-local-32chars-ok
ADMIN_USERNAME=admin
ADMIN_PASSWORD=admin123
# ADMIN_PASSWORD_HASH dejar vacío en desarrollo
ALLOWED_ORIGINS=["http://localhost:3000"]
```

> NVD_API_KEY, SMTP y Discord son opcionales en local.

### 4. Generar hash de contraseña (opcional pero recomendado)

```powershell
docker run --rm python:3.12-slim sh -c `
  "pip install -q passlib[bcrypt] && python -c `
  \"from passlib.context import CryptContext; print(CryptContext(['bcrypt']).hash('admin123'))\""
```

Pega el resultado en `ADMIN_PASSWORD_HASH=` y borra `ADMIN_PASSWORD=`.

### 5. Arrancar los servicios

```powershell
# Opción A — Script automático (recomendado primera vez)
.\run.bat

# Opción B — Docker Compose directo
docker compose up -d

# Ver progreso del build (primera vez ~5-10 min por la compilación C)
docker compose logs -f
```

### 6. Verificar que todo está en pie

```powershell
# Estado de servicios (todos deben ser "Up" o "healthy")
docker compose ps

# Health checks
Invoke-RestMethod http://localhost:8000/api/v1/health/live
# → {"data":{"status":"ok"}}

Invoke-RestMethod http://localhost:8000/api/v1/health/ready
# → {"data":{"status":"ok","db":"ok","redis":"ok"}}
```

### 7. Abrir el navegador

- **App**: http://localhost:3000
- **API Docs (Swagger)**: http://localhost:8000/docs
- **Login**: usuario `admin`, contraseña la que configuraste en `.env`

---

## Opción B — WSL2 (más nativo, recomendado si ya usas WSL)

### 1. Instalar WSL2 + Ubuntu

```powershell
# En PowerShell como administrador
wsl --install -d Ubuntu-22.04
# Reiniciar si pide
```

Si ya tienes WSL pero versión 1:
```powershell
wsl --set-default-version 2
wsl --set-version Ubuntu-22.04 2
```

### 2. Configurar Docker Desktop para WSL2

Abre Docker Desktop → Settings → Resources → WSL Integration:
- Activa "Enable integration with my default WSL distro"
- Activa el toggle para Ubuntu-22.04

### 3. Clonar en el filesystem de WSL (importante)

> **NO clones en `/mnt/c/...`** — el rendimiento es 10x peor que en el filesystem nativo de WSL.

```bash
# Abre el terminal WSL (Ubuntu)
cd ~
git clone <url-de-tu-repo> ~/vulnscanner
cd ~/vulnscanner
```

### 4. Configurar entorno (igual que Opción A pero con bash)

```bash
cp backend/.env.example backend/.env
nano backend/.env
```

Mismos valores que en la Opción A.

### 5. Arrancar

```bash
docker compose up -d
```

### 6. Acceder desde Windows

Los puertos de WSL son accesibles desde Windows directamente:
- http://localhost:3000
- http://localhost:8000/docs

---

## Desarrollo con hot-reload

Para desarrollar sin rebuilds manuales, el proyecto incluye `docker-compose.override.yml` que activa hot-reload automáticamente cuando haces `docker compose up`:

```powershell
# Simplemente arranca con override (se aplica solo)
docker compose up -d

# El backend recarga en cada cambio en backend/app/
# El frontend recarga en cada cambio en frontend/app/
```

> `docker-compose.override.yml` monta los directorios de código como volúmenes.

---

## Ejecutar tests

### Tests unitarios (sin Docker necesario)

```powershell
# En Windows PowerShell, desde la raíz del proyecto
docker compose exec backend uv run pytest tests/unit/ -v --cov=app --cov-report=term-missing
```

O si prefieres sin Docker (necesitas Python 3.12 y uv instalados):

```powershell
cd backend
$env:NO_DOCKER = "1"
uv run pytest tests/unit/ -v
```

### Tests de integración (requieren los contenedores corriendo)

```powershell
docker compose exec backend uv run pytest tests/integration/ -v
```

### Tests E2E con Playwright

```powershell
cd frontend
npm install
npx playwright install chromium
npm run test:e2e
```

---

## Comandos frecuentes

### Gestión de servicios

```powershell
docker compose ps                    # Estado de servicios
docker compose logs -f backend       # Logs del backend en tiempo real
docker compose logs -f worker        # Logs del worker Celery
docker compose restart backend       # Reiniciar solo el backend
docker compose stop                  # Parar sin borrar datos
docker compose down                  # Parar + borrar contenedores
docker compose down -v               # Parar + borrar contenedores Y volúmenes (borra la DB)
```

### Base de datos

```powershell
# Conectar al PostgreSQL
docker compose exec postgres psql -U scanner -d scanner

# Ejecutar migraciones manualmente (normalmente auto al arrancar)
docker compose exec backend uv run alembic upgrade head

# Ver migración actual
docker compose exec backend uv run alembic current

# Generar nueva migración
docker compose exec backend uv run alembic revision --autogenerate -m "descripcion"
```

### Linting y formato

```powershell
# Backend
docker compose exec backend uv run ruff check .
docker compose exec backend uv run ruff format .
docker compose exec backend uv run mypy app/

# Frontend
docker compose exec frontend npm run lint
```

### Rebuild

```powershell
# Rebuild de un servicio (tras cambios en Dockerfile o dependencias)
docker compose build backend
docker compose up -d --no-deps backend

# Rebuild completo desde cero
docker compose build --no-cache
```

---

## Equivalentes PowerShell del Makefile

Si `make` no está disponible en Windows:

```powershell
# make run
.\run.bat

# make stop
docker compose down

# make clean (¡borra la DB!)
docker compose down -v

# make logs
docker compose logs -f

# make test
docker compose exec backend uv run pytest tests/ -v --cov=app

# make migrate
docker compose exec backend uv run alembic upgrade head

# make lint
docker compose exec backend uv run ruff check . ; docker compose exec backend uv run mypy app/

# make psql
docker compose exec postgres psql -U scanner -d scanner
```

---

## Problemas frecuentes en Windows

### Docker Desktop no arranca

```powershell
# Verificar que el servicio está corriendo
Get-Service -Name "com.docker.service"

# Si WSL no está habilitado
dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
# Reiniciar y ejecutar: wsl --update
```

### `run.bat` falla en "docker-compose not found"

```powershell
# El script intenta docker-compose v1, pero solo tienes v2
# Usa directamente:
docker compose up -d
```

### Puerto 3000 o 8000 ocupado

```powershell
# Ver qué proceso usa el puerto
netstat -ano | findstr ":3000"
# Matar proceso por PID
taskkill /PID <PID> /F
```

### Backend arranca pero falla al conectar a Postgres

```powershell
# Verificar que postgres está healthy
docker compose ps postgres
# Si sigue fallando, esperar 10s y reintentar
docker compose restart backend
```

### Hot-reload no funciona (cambios no se detectan)

Problema conocido de Docker Desktop en Windows: los cambios de archivos en el filesystem Windows (`C:\`) a veces no llegan a los contenedores via inotify.

**Solución A** — Usar WSL2 y clonar en `~/` dentro de WSL.  
**Solución B** — En Docker Desktop → Settings → General → activa "Use file system notifications".

### Permisos en archivos tras `git pull`

```powershell
# Si los scripts de shell tienen permisos incorrectos en WSL:
wsl chmod +x run.sh
```

### `weasyprint` falla en PDF generation

WeasyPrint necesita librerías del sistema. Están incluidas en la imagen Docker del backend. Si ves errores de WeasyPrint, reconstruye la imagen:

```powershell
docker compose build --no-cache backend
```

---

## Verificación completa (checklist)

Tras arrancar, verifica punto a punto:

- [ ] `docker compose ps` — 6 servicios en estado `Up` o `healthy`
- [ ] `http://localhost:8000/api/v1/health/ready` → `{"data":{"status":"ok","db":"ok","redis":"ok"}}`
- [ ] `http://localhost:3000` → carga la pantalla de login
- [ ] Login con usuario admin funciona
- [ ] Crear un asset desde la UI sin errores
- [ ] `http://localhost:8000/docs` → Swagger UI carga con todos los endpoints
- [ ] `docker compose logs backend` no muestra errores de migración
- [ ] Tests unitarios pasan: `docker compose exec backend uv run pytest tests/unit/ -v`

---

## Servicios y URLs locales

| Servicio | URL | Puerto |
|----------|-----|--------|
| Frontend (Next.js) | http://localhost:3000 | 3000 |
| Backend (FastAPI) | http://localhost:8000 | 8000 |
| API Docs (Swagger) | http://localhost:8000/docs | 8000 |
| API Docs (ReDoc) | http://localhost:8000/redoc | 8000 |
| Métricas Prometheus | http://localhost:8000/metrics | 8000 |
| PostgreSQL | localhost:5432 | 5432 |
| Redis | localhost:6379 | 6379 |

---

**Estado**: ✅ Listo para desarrollo local  
**Última actualización**: 2026-05-11
