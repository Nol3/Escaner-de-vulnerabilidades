@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"
set REPO_ROOT=%CD%
set BACKEND_DIR=%REPO_ROOT%\backend

echo Checking prerequisites...

REM Check Docker CLI exists
docker --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker not installed. Visit https://www.docker.com/products/docker-desktop
    pause
    exit /b 1
)
echo [OK] Docker CLI found

REM Check Docker daemon is running
docker info >nul 2>&1
if errorlevel 1 (
    echo [WARN] Docker Desktop is not running. Attempting to start it...
    start "" "C:\Program Files\Docker\Docker\Docker Desktop.exe"

    echo Waiting for Docker Desktop to start (up to 90 seconds)...
    set DOCKER_WAIT=0
    :wait_docker
    timeout /t 5 /nobreak >nul
    set /a DOCKER_WAIT+=5
    docker info >nul 2>&1
    if not errorlevel 1 goto docker_ready
    if !DOCKER_WAIT! geq 90 (
        echo [ERROR] Docker Desktop did not start in time.
        echo Please start Docker Desktop manually and re-run this script.
        pause
        exit /b 1
    )
    echo Waiting... (!DOCKER_WAIT!s / 90s)
    goto wait_docker
    :docker_ready
    echo [OK] Docker Desktop is now running
) else (
    echo [OK] Docker Desktop is running
)

REM Check Docker Compose
docker-compose --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker Compose not found
    pause
    exit /b 1
)
echo [OK] Docker Compose found

REM Setup .env
if not exist "%BACKEND_DIR%\.env" (
    echo [WARN] Creating backend\.env from .env.example
    copy "%BACKEND_DIR%\.env.example" "%BACKEND_DIR%\.env" >nul
    echo [OK] Created .env with defaults (edit NVD_API_KEY when ready)
) else (
    echo [OK] backend\.env exists
)

REM Build images
echo.
echo Building Docker images (2-3 min first run)...
docker-compose build
if errorlevel 1 (
    echo [ERROR] Build failed. Check output above.
    pause
    exit /b 1
)
echo [OK] Images built

REM Start services
echo.
echo Starting services...
docker-compose up -d
if errorlevel 1 (
    echo [ERROR] Failed to start services. Run: docker-compose logs
    pause
    exit /b 1
)

REM Wait for Postgres
echo.
echo Waiting for PostgreSQL...
set PG_WAIT=0
:wait_pg
timeout /t 3 /nobreak >nul
docker-compose exec -T postgres pg_isready -U scanner >nul 2>&1
if not errorlevel 1 goto pg_ready
set /a PG_WAIT+=3
if !PG_WAIT! geq 60 (
    echo [ERROR] PostgreSQL did not become ready. Run: docker-compose logs postgres
    pause
    exit /b 1
)
echo Waiting for PostgreSQL... (!PG_WAIT!s)
goto wait_pg
:pg_ready
echo [OK] PostgreSQL is ready

REM Wait for Backend
echo Waiting for Backend API...
set BE_WAIT=0
:wait_backend
timeout /t 3 /nobreak >nul
curl -s -o nul -w "%%{http_code}" http://localhost:8000/health 2>nul | findstr "200" >nul
if not errorlevel 1 goto backend_ready
set /a BE_WAIT+=3
if !BE_WAIT! geq 120 (
    echo [ERROR] Backend API did not start. Run: docker-compose logs backend
    pause
    exit /b 1
)
echo Waiting for Backend... (!BE_WAIT!s)
goto wait_backend
:backend_ready
echo [OK] Backend API is ready

REM Run migrations
echo Running database migrations...
docker-compose exec -T backend uv run alembic upgrade head
if errorlevel 1 (
    echo [WARN] Migration step failed (may already be applied)
)
echo [OK] Migrations done

REM Wait for Frontend
echo Waiting for Frontend...
set FE_WAIT=0
:wait_frontend
timeout /t 3 /nobreak >nul
curl -s -o nul -w "%%{http_code}" http://localhost:3000 2>nul | findstr "200" >nul
if not errorlevel 1 goto frontend_ready
set /a FE_WAIT+=3
if !FE_WAIT! geq 120 (
    echo [WARN] Frontend slow to start. Try http://localhost:3000 in a moment.
    goto print_status
)
echo Waiting for Frontend... (!FE_WAIT!s)
goto wait_frontend
:frontend_ready
echo [OK] Frontend is ready

:print_status
echo.
echo ================================================
echo   Vulnerability Scanner is running!
echo ================================================
echo.
echo   Frontend:    http://localhost:3000
echo   Backend API: http://localhost:8000
echo   API Docs:    http://localhost:8000/docs
echo.
echo   PostgreSQL:  localhost:5432 (user: scanner)
echo   Redis:       localhost:6379
echo.
echo   Useful commands:
echo     docker-compose logs -f              (all logs)
echo     docker-compose logs -f backend      (backend only)
echo     docker-compose ps                   (service status)
echo     docker-compose down                 (stop)
echo     docker-compose down -v              (stop + delete data)
echo.
echo   First time? Update NVD_API_KEY in backend\.env
echo   then restart: docker-compose restart backend
echo.

REM Open browser
start "" http://localhost:3000

pause
