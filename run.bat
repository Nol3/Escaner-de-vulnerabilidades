@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"
set REPO_ROOT=%CD%
set BACKEND_DIR=%REPO_ROOT%\backend

echo.
echo [..] Checking prerequisites...

REM ── Docker CLI ──────────────────────────────────────────────────────────────

docker --version >nul 2>&1
if errorlevel 1 (
    echo [ERR] Docker not installed. Visit https://docs.docker.com/get-docker/
    pause & exit /b 1
)
echo [OK] Docker found

REM ── Docker daemon ───────────────────────────────────────────────────────────

docker info >nul 2>&1
if errorlevel 1 (
    echo [WARN] Docker Desktop is not running. Attempting to start...
    start "" "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    echo [..] Waiting for Docker Desktop (up to 90s)...
    set WAIT=0
    :wait_docker
    timeout /t 5 /nobreak >nul
    set /a WAIT+=5
    docker info >nul 2>&1
    if not errorlevel 1 goto docker_ready
    if !WAIT! geq 90 (
        echo [ERR] Docker Desktop did not start. Start it manually and retry.
        pause & exit /b 1
    )
    echo     waiting... (!WAIT!s / 90s)
    goto wait_docker
    :docker_ready
    echo [OK] Docker Desktop is running
) else (
    echo [OK] Docker Desktop is running
)

REM ── Docker Compose (prefer v2 plugin, fall back to v1 standalone) ────────────

set COMPOSE=docker compose
docker compose version >nul 2>&1
if errorlevel 1 (
    docker-compose --version >nul 2>&1
    if errorlevel 1 (
        echo [ERR] Docker Compose not found. Install via https://docs.docker.com/compose/install/
        pause & exit /b 1
    )
    set COMPOSE=docker-compose
    echo [WARN] Using legacy docker-compose v1
) else (
    echo [OK] Docker Compose v2 found
)

REM ── Environment setup ────────────────────────────────────────────────────────

echo.
echo [..] Setting up environment...
if not exist "%BACKEND_DIR%\.env" (
    if not exist "%BACKEND_DIR%\.env.example" (
        echo [ERR] backend\.env.example not found. Check your repository is complete.
        pause & exit /b 1
    )
    copy "%BACKEND_DIR%\.env.example" "%BACKEND_DIR%\.env" >nul
    echo [WARN] Created backend\.env from .env.example ^(update NVD_API_KEY when ready^)
) else (
    echo [OK] backend\.env exists
)

REM ── Build & start ─────────────────────────────────────────────────────────

echo.
echo [..] Building Docker images (2-3 min on first run)...
%COMPOSE% -f "%REPO_ROOT%\docker-compose.yml" build
if errorlevel 1 (
    echo [ERR] Build failed. Check output above.
    pause & exit /b 1
)
echo [OK] Images built

echo.
echo [..] Starting services...
%COMPOSE% -f "%REPO_ROOT%\docker-compose.yml" up -d
if errorlevel 1 (
    echo [ERR] Failed to start services. Run: %COMPOSE% logs
    pause & exit /b 1
)
echo [OK] Services started

REM ── Wait for backend ──────────────────────────────────────────────────────
REM Compose handles: postgres healthy -> backend starts -> alembic upgrade head -> uvicorn
REM We wait for /health/live to confirm the app (and migrations) are ready.

echo.
echo [..] Waiting for Backend API (migrations run automatically)...
set WAIT=0
:wait_backend
timeout /t 3 /nobreak >nul
curl -sf http://localhost:8000/health/live -o nul 2>nul
if not errorlevel 1 goto backend_ready
set /a WAIT+=3
if !WAIT! geq 120 (
    echo [ERR] Backend did not start in 120s.
    echo       Check logs: %COMPOSE% logs backend
    pause & exit /b 1
)
echo     waiting... (!WAIT!s / 120s)
goto wait_backend
:backend_ready
echo [OK] Backend API is ready

REM ── Wait for frontend ─────────────────────────────────────────────────────

echo.
echo [..] Waiting for Frontend...
set WAIT=0
:wait_frontend
timeout /t 3 /nobreak >nul
curl -sf http://localhost:3000 -o nul 2>nul
if not errorlevel 1 goto frontend_ready
set /a WAIT+=3
if !WAIT! geq 120 (
    echo [WARN] Frontend slow to start — try http://localhost:3000 in a moment
    goto print_status
)
echo     waiting... (!WAIT!s / 120s)
goto wait_frontend
:frontend_ready
echo [OK] Frontend is ready

REM ── Status ───────────────────────────────────────────────────────────────

:print_status
echo.
echo ════════════════════════════════════════════════════════
echo   Vulnerability Scanner is running!
echo ════════════════════════════════════════════════════════
echo.
echo   Frontend:     http://localhost:3000
echo   Backend API:  http://localhost:8000
echo   API Docs:     http://localhost:8000/docs
echo   Health:       http://localhost:8000/health/ready
echo.
echo   Useful commands:
echo     %COMPOSE% logs -f              (all logs)
echo     %COMPOSE% logs -f backend      (backend only)
echo     %COMPOSE% logs -f worker       (celery worker)
echo     %COMPOSE% ps                   (service status)
echo     %COMPOSE% down                 (stop)
echo     %COMPOSE% down -v              (stop + delete volumes)
echo.
echo   Dev mode (hot reload):
echo     %COMPOSE% -f docker-compose.yml -f docker-compose.override.yml up
echo.

start "" http://localhost:3000
pause
