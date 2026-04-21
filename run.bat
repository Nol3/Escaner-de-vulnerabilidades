@echo off
setlocal enabledelayedexpansion

REM Set working directory
cd /d "%~dp0"
set REPO_ROOT=%CD%
set BACKEND_DIR=%REPO_ROOT%\backend
set FRONTEND_DIR=%REPO_ROOT%\frontend
set ENGINE_DIR=%REPO_ROOT%\engine

REM Check Docker
echo Checking prerequisites...
docker --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker not installed. Visit https://www.docker.com/products/docker-desktop
    exit /b 1
)
echo [OK] Docker found

REM Check Docker Compose
docker-compose --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Docker Compose not installed
    exit /b 1
)
echo [OK] Docker Compose found

REM Setup .env
if not exist "%BACKEND_DIR%\.env" (
    echo [WARN] Creating backend\.env from .env.example
    copy "%BACKEND_DIR%\.env.example" "%BACKEND_DIR%\.env"
    echo [OK] Created .env with defaults
) else (
    echo [OK] backend\.env already exists
)

REM Build images
echo Pulling/building Docker images...
docker-compose build --no-cache

REM Start services
echo Starting services...
docker-compose up -d

REM Wait for services
echo Waiting for services to be healthy (this may take 1-2 minutes)...
timeout /t 5 /nobreak

REM Check backend
echo Checking Backend...
:wait_backend
curl -s http://localhost:8000/health >nul 2>&1
if errorlevel 1 (
    echo Retrying...
    timeout /t 3 /nobreak
    goto wait_backend
)
echo [OK] Backend is healthy

REM Check frontend
echo Checking Frontend...
:wait_frontend
curl -s http://localhost:3000 >nul 2>&1
if errorlevel 1 (
    echo Retrying...
    timeout /t 3 /nobreak
    goto wait_frontend
)
echo [OK] Frontend is serving

REM Run migrations
echo Running database migrations...
docker-compose exec -T backend uv run alembic upgrade head
echo [OK] Migrations completed

REM Print status
echo.
echo ════════════════════════════════════════════════════════════
echo ^>^> Vulnerability Scanner is running!
echo ════════════════════════════════════════════════════════════
echo.
echo Frontend:       http://localhost:3000
echo Backend API:    http://localhost:8000
echo API Docs:       http://localhost:8000/docs
echo PostgreSQL:     localhost:5432 (user: scanner, password: scanner)
echo Redis:          localhost:6379
echo.
echo Useful commands:
echo   View logs:          docker-compose logs -f
echo   Backend logs:       docker-compose logs -f backend
echo   Worker logs:        docker-compose logs -f worker
echo   Stop services:      docker-compose down
echo   Full cleanup:       docker-compose down -v
echo.
