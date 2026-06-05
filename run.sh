#!/bin/bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$REPO_ROOT/backend"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
log_ok()    { echo -e "${GREEN}[OK]${NC}   $*"; }
log_info()  { echo -e "${BLUE}[..]${NC}   $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERR]${NC}  $*"; exit 1; }

# ── Prerequisites ────────────────────────────────────────────────────────────

log_info "Checking prerequisites..."

command -v docker &>/dev/null || log_error "Docker not installed. Visit https://docs.docker.com/get-docker/"
log_ok "Docker found: $(docker --version)"

docker info &>/dev/null || log_error "Docker daemon not running. Start Docker Desktop and retry."
log_ok "Docker daemon is running"

# Prefer docker compose (v2 plugin) over docker-compose (v1 standalone)
if docker compose version &>/dev/null 2>&1; then
    COMPOSE="docker compose"
elif command -v docker-compose &>/dev/null; then
    COMPOSE="docker-compose"
    log_warn "Using legacy docker-compose v1. Consider upgrading to Docker Compose v2."
else
    log_error "Docker Compose not found. Install via: https://docs.docker.com/compose/install/"
fi
log_ok "Compose: $($COMPOSE version --short 2>/dev/null || $COMPOSE version)"

# ── Environment setup ────────────────────────────────────────────────────────

log_info "Setting up environment..."
if [ ! -f "$BACKEND_DIR/.env" ]; then
    if [ ! -f "$BACKEND_DIR/.env.example" ]; then
        log_error "backend/.env.example not found. Check your repository is complete."
    fi
    cp "$BACKEND_DIR/.env.example" "$BACKEND_DIR/.env"
    # Generate a random secret key if placeholder is still there
    if command -v openssl &>/dev/null; then
        RANDOM_KEY=$(openssl rand -hex 32)
        if [[ "$(uname)" == "Darwin" ]]; then
            sed -i '' "s/^SECRET_KEY=.*/SECRET_KEY=$RANDOM_KEY/" "$BACKEND_DIR/.env"
        else
            sed -i "s/^SECRET_KEY=.*/SECRET_KEY=$RANDOM_KEY/" "$BACKEND_DIR/.env"
        fi
    fi
    log_warn "Created backend/.env from .env.example — update NVD_API_KEY when ready"
else
    log_ok "backend/.env exists"
fi

# ── Build & start ────────────────────────────────────────────────────────────

log_info "Building Docker images (2-3 min on first run)..."
$COMPOSE -f "$REPO_ROOT/docker-compose.yml" build
log_ok "Images built"

log_info "Starting services..."
$COMPOSE -f "$REPO_ROOT/docker-compose.yml" up -d
log_ok "Services started"

# ── Wait for backend ─────────────────────────────────────────────────────────
# Compose already handles: postgres healthy → backend starts → alembic upgrade head → uvicorn
# We just wait for the /health/live probe to confirm the app is up.

log_info "Waiting for Backend API (migrations run automatically)..."
MAX_WAIT=120
ELAPSED=0
until curl -sf http://localhost:8000/health/live -o /dev/null; do
    sleep 3
    ELAPSED=$((ELAPSED + 3))
    if [ "$ELAPSED" -ge "$MAX_WAIT" ]; then
        echo ""
        log_error "Backend did not start in ${MAX_WAIT}s. Check logs: $COMPOSE logs backend"
    fi
    printf "\r  waiting... %ds / %ds" "$ELAPSED" "$MAX_WAIT"
done
echo ""
log_ok "Backend API is ready"

# ── Wait for frontend ────────────────────────────────────────────────────────

log_info "Waiting for Frontend..."
ELAPSED=0
until curl -sf http://localhost:3000 -o /dev/null; do
    sleep 3
    ELAPSED=$((ELAPSED + 3))
    if [ "$ELAPSED" -ge "$MAX_WAIT" ]; then
        log_warn "Frontend slow to start — try http://localhost:3000 in a moment"
        break
    fi
    printf "\r  waiting... %ds / %ds" "$ELAPSED" "$MAX_WAIT"
done
echo ""
log_ok "Frontend is ready"

# ── Status ───────────────────────────────────────────────────────────────────

echo ""
echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  Vulnerability Scanner is running!${NC}"
echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
echo ""
echo -e "  Frontend:     ${BLUE}http://localhost:3000${NC}"
echo -e "  Backend API:  ${BLUE}http://localhost:8000${NC}"
echo -e "  API Docs:     ${BLUE}http://localhost:8000/docs${NC}"
echo -e "  Health:       ${BLUE}http://localhost:8000/health/ready${NC}"
echo ""
echo -e "${YELLOW}Useful commands:${NC}"
echo -e "  $COMPOSE logs -f              # all logs"
echo -e "  $COMPOSE logs -f backend      # backend only"
echo -e "  $COMPOSE logs -f worker       # celery worker"
echo -e "  $COMPOSE ps                   # service status"
echo -e "  $COMPOSE down                 # stop"
echo -e "  $COMPOSE down -v              # stop + delete volumes"
echo ""
echo -e "${YELLOW}Dev mode (hot reload):${NC}"
echo -e "  $COMPOSE -f docker-compose.yml -f docker-compose.override.yml up"
echo ""

# Open browser if possible
if command -v xdg-open &>/dev/null; then
    xdg-open http://localhost:3000 &>/dev/null &
elif command -v open &>/dev/null; then
    open http://localhost:3000 &>/dev/null &
fi
