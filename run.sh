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

# Edit a KEY=... line in backend/.env without sed's $ anchor issues on CRLF.
set_env_line() {
    local key="$1" value="$2" file="$3"
    if [[ "$(uname)" == "Darwin" ]]; then
        sed -i '' "s|^${key}=.*|${key}=${value}|" "$file"
    else
        sed -i "s|^${key}=.*|${key}=${value}|" "$file"
    fi
}

# Generate a value using openssl when available, otherwise /dev/urandom.
random_token() {
    local bytes="${1:-24}"
    if command -v openssl &>/dev/null; then
        openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$bytes"
    else
        LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$bytes"
    fi
}

log_info "Setting up environment..."
if [ ! -f "$BACKEND_DIR/.env" ]; then
    if [ ! -f "$BACKEND_DIR/.env.example" ]; then
        log_error "backend/.env.example not found. Check your repository is complete."
    fi
    cp "$BACKEND_DIR/.env.example" "$BACKEND_DIR/.env"
    # Normalise CRLF so Docker env_file and sed see clean values.
    if [[ "$(uname)" == "Darwin" ]]; then
        sed -i '' 's/\r$//' "$BACKEND_DIR/.env"
    else
        sed -i 's/\r$//' "$BACKEND_DIR/.env"
    fi
    RANDOM_KEY=$(random_token 64)
    set_env_line "SECRET_KEY" "$RANDOM_KEY" "$BACKEND_DIR/.env"
    log_warn "Created backend/.env from .env.example — update NVD_API_KEY when ready"
else
    if grep -q '^SECRET_KEY=change-me' "$BACKEND_DIR/.env"; then
        RANDOM_KEY=$(random_token 64)
        set_env_line "SECRET_KEY" "$RANDOM_KEY" "$BACKEND_DIR/.env"
        log_warn "Replaced placeholder SECRET_KEY in backend/.env"
    fi
    log_ok "backend/.env exists"
fi

# ── Build & start ────────────────────────────────────────────────────────────

log_info "Building Docker images (2-3 min on first run)..."
$COMPOSE -f "$REPO_ROOT/docker-compose.yml" build
log_ok "Images built"

# Generate the initial admin password + bcrypt hash inside the built image.
ADMIN_PASSWORD_TO_SHOW=""
if ! grep -qE '^ADMIN_PASSWORD_HASH=.+' "$BACKEND_DIR/.env"; then
    log_info "Generating initial admin credentials..."
    NEW_ADMIN_PASSWORD=$(random_token 20)
    NEW_ADMIN_HASH=$($COMPOSE -f "$REPO_ROOT/docker-compose.yml" run --rm --no-deps \
        --entrypoint uv backend run python -m app.cli.hash_password "$NEW_ADMIN_PASSWORD" 2>/dev/null \
        | tr -d '\r' | tail -n 1)
    if [[ "$NEW_ADMIN_HASH" != \$2* ]]; then
        log_error "Could not generate ADMIN_PASSWORD_HASH (got: ${NEW_ADMIN_HASH:0:20}...)"
    fi
    set_env_line "ADMIN_PASSWORD" "" "$BACKEND_DIR/.env"
    set_env_line "ADMIN_PASSWORD_HASH" "$NEW_ADMIN_HASH" "$BACKEND_DIR/.env"
    ADMIN_PASSWORD_TO_SHOW="$NEW_ADMIN_PASSWORD"
    log_ok "Admin password generated and stored as bcrypt hash in backend/.env"
fi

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
if [ -n "$ADMIN_PASSWORD_TO_SHOW" ]; then
    echo ""
    echo -e "  ${YELLOW}Admin login (save it now; it is stored only as a bcrypt hash):${NC}"
    echo -e "    username: admin"
    echo -e "    password: ${GREEN}${ADMIN_PASSWORD_TO_SHOW}${NC}"
fi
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
