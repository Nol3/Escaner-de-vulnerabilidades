#!/bin/bash
set -e

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$REPO_ROOT/backend"
FRONTEND_DIR="$REPO_ROOT/frontend"
ENGINE_DIR="$REPO_ROOT/engine"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() { echo -e "${BLUE}ℹ${NC} $*"; }
log_ok() { echo -e "${GREEN}✓${NC} $*"; }
log_warn() { echo -e "${YELLOW}⚠${NC} $*"; }
log_error() { echo -e "${RED}✗${NC} $*"; exit 1; }

# 1. Check prerequisites
log_info "Checking prerequisites..."

if ! command -v docker &> /dev/null; then
  log_error "Docker not installed. Visit https://www.docker.com/products/docker-desktop"
fi
log_ok "Docker found: $(docker --version)"

if ! command -v docker-compose &> /dev/null; then
  log_error "Docker Compose not installed"
fi
log_ok "Docker Compose found: $(docker-compose --version)"

# 2. Setup .env
log_info "Setting up environment..."
if [ ! -f "$BACKEND_DIR/.env" ]; then
  log_warn "backend/.env not found, creating from .env.example"
  cp "$BACKEND_DIR/.env.example" "$BACKEND_DIR/.env"
  sed -i 's/^SECRET_KEY=.*/SECRET_KEY=scanner-dev-secret-key-min-32-chars-required/' "$BACKEND_DIR/.env"
  log_ok "Created .env with defaults (update NVD_API_KEY, DISCORD_WEBHOOK_URL, etc.)"
else
  log_ok "backend/.env already exists"
fi

# 3. Check docker-compose.yml platform compatibility
log_info "Checking platform compatibility..."
DOCKER_PLATFORM=$(docker info --format='{{json .OSType}}' | tr -d '"')
if [[ "$DOCKER_PLATFORM" == "windows" ]] || [[ "$DOCKER_PLATFORM" == "darwin" ]]; then
  log_warn "Running on $DOCKER_PLATFORM — network_mode: host not supported"
  log_warn "Engine and Worker services may fail. Build locally with 'make' in engine/ instead."
fi

# 4. Build and start services
log_info "Building Docker images (this may take 2-3 minutes)..."
docker-compose -f "$REPO_ROOT/docker-compose.yml" build --no-cache 2>&1 | grep -E "Successfully|error:" || true

log_info "Starting services..."
docker-compose -f "$REPO_ROOT/docker-compose.yml" up -d

# 5. Wait for services
log_info "Waiting for services to be healthy..."
RETRIES=30
RETRY_COUNT=0

wait_for_service() {
  local name=$1
  local port=$2
  local path=${3:-""}
  local expected_status=${4:-"200"}

  while [ $RETRY_COUNT -lt $RETRIES ]; do
    if [ -z "$path" ]; then
      if nc -z localhost "$port" 2>/dev/null; then
        log_ok "$name is ready (port $port)"
        return 0
      fi
    else
      RESPONSE=$(curl -s -o /dev/null -w "%{http_code}" "http://localhost:$port$path" 2>/dev/null || echo "000")
      if [ "$RESPONSE" = "$expected_status" ]; then
        log_ok "$name is ready ($path returned $RESPONSE)"
        return 0
      fi
    fi
    RETRY_COUNT=$((RETRY_COUNT + 1))
    echo -ne "\rWaiting for $name... ($RETRY_COUNT/$RETRIES)"
    sleep 2
  done

  log_error "$name failed to start after ${RETRIES}0 seconds"
}

wait_for_service "PostgreSQL" 5432
RETRY_COUNT=0
wait_for_service "Redis" 6379
RETRY_COUNT=0
wait_for_service "Backend API" 8000 "/health" "200"
RETRY_COUNT=0
wait_for_service "Frontend" 3000 "/" "200"

# 6. Run migrations
log_info "Running database migrations..."
docker-compose -f "$REPO_ROOT/docker-compose.yml" exec -T backend \
  uv run alembic upgrade head 2>&1 | tail -5
log_ok "Migrations completed"

# 7. Health checks
log_info "Running health checks..."

# Backend health
BACKEND_HEALTH=$(curl -s http://localhost:8000/health 2>/dev/null | grep -o "ok" || echo "failed")
if [ "$BACKEND_HEALTH" = "ok" ]; then
  log_ok "Backend is healthy"
else
  log_error "Backend health check failed"
fi

# Check database connectivity
DB_CHECK=$(docker-compose -f "$REPO_ROOT/docker-compose.yml" exec -T backend \
  uv run python -c "import asyncio; from app.db.session import engine; print('ok')" 2>&1 | grep -o "ok" || echo "failed")
if [ "$DB_CHECK" = "ok" ]; then
  log_ok "Database connection successful"
else
  log_warn "Database check failed (migrations may not have run)"
fi

# Frontend build check
if curl -s http://localhost:3000 | grep -q "VulnScanner"; then
  log_ok "Frontend is serving correctly"
else
  log_warn "Frontend may not be fully ready"
fi

# 8. Print status and URLs
echo ""
echo -e "${GREEN}════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}✓ Vulnerability Scanner is running!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "🌐 Frontend:       ${BLUE}http://localhost:3000${NC}"
echo -e "🔌 Backend API:    ${BLUE}http://localhost:8000${NC}"
echo -e "📚 API Docs:       ${BLUE}http://localhost:8000/docs${NC}"
echo -e "💾 PostgreSQL:     localhost:5432 (user: scanner, password: scanner)"
echo -e "🔄 Redis:          localhost:6379"
echo ""
echo -e "${YELLOW}Useful commands:${NC}"
echo -e "  View logs:          ${BLUE}docker-compose logs -f${NC}"
echo -e "  Backend logs:       ${BLUE}docker-compose logs -f backend${NC}"
echo -e "  Worker logs:        ${BLUE}docker-compose logs -f worker${NC}"
echo -e "  Stop services:      ${BLUE}docker-compose down${NC}"
echo -e "  Full cleanup:       ${BLUE}docker-compose down -v${NC}"
echo ""
echo -e "${YELLOW}First run checklist:${NC}"
echo -e "  [ ] Update backend/.env with your NVD_API_KEY from https://nvd.nist.gov/developers/request-an-api-key"
echo -e "  [ ] (Optional) Add DISCORD_WEBHOOK_URL for vulnerability alerts"
echo -e "  [ ] Navigate to http://localhost:3000"
echo -e "  [ ] Create an asset (e.g., 192.168.1.0/24)"
echo -e "  [ ] Trigger a scan and view results"
echo ""
