.PHONY: help install run stop logs test lint format clean migrate

help:
	@echo "Vulnerability Scanner - Common Tasks"
	@echo ""
	@echo "  make run          Start all services (Docker Compose)"
	@echo "  make stop         Stop all services"
	@echo "  make clean        Remove all containers and volumes"
	@echo "  make logs         Tail all logs"
	@echo "  make test         Run backend tests"
	@echo "  make lint         Run linting and type checks"
	@echo "  make migrate      Run database migrations"
	@echo "  make migrate-gen  Generate new migration"
	@echo "  make shell        Open Python shell in backend"
	@echo "  make psql         Connect to PostgreSQL"
	@echo ""

run:
	@echo "Starting Vulnerability Scanner..."
	@if [ -f "run.sh" ]; then chmod +x run.sh && ./run.sh; else .\run.bat; fi

stop:
	docker-compose down

clean:
	docker-compose down -v
	@echo "Cleaned all containers and volumes"

logs:
	docker-compose logs -f

logs-backend:
	docker-compose logs -f backend

logs-worker:
	docker-compose logs -f worker

logs-engine:
	docker-compose logs -f engine

test:
	docker-compose exec backend uv run pytest tests/ -v --cov=app --cov-report=term-missing

test-watch:
	docker-compose exec backend uv run pytest tests/ -v --cov=app --cov-report=term-missing -x -s

lint:
	docker-compose exec backend uv run ruff check .
	docker-compose exec backend uv run mypy app/

format:
	docker-compose exec backend uv run ruff format .

migrate:
	docker-compose exec backend uv run alembic upgrade head

migrate-gen:
	@read -p "Enter migration message: " msg; \
	docker-compose exec backend uv run alembic revision --autogenerate -m "$$msg"

migrate-downgrade:
	docker-compose exec backend uv run alembic downgrade -1

shell:
	docker-compose exec backend uv run python

psql:
	psql postgresql://scanner:scanner@localhost:5432/scanner

backup-db:
	@mkdir -p backups
	docker-compose exec postgres pg_dump -U scanner scanner > backups/scanner_$(shell date +%Y%m%d_%H%M%S).sql
	@echo "Database backed up to backups/scanner_*.sql"

health-check:
	@echo "Backend API..."
	@curl -s http://localhost:8000/health | grep -o "ok" && echo "✓ OK" || echo "✗ FAILED"
	@echo "Frontend..."
	@curl -s http://localhost:3000 | grep -q "VulnScanner" && echo "✓ OK" || echo "✗ FAILED"
	@echo "PostgreSQL..."
	@docker-compose exec postgres pg_isready -U scanner && echo "✓ OK" || echo "✗ FAILED"
	@echo "Redis..."
	@docker-compose exec redis redis-cli ping | grep -q PONG && echo "✓ OK" || echo "✗ FAILED"

status:
	docker-compose ps

rebuild:
	docker-compose build --no-cache

stats:
	docker stats --no-stream
