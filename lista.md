# Lista de pasos para producción — VulnScanner

> Última actualización: 2026-05-11

---

## Vercel vs Segundo PC — Recomendación

**→ Segundo PC servidor. Vercel no es viable para este proyecto.**

| Requisito del proyecto | Vercel | Segundo PC |
|------------------------|--------|------------|
| Celery workers (procesos persistentes) | ❌ serverless, max 60s | ✅ |
| Celery Beat (scheduler) | ❌ no persistent | ✅ |
| NET_RAW + NET_ADMIN (nmap/scanner) | ❌ no Docker caps | ✅ |
| WebSockets `/ws/scans/{id}` | ⚠️ limitado | ✅ |
| Redis (broker + cache) | ❌ servicio externo caro | ✅ local |
| PostgreSQL persistente | ❌ Vercel Postgres = $20+/mes | ✅ local |
| Binario C `vuln-scanner` | ❌ no Docker | ✅ |

**Opción híbrida posible** (más compleja): frontend en Vercel + backend en tu PC.
Solo tiene sentido si el PC tiene mala conectividad para el frontend. No lo recomiendo aquí.

---

## Paso 0 — Prerrequisitos en el servidor

```bash
# Verificar OS y arquitectura
uname -a
lsb_release -a   # Ubuntu 22.04+ recomendado

# Comprobar IP pública fija
curl -s ifconfig.me

# Instalar dependencias base
sudo apt update && sudo apt install -y build-essential git curl
```

**Requisitos mínimos de hardware:**
- RAM: 2 GB (4 GB recomendado)
- CPU: 2 cores
- Disco: 20 GB libres
- Red: IP pública fija

---

## Paso 1 — Instalar Docker + Dokploy

```bash
# Docker (script oficial)
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker
docker --version   # verificar

# Dokploy (panel de deploy con Traefik integrado)
curl -sSL https://dokploy.com/install.sh | sh
```

Dokploy estará en `http://<tu-ip>:3000` tras la instalación.

> Si prefieres sin Dokploy: usa directamente
> `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d`
> y configura Traefik manualmente (ver Paso 9).

---

## Paso 2 — Configurar firewall

```bash
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 80/tcp    # HTTP (Traefik redirige a HTTPS)
sudo ufw allow 443/tcp   # HTTPS
sudo ufw allow 3000/tcp  # Panel Dokploy (cerrar tras configurar)
sudo ufw enable
sudo ufw status
```

En tu router: **port forwarding** puertos 80 y 443 → IP local del servidor.

---

## Paso 3 — Dominio DNS con Cloudflare

**Recomendado: Cloudflare (gratis + ~$8-12/año dominio)**

Cloudflare maneja el DNS, SSL automático, DDoS básico — todo integrado.

### Opción A — Dominio existente (transferir a Cloudflare)

1. **Crear cuenta Cloudflare** → https://cloudflare.com → Sign Up (gratis)
2. **Añadir dominio** → Dashboard → Add Domain → escribe `tudominio.com` → plan Free
3. **Cambiar nameservers** en tu registrador actual (Namecheap, Porkbun, GoDaddy):
   - Cloudflare te da dos nameservers (ej: `aida.ns.cloudflare.com`, `brad.ns.cloudflare.com`)
   - Reemplaza en el panel de tu registrador
   - Propagación: 5–30 min (hasta 24h en raros casos)
4. **Añadir registro A** en Cloudflare:
   - DNS → Records → Add record
   - Type: `A` | Name: `scanner` | IPv4: `<tu-ip-publica>` | Proxy: **DNS only** (nube gris)
5. **Verificar:**
   ```bash
   dig scanner.tudominio.com +short
   # Debe devolver tu IP pública
   ```

→ **Ver pasos detallados en `Cloudflare.md`**

### Opción B — Comprar dominio nuevo en Cloudflare Registrar

1. Dashboard → **Domain Registration → Register Domains**
2. Busca tu dominio → cómpralo (~$8-12/año para `.com`)
3. Los nameservers ya son Cloudflare automáticamente
4. Salta al paso 4 de la Opción A (añadir registro A)

→ **Ver pasos detallados en `Cloudflare.md`**

### IP dinámica (opcional)

Si tu IP cambia, Cloudflare API puede actualizarla automáticamente:

```bash
cat > /opt/vulnscanner/scripts/update-dns.sh << 'EOF'
#!/bin/bash
CF_TOKEN="tu-api-token"
ZONE_ID="tu-zone-id"
RECORD_ID="tu-record-id"
NEW_IP=$(curl -s ifconfig.me)

curl -s -X PUT "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/dns_records/$RECORD_ID" \
  -H "Authorization: Bearer $CF_TOKEN" \
  -H "Content-Type: application/json" \
  --data "{\"type\":\"A\",\"name\":\"scanner.tudominio.com\",\"content\":\"$NEW_IP\",\"ttl\":60,\"proxied\":false}"

echo "[$(date)] DNS actualizado a $NEW_IP"
EOF

chmod +x /opt/vulnscanner/scripts/update-dns.sh

# Ejecutar cada 5 minutos
(crontab -l 2>/dev/null; echo "*/5 * * * * /opt/vulnscanner/scripts/update-dns.sh >> /var/log/cf-dns.log 2>&1") | crontab -
```

→ **Ver script completo en `Cloudflare.md`** (sección "Actualizar la IP automáticamente")

---

## Paso 4 — Clonar el proyecto en el servidor

```bash
git clone <url-de-tu-repo> /opt/vulnscanner
cd /opt/vulnscanner
```

Si no tienes repositorio remoto, copia desde tu PC de desarrollo:
```bash
# Desde tu PC de desarrollo:
rsync -avz \
  --exclude='.git' \
  --exclude='*/.venv' \
  --exclude='*/node_modules' \
  --exclude='*/__pycache__' \
  ./Escaner/ usuario@ip-servidor:/opt/vulnscanner/
```

---

## Paso 5 — Configurar `.env` del backend

```bash
cd /opt/vulnscanner/backend
cp .env.example .env
nano .env
```

Valores **obligatorios** a cambiar:

```env
# Genera con: python3 -c "import secrets; print(secrets.token_hex(32))"
SECRET_KEY=<clave-aleatoria-64-chars>

ADMIN_USERNAME=admin
# Genera el hash con el paso siguiente
ADMIN_PASSWORD_HASH=<bcrypt-hash>
ADMIN_PASSWORD=   # dejar VACÍO en producción

DATABASE_URL=postgresql+asyncpg://scanner:scanner@postgres:5432/scanner
REDIS_URL=redis://redis:6379/0
CELERY_BROKER_URL=redis://redis:6379/1
CELERY_RESULT_BACKEND=redis://redis:6379/2

# Solo tu dominio, sin wildcards
ALLOWED_ORIGINS=["https://scanner.tudominio.com"]

DEBUG=false

# Opcional pero recomendado
NVD_API_KEY=<clave-gratuita-nvd.nist.gov>
```

Generar el hash de contraseña admin:
```bash
docker run --rm python:3.12-slim \
  sh -c "pip install -q passlib[bcrypt] && python -c \
  \"from passlib.context import CryptContext; print(CryptContext(['bcrypt']).hash('TU_PASSWORD'))\""
```
Pega la salida en `ADMIN_PASSWORD_HASH=`.

---

## Paso 6 — Configurar variables del frontend

```bash
cd /opt/vulnscanner/frontend
cat > .env.production << 'EOF'
BACKEND_URL=http://backend:8000
NEXT_PUBLIC_APP_URL=https://scanner.tudominio.com
EOF
```

---

## Paso 7 — Primer build y deploy

```bash
cd /opt/vulnscanner

# Build de todas las imágenes (incluye compilar el engine C)
docker compose build
# Puede tardar 5-10 min la primera vez

# Arranque en producción
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d

# Verificar que todos los servicios están en pie
docker compose ps
```

Estado esperado — todos deben aparecer como `Up` o `healthy`:

| Servicio | Rol |
|----------|-----|
| `backend` | FastAPI API |
| `worker` | Celery worker (escaneos) |
| `beat` | Celery Beat (scheduled scans) |
| `frontend` | Next.js SSR |
| `postgres` | Base de datos |
| `redis` | Cache + broker |

Ver logs:
```bash
docker compose logs -f backend worker
```

---

## Paso 8 — Verificar migraciones

El backend ejecuta `alembic upgrade head` automáticamente al arrancar.

```bash
# Verificar en logs
docker compose logs backend | grep -E "alembic|Running upgrade|head"

# Comprobar que las 9 migraciones están aplicadas
docker compose exec backend uv run alembic current
# Debe mostrar: 0009 (head)

# Si falla, ejecutar manualmente
docker compose exec backend uv run alembic upgrade head
```

---

## Paso 9 — SSL con Let's Encrypt

### Con Dokploy (recomendado):
1. Abre el panel en `http://<tu-ip>:3000`
2. **Servers → Domains → Add Domain**
3. Introduce `scanner.tudominio.com`
4. Activa "Enable SSL" → Dokploy emite el certificado automáticamente vía Traefik

### Sin Dokploy (Traefik manual):
Añade un servicio Traefik a `docker-compose.yml`:
```yaml
traefik:
  image: traefik:v3
  command:
    - "--providers.docker=true"
    - "--entrypoints.web.address=:80"
    - "--entrypoints.websecure.address=:443"
    - "--certificatesresolvers.le.acme.email=tu@email.com"
    - "--certificatesresolvers.le.acme.storage=/acme.json"
    - "--certificatesresolvers.le.acme.tlschallenge=true"
  ports:
    - "80:80"
    - "443:443"
  volumes:
    - /var/run/docker.sock:/var/run/docker.sock:ro
    - ./acme.json:/acme.json
```
```bash
touch acme.json && chmod 600 acme.json
```

---

## Paso 10 — Verificar que todo funciona

```bash
# Health checks
curl https://scanner.tudominio.com/api/v1/health/live
# → {"data": {"status": "ok"}}

curl https://scanner.tudominio.com/api/v1/health/ready
# → {"data": {"status": "ok", "db": "ok", "redis": "ok"}}

# Métricas Prometheus (monitoreo)
curl https://scanner.tudominio.com/metrics | head -20
```

Prueba manual completa:
1. Abre `https://scanner.tudominio.com` → debe cargar el login
2. Login con usuario admin
3. Crea un asset con una IP de tu red (ej: `192.168.1.1`)
4. Lanza un scan → el WebSocket debe mostrar progreso en tiempo real
5. Cuando termine, descarga el reporte PDF/CSV

---

## Paso 11 — Backups automáticos de PostgreSQL

```bash
mkdir -p /opt/vulnscanner/scripts /opt/vulnscanner/backups

cat > /opt/vulnscanner/scripts/backup.sh << 'EOF'
#!/bin/bash
set -e
BACKUP_DIR="/opt/vulnscanner/backups"
DATE=$(date +%Y%m%d_%H%M%S)

docker compose -f /opt/vulnscanner/docker-compose.yml exec -T postgres \
  pg_dump -U scanner scanner | gzip > "$BACKUP_DIR/scanner_$DATE.sql.gz"

# Retener solo los últimos 7 días
find "$BACKUP_DIR" -name "*.sql.gz" -mtime +7 -delete
echo "[$(date)] Backup completado: scanner_$DATE.sql.gz"
EOF

chmod +x /opt/vulnscanner/scripts/backup.sh

# Cron: backup diario a las 3 AM
(crontab -l 2>/dev/null; echo "0 3 * * * /opt/vulnscanner/scripts/backup.sh >> /var/log/vulnscanner-backup.log 2>&1") | crontab -

# Probar que funciona
/opt/vulnscanner/scripts/backup.sh && ls -lh /opt/vulnscanner/backups/
```

---

## Paso 12 — Seguridad post-deploy

```bash
# 1. Cerrar el panel de Dokploy al exterior
sudo ufw delete allow 3000/tcp

# 2. Cambiar contraseña admin desde /settings en el navegador

# 3. Activar 2FA TOTP
#    → /settings → "Enable 2FA" → escanear QR con Google Authenticator/Authy

# 4. Crear usuario operator para uso diario (no usar admin para todo)
curl -X POST https://scanner.tudominio.com/api/v1/users \
  -H "Authorization: Bearer <token-admin>" \
  -H "Content-Type: application/json" \
  -d '{"username": "operador", "password": "password-seguro", "role": "operator"}'

# 5. Si necesitas acceso programático, genera una API key
#    → /settings o POST /api/v1/api-keys

# 6. Revisar .env — ALLOWED_ORIGINS solo tu dominio
grep ALLOWED_ORIGINS /opt/vulnscanner/backend/.env
```

---

## Paso 13 — Workflow de actualizaciones futuras

```bash
# En tu PC de desarrollo — cuando tengas cambios listos:
git push origin main

# En el servidor:
cd /opt/vulnscanner
git pull origin main
docker compose build backend frontend worker
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d \
  --no-deps backend frontend worker beat

# Verificar logs post-deploy
docker compose logs -f --tail=50
```

Si hay nueva migración de BD, se aplica automáticamente al reiniciar el backend.
Verifica con:
```bash
docker compose exec backend uv run alembic current
```

---

## Checklist final antes de abrir al público

- [ ] `SECRET_KEY` es única y aleatoria (≥32 chars, no el ejemplo)
- [ ] `ADMIN_PASSWORD_HASH` configurado (no `ADMIN_PASSWORD` en plaintext)
- [ ] `DEBUG=false` en `.env`
- [ ] `ALLOWED_ORIGINS` apunta solo a tu dominio (sin wildcards)
- [ ] SSL/HTTPS activo — candado verde en el navegador
- [ ] `alembic current` muestra `0009 (head)`
- [ ] `/health/ready` devuelve `{"status":"ok","db":"ok","redis":"ok"}`
- [ ] WebSocket funciona — scan muestra progreso en tiempo real
- [ ] Backup automático activo — `crontab -l` muestra la línea
- [ ] Puerto 3000 (Dokploy) cerrado en ufw
- [ ] 2FA TOTP activado en cuenta admin

---

## Tiempo estimado total

| Paso | Tiempo |
|------|--------|
| Docker + Dokploy | 10 min |
| Firewall + router | 10 min |
| DNS + propagación | 5 min setup + 30 min espera |
| Clonar + `.env` | 15 min |
| Primer build y deploy | 15–20 min |
| SSL automático | 5 min |
| Backups + seguridad | 10 min |
| **Total activo** | **~1 hora** |
