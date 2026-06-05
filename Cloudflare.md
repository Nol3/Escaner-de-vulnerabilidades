# Cloudflare DNS — VulnScanner

> Complementa el Paso 3 de `lista.md`.
> Última actualización: 2026-05-11

---

## Decisión importante antes de empezar: ¿Proxy o DNS-only?

Cloudflare tiene dos modos por registro DNS:

| Modo | Icono | Qué hace | Recomendación |
|------|-------|----------|---------------|
| **DNS-only** | ☁️ gris | Solo resuelve DNS, tráfico va directo a tu IP | ✅ Para este proyecto |
| **Proxied** | 🟠 naranja | Tráfico pasa por Cloudflare (CDN, DDoS, oculta tu IP) | ⚠️ Requiere configuración extra |

**Recomendación: empieza con DNS-only (gris).**
- Más simple, sin capas intermedias
- Traefik + Let's Encrypt gestiona SSL directamente
- Los WebSockets del scanner funcionan sin fricción

Puedes activar el proxy naranja después si quieres ocultar tu IP de casa o añadir protección DDoS — ver sección al final.

---

## Opción A — Tienes un dominio comprado en otro registrador

### 1. Crear cuenta Cloudflare

Ve a https://cloudflare.com → **Sign Up** (gratis).

### 2. Añadir tu dominio a Cloudflare

1. En el dashboard → **Add a domain**
2. Escribe tu dominio: `tudominio.com`
3. Elige el plan **Free** → Continue
4. Cloudflare escanea tus DNS actuales y los importa automáticamente

### 3. Cambiar los nameservers en tu registrador

Cloudflare te dará dos nameservers, algo así:
```
aida.ns.cloudflare.com
brad.ns.cloudflare.com
```

Ve al panel de tu registrador (Namecheap, Porkbun, GoDaddy, etc.) y reemplaza los nameservers actuales por los de Cloudflare.

- **Namecheap**: Domain List → Manage → Nameservers → Custom DNS → pega los dos
- **Porkbun**: Domains → NS → pega los dos
- **GoDaddy**: My Products → DNS → Nameservers → Change → Custom

Propagación: **5–30 minutos** normalmente, hasta 24h en casos raros.

Cloudflare te avisa por email cuando los nameservers están activos.

### 4. Añadir el registro A para el scanner

Una vez los nameservers estén activos:

1. Dashboard → tu dominio → **DNS → Records**
2. Clic en **Add record**
3. Rellena así:

| Campo | Valor |
|-------|-------|
| Type | A |
| Name | `scanner` |
| IPv4 address | `<tu-ip-publica>` |
| Proxy status | **DNS only** (nube gris) |
| TTL | Auto |

4. **Save**

Resultado: `scanner.tudominio.com` apuntará a tu servidor.

### 5. Verificar

```bash
# Desde cualquier terminal (puede tardar unos minutos)
dig scanner.tudominio.com +short
# Debe devolver tu IP pública

# O con nslookup
nslookup scanner.tudominio.com
```

---

## Opción B — Comprar el dominio directamente en Cloudflare

Cloudflare Registrar vende dominios **a precio de coste** (sin margen), más barato que muchos registradores.

1. Dashboard → **Domain Registration → Register Domains**
2. Busca tu dominio → cómpralo (~$8–12/año para `.com`)
3. Los nameservers ya son de Cloudflare automáticamente — **sáltate el paso 3 de la opción A**
4. Ve directamente a añadir el registro A (paso 4 de arriba)

---

## Actualizar la IP automáticamente (IP dinámica)

Si tu IP pública cambia (aunque dijiste que es fija, por si acaso):

### Con el cliente oficial cloudflared:

```bash
# Instalar cloudflared
curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb -o cloudflared.deb
sudo dpkg -i cloudflared.deb
```

### Con un script + API de Cloudflare (más simple):

```bash
cat > /opt/vulnscanner/scripts/update-dns.sh << 'EOF'
#!/bin/bash
# Necesitas: CLOUDFLARE_TOKEN, ZONE_ID, RECORD_ID
# Obtén el Zone ID en: Dashboard → tu dominio → Overview → API section
# Obtén el Record ID con: curl -X GET "https://api.cloudflare.com/client/v4/zones/ZONE_ID/dns_records" \
#   -H "Authorization: Bearer TOKEN" | jq '.result[] | select(.name=="scanner.tudominio.com") | .id'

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

---

## Opcional — Activar el proxy naranja (Cloudflare CDN)

Solo hazlo si quieres **ocultar tu IP de casa** o añadir protección DDoS.

### Pasos para activarlo correctamente:

**1. Cambiar el registro A a proxied:**

DNS → Records → edita el registro A → cambia la nube a naranja (Proxied).

**2. Configurar el modo SSL en Cloudflare:**

Ve a **SSL/TLS → Overview** y selecciona:

```
Full (strict)
```

> **Por qué Full (strict):** Con proxy naranja, Cloudflare conecta a tu servidor como cliente.
> "Full (strict)" exige que tu servidor tenga un certificado válido (Let's Encrypt vía Traefik — ya lo tienes).
> Nunca uses "Flexible" — termina SSL en Cloudflare pero envía HTTP plano a tu servidor.

**3. Habilitar WebSockets:**

Ve a **Network → WebSockets** → activar toggle **On**.

Esto es necesario para `/ws/scans/{id}` (progreso de scans en tiempo real).

**4. Deshabilitar el caché para la API:**

Ve a **Rules → Cache Rules → Create rule**:
```
If: hostname equals scanner.tudominio.com AND path starts with /api/
Then: Cache status = Bypass
```

Evita que Cloudflare cachee respuestas de la API.

**5. Verificar que los headers llegan correctamente:**

El backend ya tiene `--proxy-headers --forwarded-allow-ips='*'` en el comando de uvicorn (docker-compose.prod.yml), así que los headers `X-Forwarded-For` de Cloudflare se procesarán correctamente.

---

## Resumen rápido (DNS-only, el camino más corto)

```
1. cloudflare.com → Add domain → plan Free
2. Cambiar nameservers en tu registrador
3. DNS → Add record:
     Type: A
     Name: scanner
     IP: <tu-ip>
     Proxy: OFF (gris)
4. dig scanner.tudominio.com → debe devolver tu IP
5. Continuar con Paso 4 de lista.md
```

Tiempo estimado: **10 min** (más 5–30 min de propagación DNS).
