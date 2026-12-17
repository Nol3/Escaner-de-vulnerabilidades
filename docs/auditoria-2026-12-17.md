# Escáner de Vulnerabilidades — Auditoría, benchmark y plan de evolución

**Fecha:** 2026-12-17  
**Repositorio auditado:** `C:\Users\aleja\Desktop\Escaner-de-vulnerabilidades` · `github.com/Nol3/Escaner-de-vulnerabilidades` (público)  
**Commit auditado:** `a33d6c9` (`Cloudflare`, rama `main`)  
**Naturaleza:** auditoría **read-only**; no se modificó código de la aplicación en esta tanda. Este documento y `README_PROPUESTA.md` son los entregables.

---

## Resumen ejecutivo del orquestador

**Veredicto:** la idea, el stack y la historia del proyecto son fuertes, pero **el estado actual no es publicable como proyecto estrella**. Hay fallos P0 que impiden que un clon limpio arranque, que el worker escanee, que las tareas con CVEs terminen y que la autenticación sea segura.

Lo que encontré, verificado ejecutando el repositorio y no infiriéndolo:

- **CI:** Backend CI en rojo en el último push (`run 27011541754`), Frontend CI en verde, C Engine CI roto porque comprueba `engine/scanner` pero el Makefile genera `vuln-scanner`. En local: `ruff` 11 errores y `mypy` 58.
- **Tests:** con el lock actual (`bcrypt==5.0.0` + `passlib==1.7.4`) pytest ni siquiera arranca (`ValueError` en `tests/conftest.py:57`). Forzando `bcrypt==4.0.1`: **113 pasan, 19 fallan**; 16 de los fallos son del pool async reutilizado entre event loops y 3 son tests con la firma vieja de `get_current_user`.
- **Motor C:** compila, pero como uid 1000 (y también en Docker con `--user 1000 --cap-add NET_RAW`) **no puede abrir el socket raw**, devuelve `ports: []`, exit code 0 y ningún error. Con `-p 65530-65535` **segfault** (exit 139). El flag `-U` no ejecuta UDP: es código muerto.
- **Worker:** los tasks Celery llaman `asyncio.run()` por tarea contra un engine SQLAlchemy global. Probado: el primer loop va, el segundo falla con `AttributeError` y el tercero con `InterfaceError: another operation is in progress`. Es la misma causa que los 16 tests fallidos.
- **Auth:** `/auth/refresh` hace `role = user.role.value if user else "admin"`; un usuario desactivado no lo encuentra el repo (`is_active == True`) y recibe un access token **admin**. Además, el RBAC solo se aplica en usuarios/tags/schedules: **14 rutas usan `verify_token`** y permiten a un viewer escanear, borrar activos, descubrir redes o leer auditoría.
- **Datos y reportes:** `generate_report_html` inserta banners/descripciones sin escapar (probado: `<script>` y `<img src=file:///etc/passwd>` salen crudos en el HTML; WeasyPrint además descarga recursos externos). El frontend guarda access y refresh en `localStorage` y en una cookie JS, y el logout no avisa al backend.
- **TOTP:** la página de settings manda el `otpauth://` completo (que contiene el secreto) a `api.qrserver.com`; los backup codes se generan en backend pero la UI nunca los muestra y se guardan en claro.
- **Arranque:** `run.sh` y `run.bat` copian `.env.example`, que trae `ADMIN_PASSWORD` y `ADMIN_PASSWORD_HASH` vacío → el `lifespan` lanza `ValueError` y el backend no inicia.

**Puntuación honesta (0–10):**

| Dimensión | Nota | Motivo |
|---|---:|---|
| Concepto y stack | 8 | C raw sockets + FastAPI async + Celery + Next.js 15 es una historia excelente |
| Seguridad de la plataforma | 2 | Bypass de auth, RBAC sin aplicar, tokens en JS, inyección HTML |
| Fiabilidad de ejecución | 2 | Worker no escanea, loop async roto, motor segfaulta, arranque roto |
| Calidad de código | 4 | Buena separación repos/services, pero mypy strict roto y validación desigual |
| UX/UI | 4 | Funcional y legible, pero básica, errores silenciados y sin búsqueda/filtros |
| Tests y CI | 3 | Buena intención (testcontainers, e2e); CI backend rojo y huecos en tareas/reportes |
| Documentación | 3 | Mucho volumen, pero afirma cosas que el código no hace |
| Potencial portfolio | 8 | Con P0 cerrados y el rediseño, compite bien como pieza de ciberseguridad |

**29 hallazgos:** 12 P0, 11 P1, 6 P2. El plan de ejecución está al final en 8 fases; la Fase 0–2 restaura lo básico, la 3–4 arregla dominio y reportes, la 5–6 rediseña y asegura CI, y la 7 lleva el proyecto al portfolio.

---

## Evidencia ejecutada (reproducible)

| Comprobación | Resultado real |
|---|---|
| `git status --short --branch` / `git log` | Limpio, `main...origin/main`, HEAD `a33d6c9`; 153 archivos versionados; ~11.7k líneas sin locks |
| GitHub Actions (API) | Backend CI `failure` (run 27011541754, 2026-06-05); Frontend CI `success`; C Engine CI `failure` (run 24783540333, 2026-04-22) |
| `uv sync --extra dev` + `uv run pytest tests/ -q` | `INTERNALERROR` en `tests/conftest.py:57` (`ValueError` de bcrypt 5.0/passlib 1.7.4) |
| Forzando `bcrypt==4.0.1`: `python -m pytest tests/ -q` | **113 passed, 19 failed**, 32 s; 16 fallos async (`InterfaceError`/`AttributeError`), 3 tests de rol con firma obsoleta |
| `uv run ruff check .` | 11 errores (10× F401, 1× F821) + aviso de TOML inválido en `pyproject.toml:39` (`[tool.uv.scripts]`) |
| `uv run mypy app/` | 58 errores en modo strict |
| Motor C en WSL (gcc) | Compila con 1 warning; uid 1000 → `socket ... Operation not permitted`, `ports: []`, `exit 0`; `-U -p 80-80` hace el mismo TCP; `-p 65530-65535` → **SIGSEGV (139)** |
| Docker capacity probe | `--cap-add NET_RAW --user 1000:1000` → 3× `Operation not permitted`; sin `--cap-add` → 3× igual; con root sí abre el socket |
| Probe SQLAlchemy en 3 `asyncio.run` seguidos | loop 1 OK; loop 2 `AttributeError: 'NoneType' object has no attribute 'send'`; loop 3 `InterfaceError: another operation is in progress` |
| Probe Pydantic `ScanCreate` | `192.168.1.100` y `10.0.0.5` **rechazados** (“private network”); `127.0.0.1` y `::1` rechazados; `8.8.8.8` permitido |
| Probe `Severity.CRITICAL.upper()` | `AttributeError: 'Severity' object has no attribute 'upper'` |
| Probe `generate_report_html` | `<script>alert(1)</script>` y `<img src=file:///etc/passwd>` presentes sin escapar |
| Probe `/docs` (TestClient) | 200, cabecera `CSP: default-src 'self'`, HTML carga `cdn.jsdelivr.net` → Swagger UI bloqueado por CSP |
| `.env.example` | `ADMIN_PASSWORD=changeme` (l. 10) y `ADMIN_PASSWORD_HASH=` vacío (l. 13) → `main.py` lanza `ValueError`; `SECRET_KEY` de ejemplo es conocida |

---

## Agente 1 — Auditor de Seguridad y Código

### P0 — bloquean publicación y uso real

| ID | Hallazgo | Evidencia (archivo:línea) | Impacto | Fix |
|---|---|---|---|---|
| **P0-01** | **Escalada a admin vía refresh de usuario desactivado** | `auth.py:235-236`; `user_repo.py:14-17`; `deps.py:46-65` | Un viewer desactivado con refresh válido obtiene access token **admin** durante 7 días; `get_current_user` no comprueba `is_active` ni rol en DB | Si `user is None` → 401; comprobar `is_active` y rol en DB por petición (o caché corta); rotar refresh con `jti`/familia y revocación en logout/desactivación |
| **P0-02** | **El worker no puede escanear y lo oculta** | `backend/Dockerfile:34`; `docker-compose.yml:49-51`; `tcp_scan.c:54-57`; `scanner.c` `scan_port_thread` | `USER appuser` pierde capabilities aunque se use `cap_add` (verificado en Docker); cada puerto devuelve `PORT_FILTERED`; JSON `ports: []`, exit 0 → scans “done” sin hallazgos | Dar `setcap cap_net_raw+ep` al binario (y `cap_drop: ALL`), o separar un helper privilegiado mínimo; detectar `EPERM` y abortar con error explícito; healthcheck de capacidad; test de integración con puerto abierto |
| **P0-03** | **Pool async atado al primer event loop** | `tasks.py:97,203,249`; `db/session.py:8-16` | En Celery, la primera tarea del proceso funciona y las siguientes fallan; en pytest, 16 tests de integración/repo fallan por lo mismo | Un loop persistente por proceso worker (`new_event_loop` + `worker_process_init`), o `NullPool`/engine nuevo por tarea y `dispose`; en tests, engine por sesión o `asyncio_default_fixture_loop_scope=session`; test de dos tareas consecutivas |
| **P0-04** | **Desbordamiento de heap en el motor C** | `engine/src/scanner.c:46,68`; `scanner.c:42-44` | `uint16_t port <= 65535` desborda a 0 → bucle infinito y escritura fuera de `results`; **SIGSEGV confirmado** en WSL y Docker; `port_start > port_end` produce `calloc` con tamaño negativo | Índice `int`; validar `1 ≤ start ≤ end ≤ 65535` en C y API; `calloc(total)` con `size_t`; test 65535 y rangos inválidos |
| **P0-05** | **Todo scan con CVEs revienta después de guardar y duplica al reintentar** | `tasks.py:71-93`; `cve_service.py` devuelve `Severity`; `scanner.h` | `(cve["severity"]).upper()` lanza `AttributeError` con el enum; el `except` marca `FAILED` y `self.retry` repite el scan, insertando de nuevo puertos/CVEs; si falla la notificación tras `dec()`, el gauge baja dos veces | Normalizar severidad a `StrEnum`/string una vez; guardar idempotente (unique `(scan_id, port)` y borrar/upsert); marcar `DONE` solo al final; separar métricas/notificaciones para que no cambien el estado; no reintentar errores de programación |
| **P0-06** | **Un clon limpio no arranca** | `.env.example:10,13`; `main.py:51-55`; `run.sh:36-51`; `run.bat:64-73` | `run.*` copia el ejemplo con `ADMIN_PASSWORD` no vacío y hash vacío → `ValueError` en `lifespan`; en Windows además queda una `SECRET_KEY` de ejemplo conocida | Ejemplo con `ADMIN_PASSWORD=` vacío o script que genere hash; `run.bat` igual que `run.sh`; validar `SECRET_KEY` ≥32 chars y no placeholder; smoke test de compose en CI |
| **P0-07** | **Lock rompe auth y tests; Backend CI rojo** | `backend/uv.lock` (`bcrypt==5.0.0`), `pyproject.toml:17`; `conftest.py:57`; workflows | `passlib` 1.7.4 es incompatible con bcrypt 5 → ni hashear ni verificar; CI backend falla; además `ruff` 11 y `mypy` 58 | Migrar a `pwdlib[argon2]` o `bcrypt` directo (recomendado), o pin `bcrypt<4.1`; regenerar lock; arreglar lint/mypy; quitar `[tool.uv.scripts]` inválido |
| **P0-08** | **Inyección HTML en el PDF + carga de recursos externos** | `report_service.py:31-66,86` | Banner/servicio/versión/descripción salen crudos; WeasyPrint puede leer `file://` o hacer HTTP (SSRF/lectura local/spoof de PDF) | `markupsafe.escape`/Jinja2 autoescape en todos los campos; `url_fetcher` que solo permita `data:`; test de payload malicioso; generar PDF fuera del event loop |
| **P0-09** | **Tokens en JS y logout sin efecto real** | `frontend/lib/auth.ts:11-39`; `lib/api.ts`; `components/LogoutButton.tsx`; `auth.py:133-137` | Access/refresh en `localStorage` y cookie JS `vuln-scanner-token`; XSS roba 7 días de sesión; cookies httpOnly del backend se ignoran; logout solo limpia cliente, el refresh sigue válido; middleware confía en cookie no verificada | Modelo cookie-only: el backend emite httpOnly/Secure/SameSite y el frontend no guarda tokens; logout llama `POST /auth/logout`; refresh rotation + revocación; middleware solo comprueba presencia y las páginas/BFF validan |
| **P0-10** | **RBAC sin aplicar; API keys muertas** | `scans.py` (14× `Depends(verify_token)`); `apikeys.py:41,51,71`; `deps.py:75-91` | Un viewer crea/borra assets, lanza/cancela scans, descubre redes, lee auditoría y crea API keys; `get_api_key_user` no se usa en ninguna ruta y el endpoint no permite expiración | Matriz de roles por ruta (`viewer` solo lectura; `operator` muta scans/assets; `admin` usuarios/claves/auditoría); wiring real de `ApiKey` o retirarla; tests 403 por rol |
| **P0-11** | **Política de objetivos invertida y sin ligar al activo** | `schemas/scan.py:36-59`; README:49-56,92 | Rechaza RFC1918 (el caso de uso principal y el quickstart) y permite cualquier IP pública; `target_ip` no se valida contra el `subnet` del asset; `AssetCreate.subnet` es `str` libre | `TargetPolicy`: target ∈ CIDR del asset, allowlist `SCAN_ALLOWED_CIDRS`, bloquear loopback/link-local/metadata salvo dev; privadas permitidas por configuración; auditoría del objetivo |
| **P0-12** | **Fuga del secreto TOTP y backup codes inutilizables** | `settings/page.tsx:111`; `auth.py:141-157`; `backup_code_repo.py:39-47` | El `otpauth://` con el secreto viaja a `api.qrserver.com`; la UI no muestra `backup_codes` (el tipo TS ni lo declara); se guardan en claro; `/totp/setup` desactiva MFA antes de verificar y no pide contraseña | QR local (`qrcode.react`) o mostrar solo el secreto; mostrar códigos una vez y guardar hash; reautenticar con contraseña para setup/disable; no desactivar TOTP hasta verificar el nuevo código |

### P1 — necesarios para un proyecto estrella

| ID | Hallazgo | Evidencia | Impacto / fix |
|---|---|---|---|
| **P1-01** | WebSocket sin auth y con sesión DB retenida | `main.py:162-198` | Cualquiera consulta estado de scans; cada conexión mantiene un `AsyncSession` del pool mientras hace polling cada 2 s (agotamiento de pool). Eliminar o rediseñar con token, canal Redis pub/sub y sesión por lectura |
| **P1-02** | Schedules saltan la validación de objetivo | `schemas/schedule.py:10-24`; `tasks.py:184-200` | `target_ip` es texto libre (sin IP, sin CIDR, longitud ilimitada) y se ejecuta sin `TargetPolicy`. Reutilizar el mismo validador/dominio; validar `first_run_at` |
| **P1-03** | UDP anunciado pero inexistente; motor frágil/silencioso | `scanner.c` no llama `udp_scan`; `main.c:46`; `banner.c:29-44` | README promete UDP; `-U` no cambia nada; servicio se adivina por una tabla de 16 puertos; un solo SYN sin reintento y `recv` descarta tráfico ajeno; DNS inverso bloquea sin timeout. Implementar UDP de verdad o retirarlo de docs/API; fingerprint por cabecera, no solo por puerto |
| **P1-04** | Enriquecimiento CVE por keyword | `cve_service.py:124-166` | `keywordSearch="http 1.18.0"` (el producto real, nginx, se pierde) y `resultsPerPage=5`; falsos positivos/negativos; NVD secuencial por puerto. Normalizar `product/version → CPE`, cachear por CPE, concurrencia acotada y exponer `matched_by`/confianza |
| **P1-05** | Validación y errores inconsistentes | `scan.py:10`; `scans.py:57-90`; `scan_repo.py:122`; `scans.py` bulk | `subnet` sin CIDR/longitud; asset duplicado → 500; `?status=foo` → KeyError 500; `limit` sin cota; `BulkImportError.error=str(exc)` filtra detalles; soft-delete deja el unique ocupado y no permite recrear. 409/422 explícitos, límites y `IntegrityError` controlado |
| **P1-06** | Hardening de sesión y abuso | `auth.py`; `limiter.py`; `deps.py:65`; `docker-compose.prod.yml:18` | Sin rotación/revocación de refresh; rate limit en memoria por proceso (con `--workers 2` se duplica) y `--forwarded-allow-ips='*'` permite spoof de IP; login filtra usuarios por timing (no hace bcrypt si no existe); `role` por defecto `admin` en token; tests que lo codifican; `/docs` roto por CSP (`main.py:100`) y métricas con `path` crudo (cardinalidad) |
| **P1-07** | Reportes y métricas engañosas | `report_service.py:96-106`; `scan_repo.py:300-330` | CSV sin neutralizar fórmulas (`=`, `+`, `-`, `@`); PDF síncrono bloqueando el worker/loop; `risk_summary` cuenta vulnerabilidades de assets borrados y scans antiguos; dashboard hace 9 `count()` secuenciales. Añadir resumen ejecutivo, prioridad y alcance del último scan por activo |
| **P1-08** | UX con errores silenciados y flujos incompletos | `app/page.tsx:12-16`; `app/assets/page.tsx:11-15`; `lib/api.ts` | Server Components con `catch {}` muestran ceros/lista vacía si el token expiró o el backend cae; sin refresh token, el middleware rebota `/login → /`; no hay UI de filtros/búsqueda, schedules, API keys, diff ni CSV; `request()` pisa `headers` al esparcir `init` después; sin estados accesibles/responsive |
| **P1-09** | CI y huecos de tests | `.github/workflows/engine-ci.yml:27`; `test_role_auth.py`; `e2e/flows.spec.ts` | Engine CI busca `engine/scanner` (el binario es `vuln-scanner`); sin tests de `run_scan_task`, reportes, RBAC ni WebSocket; E2E depende de credenciales `changeme` y de un stack que hoy no arranca; no hay `test:e2e` en CI ni vitest real |
| **P1-10** | Deriva entre documentación y realidad | `TODO.md`; `TO_DO_PRODUCTION.md`; `README.md`; `LICENSE` | Se marcan hechos UDP, CI, API keys, backup codes, A5 (“`is_private` no bloqueado” es falso); README dice DB en localhost:5432 pero compose no publica 5432; README dice “All rights reserved” y `LICENSE` es GPL-3.0; falta `SECURITY.md` y aviso de uso autorizado |
| **P1-11** | Hardening de despliegue | `docker-compose.yml:103-105`; `docker-compose.prod.yml`; `main.py:29-45` | Postgres con `scanner/scanner` también en prod si no se sobrescribe; Redis sin auth; `_bootstrap_admin` hace count→insert con 2 workers (carrera); `prod` confía en cabeceras de proxy de cualquiera. Secretos obligatorios por entorno, Redis auth, bootstrap idempotente (`ON CONFLICT`) |

### P2 — deuda y pulido

| ID | Hallazgo | Fix |
|---|---|---|
| **P2-01** | Código muerto/duplicado: `discovery_service.py` (nmap/ping) frente a `discover_service.py`; `cve-mapper/` duplica `cve_service`; `get_api_key_user` sin usar y con F821 | Dejar un solo camino por capacidad, borrar o documentar el mapper como herramienta standalone |
| **P2-02** | Índices/FK y paginación: faltan índices en FKs y `status`; `limit` sin cota; N+1 en dashboard | Índices `(asset_id, id DESC)`, `status`, `port_results(scan_id)`, `vulnerabilities(port_result_id)`; `limit` acotado; agregados en una query |
| **P2-03** | Configuración sin validar: `secret_key` sin longitud, `allowed_origins` sin comprobar en prod; `[tool.uv.scripts]` no existe en uv 0.11 | `field_validator` para secretos/orígenes; borrar sección inválida o usar scripts de shell documentados |
| **P2-04** | Descubrimiento crea assets con `subnet=IP` sin normalizar y sin etiqueta; rango máximo /22 | Normalizar CIDR, `source=discovery`, etiqueta y límite configurable |
| **P2-05** | UX de arranque: `run.bat` no genera clave; logs de engine en stderr por cada puerto; mensajes de error en inglés | Paridad Windows/Linux, log de permiso una sola vez, mensajes ES/EN coherentes |
| **P2-06** | Calidad frontend: sin tests unitarios reales, sin axe/Lighthouse, sin `e2e` en CI, sin `loading.tsx` en subrutas | Vitest + React Testing Library, Playwright en CI, axe en páginas, presupuesto de bundle |

### Lo que está bien (no romper)

- La separación **repositorios → servicios → endpoints** es razonable y permite refactorizar sin reescribir.
- **Alembic con 11 migraciones**, testcontainers con Postgres real y `uv.lock` son buena base de calidad.
- **Structlog + Prometheus + health live/ready + audit log + soft delete + tags + schedules** ya están esbozados; el problema es de ejecución y seguridad, no de concepto.
- El **motor C con hilos** y el envelope `APIResponse` son piezas diferenciales si se arreglan y se documentan con honestidad.

---

## Agente 2 — Analista de Competencia y Benchmarking

**Referencia de búsqueda:** `duckduckgo.com/?q=escaner+de+vulnerabilidades`, resultados principales de Google y fichas públicas de Tenable Nessus, OpenVAS/Greenbone, Qualys VMDR, Rapid7, Trivy, Snyk, OWASP ZAP y Nuclei; para señales de priorización, FIRST EPSS y CISA KEV. Es un benchmark cualitativo de producto, no una prueba comparativa de detección.

### Benchmark Gap Matrix

| Dimensión | Referentes visibles | Estado real Nol3 (con evidencia) | Gap | Decisión |
|---|---|---|---|---|
| **Profundidad de detección** | Nessus: librería enorme de plugins/VTs, fingerprint remoto, auditoría autenticada, CVEs por CPE; OpenVAS: feeds NVT | SYN scan propio; `service` por tabla de 16 puertos; 1 lectura de banner; sin TLS, sin auth scan, sin CPE | Muy alto | **No clonar un feed.** Posicionar “exposición de red autocontenida” y endurecer fingerprint: producto/versión desde cabeceras, TLS/JA3 básico, CPE determinista |
| **Enriquecimiento y priorización** | CVSS v4, EPSS y VPR (Nessus); núcleo de gestión de vulnerabilidades | NVD por `keywordSearch` (hasta 5 resultados), EPSS/KEV se calculan pero **la UI no los muestra** | Muy alto | **Adoptar**: CPE + confianza, EPSS/KEV visibles y un “priority score” explicable (KEV > EPSS > CVSS > exposición) |
| **Gestión de activos y alcance** | Inventario, grupos, propietario, ventanas de escaneo, credenciales, allowlists | Assets con subnet libre, tags y soft delete; el target no se valida contra el asset; RFC1918 bloqueado | Alto | **Adoptar**: `TargetPolicy` ligada al activo + allowlist de compromiso; tags y propietario; ventana/rate limit por activo |
| **Automatización** | Programación, colas, reintentos, recuperación, agentes | Schedules + beat; pero tareas rotas por loop, solo se recuperan `RUNNING` (`PENDING` no), sin idempotencia | Alto | **Adoptar**: worker fiable, recuperación de `PENDING/RUNNING`, cancelación consistente, reintentos selectivos |
| **Reporting** | Informe ejecutivo y técnico, evolución histórica, remediación, export PDF/CSV/API | PDF/CSV básicos; inyección HTML; sin resumen ejecutivo ni tendencia; CSV sin neutralizar | Alto | **Adoptar**: plantilla segura, portada ejecutiva, tabla priorizada, “por qué”, remediación NVD, CSV seguro, diff entre scans |
| **Velocidad y concurrencia** | Escaneo paralelo, timeouts adaptativos, caché, backoff | 256 hilos fijos por lote; timeout 2 s por puerto; /24 completo o 65535 supera el timeout de 300 s; NVD secuencial | Medio | **Adoptar**: pool acotado, presupuesto de tiempo por scan y por fase, concurrencia NVD limitada, progreso real |
| **UX/UI** | Dashboards con onboarding, filtros, drill-down, severidad clara, accesibilidad | Next.js 15 funcional, tema gris/rojo, sin búsqueda, sin filtros, errores silenciados, sin responsive cuidado | Alto | **Adoptar**: design system del portfolio (navy + azul/cian, Space Grotesk/JetBrains Mono), severidad como color semántico, estados vacío/carga/error |
| **Documentación y confianza** | README con límites, demo, changelog, SECURITY.md, CI verde, licencia clara | README sobreafirma (UDP, CI, quickstart), CI rojo, licencia GPL-3.0 frente a “All rights reserved” | Alto | **Adoptar**: docs verificables, badge solo si CI verde, demo estática con fixtures, licencia coherente, aviso de uso autorizado |
| **Ética y uso defensivo** | Alcance autorizado, credenciales, auditoría, minimización de datos | Sin allowlist de compromiso; cualquiera puede lanzar scans públicos; audit log parcial | Crítico | **Adoptar**: alcance autorizado por activo, RBAC real, rate limit, auditoría de acciones y retención de datos |

### Qué incorporar (ordenado por impacto / viabilidad)

1. **Priorización visible**: CPE + EPSS + KEV + “por qué este CVE primero”. Es la mayor brecha percibida y la más barata de cerrar con lo ya esbozado.
2. **Alcance autorizado**: `TargetPolicy` y RBAC. Sin esto, el escáner es un riesgo, no un producto.
3. **Reporte ejecutivo seguro**: portada con riesgo, tabla ordenada por prioridad, remediación y límites declarados.
4. **UX de familia Nol3**: tokens del portfolio, navegación clara, filtros y estados.
5. **Honestidad de producto**: UDP fuera o implementado; “stealth” no prometido sin capability; demo estática con datos etiquetados.

**No hacer** (por ahora): feed de plugins tipo Nessus, escaneo autenticado multi-OS, agente instalado, cumplimiento PCI/FedRAMP. Son otra empresa y diluyen el foco.

---

## Agente 3 — Arquitecto de Software

### Decisión macro

**Monolito modular con dos procesos** (API async + worker Celery + beat), Postgres como fuente de verdad, Redis como broker/caché/eventos y Next.js como BFF mediante rewrite. Nada de microservicios. La arquitectura actual sirve; hay que corregir las fronteras, no reescribirla.

```
┌─────────────────────┐  /api/* rewrite   ┌────────────────────────────┐
│ Next.js 15 (3000)   │ ────────────────► │ FastAPI (8000)             │
│ Server Components   │                   │ routers → services → repos │
│ Client islands      │                   │ TargetPolicy · RBAC · audit│
└─────────────────────┘                   └───────┬────────────┬───────┘
                                                  │            │
                                     ┌────────────▼───┐   ┌────▼─────────┐
                                  ┌──►│ PostgreSQL      │◄──│ Redis        │
                                  │   └─────────────────┘   └────▲─────────┘
                                  │                              │ broker/caché
                                  │        ┌─────────────────────┴──────┐
                                  └────────│ Celery worker + beat        │
                                           │ loop persistente por proceso│
                                           └──────────────┬───────────────┘
                                                          │ subprocess (cap raw)
                                                    ┌─────▼──────┐
                                                    │ C engine   │
                                                    └────────────┘
```

### Estructura objetivo

```
engine/
  src/                 # main, scanner, tcp_scan, udp_scan, banner, dns, json_output
  include/             # cabeceras fuera de src (hoy mezcladas)
  tests/               # harness Python: open/closed/filtered, 65535, sin CAP_NET_RAW
backend/app/
  main.py              # composition root: middlewares, routers, health, metrics
  core/                # config validada, security, logging, metrics, limiter
  db/                  # models, session, migrations
  api/v1/              # routers finos; deps RBAC; sin lógica de negocio
  schemas/             # contratos Pydantic (IPvAnyAddress, límites, envelopes)
  domain/              # NUEVO: target_policy, priority, fingerprint, cve_match (puro)
  services/            # casos de uso (scan, report, discovery, notification)
  repositories/        # SQL, sin acceso directo desde servicios
  workers/             # celery_app, runtime (loop+engine), tasks
  reports/             # templates Jinja2 + render dist + url_fetcher seguro
backend/tests/{unit,integration,contract}
frontend/
  app/ components/ui/ components/features/ lib/ e2e/
docs/                  # arquitectura, ADRs, auditoría, roadmap
```

### Decisiones técnicas clave

1. **Un loop por proceso worker.** `WorkerRuntime` crea `event_loop` + `AsyncEngine` + `async_sessionmaker` en `worker_process_init`; las tareas corren `runtime.run(coro)` y se hace `engine.dispose()` en `worker_process_shutdown`. Alternativa válida para tests: `NullPool` por engine. Un test de dos tareas seguidas debe estar en CI.
2. **Contrato de capacidad del motor.** El binario emite `schema_version`, `error_code` y `capabilities`; si no puede abrir raw socket devuelve error estructurado y código de salida ≠ 0. En imagen: `setcap cap_net_raw+ep /usr/local/bin/vuln-scanner` y `cap_drop: ["ALL"]`, `cap_add: ["NET_RAW"]`; o un servicio `scanner` aislado como root. **No** confiar en `cap_add` con `USER appuser` (verificado que no funciona).
3. **Dominio de alcance.** `TargetPolicy` valida `target ∈ CIDR(asset)`, `SCAN_ALLOWED_CIDRS`, bloqueo de loopback/link-local/metadata y `ALLOW_PRIVATE_TARGETS=true` por defecto solo si el despliegue lo autoriza; cada scan guarda `policy_version` y `target_reason` para auditoría.
4. **Pipeline CVE explicable.** `Fingerprint(product, version, source, confidence)` → `CPE` → consulta NVD por CPE en lotes con caché Redis → normalización → enriquecimiento EPSS/KEV → `Finding` con `matched_by` y `confidence`. Si no hay CPE fiable, se muestra “sin match fiable”, no se inventa una CVE.
5. **Sesiones cookie-only + rotación.** Access corto (15 min) y refresh con `jti`, familia y revocación; `logout` y desactivar usuario revocan; `get_current_user` consulta `is_active`/rol en DB; RBAC como dependencia por router con matriz explícita.
6. **Reportes seguros y fuera del loop.** Jinja2 autoescape; `url_fetcher` que solo permite `data:`; PDF en `run_in_threadpool` o tarea Celery; CSV con neutralización de fórmulas; resumen ejecutivo con alcance y límites.
7. **Observabilidad con cardinalidad controlada.** Métricas por plantilla de ruta (`/scans/{id}`), no por path crudo; `trace_id` también en logs del worker; health separado y `/docs` con CSP que permita su CDN o docs desactivadas en prod.
8. **Tests que reproducen los fallos.** testcontainers Postgres con engine por sesión (o `asyncio_default_fixture_loop_scope=session`), harness del motor C, contract tests del JSON del motor, tests de RBAC por matriz y de tareas con dos ejecuciones seguidas.

### Coherencia con F1-Steward y el portfolio

- Mismos tokens visuales: fondo `#050a18`, superficies `#080e1f/#0c1428`, borde `#162033`, acento azul→cian `#60a5fa/#22d3ee`, tipografías **Space Grotesk** + **JetBrains Mono**.
- El escáner aporta algo que F1-Steward no tiene: **infraestructura de seguridad y sistemas**. La narrativa compartida es “decisiones explicables y límites medidos”: allí citas verificadas y HITL; aquí prioridad explicable, alcance autorizado y reporte con evidencia.
- En el portfolio debe vivir como **segundo featured** (o “proyecto principal de seguridad”), no reemplazando el relato de F1-Steward sin decisión explícita.

---

## Agente 4 — Desarrollador Full-Stack / Core Engineer

Ejemplos completos de los cambios que atacan los P0. Sirven como base de las fases 1–4; no se han aplicado aún.

### 4.1 Motor C: bucle seguro y error de capacidad

`engine/src/scanner.c` (reemplazo del bucle y validación):

```c
scan_result_t *scan_run(const scan_config_t *cfg) {
    if (cfg->port_start < 1 || cfg->port_end > 65535 ||
        cfg->port_start > cfg->port_end) {
        return NULL; /* main debe reportar error estructurado */
    }
    scan_result_t *result = calloc(1, sizeof(scan_result_t));
    if (!result) return NULL;
    result->config = *cfg;

    size_t total = (size_t)(cfg->port_end - cfg->port_start) + 1;
    result->results = calloc(total, sizeof(port_result_t));
    if (!result->results) { free(result); return NULL; }

    /* ... DNS ... */
    for (int port = (int)cfg->port_start; port <= (int)cfg->port_end; port++) {
        /* pool acotado en vez de 256 hilos por lote */
    }
    /* compactar abiertos y result_count = open_count */
    return result;
}
```

`engine/src/tcp_scan.c` (devolver el error, no disfrazarlo):

```c
port_state_t tcp_syn_scan(const char *target_ip, uint16_t port, int timeout_sec) {
    int raw_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (raw_sock < 0) {
        return PORT_ERROR; /* nuevo estado; scanner.c aborta con error_code=CAP_NET_RAW */
    }
    /* ... resto del SYN ... */
}
```

`engine/src/main.c` debe comprobar `PORT_ERROR` una vez (no `perror` por puerto), escribir JSON con `error_code` y salir con código ≠ 0. En Docker: `setcap` en el build o helper privilegiado.

### 4.2 Worker: runtime con loop persistente (archivo nuevo `backend/app/workers/runtime.py`)

```python
from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any, TypeVar

from sqlalchemy.ext.asyncio import (
    AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine,
)

from app.core.config import settings

T = TypeVar("T")


class WorkerRuntime:
    """Un loop + engine por proceso worker. Evita reutilizar conexiones asyncpg
    desde event loops cerrados cuando Celery ejecuta varias tareas."""

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._engine: AsyncEngine | None = None
        self._sessions: async_sessionmaker[AsyncSession] | None = None

    def start(self) -> None:
        if self._loop is not None:
            return
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._engine = create_async_engine(
            settings.database_url, pool_pre_ping=True, pool_size=5, max_overflow=5
        )
        self._sessions = async_sessionmaker(self._engine, expire_on_commit=False)

    def run(self, coro: Coroutine[Any, Any, T]) -> T:
        self.start()
        assert self._loop is not None
        return self._loop.run_until_complete(coro)

    def sessions(self) -> async_sessionmaker[AsyncSession]:
        self.start()
        assert self._sessions is not None
        return self._sessions

    def stop(self) -> None:
        if self._loop is None:
            return
        if self._engine is not None:
            self._loop.run_until_complete(self._engine.dispose())
        self._loop.close()
        self._loop = None
        self._engine = None
        self._sessions = None


runtime = WorkerRuntime()
```

`backend/app/workers/celery_app.py` (enganche):

```python
from celery.signals import worker_process_init, worker_process_shutdown
from app.workers.runtime import runtime

@worker_process_init.connect
def _init_runtime(**_kwargs) -> None:
    runtime.start()

@worker_process_shutdown.connect
def _shutdown_runtime(**_kwargs) -> None:
    runtime.stop()
```

En `tasks.py`, sustituir `async with AsyncSessionLocal()` por `async with runtime.sessions()()` y `asyncio.run(_run())` por `runtime.run(_run())`. Además: normalizar severidades a string (`cve["severity"].value`), `save_results` idempotente (unique `scan_id+port`, upsert o borrado previo), marcar `DONE` tras guardar y notificar, y separar los `try` de métricas/notificaciones.

### 4.3 Dominio de alcance (archivo nuevo `backend/app/domain/target_policy.py`)

```python
from __future__ import annotations

import ipaddress

from app.core.config import settings


class TargetNotAllowed(ValueError):
    pass


def validate_target(asset_subnet: str, target_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(target_ip)
    net = ipaddress.ip_network(asset_subnet, strict=False)
    if addr.version != net.version or addr not in net:
        raise TargetNotAllowed("El objetivo no pertenece al CIDR del activo")

    if (addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_unspecified or addr.is_reserved) and not settings.allow_special_targets:
        raise TargetNotAllowed("Objetivo especial bloqueado (loopback/link-local/reservado)")

    if addr.is_private and not settings.allow_private_targets:
        raise TargetNotAllowed("Objetivo privado bloqueado por configuración")

    allowed = [ipaddress.ip_network(c, strict=False) for c in settings.scan_allowed_cidrs]
    if allowed and not any(addr in net_ for net_ in allowed):
        raise TargetNotAllowed("Objetivo fuera de SCAN_ALLOWED_CIDRS")
    return addr
```

Se usa en `POST /scans/assets/{id}/scan` y en la creación de schedules; ambos guardan `policy_version`. Config nueva: `ALLOW_PRIVATE_TARGETS=true|false`, `ALLOW_SPECIAL_TARGETS=false`, `SCAN_ALLOWED_CIDRS=[]`.

### 4.4 Refresh sin escalada (`backend/app/api/v1/endpoints/auth.py`)

```python
@router.post("/refresh", response_model=APIResponse[AccessTokenResponse])
@limiter.limit("30/minute")
async def refresh_access_token(request: Request, response: Response,
                               body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    token = body.refresh_token or request.cookies.get("refresh_token", "")
    if not token:
        raise HTTPException(status_code=401, detail="No refresh token provided")
    try:
        payload = decode_refresh_token_full(token)  # incluye sub + jti + exp
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")

    user = await UserRepository(db).find_by_username(str(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="User is not active")
    # comprobar jti/familia no revocada; emitir nuevo refresh y revocar el usado
    access_token = create_access_token(user.username, role=user.role.value)
    response.set_cookie("access_token", access_token, httponly=True,
                        secure=not settings.debug, samesite="strict",
                        max_age=settings.access_token_expire_minutes * 60)
    return ok(AccessTokenResponse(access_token=access_token))
```

`get_current_user` debe cargar el usuario por `sub` y rechazar inactivos; `decode` no debe dar `"admin"` por defecto (paso obligatorio).

### 4.5 Reporte seguro (`backend/app/services/report_service.py`)

```python
from markupsafe import escape
from weasyprint import HTML, default_url_fetcher


def _e(value: object) -> str:
    return str(escape("" if value is None else value))


def _safe_fetcher(url: str, *args, **kwargs):
    if url.startswith("data:"):
        return default_url_fetcher(url, *args, **kwargs)
    raise ValueError("External resources are disabled in reports")


def generate_report_html(scan: Scan) -> str:
    # ... usar _e(port.service), _e(port.version), _e(port.banner[:80]),
    # _e(vuln.description[:200]), _e(vuln.cve_id), _e(scan.target_ip) ...
    raise NotImplementedError


def generate_pdf(scan: Scan) -> bytes:
    return HTML(string=generate_report_html(scan), url_fetcher=_safe_fetcher).write_pdf()
```

Para CSV: si un campo empieza por `= + - @`, prefijarlo con `'`; trocear descripciones y escapar comillas. En producción, llamar `generate_pdf` dentro de `run_in_threadpool` o una tarea.

### 4.6 Arranque, dependencias y CI

- `pyproject.toml`: sustituir `passlib[bcrypt]>=1.7` por `pwdlib[argon2]>=0.2` (recomendado) o fijar `bcrypt<4.1`; borrar `[tool.uv.scripts]`; regenerar `uv.lock`.
- `.env.example`: `ADMIN_PASSWORD=` vacío; `ADMIN_PASSWORD_HASH=` vacío; los scripts `run.sh`/`run.bat` generan hash con `uv run python -m app.cli.hash_password "$ADMIN_PASSWORD"` y lo escriben; `SECRET_KEY` aleatoria en ambos.
- `.github/workflows/engine-ci.yml:27`: `test -x engine/vuln-scanner`; añadir `engine/tests/run_engine_tests.py` (servidor local + puerto abierto/cerrado + rango 65535 + expectativa sin CAP_NET_RAW).
- `backend-ci.yml`: añadir servicio Postgres o dejar testcontainers, ejecutar migraciones, y un job `frontend-e2e` con `npm ci && npm run build && npx playwright test` contra compose.
- `main.py`: CSP solo para respuestas de API o eximir `/docs`; usar `request.scope["route"].path` para la métrica; quitar `--forwarded-allow-ips='*'` y `--workers 2` o configurar el rate limiter con Redis (`storage_uri=settings.redis_url`).

### 4.7 Instalación, ejecución y uso autorizado (tras aplicar los cambios)

```bash
# Linux/macOS
chmod +x run.sh && ./run.sh
# Windows
run.bat

# API y docs
open http://localhost:3000
open http://localhost:8000/docs

# Crear activo y escanear un objetivo DENTRO del activo
curl -X POST http://localhost:8000/api/v1/scans/assets \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"subnet":"192.168.1.0/24","label":"laboratorio"}'
curl -X POST http://localhost:8000/api/v1/scans/assets/1/scan \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"target_ip":"192.168.1.10","port_start":1,"port_end":1024}'

# Tests y calidad
cd backend && uv sync --extra dev && uv run pytest tests/ -q
uv run ruff check . && uv run mypy app/
cd ../frontend && npm ci && npm run build
```

**Uso responsable:** escanear solo activos propios o con autorización escrita; `SCAN_ALLOWED_CIDRS` debe reflejar el alcance del compromiso; nunca exponer una instancia con credenciales de ejemplo; el informe debe declarar alcance, fecha y límites.

---

## Agente 5 — Portfolio, UI y Product Storytelling

### Estado actual en el portfolio

- **F1-Steward es el flagship** (`src/components/Projects.tsx`, bloque `Featured`, id `f1-steward`) y el portfolio lo declara “Proyecto principal” en `Hero`, `index.html` (meta/JSON-LD) y `src/i18n/translations.tsx`.
- El escáner ya existe como **card regular #1** en `Projects.tsx` (id 1, imagen `/projects/vuln_scanner.png`, `personal: true`, repo `Nol3/Escaner-de-vulnerabilidades`) y aparece en la evidencia de GitHub. No tiene ficha propia ni demo.
- Existe el patrón `public/f1-steward/index.html` + `public/f1-steward/caso-estudio/` y `public/demos/f1-steward/`; el escáner no tiene carpeta equivalente.

### Decisión de posicionamiento

Recomiendo **“segundo proyecto estrella · seguridad”** con su propio bloque featured (`id="escaner-de-vulnerabilidades"`) en lugar de sustituir a F1-Steward como proyecto principal global. Si la decisión es que sea el #1 del portfolio, hay que cambiar en la misma pasada: `Hero`, `index.html` meta/OG/JSON-LD, `llms.txt`, `sitemap.xml`, `translations.tsx` (ES/EN, “featured”, “evidence”, terminal), y el copy de “Proyecto principal”. No hacerlo a medias: el portfolio contiene la cadena “F1 Steward es el proyecto principal” en varios sitios.

### Ficha de proyecto (copy lista para adaptar)

- **Título:** Escáner de Vulnerabilidades
- **Tagline:** “Exposición de red con motor C propio, priorización CVE explicable y reportes con evidencia.”
- **Problema:** los escáneres lanzan cientos de CVEs sin decir qué mirar primero ni por qué; el alcance y la autorización suelen quedar fuera del flujo.
- **Solución:** motor SYN en C sobre sockets raw + API FastAPI async + Celery + dashboard Next.js; activos etiquetados, escaneos programados, CPE/EPSS/KEV y un score explicable; PDF/CSV con alcance y límites.
- **Arquitectura:** diagrama de la sección anterior; destacar el desacoplamiento API/worker y el contrato de capacidades del motor.
- **Aprendizajes/decisiones:** no vender profundidad tipo Nessus; construir bien el alcance autorizado y la trazabilidad; un scanner que no puede abrir sockets debe fallar de forma visible; la seguridad del propio producto es parte del producto.
- **Métricas:** publicar solo las verificadas en CI limpio (tests, cobertura, tiempo de scan, CVEs con n/benchmark) y declarar límites.
- **Badges:** “GPL-3.0”, “self-hosted”, “C + FastAPI + Next.js”, “en estabilización” hasta cerrar P0; CI verde solo cuando lo esté.

### UI/UX: paleta, tipografía y componentes

- **Tokens:** fondo `#050a18`; superficie `#080e1f`; tarjeta `#0c1428`; hover `#0f192f`; borde `#162033`; texto principal `#e2e8f0`; secundario `#94a3b8`.
- **Acento de marca:** gradiente azul→cian `#60a5fa → #22d3ee` (como el portfolio). **No** usar el rojo como color base de toda la UI: reservar rojo/naranja/amarillo/azul a severidades (`#ef4444`, `#f97316`, `#eab308`, `#3b82f6`) y a `KEV` (badge rojo).
- **Tipografía:** Space Grotesk para UI; JetBrains Mono para puertos, CVE IDs, métricas y códigos.
- **Componentes recomendados:** nav lateral/top con marca; KPI cards con número mono y delta; tabla de scans con filtros y sort; chip de severidad + `KEV`/`EPSS`; tarjeta “¿Por qué este CVE primero?” con los cuatro factores; ficha de activo con historial y diff; visor de reporte con portada ejecutiva; estados vacío/carga/error con retry; focus visible `#60a5fa`.
- **Capturas/diagramas:** dashboard con scan done y prioridades; detalle de scan con CVE KEV; diff entre dos scans; reporte PDF portada + tabla; diagrama de arquitectura con los tres procesos.
- **Accesibilidad:** contraste AA, `<table>` con `scope`, labels explícitos, no depender solo del color (icono+texto), `prefers-reduced-motion`, responsive real.

### Estructura para `src/components/Projects.tsx` / translations

Añadir un segundo bloque `Featured` (o `SecurityFeatured`) clonando el patrón de F1: badge “Proyecto destacado · Seguridad de red”, estados (`Código abierto`, `En estabilización`, `GPL-3.0`), 3–4 pilares (Motor C, Priorización explicable, Operación autorizada), 3 decisiones, límites declarados, stack (`C`, `FastAPI`, `Celery`, `PostgreSQL`, `Redis`, `Next.js`, `Docker`), CTA repo + ficha. Referenciar `F1_CASE` y añadir `SCANNER_CASE = '/escaner-de-vulnerabilidades/'`.

### README profesional

El borrador completo está en [`docs/README_PROPUESTA.md`](README_PROPUESTA.md). Resumen de secciones: qué es / qué no es y uso autorizado; estado; capacidades; arquitectura; inicio rápido; configuración; API; desarrollo y tests; seguridad; roadmap; licencia GPL-3.0. Reglas de honestidad: nada de “UDP” hasta implementarlo; nada de badge de CI hasta verlo verde; las cifras de tests/cobertura solo tras un clon limpio; la licencia del README debe coincidir con `LICENSE`.

### SEO / lanzamiento

1. Crear `public/escaner-de-vulnerabilidades/index.html` (caso de estudio con `Article` + `FAQPage` + `BreadcrumbList`, canonical y OG propios) siguiendo el patrón de F1.
2. Actualizar ES/EN en `translations.tsx` (card, featured, evidence, terminal), `Projects.tsx`, JSON-LD `ItemList`, `sitemap.xml`, `llms.txt`, `robots` y OG image.
3. Demo estática opcional en `public/demos/escaner-de-vulnerabilidades/` con fixtures etiquetados (sin backend ni claves) o, si se despliega el stack, URL pública con datos de laboratorio.
4. Verificar en vivo con Playwright + axe + Lighthouse; publicar solo lo medido.

---

## Plan de ejecución iterativo

Cada fase produce un corte vertical probado; no se pasa a la siguiente sin su *gate*. Una fase = un commit o unos pocos commits claros.

### Fase 0 — Arranque reproducible y CI (P0)
**Archivos:** `backend/pyproject.toml`, `backend/uv.lock`, `.env.example`, `run.sh`, `run.bat`, `tests/conftest.py`, workflows.  
**Hecho cuando:** clon limpio + `run.sh`/`run.bat` levanta Postgres/backend/frontend y permite login; `uv run pytest` colecta y pasa (o falla solo por bugs que arregla la Fase 1); `ruff`/`mypy` limpios; Engine CI comprueba el binario correcto.  
**Gate:** `docker compose up -d && curl -f localhost:8000/health/ready`; `uv run pytest tests/ -q`; `uv run ruff check . && uv run mypy app/`.

### Fase 1 — Seguridad de autenticación y sesión (P0)
**Archivos:** `auth.py`, `deps.py`, `security.py`, `user_repo.py`, `api/v1/endpoints/*`, frontend `lib/auth.ts`, `lib/api.ts`, `middleware.ts`, `LogoutButton.tsx`, `settings/page.tsx`.  
**Hecho cuando:** refresh rechaza usuarios inactivos/inexistentes; RBAC aplicado por matriz; tokens solo en cookies httpOnly con rotación/revocación; logout revoca; TOTP con QR local, backup codes visibles/hasheados y reauth; WebSocket eliminado o autenticado.  
**Gate:** tests de auth (desactivado→401, viewer→403 en cada ruta), Playwright con cookie-only, `localStorage` vacío.

### Fase 2 — Motor C y worker (P0)
**Archivos:** `engine/src/*`, `engine/tests/*`, `backend/app/workers/*`, `Dockerfile`, compose, `tasks.py`.  
**Hecho cuando:** un scan real en Docker detecta un puerto abierto de un objetivo autorizado; 65535 y rangos inválidos no rompen; sin CAP_NET_RAW devuelve error visible; dos tareas consecutivas por proceso funcionan; scans con CVEs terminan `DONE` una sola vez; cancel no resucita; métricas consistentes.  
**Gate:** harness del motor + test de integración con Postgres y worker + `-p 65530-65535` sin crash.

### Fase 3 — Dominio de objetivos y CVE (P1)
**Archivos:** `domain/target_policy.py`, `schemas/scan.py`, `schemas/schedule.py`, `cve_service.py`, `scan_service.py`, UI de prioridad.  
**Hecho cuando:** todo scan/schedule valida asset+allowlist; CPE-first con confianza; EPSS/KEV visibles; prioridad explicable; tests de falsos positivos/fechas.  
**Gate:** unit tests de política y CPE; migración de columnas `matched_by/confidence/priority`; contrato de API actualizado.

### Fase 4 — Reportes y robustez (P1)
**Archivos:** `report_service.py`, `templates/report.html`, `schemas`, `scan_repo.py`, `main.py` (CSP/métricas).  
**Hecho cuando:** payload malicioso queda escapado; WeasyPrint no accede a red/archivos; CSV neutralizado; PDF no bloquea el loop; resumen ejecutivo y alcance; errores 409/422/500 consistentes; N+1 y validaciones corregidas.  
**Gate:** golden tests de HTML/PDF; test de inyección; `curl` de reportes.

### Fase 5 — Rediseño frontend y accesibilidad (P1)
**Archivos:** `frontend/app/**`, `components/**`, `globals.css`, tokens Tailwind v4; backend solo si falta contrato.  
**Hecho cuando:** tokens del portfolio; auth cookie-only; loading/empty/error reales; filtros/búsqueda; detalle de scan con prioridad y diff; responsive + AA; páginas sin `catch {}` silencioso.  
**Gate:** `npm run build`; Playwright; axe; revisión visual de capturas.

### Fase 6 — Calidad, CI y documentación (P1)
**Archivos:** tests backend/engine/frontend, workflows, README, SECURITY.md, license.  
**Hecho cuando:** Backend/Frontend/Engine CI verdes en remoto; e2e en CI; cobertura publicada con `n`; README sin afirmaciones falsas; licencia coherente (GPL-3.0) y aviso de uso autorizado.  
**Gate:** observar el run remoto verde; no afirmar hasta verlo.

### Fase 7 — Portfolio y lanzamiento (P2)
**Archivos:** `Portfolio_Nol3/src/components/Projects.tsx`, `src/i18n/translations.tsx`, `index.html`, `public/escaner-de-vulnerabilidades/`, sitemap/llms/OG, `public/projects/vuln_scanner.png`, E2E.  
**Hecho cuando:** bloque featured del escáner visible ES/EN; caso de estudio con JSON-LD; enlaces repo↔portfolio↔demo verificados en vivo; capturas reales; sin tocar la posición de F1-Steward salvo decisión explícita.  
**Gate:** Playwright + axe + Lighthouse en las páginas nuevas; `curl -I` de URLs publicadas.

**Dónde retomar:** Fase 0 es el punto de entrada obligatorio. Al cerrar cada fase, actualizar este documento con el commit, los comandos ejecutados y su salida, y dejar la siguiente fase con su gate sin marcar.

---

## Registro de ejecución (2026-12-17) — Fases 0–2 + adelanto de Fase 4

Todo lo siguiente se ejecutó en local sobre el working tree (sin commit ni push;
CI remoto no observado tras estos cambios).

| Gate | Resultado real |
|---|---|
| `pytest tests/ -q --cov=app --cov-fail-under=80` | **159 passed**, cobertura **91.94 %** |
| `ruff check .` / `mypy app/` | limpio |
| `engine/tests/test_engine.py` (WSL) | 6/6 OK |
| Docker: `run.sh` + stack | backend/frontend/worker/beat arriba; `/health/live` y `/health/ready` 200 |
| Escaneo real en Docker | `redis:6379` `open` en dos scans concurrentes; `diff` 200; restore de `logout`/cookie probado por E2E |
| Playwright (`npx playwright test`) | 9/9 OK (incluye cookie `httpOnly`, `localStorage`/`sessionStorage` vacíos) |
| `npm run build` / `tsc --noEmit` | OK |

Notas de implementación:
- Cobertura: `[tool.coverage.run] concurrency = ["greenlet", "thread"]` en
  `backend/pyproject.toml`; sin `greenlet` coverage.py pierde todas las líneas
  posteriores a cada `await` de SQLAlchemy y reporta ~65 % en falso.
- Fase 0: bcrypt directo, testcontainers + Alembic en `pytest_sessionstart`,
  `SECRET_KEY`/hash de admin generados por `run.sh`/`run.bat`, compose con
  `env_file format: raw`, `setcap cap_net_raw+ep`, Dockerfiles corregidos
  (`libgdk-pixbuf-2.0-0`, `HOME` de `appuser`, `frontend/public`, `HOSTNAME`).
- Fase 1: `token_version`/`jti`, revocación en logout, RBAC por rol, API keys
  conectadas, TOTP con QR local y backup codes hasheados de un solo uso,
  `TargetPolicy` y política de privadas/especiales. WebSocket eliminado.
- Fase 2: motor C con rango seguro, `schema_version`/error explícito,
  `CAP_NET_RAW` detectable, bucle de recepción que ignora paquetes ajenos bajo
  concurrencia; worker con loop persistente por proceso, guardado idempotente,
  cancelación que no resucita, tareas programadas/stale y notificaciones.
- Fase 4 (parcial): `report_service` escapa todo el HTML, CSV neutralizado
  contra fórmulas, `url_fetcher` de WeasyPrint limitado a `data:`, PDF fuera
  del event loop con `asyncio.to_thread`; migración **0013** sustituye la
  unicidad global de `assets.subnet` por índice único parcial
  (`is_deleted = false`) para permitir recrear un activo borrado.
- Pendiente para siguientes tandas: Fase 3 (CVE CPE-first/prioridad explicable
  con migración de columnas y UI), resto de Fase 4 (resumen ejecutivo/alcance),
  Fase 5 (rediseño UI y estados), Fase 6 (CI remoto verde, `SECURITY.md`,
  vitest/axe), Fase 7 (portfolio y caso de estudio). No afirmar CI remoto
  verde hasta verlo.
