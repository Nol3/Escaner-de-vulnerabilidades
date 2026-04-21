# Escáner de Vulnerabilidades — README simple

Este proyecto combina un motor de escaneo en C (bajo nivel) con una plataforma web que gestiona la inteligencia, la persistencia y la visualización de resultados.

## Arquitectura
- Motor en C: realiza el escaneo de red a bajo nivel (puertos, banners, DNS inversa) usando sockets crudos cuando corresponde.
- Plataforma web: gestiona la lógica de negocio, la persistencia de datos y la visualización de resultados para el usuario.

## Funcionalidad por fases
### Semana 1 — Motor de Escaneo en C
- TCP SYN Scan (Stealth): usa sockets crudos para detectar puertos abiertos sin completar el handshake.
- Escaneo UDP: envía paquetes UDP y recibe ICMP Port Unreachable.
- Banner Grabbing: tras detectar un puerto abierto, se lee el banner del servicio para identificar la versión.
- DNS Resolver: resolución inversa para identificar nombres de host en la subred.

### Semana 2 — Inteligencia de Vulnerabilidades
- Exportación de resultados en formato JSON para la plataforma web.
- Mapeo de CVEs: script (Python/Node) que consulta una base de vulnerabilidades (NVD o Vulners).
- Lógica de match: alerta automática ante vulnerabilidades conocidas (p. ej., Apache 2.4.49 → CVE-2021-41773).

### Semana 3 — Plataforma Web y Programación
- Gestión de activos: interfaz para definir subredes de confianza (p. ej., 192.168.1.0/24).
- Scheduler: cola de tareas para escaneos recurrentes (p. ej., cada lunes a las 02:00) usando Redis + BullMQ o Celery.
- Dashboard de riesgo: visualiza puertos abiertos y vulnerabilidades por severidad.

### Semana 4 — Reportes PDF y Notificaciones
- Generación de PDFs: informes profesionales con tablas y gráficos.
- Alertas: notificaciones por Discord/Slack o Email ante eventos relevantes.

## Requisitos de seguridad
- El uso de sockets crudos requiere privilegios de root (CAP_NET_RAW en Linux). Documentar permisos al instalar.

## Entrega y valor
- Integra conocimiento de redes (C) con una interfaz web para gestionar vulnerabilidades.
- Herramienta útil para cumplimiento y gestión de vulnerabilidades en infraestructuras propias.

## Nota
- Este README resume las funciones y el objetivo del proyecto a partir del planning. Ajustes en nombres o flujos pueden ocurrir durante la implementación.
