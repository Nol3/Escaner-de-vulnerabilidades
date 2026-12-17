# Security Policy

## Authorized use

VulnScanner is a defensive, authorized-assessment tool. Only scan systems you own or have explicit written permission to test. The project does not provide exploitation, credential attacks, or denial-of-service features, and contributions that add them will be rejected.

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability). Include:

- affected version/commit and component (`engine`, `backend`, `frontend`, compose);
- reproduction steps or proof of concept against a local test instance;
- impact and whether the issue requires authentication/operator role;
- any suggested fix.

You can expect an acknowledgement within a few days. Please allow time for a fix and coordinated disclosure before publishing details.

## Scope and threat model

In scope for this repository:

- authentication/session bugs (cookie handling, refresh/logout, TOTP, API keys, RBAC);
- target-scope bypasses (`TargetPolicy`, private/special ranges, allowlist);
- injection issues in reports (HTML/PDF/CSV), API inputs and audit logs;
- SSRF or local-file access from report generation, CVE enrichment or asset discovery;
- privilege escalation between `viewer`, `operator` and `admin`;
- worker/engine issues that cause crashes, false negatives under concurrency or secret leakage.

Out of scope / accepted design:

- scanning targets the operator is authorized to test (the tool is supposed to send SYN probes);
- findings derived from missing service banners or keyword-search false positives (documented limitation, triage guidance only);
- vulnerabilities requiring a compromised host or Docker daemon;
- third-party feeds (NVD, EPSS, CISA KEV) being temporarily unavailable — lookups fail closed/empty and do not block scans.

## Implemented controls (summary)

- Passwords hashed with bcrypt; bcrypt input capped at 72 bytes; legacy plaintext admin fallback only for local bootstrap and disabled when `ADMIN_PASSWORD_HASH` is set.
- httpOnly, SameSite=Strict cookies; `Secure` controlled by `COOKIE_SECURE`/HTTPS; `token_version` revocation on logout, deactivation and role changes; refresh validates active users from the database.
- RBAC enforced with `require_role` dependencies; API keys are stored hashed and revocable; TOTP backup codes are SHA-256 hashes and single-use.
- Target policy requires the target inside the asset CIDR; loopback/link-local/multicast/reserved blocked by default; private ranges and allowlist controlled by environment.
- Reports escape all dynamic HTML, allow only `data:` resources in WeasyPrint (blocks local file read/SSRF), neutralize CSV formula injection and run PDF generation off the event loop.
- Containers run as non-root; the C engine receives `cap_net_raw=ep` via file capabilities; worker exposes an explicit error if the capability is missing.
- Rate limiting on login/refresh/TOTP endpoints; security headers (nosniff, frame deny, referrer policy, HSTS outside debug); CSP applied outside `/docs`.
- Audit log for administrative and asset actions; Prometheus metrics label routes by template to avoid cardinality blowups.

## Deployment checklist

Before exposing a deployment outside your machine:

- [ ] Set a random `SECRET_KEY` (≥32 chars) and `ADMIN_PASSWORD_HASH`; remove plaintext `ADMIN_PASSWORD`.
- [ ] Terminate TLS in a reverse proxy and set `COOKIE_SECURE=true`, `DEBUG=false`.
- [ ] Replace default PostgreSQL credentials and restrict Postgres/Redis to the private network (no host ports); enable Redis auth if reachable by other tenants.
- [ ] Set `ALLOW_PRIVATE_TARGETS=false` and explicit `SCAN_ALLOWED_CIDRS` unless you intentionally scan private lab ranges.
- [ ] Set `RATE_LIMIT_STORAGE_URI=redis://redis:6379/3` when running more than one API worker, and keep `LOGIN_RATE_LIMIT` conservative.
- [ ] Keep `cap_net_raw` scoped to the worker container; do not run the engine as root with broader capabilities.
- [ ] Protect backups of PostgreSQL (they contain scan results and audit logs) and rotate API keys periodically.
- [ ] Ensure `/metrics` is not publicly exposed; scrape it from the internal network only.
- [ ] Review logs and enable alerts (`DISCORD_WEBHOOK_URL` or SMTP) if you need notification of new critical findings.

## Known limitations

- CVE matching relies on banners/versions and a curated CPE map; keyword fallback lowers confidence. Treat priorities as triage guidance.
- The scanner does not perform exploitation or authenticated checks; a clean report is not proof of security.
- Report PDF generation requires WeasyPrint system libraries (Pango/Cairo) in the runtime image; PDFs are not guaranteed PDF/UA accessible.
- Compose files are development/lab defaults unless hardened per the checklist above.
