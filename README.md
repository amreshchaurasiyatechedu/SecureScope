# SecureScope

Production-oriented cybersecurity monitoring SaaS starter for React and FastAPI.

## Development

```powershell
npm --prefix frontend install
python -m pip install -r backend/requirements.txt
npm run frontend
npm run backend
python -m unittest discover -s backend\tests -v
npm --prefix frontend test
npm --prefix frontend run build
```

Frontend: `http://localhost:5173`

API: `http://localhost:8000`

API documentation: `http://localhost:8000/docs`

## Routes

Public pages: `/`, `/features`, `/how-it-works`, `/security`, `/about`,
`/contact`, `/login`, `/register`, `/forgot-password`, `/reset-password`,
`/terms`, and `/privacy`.

Authenticated workspace: `/app`, `/app/scans`, `/app/scans/new`,
`/app/scans/in-progress`, `/app/findings`, `/app/reports`, `/app/profile`,
`/app/account-security`, `/app/notifications`, `/app/settings`, and `/app/help`.

Administrator pages live under `/admin`. The API enforces the `admin` role on
every admin endpoint; admin navigation is hidden for other roles. New accounts
are not administrators. Operators must grant the role directly through their
database administration process—there is no public admin-registration path.
The administrator view includes registered-account records, current service
health, account audit events, and the feedback inbox.

## Configuration

The backend creates `backend/securescope.db` automatically. Set `JWT_SECRET` and
`CORS_ORIGINS` in the environment for deployment. Production requires a random
`JWT_SECRET` of at least 32 characters and secure session cookies over HTTPS.
Sessions use HttpOnly cookies and state-changing requests require a CSRF token.
See `backend/.env.example` for cookie, SMTP, proxy, and login-throttling settings.
The frontend uses same-origin `/api` requests by default. Vite proxies these to
`http://127.0.0.1:8000` during development; set `VITE_API_BASE_URL` only when the
API is intentionally hosted at a different origin.

## Database migrations

The application applies the versioned Alembic migration on startup. To run it
explicitly from the repository root:

```powershell
python -m alembic -c backend\alembic.ini upgrade head
```

Set `DATABASE_URL` first if the database is not the default SQLite file. The
baseline migration creates missing tables and adds missing account columns
without replacing existing records. Back up production data before applying a
schema change. The legacy-compatible baseline cannot be downgraded safely;
restore a verified database backup for rollback.

## Docker

```powershell
Copy-Item backend\.env.example backend\.env
# Replace JWT_SECRET and review all settings before starting.
docker compose up --build
```

Open `http://localhost:8080`; the frontend container serves the SPA and proxies
`/api` to FastAPI. The API is bound to `127.0.0.1:8000` for local documentation
and health checks. SQLite data persists in the `securescope-data` Docker volume.
For production, set `APP_ENV=production` and `SESSION_COOKIE_SECURE=true`, use
a strong secret and TLS-terminating reverse proxy, and configure outbound
network controls as described below. Do not expose the HTTP development
configuration directly to the public internet.

## Continuous integration

`.github/workflows/ci.yml` runs the backend unittest suite, frontend tests
(including axe checks for key pages), and a production Vite build on pushes and
pull requests.

Login failures are tracked in the shared application database by account, account/IP
pair, and source IP. The default account/IP-pair threshold is three failures with a
15-minute lockout; the threshold, window, per-IP limit, and bounded progressive delays
are configurable. Applications running multiple instances must use the same shared
database (or replace this store with a shared rate-limit backend). Only enable
`TRUST_PROXY_HEADERS` when the service is behind a trusted proxy that overwrites
`X-Forwarded-For`.

Configure SMTP (`SMTP_HOST` and `SMTP_FROM`, plus credentials where required) to
enable one-time email verification and password-reset codes. Without SMTP, new
accounts are usable without email verification and password recovery reports that
it is unavailable. Reset codes are single-use, expire after 20 minutes, and are
never placed in URLs. Password reset does not clear failed-login throttles.

The scan workflow supports one deliberately limited check: a single HTTP `HEAD`
request to observe response headers, with same-host redirects only. It never fetches
page bodies or runs exploit, port, or reputation checks. Users must attest that they
own or are authorized to assess the hostname; this is not independent ownership
verification. IP literals, credentials, query strings, fragments, non-standard
ports, private/reserved DNS results, and non-public redirect destinations are
rejected. Each redirect is resolved again and connected to a validated, pinned
public IP. Requests have timeouts, redirect and per-hour limits, and bounded
in-process concurrency. Findings are informational configuration observations,
not proof that a site is compromised or safe.

For production, also configure host/network egress controls to deny loopback,
private, link-local, reserved, and internal network ranges; application checks are
defense in depth, not a replacement for network policy. DNS must use a trusted
resolver. Scan records and findings are stored per account, and scan, finding,
delete, and JSON/PDF report endpoints enforce owner checks. Dashboard metrics are
derived only from the authenticated user's persisted records.

Contact messages are persisted in the database and available to authorized admins.
