# SecureScope

![SecureScope logo](./frontend/public/securescope-logo.svg)

**A clearer view of website security.** SecureScope is a web application for authenticated, account-owned, passive website response-header assessments. It records observations and makes their evidence, limitations, and remediation guidance available in a dashboard and exportable reports.

It is intentionally not a penetration-testing suite: the built-in scanner sends a bounded HTTP `HEAD` request and does not fetch page content, exploit vulnerabilities, or check URL reputation.

[![CI](https://github.com/amreshchaurasiyatechedu/SecureScope/actions/workflows/ci.yml/badge.svg)](https://github.com/amreshchaurasiyatechedu/SecureScope/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB)
![React](https://img.shields.io/badge/Frontend-React-61DAFB)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57)

> **Project status:** The source, local setup, tests, and Docker configuration are included. No hosted demo is configured. The landing page's dashboard is clearly labeled illustrative data, not a live service or scan.

## Contents

- [About](#about)
- [Features and status](#features-and-status)
- [Screenshots and demo](#screenshots-and-demo)
- [Technology and architecture](#technology-and-architecture)
- [Project structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Local setup](#local-setup)
- [Configuration](#configuration)
- [Using SecureScope](#using-securescope)
- [API overview](#api-overview)
- [Security controls and limitations](#security-controls-and-limitations)
- [Tests and CI](#tests-and-ci)
- [Troubleshooting](#troubleshooting)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Responsible use](#responsible-use)
- [License](#license)
- [Author](#author)

## About

SecureScope is intended for individuals and teams who want a small, understandable record of basic website response-header observations for sites they are authorized to assess. Authenticated users get their own scan history, findings, dashboard summaries, and JSON/PDF reports.

Unlike a simple one-off header checker, the application persists scans and findings by account, records scan status and evidence, provides remediation suggestions, and enforces ownership checks when records are read, deleted, or exported. The built-in assessment remains deliberately narrow; it does not establish that a website is secure.

## Features and status

### Implemented

- React single-page application with public product pages and authenticated workspace routes.
- FastAPI JSON API with registration, login, logout, profile, password change, and account security flows.
- Cookie-based sessions, CSRF checks for state-changing requests, server-side login-attempt tracking, and role-protected administrator endpoints.
- Per-user scan and finding history, dashboard aggregates based on persisted records, filtering, search, and pagination.
- Passive HTTP response-header checks with URL validation, public DNS address validation, pinned connections, same-host redirect checks, timeouts, hourly limits, and bounded in-process concurrency.
- Findings with severity labels, observed evidence, recommendations, provider attribution, and stated assessment limitations.
- Account-owned JSON and PDF scan reports.
- Optional SMTP email verification and one-time password-reset codes. These flows are unavailable until SMTP is configured.
- Versioned Alembic database migration, Docker configuration, GitHub Actions CI, and frontend accessibility tests.
- Crimson/amber SecureScope brand tokens and SVG logo/icon assets.

### Partially implemented or configuration-dependent

- **Email verification and password recovery:** implemented but require working SMTP settings. Without SMTP, registration does not require email verification, and password recovery returns an unavailable response.
- **Administrator access:** endpoints and UI exist, but account creation does not grant administrator access. An operator must assign the `admin` role through an authorized database-administration process.
- **URL reputation:** the UI describes reputation as a possible capability, but no reputation provider is configured or queried.
- **Database deployment:** SQLite is the configured default and is used in tests and Docker. PostgreSQL is not included in the dependency lock or CI setup, and is not documented as a verified deployment target.
- **Production hardening:** container and CI configuration exist, but production TLS, secret management, network egress policy, backups, SMTP delivery, and deployment operations must be configured by the operator.

### Not implemented

- Active vulnerability exploitation, port scanning, page-content crawling, or arbitrary network scanning.
- External threat-intelligence/reputation checks or AI-generated analysis.
- A distributed scan queue or distributed rate-limit store.
- A hosted public demo or production deployment.

## Screenshots and demo

There are no captured application screenshots in the repository. The landing page includes an illustrative dashboard preview clearly labeled as demo content; it contains no customer records or scan results. A live demo URL has not been configured.

The SVG brand assets are available at [`frontend/public/securescope-logo.svg`](./frontend/public/securescope-logo.svg) and [`frontend/public/securescope-icon.svg`](./frontend/public/securescope-icon.svg).

## Technology and architecture

| Area | Technology |
| --- | --- |
| Frontend | React, JSX, Vite, CSS |
| API | Python, FastAPI, Pydantic, Uvicorn |
| Persistence and migrations | SQLAlchemy, SQLite by default, Alembic |
| Authentication | HttpOnly cookies, signed JWT sessions, CSRF token checks, PBKDF2-HMAC-SHA256 password hashes |
| Reports | JSON responses and ReportLab PDF generation |
| Frontend tests | Vitest, Testing Library, jsdom, jest-axe |
| Backend tests | Python `unittest`, FastAPI `TestClient` |
| Deployment and automation | Docker, Docker Compose, Nginx, GitHub Actions |
| Optional email | SMTP with STARTTLS configuration |

The main frontend is JavaScript/JSX; `frontend/src/apiTypes.d.ts` contains declarations for scan API data, not a TypeScript application.

```mermaid
flowchart LR
    U[Browser] --> F[React SPA]
    F -->|same-origin /api; Vite proxy in development| A[FastAPI]
    A -->|SQLAlchemy and Alembic| D[(SQLite database)]
    A -->|optional SMTP| M[Configured mail server]
    A -->|bounded passive HTTP HEAD| W[Authorized public website]
```

In the Docker setup, Nginx serves the frontend and proxies `/api` requests to FastAPI. Scan work runs as in-process FastAPI background work; it is not backed by a durable queue. SQLite data persists in the `securescope-data` Docker volume.

## Project structure

```text
.
├── .github/workflows/ci.yml        # Backend and frontend CI
├── backend/
│   ├── app/
│   │   ├── main.py                 # API routes, authentication, scan worker
│   │   ├── models.py               # SQLAlchemy models
│   │   └── database.py             # Engine, sessions, migration startup
│   ├── migrations/                 # Alembic environment and baseline
│   ├── tests/                      # Authentication, scan, and migration tests
│   ├── .env.example                # Backend configuration reference
│   ├── alembic.ini
│   └── requirements.txt
├── frontend/
│   ├── public/                     # SVG logo and icon
│   ├── src/                        # React app, styles, types, and tests
│   ├── .env.example                # Vite configuration reference
│   ├── Dockerfile
│   └── nginx.conf
├── docker-compose.yml
├── FIGMA_HANDOFF.md                # Local design handoff; no Figma file link
├── package.json                    # Root development scripts
└── README.md
```

Generated files such as `node_modules`, `dist`, local databases, Python caches, and `.env` files are excluded from Git.

## Prerequisites

- Git
- Node.js **22.12 or newer** (the checked-in CI uses Node 22; the locked Vite toolchain requires a supported recent Node release) and npm
- Python **3.12** recommended (used in CI and the backend Docker image)
- Docker Engine with the Compose plugin, only if using the Docker setup

The backend uses SQLite by default, so a separate database server is not required for local development.

## Local setup

### Windows PowerShell

```powershell
git clone https://github.com/amreshchaurasiyatechedu/SecureScope.git
Set-Location SecureScope

py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
npm ci --prefix frontend
```

Start the backend and frontend in **separate PowerShell windows**, from the repository root:

```powershell
npm run backend
```

```powershell
npm run frontend
```

The backend applies Alembic migrations during startup. To run the migration explicitly instead:

```powershell
python -m alembic -c backend\alembic.ini upgrade head
```

Open:

- Frontend: <http://localhost:5173/>
- API root: <http://localhost:8000/>
- Health check: <http://localhost:8000/api/health>
- Swagger UI: <http://localhost:8000/docs>
- OpenAPI schema: <http://localhost:8000/openapi.json>

The default SQLite database is `backend/securescope.db`. The development secret is intentionally unsuitable for production.

### Linux or macOS

```bash
git clone https://github.com/amreshchaurasiyatechedu/SecureScope.git
cd SecureScope
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements.txt
npm ci --prefix frontend
```

Run `npm run backend` and `npm run frontend` in separate terminals. The URLs and migration behavior are the same as above.

### Docker Compose

Docker must be installed and running. Create the backend env file from the safe template, replace the development secret, and review the settings:

```powershell
Copy-Item backend\.env.example backend\.env
```

Set a strong random `JWT_SECRET` in `backend\.env`, then run from the project root:

```powershell
docker compose up --build
```

Open <http://localhost:8080/>. Compose binds the API port to `127.0.0.1:8000`; SQLite data is stored in the `securescope-data` volume. The sample Compose setup is for local use, not a complete public production deployment.

## Configuration

The backend reads configuration from its process environment. **A local `backend/.env` file is not automatically loaded by the native Python startup scripts.** Docker Compose loads that file as configured in `docker-compose.yml`. `.env.example` files contain placeholders only; never commit real credentials.

### Backend variables

Defaults below reflect the application code and `backend/.env.example`.

| Variable | Purpose | Required? | Default / example |
| --- | --- | --- | --- |
| `APP_ENV` | Runtime environment; `production` enforces stronger secret/cookie checks | Optional | `development` |
| `JWT_SECRET` | Signs session tokens; production requires at least 32 characters and rejects the development default | Required for production | Generate a random secret |
| `DATABASE_URL` | SQLAlchemy connection string | Optional | `sqlite:///backend/securescope.db` is a typical root-relative SQLite URL; unset uses the backend database path |
| `CORS_ORIGINS` | Allowed browser origins | Optional | `http://localhost:5173,http://127.0.0.1:5173` |
| `SESSION_COOKIE_NAME` | Session cookie name | Optional | `securescope_session` |
| `CSRF_COOKIE_NAME` | CSRF cookie name | Optional | `securescope_csrf` |
| `SESSION_TTL_SECONDS` | Session lifetime | Optional | `604800` |
| `SESSION_COOKIE_SECURE` | Set the session cookie's `Secure` attribute | Required for production HTTPS | `false` in development; `true` in production |
| `SESSION_COOKIE_SAMESITE` | Session cookie `SameSite` policy | Optional | `lax` (`lax`, `strict`, or `none`; `none` requires `Secure`) |
| `LOGIN_MAX_FAILURES` | Failed attempts in the account/IP-pair window before lockout | Optional | `3` |
| `LOGIN_LOCKOUT_SECONDS` | Initial lockout duration | Optional | `900` |
| `LOGIN_MAX_LOCKOUT_SECONDS` | Maximum bounded lockout duration | Optional | `3600` |
| `LOGIN_WINDOW_SECONDS` | Failed-login counting window | Optional | `900` |
| `LOGIN_IP_MAX_FAILURES` | Failure threshold for an IP bucket | Optional | `30` |
| `LOGIN_ACCOUNT_DELAY_AFTER` | Account failures before progressive delay | Optional | `3` |
| `LOGIN_ACCOUNT_DELAY_SECONDS` | Initial progressive account delay | Optional | `1` |
| `LOGIN_ACCOUNT_MAX_DELAY_SECONDS` | Maximum progressive account delay | Optional | `30` |
| `TRUST_PROXY_HEADERS` | Trust forwarded client IP headers | Optional | `false`; enable only behind a trusted proxy that overwrites them |
| `SCAN_DNS_TIMEOUT_SECONDS` | Per-DNS-query timeout, clamped to 1–5 seconds | Optional | `3` |
| `SCAN_HTTP_TIMEOUT_SECONDS` | Request timeout, clamped to 1–10 seconds | Optional | `4` |
| `SCAN_TOTAL_TIMEOUT_SECONDS` | Overall passive-check limit, clamped to at most 30 seconds | Optional | `25` |
| `SCAN_MAX_REDIRECTS` | Same-host redirect limit, clamped to 0–5 | Optional | `3` |
| `SCAN_MAX_ACTIVE` | Maximum simultaneous checks in one process, clamped to 1–4 | Optional | `2` |
| `SCAN_MAX_PER_HOUR` | Per-account hourly scan limit, clamped to 1–20 | Optional | `5` |
| `SMTP_HOST` | SMTP server; setting this and `SMTP_FROM` enables email workflows | Optional | Empty |
| `SMTP_PORT` | SMTP port | Optional | `587` |
| `SMTP_USERNAME` | SMTP username | Optional | Empty |
| `SMTP_PASSWORD` | SMTP password | Optional | Empty |
| `SMTP_FROM` | Sender address; setting this and `SMTP_HOST` enables email workflows | Optional | Empty |
| `SMTP_STARTTLS` | Require STARTTLS for SMTP | Optional | `true` |

For production, also configure TLS at a trusted reverse proxy, a strong secret, strict CORS origins, database backups, and outbound network restrictions. Do not enable `TRUST_PROXY_HEADERS` unless the trusted proxy strips and overwrites client-supplied forwarding headers.

### Frontend variables

| Variable | Purpose | Required? | Default / example |
| --- | --- | --- | --- |
| `VITE_API_BASE_URL` | Explicit API origin; leave empty for same-origin `/api` | Optional | Empty |
| `VITE_API_PROXY_TARGET` | Backend target used by the Vite development proxy | Optional | `http://127.0.0.1:8000` |

Vite reads frontend `.env` files automatically. Copy `frontend/.env.example` to `frontend/.env` only if you need to override these values. Variables prefixed with `VITE_` are public browser configuration; never put secrets in them.

## Using SecureScope

1. Register an account at `/register` and sign in at `/login`.
2. Open **New scan** (`/app/scans/new`), enter a public HTTP/HTTPS hostname you own or are authorized to assess, and affirm authorization.
3. Review the queued/running/completed/failed status. Progress is not fabricated as a percentage.
4. Review the response-header observations, evidence, and remediation suggestions.
5. Use scan history, findings, dashboard summaries, and JSON/PDF reports to revisit your own records.

Only standard HTTP/HTTPS ports are accepted. The scanner rejects IP literals, credentials, query strings, fragments, private/reserved destinations, and cross-host redirects. It checks a small set of response-header and HTTPS configuration observations. A missing header is not proof of compromise, and an assessment with no findings is not a guarantee of safety.

The public landing-page dashboard is illustrative only. It does not create an account, contact a target, or display persisted customer data.

## API overview

The local API base is `http://localhost:8000`. FastAPI provides interactive documentation at `/docs` and an OpenAPI document at `/openapi.json`.

| Method and path | Access | Purpose |
| --- | --- | --- |
| `GET /` | Public | API name, status, and documentation/health paths |
| `GET /api/health` | Public | Check database connectivity |
| `GET /api/auth/csrf` | Public | Obtain a CSRF token and set the CSRF cookie |
| `POST /api/auth/register` | CSRF required | Create an account |
| `POST /api/auth/login` | CSRF required | Sign in; failures are tracked server-side |
| `POST /api/auth/logout` | Authenticated + CSRF | Sign out and clear the session cookie |
| `GET /api/auth/me` | Authenticated | Read the current profile |
| `PATCH /api/auth/me` | Authenticated + CSRF | Update the current profile |
| `POST /api/auth/password/change` | Authenticated + CSRF | Change the password |
| `POST /api/auth/password-reset/request` | CSRF required | Request an email reset code when SMTP is configured |
| `POST /api/auth/password-reset/complete` | CSRF required | Complete a reset using a valid single-use code |
| `POST /api/auth/verify-email` | CSRF required | Verify an email code when email is configured |
| `POST /api/auth/verification/resend` | CSRF required | Resend an email-verification code |
| `POST /api/scans` | Authenticated + CSRF | Queue an authorized passive check |
| `GET /api/scans` | Authenticated | List the current user's scans; supports status, severity, search, limit, and offset filters |
| `GET /api/scans/summary` | Authenticated | Return account-scoped dashboard aggregates |
| `GET /api/scans/{scan_id}` | Authenticated, owner only | Read a scan and its findings |
| `DELETE /api/scans/{scan_id}` | Authenticated, owner only + CSRF | Delete a completed/failed scan |
| `GET /api/scans/{scan_id}/report?format=json\|pdf` | Authenticated, owner only | Download a scan report |
| `GET /api/findings` | Authenticated | List account-owned findings with filters and pagination |
| `GET /api/findings/{finding_id}` | Authenticated, owner only | Read an account-owned finding |
| `POST /api/contact` | Public | Persist a feedback message; does not send email |
| `GET /api/admin/summary` | Administrator only | Admin dashboard summary |
| `GET /api/admin/users` | Administrator only | List a bounded set of account records |
| `GET /api/admin/health` | Administrator only | Admin service/database health |
| `GET /api/admin/audit` | Administrator only | Read a bounded set of audit events |
| `GET /api/admin/contact` | Administrator only | Read persisted contact messages |

State-changing requests use the CSRF token returned by `/api/auth/csrf` in the `X-CSRF-Token` header. The frontend sends cookies with API requests. Schemas and response details are available in Swagger UI.

## Security controls and limitations

Implemented controls include:

- Password hashes use PBKDF2-HMAC-SHA256 with a random salt and 240,000 iterations.
- Session tokens are signed and stored in HttpOnly cookies; cookie security and SameSite behavior are configurable, with production checks for secure cookies.
- State-changing authentication and scan operations validate a CSRF token.
- Failed-login counters and temporary lockouts are stored server-side. The default account/IP-pair limit is three failures followed by a 15-minute lockout; additional IP and progressive account delays are configurable.
- Session versioning invalidates old sessions after password changes and password resets.
- Admin routes check the user's administrator role on the server.
- Scan, finding, delete, and report queries enforce record ownership in the backend.
- Scan input is validated; DNS results must be globally routable, connections use a validated address, redirect destinations are revalidated and limited to the original host, and requests have time/resource bounds.
- Database schema changes use Alembic. ORM queries are used for persisted application data.

Important limitations:

- Scan authorization is attested by the user; SecureScope does not independently verify site ownership.
- The scanner observes only an HTTP `HEAD` response and selected headers. It does not fetch page content, test application logic, detect all vulnerabilities, or query reputation providers.
- Findings are configuration observations and remediation suggestions, not proof that a site is compromised or safe.
- In-process scan concurrency limits and database-backed login counters are not a distributed job/rate-limit service. Scaling to multiple instances requires deployment-specific shared storage and coordination.
- Application-level network validation is defense in depth. Production operators must also deny access to loopback, private, link-local, reserved, and internal network ranges at the egress/network layer.
- SQLite and the supplied Docker setup are suitable as a starting point, not a claim of production capacity or high availability.

SecureScope is not a certified security product and is not a substitute for a professional security assessment.

## Tests and CI

Run from the repository root:

```powershell
python -m unittest discover -s backend\tests -v
npm test
npm run build
```

The backend tests cover authentication and lockouts, CSRF, password reset, ownership, scan validation, passive scan behavior, and additive migration of an existing database. Frontend tests cover key routes/interactions and include axe accessibility checks.

The workflow at [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) runs backend unit tests, frontend tests, and a production Vite build for pushes and pull requests. No separate lint or TypeScript type-check script is configured.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Vite reports an unsupported Node version | Use Node 22.12+ (or another version supported by the locked Vite release), then run `npm ci --prefix frontend`. |
| Frontend cannot reach the API | Start the backend on port `8000`; inspect the Vite proxy target or set `VITE_API_PROXY_TARGET`. Use `VITE_API_BASE_URL` only for an intentional split-origin setup and configure backend CORS accordingly. |
| Port 8000 or 5173 is occupied | Stop the conflicting process or use a different backend/frontend port and update the Vite proxy target. |
| Backend rejects production startup | Set a non-default `JWT_SECRET` of at least 32 characters and enable `SESSION_COOKIE_SECURE=true` when `APP_ENV=production`. Serve over HTTPS. |
| SMTP-dependent flows are unavailable | Configure `SMTP_HOST` and `SMTP_FROM` plus valid server credentials; check port and STARTTLS requirements. |
| Migration or database connection fails | Check `DATABASE_URL`, directory permissions, and that no stale test process is using the database. Back up existing data before schema changes. The legacy baseline is intentionally not downgradeable. |
| Scan stays queued or fails | The worker runs in the API process. Check API logs, DNS/public reachability, scan timeouts, capacity/hourly limits, and network egress policy. |
| Cookies do not work in a split-origin deployment | Use HTTPS, appropriate CORS origins, cookie `Secure`/`SameSite` settings, and CSRF headers. Same-origin proxying is the default development path. |

## Roadmap

These are not current features:

- Add an optional URL reputation provider with clear attribution, failure states, and a distinction between provider results and local observations.
- Move scan execution to a durable worker queue and use shared rate-limit coordination for multi-instance deployments.
- Add and validate a production database driver/migration path beyond the SQLite configuration currently tested.
- Add deployment-specific observability, backup/restore procedures, and documented egress enforcement examples.
- Add maintained screenshots after capturing real application states with demo data clearly labeled.

## Contributing

Contributions should preserve the narrow, authorized passive-check scope and avoid presenting demo data as real findings.

1. Create a focused branch.
2. Make the smallest change that addresses the issue.
3. Run the backend tests, frontend tests, and frontend production build.
4. Open a pull request describing behavior changes, tests, and any security implications.

Repository access is required to open a pull request while the GitHub repository is private. No separate contribution policy is currently included.

## Responsible use

Only scan websites and systems you own or have explicit permission to assess. Do not use SecureScope to probe private/internal networks, evade access controls, or perform disruptive testing. Follow applicable laws, the target owner's rules, and responsible-disclosure procedures. Users are responsible for their own activity and for configuring appropriate network egress restrictions.

## License

No `LICENSE` file is present, and no license has been specified. Do not assume permission to reuse, modify, or redistribute this project. The maintainer should choose and add an appropriate license before inviting open-source reuse.

## Author

**SecureScope maintainer:** [@amreshchaurasiyatechedu](https://github.com/amreshchaurasiyatechedu)

Repository: <https://github.com/amreshchaurasiyatechedu/SecureScope>
