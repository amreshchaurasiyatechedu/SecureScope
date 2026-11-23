import http.client
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import smtplib
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Literal

import dns.exception
import dns.resolver
import jwt
from fastapi import (
    BackgroundTasks,
    Cookie,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import case, desc, func, or_
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from .database import SessionLocal, engine, get_db, upgrade_database
from .models import (
    AccountToken,
    AuditLog,
    ContactMessage,
    LoginAttempt,
    Scan,
    ScanFinding,
    User,
)


logger = logging.getLogger("securescope.auth")
APP_ENV = os.getenv("APP_ENV", "development").lower()
JWT_SECRET = os.getenv("JWT_SECRET", "development-only-secure-scope-secret")
if APP_ENV == "production" and (
    JWT_SECRET == "development-only-secure-scope-secret" or len(JWT_SECRET) < 32
):
    raise RuntimeError("JWT_SECRET must be a configured value of at least 32 characters in production.")

JWT_ALGORITHM = "HS256"
SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "securescope_session")
CSRF_COOKIE_NAME = os.getenv("CSRF_COOKIE_NAME", "securescope_csrf")
SESSION_TTL_SECONDS = int(os.getenv("SESSION_TTL_SECONDS", "604800"))
SESSION_COOKIE_SECURE = os.getenv(
    "SESSION_COOKIE_SECURE", "true" if APP_ENV == "production" else "false"
).lower() in {"1", "true", "yes"}
SESSION_COOKIE_SAMESITE = os.getenv("SESSION_COOKIE_SAMESITE", "lax").lower()
if SESSION_COOKIE_SAMESITE not in {"lax", "strict", "none"}:
    raise RuntimeError("SESSION_COOKIE_SAMESITE must be lax, strict, or none.")
if SESSION_COOKIE_SAMESITE == "none" and not SESSION_COOKIE_SECURE:
    raise RuntimeError("SameSite=None requires SESSION_COOKIE_SECURE=true.")
if APP_ENV == "production" and not SESSION_COOKIE_SECURE:
    raise RuntimeError("SESSION_COOKIE_SECURE must be true in production.")

LOGIN_MAX_FAILURES = max(1, int(os.getenv("LOGIN_MAX_FAILURES", "3")))
LOGIN_LOCKOUT_SECONDS = max(1, int(os.getenv("LOGIN_LOCKOUT_SECONDS", "900")))
LOGIN_MAX_LOCKOUT_SECONDS = max(
    LOGIN_LOCKOUT_SECONDS, int(os.getenv("LOGIN_MAX_LOCKOUT_SECONDS", "3600"))
)
LOGIN_WINDOW_SECONDS = max(1, int(os.getenv("LOGIN_WINDOW_SECONDS", "900")))
LOGIN_ATTEMPT_RETENTION_SECONDS = max(
    LOGIN_WINDOW_SECONDS, LOGIN_MAX_LOCKOUT_SECONDS
) * 2
LOGIN_IP_MAX_FAILURES = max(3, int(os.getenv("LOGIN_IP_MAX_FAILURES", "30")))
LOGIN_ACCOUNT_DELAY_AFTER = max(2, int(os.getenv("LOGIN_ACCOUNT_DELAY_AFTER", "3")))
LOGIN_ACCOUNT_DELAY_SECONDS = max(1, int(os.getenv("LOGIN_ACCOUNT_DELAY_SECONDS", "1")))
LOGIN_ACCOUNT_MAX_DELAY_SECONDS = max(
    LOGIN_ACCOUNT_DELAY_SECONDS, int(os.getenv("LOGIN_ACCOUNT_MAX_DELAY_SECONDS", "30"))
)
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "false").lower() in {"1", "true", "yes"}

SCAN_DNS_TIMEOUT_SECONDS = max(
    1, min(5, int(os.getenv("SCAN_DNS_TIMEOUT_SECONDS", "3")))
)
SCAN_HTTP_TIMEOUT_SECONDS = max(
    1, min(10, int(os.getenv("SCAN_HTTP_TIMEOUT_SECONDS", "4")))
)
SCAN_TOTAL_TIMEOUT_SECONDS = max(
    SCAN_HTTP_TIMEOUT_SECONDS,
    min(30, int(os.getenv("SCAN_TOTAL_TIMEOUT_SECONDS", "25"))),
)
SCAN_MAX_REDIRECTS = max(0, min(5, int(os.getenv("SCAN_MAX_REDIRECTS", "3"))))
SCAN_MAX_ACTIVE = max(1, min(4, int(os.getenv("SCAN_MAX_ACTIVE", "2"))))
SCAN_MAX_PER_HOUR = max(1, min(20, int(os.getenv("SCAN_MAX_PER_HOUR", "5"))))
SCAN_PROVIDER = "SecureScope passive HTTP response-header checks"
SCAN_TYPE = "passive_http_headers"
SCAN_CAPACITY = threading.BoundedSemaphore(SCAN_MAX_ACTIVE)

SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "").strip()
SMTP_STARTTLS = os.getenv("SMTP_STARTTLS", "true").lower() in {"1", "true", "yes"}
EMAIL_CONFIGURED = bool(SMTP_HOST and SMTP_FROM)
if APP_ENV == "production" and SMTP_HOST and (not SMTP_FROM or not SMTP_STARTTLS):
    raise RuntimeError("Production email requires SMTP_FROM and SMTP_STARTTLS.")

CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
    ).split(",")
    if origin.strip()
]
DUMMY_PASSWORD_HASH = User.hash_password("constant-time-login-check-value")


upgrade_database()

app = FastAPI(title="SecureScope API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token"],
)


@app.get("/", include_in_schema=False)
def api_root():
    return {
        "name": "SecureScope API",
        "status": "running",
        "docs": "/docs",
        "health": "/api/health",
    }


@app.middleware("http")
async def disable_private_api_caching(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(
        ("/api/auth/", "/api/admin/", "/api/scans", "/api/findings")
    ):
        response.headers["Cache-Control"] = "no-store"
    return response


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class AuthResponse(BaseModel):
    user: dict
    email_verification_required: bool = False


class UserUpdateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class ContactRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    message: str = Field(min_length=10, max_length=4000)


class EmailRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    code: str = Field(min_length=20, max_length=128)
    password: str = Field(min_length=8, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class VerifyEmailRequest(BaseModel):
    code: str = Field(min_length=20, max_length=128)


class ScanCreateRequest(BaseModel):
    target_url: str = Field(min_length=8, max_length=2048)
    scan_type: Literal["passive_http_headers"] = "passive_http_headers"
    authorized: bool


class ScanCheckError(Exception):
    pass


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, address: str, port: int, timeout: float):
        super().__init__(host, port=port, timeout=timeout)
        self.address = address

    def connect(self):
        self.sock = socket.create_connection(
            (self.address, self.port), timeout=self.timeout
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, port: int, timeout: float):
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self.address = address

    def connect(self):
        raw_socket = socket.create_connection(
            (self.address, self.port), timeout=self.timeout
        )
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def validate_scan_url(value: str, expected_host: str | None = None) -> str:
    if any(ord(character) < 32 or character.isspace() for character in value) or "\\" in value:
        raise ValueError("Enter a valid website URL without spaces or control characters.")
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid website URL.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not host:
        raise ValueError("Only public HTTP or HTTPS website URLs are supported.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing username or password information are not allowed.")
    if parsed.query or parsed.fragment:
        raise ValueError("Remove query strings and fragments before starting this passive check.")
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    if port is not None and port != default_port:
        raise ValueError("Only the standard HTTP and HTTPS ports are supported.")
    try:
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ValueError("Enter a valid public website hostname.") from exc
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP address targets are not supported; use the authorized website hostname.")
    if "." not in host or len(host) > 253:
        raise ValueError("Enter a fully qualified public website hostname.")
    reserved_suffixes = (
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home",
        ".home.arpa",
        ".localdomain",
        ".onion",
        ".test",
        ".invalid",
        ".example",
    )
    if host in {"localhost", "local", "internal"} or host.endswith(reserved_suffixes):
        raise ValueError("Private and reserved hostnames cannot be scanned.")
    labels = host.split(".")
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Enter a valid public website hostname.")
    if expected_host and host != expected_host:
        raise ValueError("Redirects to a different hostname are not followed.")
    path = urllib.parse.quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    return urllib.parse.urlunsplit((parsed.scheme.lower(), host, path, "", ""))


def resolve_public_addresses(host: str, deadline: float) -> list[str]:
    resolver = dns.resolver.Resolver(configure=True)
    addresses = []
    for record_type in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ScanCheckError("The scan reached its time limit during DNS validation.")
        try:
            answer = resolver.resolve(
                f"{host}.",
                record_type,
                lifetime=min(SCAN_DNS_TIMEOUT_SECONDS, remaining),
                search=False,
            )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except (dns.exception.Timeout, dns.resolver.NoNameservers):
            raise ScanCheckError("The target could not be validated using public DNS.")
        for record in answer:
            address = str(record)
            try:
                parsed_address = ipaddress.ip_address(address)
            except ValueError as exc:
                raise ScanCheckError("The target did not resolve to a valid public address.") from exc
            if not parsed_address.is_global:
                raise ScanCheckError("The hostname resolves to a private or reserved network.")
            if address not in addresses:
                addresses.append(address)
    if not addresses:
        raise ScanCheckError("The hostname did not resolve to a public address.")
    return addresses


def make_scan_finding(
    title: str, evidence: str, recommendation: str
) -> dict[str, str]:
    return {
        "severity": "info",
        "category": "configuration_observation",
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
        "source": SCAN_PROVIDER,
    }


def perform_passive_scan(target_url: str) -> dict:
    started = time.monotonic()
    deadline = started + SCAN_TOTAL_TIMEOUT_SECONDS
    original_url = validate_scan_url(target_url)
    original_host = urllib.parse.urlsplit(original_url).hostname
    current_url = original_url
    redirect_count = 0

    while True:
        if time.monotonic() >= deadline:
            raise ScanCheckError("The passive check reached its time limit.")
        current_url = validate_scan_url(current_url, expected_host=original_host)
        parsed = urllib.parse.urlsplit(current_url)
        port = 443 if parsed.scheme == "https" else 80
        addresses = resolve_public_addresses(parsed.hostname, deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ScanCheckError("The passive check reached its time limit.")
        connection_class = (
            PinnedHTTPSConnection if parsed.scheme == "https" else PinnedHTTPConnection
        )
        connection = connection_class(
            parsed.hostname,
            addresses[0],
            port,
            timeout=min(SCAN_HTTP_TIMEOUT_SECONDS, remaining),
        )
        request_path = parsed.path or "/"
        try:
            connection.request(
                "HEAD",
                request_path,
                headers={
                    "User-Agent": "SecureScope-PassiveAudit/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            response_headers = {}
            for name, value in response.getheaders():
                normalized = name.lower()
                response_headers[normalized] = (
                    f"{response_headers[normalized]}, {value}"
                    if normalized in response_headers
                    else value
                )
            response_status = response.status
            location = response_headers.get("location")
        except (socket.timeout, TimeoutError, OSError, ssl.SSLError, http.client.HTTPException):
            raise ScanCheckError("The target did not return a response before the request timed out.")
        finally:
            connection.close()

        if response_status not in {301, 302, 303, 307, 308} or not location:
            findings = []
            if urllib.parse.urlsplit(current_url).scheme != "https":
                findings.append(
                    make_scan_finding(
                        "HTTPS was not used for the final response",
                        "The final response URL used HTTP rather than HTTPS.",
                        "Serve the website over HTTPS and redirect HTTP requests to the HTTPS origin.",
                    )
                )
            if parsed.scheme == "https" and "strict-transport-security" not in response_headers:
                findings.append(
                    make_scan_finding(
                        "Strict-Transport-Security was not observed",
                        "The final HTTPS response did not include a Strict-Transport-Security header.",
                        "Consider configuring HSTS after confirming all relevant subdomains support HTTPS.",
                    )
                )
            for header, title, recommendation in (
                (
                    "content-security-policy",
                    "Content-Security-Policy was not observed",
                    "Review a policy tailored to the site before enforcing Content-Security-Policy.",
                ),
                (
                    "x-content-type-options",
                    "X-Content-Type-Options was not observed",
                    "Consider sending X-Content-Type-Options: nosniff where appropriate.",
                ),
                (
                    "referrer-policy",
                    "Referrer-Policy was not observed",
                    "Choose a Referrer-Policy appropriate to the site's privacy and navigation requirements.",
                ),
                (
                    "permissions-policy",
                    "Permissions-Policy was not observed",
                    "Review whether a Permissions-Policy can limit browser features the site does not use.",
                ),
            ):
                if header not in response_headers:
                    findings.append(
                        make_scan_finding(
                            title,
                            f"The final response did not include the {header} header.",
                            recommendation,
                        )
                    )
            csp = response_headers.get("content-security-policy", "").lower()
            if "x-frame-options" not in response_headers and "frame-ancestors" not in csp:
                findings.append(
                    make_scan_finding(
                        "A framing policy was not observed",
                        "Neither X-Frame-Options nor a Content-Security-Policy frame-ancestors directive was observed.",
                        "Review framing requirements and configure X-Frame-Options or CSP frame-ancestors as appropriate.",
                    )
                )
            return {
                "final_url": current_url,
                "http_status": response_status,
                "redirect_count": redirect_count,
                "findings": findings,
            }

        if redirect_count >= SCAN_MAX_REDIRECTS:
            raise ScanCheckError("The redirect limit was reached.")
        next_url = urllib.parse.urljoin(current_url, location)
        try:
            current_url = validate_scan_url(next_url, expected_host=original_host)
        except ValueError as exc:
            raise ScanCheckError(str(exc)) from exc
        redirect_count += 1


def execute_scan(scan_id: int):
    try:
        with SessionLocal() as db:
            scan = db.get(Scan, scan_id)
            if not scan or scan.status != "queued":
                return
            scan.status = "running"
            scan.started_at = utcnow()
            target_url = scan.target_url
            owner_id = scan.owner_id
            db.commit()

        result = perform_passive_scan(target_url)
        with SessionLocal() as db:
            scan = db.get(Scan, scan_id)
            if not scan or scan.status != "running":
                return
            scan.status = "completed"
            scan.final_url = result["final_url"]
            scan.http_status = result["http_status"]
            scan.redirect_count = result["redirect_count"]
            scan.failure_reason = None
            scan.completed_at = utcnow()
            scan.findings.extend(
                ScanFinding(scan_id=scan.id, **finding)
                for finding in result["findings"]
            )
            record_audit(db, "scan.completed", db.get(User, owner_id))
            db.commit()
    except ScanCheckError as exc:
        _finish_failed_scan(scan_id, str(exc))
    except Exception as exc:
        logger.error("Passive scan failed unexpectedly (%s).", type(exc).__name__)
        _finish_failed_scan(scan_id, "The passive check could not be completed.")
    finally:
        SCAN_CAPACITY.release()


def _finish_failed_scan(scan_id: int, failure_reason: str):
    with SessionLocal() as db:
        scan = db.get(Scan, scan_id)
        if not scan or scan.status not in {"queued", "running"}:
            return
        scan.status = "failed"
        scan.failure_reason = failure_reason[:200]
        scan.completed_at = utcnow()
        record_audit(db, "scan.failed", db.get(User, scan.owner_id))
        db.commit()


def recover_stale_scan_jobs():
    now = utcnow()
    cutoff = now - timedelta(seconds=SCAN_TOTAL_TIMEOUT_SECONDS + 30)
    with SessionLocal() as db:
        stale = (
            db.query(Scan)
            .filter(
                or_(
                    (Scan.status == "queued") & (Scan.created_at < cutoff),
                    (Scan.status == "running")
                    & (func.coalesce(Scan.started_at, Scan.created_at) < cutoff),
                )
            )
            .all()
        )
        for scan in stale:
            scan.status = "failed"
            scan.failure_reason = "The scan worker stopped before this check finished."
            scan.completed_at = now
        if stale:
            db.commit()


recover_stale_scan_jobs()


def _iso(value: datetime | None) -> str | None:
    return ensure_utc(value).isoformat() if value else None


def public_finding(finding: ScanFinding) -> dict:
    return {
        "id": finding.id,
        "scan_id": finding.scan_id,
        "severity": finding.severity,
        "category": finding.category,
        "title": finding.title,
        "evidence": finding.evidence,
        "recommendation": finding.recommendation,
        "source": finding.source,
        "created_at": _iso(finding.created_at),
    }


def public_scan(db: Session, scan: Scan, include_findings: bool = True) -> dict:
    findings = (
        db.query(ScanFinding)
        .filter(ScanFinding.scan_id == scan.id)
        .order_by(ScanFinding.id)
        .all()
        if include_findings
        else []
    )
    finding_count = len(findings) if include_findings else (
        db.query(func.count(ScanFinding.id))
        .filter(ScanFinding.scan_id == scan.id)
        .scalar()
        or 0
    )
    return {
        "id": scan.id,
        "target_url": scan.target_url,
        "final_url": scan.final_url,
        "scan_type": scan.scan_type,
        "check_types": [scan.scan_type],
        "status": scan.status,
        "provider": scan.provider,
        "http_status": scan.http_status,
        "redirect_count": scan.redirect_count,
        "failure_reason": scan.failure_reason,
        "authorization_attested": True,
        "authorized_at": _iso(scan.authorized_at),
        "created_at": _iso(scan.created_at),
        "started_at": _iso(scan.started_at),
        "completed_at": _iso(scan.completed_at),
        "finding_count": finding_count,
        "findings": [public_finding(finding) for finding in findings],
        "limitations": [
            "This is a non-intrusive HTTP HEAD response-header observation, not a penetration test.",
            "It does not fetch page content, exploit vulnerabilities, verify ownership, or assess URL reputation.",
            "Missing headers are configuration observations and do not establish that a site is compromised.",
            "The user attested authorization; SecureScope does not independently verify domain ownership.",
        ],
    }


def issue_session(user: User) -> str:
    now = utcnow()
    payload = {
        "sub": str(user.id),
        "ver": user.session_version,
        "exp": now + timedelta(seconds=SESSION_TTL_SECONDS),
        "iat": now,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def set_session_cookie(response: Response, user: User):
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=issue_session(user),
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite=SESSION_COOKIE_SAMESITE,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"


def clear_session_cookie(response: Response):
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite=SESSION_COOKIE_SAMESITE,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"


def public_user(user: User) -> dict:
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role,
        "plan": user.plan,
        "email_verified": user.email_verified,
    }


def current_user(
    session_token: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        payload = jwt.decode(session_token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = int(payload["sub"])
        session_version = int(payload["ver"])
    except (jwt.PyJWTError, KeyError, ValueError, TypeError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")

    user = db.get(User, user_id)
    if not user or session_version != user.session_version:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")
    return user


def admin_user(user: User = Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access required")
    return user


def record_audit(db: Session, action: str, user: User | None = None):
    db.add(
        AuditLog(
            actor_id=user.id if user else None,
            actor_email=None,
            action=action,
            details="",
        )
    )


def require_csrf(
    request: Request,
    csrf_header: str | None = Header(default=None, alias="X-CSRF-Token"),
    csrf_cookie: str | None = Cookie(default=None, alias=CSRF_COOKIE_NAME),
):
    origin = request.headers.get("origin")
    if origin and origin not in CORS_ORIGINS:
        raise HTTPException(status_code=403, detail="Request could not be verified.")
    if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
        raise HTTPException(status_code=403, detail="Request could not be verified.")


def make_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def make_rate_key(namespace: str, value: str) -> str:
    digest = hmac.new(
        JWT_SECRET.encode("utf-8"),
        f"{namespace}\0{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest


def request_ip(request: Request) -> str:
    candidate = request.client.host if request.client else "unknown"
    if TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if forwarded:
            candidate = forwarded
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return "unknown"


def active_retry_after(db: Session, key: str, now: datetime) -> datetime | None:
    attempt = db.get(LoginAttempt, key)
    if not attempt or not attempt.retry_after:
        return None
    retry_after = ensure_utc(attempt.retry_after)
    return retry_after if retry_after > now else None


def increment_attempt(
    db: Session,
    key: str,
    threshold: int,
    window_seconds: int,
    base_lockout_seconds: int,
    max_lockout_seconds: int,
) -> LoginAttempt:
    now = utcnow()
    cutoff = now - timedelta(seconds=window_seconds)
    retention_cutoff = now - timedelta(seconds=LOGIN_ATTEMPT_RETENTION_SECONDS)
    db.query(LoginAttempt).filter(
        LoginAttempt.updated_at < retention_cutoff
    ).delete(synchronize_session=False)
    table = LoginAttempt
    expired_window = table.window_started_at < cutoff
    previous_count = case(
        (expired_window, 0),
        else_=table.failure_count,
    )
    next_count = previous_count + 1
    should_lock = next_count >= threshold
    # Each conflict update runs in the database, so simultaneous workers cannot
    # lose increments and all instances sharing the database enforce one limit.
    lockout_expiry = case(
        (table.lockout_count <= 0, now + timedelta(seconds=min(base_lockout_seconds, max_lockout_seconds))),
        (table.lockout_count == 1, now + timedelta(seconds=min(base_lockout_seconds * 2, max_lockout_seconds))),
        (table.lockout_count == 2, now + timedelta(seconds=min(base_lockout_seconds * 4, max_lockout_seconds))),
        else_=now + timedelta(seconds=max_lockout_seconds),
    )
    retry_after = case((should_lock, lockout_expiry), else_=table.retry_after)
    next_lockout_count = case(
        (should_lock, table.lockout_count + 1),
        else_=table.lockout_count,
    )
    insert_fn = sqlite_insert if engine.dialect.name == "sqlite" else postgres_insert
    if engine.dialect.name not in {"sqlite", "postgresql"}:
        attempt = db.query(LoginAttempt).filter(LoginAttempt.key == key).with_for_update().first()
        if not attempt:
            attempt = LoginAttempt(key=key, failure_count=1, lockout_count=0, window_started_at=now)
            db.add(attempt)
        else:
            if ensure_utc(attempt.window_started_at) < cutoff:
                attempt.failure_count = 0
                attempt.window_started_at = now
            attempt.failure_count += 1
            if attempt.failure_count >= threshold:
                duration = min(
                    base_lockout_seconds * (2 ** min(attempt.lockout_count, 2)),
                    max_lockout_seconds,
                )
                attempt.lockout_count += 1
                attempt.retry_after = now + timedelta(seconds=duration)
            attempt.updated_at = now
        db.commit()
        db.refresh(attempt)
        return attempt

    insert_stmt = insert_fn(LoginAttempt).values(
        key=key,
        failure_count=1,
        lockout_count=0,
        window_started_at=now,
        retry_after=None,
        updated_at=now,
    )
    stmt = insert_stmt.on_conflict_do_update(
        index_elements=[table.key],
        set_={
            "failure_count": next_count,
            "lockout_count": next_lockout_count,
            "window_started_at": case((expired_window, now), else_=table.window_started_at),
            "retry_after": retry_after,
            "updated_at": now,
        },
    )
    db.execute(stmt)
    db.commit()
    db.expire_all()
    return db.get(LoginAttempt, key)


def retry_response(retry_after: datetime) -> JSONResponse:
    remaining = max(1, int((retry_after - utcnow()).total_seconds() + 0.999))
    minutes = max(1, (remaining + 59) // 60)
    return JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content={
            "detail": (
                "For your security, login is temporarily unavailable after multiple "
                f"unsuccessful attempts. Please try again in {minutes} minutes."
            ),
            "retry_at": retry_after.isoformat(),
            "retry_after_seconds": remaining,
        },
        headers={"Retry-After": str(remaining), "Cache-Control": "no-store"},
    )


def smtp_send(recipient: str, subject: str, body: str):
    if not EMAIL_CONFIGURED:
        raise RuntimeError("Email delivery is not configured.")
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = SMTP_FROM
    message["To"] = recipient
    message.set_content(body)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
        if SMTP_STARTTLS:
            server.starttls()
        if SMTP_USERNAME:
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(message)


def issue_account_code(db: Session, user: User, purpose: str, validity: timedelta) -> str:
    raw_code = secrets.token_urlsafe(32)
    db.query(AccountToken).filter(
        AccountToken.user_id == user.id,
        AccountToken.purpose == purpose,
        AccountToken.used_at.is_(None),
    ).delete(synchronize_session=False)
    db.add(
        AccountToken(
            token_hash=make_token_hash(raw_code),
            user_id=user.id,
            purpose=purpose,
            expires_at=utcnow() + validity,
        )
    )
    return raw_code


def send_account_code(user: User, purpose: str, raw_code: str):
    if purpose == "password_reset":
        subject = "SecureScope password reset code"
        expiry = "20 minutes"
        intent = "reset your password"
    else:
        subject = "Verify your SecureScope email"
        expiry = "24 hours"
        intent = "verify your email address"
    smtp_send(
        user.email,
        subject,
        f"Use this one-time code to {intent}:\n\n{raw_code}\n\n"
        f"This code expires in {expiry}. Do not share it. It is not a link; "
        "enter it in the SecureScope application.",
    )


def csrf_for_request(response: Response, csrf_cookie: str | None) -> str:
    token = csrf_cookie if csrf_cookie and len(csrf_cookie) <= 128 else secrets.token_urlsafe(32)
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=token,
        max_age=7200,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite=SESSION_COOKIE_SAMESITE,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    return token


@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    db.execute(func.now())
    return {"status": "healthy", "database": "connected"}


def owned_scan(db: Session, scan_id: int, owner_id: int) -> Scan:
    scan = (
        db.query(Scan)
        .filter(Scan.id == scan_id, Scan.owner_id == owner_id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@app.post("/api/scans", status_code=202)
def create_scan(
    payload: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(require_csrf),
):
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Confirm that you own or are explicitly authorized to assess this website.",
        )
    try:
        target_url = validate_scan_url(payload.target_url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    recent_count = (
        db.query(func.count(Scan.id))
        .filter(
            Scan.owner_id == user.id,
            Scan.created_at >= utcnow() - timedelta(hours=1),
        )
        .scalar()
        or 0
    )
    if recent_count >= SCAN_MAX_PER_HOUR:
        raise HTTPException(status_code=429, detail="The hourly passive-check limit was reached.")
    if not SCAN_CAPACITY.acquire(blocking=False):
        raise HTTPException(
            status_code=503,
            detail="The passive-check service is busy. Please try again shortly.",
        )

    scan = Scan(
        owner_id=user.id,
        target_url=target_url,
        scan_type=payload.scan_type,
        status="queued",
        provider=SCAN_PROVIDER,
        authorized_at=utcnow(),
    )
    try:
        db.add(scan)
        record_audit(db, "scan.requested", user)
        db.commit()
        db.refresh(scan)
        background_tasks.add_task(execute_scan, scan.id)
    except Exception:
        db.rollback()
        SCAN_CAPACITY.release()
        raise
    return public_scan(db, scan)


@app.get("/api/scans/summary")
def scan_summary(
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    status_counts = {name: 0 for name in ("queued", "running", "completed", "failed")}
    for name, count in (
        db.query(Scan.status, func.count(Scan.id))
        .filter(Scan.owner_id == user.id)
        .group_by(Scan.status)
        .all()
    ):
        if name in status_counts:
            status_counts[name] = count

    severity_counts = {name: 0 for name in ("high", "medium", "low", "info")}
    for severity, count in (
        db.query(ScanFinding.severity, func.count(ScanFinding.id))
        .join(Scan, Scan.id == ScanFinding.scan_id)
        .filter(Scan.owner_id == user.id)
        .group_by(ScanFinding.severity)
        .all()
    ):
        if severity in severity_counts:
            severity_counts[severity] = count

    first_day = utcnow().date() - timedelta(days=13)
    daily = {
        str(day): count
        for day, count in (
            db.query(func.date(ScanFinding.created_at), func.count(ScanFinding.id))
            .join(Scan, Scan.id == ScanFinding.scan_id)
            .filter(
                Scan.owner_id == user.id,
                ScanFinding.created_at >= datetime.combine(
                    first_day, datetime.min.time(), timezone.utc
                ),
            )
            .group_by(func.date(ScanFinding.created_at))
            .all()
        )
    }
    findings_over_time = [
        {
            "date": (first_day + timedelta(days=offset)).isoformat(),
            "count": daily.get((first_day + timedelta(days=offset)).isoformat(), 0),
        }
        for offset in range(14)
    ]
    recent = (
        db.query(Scan)
        .filter(Scan.owner_id == user.id)
        .order_by(desc(Scan.created_at))
        .limit(5)
        .all()
    )
    return {
        "total_scans": db.query(func.count(Scan.id))
        .filter(Scan.owner_id == user.id)
        .scalar()
        or 0,
        "assets_count": db.query(func.count(func.distinct(Scan.target_url)))
        .filter(Scan.owner_id == user.id)
        .scalar()
        or 0,
        "status_counts": status_counts,
        "severity_counts": severity_counts,
        "findings_over_time": findings_over_time,
        "recent_scans": [public_scan(db, scan, include_findings=False) for scan in recent],
    }


@app.get("/api/scans")
def list_scans(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=10, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    if status_filter and status_filter not in {
        "queued",
        "running",
        "active",
        "completed",
        "failed",
    }:
        raise HTTPException(status_code=422, detail="Unsupported scan status.")
    if severity and severity not in {"high", "medium", "low", "info"}:
        raise HTTPException(status_code=422, detail="Unsupported finding severity.")
    query = db.query(Scan).filter(Scan.owner_id == user.id)
    if status_filter == "active":
        query = query.filter(Scan.status.in_(["queued", "running"]))
    elif status_filter:
        query = query.filter(Scan.status == status_filter)
    if search:
        query = query.filter(Scan.target_url.ilike(f"%{search.strip()}%"))
    if severity:
        matching_scan_ids = (
            db.query(ScanFinding.scan_id)
            .filter(ScanFinding.severity == severity)
            .subquery()
        )
        query = query.filter(Scan.id.in_(matching_scan_ids))
    total = query.count()
    scans = (
        query.order_by(desc(Scan.created_at))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [public_scan(db, scan, include_findings=False) for scan in scans],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@app.get("/api/scans/{scan_id}")
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    return public_scan(db, owned_scan(db, scan_id, user.id))


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(
    scan_id: int,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(require_csrf),
):
    scan = owned_scan(db, scan_id, user.id)
    if scan.status in {"queued", "running"}:
        raise HTTPException(status_code=409, detail="Cancel an active scan before deleting it.")
    record_audit(db, "scan.deleted", user)
    db.delete(scan)
    db.commit()
    response.status_code = 204
    return response


@app.get("/api/scans/{scan_id}/report")
def download_scan_report(
    scan_id: int,
    format: Literal["json", "pdf"] = "json",
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    scan = owned_scan(db, scan_id, user.id)
    data = public_scan(db, scan)
    filename = f"securescope-scan-{scan.id}"
    if format == "json":
        return JSONResponse(
            content={"scan": data},
            headers={
                "Cache-Control": "no-store",
                "Content-Disposition": f'attachment; filename="{filename}.json"',
            },
        )

    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
    )
    from xml.sax.saxutils import escape

    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"SecureScope scan report {scan.id}",
    )
    styles = getSampleStyleSheet()
    story = [
        Paragraph("SecureScope passive-check report", styles["Title"]),
        Spacer(1, 0.15 * inch),
        Paragraph(f"Target: {escape(scan.target_url)}", styles["BodyText"]),
        Paragraph(f"Status: {escape(scan.status)}", styles["BodyText"]),
        Paragraph(f"Requested: {escape(_iso(scan.created_at) or 'Unknown')}", styles["BodyText"]),
        Paragraph(f"Provider: {escape(scan.provider)}", styles["BodyText"]),
        Paragraph(
            f"HTTP response: {scan.http_status if scan.http_status is not None else 'Not available'}",
            styles["BodyText"],
        ),
        Spacer(1, 0.15 * inch),
        Paragraph("Findings", styles["Heading2"]),
    ]
    if scan.failure_reason:
        story.append(Paragraph(f"Failure: {escape(scan.failure_reason)}", styles["BodyText"]))
    if not scan.findings:
        story.append(Paragraph("No findings were recorded for this scan.", styles["BodyText"]))
    for finding in scan.findings:
        story.extend(
            [
                Spacer(1, 0.1 * inch),
                Paragraph(escape(f"[{finding.severity.upper()}] {finding.title}"), styles["Heading3"]),
                Paragraph(f"Category: {escape(finding.category)}", styles["BodyText"]),
                Paragraph(f"Evidence: {escape(finding.evidence)}", styles["BodyText"]),
                Paragraph(f"Recommendation: {escape(finding.recommendation)}", styles["BodyText"]),
                Paragraph(f"Source: {escape(finding.source)}", styles["BodyText"]),
            ]
        )
    story.extend(
        [
            Spacer(1, 0.2 * inch),
            Paragraph("Limitations", styles["Heading2"]),
            Paragraph(
                "This non-intrusive check sent an HTTP HEAD request and observed response "
                "headers only. It did not fetch content, exploit vulnerabilities, verify "
                "site ownership, or assess URL reputation. Missing headers are configuration "
                "observations and do not establish compromise. Authorization was attested "
                "by the requesting user.",
                styles["BodyText"],
            ),
        ]
    )
    document.build(story)
    return Response(
        content=buffer.getvalue(),
        media_type="application/pdf",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": f'attachment; filename="{filename}.pdf"',
        },
    )


@app.get("/api/findings")
def list_findings(
    severity: str | None = None,
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    if severity and severity not in {"high", "medium", "low", "info"}:
        raise HTTPException(status_code=422, detail="Unsupported finding severity.")
    query = (
        db.query(ScanFinding, Scan.target_url)
        .join(Scan, Scan.id == ScanFinding.scan_id)
        .filter(Scan.owner_id == user.id)
    )
    if severity:
        query = query.filter(ScanFinding.severity == severity)
    if search:
        query = query.filter(
            ScanFinding.title.ilike(f"%{search.strip()}%")
            | Scan.target_url.ilike(f"%{search.strip()}%")
        )
    total = query.count()
    rows = (
        query.order_by(desc(ScanFinding.created_at))
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {**public_finding(finding), "target_url": target_url}
            for finding, target_url in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@app.get("/api/findings/{finding_id}")
def get_finding(
    finding_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
):
    row = (
        db.query(ScanFinding, Scan.target_url)
        .join(Scan, Scan.id == ScanFinding.scan_id)
        .filter(ScanFinding.id == finding_id, Scan.owner_id == user.id)
        .first()
    )
    if not row:
        raise HTTPException(status_code=404, detail="Finding not found.")
    finding, target_url = row
    return {**public_finding(finding), "target_url": target_url}


@app.get("/api/auth/csrf")
def csrf_token(
    response: Response,
    csrf_cookie: str | None = Cookie(default=None, alias=CSRF_COOKIE_NAME),
):
    return {"csrf_token": csrf_for_request(response, csrf_cookie)}


@app.post("/api/auth/register", response_model=AuthResponse, status_code=201)
def register(
    payload: RegisterRequest,
    response: Response,
    db: Session = Depends(get_db),
    _: None = Depends(require_csrf),
):
    email = str(payload.email).strip().lower()
    if db.query(User).filter(func.lower(User.email) == email).first():
        raise HTTPException(status_code=409, detail="Unable to create an account with those details.")

    user = User(
        name=payload.name.strip(),
        email=email,
        password_hash=User.hash_password(payload.password),
        email_verified=not EMAIL_CONFIGURED,
    )
    db.add(user)
    db.flush()
    record_audit(db, "account.registered", user)
    code = issue_account_code(db, user, "email_verification", timedelta(hours=24)) if EMAIL_CONFIGURED else None
    db.commit()
    db.refresh(user)
    if code:
        try:
            send_account_code(user, "email_verification", code)
        except (OSError, smtplib.SMTPException):
            logger.error("Account verification email delivery failed.")
            raise HTTPException(status_code=503, detail="Email verification is temporarily unavailable.")
        return {"user": public_user(user), "email_verification_required": True}

    set_session_cookie(response, user)
    return {"user": public_user(user), "email_verification_required": False}


@app.post("/api/auth/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    _: None = Depends(require_csrf),
):
    email = str(payload.email).strip().lower()
    source_ip = request_ip(request)
    pair_key = make_rate_key("login-pair", f"{email}\0{source_ip}")
    account_key = make_rate_key("login-account", email)
    ip_key = make_rate_key("login-ip", source_ip)
    now = utcnow()
    blocked_until = [
        retry
        for key in (pair_key, account_key, ip_key)
        if (retry := active_retry_after(db, key, now)) is not None
    ]
    if blocked_until:
        return retry_response(max(blocked_until))

    user = db.query(User).filter(func.lower(User.email) == email).first()
    if user is None:
        dummy_user = User(password_hash=DUMMY_PASSWORD_HASH)
        valid_password = dummy_user.verify_password(payload.password)
    else:
        valid_password = user.verify_password(payload.password)
    if not user or not valid_password:
        pair_attempt = increment_attempt(
            db, pair_key, LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS,
            LOGIN_LOCKOUT_SECONDS, LOGIN_MAX_LOCKOUT_SECONDS,
        )
        account_attempt = increment_attempt(
            db, account_key, LOGIN_ACCOUNT_DELAY_AFTER, LOGIN_WINDOW_SECONDS,
            LOGIN_ACCOUNT_DELAY_SECONDS, LOGIN_ACCOUNT_MAX_DELAY_SECONDS,
        )
        ip_attempt = increment_attempt(
            db, ip_key, LOGIN_IP_MAX_FAILURES, LOGIN_WINDOW_SECONDS,
            LOGIN_LOCKOUT_SECONDS, LOGIN_MAX_LOCKOUT_SECONDS,
        )
        record_audit(db, "account.login_failed")
        db.commit()
        retries = [
            ensure_utc(attempt.retry_after)
            for attempt in (pair_attempt, account_attempt, ip_attempt)
            if attempt.retry_after and ensure_utc(attempt.retry_after) > utcnow()
        ]
        if retries:
            return retry_response(max(retries))
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if not user.email_verified:
        record_audit(db, "account.login_unverified", user)
        db.commit()
        raise HTTPException(status_code=403, detail="Verify your email address before signing in.")

    db.query(LoginAttempt).filter(
        LoginAttempt.key.in_([pair_key, account_key, ip_key])
    ).delete(
        synchronize_session=False
    )
    record_audit(db, "account.signed_in", user)
    db.commit()
    set_session_cookie(response, user)
    return {"user": public_user(user), "email_verification_required": False}


@app.post("/api/auth/logout", status_code=204)
def logout(
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(require_csrf),
):
    record_audit(db, "account.signed_out", user)
    db.commit()
    clear_session_cookie(response)
    response.status_code = 204
    return response


@app.get("/api/auth/me")
def me(user: User = Depends(current_user)):
    return public_user(user)


@app.patch("/api/auth/me")
def update_me(
    payload: UserUpdateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(require_csrf),
):
    user.name = payload.name.strip()
    record_audit(db, "account.profile_updated", user)
    db.commit()
    db.refresh(user)
    return public_user(user)


@app.post("/api/auth/password/change")
def change_password(
    payload: ChangePasswordRequest,
    response: Response,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
    _: None = Depends(require_csrf),
):
    if not user.verify_password(payload.current_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    user.password_hash = User.hash_password(payload.new_password)
    user.session_version += 1
    db.query(AccountToken).filter(AccountToken.user_id == user.id).delete(synchronize_session=False)
    record_audit(db, "account.password_changed", user)
    db.commit()
    db.refresh(user)
    set_session_cookie(response, user)
    return {"status": "updated", "user": public_user(user)}


@app.post("/api/auth/password-reset/request", status_code=202)
def request_password_reset(
    payload: EmailRequest,
    db: Session = Depends(get_db),
    _: None = Depends(require_csrf),
):
    if not EMAIL_CONFIGURED:
        raise HTTPException(status_code=503, detail="Password recovery is not configured for this deployment.")
    email = str(payload.email).strip().lower()
    user = db.query(User).filter(func.lower(User.email) == email).first()
    if user:
        code = issue_account_code(db, user, "password_reset", timedelta(minutes=20))
        record_audit(db, "account.password_reset_requested", user)
        db.commit()
        try:
            send_account_code(user, "password_reset", code)
        except (OSError, smtplib.SMTPException):
            logger.error("Password recovery email delivery failed.")
    return {"status": "accepted", "message": "If an eligible account exists, a reset code will be sent."}


@app.post("/api/auth/password-reset/complete")
def complete_password_reset(
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
    _: None = Depends(require_csrf),
):
    token_hash = make_token_hash(payload.code)
    now = utcnow()
    changed = (
        db.query(AccountToken)
        .filter(
            AccountToken.token_hash == token_hash,
            AccountToken.purpose == "password_reset",
            AccountToken.used_at.is_(None),
            AccountToken.expires_at > now,
        )
        .update({AccountToken.used_at: now}, synchronize_session=False)
    )
    if changed != 1:
        db.rollback()
        raise HTTPException(status_code=400, detail="The reset code is invalid or expired.")

    token = db.get(AccountToken, token_hash)
    user = db.get(User, token.user_id) if token else None
    if not user:
        db.rollback()
        raise HTTPException(status_code=400, detail="The reset code is invalid or expired.")
    user.password_hash = User.hash_password(payload.password)
    user.session_version += 1
    db.query(AccountToken).filter(AccountToken.user_id == user.id, AccountToken.purpose == "email_verification").delete(synchronize_session=False)
    record_audit(db, "account.password_reset_completed", user)
    db.commit()
    return {"status": "updated"}


@app.post("/api/auth/verify-email")
def verify_email(
    payload: VerifyEmailRequest,
    db: Session = Depends(get_db),
    _: None = Depends(require_csrf),
):
    token_hash = make_token_hash(payload.code)
    now = utcnow()
    changed = (
        db.query(AccountToken)
        .filter(
            AccountToken.token_hash == token_hash,
            AccountToken.purpose == "email_verification",
            AccountToken.used_at.is_(None),
            AccountToken.expires_at > now,
        )
        .update({AccountToken.used_at: now}, synchronize_session=False)
    )
    if changed != 1:
        db.rollback()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired.")
    token = db.get(AccountToken, token_hash)
    user = db.get(User, token.user_id) if token else None
    if not user:
        db.rollback()
        raise HTTPException(status_code=400, detail="The verification code is invalid or expired.")
    user.email_verified = True
    record_audit(db, "account.email_verified", user)
    db.commit()
    return {"status": "verified"}


@app.post("/api/auth/verification/resend", status_code=202)
def resend_verification(
    payload: EmailRequest,
    db: Session = Depends(get_db),
    _: None = Depends(require_csrf),
):
    if not EMAIL_CONFIGURED:
        raise HTTPException(status_code=503, detail="Email verification is not configured for this deployment.")
    email = str(payload.email).strip().lower()
    user = db.query(User).filter(func.lower(User.email) == email).first()
    if user and not user.email_verified:
        code = issue_account_code(db, user, "email_verification", timedelta(hours=24))
        db.commit()
        try:
            send_account_code(user, "email_verification", code)
        except (OSError, smtplib.SMTPException):
            logger.error("Account verification email delivery failed.")
    return {"status": "accepted", "message": "If verification is needed, a code will be sent."}


@app.post("/api/contact", status_code=201)
def submit_contact(payload: ContactRequest, db: Session = Depends(get_db)):
    message = ContactMessage(
        name=payload.name.strip(),
        email=str(payload.email).lower(),
        message=payload.message.strip(),
    )
    db.add(message)
    db.commit()
    return {"status": "received"}


@app.get("/api/admin/summary")
def admin_summary(
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
):
    return {
        "user_count": db.query(func.count(User.id)).scalar() or 0,
        "audit_event_count": db.query(func.count(AuditLog.id)).scalar() or 0,
        "api": "operational",
    }


@app.get("/api/admin/users")
def admin_users(
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
):
    users = db.query(User).order_by(User.id.desc()).limit(200).all()
    return {
        "users": [
            {
                **public_user(account),
                "created_at": account.created_at.isoformat() if account.created_at else None,
            }
            for account in users
        ]
    }


@app.get("/api/admin/health")
def admin_health(
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
):
    db.execute(func.now())
    return {"api": "operational", "database": "connected"}


@app.get("/api/admin/audit")
def admin_audit(
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
):
    events = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(200).all()
    return {
        "events": [
            {
                "id": event.id,
                "action": event.action,
                "actor": f"User #{event.actor_id}" if event.actor_id else "System",
                "details": event.details,
                "created_at": event.created_at.isoformat() if event.created_at else None,
            }
            for event in events
        ]
    }


@app.get("/api/admin/contact")
def admin_contact(
    db: Session = Depends(get_db),
    user: User = Depends(admin_user),
):
    messages = db.query(ContactMessage).order_by(desc(ContactMessage.created_at)).limit(200).all()
    return {
        "messages": [
            {
                "id": message.id,
                "name": message.name,
                "email": message.email,
                "message": message.message,
                "created_at": message.created_at.isoformat() if message.created_at else None,
            }
            for message in messages
        ]
    }
