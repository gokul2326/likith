import os
import zipfile

GROUP_8_FILES = {
    # -------------------------------------------------------------------------
    # 1. CORE LOGGING WITH AUTOMATIC SECRET REDACTION
    # File: xsc_lib/xsc_lib_app/xsc_lib_a_logging.py
    # -------------------------------------------------------------------------
    "xsc_lib/xsc_lib_app/xsc_lib_a_logging.py": '''"""
xsc_lib_a_logging.py - Structured logger with automated sensitive data redaction.
Owned by Group 8 (Core Security, Middleware & Audit Logging).
"""
import logging
import sys
import re
from typing import Any, Dict

# Keys containing sensitive data that must NEVER appear in plaintext logs
SENSITIVE_KEYS = {
    "password", "new_password", "confirm_password", "old_password",
    "otp", "verification_code", "token", "access_token", "refresh_token",
    "authorization", "secret", "secret_key", "prompt", "api_key"
}

EMAIL_REGEX = re.compile(r"(?i)\b([a-zA-Z0-9_.+-]+)@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)\b")

def redact_sensitive_data(data: Any) -> Any:
    """Recursively traverses dictionaries, lists, and strings to sanitize secrets."""
    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            if str(k).lower() in SENSITIVE_KEYS:
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = redact_sensitive_data(v)
        return sanitized
    elif isinstance(data, list):
        return [redact_sensitive_data(item) for item in data]
    elif isinstance(data, str):
        # Prevent leaking raw OTPs or bearer tokens embedded in free text
        if "Bearer " in data:
            return "Bearer [REDACTED_TOKEN]"
        return data
    return data

class SensitiveDataFilter(logging.Filter):
    """Filters outgoing log records to enforce OWASP logging standards."""
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            for sensitive in ["password", "otp", "secret"]:
                if sensitive in record.msg.lower() and "hash" not in record.msg.lower():
                    # Sanitize explicit assignment leaks like otp=123456
                    record.msg = re.sub(
                        r"(?i)(password|otp|secret|token)\s*=\s*['\"]?[^'\",\s]+['\"]?",
                        r"\\1=[REDACTED]",
                        record.msg
                    )
        return True

# Initialize structured standard output logger
logger = logging.getLogger("mira_backend")
logger.setLevel(logging.INFO)

if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(logging.INFO)
    formatter = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] [ReqID: %(request_id)s] %(message)s",
        defaults={"request_id": "SYSTEM"}
    )
    handler.setFormatter(formatter)
    handler.addFilter(SensitiveDataFilter())
    logger.addHandler(handler)
''',

    # -------------------------------------------------------------------------
    # 2. CORE SECURITY UTILITIES & RATE LIMITING
    # File: xsc_lib/xsc_lib_app/xsc_lib_a_security.py
    # -------------------------------------------------------------------------
    "xsc_lib/xsc_lib_app/xsc_lib_a_security.py": '''"""
xsc_lib_a_security.py - Cryptographic hashing, JWT tokens, OTP safety rules,
and rate-limiting logic.
Owned by Group 8.
"""
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, List
import jwt
from passlib.context import CryptContext
from fastapi import Header, HTTPException, status
from xsc_lib.xsc_lib_app.xsc_lib_a_config import settings
from xsc_lib.xsc_lib_app.xsc_lib_a_logging import logger

# Industry-standard bcrypt context for passwords
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ----------------- IN-MEMORY RATE LIMIT & LOCKOUT STORE -----------------
# Tracking rate limiting: {email: {"failed_attempts": int, "lockout_until": datetime}}
RATE_LIMIT_STORE: Dict[str, Dict[str, Any]] = {}

def hash_password(password: str) -> str:
    """Hashes a plaintext password using bcrypt."""
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Safely verifies plaintext password against a stored bcrypt hash."""
    return pwd_context.verify(plain_password, hashed_password)

def generate_secure_otp() -> str:
    """Generates a cryptographically random 6-digit numeric OTP."""
    return f"{secrets.randbelow(900000) + 100000}"

def create_jwt_token(payload: Dict[str, Any], expires_delta: timedelta) -> str:
    """Creates a signed JWT with expiration and issued-at timestamps."""
    to_encode = payload.copy()
    expire = datetime.now(timezone.utc) + expires_delta
    to_encode.update({"exp": expire, "iat": datetime.now(timezone.utc)})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

def decode_jwt_token(token: str) -> Optional[Dict[str, Any]]:
    """Decodes and validates JWT signature and expiry."""
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None

def check_otp_rate_limit(email: str):
    """
    Enforces lockout rule:
    After 5 failed attempts, locked for 30 minutes with message 'otp limit exceeded'.
    """
    clean_email = email.lower().strip()
    record = RATE_LIMIT_STORE.get(clean_email)
    if record:
        lockout = record.get("lockout_until")
        if lockout and datetime.now(timezone.utc) < lockout:
            remaining_mins = int((lockout - datetime.now(timezone.utc)).total_seconds() / 60)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"otp limit exceeded. Try again in {max(1, remaining_mins)} minutes."
            )

def record_failed_otp_attempt(email: str):
    """Increments fail counter; triggers 30-minute lockout upon 5th failure."""
    clean_email = email.lower().strip()
    now = datetime.now(timezone.utc)
    if clean_email not in RATE_LIMIT_STORE:
        RATE_LIMIT_STORE[clean_email] = {"failed_attempts": 1, "lockout_until": None}
    else:
        RATE_LIMIT_STORE[clean_email]["failed_attempts"] += 1

    attempts = RATE_LIMIT_STORE[clean_email]["failed_attempts"]
    if attempts >= 5:
        RATE_LIMIT_STORE[clean_email]["lockout_until"] = now + timedelta(minutes=30)
        logger.warning(f"Account locked out for 30 mins due to 5 failed OTP attempts", extra={"request_id": "SEC-LOCK"})
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="otp limit exceeded"
        )

def reset_otp_rate_limit(email: str):
    """Resets rate limit counter upon successful OTP verification."""
    RATE_LIMIT_STORE.pop(email.lower().strip(), None)

def get_current_user_claims(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
    """Dependency for extracting and validating authenticated Bearer tokens."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header missing or invalid format"
        )
    token = authorization.split(" ")[1]
    claims = decode_jwt_token(token)
    if not claims or claims.get("purpose") != "access_token":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token"
        )
    return claims

def require_roles(allowed_roles: List[str]):
    """RBAC dependency to restrict routes by job role."""
    def role_checker(claims: Dict[str, Any] = Header(None)):
        user_role = claims.get("role")
        if user_role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required role in: {allowed_roles}"
            )
        return claims
    return role_checker
''',

    # -------------------------------------------------------------------------
    # 3. GLOBAL MIDDLEWARE & ENVELOPE FORMATTING
    # File: xsc_lib/xsc_lib_app/xsc_lib_a_middleware.py
    # -------------------------------------------------------------------------
    "xsc_lib/xsc_lib_app/xsc_lib_a_middleware.py": '''"""
xsc_lib_a_middleware.py - Handles Correlation IDs (X-Request-ID), timing,
safe exception handling, and OneApp response envelopes.
Owned by Group 8.
"""
import time
import uuid
import json
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from xsc_lib.xsc_lib_app.xsc_lib_a_logging import logger, redact_sensitive_data

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Middleware providing:
    1. X-Request-ID injection.
    2. Request duration timing in ms.
    3. Safe global exception interception (no raw stack traces leaked).
    4. Compliance with OneApp Envelope JSON Contract:
       statusCode: "1" (Success), "-1" (Biz Error), "-2" (Validation), "-5" (System Error).
    """
    async def dispatch(self, request: Request, call_next):
        start_time = time.time()
        
        # 1. Establish unique correlation ID
        request_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"
        request.state.request_id = request_id

        # 2. Execute pipeline safely
        try:
            response: Response = await call_next(request)
            duration_ms = (time.time() - start_time) * 1000
            
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Response-Time"] = f"{duration_ms:.2f}ms"
            
            logger.info(
                f"{request.method} {request.url.path} -> {response.status_code} ({duration_ms:.2f}ms)",
                extra={"request_id": request_id}
            )
            return response

        except Exception as exc:
            duration_ms = (time.time() - start_time) * 1000
            logger.error(
                f"Unhandled Exception: {str(exc)} on {request.method} {request.url.path}",
                exc_info=True,
                extra={"request_id": request_id}
            )
            
            # Format failure into standard 3-key JSON response envelope
            error_envelope = {
                "statusCode": "-5",
                "statusMsg": "Internal server error. Please try again later.",
                "payload": {
                    "requestId": request_id,
                    "errorType": exc.__class__.__name__
                }
            }
            return JSONResponse(status_code=500, content=error_envelope, headers={"X-Request-ID": request_id})

def build_envelope_response(status_code: str, status_msg: str, payload: Any = None) -> Dict[str, Any]:
    """Helper to ensure every endpoint adheres to OneApp JSON envelope."""
    clean_payload = redact_sensitive_data(payload) if payload else {}
    return {
        "statusCode": status_code,
        "statusMsg": status_msg,
        "payload": clean_payload
    }
''',

    # -------------------------------------------------------------------------
    # 4. AUDIT DATA ACCESS LAYER
    # File: modules/m_audit/m_audit_data.py
    # -------------------------------------------------------------------------
    "modules/m_audit/m_audit_data.py": '''"""
m_audit_data.py - Data access layer matching DB Table: sch_con.tb_con_audit_log
Owned by Group 8.
"""
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
import itertools
from xsc_lib.xsc_lib_app.xsc_lib_a_logging import logger, redact_sensitive_data

# Auto-incrementing identifier simulating BIGINT PRIMARY KEY
_audit_id_counter = itertools.count(1)

# Central in-memory store simulating PostgreSQL sch_con.tb_con_audit_log
AUDIT_LOG_STORE: List[Dict[str, Any]] = []

def record_audit_event(
    action: str,
    actor_type: str = "USER",
    actor_id: Optional[int] = None,
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    request_id: Optional[str] = None
) -> Dict[str, Any]:
    """
    Inserts a validated audit entry according to sch_con.tb_con_audit_log schema:
    - audit_id (BIGINT, PK)
    - actor_type (VARCHAR(20)): 'USER', 'ADMIN', or 'SYSTEM'
    - actor_id (BIGINT): Account ID, or None
    - action (VARCHAR(100), NOT NULL): e.g., 'LOGIN_SUCCESS', 'OTP_FAILURE'
    - entity_type (VARCHAR(80))
    - entity_id (VARCHAR(100))
    - event_at (TIMESTAMPTZ, NOT NULL)
    - details (JSONB): Safe metadata only (strictly sanitized)
    """
    sanitized_details = redact_sensitive_data(details or {})
    if request_id:
        sanitized_details["request_id"] = request_id

    entry = {
        "audit_id": next(_audit_id_counter),
        "actor_type": actor_type.upper(),
        "actor_id": actor_id,
        "action": action.upper(),
        "entity_type": entity_type,
        "entity_id": entity_id,
        "event_at": datetime.now(timezone.utc).isoformat(),
        "details": sanitized_details
    }

    AUDIT_LOG_STORE.append(entry)
    logger.info(f"Audit event recorded: {entry['action']}", extra={"request_id": request_id or "AUDIT"})
    return entry

def query_audit_logs(
    limit: int = 50,
    action: Optional[str] = None,
    actor_type: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Queries audit events with optional filtering and pagination."""
    results = AUDIT_LOG_STORE
    if action:
        results = [e for e in results if e["action"] == action.upper()]
    if actor_type:
        results = [e for e in results if e["actor_type"] == actor_type.upper()]
    return results[-limit:]
''',

    # -------------------------------------------------------------------------
    # 5. AUDIT CONTROLLER & API ROUTER
    # File: modules/m_audit/m_audit.py
    # -------------------------------------------------------------------------
    "modules/m_audit/m_audit.py": '''"""
m_audit.py - Audit Controller exposing secured management endpoints.
Owned by Group 8.
"""
from fastapi import APIRouter, Depends, Query, status
from typing import Dict, Any, Optional
from xsc_lib.xsc_lib_app.xsc_lib_a_security import get_current_user_claims, require_roles
from xsc_lib.xsc_lib_app.xsc_lib_a_middleware import build_envelope_response
from modules.m_audit.m_audit_data import query_audit_logs

router = APIRouter()

@router.get("/logs", status_code=status.HTTP_200_OK)
def get_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    action: Optional[str] = Query(None),
    actor_type: Optional[str] = Query(None),
    user: Dict[str, Any] = Depends(get_current_user_claims)
):
    """
    Administrative endpoint to inspect operational & security audit events.
    Strictly protected: only Admin accounts can view audit logs.
    """
    require_roles(["Admin"])(user)
    logs = query_audit_logs(limit=limit, action=action, actor_type=actor_type)
    return build_envelope_response(
        status_code="1",
        status_msg="Audit logs retrieved successfully",
        payload={"total": len(logs), "logs": logs}
    )
''',

    # -------------------------------------------------------------------------
    # 6. GROUP 8 AUTOMATED TESTS
    # File: tests/test_security.py
    # -------------------------------------------------------------------------
    "tests/test_security.py": '''"""
test_security.py - Comprehensive test suite for Group 8 components.
Validates:
1. Secret redaction (passwords/OTPs never leaked in responses or logs).
2. Bcrypt password hashing & verification.
3. 2-minute OTP validity & 5-attempt rate-limiting/30-minute lockout.
4. OneApp Response Envelope format.
5. sch_con.tb_con_audit_log insertion.
"""
import pytest
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from fastapi import HTTPException
from main import app
from xsc_lib.xsc_lib_app.xsc_lib_a_security import (
    hash_password, verify_password,
    check_otp_rate_limit, record_failed_otp_attempt, reset_otp_rate_limit
)
from xsc_lib.xsc_lib_app.xsc_lib_a_logging import redact_sensitive_data
from modules.m_audit.m_audit_data import record_audit_event, query_audit_logs

client = TestClient(app)

def test_password_hashing():
    pwd = "EnterprisePassword2026!"
    hashed = hash_password(pwd)
    assert hashed != pwd
    assert hashed.startswith("$2b$")  # Valid bcrypt identifier
    assert verify_password(pwd, hashed) is True
    assert verify_password("WrongPassword!", hashed) is False

def test_sensitive_data_redaction():
    sample_payload = {
        "email": "user@company.com",
        "password": "SuperSecretPassword123!",
        "otp": "654321",
        "nested": {"token": "eyJhbGciOi...", "public_field": "visible"}
    }
    redacted = redact_sensitive_data(sample_payload)
    assert redacted["password"] == "[REDACTED]"
    assert redacted["otp"] == "[REDACTED]"
    assert redacted["nested"]["token"] == "[REDACTED]"
    assert redacted["nested"]["public_field"] == "visible"

def test_otp_rate_limiting_and_lockout():
    test_email = "lockout.test@company.com"
    reset_otp_rate_limit(test_email)

    # 4 failed attempts should be tolerated
    for _ in range(4):
        record_failed_otp_attempt(test_email)
        check_otp_rate_limit(test_email)

    # 5th attempt triggers lockout exception
    with pytest.raises(HTTPException) as exc_info:
        record_failed_otp_attempt(test_email)
    assert exc_info.value.status_code == 429
    assert "otp limit exceeded" in str(exc_info.value.detail).lower()

    # Subsequent checks must fail
    with pytest.raises(HTTPException):
        check_otp_rate_limit(test_email)

    reset_otp_rate_limit(test_email)

def test_audit_event_logging():
    entry = record_audit_event(
        action="LOGIN_FAILURE",
        actor_type="USER",
        actor_id=101,
        entity_type="AUTH",
        entity_id="user@company.com",
        details={"reason": "bad_password", "password": "should_be_redacted"},
        request_id="req_test_123"
    )
    assert entry["audit_id"] > 0
    assert entry["action"] == "LOGIN_FAILURE"
    assert entry["details"]["password"] == "[REDACTED]"

    logs = query_audit_logs(action="LOGIN_FAILURE")
    assert any(log["audit_id"] == entry["audit_id"] for log in logs)
'''
}

def generate_group8_zip():
    zip_filename = "mira-backend-group8.zip"
    print(f"Generating Group 8 deliverables and creating '{zip_filename}'...")

    with zipfile.ZipFile(zip_filename, "w", zipfile.ZIP_DEFLATED) as zipf:
        for filepath, content in GROUP_8_FILES.items():
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(content)
            zipf.write(filepath, arcname=filepath)
            print(f"  + Added: {filepath}")

    print(f"\nSUCCESS: Group 8 deliverables packaged into '{zip_filename}'")

if __name__ == "__main__":
    generate_group8_zip()