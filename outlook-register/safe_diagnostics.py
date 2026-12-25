"""Fail-closed helpers for logs, SSE messages, and persisted errors.

These helpers intentionally keep only bounded transport metadata.  Upstream
response bodies and arbitrary exception text are never considered safe output.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit, urlunsplit

_HTTP_STATUS_RE = re.compile(
    r"\b(?:HTTP\s*)?([1-5]\d{2})(?!\.\d)\b",
    re.IGNORECASE,
)
_REQUEST_ID_RE = re.compile(
    r"\b(?:request[_ -]?id|req[_ -]?id)\s*[=:]\s*([A-Za-z0-9._:-]{1,120})",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s|,'\"<>]+", re.IGNORECASE)
_FAILURE_PHASE_VALUE_RE = re.compile(r"[a-z][a-z0-9_]{0,79}", re.IGNORECASE)
_FAILURE_CAUSE_VALUE_RE = re.compile(r"[a-z][a-z0-9_]{0,79}", re.IGNORECASE)
_EXCEPTION_TYPE_VALUE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,79}")
_SAFE_FAILURE_CAUSE_MESSAGES = {
    "relay_mailbox_missing": "接码地址对应邮箱不存在或已失效",
    "relay_link_unauthorized": "接码地址访问凭证无效或已过期",
    "auth_session_missing": "账号资料已创建，但认证 Session 未建立",
}
_SAFE_ERROR_CATEGORIES = (
    ("otp timeout", "OTP timeout"),
    ("otp_pending_keep_profile", "OTP pending; keep profile"),
    ("stopped", "stopped"),
    ("stop", "stopped"),
    ("cancelled", "cancelled"),
    ("canceled", "cancelled"),
    ("rate_limit", "rate limited"),
    ("timed out", "timeout"),
    ("timeout", "timeout"),
    ("connection", "network error"),
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|passcode|otp|secret|token|cookie|authorization|verifier|session_id|factor_id)",
    re.IGNORECASE,
)
_KEY_VALUE_RE = re.compile(
    r"\b(password|passcode|otp|secret|access_token|refresh_token|id_token|session_token|"
    r"cookie|authorization|verifier|body|factor_id|session_id)\s*[=:]\s*([^\s,;|]+)",
    re.IGNORECASE,
)
# Only expose upstream error identifiers that are useful for routing and
# classification.  Never copy arbitrary response fields into logs.
_SAFE_ERROR_CODES = frozenset({
    "account_deactivated",
    "registration_disallowed",
    "wrong_email_otp_code",
    "invalid_grant",
    "rate_limit_exceeded",
    "insufficient_balance",
    "invalid_request_error",
    "unauthorized",
    "forbidden",
})


def safe_error_code(value: object) -> str:
    """Return an upstream error code only when it is explicitly allowlisted."""
    code = str(value or "").strip().lower()
    return code if code in _SAFE_ERROR_CODES else ""


def safe_response_error_code(response: object) -> str:
    """Extract one allowlisted JSON error code without exposing its body."""
    raw_text = getattr(response, "text", "") or ""
    if not isinstance(raw_text, str) or not raw_text:
        return ""
    try:
        payload = json.loads(raw_text[:16_384])
    except (TypeError, ValueError, json.JSONDecodeError):
        return ""
    if not isinstance(payload, dict):
        return ""
    error = payload.get("error")
    candidates = []
    if isinstance(error, dict):
        candidates.append(error.get("code"))
    candidates.append(payload.get("code"))
    for candidate in candidates:
        code = safe_error_code(candidate)
        if code:
            return code
    return ""


_JSON_KEY_VALUE_RE = re.compile(
    r'("(?:password|passcode|otp|secret|totp_secret|access_token|refresh_token|'
    r'id_token|session_token|cookie|authorization|verifier|body|factor_id|session_id)"'
    r'\s*:\s*)("(?:\\.|[^"\\])*"|[^,}\s]+)',
    re.IGNORECASE,
)


def safe_url(value: object) -> str:
    """Return only scheme/host/path; query and fragment are always discarded."""
    try:
        parsed = urlsplit(str(value or ""))
        if parsed.scheme or parsed.netloc:
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            try:
                port = parsed.port
            except ValueError:
                port = None
            authority = f"{host}:{port}" if host and port is not None else host
            return urlunsplit((parsed.scheme, authority, parsed.path, "", ""))
        return parsed.path
    except Exception:
        return ""


def safe_response_summary(response: object, operation: str = "upstream request") -> str:
    """Describe a response using an allowlist of transport metadata only."""
    status = getattr(response, "status_code", "unknown")
    headers = getattr(response, "headers", {}) or {}
    request_id = str(
        headers.get("x-request-id")
        or headers.get("request-id")
        or headers.get("x-amzn-requestid")
        or ""
    )[:120]
    location = safe_url(headers.get("Location") or headers.get("location") or "")
    parts = [f"{operation}: HTTP {status}"]
    if request_id:
        parts.append(f"request_id={request_id}")
    error_code = safe_response_error_code(response)
    if error_code:
        parts.append(f"error_code={error_code}")
    if location:
        parts.append(f"location={location}")
    return " ".join(parts)


def sanitize_text(value: object) -> str:
    """Redact credentials and strip sensitive URL components in observable text."""
    text = str(value or "")
    text = _JSON_KEY_VALUE_RE.sub(
        lambda match: f'{match.group(1)}"[REDACTED]"',
        text,
    )
    text = _KEY_VALUE_RE.sub(lambda match: f"{match.group(1)}=[REDACTED]", text)
    return _URL_RE.sub(lambda match: safe_url(match.group(0)), text)


def sanitize_observable(value: object, *, allow_secret_keys: set[str] | None = None):
    """Recursively sanitize a value before logs, SSE, or database persistence."""
    allowed = {str(key).lower() for key in (allow_secret_keys or set())}
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            normalized = str(key).lower()
            if _SENSITIVE_KEY_RE.search(normalized) and normalized not in allowed:
                result[key] = "[REDACTED]"
            else:
                result[key] = sanitize_observable(item, allow_secret_keys=allowed)
        return result
    if isinstance(value, list):
        return [sanitize_observable(item, allow_secret_keys=allowed) for item in value]
    if isinstance(value, tuple):
        return tuple(sanitize_observable(item, allow_secret_keys=allowed) for item in value)
    if isinstance(value, str):
        return sanitize_text(value)
    return value


def safe_public_error(exc: BaseException | str, operation: str = "operation") -> str:
    """Convert an arbitrary exception into fail-closed, user-safe metadata."""
    raw = str(exc or "")
    kind = type(exc).__name__ if isinstance(exc, BaseException) else "Error"
    metadata: list[str] = []

    status = _HTTP_STATUS_RE.search(raw)
    if status:
        metadata.append(f"HTTP {status.group(1)}")
    request_id = _REQUEST_ID_RE.search(raw)
    if request_id:
        metadata.append(f"request_id={request_id.group(1)}")
    # Failure provenance is accepted only from structured exception attributes.
    # Parsing arbitrary error text would let nested/upstream messages inject an
    # earlier marker and override the worker's authoritative phase/type.
    failure_phase = (
        str(getattr(exc, "failure_phase", "") or "").strip()
        if isinstance(exc, BaseException)
        else ""
    )
    exception_type = (
        str(getattr(exc, "exception_type", "") or "").strip()
        if isinstance(exc, BaseException)
        else ""
    )
    failure_cause = (
        str(getattr(exc, "failure_cause", "") or "").strip()
        if isinstance(exc, BaseException)
        else ""
    )
    error_code = (
        safe_error_code(getattr(exc, "error_code", ""))
        if isinstance(exc, BaseException)
        else ""
    )
    if _FAILURE_PHASE_VALUE_RE.fullmatch(failure_phase):
        metadata.append(f"failure_phase={failure_phase.lower()}")
    if _EXCEPTION_TYPE_VALUE_RE.fullmatch(exception_type):
        metadata.append(f"exception_type={exception_type}")
    if _FAILURE_CAUSE_VALUE_RE.fullmatch(failure_cause):
        metadata.append(f"failure_cause={failure_cause.lower()}")
    if error_code:
        metadata.append(f"error_code={error_code}")

    seen_urls: set[str] = set()
    for match in _URL_RE.finditer(raw):
        cleaned = safe_url(match.group(0))
        if cleaned and cleaned not in seen_urls:
            seen_urls.add(cleaned)
            metadata.append(f"url={cleaned}")
        if len(seen_urls) >= 2:
            break

    lowered = raw.lower()
    category = _SAFE_FAILURE_CAUSE_MESSAGES.get(failure_cause.lower()) or next(
        (safe for marker, safe in _SAFE_ERROR_CATEGORIES if marker in lowered),
        "failed",
    )

    suffix = f" ({'; '.join(metadata)})" if metadata else ""
    return f"{kind}: {operation} {category}{suffix}"
