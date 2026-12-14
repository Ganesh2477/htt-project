import ipaddress
import re
from urllib.parse import urlparse

USERNAME_RE = re.compile(r'^[a-zA-Z0-9_.-]{3,32}$')
EMAIL_RE = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')

ALLOWED_SEVERITIES = {'Critical', 'High', 'Medium', 'Low'}
ALLOWED_IOC_TYPES = {'IP', 'URL', 'Domain', 'Hash'}
ALLOWED_THREAT_STATUSES = {'Active', 'Blocked', 'Mitigated'}
ALLOWED_ALERT_CATEGORIES = {
    'Suspicious IP',
    'Malicious URL',
    'Phishing Activity',
    'Unusual Network Activity',
    'Potential Security Incident',
}
ALLOWED_ALERT_STATUSES = {'New', 'Acknowledged', 'Resolved'}
ALLOWED_INCIDENT_STATUSES = {'New', 'Investigating', 'Resolved', 'Closed'}


def validate_username(username: str) -> bool:
    return bool(username and USERNAME_RE.match(username.strip()))


def validate_email(email: str) -> bool:
    return bool(email and len(email.strip()) <= 120 and EMAIL_RE.match(email.strip()))


def validate_password(password: str) -> tuple[bool, str]:
    if not password or len(password) < 8:
        return False, 'Password must be at least 8 characters long.'
    if len(password) > 128:
        return False, 'Password cannot exceed 128 characters.'
    return True, ''


def validate_ip(raw_ip: str):
    """Validate IPv4 or IPv6 address using Python's standard ipaddress module."""
    if not raw_ip or not isinstance(raw_ip, str):
        return None, 'IP address is required.'
    cleaned = raw_ip.strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return ip_obj, None
    except ValueError:
        return None, 'Invalid IPv4 or IPv6 address format.'


def validate_url(raw_url: str):
    """Validate http/https URL strictly without performing any outbound network request."""
    if not raw_url or not isinstance(raw_url, str):
        return None, 'URL is required.'
    cleaned = raw_url.strip()
    if len(cleaned) > 1024:
        return None, 'URL exceeds maximum length of 1024 characters.'
    try:
        parsed = urlparse(cleaned)
    except Exception:
        return None, 'Malformed URL syntax.'

    if parsed.scheme.lower() not in ('http', 'https'):
        return None, 'Only http:// and https:// URLs are permitted for analysis.'
    if not parsed.netloc or not parsed.hostname:
        return None, 'URL must include a valid hostname or domain.'
    if any(ch.isspace() for ch in cleaned):
        return None, 'URL cannot contain whitespace characters.'
    return parsed, None


def sanitize_text(value: str, max_len: int = 2000) -> str:
    if value is None:
        return ''
    return str(value).strip()[:max_len]
