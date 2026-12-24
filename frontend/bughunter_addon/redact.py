"""Secret redaction — Issue 2 safety net.

Scrubs Authorization headers, JWT/Bearer/Basic patterns and any explicitly
tracked raw values from any text we might persist or render. Three-layer
defence: agent never logs raw values, backend redacts finding evidence
before persistence, reports call this again as a final pass.

A single-value substring replacement would be brittle if a token happened
to contain regex metacharacters; we therefore use plain `str.replace`
(exact-substring) for known values and a conservative regex for patterns.

Policy:
  * Only redact values ≥ MIN_REDACT_LEN characters — refuses to blindly
    scrub short strings that could be false-positives (e.g. a cookie value
    "en-US" or "1").
  * Replacement sentinel `***[redacted]***` so operators know something
    was scrubbed and don't mistake the blanked value for "no header".
"""
import re
from typing import Iterable, Optional

MIN_REDACT_LEN = 8
REDACTED = "***[redacted]***"

# JWT compact form: 3 base64url segments separated by '.'
#   header.payload.signature — real JWTs always start with "eyJ" (base64
# of the header JSON "{"). The "eyJ" prefix is a strong anchor, so each
# segment can be short (3+ chars) without producing false positives.
# Segments 2 and 3 can be short in the wild (truncated-for-log JWTs, test
# fixtures). The "eyJ" prefix on segment 1 is the strong anchor — natural
# English virtually never produces "eyJ…" followed by two dots.
_JWT_RE = re.compile(
    r"\b(eyJ[A-Za-z0-9_\-]{3,}\.[A-Za-z0-9_\-]{1,}\.[A-Za-z0-9_\-]{1,})"
)
# Bearer or Basic scheme followed by an opaque token. Keep the scheme word
# so the context stays readable: "Bearer ***[redacted]***".
# Threshold matches MIN_REDACT_LEN so even a short Bearer token is scrubbed.
_BEARER_RE = re.compile(
    r"(Bearer\s+)([A-Za-z0-9._\-=+/]{8,})", re.IGNORECASE)
_BASIC_RE = re.compile(
    r"(Basic\s+)([A-Za-z0-9+/=]{8,})", re.IGNORECASE)


def build_redaction_values(auth_headers: Optional[dict]) -> set:
    """From a {header-name: raw-value} dict, derive substrings to redact.

    Each raw value is added. If it begins with "Bearer " / "Basic ", the
    token portion alone is also added — sometimes code paths log only
    the token, not the full header.

    Returns an empty set for empty / None input.
    """
    out: set = set()
    if not auth_headers or not isinstance(auth_headers, dict):
        return out
    for name, val in auth_headers.items():
        if not isinstance(val, str):
            continue
        v = val.strip()
        if len(v) >= MIN_REDACT_LEN:
            out.add(v)
        m = re.match(r"(?i)Bearer\s+(\S+)", v)
        if m and len(m.group(1)) >= MIN_REDACT_LEN:
            out.add(m.group(1))
        m = re.match(r"(?i)Basic\s+(\S+)", v)
        if m and len(m.group(1)) >= MIN_REDACT_LEN:
            out.add(m.group(1))
    return out


def redact_text(text, values: Optional[Iterable[str]] = None) -> str:
    """Return `text` with every known value substring and every pattern
    match replaced by the sentinel. Safe on None / non-string input."""
    if text is None or not isinstance(text, str) or not text:
        return text
    t = text
    for v in (values or ()):
        if v and isinstance(v, str) and len(v) >= MIN_REDACT_LEN:
            if v in t:
                t = t.replace(v, REDACTED)
    t = _BEARER_RE.sub(r"\1" + REDACTED, t)
    t = _BASIC_RE.sub(r"\1" + REDACTED, t)
    t = _JWT_RE.sub(REDACTED, t)
    return t


def redact_container(obj, values: Optional[Iterable[str]] = None):
    """Recursively redact every string inside a nested dict/list.

    Does NOT mutate the input — returns a new container. Safe on primitives.
    """
    if isinstance(obj, dict):
        return {k: redact_container(v, values) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_container(v, values) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj, values)
    return obj


def redact_finding(finding: dict, values: Optional[Iterable[str]] = None) -> dict:
    """Specialisation of redact_container for Spybees finding dicts.

    Applies redaction to every string field. The per-finding `evidence`,
    `description`, `remediation`, `title`, `affected_url`, `param`,
    `body_sample` fields are the ones that have historically leaked.
    """
    if not isinstance(finding, dict):
        return finding
    return redact_container(finding, values)
