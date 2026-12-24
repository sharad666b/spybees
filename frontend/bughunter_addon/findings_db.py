"""Epic C — cross-scan findings database.

Single SQLite file at `<frontend>/bughunter_findings.db`. Two tables:

    findings      — one row per unique fingerprint (dedup key across all scans)
    observations  — one row per time a fingerprint was seen in a report

Design goals:
  • Never duplicate Spybees' own report.json files — we just INDEX them
  • Fingerprint is stable: same bug on same host in Q2 and Q3 = same row
  • Idempotent ingest — re-running against an already-ingested report is a no-op
  • Fast backfill — bulk inserts, single transaction per report
  • Separate `state` column so Epic D can mark new/recurring/resolved/regression
    without us having to rewrite the schema later.

We use the stdlib `sqlite3` module and no ORM. The schema is small enough
that raw SQL is clearer than a framework.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import os
import sqlite3
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from .config import FRONTEND_DIR

_log = logging.getLogger(__name__)


DB_PATH: Path = FRONTEND_DIR / "bughunter_findings.db"


_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    fingerprint        TEXT PRIMARY KEY,
    target             TEXT NOT NULL,
    module             TEXT NOT NULL,
    severity           TEXT NOT NULL,
    title              TEXT NOT NULL,
    description        TEXT,
    cvss_score         REAL,
    cvss_vector        TEXT,
    confidence_score   INTEGER DEFAULT 0,
    validation_status  TEXT    DEFAULT 'unverified',
    verified           INTEGER DEFAULT 0,       -- 0/1
    first_seen_at      TEXT NOT NULL,
    last_seen_at       TEXT NOT NULL,
    observation_count  INTEGER DEFAULT 1,
    state              TEXT    DEFAULT 'new'    -- Epic D will drive: new/recurring/resolved/regression
);

CREATE INDEX IF NOT EXISTS idx_findings_target     ON findings(target);
CREATE INDEX IF NOT EXISTS idx_findings_severity   ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_module     ON findings(module);
CREATE INDEX IF NOT EXISTS idx_findings_state      ON findings(state);
CREATE INDEX IF NOT EXISTS idx_findings_last_seen  ON findings(last_seen_at);

CREATE TABLE IF NOT EXISTS observations (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint           TEXT NOT NULL,
    report_dir            TEXT NOT NULL,       -- directory name under frontend/reports/
    scan_id               TEXT,                -- Spybees scan_id (nullable for ad-hoc probes)
    audit_profile_id      TEXT,
    audit_profile_label   TEXT,
    observed_at           TEXT NOT NULL,       -- ISO timestamp of the scan's start_time
    source                TEXT NOT NULL DEFAULT 'spybees',  -- spybees | hunting_probe
    FOREIGN KEY (fingerprint) REFERENCES findings(fingerprint)
);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_observation
    ON observations(fingerprint, report_dir);

CREATE INDEX IF NOT EXISTS idx_obs_fp      ON observations(fingerprint);
CREATE INDEX IF NOT EXISTS idx_obs_profile ON observations(audit_profile_id);
CREATE INDEX IF NOT EXISTS idx_obs_at      ON observations(observed_at);

CREATE TABLE IF NOT EXISTS backfill_cursor (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    last_report_dir TEXT,
    completed_at    TEXT,
    reports_ingested  INTEGER DEFAULT 0,
    findings_ingested INTEGER DEFAULT 0
);
"""


_lock = threading.Lock()


def _normalize_target(t: str) -> str:
    """Strip scheme + trailing slash so http://x and https://x/ dedupe together."""
    t = (t or "").strip()
    t = t.replace("http://", "").replace("https://", "").rstrip("/")
    return t.lower()


def compute_fingerprint(
    *,
    target: str,
    module: str,
    title: str,
    spybees_fp: str = "",
) -> str:
    """Stable cross-scan fingerprint.

    If Spybees already provided a per-finding fingerprint (content-derived),
    we combine it with the normalised target. Otherwise fall back to a hash
    of (target, module, lowercased title) — still stable across re-scans.
    Result is 16 hex chars (64 bits) — plenty to avoid collisions in O(100 k)
    findings while staying short enough to put in URLs.
    """
    t = _normalize_target(target)
    m = (module or "").strip().lower()
    if spybees_fp:
        payload = f"{t}|{m}|{spybees_fp}"
    else:
        payload = f"{t}|{m}|{(title or '').strip().lower()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


# ── Phase A: fingerprint v2 (additive; v1 above is untouched) ─────────
#
# Design (per approved Phase A spec):
#   • v1 (compute_fingerprint)  — 16 hex chars, `|`-join, 3-tuple
#     identity.  Retained verbatim.  Every existing call site + the
#     20,829 + 3,103 = 25,151 live findings keep working.
#   • v2 (compute_fingerprint_v2) — 64 hex chars, canonical JSON tuple
#     of (target_origin, url, method, module, param_name,
#     param_location).  Length-disjoint from v1 → they cannot collide
#     in the shared TEXT PRIMARY KEY column.
#
# Phase A ships v2 as a pure helper.  No existing call site is retargeted;
# no new storage path consumes v2 yet.  Step 7's scope is: helper +
# exceptions + canonicalisation rules + tests.  Later work (not Phase A
# core) can introduce upsert_finding_v2 at its own pace.

import ipaddress as _ipaddress
import re as _re
import string as _string
import urllib.parse as _urlparse

_UNRESERVED_CHARS = frozenset(
    _string.ascii_letters + _string.digits + "-._~"
)

_VALID_PARAM_LOCATIONS = frozenset({
    "", "query", "form", "json", "header", "path", "cookie",
})


class FingerprintInputError(ValueError):
    """Base class for compute_fingerprint_v2 input errors."""


class MalformedURLError(FingerprintInputError):
    """URL cannot be resolved to a canonical form (bad syntax, bad
    scheme, userinfo present, IDN not pre-punycoded, IPv6 malformed,
    zone identifier, malformed port, scheme-relative, unanchored, ...)."""


class OutOfScopeURLError(FingerprintInputError):
    """URL resolves to a host or port other than target's.  The caller
    must either expand scope by changing target, or skip fingerprinting
    the out-of-scope endpoint."""


_PCT_RE = _re.compile(r"%([0-9A-Fa-f]{2})")


def _canonicalize_pct_encoding(s: str) -> str:
    """Decode percent-encoded unreserved chars; uppercase the hex for
    everything else.  Non-ASCII percent sequences are preserved as-is
    (they are valid UTF-8 octets but not safe to decode to a str here)."""
    def _repl(m: _re.Match) -> str:
        hex_val = m.group(1)
        try:
            byte = bytes.fromhex(hex_val)
            ch = byte.decode("ascii", errors="strict")
        except (ValueError, UnicodeDecodeError):
            return "%" + hex_val.upper()
        if ch in _UNRESERVED_CHARS:
            return ch
        return "%" + hex_val.upper()
    return _PCT_RE.sub(_repl, s)


def _parse_port_str(s: str) -> int:
    if not s or not s.isdigit():
        raise MalformedURLError(f"malformed port: {s!r}")
    p = int(s)
    if not (1 <= p <= 65535):
        raise MalformedURLError(f"port out of range: {p}")
    return p


def _parse_netloc(netloc: str) -> tuple[str, Optional[int]]:
    """Return (host_canonical, port_or_None).

    host_canonical:
      • lowercased ASCII hostname / IPv4 literal, trailing dot stripped
      • bracketed-compressed form for IPv6 ([2001:db8::1])

    Raises MalformedURLError on: empty, userinfo, non-ASCII hostname
    (IDN needs punycoding by caller), unbracketed IPv6, zone identifier,
    malformed port, invalid IPv6 literal.
    """
    if not netloc:
        raise MalformedURLError("empty host")
    if "@" in netloc:
        raise MalformedURLError("userinfo not permitted in URL")

    # IPv6 literal (must be fully bracketed)
    if netloc.startswith("["):
        close = netloc.find("]")
        if close == -1:
            raise MalformedURLError("unmatched '[' in IPv6 host")
        inner = netloc[1:close]
        rest = netloc[close + 1:]
        if not inner:
            raise MalformedURLError("empty IPv6 literal")
        if "%" in inner:
            raise MalformedURLError(
                "zone identifier not permitted in IPv6 host")
        try:
            addr = _ipaddress.IPv6Address(inner)
        except (_ipaddress.AddressValueError, ValueError) as e:
            raise MalformedURLError(f"invalid IPv6 literal: {e}") from None
        host = f"[{addr.compressed}]"
        if rest == "":
            return host, None
        if rest.startswith(":"):
            return host, _parse_port_str(rest[1:])
        raise MalformedURLError(f"garbage after IPv6 bracket: {rest!r}")

    # No brackets — reject unbracketed IPv6 (any netloc with >1 colon)
    if netloc.count(":") > 1:
        raise MalformedURLError(
            "unbracketed IPv6 literal (use [address] form)")

    if ":" in netloc:
        host, port_s = netloc.rsplit(":", 1)
        port = _parse_port_str(port_s)
    else:
        host, port = netloc, None

    if not host:
        raise MalformedURLError("empty host")
    if not host.isascii():
        raise MalformedURLError(
            "hostname must be ASCII (pre-encode IDN to punycode xn--...)")
    if host.endswith(".."):
        raise MalformedURLError("double trailing dot in host")
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise MalformedURLError("empty host after trailing-dot strip")
    return host.lower(), port


def _is_default_port(scheme: str, port: Optional[int]) -> bool:
    return (scheme == "http" and port == 80) or \
           (scheme == "https" and port == 443)


def _canonicalize_target(target: str) -> tuple[str, str, Optional[int]]:
    """Validate target as an absolute http[s] URL.  Return
    (scheme, host_canonical, port_or_None)."""
    if not isinstance(target, str) or not target:
        raise MalformedURLError("target must be a non-empty absolute URL")
    if target.startswith("//"):
        raise MalformedURLError("scheme-relative target not permitted")
    try:
        p = _urlparse.urlsplit(target)
    except ValueError as e:
        # Python 3.12+ urlsplit pre-validates bracketed IPv6; map its
        # ValueError into our exception hierarchy.
        raise MalformedURLError(f"invalid target URL syntax: {e}") from None
    if not p.scheme:
        raise MalformedURLError("target must include scheme (http or https)")
    if p.scheme.lower() not in ("http", "https"):
        raise MalformedURLError(
            f"target scheme must be http or https, got {p.scheme!r}")
    host, port = _parse_netloc(p.netloc)
    scheme = p.scheme.lower()
    if port is not None and _is_default_port(scheme, port):
        port = None
    return scheme, host, port


def _canonicalize_url_against_target(target: str, url: str) -> str:
    """Resolve `url` against `target` and return the canonical URL
    string: ``scheme://host[:nondefault_port]/path[?sorted_keys]``.

    Raises MalformedURLError or OutOfScopeURLError on invalid input.
    """
    if not isinstance(url, str) or not url:
        raise MalformedURLError("url must be a non-empty string")
    t_scheme, t_host, t_port = _canonicalize_target(target)

    if url.startswith("//"):
        raise MalformedURLError("scheme-relative URLs are not permitted")

    try:
        p = _urlparse.urlsplit(url)
    except ValueError as e:
        raise MalformedURLError(f"invalid URL syntax: {e}") from None
    if p.scheme:
        # Absolute URL — must share origin with target
        if p.scheme.lower() not in ("http", "https"):
            raise MalformedURLError(
                f"url scheme must be http or https, got {p.scheme!r}")
        u_scheme = p.scheme.lower()
        u_host, u_port = _parse_netloc(p.netloc)
        if u_port is not None and _is_default_port(u_scheme, u_port):
            u_port = None
        if u_scheme != t_scheme:
            raise OutOfScopeURLError(
                f"url scheme {u_scheme!r} differs from target {t_scheme!r}")
        if u_host != t_host:
            raise OutOfScopeURLError(
                f"url host {u_host!r} differs from target host {t_host!r}")
        if u_port != t_port:
            raise OutOfScopeURLError(
                f"url port {u_port!r} differs from target port {t_port!r}")
        path = p.path
        query = p.query
    elif url.startswith("/"):
        # Root-relative — resolve against target origin
        path = p.path
        query = p.query
    else:
        raise MalformedURLError(
            "url must be absolute http[s] or root-relative (start with '/')")

    # Path canonicalisation — preserve trailing slash; canonical pct-encoding
    canonical_path = _canonicalize_pct_encoding(path)
    if not canonical_path:
        canonical_path = "/"

    # Query canonicalisation — keys only, decoded, sorted, deduped
    if query:
        keys = sorted({
            _urlparse.unquote(k)
            for k, _ in _urlparse.parse_qsl(
                query, keep_blank_values=True)
        })
        canonical_query = "&".join(keys)
    else:
        canonical_query = ""

    netloc_out = t_host
    if t_port is not None:
        netloc_out += f":{t_port}"
    out = f"{t_scheme}://{netloc_out}{canonical_path}"
    if canonical_query:
        out += f"?{canonical_query}"
    return out


def compute_fingerprint_v2(
    *,
    target: str,
    url: str,
    method: str,
    module: str,
    param_name: str = "",
    param_location: str = "",
) -> str:
    """Return a 64-character lowercase hex SHA-256 fingerprint of the
    canonicalised identity tuple.

    Identity:
      (target_origin, canonical_url, method, module, param_name, param_location)

    Deterministic (same inputs → same hash) and length-disjoint from
    v1 fingerprints (16 chars) so both schemes can share the
    `findings.fingerprint` TEXT PRIMARY KEY column without collision.

    Raises:
      MalformedURLError — bad URL syntax, bad scheme, userinfo,
        unbracketed/invalid IPv6, IDN hostname, zone identifier,
        malformed port, scheme-relative, unanchored, etc.
      OutOfScopeURLError — url resolves to a host/scheme/port other
        than target's.
      FingerprintInputError — invalid param_location or param_name type.
    """
    if not isinstance(method, str) or not method.strip():
        raise FingerprintInputError("method must be a non-empty string")
    if not isinstance(module, str) or not module.strip():
        raise FingerprintInputError("module must be a non-empty string")
    if not isinstance(param_name, str):
        raise FingerprintInputError(
            f"param_name must be str, got {type(param_name).__name__}")
    if param_location not in _VALID_PARAM_LOCATIONS:
        raise FingerprintInputError(
            f"invalid param_location {param_location!r}; "
            f"must be one of {sorted(_VALID_PARAM_LOCATIONS)}"
        )

    canonical_url = _canonicalize_url_against_target(target, url)
    t_scheme, t_host, t_port = _canonicalize_target(target)
    target_origin = f"{t_scheme}://{t_host}"
    if t_port is not None:
        target_origin += f":{t_port}"

    tuple_dict = {
        "target":         target_origin,
        "url":            canonical_url,
        "method":         method.strip().upper(),
        "module":         module.strip().lower(),
        "param_name":     param_name,
        "param_location": param_location,
    }
    payload = json.dumps(
        tuple_dict,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ── connection helpers (Phase A: read/write split) ────────────────────
#
# DELETE-journal locking (U10; pinned by Phase A acceptance):
#   • Readers hold SHARED.  SHARED coexists with SHARED and with RESERVED.
#   • _write_conn()'s BEGIN IMMEDIATE acquires RESERVED, so it does not
#     block readers and is not blocked by them.
#   • A writer's COMMIT must upgrade RESERVED→EXCLUSIVE; EXCLUSIVE waits
#     for all SHARED to release.  Readers therefore block only a writer's
#     COMMIT, not its DML.
#
# PRAGMA hygiene:
#   • Both helpers enable foreign_keys=ON and verify it stuck.
#   • _read_conn() additionally sets query_only=ON — writes raise
#     sqlite3.OperationalError("attempt to write a readonly database")
#     at the engine level, not via a Python-side guard.
#
# Transaction ownership (verified empirically under Python 3.12.3):
#   • isolation_level=None = DBAPI autocommit mode; no hidden BEGIN.
#   • Context manager owns the txn: explicit BEGIN on entry, COMMIT on
#     normal exit, ROLLBACK on exception.  c.in_transaction is True for
#     the entire yielded duration.
#   • executescript() is NOT used — it silently commits the active txn
#     under isolation_level=None (verified).  Callers use c.execute()
#     one statement at a time.

@contextmanager
def _read_conn() -> Iterator[sqlite3.Connection]:
    """Read-only transaction.  Any INSERT/UPDATE/DELETE/REPLACE/DDL on
    the yielded connection raises sqlite3.OperationalError (query_only)."""
    c = sqlite3.connect(str(DB_PATH), timeout=10.0, isolation_level=None)
    try:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        if c.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise RuntimeError(
                "findings_db._read_conn: failed to enable PRAGMA foreign_keys")
        c.execute("PRAGMA query_only = ON")
        if c.execute("PRAGMA query_only").fetchone()[0] != 1:
            raise RuntimeError(
                "findings_db._read_conn: failed to enable PRAGMA query_only")
        c.execute("BEGIN DEFERRED")
    except BaseException:
        try:
            c.close()
        except Exception:
            pass
        raise
    try:
        yield c
        c.execute("COMMIT")
    except BaseException:
        try:
            c.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        try:
            c.close()
        except Exception:
            pass


@contextmanager
def _write_conn() -> Iterator[sqlite3.Connection]:
    """Write transaction with BEGIN IMMEDIATE (reserved lock up front).
    Writers are serialised by the module-level _lock as before."""
    with _lock:
        c = sqlite3.connect(str(DB_PATH), timeout=10.0, isolation_level=None)
        try:
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys = ON")
            if c.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise RuntimeError(
                    "findings_db._write_conn: failed to enable PRAGMA foreign_keys")
            c.execute("BEGIN IMMEDIATE")
        except BaseException:
            try:
                c.close()
            except Exception:
                pass
            raise
        try:
            yield c
            c.execute("COMMIT")
        except BaseException:
            try:
                c.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            try:
                c.close()
            except Exception:
                pass


# Back-compat alias: existing callers using `_conn()` continue to work
# unchanged and receive a write transaction.  Phase A migrates documented
# READ sites to _read_conn() explicitly; every other caller is a writer.
_conn = _write_conn


def init_db(reports_dir: Optional[Path] = None) -> None:
    """Idempotent schema initialisation.

    Phase A invariants:
      • Whole-function atomicity — every DDL, column add, legacy
        backfill, and parity audit runs inside one BEGIN IMMEDIATE /
        COMMIT txn.  Any failure (including MigrationGateError) rolls
        back the complete migration, leaving the DB bit-identical to
        the entry state.
      • No executescript() is used (would commit the active txn under
        isolation_level=None).
      • All existing scanner-owned columns and data rows are preserved
        exactly.  Phase A adds two new tables + two new columns.  No
        UPDATE is issued against validation_status, verified, state,
        confidence_score, or any other pre-existing column.

    reports_dir — override for the parity-report output directory.
        Defaults to DB_PATH.parent / 'phase_a_reports'.
    """
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    run_id = _utc_now_iso()
    reports_dir = reports_dir or _default_reports_dir()
    with _write_conn() as c:
        # 1. Legacy schema (findings + observations + backfill_cursor).
        #    Per-statement execute() preserves the active transaction.
        for stmt in _split_schema_statements(_SCHEMA):
            c.execute(stmt)

        # 2. Phase A DDL — history tables, indexes, append-only triggers.
        _apply_phase_a_ddl(c)

        # 3. Phase A columns on `findings`.  Additive only; defaults
        #    apply to legacy rows at ALTER time without a row rewrite.
        _ensure_column(
            c, "findings", "fingerprint_version",
            "INTEGER NOT NULL DEFAULT 1"
        )
        _ensure_column(
            c, "findings", "lifecycle_state",
            "TEXT NOT NULL DEFAULT 'active' "
            "CHECK (lifecycle_state IN ('active','retired'))"
        )

        # 3b. Verifier columns — already present in production (added
        #     dynamically by verifier._ensure_verify_columns).  We add
        #     them here idempotently so record_hunting_verdict() works
        #     on a freshly-initialised DB without requiring verifier.py
        #     to run first.  In prod the _ensure_column calls are no-ops
        #     (columns already exist).
        _ensure_column(c, "findings", "hunting_verdict",     "TEXT")
        _ensure_column(c, "findings", "hunting_evidence",    "TEXT")
        _ensure_column(c, "findings", "hunting_strategy",    "TEXT")
        _ensure_column(c, "findings", "hunting_verified_at", "TEXT")

        # 4. Defensive re-check: PRAGMA foreign_keys must be enabled
        #    before any later step (legacy backfill, parity audit)
        #    relies on FK semantics.  _write_conn already enables it
        #    on setup; this assertion catches drift in future refactors.
        fk = c.execute("PRAGMA foreign_keys").fetchone()[0]
        if fk != 1:
            raise RuntimeError(
                f"init_db: PRAGMA foreign_keys not enabled (got {fk})")

        # 5. Drift detector: WARN if any hunting_verdict value is
        #    outside the canonical 3-value set.  Today prod has zero
        #    such rows (preflight G2.1 confirmed).  The WARNING survives
        #    migration (it mutates no data).
        nonc = c.execute(
            "SELECT hunting_verdict, COUNT(*) FROM findings "
            " WHERE hunting_verdict IS NOT NULL "
            "   AND hunting_verdict NOT IN "
            "       ('true_positive','false_positive','needs_manual') "
            " GROUP BY hunting_verdict"
        ).fetchall()
        if nonc:
            _log.warning(
                "phase_a: %d non-canonical hunting_verdict values present "
                "in findings: %s.  These rows will NOT be backfilled; "
                "they remain in findings for operator review.",
                len(nonc),
                {row[0]: row[1] for row in nonc},
            )

        # 6. Legacy backfill: append one history row per non-NULL
        #    hunting_verdict that lacks any history.  Preserves verdict
        #    values and hunting_verified_at where available.
        inserted = _run_legacy_backfill(c, run_id)

        # 7. FAIL-CLOSED bidirectional parity audit.  Any E1/E2/E3/E4
        #    row raises MigrationGateError inside the txn → every
        #    Phase A write (DDL, columns, backfill) rolls back.
        mismatches = _audit_parity(c)
        if mismatches:
            report_path = _write_parity_report(
                mismatches, run_id, reports_dir)
            counts_by_class: dict[str, int] = {}
            for r in mismatches:
                counts_by_class[r["err_class"]] = counts_by_class.get(
                    r["err_class"], 0) + 1
            raise MigrationGateError(
                f"phase_a: cache/history parity FAILED "
                f"— {len(mismatches)} mismatches "
                f"(by class: {counts_by_class}).  "
                f"Report: {report_path}.  Migration aborted; "
                f"operator must reconcile and re-run init_db()."
            )

        # 8. journal_mode pin (V12 C31).  Phase A design relies on
        #    DELETE journal mode for the concurrency guarantees tested
        #    in test_conn_concurrency.
        jm = c.execute("PRAGMA journal_mode").fetchone()[0]
        if jm != "delete":
            raise MigrationGateError(
                f"phase_a: journal_mode is {jm!r}, expected 'delete'. "
                f"Phase A acceptance pins DELETE journal mode."
            )

        # 9. Final audit log.
        _log.info(
            "phase_a init_db OK: run_id=%s, legacy_backfill_inserted=%d",
            run_id, inserted,
        )


def _split_schema_statements(script: str) -> list[str]:
    """Split the legacy _SCHEMA string on top-level semicolons.
    The legacy _SCHEMA contains only CREATE TABLE / CREATE INDEX — no
    BEGIN...END blocks — so a simple split is correct here.  Trigger
    definitions added by Phase A live in a separate statement list and
    are not processed through this helper."""
    out = []
    for raw in script.split(";"):
        s = raw.strip()
        if s:
            out.append(s)
    return out


# ── Phase A: explicit per-statement DDL (never executescript) ─────────
#
# Each entry is one complete SQL statement.  CREATE TRIGGER bodies are
# single c.execute() calls — sqlite3 accepts the inner RAISE(...); as
# part of the trigger body and does not misinterpret it as a statement
# terminator.  Confirmed empirically.
#
# All statements are idempotent via IF NOT EXISTS, so init_db() may be
# re-invoked safely.

_PHASE_A_DDL_STATEMENTS: list[str] = [
    # ─ verifier-verdict history ─────────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS findings_hunting_verdict_history (
        history_id       INTEGER PRIMARY KEY AUTOINCREMENT,
        fingerprint      TEXT    NOT NULL,
        hunting_verdict  TEXT    NOT NULL
            CHECK (hunting_verdict IN
                   ('true_positive', 'false_positive', 'needs_manual')),
        verifier_source  TEXT    NOT NULL,
        strategy         TEXT    NOT NULL DEFAULT '',
        evidence_json    TEXT    NOT NULL DEFAULT '{}',
        recorded_at      TEXT    NOT NULL,
        recorded_by      TEXT    NOT NULL DEFAULT 'system',
        FOREIGN KEY (fingerprint)
            REFERENCES findings(fingerprint)
            ON DELETE RESTRICT
            ON UPDATE RESTRICT
    )
    """,

    "CREATE INDEX IF NOT EXISTS idx_fhvh_fp_history "
    "ON findings_hunting_verdict_history(fingerprint, history_id DESC)",

    """
    CREATE TRIGGER IF NOT EXISTS fhvh_no_update
    BEFORE UPDATE ON findings_hunting_verdict_history
    BEGIN
        SELECT RAISE(ABORT, 'findings_hunting_verdict_history is append-only');
    END
    """,

    """
    CREATE TRIGGER IF NOT EXISTS fhvh_no_delete
    BEFORE DELETE ON findings_hunting_verdict_history
    BEGIN
        SELECT RAISE(ABORT, 'findings_hunting_verdict_history is append-only');
    END
    """,

    # ─ operator-lifecycle history ───────────────────────────────────
    """
    CREATE TABLE IF NOT EXISTS findings_lifecycle_history (
        lifecycle_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        fingerprint      TEXT    NOT NULL,
        action           TEXT    NOT NULL
            CHECK (action IN ('created', 'retired', 'reinstated')),
        reason           TEXT    NOT NULL DEFAULT '',
        actor            TEXT    NOT NULL DEFAULT 'system',
        evidence_json    TEXT    NOT NULL DEFAULT '{}',
        recorded_at      TEXT    NOT NULL,
        FOREIGN KEY (fingerprint)
            REFERENCES findings(fingerprint)
            ON DELETE RESTRICT
            ON UPDATE RESTRICT
    )
    """,

    "CREATE INDEX IF NOT EXISTS idx_flh_fp_history "
    "ON findings_lifecycle_history(fingerprint, lifecycle_id DESC)",

    """
    CREATE TRIGGER IF NOT EXISTS flh_no_update
    BEFORE UPDATE ON findings_lifecycle_history
    BEGIN
        SELECT RAISE(ABORT, 'findings_lifecycle_history is append-only');
    END
    """,

    """
    CREATE TRIGGER IF NOT EXISTS flh_no_delete
    BEFORE DELETE ON findings_lifecycle_history
    BEGIN
        SELECT RAISE(ABORT, 'findings_lifecycle_history is append-only');
    END
    """,
]


def _apply_phase_a_ddl(c: sqlite3.Connection) -> None:
    """Execute each _PHASE_A_DDL_STATEMENTS entry as its own c.execute().
    Must be called inside an active write transaction; preserves the
    transaction so a single rollback discards every DDL together with
    any subsequent data step."""
    if not c.in_transaction:
        raise RuntimeError(
            "_apply_phase_a_ddl requires an active write transaction")
    for stmt in _PHASE_A_DDL_STATEMENTS:
        c.execute(stmt)


def _ensure_column(
    c: sqlite3.Connection,
    table: str,
    column: str,
    ddl: str,
) -> bool:
    """Idempotent ALTER TABLE ADD COLUMN.  Returns True if the column
    was added, False if it was already present.  Must be called inside
    an active write transaction."""
    if not c.in_transaction:
        raise RuntimeError(
            "_ensure_column requires an active write transaction")
    present = {row[1] for row in c.execute(f"PRAGMA table_info({table})")}
    if column in present:
        return False
    c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    return True


# ── Phase A: verifier-verdict + lifecycle write helpers ───────────────
#
# Design (per approved Phase A spec):
#   • record_hunting_verdict  — SAVEPOINT-wrapped atomic update of
#     findings.hunting_verdict (+ hunting_evidence / hunting_strategy /
#     hunting_verified_at) AND one INSERT into
#     findings_hunting_verdict_history.  Append-only; latest-by-history_id
#     is the source of truth; `findings.hunting_verdict` is the cache.
#
#   • retire_finding / reinstate_finding  — SAVEPOINT-wrapped atomic
#     update of findings.lifecycle_state AND one INSERT into
#     findings_lifecycle_history.  Operator-lifecycle audit trail is
#     SEPARATE from verifier audit trail.  NEITHER touches
#     findings.validation_status, findings.hunting_verdict, or any
#     other field.
#
# Shared contract:
#   • Caller must have c.in_transaction == True (open _write_conn() first,
#     or SAVEPOINT inside your own txn).  SAVEPOINT nests cleanly inside
#     whatever write txn is active.
#   • ValueError raised for invalid verdict / action strings before any
#     SQL runs.
#   • sqlite3.IntegrityError raised if fingerprint absent from findings
#     (FK RESTRICT).  SAVEPOINT rolls back any partial write.
#   • The append-only triggers on both history tables are the authoritative
#     guard against tampering.  These helpers are the ONLY sanctioned
#     writers to the history tables outside of purge_findings (Step 14).

_VALID_HUNTING_VERDICTS = frozenset({
    "true_positive", "false_positive", "needs_manual",
})

_VALID_LIFECYCLE_ACTIONS = frozenset({
    "created", "retired", "reinstated",
})


def _utc_now_iso() -> str:
    # Use timezone-aware UTC per Python 3.12+ guidance; emit the same
    # trailing-Z ISO-8601 string the rest of the codebase uses.
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def record_hunting_verdict(
    c: sqlite3.Connection,
    *,
    fingerprint: str,
    hunting_verdict: str,
    verifier_source: str,
    strategy: str = "",
    evidence: str = "",
    recorded_by: str = "system",
    recorded_at: Optional[str] = None,
) -> int:
    """Atomically update the findings.hunting_verdict cache + the four
    legacy verifier columns (hunting_evidence, hunting_strategy,
    hunting_verified_at) AND append one row to
    findings_hunting_verdict_history.  Returns the new history_id.

    Does NOT read, modify, or reference findings.validation_status in
    any way — that column is scanner-owned and is invariant to Phase A.
    """
    if hunting_verdict not in _VALID_HUNTING_VERDICTS:
        raise ValueError(
            f"invalid hunting_verdict {hunting_verdict!r}; "
            f"must be one of {sorted(_VALID_HUNTING_VERDICTS)}"
        )
    if not c.in_transaction:
        raise RuntimeError(
            "record_hunting_verdict requires an active write transaction; "
            "open findings_db._write_conn() or BEGIN IMMEDIATE first"
        )

    ts = recorded_at or _utc_now_iso()
    ev_json = json.dumps(
        {"text": evidence} if evidence else {},
        sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    )

    sp = "sp_record_hunting_verdict"
    c.execute(f"SAVEPOINT {sp}")
    try:
        # Cache update — same four legacy columns verifier.py has been
        # writing to at :637 for months.  Values preserve those semantics.
        c.execute(
            "UPDATE findings "
            "   SET hunting_verdict     = ?, "
            "       hunting_evidence    = ?, "
            "       hunting_strategy    = ?, "
            "       hunting_verified_at = ? "
            " WHERE fingerprint = ?",
            (hunting_verdict, evidence, strategy, ts, fingerprint),
        )
        # History append.  FK RESTRICT ensures the parent finding exists.
        cur = c.execute(
            "INSERT INTO findings_hunting_verdict_history "
            "(fingerprint, hunting_verdict, verifier_source, "
            " strategy, evidence_json, recorded_at, recorded_by) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (fingerprint, hunting_verdict, verifier_source,
             strategy, ev_json, ts, recorded_by),
        )
        c.execute(f"RELEASE SAVEPOINT {sp}")
        return int(cur.lastrowid)
    except BaseException:
        # Unwind both writes.  RELEASE after ROLLBACK TO keeps the
        # SAVEPOINT stack tidy without re-committing anything.
        c.execute(f"ROLLBACK TO SAVEPOINT {sp}")
        c.execute(f"RELEASE SAVEPOINT {sp}")
        raise


def latest_hunting_verdict(
    c: sqlite3.Connection, fingerprint: str,
) -> Optional[sqlite3.Row]:
    """Return the most recent findings_hunting_verdict_history row for
    the given fingerprint, or None if no history exists.  Read-only."""
    return c.execute(
        "SELECT history_id, hunting_verdict, verifier_source, "
        "       strategy, evidence_json, recorded_at, recorded_by "
        "  FROM findings_hunting_verdict_history "
        " WHERE fingerprint = ? "
        " ORDER BY history_id DESC "
        " LIMIT 1",
        (fingerprint,),
    ).fetchone()


def _append_lifecycle(
    c: sqlite3.Connection,
    *,
    fingerprint: str,
    action: str,
    target_state: str,          # new findings.lifecycle_state value
    reason: str,
    actor: str,
    recorded_at: Optional[str],
) -> int:
    """Shared implementation for retire_finding / reinstate_finding.

    Idempotent on findings.lifecycle_state (a repeated retire on an
    already-retired finding sets the same value, which is a no-op UPDATE)
    but STILL appends a lifecycle history row — each operator action is
    an audit event per V13 §4.1.
    """
    if action not in _VALID_LIFECYCLE_ACTIONS:
        raise ValueError(
            f"invalid lifecycle action {action!r}; "
            f"must be one of {sorted(_VALID_LIFECYCLE_ACTIONS)}"
        )
    if not c.in_transaction:
        raise RuntimeError(
            f"{action} requires an active write transaction")

    ts = recorded_at or _utc_now_iso()
    sp = "sp_lifecycle"
    c.execute(f"SAVEPOINT {sp}")
    try:
        c.execute(
            "UPDATE findings SET lifecycle_state = ? WHERE fingerprint = ?",
            (target_state, fingerprint),
        )
        cur = c.execute(
            "INSERT INTO findings_lifecycle_history "
            "(fingerprint, action, reason, actor, evidence_json, recorded_at) "
            "VALUES (?, ?, ?, ?, '{}', ?)",
            (fingerprint, action, reason, actor, ts),
        )
        c.execute(f"RELEASE SAVEPOINT {sp}")
        return int(cur.lastrowid)
    except BaseException:
        c.execute(f"ROLLBACK TO SAVEPOINT {sp}")
        c.execute(f"RELEASE SAVEPOINT {sp}")
        raise


def retire_finding(
    c: sqlite3.Connection,
    *,
    fingerprint: str,
    reason: str,
    actor: str = "system",
    recorded_at: Optional[str] = None,
) -> int:
    """Mark a finding as retired.  Preserves verdict history; does NOT
    touch findings.hunting_verdict or findings.validation_status.
    Returns the new lifecycle_id.  Repeated retirement still appends an
    audit row."""
    return _append_lifecycle(
        c,
        fingerprint=fingerprint,
        action="retired",
        target_state="retired",
        reason=reason,
        actor=actor,
        recorded_at=recorded_at,
    )


def reinstate_finding(
    c: sqlite3.Connection,
    *,
    fingerprint: str,
    reason: str,
    actor: str = "system",
    recorded_at: Optional[str] = None,
) -> int:
    """Return a retired finding to active state.  Preserves verdict
    history; does NOT touch findings.hunting_verdict or
    findings.validation_status.  Returns the new lifecycle_id.  Repeated
    reinstatement still appends an audit row."""
    return _append_lifecycle(
        c,
        fingerprint=fingerprint,
        action="reinstated",
        target_state="active",
        reason=reason,
        actor=actor,
        recorded_at=recorded_at,
    )


# ── Phase A: authorised hard-delete purge (Design A) ─────────────────
#
# Preserves existing SpyBees hard-delete behaviour (delete_findings_for_target
# and delete_all_findings remove rows from findings + observations) while
# protecting audit history: every purge exports the affected finding rows,
# their observations, and their complete hunting-verdict + lifecycle
# history to a JSON file BEFORE any DB mutation.  If the export write
# fails for any reason, the DB is left unchanged.
#
# Design-A guarantees (per approved Phase A spec):
#   • Export is written atomically: tempfile in same dir → fsync fd →
#     os.replace → fsync parent dir → chmod 0o400 → read-back verification.
#   • Purge mutations run inside ONE write transaction.  The two
#     append-only history DELETE triggers are DROP'd and CREATE'd
#     back inside that same transaction.  SQLite rolls DDL back on
#     exception, so trigger state is restored automatically on any
#     failure.
#   • A pre-check asserts both DELETE triggers exist BEFORE we drop
#     them, so purge_findings cannot "succeed" on a DB that was never
#     protected by Phase A.
#   • Existing function signatures and dict response keys for
#     delete_findings_for_target and delete_all_findings are preserved;
#     new keys are additive only (export_file, history_rows_exported,
#     actor, reason, recorded_at).
#   • Export file records actor, reason, recorded_at, run_id, and the
#     complete affected-row payload — this is the post-mutation audit
#     trail in place of the deleted DB rows.
#   • Scanner-owned columns (validation_status, confidence_score,
#     verified) are NEVER mutated by this path; purge removes the whole
#     row, so there's nothing to touch mid-row.

_REQUIRED_HISTORY_DELETE_TRIGGERS = ("fhvh_no_delete", "flh_no_delete")
_PURGE_EXPORT_DIRNAME = "purges"
_PURGE_EXPORT_SUBDIR  = "bughunter_reports"


def _default_purge_export_dir() -> Path:
    return DB_PATH.parent / _PURGE_EXPORT_SUBDIR / _PURGE_EXPORT_DIRNAME


def _assert_delete_triggers_present(c: sqlite3.Connection) -> None:
    rows = c.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger' "
        "AND name IN (?, ?)",
        _REQUIRED_HISTORY_DELETE_TRIGGERS,
    ).fetchall()
    present = {r[0] for r in rows}
    missing = set(_REQUIRED_HISTORY_DELETE_TRIGGERS) - present
    if missing:
        raise MigrationGateError(
            "purge_findings refused: required append-only DELETE triggers "
            f"missing: {sorted(missing)}.  Run init_db() first so Phase A "
            "schema is complete, then retry."
        )


def _drop_history_delete_triggers(c: sqlite3.Connection) -> None:
    """Drops only the DELETE triggers — not the UPDATE triggers.  The
    UPDATE append-only guarantees remain active throughout the purge."""
    for name in _REQUIRED_HISTORY_DELETE_TRIGGERS:
        c.execute(f"DROP TRIGGER IF EXISTS {name}")


def _recreate_history_delete_triggers(c: sqlite3.Connection) -> None:
    """Re-creates the two DELETE triggers using the same DDL the
    initial Phase A migration used.  Idempotent — IF NOT EXISTS."""
    c.execute(
        """
        CREATE TRIGGER IF NOT EXISTS fhvh_no_delete
        BEFORE DELETE ON findings_hunting_verdict_history
        BEGIN
            SELECT RAISE(ABORT, 'findings_hunting_verdict_history is append-only');
        END
        """
    )
    c.execute(
        """
        CREATE TRIGGER IF NOT EXISTS flh_no_delete
        BEFORE DELETE ON findings_lifecycle_history
        BEGIN
            SELECT RAISE(ABORT, 'findings_lifecycle_history is append-only');
        END
        """
    )


def _atomic_write_export(
    payload: dict,
    export_dir: Path,
    filename: str,
) -> Path:
    """Write `payload` as JSON to `export_dir / filename` atomically.
    Returns the final path.  Raises on any failure.

    Flow:
      1. Create export_dir (0o700) if missing.
      2. mkstemp() in export_dir (same filesystem → atomic rename).
      3. json.dump() → flush → os.fsync(fd) → close.
      4. os.replace(tmp, final)  — atomic.
      5. os.fsync(dir_fd)        — persists the rename.
      6. os.chmod(final, 0o400).
      7. Open final + json.loads() + mismatch_check round-trip.
    """
    export_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(export_dir, 0o700)
    except (PermissionError, OSError):
        pass
    final_path = export_dir / filename

    fd, tmp_name = tempfile.mkstemp(
        prefix=".purge_", suffix=".json.tmp", dir=str(export_dir),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, final_path)

        # fsync the directory so the rename reaches disk even on crash.
        try:
            dir_fd = os.open(str(export_dir), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            # Some filesystems (notably on macOS APFS or tmpfs) may
            # refuse O_RDONLY on a directory.  The os.replace above is
            # still atomic; proceed.
            pass
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise

    os.chmod(final_path, 0o400)

    # Read-back verification: proves the file on disk is valid JSON
    # and matches the exact payload we meant to write.
    with open(final_path, "r", encoding="utf-8") as fh:
        readback = json.load(fh)
    if readback.get("mismatch_check") != payload.get("mismatch_check"):
        raise RuntimeError(
            f"purge export readback failed at {final_path}: "
            f"expected mismatch_check={payload.get('mismatch_check')!r}, "
            f"got {readback.get('mismatch_check')!r}"
        )
    return final_path


def _purge_fingerprints_in_txn(
    c: sqlite3.Connection,
    fingerprints: list[str],
    *,
    actor: str,
    reason: str,
    export_dir: Optional[Path] = None,
) -> dict:
    """Core purge helper.  Caller MUST have an active write transaction.

    Fails closed if:
      - any required DELETE trigger is missing at entry
      - the atomic export write fails before any DB mutation happens
      - any DB mutation step raises (full rollback via caller's txn)
    """
    if not c.in_transaction:
        raise RuntimeError(
            "_purge_fingerprints_in_txn requires an active write transaction")

    _assert_delete_triggers_present(c)

    run_id = _utc_now_iso()
    export_dir = export_dir or _default_purge_export_dir()
    uniq = secrets_token_hex8()
    filename = f"purge_{run_id.replace(':','-')}_{uniq}.json"

    # Pre-mutation SELECTs: capture everything we're about to delete.
    # Order by fingerprint for deterministic export layout.
    if not fingerprints:
        return {
            "findings_deleted": 0,
            "observations_deleted": 0,
            "history_rows_exported": 0,
            "export_file": None,
            "actor": actor,
            "reason": reason,
            "recorded_at": run_id,
        }

    placeholders = ",".join(["?"] * len(fingerprints))
    findings_rows = [dict(r) for r in c.execute(
        f"SELECT * FROM findings "
        f" WHERE fingerprint IN ({placeholders}) "
        f" ORDER BY fingerprint",
        fingerprints,
    )]
    observations_rows = [dict(r) for r in c.execute(
        f"SELECT * FROM observations "
        f" WHERE fingerprint IN ({placeholders}) "
        f" ORDER BY fingerprint, id",
        fingerprints,
    )]
    verdict_history = [dict(r) for r in c.execute(
        f"SELECT * FROM findings_hunting_verdict_history "
        f" WHERE fingerprint IN ({placeholders}) "
        f" ORDER BY fingerprint, history_id",
        fingerprints,
    )]
    lifecycle_history = [dict(r) for r in c.execute(
        f"SELECT * FROM findings_lifecycle_history "
        f" WHERE fingerprint IN ({placeholders}) "
        f" ORDER BY fingerprint, lifecycle_id",
        fingerprints,
    )]

    history_rows_total = len(verdict_history) + len(lifecycle_history)

    payload = {
        "schema_version": "phase_a_purge_v1",
        "actor":          actor,
        "reason":         reason,
        "recorded_at":    run_id,
        "run_id":         f"{run_id}_{uniq}",
        "db_path":        str(DB_PATH),
        "fingerprints":   list(fingerprints),
        # mismatch_check lets _atomic_write_export verify a clean round-trip.
        "mismatch_check": uniq,
        "counts": {
            "findings":            len(findings_rows),
            "observations":        len(observations_rows),
            "hunting_verdict_history": len(verdict_history),
            "lifecycle_history":   len(lifecycle_history),
            "history_rows_total":  history_rows_total,
        },
        "findings":                 findings_rows,
        "observations":             observations_rows,
        "hunting_verdict_history":  verdict_history,
        "lifecycle_history":        lifecycle_history,
    }

    # Atomic file write BEFORE any DB mutation.  If this raises, the
    # caller's txn rolls back and the DB is untouched.
    export_path = _atomic_write_export(payload, export_dir, filename)

    # ─── Mutation phase ────────────────────────────────────────────
    # 1. Drop DELETE triggers (UPDATE triggers stay — history still
    #    append-only for all unaffected rows during the window).
    _drop_history_delete_triggers(c)
    # 2. Delete history for the target fingerprints.
    c.execute(
        f"DELETE FROM findings_hunting_verdict_history "
        f" WHERE fingerprint IN ({placeholders})",
        fingerprints,
    )
    c.execute(
        f"DELETE FROM findings_lifecycle_history "
        f" WHERE fingerprint IN ({placeholders})",
        fingerprints,
    )
    # 3. Restore DELETE triggers immediately.
    _recreate_history_delete_triggers(c)
    # 4. Delete observations (observations has an inert NO-ACTION FK
    #    to findings; delete it first so the findings DELETE below
    #    is unconstrained).
    obs_deleted = c.execute(
        f"DELETE FROM observations "
        f" WHERE fingerprint IN ({placeholders})",
        fingerprints,
    ).rowcount or 0
    # 5. Delete findings.  FK RESTRICT is now satisfied because
    #    history is gone.
    fn_deleted = c.execute(
        f"DELETE FROM findings "
        f" WHERE fingerprint IN ({placeholders})",
        fingerprints,
    ).rowcount or 0

    _log.info(
        "phase_a purge OK: run_id=%s actor=%s reason=%s "
        "findings=%d observations=%d history_rows=%d export=%s",
        run_id, actor, reason, fn_deleted, obs_deleted,
        history_rows_total, export_path,
    )

    return {
        "findings_deleted":        fn_deleted,
        "observations_deleted":    obs_deleted,
        "history_rows_exported":   history_rows_total,
        "export_file":             str(export_path),
        "actor":                   actor,
        "reason":                  reason,
        "recorded_at":             run_id,
    }


def secrets_token_hex8() -> str:
    """8-char hex token for purge filename uniqueness (process + wall
    time already in the filename; this is a collision-defence tail)."""
    import secrets as _secrets
    return _secrets.token_hex(4)


def purge_findings(
    *,
    fingerprints: list[str],
    actor: str,
    reason: str,
    export_dir: Optional[Path] = None,
) -> dict:
    """Public purge entrypoint.  Opens its own write transaction.

    Use cases where the caller already has fingerprints in hand (e.g.
    an admin tool).  For the common chat/UI paths that filter by
    target, call delete_findings_for_target() or delete_all_findings()
    which perform the SELECT inside the same write transaction for
    atomicity against concurrent inserts.
    """
    with _write_conn() as c:
        return _purge_fingerprints_in_txn(
            c, list(fingerprints),
            actor=actor, reason=reason, export_dir=export_dir,
        )


# ── Phase A: legacy backfill + bidirectional parity audit ────────────
#
# A one-time migration step (idempotent) seeds
# findings_hunting_verdict_history with one row per existing finding
# whose hunting_verdict is non-NULL, preserving the original verdict
# string and original hunting_verified_at timestamp where available.
# The parity audit then verifies cache ↔ history agreement in BOTH
# directions.  Any mismatch fails the migration closed; the enclosing
# _write_conn() transaction rolls back every Phase A write made during
# init_db(), leaving the DB bit-identical to its pre-migration state.

class MigrationGateError(Exception):
    """Raised by init_db() when a Phase A integrity gate fails.
    The surrounding write transaction rolls back automatically; no
    partial migration state is left behind."""


_LEGACY_BACKFILL_SOURCE = "legacy_backfill"
_PHASE_A_REPORT_FILENAME = "phase_a_cache_history_mismatches.json"
_PHASE_A_REPORTS_DIRNAME = "phase_a_reports"


def _default_reports_dir() -> Path:
    return DB_PATH.parent / _PHASE_A_REPORTS_DIRNAME


def _run_legacy_backfill(c: sqlite3.Connection, run_id: str) -> int:
    """Append one legacy_backfill history row per finding whose
    hunting_verdict is in the canonical three-value set AND which has
    no existing history row.  Idempotent: second run inserts zero.

    Preservation guarantees:
      • hunting_verdict value is copied verbatim (no mapping).
      • recorded_at = hunting_verified_at if non-NULL, else run_id (the
        migration wall-clock).  The actual source is recorded in
        evidence_json.timestamp_source so an operator can distinguish
        preserved timestamps from fallbacks.
      • strategy is copied from hunting_strategy (may be NULL → '').
      • hunting_evidence free text is preserved inside evidence_json.

    Rows with NULL hunting_verdict are intentionally NOT backfilled — we
    do not fabricate verification events for findings that have never
    been verified.
    """
    if not c.in_transaction:
        raise RuntimeError(
            "_run_legacy_backfill requires an active write transaction")

    # One-shot INSERT using json_object / COALESCE at the SQL layer so
    # we never materialise 25k rows into Python.
    cur = c.execute(
        """
        INSERT INTO findings_hunting_verdict_history
            (fingerprint, hunting_verdict, verifier_source,
             strategy, evidence_json, recorded_at, recorded_by)
        SELECT
            f.fingerprint,
            f.hunting_verdict,
            ?,
            COALESCE(f.hunting_strategy, ''),
            json_object(
                'cache_value_at_migration', f.hunting_verdict,
                'hunting_evidence_text',    COALESCE(f.hunting_evidence, ''),
                'hunting_verified_at_src',  COALESCE(f.hunting_verified_at, ''),
                'timestamp_source',
                    CASE WHEN f.hunting_verified_at IS NOT NULL
                         THEN 'hunting_verified_at'
                         ELSE 'migration_wall_clock' END,
                'backfill_run_id',          ?,
                'note',                     'migration-time snapshot of hunting_verdict; not proof of original verification time'
            ),
            COALESCE(f.hunting_verified_at, ?),
            'system:legacy_backfill'
          FROM findings f
         WHERE f.hunting_verdict IN
               ('true_positive', 'false_positive', 'needs_manual')
           AND NOT EXISTS (
                 SELECT 1 FROM findings_hunting_verdict_history h
                  WHERE h.fingerprint = f.fingerprint
               )
        """,
        (_LEGACY_BACKFILL_SOURCE, run_id, run_id),
    )
    return cur.rowcount or 0


def _audit_parity(c: sqlite3.Connection) -> list[dict]:
    """Return a list of parity-failure rows.  Empty list = pass.

    Four error classes (bidirectional):
      E1 missing_history         — findings.hunting_verdict IS NOT NULL
                                   AND no history row for that fingerprint.
      E2 cache_history_mismatch  — cache non-NULL AND cache != latest
                                   history verdict (by MAX(history_id)).
      E3 history_with_null_cache — history row exists AND cache IS NULL.
      E4 orphan_history_row      — history row references a fingerprint
                                   not present in findings (would be
                                   prevented by FK ON DELETE RESTRICT
                                   under PRAGMA foreign_keys=ON; audit
                                   catches the case where FK was ever
                                   disabled during a write).
    """
    rows = c.execute(
        """
        WITH latest AS (
            SELECT h.fingerprint, h.history_id,
                   h.hunting_verdict AS latest_verdict,
                   h.verifier_source, h.recorded_at
              FROM findings_hunting_verdict_history h
              JOIN (SELECT fingerprint, MAX(history_id) AS mx
                      FROM findings_hunting_verdict_history
                     GROUP BY fingerprint) m
                ON h.fingerprint = m.fingerprint
               AND h.history_id  = m.mx
        )
        -- E1 non-NULL cache, no history row
        SELECT f.fingerprint, 'E1_missing_history' AS err_class,
               f.hunting_verdict AS cache_verdict,
               NULL AS latest_verdict, NULL AS latest_source,
               NULL AS latest_recorded_at, NULL AS latest_history_id,
               f.target, f.module
          FROM findings f
          LEFT JOIN latest l ON l.fingerprint = f.fingerprint
         WHERE f.hunting_verdict IS NOT NULL
           AND l.fingerprint IS NULL

        UNION ALL
        -- E2 cache non-NULL disagrees with latest history verdict
        SELECT f.fingerprint, 'E2_cache_history_mismatch',
               f.hunting_verdict, l.latest_verdict, l.verifier_source,
               l.recorded_at, l.history_id, f.target, f.module
          FROM findings f
          JOIN latest l ON l.fingerprint = f.fingerprint
         WHERE f.hunting_verdict IS NOT NULL
           AND f.hunting_verdict <> l.latest_verdict

        UNION ALL
        -- E3 history exists for fingerprint whose cache is NULL
        SELECT f.fingerprint, 'E3_history_with_null_cache',
               NULL, l.latest_verdict, l.verifier_source,
               l.recorded_at, l.history_id, f.target, f.module
          FROM findings f
          JOIN latest l ON l.fingerprint = f.fingerprint
         WHERE f.hunting_verdict IS NULL

        UNION ALL
        -- E4 history row whose fingerprint is absent from findings
        SELECT h.fingerprint, 'E4_orphan_history_row',
               NULL AS cache_verdict,
               h.hunting_verdict AS latest_verdict,
               h.verifier_source, h.recorded_at, h.history_id,
               NULL AS target, NULL AS module
          FROM findings_hunting_verdict_history h
          LEFT JOIN findings f ON f.fingerprint = h.fingerprint
         WHERE f.fingerprint IS NULL
        """
    ).fetchall()
    return [dict(r) for r in rows]


def _write_parity_report(
    rows: list[dict],
    run_id: str,
    reports_dir: Path,
) -> Path:
    """Write the parity-failure JSON report to reports_dir atomically.

    Flow:
      1. mkdir reports_dir if needed.
      2. NamedTemporaryFile in the same directory (same filesystem →
         rename is atomic).
      3. json.dump() → fsync() → close → os.rename() → os.chmod(0o400).
      4. Read-back verification: json.loads() the final file to ensure
         it is valid and matches the mismatch_count we claim.
    """
    reports_dir.mkdir(parents=True, exist_ok=True)
    final_path = reports_dir / _PHASE_A_REPORT_FILENAME

    counts_by_class: dict[str, int] = {}
    for r in rows:
        counts_by_class[r["err_class"]] = counts_by_class.get(
            r["err_class"], 0) + 1

    payload = {
        "migration_run_id": run_id,
        "db_path": str(DB_PATH),
        "mismatch_count": len(rows),
        "counts_by_class": counts_by_class,
        "mismatches": rows,
    }

    # Atomic write: temp in same dir → fsync → rename.
    fd, tmp_name = tempfile.mkstemp(
        prefix=".phase_a_parity_", suffix=".json.tmp",
        dir=str(reports_dir),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, final_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise

    os.chmod(final_path, 0o400)

    # Read-back verification — proves the file on disk is valid JSON
    # and that its mismatch_count matches what we intended to write.
    with open(final_path, "r", encoding="utf-8") as fh:
        readback = json.load(fh)
    if readback.get("mismatch_count") != len(rows):
        raise MigrationGateError(
            f"parity report read-back failed at {final_path}: "
            f"expected mismatch_count={len(rows)}, "
            f"got {readback.get('mismatch_count')!r}")

    return final_path


# ── ingest ──────────────────────────────────────────────────────────────

def upsert_finding(c: sqlite3.Connection, f: dict, observed_at: str) -> str:
    """Insert a finding (if new) or bump its observation counters. Returns the
    fingerprint used. Callers should also record an observation row."""
    fp = compute_fingerprint(
        target=f["target"],
        module=f["module"],
        title=f["title"],
        spybees_fp=f.get("spybees_fingerprint", ""),
    )
    row = c.execute(
        "SELECT first_seen_at, observation_count FROM findings WHERE fingerprint = ?",
        (fp,),
    ).fetchone()
    if row is None:
        c.execute(
            """
            INSERT INTO findings(
                fingerprint, target, module, severity, title, description,
                cvss_score, cvss_vector, confidence_score, validation_status,
                verified, first_seen_at, last_seen_at, observation_count, state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'new')
            """,
            (
                fp,
                _normalize_target(f["target"]),
                f["module"],
                f.get("severity") or "info",
                f.get("title") or "",
                f.get("description") or "",
                f.get("cvss_score") or 0.0,
                f.get("cvss_vector") or "",
                int(f.get("confidence_score") or 0),
                f.get("validation_status") or "unverified",
                1 if f.get("verified") else 0,
                observed_at,
                observed_at,
            ),
        )
    else:
        # Bump last_seen and counter; refresh severity/conf if higher
        c.execute(
            """
            UPDATE findings
            SET last_seen_at     = MAX(last_seen_at, ?),
                observation_count = observation_count + 1,
                severity          = CASE WHEN ? != '' THEN ? ELSE severity END,
                confidence_score  = MAX(confidence_score, ?),
                verified          = MAX(verified, ?),
                validation_status = CASE WHEN ? != 'unverified' THEN ? ELSE validation_status END
            WHERE fingerprint = ?
            """,
            (
                observed_at,
                f.get("severity") or "",
                f.get("severity") or "",
                int(f.get("confidence_score") or 0),
                1 if f.get("verified") else 0,
                f.get("validation_status") or "unverified",
                f.get("validation_status") or "unverified",
                fp,
            ),
        )
    return fp


def record_observation(
    c: sqlite3.Connection,
    *,
    fingerprint: str,
    report_dir: str,
    scan_id: Optional[str],
    audit_profile_id: Optional[str],
    audit_profile_label: Optional[str],
    observed_at: str,
    source: str = "spybees",
) -> bool:
    """INSERT OR IGNORE. Returns True if the observation was new."""
    cur = c.execute(
        """
        INSERT OR IGNORE INTO observations(
            fingerprint, report_dir, scan_id, audit_profile_id, audit_profile_label,
            observed_at, source
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (fingerprint, report_dir, scan_id, audit_profile_id, audit_profile_label,
         observed_at, source),
    )
    return cur.rowcount > 0


def ingest_report(report_dir_name: str, report: dict) -> dict:
    """Ingest a single Spybees report.json dict. Idempotent.

    Returns a summary: {new, existing, observations_new}.
    """
    observed_at = report.get("start_time") or _dt.datetime.now().isoformat(timespec="seconds")
    audit_profile_id = report.get("audit_profile_id") or None
    audit_profile_label = report.get("audit_profile_label") or None
    scan_id = report.get("scan_id") or None
    target = report.get("target") or ""

    new = 0
    existing = 0
    obs_new = 0
    with _conn() as c:
        for f in report.get("findings") or []:
            # Normalise finding so upsert sees consistent keys
            finding = {
                "target": target or f.get("target") or "",
                "module": f.get("module") or "unknown",
                "severity": f.get("severity") or "info",
                "title": f.get("title") or "",
                "description": f.get("description") or "",
                "cvss_score": f.get("cvss_score"),
                "cvss_vector": f.get("cvss_vector"),
                "confidence_score": f.get("confidence_score") or 0,
                "validation_status": f.get("validation_status") or "unverified",
                "verified": f.get("verified"),
                "spybees_fingerprint": f.get("fingerprint") or "",
            }
            existed_before = c.execute(
                "SELECT 1 FROM findings WHERE fingerprint = ?",
                (compute_fingerprint(
                    target=finding["target"],
                    module=finding["module"],
                    title=finding["title"],
                    spybees_fp=finding["spybees_fingerprint"],
                ),),
            ).fetchone() is not None
            fp = upsert_finding(c, finding, observed_at)
            added = record_observation(
                c,
                fingerprint=fp,
                report_dir=report_dir_name,
                scan_id=scan_id,
                audit_profile_id=audit_profile_id,
                audit_profile_label=audit_profile_label,
                observed_at=observed_at,
                source="spybees",
            )
            if existed_before:
                existing += 1
            else:
                new += 1
            if added:
                obs_new += 1
    return {"new": new, "existing": existing, "observations_new": obs_new}


# ── query ────────────────────────────────────────────────────────────────

def list_findings(
    *,
    target: Optional[str] = None,
    module: Optional[str] = None,
    severity: Optional[str] = None,
    state: Optional[str] = None,
    profile_id: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
    order: str = "last_seen",
) -> list[dict]:
    where = ["1=1"]
    params: list[Any] = []
    if target:
        where.append("findings.target LIKE ?")
        params.append(f"%{_normalize_target(target)}%")
    if module:
        where.append("findings.module = ?")
        params.append(module)
    if severity:
        where.append("findings.severity = ?")
        params.append(severity)
    if state:
        where.append("findings.state = ?")
        params.append(state)
    if profile_id:
        where.append(
            "EXISTS (SELECT 1 FROM observations WHERE observations.fingerprint = findings.fingerprint AND observations.audit_profile_id = ?)"
        )
        params.append(profile_id)
    order_col = {
        "last_seen":  "last_seen_at DESC",
        "first_seen": "first_seen_at DESC",
        "severity":   "CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, last_seen_at DESC",
        "obs_count":  "observation_count DESC",
    }.get(order, "last_seen_at DESC")
    sql = (
        f"SELECT * FROM findings WHERE {' AND '.join(where)} "
        f"ORDER BY {order_col} LIMIT ? OFFSET ?"
    )
    params.extend([int(limit), int(offset)])
    with _read_conn() as c:   # Phase A Step 8: list_findings
        rows = c.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def list_findings_for_scan(
    scan_id: str,
    *,
    target: Optional[str] = None,
    limit: int = 1000,
    order: str = "last_seen",
) -> list[dict]:
    """Return ONLY findings whose observations table has a row matching
    `scan_id` (either the Spybees scan_id OR a report_dir name used as a
    scoping key — see record_observation). This is the fix for the
    'historical findings leaking into current-scan reports' bug.
    """
    where = ["observations.scan_id = ? OR observations.report_dir = ?"]
    params: list[Any] = [scan_id, scan_id]
    if target:
        where.append("findings.target LIKE ?")
        params.append(f"%{_normalize_target(target)}%")
    order_col = {
        "last_seen":  "findings.last_seen_at DESC",
        "first_seen": "findings.first_seen_at DESC",
        "severity":   ("CASE findings.severity WHEN 'critical' THEN 4 "
                        "WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
                        "WHEN 'low' THEN 1 ELSE 0 END DESC, "
                        "findings.last_seen_at DESC"),
    }.get(order, "findings.last_seen_at DESC")
    sql = (
        "SELECT DISTINCT findings.* FROM findings "
        "INNER JOIN observations ON findings.fingerprint = observations.fingerprint "
        f"WHERE {' AND '.join(where)} "
        f"ORDER BY {order_col} LIMIT ?"
    )
    params.append(int(limit))
    with _read_conn() as c:   # Phase A Step 8: list_findings_for_scan
        rows = c.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def count_findings_for_scan(scan_id: str) -> dict:
    """Return per-severity counts for one scan only."""
    with _read_conn() as c:   # Phase A Step 8: count_findings_for_scan
        rows = c.execute(
            """SELECT findings.severity, COUNT(DISTINCT findings.fingerprint)
               FROM findings INNER JOIN observations
                 ON findings.fingerprint = observations.fingerprint
               WHERE observations.scan_id = ? OR observations.report_dir = ?
               GROUP BY findings.severity""",
            (scan_id, scan_id),
        ).fetchall()
    return {row[0]: row[1] for row in rows}


def get_finding(fingerprint: str) -> Optional[dict]:
    with _read_conn() as c:   # Phase A Step 8: get_finding
        row = c.execute("SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,)).fetchone()
    return dict(row) if row else None


def get_observations(fingerprint: str) -> list[dict]:
    with _read_conn() as c:   # Phase A Step 8: get_observations
        rows = c.execute(
            "SELECT * FROM observations WHERE fingerprint = ? ORDER BY observed_at DESC",
            (fingerprint,),
        ).fetchall()
    return [dict(r) for r in rows]


def db_stats() -> dict:
    with _read_conn() as c:   # Phase A Step 8: db_stats
        counts = {}
        counts["findings"] = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        counts["observations"] = c.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        counts["targets"] = c.execute("SELECT COUNT(DISTINCT target) FROM findings").fetchone()[0]
        counts["profiles"] = c.execute(
            "SELECT COUNT(DISTINCT audit_profile_id) FROM observations WHERE audit_profile_id IS NOT NULL"
        ).fetchone()[0]
        by_sev = {
            r["severity"]: r["n"]
            for r in c.execute(
                "SELECT severity, COUNT(*) as n FROM findings GROUP BY severity"
            ).fetchall()
        }
        by_state = {
            r["state"]: r["n"]
            for r in c.execute(
                "SELECT state, COUNT(*) as n FROM findings GROUP BY state"
            ).fetchall()
        }
        last_obs = c.execute(
            "SELECT MAX(observed_at) FROM observations"
        ).fetchone()[0]
        cursor_row = c.execute("SELECT * FROM backfill_cursor WHERE id = 1").fetchone()
    return {
        "counts": counts,
        "by_severity": by_sev,
        "by_state": by_state,
        "last_observation_at": last_obs,
        "db_path": str(DB_PATH),
        "backfill": dict(cursor_row) if cursor_row else None,
    }


def recent_findings(limit: int = 20) -> list[dict]:
    """Findings sorted by last_seen_at — for the Timeline tab's default view."""
    return list_findings(order="last_seen", limit=limit)


# ── Epic D: state machine (new / recurring / resolved / regression) ─────

def _state_counts() -> dict:
    with _read_conn() as c:   # Phase A Step 8: _state_counts
        rows = c.execute(
            "SELECT state, COUNT(*) as n FROM findings GROUP BY state"
        ).fetchall()
    return {r["state"]: r["n"] for r in rows}


def compute_states_for_target(target: str) -> dict:
    """Walk every scan that touched `target`, chronologically, and label each
    finding on that target as new/recurring/resolved/regression.

    State rules:
        new        — observed for the first time ever (only in the latest
                     scan of this target).
        recurring  — observed in the latest scan AND in every scan since
                     its first appearance (no gaps).
        resolved   — observed in a previous scan but NOT in the latest one.
        regression — observed in the latest scan AND had at least one
                     intermediate scan where it was absent (fixed then came back).
    """
    tgt = _normalize_target(target)
    counts = {"new": 0, "recurring": 0, "resolved": 0, "regression": 0}

    with _conn() as c:
        # Chronological list of scan report_dirs that saw ANY finding on this target.
        scan_rows = c.execute(
            """
            SELECT o.report_dir, MIN(o.observed_at) AS started
            FROM observations o
            JOIN findings f ON o.fingerprint = f.fingerprint
            WHERE f.target = ?
            GROUP BY o.report_dir
            ORDER BY started ASC
            """,
            (tgt,),
        ).fetchall()
        scans = [r["report_dir"] for r in scan_rows]
        if not scans:
            return {"scans": 0, **counts}
        latest = scans[-1]
        scan_index = {s: i for i, s in enumerate(scans)}

        # For each fingerprint on this target, grab which scans observed it.
        fp_rows = c.execute(
            """
            SELECT f.fingerprint,
                   GROUP_CONCAT(o.report_dir) AS scan_list
            FROM findings f
            JOIN observations o ON o.fingerprint = f.fingerprint
            WHERE f.target = ?
            GROUP BY f.fingerprint
            """,
            (tgt,),
        ).fetchall()

        for r in fp_rows:
            fp = r["fingerprint"]
            fp_scans = set((r["scan_list"] or "").split(","))
            in_latest = latest in fp_scans

            if not in_latest:
                state = "resolved"
            else:
                # Index of first scan that observed this fingerprint.
                fp_indices = sorted(
                    scan_index[s] for s in fp_scans if s in scan_index
                )
                if not fp_indices:
                    state = "new"
                elif len(fp_indices) == 1:
                    # Only ever observed once, which IS the latest scan.
                    state = "new"
                else:
                    first_i = fp_indices[0]
                    last_i = fp_indices[-1]
                    # Was it absent in ANY scan between first and last observation?
                    span = set(range(first_i, last_i + 1))
                    gap = bool(span - set(fp_indices))
                    state = "regression" if gap else "recurring"

            counts[state] += 1
            c.execute(
                "UPDATE findings SET state = ? WHERE fingerprint = ?",
                (state, fp),
            )

    return {"scans": len(scans), **counts}


def compute_states_all_targets(progress=None) -> dict:
    """Run compute_states_for_target over every distinct target in the DB.
    Returns a merged counts dict."""
    totals = {"targets": 0, "scans": 0, "new": 0, "recurring": 0, "resolved": 0, "regression": 0}
    with _read_conn() as c:   # Phase A Step 8: compute_states_all_targets (outer SELECT DISTINCT only; delegated compute_states_for_target opens its own _write_conn)
        targets = [r["target"] for r in c.execute(
            "SELECT DISTINCT target FROM findings"
        ).fetchall()]
    for i, t in enumerate(targets, 1):
        r = compute_states_for_target(t)
        totals["targets"] += 1
        for k in ("scans", "new", "recurring", "resolved", "regression"):
            totals[k] += r.get(k, 0)
        if progress and i % 50 == 0:
            progress(f"[states] {i}/{len(targets)} targets — {totals}")
    return totals


# ── backfill cursor ─────────────────────────────────────────────────────

# ── Destructive operations (called from chat after 2-step confirmation) ─

def count_findings_for_target(target: str) -> dict:
    tgt = _normalize_target(target)
    with _read_conn() as c:   # Phase A Step 8: count_findings_for_target
        n = c.execute(
            "SELECT COUNT(*) FROM findings WHERE target LIKE ?",
            (f"%{tgt}%",),
        ).fetchone()[0]
    return {"findings": n, "target": tgt}


def delete_findings_for_target(target: str) -> dict:
    """Hard-delete every finding matching `target` (substring match on
    the normalised target) plus its observations.  Preserved from
    pre-Phase-A — same signature and base response keys.

    Phase A addition: exports the affected findings + observations +
    their full verdict/lifecycle history to a JSON file BEFORE any DB
    mutation.  If the export write fails, the DB is left unchanged.
    The export path is returned in the response under the additive
    key ``export_file``.
    """
    tgt = _normalize_target(target)
    # SELECT inside the write txn so new findings matching `target`
    # that arrive between the SELECT and the DELETE cannot slip past.
    with _write_conn() as c:
        fps = [r[0] for r in c.execute(
            "SELECT fingerprint FROM findings WHERE target LIKE ?",
            (f"%{tgt}%",),
        ).fetchall()]
        if not fps:
            return {
                "findings_deleted":        0,
                "observations_deleted":    0,
                "target":                  tgt,
                "history_rows_exported":   0,
                "export_file":             None,
                "actor":                   "chat_user",
                "reason":                  f"chat_delete:target={tgt}",
                "recorded_at":             _utc_now_iso(),
            }
        out = _purge_fingerprints_in_txn(
            c, fps,
            actor="chat_user",
            reason=f"chat_delete:target={tgt}",
        )
        out["target"] = tgt
        return out


def count_all_findings() -> dict:
    with _read_conn() as c:   # Phase A Step 8: count_all_findings
        n = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        obs = c.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
    return {"findings": n, "observations": obs}


def delete_all_findings() -> dict:
    """Hard-delete every finding + observation in the DB.  Preserved
    from pre-Phase-A — same signature and base response keys.

    Phase A addition: exports every row (findings + observations +
    verdict history + lifecycle history) to a single JSON file BEFORE
    any DB mutation.  If the export write fails, the DB is left
    unchanged.
    """
    with _write_conn() as c:
        fps = [r[0] for r in c.execute(
            "SELECT fingerprint FROM findings"
        ).fetchall()]
        if not fps:
            return {
                "findings_deleted":        0,
                "observations_deleted":    0,
                "history_rows_exported":   0,
                "export_file":             None,
                "actor":                   "chat_user_all",
                "reason":                  "chat_delete:all",
                "recorded_at":             _utc_now_iso(),
            }
        return _purge_fingerprints_in_txn(
            c, fps,
            actor="chat_user_all",
            reason="chat_delete:all",
        )


def count_observations_before(date_str: str) -> dict:
    with _read_conn() as c:   # Phase A Step 8: count_observations_before
        n = c.execute(
            "SELECT COUNT(*) FROM observations WHERE observed_at < ?",
            (date_str,),
        ).fetchone()[0]
    return {"observations": n, "before": date_str}


def delete_observations_before(date_str: str) -> dict:
    with _conn() as c:
        n = c.execute(
            "DELETE FROM observations WHERE observed_at < ?",
            (date_str,),
        ).rowcount
    return {"observations_deleted": n, "before": date_str}


def mark_backfill_complete(reports: int, findings: int) -> None:
    with _conn() as c:
        c.execute(
            """
            INSERT INTO backfill_cursor(id, last_report_dir, completed_at, reports_ingested, findings_ingested)
                VALUES (1, NULL, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                completed_at = excluded.completed_at,
                reports_ingested = excluded.reports_ingested,
                findings_ingested = excluded.findings_ingested
            """,
            (_dt.datetime.now().isoformat(timespec="seconds"), reports, findings),
        )
