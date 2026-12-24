"""Coverage tracking for Hunter scans — spec §13.

Distinguishes DISCOVERY coverage (what Hunter found during crawl) from
SECURITY-TEST coverage (what Hunter actually tested among discovered items).
Both matter: the spec is explicit that 100% must never be claimed if any
item is undiscovered, inaccessible, blocked or untested.

Usage:
    cov = CoverageTracker(base_url="https://app.example.com")
    cov.record_page_discovered("/dashboard")
    cov.record_page_explored("/dashboard")
    cov.record_form_discovered("/login", "POST", ["user", "pass"])
    cov.record_api_discovered("POST", "/api/v1/orders")
    cov.record_api_tested("POST", "/api/v1/orders", test="sqli")
    cov.record_test_skipped("business_logic", reason="no workflow found")
    report = cov.summary()

SPEC_STATUS = PARTIAL — implemented:
    [x] Page / form / API / workflow inventory counters
    [x] Separate discovery-vs-tested buckets per spec §13
    [x] Skipped/blocked tracking with reason
    [x] Role coverage (each role's accessible surface)
    [x] JSON summary compatible with report generator
NOT YET implemented:
    [ ] Persistent coverage DB (currently in-memory per scan)
    [ ] Historical coverage comparison (regression trend)
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class _Bucket:
    discovered: set = field(default_factory=set)
    explored_or_tested: set = field(default_factory=set)
    blocked: list = field(default_factory=list)   # [{key, reason}]
    skipped: list = field(default_factory=list)   # [{key, reason}]

    def summary(self) -> dict:
        disc = len(self.discovered)
        done = len(self.explored_or_tested)
        return {
            "discovered": disc,
            "tested": done,
            "not_tested": max(0, disc - done),
            "blocked_count": len(self.blocked),
            "skipped_count": len(self.skipped),
            "coverage_pct": round(100 * done / disc, 1) if disc else 0.0,
            "blocked": self.blocked[:20],
            "skipped": self.skipped[:20],
        }


class CoverageTracker:
    def __init__(self, base_url: str = ""):
        self.base_url = base_url
        self.started_at = time.time()
        self.pages = _Bucket()
        self.forms = _Bucket()
        self.buttons = _Bucket()
        self.apis = _Bucket()
        self.workflows = _Bucket()
        # Security-test coverage: test name → bucket of endpoints tested
        self.tests: dict[str, _Bucket] = {}
        # Role coverage: role → set of URLs accessible to that role
        self.roles: dict[str, set] = {}
        # Authentication coverage breadcrumbs
        self.auth_methods_tried: list[str] = []
        self.auth_succeeded: dict[str, bool] = {}
        self.auth_errors: list[dict] = []
        self.stopped_at: float = 0.0
        self.stop_reason: str = ""

    # ── Pages ──
    def record_page_discovered(self, path: str) -> None:
        self.pages.discovered.add(path)

    def record_page_explored(self, path: str) -> None:
        self.pages.discovered.add(path)
        self.pages.explored_or_tested.add(path)

    def record_page_blocked(self, path: str, reason: str) -> None:
        self.pages.blocked.append({"path": path, "reason": reason})

    # ── Forms ──
    def record_form_discovered(self, path: str, method: str, fields: list) -> None:
        key = f"{method} {path} ({len(fields)} fields)"
        self.forms.discovered.add(key)

    def record_form_tested(self, path: str, method: str, fields: list, test: str) -> None:
        key = f"{method} {path} ({len(fields)} fields)"
        self.forms.explored_or_tested.add(key)
        self._test_record(test, path, method)

    # ── Buttons ──
    def record_button_discovered(self, page: str, label: str) -> None:
        self.buttons.discovered.add(f"{page} :: {label[:60]}")

    def record_button_clicked(self, page: str, label: str) -> None:
        key = f"{page} :: {label[:60]}"
        self.buttons.discovered.add(key)
        self.buttons.explored_or_tested.add(key)

    def record_button_skipped(self, page: str, label: str, reason: str) -> None:
        key = f"{page} :: {label[:60]}"
        self.buttons.discovered.add(key)
        self.buttons.skipped.append({"key": key, "reason": reason})

    # ── APIs ──
    def record_api_discovered(self, method: str, path: str) -> None:
        self.apis.discovered.add(f"{method} {path}")

    def record_api_tested(self, method: str, path: str, test: str) -> None:
        key = f"{method} {path}"
        self.apis.discovered.add(key)
        self.apis.explored_or_tested.add(key)
        self._test_record(test, path, method)

    # ── Workflows ──
    def record_workflow_discovered(self, name: str) -> None:
        self.workflows.discovered.add(name)

    def record_workflow_explored(self, name: str) -> None:
        self.workflows.discovered.add(name)
        self.workflows.explored_or_tested.add(name)

    # ── Tests ──
    def _test_record(self, test_name: str, path: str, method: str) -> None:
        if test_name not in self.tests:
            self.tests[test_name] = _Bucket()
        self.tests[test_name].discovered.add(f"{method} {path}")
        self.tests[test_name].explored_or_tested.add(f"{method} {path}")

    def record_test_skipped(self, test_name: str, reason: str) -> None:
        if test_name not in self.tests:
            self.tests[test_name] = _Bucket()
        self.tests[test_name].skipped.append({"reason": reason, "at": time.time()})

    def record_test_blocked(self, test_name: str, target: str, reason: str) -> None:
        if test_name not in self.tests:
            self.tests[test_name] = _Bucket()
        self.tests[test_name].blocked.append({"target": target, "reason": reason})

    # ── Roles ──
    def record_role_access(self, role: str, url: str) -> None:
        self.roles.setdefault(role, set()).add(url)

    def record_role_blocked(self, role: str, url: str, reason: str) -> None:
        # Role was denied — important for RBAC coverage reporting.
        self.pages.blocked.append({
            "role": role, "path": url, "reason": reason,
        })

    # ── Auth ──
    def record_auth_attempt(self, method: str, succeeded: bool, note: str = "") -> None:
        self.auth_methods_tried.append(method)
        self.auth_succeeded[method] = succeeded
        if not succeeded:
            self.auth_errors.append({"method": method, "note": note})

    # ── Lifecycle ──
    def stop(self, reason: str) -> None:
        self.stopped_at = time.time()
        self.stop_reason = reason

    # ── Reporting ──
    def summary(self) -> dict:
        out = {
            "base_url": self.base_url,
            "duration_sec": round(
                (self.stopped_at or time.time()) - self.started_at, 2),
            "stop_reason": self.stop_reason or "running",
            "discovery": {
                "pages": self.pages.summary(),
                "forms": self.forms.summary(),
                "buttons": self.buttons.summary(),
                "apis": self.apis.summary(),
                "workflows": self.workflows.summary(),
            },
            "security_tests": {
                name: bucket.summary() for name, bucket in self.tests.items()
            },
            "role_coverage": {
                role: {"urls_accessible": len(urls)} for role, urls in self.roles.items()
            },
            "authentication": {
                "methods_tried": self.auth_methods_tried,
                "succeeded": self.auth_succeeded,
                "errors": self.auth_errors,
            },
        }
        # Overall rollup — explicitly NEVER 100% if any area is non-empty-but-untested.
        overall_denom = (
            len(self.pages.discovered) + len(self.forms.discovered) +
            len(self.apis.discovered) + len(self.workflows.discovered)
        )
        overall_numer = (
            len(self.pages.explored_or_tested) + len(self.forms.explored_or_tested) +
            len(self.apis.explored_or_tested) + len(self.workflows.explored_or_tested)
        )
        out["overall_coverage_pct"] = (
            round(100 * overall_numer / overall_denom, 1) if overall_denom else 0.0
        )
        # Honest note per spec §13
        out["coverage_notes"] = []
        if self.stop_reason and self.stop_reason != "completed":
            out["coverage_notes"].append(
                f"Scan did not reach natural completion: {self.stop_reason}"
            )
        if any(bucket.blocked or bucket.skipped for bucket in (
            self.pages, self.forms, self.buttons, self.apis, self.workflows
        )):
            out["coverage_notes"].append(
                "Some items were blocked or skipped — see detail buckets. "
                "This is NOT 100% coverage even if the percentage shows high."
            )
        return out


SPEC_STATUS = {
    "module": "coverage",
    "phase": "2c",
    "features_implemented": [
        "page_inventory", "form_inventory", "button_inventory",
        "api_inventory", "workflow_inventory", "test_coverage_per_name",
        "role_coverage", "auth_breadcrumbs", "honest_percentage_rollup",
    ],
    "features_missing": [
        "persistent_db", "cross_scan_regression", "evidence_completeness_score",
    ],
}
