"""VAPT Pipeline — multi-target campaign orchestrator.

Runs the full end-to-end pipeline for each target:
  1. Recon (nmap + whatweb + nuclei + ffuf)
  2. Attack planning (LLM-driven from recon profile)
  3. Attack execution (agent_loop session per vector)
  4. Report building (HTML + JSON)

Usage:
    cid = create_campaign(["http://target1.com", "192.168.1.10"], ...)
    # poll:
    get_campaign(cid)
    # stop:
    stop_campaign(cid)
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid

from . import campaign_store as _store

# On webbox startup, any campaign left as running/queued in the DB is orphaned
# (its background thread is gone). Mark as error so the UI isn't stuck on
# "running" forever.
try:
    _orphaned = _store.mark_orphaned_running_as_error()
    if _orphaned:
        logging.getLogger("vapt_pipeline").info(
            "[pipeline] marked %d orphaned running campaigns as error", _orphaned,
        )
except Exception:
    pass
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import config as _cfg
from .attack_planner import AttackPlan, AttackVector, plan_attacks
from .recon_phase import TargetProfile, run_recon

log = logging.getLogger("vapt_pipeline")


# ── Status constants ──────────────────────────────────────────────────────────

class TargetStatus:
    QUEUED    = "queued"
    RECON     = "recon"
    PLANNING  = "planning"
    ATTACKING = "attacking"
    DONE      = "done"
    ERROR     = "error"
    STOPPED   = "stopped"


class CampaignStatus:
    RUNNING = "running"
    DONE    = "done"
    STOPPED = "stopped"
    ERROR   = "error"


# ── Dataclasses ───────────────────────────────────────────────────────────────

@dataclass
class VectorResult:
    vector_id: str
    title: str
    technique: str
    target_url: str
    objective: str
    session_id: str
    status: str           # running, done, stopped, error
    findings: List[Dict] = field(default_factory=list)
    exploited: bool = False
    iterations: int = 0
    duration_sec: float = 0.0
    error: str = ""


@dataclass
class CampaignTarget:
    target: str
    status: str = TargetStatus.QUEUED
    profile: Optional[TargetProfile] = None
    plan: Optional[AttackPlan] = None
    vector_results: List[VectorResult] = field(default_factory=list)
    log: List[str] = field(default_factory=list)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    error: str = ""

    @property
    def all_findings(self) -> List[Dict]:
        seen: set = set()
        out: List[Dict] = []
        for vr in self.vector_results:
            for f in vr.findings:
                key = (f.get("vuln_type", ""), f.get("url", ""), f.get("title", ""))
                if key not in seen:
                    seen.add(key)
                    out.append({**f, "_vector": vr.title, "_target": self.target})
        return out

    @property
    def duration_sec(self) -> float:
        if self.started_at is None:
            return 0.0
        end = self.completed_at or time.time()
        return round(end - self.started_at, 1)

    def emit(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.log.append(f"[{ts}] {msg}")
        log.info("[%s] %s", self.target, msg)


@dataclass
class VaptCampaign:
    campaign_id: str
    targets: List[CampaignTarget]
    status: str = CampaignStatus.RUNNING
    created_at: float = field(default_factory=time.time)
    report_html: Optional[str] = None    # path
    report_json: Optional[str] = None    # path
    report_pdf:  Optional[str] = None    # path (optional)
    report_jira: Optional[str] = None    # path to jira-ready JSON
    auth_cookies_snapshot: Dict[str, str] = field(default_factory=dict)
    auth_flow: Optional[Dict[str, Any]] = None
    executive_summary: str = ""
    trend_diff: Optional[Dict[str, Any]] = None
    _stop_event: threading.Event = field(default_factory=threading.Event, compare=False, repr=False)

    @property
    def all_findings(self) -> List[Dict]:
        out: List[Dict] = []
        for ct in self.targets:
            out.extend(ct.all_findings)
        return out

    @property
    def total_duration_sec(self) -> float:
        return round(time.time() - self.created_at, 1)

    def to_status_dict(self) -> Dict:
        targets_out = []
        for ct in self.targets:
            targets_out.append({
                "target": ct.target,
                "status": ct.status,
                "log": ct.log[-50:],
                "findings": ct.all_findings,
                "duration_sec": ct.duration_sec,
                "open_ports": (ct.profile.open_ports[:10] if ct.profile else []),
                "technologies": (ct.profile.technologies[:10] if ct.profile else []),
                "nuclei_findings": (ct.profile.nuclei_findings[:10] if ct.profile else []),
                "ffuf_paths": (ct.profile.ffuf_paths[:20] if ct.profile else []),
                "attack_vectors": (
                    [
                        {
                            "id": v.id, "title": v.title,
                            "technique": v.technique, "priority": v.priority,
                            "target_url": v.target_url,
                        }
                        for v in ct.plan.sorted_vectors()
                    ]
                    if ct.plan else []
                ),
                "vector_results": [
                    {
                        "vector_id": vr.vector_id,
                        "title": vr.title,
                        "technique": vr.technique,
                        "status": vr.status,
                        "exploited": vr.exploited,
                        "findings": len(vr.findings),
                        "iterations": vr.iterations,
                        "duration_sec": vr.duration_sec,
                        "error": vr.error,
                    }
                    for vr in ct.vector_results
                ],
                "error": ct.error,
            })
        return {
            "campaign_id": self.campaign_id,
            "status": self.status,
            "created_at": self.created_at,
            "total_duration_sec": self.total_duration_sec,
            "targets": targets_out,
            "total_findings": len(self.all_findings),
            "report_html": self.report_html,
            "report_json": self.report_json,
        }


# ── Global campaign registry ──────────────────────────────────────────────────

_campaigns: Dict[str, VaptCampaign] = {}
_lock = threading.Lock()


def create_campaign(
    targets: List[str],
    auth_cookies: Optional[Dict[str, str]] = None,
    max_vectors_per_target: int = 5,
    max_iterations_per_vector: int = 10,
    ffuf_wordlist: str = "common",
    auth_flow: Optional[Dict[str, Any]] = None,
    parallel_targets: int = 3,
) -> str:
    """Create and immediately start a VAPT campaign. Returns campaign_id.

    auth_flow (optional):
        {"login_url": "...", "username": "...", "password": "...",
         "user_field": "username" (opt), "pass_field": "password" (opt),
         "csrf_field": "user_token" (opt), "success_marker": "Welcome" (opt),
         "submit_field": "Login" (opt), "submit_value": "Login" (opt)}
        If given, login_handshake() is called before launching attacks; the
        resulting cookies are merged into auth_cookies for every agent_loop
        session.
    """
    campaign_id = str(uuid.uuid4())[:12]
    ct_list = [CampaignTarget(target=t.strip()) for t in targets if t.strip()]
    if not ct_list:
        raise ValueError("No valid targets provided")

    campaign = VaptCampaign(
        campaign_id=campaign_id,
        targets=ct_list,
    )
    with _lock:
        _campaigns[campaign_id] = campaign

    opts = {
        "auth_cookies": auth_cookies or {},
        "max_vectors_per_target": max_vectors_per_target,
        "max_iterations_per_vector": max_iterations_per_vector,
        "ffuf_wordlist": ffuf_wordlist,
        "auth_flow": auth_flow or None,
        "parallel_targets": parallel_targets,
    }

    t = threading.Thread(
        target=_run_campaign,
        args=(campaign_id, opts),
        daemon=True,
        name=f"campaign-{campaign_id[:8]}",
    )
    t.start()
    log.info("[pipeline] campaign %s started: %d targets", campaign_id, len(ct_list))
    return campaign_id


def get_campaign(campaign_id: str) -> Optional[VaptCampaign]:
    with _lock:
        return _campaigns.get(campaign_id)


def list_campaigns() -> List[Dict]:
    """Merge in-memory running campaigns with persisted history, newest first."""
    with _lock:
        live = {
            c.campaign_id: {
                "campaign_id": c.campaign_id,
                "status": c.status,
                "targets": len(c.targets),
                "findings": len(c.all_findings),
                "exploited_count": sum(1 for f in c.all_findings if f.get("exploited")),
                "created_at": c.created_at,
                "duration_sec": c.total_duration_sec,
                "source": "memory",
            }
            for c in _campaigns.values()
        }
    merged = dict(live)
    for row in _store.list_stored_campaigns(limit=200):
        cid = row["campaign_id"]
        if cid in merged:
            continue  # live is authoritative
        merged[cid] = {
            "campaign_id":     cid,
            "status":          row["status"],
            "targets":         row.get("target_count") or 0,
            "findings":        row.get("total_findings") or 0,
            "exploited_count": row.get("exploited_count") or 0,
            "created_at":      row["created_at"],
            "duration_sec":    (row["completed_at"] - row["created_at"]) if row["completed_at"] else 0,
            "source":          "store",
            "report_html":     row.get("report_html"),
            "report_json":     row.get("report_json"),
        }
    out = sorted(merged.values(), key=lambda r: r["created_at"], reverse=True)
    return out


def stop_campaign(campaign_id: str) -> bool:
    with _lock:
        campaign = _campaigns.get(campaign_id)
    if campaign is None:
        return False
    campaign._stop_event.set()
    return True


def resume_campaign(campaign_id: str) -> Optional[str]:
    """Rebuild a persisted campaign from SQLite and re-run its unfinished targets.

    Targets already in 'done' status are preserved as-is (findings remain).
    Everything else is reset to 'queued' and the pipeline re-attacks it from
    scratch. Returns the campaign_id if the rebuild succeeded, None otherwise.
    """
    raw = _store.load_campaign_raw(campaign_id)
    if raw is None:
        return None

    with _lock:
        if campaign_id in _campaigns and _campaigns[campaign_id].status == CampaignStatus.RUNNING:
            log.info("[pipeline] resume_campaign: %s already running in memory", campaign_id)
            return campaign_id

    # Rebuild target objects from stored rows
    ct_list: List[CampaignTarget] = []
    for row in raw["targets"]:
        ct = CampaignTarget(target=row["target"])
        # Preserve completed targets so we don't re-attack them
        if row["status"] == TargetStatus.DONE:
            ct.status = TargetStatus.DONE
            ct.started_at   = row.get("started_at")
            ct.completed_at = row.get("completed_at")
            # Rehydrate findings into a single VectorResult so .all_findings works
            stored = raw["findings_by_target"].get(row["target"], [])
            if stored:
                vr = VectorResult(
                    vector_id="resumed",
                    title="Resumed (prior run)",
                    technique="misc",
                    target_url=row["target"],
                    objective="resumed — findings from previous run",
                    session_id="",
                    status="done",
                    findings=stored,
                )
                ct.vector_results.append(vr)
        else:
            ct.status = TargetStatus.QUEUED
        ct_list.append(ct)

    if not ct_list:
        return None

    campaign = VaptCampaign(campaign_id=campaign_id, targets=ct_list)
    # Restore handshake/auth state
    try:
        campaign.auth_cookies_snapshot = json.loads(raw["campaign"].get("auth_cookies_json") or "{}")
    except Exception:
        campaign.auth_cookies_snapshot = {}
    try:
        flow = json.loads(raw["campaign"].get("auth_flow_json") or "{}")
        campaign.auth_flow = flow or None
    except Exception:
        campaign.auth_flow = None
    try:
        opts = json.loads(raw["campaign"].get("options_json") or "{}")
    except Exception:
        opts = {}

    with _lock:
        _campaigns[campaign_id] = campaign

    # Recreate opts; fall back to defaults if the stored row didn't have them
    resume_opts: Dict[str, Any] = {
        "auth_cookies": campaign.auth_cookies_snapshot,
        "auth_flow":    campaign.auth_flow,
        "max_vectors_per_target":   opts.get("max_vectors_per_target", 5),
        "max_iterations_per_vector": opts.get("max_iterations_per_vector", 10),
        "ffuf_wordlist": opts.get("ffuf_wordlist", "common"),
    }

    t = threading.Thread(
        target=_run_campaign,
        args=(campaign_id, resume_opts),
        daemon=True,
        name=f"resume-{campaign_id[:8]}",
    )
    t.start()
    log.info("[pipeline] resumed campaign %s — %d target(s), %d already done",
             campaign_id, len(ct_list),
             sum(1 for ct in ct_list if ct.status == TargetStatus.DONE))
    return campaign_id


# ── Campaign runner ───────────────────────────────────────────────────────────

def _run_campaign(campaign_id: str, opts: Dict) -> None:
    with _lock:
        campaign = _campaigns.get(campaign_id)
    if campaign is None:
        return

    auth_cookies = dict(opts.get("auth_cookies") or {})
    max_vectors = opts.get("max_vectors_per_target", 5)
    max_iters = opts.get("max_iterations_per_vector", 10)
    ffuf_wordlist = opts.get("ffuf_wordlist", "common")
    auth_flow = opts.get("auth_flow")
    campaign.auth_cookies_snapshot = dict(auth_cookies)  # captured again post-handshake below
    campaign.auth_flow = auth_flow  # stored on campaign so _run_vector can refresh

    # ── Auth handshake (optional) ─────────────────────────────────────────
    if auth_flow and auth_flow.get("login_url"):
        try:
            from .http_agent import login_handshake
            log.info("[pipeline] campaign %s running auth handshake: %s",
                     campaign_id, auth_flow["login_url"])
            handshake = login_handshake(
                login_url=auth_flow["login_url"],
                username=auth_flow.get("username", ""),
                password=auth_flow.get("password", ""),
                user_field=auth_flow.get("user_field", "username"),
                pass_field=auth_flow.get("pass_field", "password"),
                submit_field=auth_flow.get("submit_field", "Login"),
                submit_value=auth_flow.get("submit_value", "Login"),
                csrf_field=auth_flow.get("csrf_field"),
                success_marker=auth_flow.get("success_marker"),
                extra_post_fields=auth_flow.get("extra_post_fields"),
            )
            if handshake.get("success"):
                auth_cookies.update(handshake["cookies"])
                campaign.auth_cookies_snapshot = dict(auth_cookies)
                for ct in campaign.targets:
                    ct.emit(
                        f"auth handshake OK — cookies: {list(handshake['cookies'].keys())} "
                        f"({handshake['reason']})"
                    )
            else:
                for ct in campaign.targets:
                    ct.emit(f"auth handshake FAILED: {handshake.get('reason','')}")
                log.warning("[pipeline] campaign %s auth handshake failed: %s",
                            campaign_id, handshake.get("reason"))
        except Exception as exc:
            log.exception("[pipeline] campaign %s auth handshake error", campaign_id)
            for ct in campaign.targets:
                ct.emit(f"auth handshake ERROR: {exc}")

    _store.save_campaign(campaign)  # initial row

    parallel = int(opts.get("parallel_targets", 3))

    def _run_one(ct: CampaignTarget) -> None:
        if campaign._stop_event.is_set():
            ct.status = TargetStatus.STOPPED
            return
        if ct.status == TargetStatus.DONE:
            ct.emit(f"skipping {ct.target} — already completed in prior run")
            return
        _process_target(campaign, ct, auth_cookies, max_vectors, max_iters, ffuf_wordlist)
        _store.save_target(campaign.campaign_id, ct)
        _store.save_findings(campaign.campaign_id, ct.target, ct.all_findings)

    try:
        pending = list(campaign.targets)
        if parallel > 1 and len(pending) > 1:
            from concurrent.futures import ThreadPoolExecutor, as_completed
            log.info("[pipeline] campaign %s running %d target(s) with parallel=%d",
                     campaign_id, len(pending), parallel)
            with ThreadPoolExecutor(max_workers=parallel,
                                    thread_name_prefix=f"camp-{campaign_id[:6]}") as pool:
                futures = {pool.submit(_run_one, ct): ct for ct in pending}
                for fut in as_completed(futures):
                    try:
                        fut.result()
                    except Exception as exc:
                        ct = futures[fut]
                        ct.status = TargetStatus.ERROR
                        ct.error = str(exc)
                        log.exception("[pipeline] target %s failed", ct.target)
        else:
            for ct in pending:
                _run_one(ct)

        # Build report after all targets done
        if not campaign._stop_event.is_set():
            _build_and_save_report(campaign)
            campaign.status = CampaignStatus.DONE
            # Re-persist per-target findings after PoC validation has mutated them
            for ct in campaign.targets:
                _store.save_findings(campaign.campaign_id, ct.target, ct.all_findings)
        else:
            campaign.status = CampaignStatus.STOPPED

    except Exception as exc:
        log.exception("[pipeline] campaign %s failed", campaign_id)
        campaign.status = CampaignStatus.ERROR
        for ct in campaign.targets:
            if ct.status not in (TargetStatus.DONE, TargetStatus.STOPPED):
                ct.status = TargetStatus.ERROR
                ct.error = str(exc)

    _store.save_campaign(campaign)  # final state
    log.info("[pipeline] campaign %s finished: %s, %d findings",
             campaign_id, campaign.status, len(campaign.all_findings))


def _process_target(
    campaign: VaptCampaign,
    ct: CampaignTarget,
    auth_cookies: Dict,
    max_vectors: int,
    max_iters: int,
    ffuf_wordlist: str,
) -> None:
    ct.started_at = time.time()

    # ── Recon ─────────────────────────────────────────────────────────────
    ct.status = TargetStatus.RECON
    ct.emit(f"starting recon on {ct.target}")
    try:
        ct.profile = run_recon(
            ct.target,
            on_progress=ct.emit,
            auth_cookies=auth_cookies,
            ffuf_wordlist=ffuf_wordlist,
        )
    except Exception as exc:
        ct.emit(f"recon failed: {exc}")
        ct.error = f"recon error: {exc}"
        ct.status = TargetStatus.ERROR
        ct.completed_at = time.time()
        return

    if campaign._stop_event.is_set():
        ct.status = TargetStatus.STOPPED
        ct.completed_at = time.time()
        return

    # Promote any critical nuclei findings directly as pre-confirmed findings
    for nf in ct.profile.nuclei_findings:
        if nf.get("severity", "").lower() in ("critical", "high"):
            ct.emit(f"nuclei confirmed: [{nf['severity'].upper()}] {nf.get('name','')} "
                    f"@ {nf.get('matched','')}")

    # ── Planning ──────────────────────────────────────────────────────────
    ct.status = TargetStatus.PLANNING
    ct.emit("generating attack plan...")
    try:
        ct.plan = plan_attacks(
            ct.profile,
            on_progress=ct.emit,
            max_vectors=max_vectors,
            auth_cookies=auth_cookies,
        )
    except Exception as exc:
        ct.emit(f"planning failed: {exc}")
        ct.error = f"planning error: {exc}"
        ct.status = TargetStatus.ERROR
        ct.completed_at = time.time()
        return

    if campaign._stop_event.is_set():
        ct.status = TargetStatus.STOPPED
        ct.completed_at = time.time()
        return

    ct.emit(f"plan: {len(ct.plan.vectors)} vectors — "
            f"{', '.join(v.technique for v in ct.plan.sorted_vectors())}")

    # ── Attack (first round) ──────────────────────────────────────────────
    ct.status = TargetStatus.ATTACKING
    for vector in ct.plan.sorted_vectors():
        if campaign._stop_event.is_set():
            break
        _run_vector(ct, vector, auth_cookies, max_iters, campaign.auth_flow)

    # ── Chain attacks (second round, only if we have exploited findings) ──
    try:
        exploited_findings = [
            f for f in ct.all_findings if f.get("exploited")
        ]
        if exploited_findings and not campaign._stop_event.is_set():
            ct.emit(
                f"planning chain attacks from {len(exploited_findings)} prior finding(s)..."
            )
            chain_plan = plan_attacks(
                ct.profile,
                on_progress=ct.emit,
                max_vectors=min(3, max_vectors),  # keep chain scope tight
                auth_cookies=auth_cookies,
                prior_findings=exploited_findings,
            )
            if chain_plan.vectors:
                ct.emit(
                    f"chain plan: {len(chain_plan.vectors)} vectors — "
                    f"{', '.join(v.technique for v in chain_plan.sorted_vectors())}"
                )
                # Mark each vector so the report can flag them as chain attacks
                for cv in chain_plan.vectors:
                    cv.title = f"[CHAIN] {cv.title}"
                    ct.plan.vectors.append(cv)  # extend plan for later serialisation
                for vector in chain_plan.sorted_vectors():
                    if campaign._stop_event.is_set():
                        break
                    _run_vector(ct, vector, auth_cookies, max_iters, campaign.auth_flow)
    except Exception as exc:
        ct.emit(f"chain attack phase failed: {exc}")

    ct.status = TargetStatus.DONE
    ct.completed_at = time.time()
    total = len(ct.all_findings)
    ct.emit(f"target complete: {total} finding(s), {ct.duration_sec}s elapsed")


def _run_vector(
    ct: CampaignTarget,
    vector: AttackVector,
    auth_cookies: Dict,
    max_iters: int,
    auth_flow: Optional[Dict[str, Any]] = None,
) -> None:
    from .agent_loop import create_session, get_session

    ct.emit(
        f"[{vector.technique.upper()}] starting: {vector.title} | "
        f"target_url={vector.target_url} | auth_cookies={list(auth_cookies.keys()) if auth_cookies else 'NONE'}"
    )
    t0 = time.time()

    # Sentinel probe + auto-refresh: DVWA's PHPSESSID expires fast once recon
    # activity has hit the server; re-handshake per vector when stale.
    auth_cookies = dict(auth_cookies or {})
    try:
        from .http_agent import HttpSession, login_handshake
        from urllib.parse import urlparse
        probe = HttpSession(timeout=10.0)
        host = urlparse(vector.target_url).hostname or ""
        if auth_cookies:
            for k, v in auth_cookies.items():
                probe.set_cookie(k, v, domain=host)
        probe_tx = probe.get(vector.target_url)
        probe_is_login = (
            len(probe_tx.redirects) > 0
            or bool(re.search(r"<input[^>]*type=['\"]?password", probe_tx.response_body or "", re.IGNORECASE))
        )
        if probe_is_login and auth_flow:
            ct.emit("  cookie-probe: stale — re-running handshake")
            fresh = login_handshake(
                login_url=auth_flow["login_url"],
                username=auth_flow.get("username", ""),
                password=auth_flow.get("password", ""),
                csrf_field=auth_flow.get("csrf_field"),
                user_field=auth_flow.get("user_field", "username"),
                pass_field=auth_flow.get("pass_field", "password"),
                submit_field=auth_flow.get("submit_field", "Login"),
                submit_value=auth_flow.get("submit_value", "Login"),
            )
            if fresh.get("success"):
                auth_cookies.update(fresh["cookies"])
                ct.emit(f"  handshake refreshed — cookies: {list(fresh['cookies'].keys())}")
            else:
                ct.emit(f"  handshake refresh FAILED: {fresh.get('reason','')}")
        else:
            ct.emit(
                f"  cookie-probe: status={probe_tx.status_code} redirects={len(probe_tx.redirects)} "
                f"authenticated={not probe_is_login}"
            )
    except Exception as exc:
        ct.emit(f"  cookie-probe: ERROR {exc}")

    vr = VectorResult(
        vector_id=vector.id,
        title=vector.title,
        technique=vector.technique,
        target_url=vector.target_url,
        objective=vector.objective,
        session_id="",
        status="running",
    )
    ct.vector_results.append(vr)

    try:
        session_id = create_session(
            target=vector.target_url,
            objective=vector.objective,
            auth_cookies=auth_cookies,
            max_iterations=min(max_iters, vector.max_iterations),
        )
        vr.session_id = session_id

        # Poll for completion, relay agent log lines to ct
        last_log_len = 0
        while True:
            time.sleep(5)
            sess = get_session(session_id)
            if sess is None:
                break
            # Relay new log lines
            new_lines = sess.log[last_log_len:]
            for line in new_lines:
                ct.emit(f"  [{vector.technique}] {line}")
            last_log_len = len(sess.log)
            if sess.status in ("done", "stopped", "error"):
                break

        # Collect results
        sess = get_session(session_id)
        if sess:
            result_dict = sess.result.to_dict() if sess.result else {}
            vr.findings = result_dict.get("findings", [])
            vr.exploited = result_dict.get("exploited", False)
            vr.iterations = result_dict.get("iterations_used", 0)
            vr.duration_sec = round(time.time() - t0, 1)
            vr.status = sess.status
            if vr.exploited:
                ct.emit(f"  [{vector.technique}] EXPLOITED: {vector.title}")
            else:
                ct.emit(f"  [{vector.technique}] done ({vr.iterations} iters, "
                        f"{len(vr.findings)} finding(s))")
        else:
            vr.status = "error"
            vr.error = "session lost"
            ct.emit(f"  [{vector.technique}] session lost")

    except Exception as exc:
        log.exception("[pipeline] vector %s failed", vector.id)
        vr.status = "error"
        vr.error = str(exc)
        vr.duration_sec = round(time.time() - t0, 1)
        ct.emit(f"  [{vector.technique}] error: {exc}")


def _build_and_save_report(campaign: VaptCampaign) -> None:
    # PoC auto-validation — replay every exploited finding before saving.
    # Mutate the original finding dicts inside vector_results (NOT the copies
    # returned by CampaignTarget.all_findings) so the status survives into
    # the report.
    try:
        from .poc_validator import validate_findings
        auth_cookies = campaign.auth_cookies_snapshot or {}
        for ct in campaign.targets:
            to_validate = []
            for vr in ct.vector_results:
                for f in vr.findings:
                    if f.get("exploited"):
                        to_validate.append(f)
            if not to_validate:
                continue
            ct.emit(
                f"PoC-validating {len(to_validate)} exploited finding(s) "
                f"(cookies: {list(auth_cookies.keys())})"
            )
            counts = validate_findings(
                to_validate,
                auth_cookies=auth_cookies,
                on_progress=ct.emit,
                auth_flow=campaign.auth_flow,
            )
            ct.emit(
                f"validation: confirmed={counts.get('confirmed',0)} "
                f"demoted={counts.get('demoted',0)} "
                f"inconclusive={counts.get('inconclusive',0)}"
            )
    except Exception as exc:
        log.error("[pipeline] PoC validation stage failed: %s", exc)

    # FP filter — second-opinion LLM pass over survivors of PoC validation.
    try:
        from .fp_filter import filter_findings
        for ct in campaign.targets:
            to_filter = []
            for vr in ct.vector_results:
                for f in vr.findings:
                    if f.get("exploited"):
                        to_filter.append(f)
            if not to_filter:
                continue
            ct.emit(f"FP-filtering {len(to_filter)} finding(s) via LLM second-opinion...")
            fp_counts = filter_findings(to_filter, on_progress=ct.emit)
            ct.emit(
                f"fp-filter: high={fp_counts.get('high',0)} "
                f"medium={fp_counts.get('medium',0)} "
                f"low={fp_counts.get('low',0)}"
            )
    except Exception as exc:
        log.error("[pipeline] FP filter stage failed: %s", exc)

    # Trend diff against prior stored campaigns on the same target(s)
    try:
        from .trend_diff import compute_diff
        campaign.trend_diff = compute_diff(campaign)
        if campaign.trend_diff.get("baseline_id"):
            s = campaign.trend_diff["summary"]
            for ct in campaign.targets:
                ct.emit(
                    f"trend: baseline={campaign.trend_diff['baseline_id'][:8]} "
                    f"new={s['new']} fixed={s['fixed']} persistent={s['persistent']}"
                )
                break
    except Exception as exc:
        log.error("[pipeline] trend diff failed: %s", exc)

    # Executive summary — single LLM call after FP filter so the summary
    # reflects the final confirmed set (not the raw agent output).
    try:
        from .exec_summary import generate as _gen_exec
        for ct in campaign.targets:
            ct.emit("generating executive summary...")
            break  # emit once per campaign, not per target
        campaign.executive_summary = _gen_exec(campaign)
        if campaign.executive_summary:
            for ct in campaign.targets:
                ct.emit(f"exec summary ready ({len(campaign.executive_summary)} chars)")
                break
    except Exception as exc:
        log.error("[pipeline] exec summary failed: %s", exc)

    try:
        from .report_builder import save_report
        reports = save_report(campaign, _cfg.BUGHUNTER_REPORTS_DIR)
        campaign.report_html = reports.get("html", "")
        campaign.report_json = reports.get("json", "")
        log.info("[pipeline] report saved: %s", campaign.report_html)
    except Exception as exc:
        log.error("[pipeline] report save failed: %s", exc)

    # Extra formats — PDF + Jira-ready JSON. Non-fatal if either fails.
    try:
        from .report_exporters import save_extra_formats
        extras = save_extra_formats(campaign, _cfg.BUGHUNTER_REPORTS_DIR)
        campaign.report_pdf  = extras.get("pdf", "")
        campaign.report_jira = extras.get("jira", "")
        log.info("[pipeline] extras saved — pdf: %s jira: %s",
                 campaign.report_pdf, campaign.report_jira)
    except Exception as exc:
        log.error("[pipeline] extras save failed: %s", exc)
