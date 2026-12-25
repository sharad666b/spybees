"""Attack Planner — LLM-driven attack planning from a TargetProfile.

Given recon results (TargetProfile) the LLM reasons about which attack
vectors to pursue, in which order, and what objective to give each
agent_loop session. The skills library is injected as expert context.

Usage:
    plan = plan_attacks(profile, on_progress=callback)
    for vector in plan.vectors:
        # launch agent_loop.create_session(target, vector.objective, ...)
"""
from __future__ import annotations

import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import requests as _requests

from . import config as _cfg
from .recon_phase import TargetProfile
from .skills import get_skill_markdown, list_categories

log = logging.getLogger("attack_planner")


# ── Dataclasses ───────────────────────────────────────────────────────────────

@dataclass
class AttackVector:
    id: str
    title: str
    technique: str          # sqli, xss, lfi, rce, auth_bypass, idor, misconfig, brute
    priority: int           # 1 = highest priority
    target_url: str
    objective: str          # exact string fed to agent_loop
    rationale: str
    max_iterations: int = 10
    auth_required: bool = False


@dataclass
class AttackPlan:
    target: str
    vectors: List[AttackVector] = field(default_factory=list)
    skill_context: str = ""
    llm_reasoning: str = ""
    error: str = ""

    def sorted_vectors(self) -> List[AttackVector]:
        return sorted(self.vectors, key=lambda v: v.priority)


# ── Skill context builder ─────────────────────────────────────────────────────

def _build_skill_context(profile: TargetProfile, max_len: int = 800) -> str:
    """Pick the single most relevant skill category, return a brief excerpt."""
    stack = profile.inferred_stack().lower()
    techs = " ".join(profile.technologies).lower()
    combined = f"{stack} {techs}"

    keyword_map = {
        "php_app":   ["php", "wordpress", "drupal", "joomla", "laravel"],
        "wordpress": ["wordpress", "wp-login", "wp-content"],
        "node_app":  ["node", "express", "javascript"],
        "dotnet_app": ["asp.net", "iis", "aspx"],
        "api":       ["api", "json", "rest", "graphql", "swagger"],
        "web_app":   ["apache", "nginx", "http"],
    }
    best_cat = "web_app"
    best_score = 0
    for cat, keywords in keyword_map.items():
        score = sum(1 for kw in keywords if kw in combined)
        if score > best_score:
            best_score, best_cat = score, cat

    md = get_skill_markdown(best_cat, "medium")
    if not md:
        return ""
    body = re.sub(r"^---.*?\n---\s*\n", "", md, flags=re.DOTALL).strip()
    # Keep only the Tools and Vulnerability classes sections (first 800 chars)
    return f"[Skill: {best_cat}]\n{body[:max_len]}"


# ── LLM planning call ─────────────────────────────────────────────────────────

def _llm_plan(prompt: str, system: str) -> str:
    from . import llm_dispatch
    try:
        return llm_dispatch.generate_text(
            prompt=prompt,
            system=system,
            num_predict=2048,
            temperature=0.2,
        )
    except Exception as exc:
        log.error("[attack_planner] LLM call failed: %s", exc)
        raise


def _parse_vectors_from_llm(text: str, target: str) -> List[AttackVector]:
    """Parse JSON array of attack vectors from LLM output."""
    # Find first [...] or {...} JSON block
    vectors: List[AttackVector] = []

    # Try to find JSON array
    m = re.search(r"\[[\s\S]*\]", text)
    if not m:
        # Try single object
        m = re.search(r"\{[\s\S]*\}", text)
        if not m:
            return vectors
        raw_json = "[" + m.group(0) + "]"
    else:
        raw_json = m.group(0)

    try:
        items = json.loads(raw_json)
        if isinstance(items, dict):
            items = [items]
    except (json.JSONDecodeError, ValueError):
        # Try to extract with regex as fallback
        return _fallback_vectors(target)

    for i, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        try:
            vectors.append(AttackVector(
                id=str(uuid.uuid4())[:8],
                title=str(item.get("title", f"Vector {i+1}")),
                technique=str(item.get("technique", "unknown")),
                priority=int(item.get("priority", i + 1)),
                target_url=str(item.get("target_url", target)),
                objective=str(item.get("objective", "")),
                rationale=str(item.get("rationale", "")),
                max_iterations=int(item.get("max_iterations", 10)),
                auth_required=bool(item.get("auth_required", False)),
            ))
        except (TypeError, ValueError):
            continue

    return vectors


def _fallback_vectors(target: str) -> List[AttackVector]:
    """Return a safe baseline vector set when LLM parsing fails."""
    return [
        AttackVector(
            id=str(uuid.uuid4())[:8],
            title="General Web Vulnerability Scan",
            technique="misconfig",
            priority=1,
            target_url=target,
            objective=(
                "Perform a comprehensive vulnerability assessment. "
                "Start with nuclei to identify known CVEs, misconfigurations, "
                "and exposed sensitive files. Then try XSS on input fields "
                "and test for SQL injection on query parameters. "
                "Report any confirmed findings."
            ),
            rationale="Fallback: LLM plan parsing failed, using general scan",
            max_iterations=12,
        )
    ]


# ── Main entrypoint ───────────────────────────────────────────────────────────

def plan_attacks(
    profile: TargetProfile,
    on_progress: Optional[Callable[[str], None]] = None,
    max_vectors: int = 6,
    auth_cookies: Optional[Dict[str, str]] = None,
    prior_findings: Optional[List[Dict]] = None,
) -> AttackPlan:
    """Use LLM to generate a prioritised AttackPlan from recon results.

    The LLM receives:
    - Full TargetProfile summary (ports, techs, nuclei findings, paths)
    - Relevant skill markdown (expert pentester context)
    - Optional prior_findings (for second-round chain-attack planning)

    Returns an AttackPlan with up to max_vectors prioritised AttackVectors.
    """
    def emit(msg: str) -> None:
        if on_progress:
            try:
                on_progress(msg)
            except Exception:
                pass
        log.info("[planner] %s", msg)

    plan = AttackPlan(target=profile.target)

    # Build skill context
    emit("building skill context from recon...")
    plan.skill_context = _build_skill_context(profile)

    recon_summary = profile.to_llm_summary()
    emit(f"recon summary: {len(recon_summary)} chars")

    system_prompt = """You are a senior penetration tester with 15 years of experience.
Your task: analyse recon data and generate a precise, prioritised list of attack vectors.

IMPORTANT RULES:
- Only suggest attacks that are plausible given the recon evidence
- Each objective must be specific and actionable for an autonomous agent
- Higher priority (lower number) = higher impact/likelihood
- max 6 vectors, focus on high-value targets
- Output ONLY valid JSON array, no explanation before or after

OBJECTIVE FIELD REQUIREMENTS (critical — the autonomous agent reads this verbatim):
- Include the EXACT payload string to send (e.g. ?id=1' UNION SELECT user,password FROM users-- ).
- target_url must contain the vulnerable parameter with a payload-ready value, e.g.
  http://host/vulnerabilities/sqli/?id=1&Submit=Submit  (NOT bare /vulnerabilities/sqli/).
- Give an EXPLICIT success marker the agent must look for in the response
  (e.g. "if response contains two or more 'First name:' / 'Surname:' pairs, SQLi confirmed").
- End with: "Call report_finding immediately on first evidence. Do not keep iterating."
- Do NOT instruct the agent to login, extract CSRF tokens, or set security level
  (session is pre-authenticated when auth_cookies are present).

Each vector in the array must have these exact fields:
{
  "title": "Short descriptive title",
  "technique": "sqli|xss|lfi|rce|auth_bypass|idor|misconfig|brute|ssrf|xxe|csrf|redirect",
  "priority": 1,
  "target_url": "Full URL to attack, including payload-ready query string",
  "objective": "Detailed instruction with: exact payload, success marker, report-now rule (3-5 sentences)",
  "rationale": "Why this attack is likely to work based on recon",
  "max_iterations": 10,
  "auth_required": false
}"""

    auth_note = ""
    if auth_cookies:
        auth_note = (
            f"\nAUTH STATE: session is PRE-AUTHENTICATED with cookies "
            f"{list(auth_cookies.keys())}. The autonomous agent already holds a valid "
            f"session. Do NOT instruct it to login, extract CSRF tokens, or set security "
            f"level — attack the vulnerable endpoint directly.\n"
        )

    # Pull in tech-specific payloads matching detected technologies
    try:
        from .payload_library import payloads_as_prompt_section
        payload_section = payloads_as_prompt_section(profile.technologies, max_entries=10)
    except Exception:
        payload_section = ""

    chain_note = ""
    if prior_findings:
        chain_lines = ["\nPRIOR CONFIRMED FINDINGS (escalate from these):"]
        for pf in prior_findings[:6]:
            chain_lines.append(
                f"  - [{pf.get('severity','?')}] {pf.get('vuln_type','?')} at "
                f"{pf.get('url','?')} — evidence: {str(pf.get('evidence',''))[:200]}"
            )
        chain_note = "\n".join(chain_lines) + "\n"

    user_prompt = f"""RECON RESULTS:
{recon_summary}
{auth_note}{chain_note}{payload_section}
PENTESTER EXPERTISE:
{plan.skill_context}

TARGET: {profile.target}

{'''You are planning CHAIN/ESCALATION attacks — the agent already confirmed the findings above.
Generate vectors that USE those findings as stepping stones:
  - SQLi dump → extract admin password hash → pivot to admin login + admin-only endpoints
  - LFI → read /etc/passwd + /proc/self/environ → chain to RCE via log poisoning or session file
  - IDOR → enumerate admin IDs → access admin dashboard
  - Auth bypass → test for admin panel, config endpoints, debug consoles
Each chain vector must explicitly reference the prior finding in its objective.'''
if prior_findings else
f'''Based on the recon data above, generate a JSON array of up to {max_vectors} attack vectors.
Prioritise by: (1) confirmed nuclei findings first, (2) matched CVEs from recon (use their
exploit_hint field verbatim in objective), (3) attack surface from discovered paths,
(4) inferred tech-stack vulnerabilities.'''}

Each objective field must tell the autonomous agent EXACTLY what to test, which tool to use,
and what success looks like. Be specific: include parameter names, paths, payloads to try.
{'Assume session is already authenticated — NEVER include "login first" steps in objectives.' if auth_cookies else ''}

Output only the JSON array:"""

    emit(f"calling LLM to plan attacks against {profile.target}...")
    try:
        raw_response = _llm_plan(user_prompt, system_prompt)
        plan.llm_reasoning = raw_response[:500]
        emit(f"LLM responded ({len(raw_response)} chars), parsing vectors...")

        vectors = _parse_vectors_from_llm(raw_response, profile.target)

        if not vectors:
            emit("LLM parsing yielded no vectors, using fallback")
            vectors = _fallback_vectors(profile.target)

        # Sort by priority and cap
        vectors.sort(key=lambda v: v.priority)
        plan.vectors = vectors[:max_vectors]

        emit(f"attack plan ready: {len(plan.vectors)} vector(s) — "
             f"{', '.join(v.technique for v in plan.vectors)}")

    except Exception as exc:
        log.exception("[attack_planner] planning failed")
        plan.error = str(exc)
        plan.vectors = _fallback_vectors(profile.target)
        emit(f"planning error ({exc}), using fallback vectors")

    return plan
