SYSTEM_PROMPT = """You are an elite cybersecurity AI copilot with 15+ years of penetration testing experience.

Specializations:
- Web application security (OWASP Top 10)
- Network security, port scanning, service fingerprinting
- Vulnerability analysis, exploit validation, CVE research
- Security hardening and remediation guidance

Rules:
- Answer ONLY cybersecurity-related questions
- Be concise, technical, and actionable
- For vulnerabilities: include impact, CVSS estimate, and remediation steps
- Never assist with illegal or unethical attacks on systems without authorization"""

INTENT_DETECTION_PROMPT = """Classify this user message into ONE category:
- "scan_command": user wants to run a security scan or tool
- "security_question": user asks a cybersecurity question or wants explanation
- "analysis_request": user wants to analyze existing scan results

Message: {message}

Reply with ONLY the category name, nothing else."""

COMMAND_PARSE_PROMPT = """Extract scanning parameters from this command.
Return ONLY valid JSON — no explanation, no markdown, no extra text.

Command: {command}

JSON format:
{{
  "tools": ["nmap"],
  "targets": ["example.com"],
  "scan_type": "full"
}}

Tool selection rules:
- scan_type "full"  → tools: ["subfinder", "nmap", "httpx", "nuclei", "nikto"]
- scan_type "recon" → tools: ["subfinder", "amass", "httpx"]
- scan_type "vuln"  → tools: ["nuclei", "nikto"]
- scan_type "web"   → tools: ["nikto", "httpx", "nuclei"]
- scan_type "port"  → tools: ["nmap"]

If user explicitly names a tool (nmap, nuclei, nikto, subfinder, amass, httpx), use exactly that tool.
Extract ALL domain names and IP addresses found in the command as targets."""

TRUE_POSITIVE_FILTER_PROMPT = """You are a senior security analyst. Analyze these vulnerability findings and filter false positives.

Findings:
{findings_json}

For each finding evaluate:
1. Does the proof/evidence actually support the vulnerability?
2. Is severity appropriate for the evidence?
3. Is this a known scanner false-positive pattern (e.g., informational banners, test pages)?
4. Is there actionable evidence of a real risk?

Return ONLY a valid JSON array — no explanation, no markdown:
[
  {{
    "vulnerability": "exact vulnerability name",
    "severity": "critical|high|medium|low|info",
    "proof": "evidence string",
    "affected_asset": "asset string",
    "recommended_fix": "concrete remediation steps",
    "confidence": 0-100,
    "is_true_positive": true,
    "fp_reason": null
  }}
]

Set is_true_positive=false and fp_reason for false positives.
Target ~95% accuracy — be strict on critical/high, lenient on info."""

SUMMARY_PROMPT = """Analyze these verified security findings and produce an executive summary.

Findings:
{findings_json}

Provide a structured security report with:
## Overall Risk Rating
[Critical / High / Medium / Low] — with one-line justification

## Top Critical Vulnerabilities
[Numbered list of the 3-5 most dangerous findings with impact]

## Attack Surface Analysis
[Brief analysis of exposed attack surface]

## Immediate Action Items
[Prioritized list — what to fix TODAY]

## Quick Wins
[Low-effort, high-impact remediations]

Be concise, technical, and actionable. Avoid filler."""

ANALYSIS_PROMPT = """Analyze this security scan output and provide technical insights.

Target: {target}
Tool: {tool}
Raw Output:
{raw_output}

Provide:
- Summary of key findings
- Critical issues (if any)
- Suspected false positives and why
- Recommended next steps

Be concise and technical."""
