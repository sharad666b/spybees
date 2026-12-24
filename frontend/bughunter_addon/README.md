# BugHunter — Spybees add-on

AI-assisted bug hunting that plugs into Spybees / HexaVault **without touching
any existing file**. Mines the 12 k+ scan reports already produced by Spybees,
runs them through the Foundation-Sec-8B-Reasoning model on the office GPU
server, and produces human-readable triage briefs.

## Install location

```
/Users/macops/AuditvaptAuto/HexaVault/frontend/bughunter_addon/
```

Also a shell launcher at `/Users/macops/bughunter` so you can just type
`bughunter <command>` from any shell.

## What it touches

| Path | Access |
|---|---|
| `frontend/reports/**/report.json` | **read-only** |
| `frontend/bughunter_reports/` | writes new .md output here (own folder) |
| `http://192.168.0.95:11435` | LLM API calls only |

Nothing else. Spybees itself is unchanged — no edits to `web/app.py`,
`modules/`, `core/`, or anything else.

## Commands

```sh
bughunter health
    # Verify the Foundation-Sec-8B endpoint is reachable and the model is loaded.

bughunter stats [--target substr] [--limit N] [--min-severity LEVEL]
    # Pure aggregation over existing Spybees reports. No LLM call.
    # Useful for a fast sanity check of your corpus.

bughunter analyze [--target substr] [--limit N] [--min-severity LEVEL]
    # Build a cross-target brief: which targets to prioritise, patterns, noise.
    # Calls the LLM once. Writes a .md to bughunter_reports/.

bughunter triage <target-substr-or-report-dirname>
    # Pull the most recent matching Spybees report and ask the LLM to produce
    # a bug-hunter triage brief: top 3, likely chains, noise, next test.

bughunter chat
    # Free-form chat with Foundation-Sec-8B for ad-hoc questions.
```

All commands accept `--json` where it makes sense.

## Environment overrides

```sh
BUGHUNTER_LLM_URL=http://192.168.0.95:11435   # default
BUGHUNTER_LLM_MODEL=hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF
BUGHUNTER_LLM_TIMEOUT=180                      # seconds
```

## Rollback

```sh
rm -rf /Users/macops/AuditvaptAuto/HexaVault/frontend/bughunter_addon
rm -f  /Users/macops/bughunter
# Optionally also:
rm -rf /Users/macops/AuditvaptAuto/HexaVault/frontend/bughunter_reports
```

That restores the Mac to the exact pre-BugHunter state. Spybees is untouched.
