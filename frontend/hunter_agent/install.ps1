# Spybees Hunter Agent — Windows installer
#
# Usage (PowerShell, elevated or not — user scope by default).
# Internal LAN testing only — HTTP:
#   irm http://10.0.8.96:5000/hunter/public/install-agent.ps1 | iex
#   OR
#   .\install.ps1
#
# This script:
#   1. Verifies Python 3.10+ is installed; if not, points user to python.org
#   2. Creates a venv under %USERPROFILE%\.spybees-agent\venv
#   3. Installs: hunter_agent, playwright, cryptography, requests
#   4. Runs `playwright install chromium` (may need corporate CA for TLS)
#   5. Creates a Task Scheduler entry that starts the agent at logon
#   6. Instructs the user to pair via `hunter-agent pair`
#
# ⚠️ IMPORTANT: Windows end-to-end acceptance has NOT been validated by
# the agent developer. User is expected to run the first-time flow and
# report any issues. Script is in good faith but may need tweaks.

$ErrorActionPreference = 'Stop'
$Version = '1.0.0'
$AgentHome = Join-Path $env:USERPROFILE '.spybees-agent'
$Venv = Join-Path $AgentHome 'venv'

Write-Host "=== Spybees Hunter Agent installer v$Version ===" -ForegroundColor Cyan
Write-Host "Platform: Windows   User: $env:USERNAME"
Write-Host "Install path: $AgentHome"
Write-Host ""

# ─── 1. Python check ───────────────────────────────────────────────────
$pythonExe = $null
foreach ($cmd in @('py -3.12','py -3.11','py -3.10','python3','python')) {
    try {
        $v = & $cmd.Split(' ') -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>$null
        if ($v -match '^3\.(1[0-9]|[2-9]\d)') {
            $pythonExe = $cmd
            Write-Host "✓ Found Python via '$cmd' (version $v)" -ForegroundColor Green
            break
        }
    } catch { }
}
if (-not $pythonExe) {
    Write-Error "Python 3.10+ not found. Install from https://www.python.org/downloads/ and re-run."
    exit 1
}

# ─── 2. Venv ───────────────────────────────────────────────────────────
New-Item -ItemType Directory -Force -Path $AgentHome | Out-Null
if (-not (Test-Path $Venv)) {
    Write-Host "Creating venv at $Venv"
    Invoke-Expression "$pythonExe -m venv `"$Venv`""
}
$VenvPip = Join-Path $Venv 'Scripts\pip.exe'
$VenvPython = Join-Path $Venv 'Scripts\python.exe'
$VenvPlaywright = Join-Path $Venv 'Scripts\playwright.exe'

# ─── 3. Dependencies ───────────────────────────────────────────────────
Write-Host "Installing agent dependencies…"
& $VenvPip install --quiet --upgrade pip --trusted-host pypi.org --trusted-host files.pythonhosted.org
& $VenvPip install --quiet requests playwright cryptography `
    --trusted-host pypi.org --trusted-host files.pythonhosted.org

# ─── 4. Agent source ──────────────────────────────────────────────────
$SourceDir = Split-Path -Parent $PSScriptRoot
if (Test-Path (Join-Path $SourceDir 'hunter_agent\__init__.py')) {
    Write-Host "Using local hunter_agent source at $SourceDir"
    Copy-Item -Recurse -Force -Path (Join-Path $SourceDir 'hunter_agent') -Destination $AgentHome
} elseif ($env:SPYBEES_BACKEND) {
    Write-Host "Fetching hunter_agent from $env:SPYBEES_BACKEND"
    # NOTE: HTTP is permitted only for internal LAN/VPN testing. For production,
    # switch SPYBEES_BACKEND to https:// and remove verify=False.
    & $VenvPython -c @"
import os, requests, tarfile, io
r = requests.get(os.environ['SPYBEES_BACKEND'] + '/hunter/public/hunter_agent.tar.gz',
                 verify=False, timeout=30)
r.raise_for_status()
with tarfile.open(fileobj=io.BytesIO(r.content)) as t:
    t.extractall(r'$AgentHome')
"@
} else {
    Write-Error "Agent source not found and SPYBEES_BACKEND env var not set"
    exit 2
}

# ─── 5. Chromium ───────────────────────────────────────────────────────
Write-Host "Downloading Chromium via Playwright…"
try {
    & $VenvPlaywright install chromium
} catch {
    Write-Warning "Chromium download failed — may be a corporate TLS inspection issue."
    Write-Host "Workaround: set `$env:NODE_EXTRA_CA_CERTS = 'C:\path\to\corp-ca.pem' and re-run:"
    Write-Host "  $VenvPlaywright install chromium"
}

# ─── 6. Wrapper .bat ───────────────────────────────────────────────────
$Wrapper = Join-Path $AgentHome 'hunter-agent.bat'
@"
@echo off
cd /d "$AgentHome"
"$VenvPython" -m hunter_agent %*
"@ | Set-Content -Encoding ASCII $Wrapper

Write-Host "✓ Command installed at $Wrapper"

# ─── 7. Scheduled Task ─────────────────────────────────────────────────
$TaskName = 'SpybeesHunterAgent'
try {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    $Action = New-ScheduledTaskAction -Execute $Wrapper -Argument 'run'
    $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive
    $Settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger `
        -Principal $Principal -Settings $Settings -Description "Spybees Hunter Agent" | Out-Null
    Write-Host "✓ Scheduled Task '$TaskName' created" -ForegroundColor Green
} catch {
    Write-Warning "Could not register Scheduled Task: $_"
    Write-Host "You can still run manually: $Wrapper run"
}

# ─── 8. Next-step instructions ─────────────────────────────────────────
Write-Host ""
Write-Host "─────────────────────────────────────────────────────────────" -ForegroundColor Yellow
Write-Host "INSTALLATION COMPLETE. Next step: pair with the Spybees backend." -ForegroundColor Yellow
Write-Host "─────────────────────────────────────────────────────────────" -ForegroundColor Yellow
Write-Host "In the Spybees dashboard → Hunting → Agents → Generate pairing code."
Write-Host "Then run (replace XXXXXXXX):"
Write-Host ""
Write-Host "  $Wrapper pair --backend https://10.0.8.96:5000 --code XXXXXXXX" -ForegroundColor Cyan
Write-Host ""
Write-Host "To start running:"
Write-Host "  $Wrapper run"
Write-Host "Or trigger via Task Scheduler at logon."
