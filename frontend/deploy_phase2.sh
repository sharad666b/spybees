#!/bin/bash
set -e
FRONTEND="/home/sharad.bade@firstcry.io/Desktop/spybees-deploy/spybees/frontend"

echo "=== SpyBees Phase 2 Deploy (using sudo) ==="

echo "[1/10] config.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/config.py"         spybees-webbox:/app/bughunter_addon/config.py

echo "[2/10] llm_dispatch.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/llm_dispatch.py"   spybees-webbox:/app/bughunter_addon/llm_dispatch.py

echo "[3/10] agent_tools.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/agent_tools.py"    spybees-webbox:/app/bughunter_addon/agent_tools.py

echo "[4/10] agent_loop.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/agent_loop.py"     spybees-webbox:/app/bughunter_addon/agent_loop.py

echo "[5/10] recon_phase.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/recon_phase.py"    spybees-webbox:/app/bughunter_addon/recon_phase.py

echo "[6/10] attack_planner.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/attack_planner.py" spybees-webbox:/app/bughunter_addon/attack_planner.py

echo "[7/10] vapt_pipeline.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/vapt_pipeline.py"  spybees-webbox:/app/bughunter_addon/vapt_pipeline.py

echo "[8/10] report_builder.py ..."
sudo docker cp "$FRONTEND/bughunter_addon/report_builder.py" spybees-webbox:/app/bughunter_addon/report_builder.py

echo "[9/10] app.py ..."
sudo docker cp "$FRONTEND/web/app.py"                        spybees-webbox:/app/web/app.py

echo "[10/10] templates ..."
sudo docker cp "$FRONTEND/web/templates/campaign.html"       spybees-webbox:/app/web/templates/campaign.html
sudo docker cp "$FRONTEND/web/templates/base.html"           spybees-webbox:/app/web/templates/base.html

echo "Restarting webbox..."
sudo docker restart spybees-webbox

echo "Waiting for Flask to start..."
sleep 8

echo "Verifying imports..."
sudo docker exec spybees-webbox python3 -c "
from bughunter_addon.config        import current_llm_provider, current_llm_api_key
from bughunter_addon.llm_dispatch  import generate_text, LLMDispatchError
from bughunter_addon.recon_phase   import run_recon, TargetProfile
from bughunter_addon.attack_planner import plan_attacks, AttackPlan
from bughunter_addon.vapt_pipeline import create_campaign, get_campaign
from bughunter_addon.report_builder import build_html_report, _split_findings, _build_poc
print('ALL IMPORTS OK — provider:', current_llm_provider(), 'api_key_set:', bool(current_llm_api_key()))
"
echo "Done — open http://localhost:5000/campaign"
