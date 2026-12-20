#!/usr/bin/env bash
# macOS / Linux launcher: double-click or run ./run_vulnsim.sh
cd "$(dirname "$0")" || exit 1

if [ ! -x ".venv/bin/python" ]; then
    echo "First run: setting up VulnSim. This takes a few minutes..."
    python3 -m venv .venv || { echo "Python 3.10+ is needed."; exit 1; }
    .venv/bin/python -m pip install -r requirements.txt || { rm -rf .venv; echo "Install failed."; exit 1; }
fi

echo "Starting VulnSim at http://localhost:8501 (Ctrl+C to stop)"
.venv/bin/python -m streamlit run app.py --browser.gatherUsageStats false
