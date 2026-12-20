@echo off
title VulnSim
cd /d "%~dp0"

rem First run only: create the virtual environment and install the packages.
if not exist ".venv\Scripts\python.exe" (
    echo First run: setting up VulnSim. This takes a few minutes...
    python -m venv .venv 2>nul || py -m venv .venv
    if not exist ".venv\Scripts\python.exe" (
        echo.
        echo Python was not found. Install Python 3.10 or newer from python.org
        echo and tick "Add python.exe to PATH" during setup, then try again.
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo.
        echo Installing packages failed. Check your internet connection and try again.
        rmdir /s /q .venv
        pause
        exit /b 1
    )
)

echo Starting VulnSim... your browser will open in a few seconds.
echo Close this window to stop the app.
start "" cmd /c "timeout /t 4 >nul & start http://localhost:8501"
".venv\Scripts\python.exe" -m streamlit run app.py --server.headless true --browser.gatherUsageStats false
pause
