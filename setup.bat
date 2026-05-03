@echo off
REM PacketKhabri – Windows Setup Script
REM =====================================
REM Run once as Administrator to install all dependencies.
REM Usage: setup.bat  (right-click → Run as Administrator)

echo.
echo ╔══════════════════════════════════════════════════╗
echo ║       PacketKhabri NIDS – Windows Setup          ║
echo ╚══════════════════════════════════════════════════╝
echo.

REM ── Python check ─────────────────────────────────────────────────────────
python --version >nul 2>&1
IF %ERRORLEVEL% NEQ 0 (
    echo ERROR: Python not found. Install Python 3.10+ from https://python.org
    echo        Make sure to tick "Add Python to PATH" during install.
    pause
    exit /b 1
)

FOR /F "tokens=*" %%v IN ('python --version') DO SET PY_VER=%%v
echo [1/4] Found: %PY_VER%

REM ── Virtual environment ───────────────────────────────────────────────────
echo [2/4] Creating virtual environment ...
python -m venv venv
CALL venv\Scripts\activate.bat

REM ── Pip install ───────────────────────────────────────────────────────────
echo [3/4] Installing Python packages ...
pip install --upgrade pip -q
pip install -r requirements.txt

REM ── Npcap reminder ───────────────────────────────────────────────────────
echo [4/4] Npcap check ...
echo.
echo  ┌─────────────────────────────────────────────────────────┐
echo  │  IMPORTANT – Npcap Required for Live Capture on Windows  │
echo  │                                                           │
echo  │  1. Download Npcap from: https://npcap.com/#download     │
echo  │  2. Run the installer as Administrator                    │
echo  │  3. Check: "WinPcap API-compatible mode"                 │
echo  │                                                           │
echo  │  Demo mode works WITHOUT Npcap.                          │
echo  └─────────────────────────────────────────────────────────┘
echo.

echo ╔══════════════════════════════════════════════════╗
echo ║                 Setup Complete!                  ║
echo ╠══════════════════════════════════════════════════╣
echo ║                                                  ║
echo ║  Demo mode (no Npcap/root needed):               ║
echo ║    python main.py --demo                         ║
echo ║                                                  ║
echo ║  Live capture (run as Administrator):            ║
echo ║    python main.py                                ║
echo ║                                                  ║
echo ╚══════════════════════════════════════════════════╝
echo.
pause
