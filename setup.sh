#!/bin/bash
# PacketKhabri – Linux / macOS Setup Script
# ==========================================
# Run once to install all dependencies.
# Usage: bash setup.sh

set -e

echo ""
echo "╔══════════════════════════════════════════════════╗"
echo "║         PacketKhabri NIDS – Setup Script         ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""

# ── Python version check ──────────────────────────────────────────────────────
PY=$(python3 --version 2>/dev/null || echo "NOT FOUND")
echo "[1/4] Python: $PY"

if ! command -v python3 &>/dev/null; then
    echo "ERROR: Python 3.10+ required. Install from https://python.org"
    exit 1
fi

# ── Virtual environment ───────────────────────────────────────────────────────
echo "[2/4] Creating virtual environment in ./venv …"
python3 -m venv venv
source venv/bin/activate

# ── Pip install ───────────────────────────────────────────────────────────────
echo "[3/4] Installing Python packages …"
pip install --upgrade pip -q
pip install -r requirements.txt

# ── System libraries ──────────────────────────────────────────────────────────
echo "[4/4] Checking system libraries …"

OS=$(uname -s)
if [[ "$OS" == "Linux" ]]; then
    if command -v apt-get &>/dev/null; then
        echo "Detected Debian/Ubuntu – installing libpcap-dev …"
        sudo apt-get install -y libpcap-dev python3-pyqt5 &>/dev/null || true
    elif command -v dnf &>/dev/null; then
        echo "Detected Fedora/RHEL – installing libpcap-devel …"
        sudo dnf install -y libpcap-devel python3-qt5 &>/dev/null || true
    fi
elif [[ "$OS" == "Darwin" ]]; then
    if command -v brew &>/dev/null; then
        echo "macOS – installing libpcap via Homebrew …"
        brew install libpcap &>/dev/null || true
    fi
fi

echo ""
echo "╔══════════════════════════════════════════════════╗"
echo "║                  Setup Complete!                 ║"
echo "╠══════════════════════════════════════════════════╣"
echo "║                                                  ║"
echo "║  Demo mode (no root):                            ║"
echo "║    python main.py --demo                         ║"
echo "║                                                  ║"
echo "║  Live capture (requires root):                   ║"
echo "║    sudo python main.py                           ║"
echo "║                                                  ║"
echo "║  Specific interface:                             ║"
echo "║    sudo python main.py --iface wlan0             ║"
echo "║                                                  ║"
echo "╚══════════════════════════════════════════════════╝"
echo ""
