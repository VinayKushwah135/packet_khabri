"""
PacketKhabri – Utility Helpers
Logging setup, timestamp formatting, OS detection, and misc tools.
"""

import os
import sys
import time
import logging
import platform
import datetime
from pathlib import Path


# ── Project root ──────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).parent.parent


def setup_logging(level: int = logging.INFO) -> None:
    """Configure root logger to write to both console and a log file."""
    log_dir = PROJECT_ROOT / "logs"
    log_dir.mkdir(exist_ok=True)

    log_file = log_dir / f"packetkhabri_{_today()}.log"

    fmt = "[%(asctime)s] %(levelname)-8s %(name)s – %(message)s"
    datefmt = "%H:%M:%S"

    handlers: list[logging.Handler] = [
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(log_file, encoding="utf-8"),
    ]

    logging.basicConfig(level=level, format=fmt, datefmt=datefmt, handlers=handlers)
    logging.getLogger("scapy").setLevel(logging.ERROR)   # suppress Scapy noise


# ── Timestamp helpers ──────────────────────────────────────────────────────────

def _today() -> str:
    return datetime.date.today().strftime("%Y-%m-%d")


def fmt_timestamp(ts: float) -> str:
    """Convert a Unix timestamp to a human-readable HH:MM:SS string."""
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def fmt_datetime(ts: float) -> str:
    """Full datetime string for log files."""
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


# ── OS / privilege helpers ────────────────────────────────────────────────────

def get_os() -> str:
    """Return 'windows', 'linux', or 'darwin'."""
    return platform.system().lower()


def is_root() -> bool:
    """Return True if the current process has root/admin privileges."""
    if get_os() == "windows":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    return os.geteuid() == 0


def privilege_warning() -> str | None:
    """Return a warning string if we lack capture privileges, else None."""
    if not is_root():
        if get_os() == "windows":
            return (
                "⚠  Not running as Administrator.\n"
                "Live capture requires Npcap + Administrator privileges on Windows.\n"
                "Right-click PacketKhabri and choose 'Run as Administrator'."
            )
        else:
            return (
                "⚠  Not running as root.\n"
                "Live capture requires root on Linux.\n"
                "Run:  sudo python main.py"
            )
    return None


# ── Alert log writer ──────────────────────────────────────────────────────────

class AlertLogger:
    """Writes plaintext alert logs to logs/alerts_<date>.log."""

    def __init__(self):
        log_dir = PROJECT_ROOT / "logs"
        log_dir.mkdir(exist_ok=True)
        self._path = log_dir / f"alerts_{_today()}.log"
        self._fh   = open(self._path, "a", encoding="utf-8")

    def write(self, alert: dict) -> None:
        line = (
            f"[{fmt_datetime(alert['timestamp'])}] "
            f"[{alert['severity']:8s}] "
            f"{alert['attack_type']:20s} | "
            f"SRC {alert['src_ip']:>15} ({alert['src_mac']}) → "
            f"DST {alert['dst_ip']:>15} | "
            f"{alert['message']}\n"
        )
        self._fh.write(line)
        self._fh.flush()

    def close(self):
        self._fh.close()


# ── MAC / IP utilities ────────────────────────────────────────────────────────

def shorten_mac(mac: str) -> str:
    """e.g. 'aa:bb:cc:dd:ee:ff' → 'AA:BB:CC:DD:EE:FF'"""
    return mac.upper() if mac else "N/A"


def is_private_ip(ip: str) -> bool:
    """Quick check for RFC-1918 addresses."""
    if not ip:
        return False
    try:
        parts = [int(x) for x in ip.split(".")]
        return (
            parts[0] == 10 or
            (parts[0] == 172 and 16 <= parts[1] <= 31) or
            (parts[0] == 192 and parts[1] == 168)
        )
    except Exception:
        return False


def severity_color(severity: str) -> str:
    """Return a hex color for each severity level (used by UI)."""
    return {
        "CRITICAL": "#FF4D6A",
        "HIGH":     "#FF8C42",
        "MEDIUM":   "#F6C90E",
        "LOW":      "#4ECDC4",
    }.get(severity, "#AAAAAA")
