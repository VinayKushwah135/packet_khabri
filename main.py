#!/usr/bin/env python3
"""
PacketKhabri – Main Entry Point
================================
A lightweight Network Intrusion Detection System (NIDS) for
zero-trust Wi-Fi environments.

Detects:
  • ARP Spoofing
  • DNS Poisoning / Cache Poisoning
  • DHCP Flooding / Starvation

Usage
-----
  # Demo mode (no root needed)
  python main.py --demo

  # Live capture (requires root / Administrator)
  sudo python main.py

  # Specific interface
  sudo python main.py --iface wlan0
"""

import sys
import os
import argparse
import logging

# ── Make sure project root is on the path ─────────────────────────────────────
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from utils.helpers import setup_logging, privilege_warning, get_os


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="PacketKhabri",
        description="Lightweight NIDS for zero-trust Wi-Fi environments"
    )
    p.add_argument(
        "--demo", "-d",
        action="store_true",
        help="Run in demo/simulation mode (no root required)"
    )
    p.add_argument(
        "--iface", "-i",
        default=None,
        metavar="INTERFACE",
        help="Network interface to capture on (e.g. wlan0, eth0)"
    )
    p.add_argument(
        "--debug",
        action="store_true",
        help="Enable verbose debug logging"
    )
    return p.parse_args()


def main():
    args = parse_args()

    # ── Logging ─────────────────────────────────────────────────────────────
    setup_logging(level=logging.DEBUG if args.debug else logging.INFO)
    logger = logging.getLogger("PacketKhabri.main")

    logger.info("=" * 60)
    logger.info("  PacketKhabri NIDS  –  starting up")
    logger.info("  OS : %s", get_os())
    logger.info("  Mode: %s", "DEMO" if args.demo else "LIVE CAPTURE")
    if args.iface:
        logger.info("  Interface: %s", args.iface)
    logger.info("=" * 60)

    # ── Privilege check ──────────────────────────────────────────────────────
    if not args.demo:
        warn = privilege_warning()
        if warn:
            logger.warning(warn)
            print("\n" + warn + "\n")
            # Continue anyway – the UI will show the error gracefully

    # ── Launch Qt UI ─────────────────────────────────────────────────────────
    try:
        from PyQt5.QtWidgets import QApplication
        from ui.dashboard import PacketKhabriApp
    except ImportError as e:
        print(f"\n[ERROR] Could not import PyQt5: {e}")
        print("Install it with:  pip install PyQt5")
        sys.exit(1)

    app = QApplication(sys.argv)
    app.setApplicationName("PacketKhabri")
    app.setApplicationVersion("1.0.0")

    window = PacketKhabriApp()

    # Pre-configure from CLI args
    if args.demo:
        window._mode_combo.setCurrentIndex(1)   # "Demo / Simulation"
    if args.iface:
        idx = window._iface_combo.findText(args.iface)
        if idx >= 0:
            window._iface_combo.setCurrentIndex(idx)

    window.show()

    # Auto-start in demo mode from CLI
    if args.demo:
        window._start_monitoring()

    logger.info("Qt application running.")
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
